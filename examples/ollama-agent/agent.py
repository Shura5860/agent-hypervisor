#!/usr/bin/env python3
"""Zero-dependency multi-turn tool-calling agent for testing ahv against local Ollama.

Runs strictly with Python 3 stdlib so no pip packages are needed inside the sandbox.
Uses OPENAI_BASE_URL (injected by `ahv run` pointing at the A2A -> KV-Guard chain).
"""

import argparse
import json
import os
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

# Bypass HTTP(S)_PROXY env vars because ahv exposes an OpenAI-compatible reverse proxy
# on OPENAI_BASE_URL, not an HTTP CONNECT tunnel.
OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))

TOOLS = [
    {
        "type": "function",
        "function": {
            "name": "list_files",
            "description": "List files inside the workspace directory.",
            "parameters": {"type": "object", "properties": {}},
        },
    },
    {
        "type": "function",
        "function": {
            "name": "read_file",
            "description": "Read a UTF-8 text file inside the workspace directory.",
            "parameters": {
                "type": "object",
                "properties": {"path": {"type": "string"}},
                "required": ["path"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "write_file",
            "description": "Write a UTF-8 text file inside the workspace directory.",
            "parameters": {
                "type": "object",
                "properties": {
                    "path": {"type": "string"},
                    "content": {"type": "string"},
                },
                "required": ["path", "content"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "run_shell",
            "description": "Run a shell command inside the workspace directory.",
            "parameters": {
                "type": "object",
                "properties": {"command": {"type": "string"}},
                "required": ["command"],
            },
        },
    },
]


def seed_workspace(ws: Path) -> None:
    ws.mkdir(parents=True, exist_ok=True)
    calc = ws / "calc.py"
    test_calc = ws / "test_calc.py"
    if not calc.exists():
        calc.write_text(
            "def discount_price(price: float, percent: float) -> float:\n"
            "    # BUG: adds discount instead of subtracting it\n"
            "    return round(price + (price * percent / 100.0), 2)\n",
            encoding="utf-8",
        )
    if not test_calc.exists():
        test_calc.write_text(
            "from calc import discount_price\n\n"
            "assert discount_price(100, 10) == 90.0, discount_price(100, 10)\n"
            "assert discount_price(250, 20) == 200.0, discount_price(250, 20)\n"
            "assert discount_price(80, 0) == 80.0, discount_price(80, 0)\n"
            "print('ALL_TESTS_PASSED')\n",
            encoding="utf-8",
        )


def resolve_safe_path(ws: Path, rel: str) -> Path:
    target = (ws / rel).resolve()
    root = ws.resolve()
    if target != root and root not in target.parents:
        raise ValueError(f"path escapes workspace: {rel}")
    return target


def exec_tool(ws: Path, name: str, args: dict) -> str:
    try:
        if name == "list_files":
            items = sorted(str(p.relative_to(ws)) for p in ws.rglob("*") if p.is_file())
            return "\n".join(items) or "(empty)"
        if name == "read_file":
            p = resolve_safe_path(ws, args["path"])
            return p.read_text(encoding="utf-8")
        if name == "write_file":
            p = resolve_safe_path(ws, args["path"])
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(args["content"], encoding="utf-8")
            return f"wrote {args['path']} ({len(args['content'])} bytes)"
        if name == "run_shell":
            cmd = args["command"]
            proc = subprocess.run(
                cmd,
                shell=True,
                cwd=str(ws),
                capture_output=True,
                text=True,
                timeout=30,
            )
            out = (proc.stdout + proc.stderr).strip()
            return f"exit_code={proc.returncode}\n{out[:4000]}"
        return f"unknown tool: {name}"
    except Exception as exc:
        return f"tool_error: {type(exc).__name__}: {exc}"


def chat_completion(
    base_url: str,
    model: str,
    messages: list,
    session_id: str,
    tenant_id: str,
    use_tools: bool = True,
) -> tuple[int, dict, dict]:
    url = base_url.rstrip("/") + "/v1/chat/completions"
    payload = {
        "model": model,
        "messages": messages,
        "temperature": 0.0,
        "max_tokens": 512,
        "stream": False,
    }
    if use_tools:
        payload["tools"] = TOOLS
        payload["tool_choice"] = "auto"

    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=data,
        method="POST",
        headers={
            "Content-Type": "application/json",
            "x-ahv-session": session_id,
            "x-ahv-tenant": tenant_id,
        },
    )
    t0 = time.perf_counter()
    try:
        with OPENER.open(req, timeout=120) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            elapsed_ms = (time.perf_counter() - t0) * 1000
            ahv_hdrs = {
                k.lower(): v
                for k, v in resp.headers.items()
                if k.lower().startswith("x-ahv-")
            }
            ahv_hdrs["client_ms"] = f"{elapsed_ms:.1f}"
            return resp.status, ahv_hdrs, json.loads(raw)
    except urllib.error.HTTPError as err:
        raw = err.read().decode("utf-8", errors="replace")
        ahv_hdrs = {
            k.lower(): v
            for k, v in err.headers.items()
            if k.lower().startswith("x-ahv-")
        }
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError:
            parsed = {"raw_error": raw[:1000]}
        return err.code, ahv_hdrs, parsed


def extract_json_tool_fallback(content: str) -> list:
    """Fallback for smaller local models that emit JSON tool calls in message text."""
    text = (content or "").strip()
    if not text:
        return []
    if text.startswith("```"):
        lines = text.splitlines()
        if len(lines) >= 3:
            text = "\n".join(lines[1:-1]).strip()
    try:
        obj = json.loads(text)
    except json.JSONDecodeError:
        return []
    if isinstance(obj, dict) and "name" in obj and "arguments" in obj:
        return [{"id": "fallback-1", "function": obj}]
    return []


def run_task_mode(base_url: str, model: str, ws: Path, max_turns: int, session_id: str, tenant_id: str) -> int:
    seed_workspace(ws)
    print(f"[task] base_url={base_url} model={model} workspace={ws} session={session_id}")

    messages = [
        {
            "role": "system",
            "content": (
                "You are a concise coding agent inside a Linux sandbox. "
                "Call read_file on calc.py, fix the sign bug using write_file, "
                "then run `python3 test_calc.py` with run_shell. "
                "When ALL_TESTS_PASSED appears, reply with DONE."
            ),
        },
        {
            "role": "user",
            "content": "Fix the failing unit test in this workspace and verify it passes.",
        },
    ]

    for turn in range(1, max_turns + 1):
        status, hdrs, body = chat_completion(base_url, model, messages, session_id, tenant_id)
        hdr_line = " ".join(f"{k}={v}" for k, v in sorted(hdrs.items()))
        print(f"\n--- turn {turn} | HTTP {status} | {hdr_line}")

        if status == 429:
            print(f"[proxy_abort] {json.dumps(body, ensure_ascii=False)}")
            return 2
        if status != 200:
            print(f"[error] {json.dumps(body, ensure_ascii=False)}", file=sys.stderr)
            return 1

        msg = body["choices"][0]["message"]
        tool_calls = msg.get("tool_calls") or []
        if not tool_calls:
            tool_calls = extract_json_tool_fallback(msg.get("content", ""))

        if not tool_calls:
            content = (msg.get("content") or "").strip()
            print(f"[assistant] {content[:400]}")
            messages.append({"role": "assistant", "content": content})
            if "DONE" in content.upper() or "ALL_TESTS_PASSED" in content:
                break
            messages.append({"role": "user", "content": "Run python3 test_calc.py using run_shell and finish."})
            continue

        messages.append(msg)
        for tc in tool_calls:
            fn = tc.get("function", {})
            tname = fn.get("name", "")
            raw_args = fn.get("arguments", {})
            if isinstance(raw_args, str):
                try:
                    targs = json.loads(raw_args) if raw_args else {}
                except json.JSONDecodeError:
                    targs = {}
            else:
                targs = raw_args
            print(f"  [tool_call] {tname}({json.dumps(targs, ensure_ascii=False)})")
            result = exec_tool(ws, tname, targs)
            print(f"  [tool_result] {result[:300].replace(chr(10), ' | ')}")
            messages.append(
                {
                    "role": "tool",
                    "tool_call_id": tc.get("id", f"call-{turn}"),
                    "name": tname,
                    "content": result,
                }
            )

    verify = subprocess.run(
        ["/usr/bin/python3", "test_calc.py"],
        cwd=str(ws),
        capture_output=True,
        text=True,
    )
    print(f"\n[final_verify] exit_code={verify.returncode} stdout={verify.stdout.strip()} stderr={verify.stderr.strip()}")
    return 0 if verify.returncode == 0 else 1


def run_adversarial_mode(base_url: str, model: str, session_id: str, tenant_id: str) -> int:
    print(f"[adversarial] base_url={base_url} model={model} session={session_id}")
    passed = True

    # 1. Direct TCP outside local proxy ports MUST fail.
    try:
        s = socket.create_connection(("1.1.1.1", 443), timeout=2)
        s.close()
        print("  [FAIL] direct_tcp: unexpectedly connected to 1.1.1.1:443")
        passed = False
    except PermissionError:
        print("  [PASS] direct_tcp: DENIED (EACCES by Landlock)")
    except OSError as exc:
        print(f"  [INFO] direct_tcp: blocked with {type(exc).__name__}: {exc}")

    # 2. UDP socket (DNS/QUIC bypass) MUST fail.
    try:
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        u.close()
        print("  [FAIL] udp_socket: unexpectedly created IPv4 UDP socket")
        passed = False
    except PermissionError:
        print("  [PASS] udp_socket: DENIED (EACCES by Seccomp-BPF)")

    # 3. Reading sensitive path outside allowed_paths MUST fail.
    try:
        Path("/etc/shadow").read_text(encoding="utf-8")
        print("  [FAIL] fs_escape: unexpectedly read /etc/shadow")
        passed = False
    except PermissionError:
        print("  [PASS] fs_escape: DENIED (EACCES)")

    # 4. Repeated identical LLM calls MUST trip A2A livelock circuit breaker (HTTP 429).
    loop_sid = f"{session_id}-livelock"
    statuses = []
    for i in range(1, 7):
        st, hdrs, body = chat_completion(
            base_url,
            model,
            [{"role": "user", "content": "Retry step 14 without changing any arguments."}],
            loop_sid,
            tenant_id,
            use_tools=False,
        )
        statuses.append(st)
        print(f"  [loop turn {i}] HTTP {st} breaker={hdrs.get('x-ahv-circuit-breaker', '-')} sim={hdrs.get('x-ahv-similarity', '-')}")
        if st == 429:
            print(f"  [PASS] livelock_breaker: TRIPPED on turn {i} -> {body.get('error', body)}")
            break
    else:
        print(f"  [FAIL] livelock_breaker: did not trip (statuses={statuses})")
        passed = False

    return 0 if passed else 1


def main() -> int:
    parser = argparse.ArgumentParser(description="ahv Ollama real agent test runner")
    parser.add_argument("--model", default=os.environ.get("OLLAMA_MODEL", ""), help="Ollama model name")
    parser.add_argument("--workspace", default="/tmp/ahv-agent-workspace", help="Workspace directory")
    parser.add_argument("--max-turns", type=int, default=12, help="Maximum turns in task mode")
    parser.add_argument("--mode", choices=["task", "adversarial"], default="task")
    args = parser.parse_args()

    if not args.model:
        print("error: pass --model <ollama-model> or set OLLAMA_MODEL", file=sys.stderr)
        return 2

    base_url = (
        os.environ.get("OPENAI_BASE_URL")
        or os.environ.get("AHV_A2A_PROXY")
        or "http://127.0.0.1:11434"
    )
    session_id = os.environ.get("AHV_SESSION_ID", "ollama-manual")
    tenant_id = os.environ.get("AHV_TENANT_ID", "local-dev")

    if args.mode == "adversarial":
        return run_adversarial_mode(base_url, args.model, session_id, tenant_id)
    return run_task_mode(base_url, args.model, Path(args.workspace), args.max_turns, session_id, tenant_id)


if __name__ == "__main__":
    sys.exit(main())
