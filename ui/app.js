(() => {
  "use strict";

  const TOKEN_KEY = "ahv_api_token";
  const MAX_HISTORY = 24;

  const state = {
    view: "sessions",
    filter: "all",
    search: "",
    token: localStorage.getItem(TOKEN_KEY) || "",
    health: null,
    sessions: [],
    selectedId: null,
    treeCache: new Map(),
    treeLoading: false,
    sessionHistory: new Map(),
    aggregateHistory: {
      sessions: [],
      oom: [],
    },
    sse: null,
    sseFrames: 0,
    sseState: "Idle",
    lastError: "None",
    lastSyncAt: null,
    pollTimer: null,
    killArmedId: null,
    killTimer: null,
    authFailed: false,
    auditCategory: "all",
    auditSummary: null,
    auditEvents: [],
    preflightReports: [],
    selectedPreflightIdx: 0,
  };

  function el(id) {
    return document.getElementById(id);
  }

  function escapeHtml(value) {
    return String(value ?? "")
      .replaceAll("&", "&amp;")
      .replaceAll("<", "&lt;")
      .replaceAll(">", "&gt;")
      .replaceAll('"', "&quot;")
      .replaceAll("'", "&#39;");
  }

  function formatBytes(bytes) {
    const n = Number(bytes) || 0;
    if (n < 1024) return `${n} B`;
    const kb = n / 1024;
    if (kb < 1024) return `${kb.toFixed(1)} KB`;
    const mb = kb / 1024;
    if (mb < 1024) return `${mb.toFixed(1)} MB`;
    const gb = mb / 1024;
    return `${gb.toFixed(2)} GB`;
  }

  function formatTime(date) {
    if (!date) return "—";
    return date.toLocaleTimeString([], { hour12: false });
  }

  function shortId(id) {
    const s = String(id || "");
    return s.length > 12 ? s.slice(0, 8) : s;
  }

  function authHeaders() {
    const headers = { Accept: "application/json" };
    if (state.token) {
      headers.Authorization = `Bearer ${state.token}`;
    }
    return headers;
  }

  async function apiFetch(path, options = {}) {
    const resp = await fetch(path, {
      ...options,
      headers: { ...authHeaders(), ...(options.headers || {}) },
    });
    if (resp.status === 401) {
      state.authFailed = true;
      state.lastError = "401 Unauthorized";
      updateAuthBanner();
      throw new Error("Unauthorized (401)");
    }
    state.authFailed = false;
    updateAuthBanner();
    return resp;
  }

  function updateAuthBanner() {
    const banner = el("auth-banner");
    const bannerText = el("auth-banner-text");
    const bannerBtn = el("auth-banner-btn");
    if (!banner) return;
    if (state.authFailed) {
      if (bannerText) {
        bannerText.textContent = "Authentication required. Provide a valid Bearer token to view live sessions.";
      }
      if (bannerBtn) bannerBtn.classList.remove("hidden");
      banner.classList.remove("hidden");
    } else if (state.sseState === "SSE Limit (503)") {
      if (bannerText) {
        bannerText.textContent = "Live event stream unavailable (503): maximum concurrent SSE subscribers reached.";
      }
      if (bannerBtn) bannerBtn.classList.add("hidden");
      banner.classList.remove("hidden");
    } else {
      banner.classList.add("hidden");
    }
  }

  function setView(viewName) {
    state.view = viewName;
    document.querySelectorAll(".nav-tab").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.view === viewName);
    });
    document.querySelectorAll(".view").forEach((sec) => {
      sec.classList.toggle("active", sec.id === `view-${viewName}`);
    });
    if (viewName === "audit") fetchAudit();
    if (viewName === "preflight") fetchPreflight();
  }

  function renderSparklineSvg(values, width = 72, height = 22) {
    const pts = values && values.length > 0 ? values : [0, 0];
    const series = pts.length === 1 ? [pts[0], pts[0]] : pts;
    const max = Math.max(...series, 1);
    const min = Math.min(...series, 0);
    const span = Math.max(max - min, 1);
    const step = width / Math.max(series.length - 1, 1);
    const coords = series
      .map((v, i) => {
        const x = (i * step).toFixed(1);
        const y = (height - 2 - ((v - min) / span) * (height - 5)).toFixed(1);
        return `${x},${y}`;
      })
      .join(" ");
    return `<svg viewBox="0 0 ${width} ${height}" width="100%" height="100%" preserveAspectRatio="none" aria-hidden="true">
      <polyline fill="none" stroke="#D97736" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" points="${coords}"></polyline>
    </svg>`;
  }

  function renderBarHistogramSvg(values, width = 96, height = 28) {
    const pts = values && values.length > 0 ? values.slice(-16) : [0];
    const max = Math.max(...pts, 1);
    const slot = width / Math.max(pts.length, 1);
    const barW = Math.max(2, slot - 2);
    const rects = pts
      .map((v, i) => {
        const h = Math.max(v > 0 ? 4 : 2, ((v / max) * (height - 4)));
        const x = (i * slot + 1).toFixed(1);
        const y = (height - h).toFixed(1);
        const fill = v > 0 ? "#D97736" : "#313944";
        return `<rect x="${x}" y="${y}" width="${barW.toFixed(1)}" height="${h.toFixed(1)}" rx="1" fill="${fill}"></rect>`;
      })
      .join("");
    return `<svg viewBox="0 0 ${width} ${height}" width="100%" height="100%" preserveAspectRatio="none" aria-hidden="true">${rects}</svg>`;
  }

  function renderDualLineChart(containerId, primarySeries, secondarySeries) {
    const container = el(containerId);
    if (!container) return;

    const w = 300;
    const h = 92;
    const p = primarySeries && primarySeries.length > 0 ? primarySeries : [0, 0];
    const s = secondarySeries && secondarySeries.length > 0 ? secondarySeries : [0, 0];
    const pNorm = p.length === 1 ? [p[0], p[0]] : p;
    const sNorm = s.length === 1 ? [s[0], s[0]] : s;
    const maxVal = Math.max(...pNorm, ...sNorm, 1);

    const toPoints = (arr) => {
      const step = w / Math.max(arr.length - 1, 1);
      return arr
        .map((v, i) => {
          const x = (i * step).toFixed(1);
          const y = (h - 8 - (v / maxVal) * (h - 16)).toFixed(1);
          return `${x},${y}`;
        })
        .join(" ");
    };

    const gridLines = [0.25, 0.5, 0.75]
      .map((frac) => {
        const y = (frac * h).toFixed(1);
        return `<line x1="0" y1="${y}" x2="${w}" y2="${y}" stroke="#1E232A" stroke-width="1"></line>`;
      })
      .join("");

    container.innerHTML = `<svg viewBox="0 0 ${w} ${h}" width="100%" height="100%" preserveAspectRatio="none" aria-hidden="true">
      ${gridLines}
      <polyline fill="none" stroke="#66707C" stroke-width="1.4" stroke-linejoin="round" stroke-linecap="round" points="${toPoints(sNorm)}"></polyline>
      <polyline fill="none" stroke="#D97736" stroke-width="1.8" stroke-linejoin="round" stroke-linecap="round" points="${toPoints(pNorm)}"></polyline>
    </svg>`;
  }

  function pushAggregateHistory(sessions) {
    const hist = state.aggregateHistory;
    hist.sessions.push(sessions.length);
    const totalOom = sessions.reduce((acc, s) => acc + (s.oom_kills || 0), 0);
    hist.oom.push(totalOom);
    if (hist.sessions.length > MAX_HISTORY) hist.sessions.shift();
    if (hist.oom.length > MAX_HISTORY) hist.oom.shift();
  }

  function pushSessionHistory(sessions) {
    const aliveIds = new Set();
    for (const s of sessions) {
      aliveIds.add(s.session_id);
      let entry = state.sessionHistory.get(s.session_id);
      if (!entry) {
        entry = { rss: [], peakRss: [], pids: [], fds: [] };
        state.sessionHistory.set(s.session_id, entry);
      }
      entry.rss.push(s.rss_bytes || 0);
      entry.peakRss.push(s.peak_rss_bytes || 0);
      entry.pids.push(s.pids || 0);
      entry.fds.push(s.open_fds || 0);
      if (entry.rss.length > MAX_HISTORY) entry.rss.shift();
      if (entry.peakRss.length > MAX_HISTORY) entry.peakRss.shift();
      if (entry.pids.length > MAX_HISTORY) entry.pids.shift();
      if (entry.fds.length > MAX_HISTORY) entry.fds.shift();
    }
    for (const key of Array.from(state.sessionHistory.keys())) {
      if (!aliveIds.has(key)) {
        state.sessionHistory.delete(key);
        state.treeCache.delete(key);
      }
    }
  }

  function egressLabel(session) {
    const hasA2a = Boolean(session.a2a_proxy_addr);
    const hasKv = Boolean(session.kv_guard_proxy_addr);
    if (hasA2a && hasKv) return "Proxied (A2A/KV)";
    if (hasA2a) return "Proxied (A2A)";
    if (hasKv) return "Proxied (KV)";
    return "Direct / Policy";
  }

  function trackerKey(session) {
    return String(session.tracker_tier || "").toLowerCase().includes("ebpf")
      ? "ebpf"
      : "procfs";
  }

  function filteredSessions() {
    const q = state.search.trim().toLowerCase();
    return state.sessions.filter((s) => {
      if (state.filter === "ebpf" && trackerKey(s) !== "ebpf") return false;
      if (state.filter === "procfs" && trackerKey(s) !== "procfs") return false;
      if (!q) return true;
      return (
        String(s.name || "").toLowerCase().includes(q) ||
        String(s.session_id || "").toLowerCase().includes(q) ||
        String(s.tenant_id || "").toLowerCase().includes(q) ||
        String(s.root_pid || "").includes(q)
      );
    });
  }

  function renderTelemetry() {
    const sessions = state.sessions;
    const totalSessions = sessions.length;
    const totalPids = sessions.reduce((acc, s) => acc + (s.pids || 0), 0);
    const totalPeakPids = sessions.reduce((acc, s) => acc + (s.peak_pids || 0), 0);
    const totalRss = sessions.reduce((acc, s) => acc + (s.rss_bytes || 0), 0);
    const totalPeakRss = sessions.reduce((acc, s) => acc + (s.peak_rss_bytes || 0), 0);
    const totalOom = sessions.reduce((acc, s) => acc + (s.oom_kills || 0), 0);

    el("kpi-sessions").textContent = String(totalSessions);
    el("kpi-sessions-viz").innerHTML = renderSparklineSvg(state.aggregateHistory.sessions, 96, 28);

    el("kpi-pids").textContent = String(totalPids);
    el("kpi-pids-peak").textContent = `peak ${totalPeakPids}`;
    const pidRatio = totalPeakPids > 0 ? Math.min(100, Math.round((totalPids / totalPeakPids) * 100)) : 0;
    el("kpi-pids-bar").style.width = `${pidRatio}%`;

    el("kpi-rss").textContent = formatBytes(totalRss);
    el("kpi-rss-peak").textContent = `/ ${formatBytes(totalPeakRss)} peak`;
    const rssRatio = totalPeakRss > 0 ? Math.min(100, Math.round((totalRss / totalPeakRss) * 100)) : 0;
    el("kpi-rss-bar").style.width = `${rssRatio}%`;

    el("kpi-oom").textContent = String(totalOom);
    el("kpi-oom-viz").innerHTML = renderBarHistogramSvg(state.aggregateHistory.oom, 96, 28);

    const ebpfCount = sessions.filter((s) => trackerKey(s) === "ebpf").length;
    const procfsCount = sessions.length - ebpfCount;
    const proxiedCount = sessions.filter((s) => s.a2a_proxy_addr || s.kv_guard_proxy_addr).length;

    el("count-all").textContent = String(sessions.length);
    el("count-ebpf").textContent = String(ebpfCount);
    el("count-procfs").textContent = String(procfsCount);
    el("sessions-count-meta").textContent = `${sessions.length} total`;

    el("sec-total-sessions").textContent = `${sessions.length} active`;
    el("sec-ebpf-count").textContent = String(ebpfCount);
    el("sec-procfs-count").textContent = String(procfsCount);
    el("sec-proxied-count").textContent = String(proxiedCount);
    el("sec-oom-count").textContent = String(totalOom);
  }

  function renderSessionsTable() {
    const tbody = el("sessions-tbody");
    const list = filteredSessions();

    if (list.length === 0) {
      const message = state.authFailed
        ? "Authorization required. Configure Bearer token in Connection."
        : state.sessions.length === 0
          ? "No active sessions reported."
          : "No sessions match the current filter.";
      tbody.innerHTML = `<tr><td colspan="7" class="empty-cell">${escapeHtml(message)}</td></tr>`;
      return;
    }

    tbody.innerHTML = list
      .map((s) => {
        const selected = s.session_id === state.selectedId ? "selected" : "";
        const peak = Math.max(s.peak_rss_bytes || 0, s.rss_bytes || 0, 1);
        const pct = Math.min(100, Math.round(((s.rss_bytes || 0) / peak) * 100));
        const hist = state.sessionHistory.get(s.session_id);
        const spark = renderSparklineSvg(hist ? hist.rss : [s.rss_bytes || 0], 72, 22);

        return `<tr class="${selected}" data-session-id="${escapeHtml(s.session_id)}">
          <td><span class="status-tag active">ACTIVE</span></td>
          <td>
            <div class="session-name-cell">
              <span class="session-name">${escapeHtml(s.name || "unnamed")}</span>
              <span class="session-id-short">${escapeHtml(shortId(s.session_id))}</span>
            </div>
          </td>
          <td class="mono">${escapeHtml(s.root_pid)}</td>
          <td class="rss-cell">
            <div class="rss-text">${escapeHtml(formatBytes(s.rss_bytes))} / ${escapeHtml(formatBytes(s.peak_rss_bytes))}</div>
            <div class="inline-bar-track"><div class="inline-bar-fill" style="width:${pct}%"></div></div>
          </td>
          <td class="mono">${escapeHtml(s.tracker_tier || "procfs")}</td>
          <td>${escapeHtml(egressLabel(s))}</td>
          <td><div class="sparkline-box">${spark}</div></td>
        </tr>`;
      })
      .join("");

    tbody.querySelectorAll("tr[data-session-id]").forEach((row) => {
      row.addEventListener("click", () => {
        selectSession(row.dataset.sessionId);
      });
    });
  }

  function formatAsciiTree(rootPid, processes) {
    if (!Array.isArray(processes) || processes.length === 0) {
      return "No live processes returned by /proc snapshot.";
    }
    const byPid = new Map();
    const children = new Map();
    for (const p of processes) {
      byPid.set(p.pid, p);
      if (!children.has(p.ppid)) children.set(p.ppid, []);
      children.get(p.ppid).push(p);
    }
    for (const list of children.values()) {
      list.sort((a, b) => a.pid - b.pid);
    }

    const lines = [];
    const visited = new Set();

    function walk(proc, prefix, isLast, isRoot) {
      if (visited.has(proc.pid)) return;
      visited.add(proc.pid);
      const label = `${proc.comm || proc.pid} [PID ${proc.pid}] [${formatBytes(proc.rss_bytes)}] [${proc.open_fds} FDs]`;
      if (isRoot) {
        lines.push(label);
      } else {
        lines.push(`${prefix}${isLast ? "└── " : "├── "}${label}`);
      }
      const kids = children.get(proc.pid) || [];
      const nextPrefix = isRoot ? "" : `${prefix}${isLast ? "    " : "│   "}`;
      kids.forEach((child, idx) => {
        walk(child, nextPrefix, idx === kids.length - 1, false);
      });
    }

    const root = byPid.get(rootPid) || processes[0];
    walk(root, "", true, true);
    for (const p of processes) {
      if (!visited.has(p.pid)) {
        walk(p, "", true, true);
      }
    }
    return lines.join("\n");
  }

  function renderInspector() {
    const session = state.sessions.find((s) => s.session_id === state.selectedId) || null;
    const btnRefresh = el("btn-refresh-tree");
    const btnKill = el("btn-kill-tree");
    const btnCopy = el("btn-copy-id");

    if (!session) {
      el("insp-title").textContent = "Session: —";
      el("insp-pid").textContent = "PID: —";
      const tag = el("insp-status");
      tag.textContent = "IDLE";
      tag.classList.remove("active");
      btnRefresh.disabled = true;
      btnKill.disabled = true;
      btnKill.textContent = "Kill Tree";
      btnKill.classList.remove("btn-danger-confirm");
      btnCopy.disabled = true;
      el("insp-tree-meta").textContent = "—";
      el("insp-tree").textContent = "Select an active session to inspect its process tree.";
      el("chart-memory-foot").textContent = "RSS: — / Peak: —";
      el("chart-procs-foot").textContent = "PIDs: — / Open FDs: —";
      renderDualLineChart("chart-memory", [0, 0], [0, 0]);
      renderDualLineChart("chart-procs", [0, 0], [0, 0]);
      el("insp-tenant").textContent = "tenant: —";
      el("insp-matrix").innerHTML = `
        <div class="matrix-row"><span class="matrix-key">Tracker</span><span class="matrix-val mono">—</span></div>
        <div class="matrix-row"><span class="matrix-key">Cgroup v2</span><span class="matrix-val mono">—</span></div>
        <div class="matrix-row"><span class="matrix-key">Egress / Proxies</span><span class="matrix-val mono">—</span></div>
        <div class="matrix-row"><span class="matrix-key">Landlock ABI</span><span class="matrix-val mono">—</span></div>
      `;
      return;
    }

    el("insp-title").textContent = `Session: ${session.name || shortId(session.session_id)}`;
    el("insp-pid").textContent = `PID: ${session.root_pid}`;
    const tag = el("insp-status");
    tag.textContent = "ACTIVE";
    tag.classList.add("active");

    btnRefresh.disabled = false;
    btnKill.disabled = false;
    btnCopy.disabled = false;

    const armed = state.killArmedId === session.session_id;
    btnKill.textContent = armed ? "Confirm Kill" : "Kill Tree";
    btnKill.classList.toggle("btn-danger-confirm", armed);

    const treeData = state.treeCache.get(session.session_id);
    if (treeData && treeData.processes) {
      el("insp-tree-meta").textContent = `${treeData.processes.length} proc`;
      el("insp-tree").textContent = formatAsciiTree(treeData.root_pid, treeData.processes);
    } else if (state.treeLoading) {
      el("insp-tree-meta").textContent = "loading";
      el("insp-tree").textContent = "Reading /proc tree snapshot...";
    } else {
      el("insp-tree-meta").textContent = "stale";
      el("insp-tree").textContent = "Click Refresh Tree to fetch the process tree.";
    }

    const hist = state.sessionHistory.get(session.session_id) || {
      rss: [session.rss_bytes || 0],
      peakRss: [session.peak_rss_bytes || 0],
      pids: [session.pids || 0],
      fds: [session.open_fds || 0],
    };

    renderDualLineChart("chart-memory", hist.rss, hist.peakRss);
    el("chart-memory-foot").textContent = `RSS: ${formatBytes(session.rss_bytes)} / Peak: ${formatBytes(session.peak_rss_bytes)}`;

    renderDualLineChart("chart-procs", hist.pids, hist.fds);
    el("chart-procs-foot").textContent = `PIDs: ${session.pids || 0} / Open FDs: ${session.open_fds || 0}`;

    const abi = state.health && state.health.landlock_net_abi != null
      ? `v${state.health.landlock_net_abi}`
      : "Unavailable";
    const proxies = [];
    if (session.a2a_proxy_addr) proxies.push(`A2A ${session.a2a_proxy_addr}`);
    if (session.kv_guard_proxy_addr) proxies.push(`KV ${session.kv_guard_proxy_addr}`);
    const proxyText = proxies.length > 0 ? proxies.join(" | ") : "No local proxies attached";

    el("insp-tenant").textContent = `tenant: ${session.tenant_id || "default"}`;
    el("insp-matrix").innerHTML = `
      <div class="matrix-row"><span class="matrix-key">Tracker</span><span class="matrix-val mono">${escapeHtml(session.tracker_tier || "procfs")}</span></div>
      <div class="matrix-row"><span class="matrix-key">Cgroup v2</span><span class="matrix-val mono">${escapeHtml(session.cgroup_backend || "—")}</span></div>
      <div class="matrix-row"><span class="matrix-key">Egress / Proxies</span><span class="matrix-val mono">${escapeHtml(proxyText)}</span></div>
      <div class="matrix-row"><span class="matrix-key">Landlock ABI</span><span class="matrix-val mono">${escapeHtml(abi)}</span></div>
    `;
  }

  function renderHealthAndChrome() {
    el("top-endpoint").textContent = window.location.host || "127.0.0.1:9090";
    el("conn-endpoint").value = window.location.origin;

    if (state.health) {
      const abiText = state.health.landlock_net_abi != null
        ? `Landlock ABI v${state.health.landlock_net_abi}`
        : "Landlock ABI unavailable";
      el("top-version").textContent = `v${state.health.version || "0.2.1"}`;
      el("top-landlock").textContent = abiText;

      el("sec-status").textContent = state.health.status || "ok";
      el("sec-version").textContent = state.health.version || "0.2.1";
      el("sec-cgroup").textContent = state.health.cgroup_backend || "—";
      el("sec-landlock").textContent = state.health.landlock_net_abi != null
        ? `v${state.health.landlock_net_abi}`
        : "Unsupported / Unavailable";
      const udpEl = el("sec-udp-seccomp");
      if (udpEl) {
        udpEl.textContent = state.health.udp_seccomp_jail
          ? "Enforced (UDP/RAW -> EACCES, io_uring -> EPERM)"
          : "Unsupported on this architecture";
      }
      const auditStreamEl = el("sec-audit-stream");
      if (auditStreamEl) {
        auditStreamEl.textContent = state.health.protected_audit_stream
          ? "Enabled (audit-critical.jsonl)"
          : "Disabled";
      }
      const cpLimitsEl = el("sec-cp-limits");
      if (cpLimitsEl) {
        const timeoutSecs = state.health.header_read_timeout_secs || 5;
        const maxSse = state.health.max_sse_clients || 32;
        cpLimitsEl.textContent = `${timeoutSecs}s timeout / ${maxSse} max SSE`;
      }

      el("footer-cgroup").textContent = `cgroup: ${state.health.cgroup_backend || "—"}`;
      el("footer-landlock").textContent = `Landlock ABI: ${state.health.landlock_net_abi != null ? "v" + state.health.landlock_net_abi : "—"}`;
    }

    const syncEl = el("top-sync");
    if (state.authFailed) {
      syncEl.textContent = "Auth required";
      syncEl.classList.add("error");
    } else if (state.sseState === "SSE Limit (503)") {
      syncEl.textContent = "SSE Limit (503)";
      syncEl.classList.add("error");
    } else if (state.lastSyncAt) {
      syncEl.textContent = `Synced ${formatTime(state.lastSyncAt)}`;
      syncEl.classList.remove("error");
    } else {
      syncEl.textContent = state.sseState;
      syncEl.classList.remove("error");
    }

    el("footer-sync").textContent = `Sync: ${state.sseState}`;
    el("footer-sessions").textContent = `${state.sessions.length} sessions`;
    el("footer-updated").textContent = `Updated: ${formatTime(state.lastSyncAt)}`;

    const connTag = el("conn-state-tag");
    connTag.textContent = state.sseState.toUpperCase();
    connTag.classList.toggle("active", state.sseState === "SSE Connected" || state.sseState === "Synced");

    el("diag-state").textContent = state.sseState;
    el("diag-last-sync").textContent = formatTime(state.lastSyncAt);
    el("diag-frames").textContent = String(state.sseFrames);
    el("diag-error").textContent = state.lastError;
  }

  function applySessions(sessions) {
    state.sessions = Array.isArray(sessions) ? sessions : [];
    state.lastSyncAt = new Date();
    state.lastError = "None";

    pushAggregateHistory(state.sessions);
    pushSessionHistory(state.sessions);

    // Hydrate tree cache directly from SSE snapshot processes when available.
    for (const s of state.sessions) {
      if (Array.isArray(s.processes) && s.processes.length > 0) {
        state.treeCache.set(s.session_id, {
          session_id: s.session_id,
          root_pid: s.root_pid,
          processes: s.processes,
        });
      }
    }

    if (state.selectedId && !state.sessions.some((s) => s.session_id === state.selectedId)) {
      state.selectedId = null;
      resetKillArm();
    }
    if (!state.selectedId && state.sessions.length > 0) {
      state.selectedId = state.sessions[0].session_id;
      fetchSessionTree(state.selectedId);
    }

    renderTelemetry();
    renderSessionsTable();
    renderInspector();
    renderHealthAndChrome();
  }

  async function fetchHealth() {
    try {
      const resp = await fetch("/api/v1/health", { headers: { Accept: "application/json" } });
      if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
      state.health = await resp.json();
      renderHealthAndChrome();
      renderInspector();
      return true;
    } catch (err) {
      state.lastError = `Health check failed: ${err.message}`;
      renderHealthAndChrome();
      return false;
    }
  }

  async function fetchSessionsOnce() {
    try {
      const resp = await apiFetch("/api/v1/sessions");
      if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
      const data = await resp.json();
      applySessions(data);
    } catch (err) {
      state.lastError = err.message;
      renderSessionsTable();
      renderHealthAndChrome();
    }
  }

  async function fetchSessionTree(sessionId) {
    if (!sessionId) return;
    state.treeLoading = true;
    renderInspector();
    try {
      const resp = await apiFetch(`/api/v1/sessions/${encodeURIComponent(sessionId)}/tree`);
      if (resp.status === 404) {
        state.treeCache.delete(sessionId);
      } else if (!resp.ok) {
        throw new Error(`HTTP ${resp.status}`);
      } else {
        const data = await resp.json();
        state.treeCache.set(sessionId, data);
      }
    } catch (err) {
      state.lastError = `Tree fetch: ${err.message}`;
    } finally {
      state.treeLoading = false;
      renderInspector();
      renderHealthAndChrome();
    }
  }

  function resetKillArm() {
    state.killArmedId = null;
    if (state.killTimer) {
      clearTimeout(state.killTimer);
      state.killTimer = null;
    }
  }

  function selectSession(sessionId) {
    if (state.selectedId !== sessionId) {
      resetKillArm();
    }
    state.selectedId = sessionId;
    renderSessionsTable();
    renderInspector();
    fetchSessionTree(sessionId);
  }

  async function handleKillClick() {
    const id = state.selectedId;
    if (!id) return;
    if (state.killArmedId !== id) {
      state.killArmedId = id;
      renderInspector();
      if (state.killTimer) clearTimeout(state.killTimer);
      state.killTimer = setTimeout(() => {
        resetKillArm();
        renderInspector();
      }, 4000);
      return;
    }

    resetKillArm();
    try {
      const resp = await apiFetch(`/api/v1/sessions/${encodeURIComponent(id)}/kill`, {
        method: "POST",
      });
      if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
      state.treeCache.delete(id);
      await fetchSessionsOnce();
    } catch (err) {
      state.lastError = `Kill failed: ${err.message}`;
      renderHealthAndChrome();
    }
  }

  async function handleCopyId() {
    const id = state.selectedId;
    if (!id) return;
    try {
      await navigator.clipboard.writeText(id);
      const btn = el("btn-copy-id");
      btn.textContent = "Copied";
      setTimeout(() => {
        btn.textContent = "Copy ID";
      }, 1200);
    } catch {
      state.lastError = "Clipboard unavailable";
      renderHealthAndChrome();
    }
  }

  function connectSse() {
    if (state.sse) {
      state.sse.close();
      state.sse = null;
    }
    if (state.pollTimer) {
      clearInterval(state.pollTimer);
      state.pollTimer = null;
    }

    if (state.authFailed) {
      state.sseState = "Auth required";
      renderHealthAndChrome();
      return;
    }

    const url = state.token
      ? `/api/v1/events?token=${encodeURIComponent(state.token)}`
      : "/api/v1/events";

    state.sseState = "Connecting";
    renderHealthAndChrome();

    const es = new EventSource(url);
    state.sse = es;

    es.onopen = () => {
      state.sseState = "SSE Connected";
      state.authFailed = false;
      updateAuthBanner();
      renderHealthAndChrome();
    };

    es.addEventListener("sessions", (event) => {
      state.sseFrames += 1;
      state.sseState = "SSE Connected";
      try {
        const sessions = JSON.parse(event.data);
        applySessions(sessions);
      } catch (err) {
        state.lastError = `Bad SSE payload: ${err.message}`;
        renderHealthAndChrome();
      }
    });

    es.onerror = async () => {
      if (state.sse !== es) return;
      try {
        const probe = await fetch("/api/v1/sessions", { headers: authHeaders() });
        if (probe.status === 401) {
          state.authFailed = true;
          state.lastError = "401 Unauthorized";
          state.sseState = "Auth required";
          es.close();
          state.sse = null;
          updateAuthBanner();
          renderHealthAndChrome();
          return;
        }
        if (probe.status === 200) {
          const ac = new AbortController();
          try {
            const sseProbe = await fetch(url, { signal: ac.signal });
            if (sseProbe.status === 503) {
              state.sseState = "SSE Limit (503)";
              state.lastError = "503 Service Unavailable (max SSE subscribers reached)";
              updateAuthBanner();
              renderHealthAndChrome();
              return;
            }
          } finally {
            ac.abort();
          }
        }
      } catch {
        // Network error; let EventSource retry automatically.
      }
      state.sseState = "SSE Reconnecting";
      updateAuthBanner();
      renderHealthAndChrome();
    };

    // Refresh active secondary views periodically without flooding the server.
    state.pollTimer = setInterval(() => {
      if (state.authFailed) return;
      if (state.view === "sessions" && state.selectedId) {
        fetchSessionTree(state.selectedId);
      } else if (state.view === "audit") {
        fetchAudit();
      } else if (state.view === "preflight") {
        fetchPreflight();
      }
    }, 5000);
  }

  function showConnMessage(text, kind) {
    const box = el("conn-message");
    box.textContent = text;
    box.className = `subpanel conn-message ${kind || ""}`;
  }

  function renderAudit() {
    const s = state.auditSummary || {};
    el("audit-kpi-livelocks").textContent = String(s.a2a_livelocks || 0);
    el("audit-kpi-budgets").textContent = String(s.a2a_budget_trips || 0);
    el("audit-kpi-kv").textContent = String(
      (s.kv_probing_throttles || 0) + (s.kv_ttft_overflows || 0)
    );
    el("audit-kpi-total").textContent = String(s.total_events || 0);
    el("audit-kpi-oom").textContent = `${s.oom_kills || 0} OOM`;

    const tbody = el("audit-tbody");
    if (!state.auditEvents.length) {
      tbody.innerHTML = '<tr><td colspan="6" class="empty-cell">No audit events recorded for this filter.</td></tr>';
      return;
    }

    tbody.innerHTML = state.auditEvents
      .map((ev) => {
        const dt = ev.timestamp_unix_ms
          ? new Date(ev.timestamp_unix_ms).toLocaleTimeString([], { hour12: false })
          : "—";
        const sev = String(ev.severity || "info").toLowerCase();
        const tagClass = sev === "critical" ? "danger" : sev === "warn" ? "active" : "";
        const scope = [ev.session_id ? shortId(ev.session_id) : "", ev.tenant_id || ""]
          .filter(Boolean)
          .join(" / ") || "—";
        return `<tr>
          <td class="mono">${escapeHtml(dt)}</td>
          <td class="mono">${escapeHtml(ev.category || "—")}</td>
          <td class="mono">${escapeHtml(ev.event_type || "—")}</td>
          <td><span class="status-tag ${tagClass}">${escapeHtml(sev.toUpperCase())}</span></td>
          <td class="mono">${escapeHtml(scope)}</td>
          <td>${escapeHtml(ev.summary || "—")}</td>
        </tr>`;
      })
      .join("");
  }

  async function fetchAudit() {
    try {
      const cat = state.auditCategory && state.auditCategory !== "all"
        ? `?category=${encodeURIComponent(state.auditCategory)}&limit=200`
        : "?limit=200";
      const resp = await apiFetch(`/api/v1/audit${cat}`);
      if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
      const data = await resp.json();
      state.auditSummary = data.summary || {};
      state.auditEvents = Array.isArray(data.events) ? data.events : [];
      renderAudit();
    } catch (err) {
      state.lastError = `Audit fetch: ${err.message}`;
      renderHealthAndChrome();
    }
  }

  async function exportOtlp() {
    try {
      const resp = await apiFetch("/api/v1/audit/otlp?limit=500");
      if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
      const jsonText = JSON.stringify(await resp.json(), null, 2);
      const blob = new Blob([jsonText], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = "ahv-audit-otlp.json";
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
    } catch (err) {
      state.lastError = `OTLP export: ${err.message}`;
      renderHealthAndChrome();
    }
  }

  function renderPreflight() {
    const tbody = el("preflight-tbody");
    const reports = state.preflightReports;
    if (!reports.length) {
      tbody.innerHTML = '<tr><td colspan="5" class="empty-cell">No persisted preflight reports found.</td></tr>';
      el("pf-insp-title").textContent = "Report Details";
      el("pf-insp-status").textContent = "IDLE";
      el("pf-insp-status").className = "status-tag";
      el("pf-insp-id").textContent = "—";
      el("pf-cases-meta").textContent = "0 cases";
      el("pf-cases-list").innerHTML = '<div class="empty-inline">Run ahv preflight to record behavioral drift reports.</div>';
      return;
    }

    if (state.selectedPreflightIdx >= reports.length) {
      state.selectedPreflightIdx = 0;
    }

    tbody.innerHTML = reports
      .map((r, idx) => {
        const selected = idx === state.selectedPreflightIdx ? "selected" : "";
        const passed = Boolean(r.passed);
        const ts = r.recorded_at_unix_ms
          ? new Date(r.recorded_at_unix_ms).toLocaleString([], { hour12: false })
          : "—";
        const schemaPct = Number(r.schema_error_percent || 0).toFixed(2);
        const driftPct = Number(r.tool_drift_percent || 0).toFixed(2);
        return `<tr class="${selected}" data-pf-idx="${idx}">
          <td><span class="status-tag ${passed ? "active" : "danger"}">${passed ? "PASS" : "FAIL"}</span></td>
          <td class="mono">${escapeHtml(ts)}</td>
          <td class="mono">${escapeHtml(r.total_cases ?? 0)}</td>
          <td class="mono">${escapeHtml(schemaPct)}%</td>
          <td class="mono">${escapeHtml(driftPct)}%</td>
        </tr>`;
      })
      .join("");

    tbody.querySelectorAll("tr[data-pf-idx]").forEach((row) => {
      row.addEventListener("click", () => {
        state.selectedPreflightIdx = Number(row.dataset.pfIdx);
        renderPreflight();
      });
    });

    const cur = reports[state.selectedPreflightIdx];
    const passed = Boolean(cur.passed);
    el("pf-insp-title").textContent = passed ? "Preflight Run: Passed" : "Preflight Run: Drift Detected";
    el("pf-insp-status").textContent = passed ? "PASS" : "FAIL";
    el("pf-insp-status").className = `status-tag ${passed ? "active" : "danger"}`;
    el("pf-insp-id").textContent = cur.report_id ? shortId(cur.report_id) : "—";
    el("pf-insp-summary").innerHTML = `
      <div class="matrix-row"><span class="matrix-key">Total Cases</span><span class="matrix-val mono">${escapeHtml(cur.total_cases ?? 0)}</span></div>
      <div class="matrix-row"><span class="matrix-key">Schema Errors</span><span class="matrix-val mono">${escapeHtml(cur.schema_errors ?? 0)} (${escapeHtml(Number(cur.schema_error_percent || 0).toFixed(2))}% / max ${escapeHtml(Number(cur.max_schema_error_percent || 0).toFixed(2))}%)</span></div>
      <div class="matrix-row"><span class="matrix-key">Tool Drifts</span><span class="matrix-val mono">${escapeHtml(cur.tool_drifts ?? 0)} (${escapeHtml(Number(cur.tool_drift_percent || 0).toFixed(2))}% / max ${escapeHtml(Number(cur.max_tool_drift_percent || 0).toFixed(2))}%)</span></div>
    `;

    const cases = Array.isArray(cur.cases) ? cur.cases : [];
    el("pf-cases-meta").textContent = `${cases.length} cases`;
    if (!cases.length) {
      el("pf-cases-list").innerHTML = '<div class="empty-inline">No per-case records stored in this report.</div>';
    } else {
      el("pf-cases-list").innerHTML = cases
        .map((c) => {
          const bad = Boolean(c.schema_broken || c.tool_drifted);
          const label = c.schema_broken ? "SCHEMA" : c.tool_drifted ? "DRIFT" : "OK";
          return `<div class="pf-case-item">
            <div class="pf-case-head">
              <span class="mono">${escapeHtml(c.case_id || "case")}</span>
              <span class="status-tag ${bad ? "danger" : "active"}">${label}</span>
            </div>
            <div class="pf-case-detail">${escapeHtml(c.details || (bad ? "Drift detected" : "Matched reference behavior"))}</div>
          </div>`;
        })
        .join("");
    }
  }

  async function fetchPreflight() {
    try {
      const resp = await apiFetch("/api/v1/preflight?limit=50");
      if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
      const data = await resp.json();
      state.preflightReports = Array.isArray(data) ? data : [];
      renderPreflight();
    } catch (err) {
      state.lastError = `Preflight fetch: ${err.message}`;
      renderHealthAndChrome();
    }
  }

  function bindEvents() {
    document.querySelectorAll(".nav-tab").forEach((btn) => {
      btn.addEventListener("click", () => setView(btn.dataset.view));
    });

    el("auth-banner-btn").addEventListener("click", () => setView("connection"));

    el("session-search").addEventListener("input", (e) => {
      state.search = e.target.value;
      renderSessionsTable();
    });

    document.querySelectorAll(".filter-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.filter = btn.dataset.filter;
        document.querySelectorAll(".filter-btn").forEach((b) => {
          b.classList.toggle("active", b === btn);
        });
        renderSessionsTable();
      });
    });

    el("btn-refresh-tree").addEventListener("click", () => {
      if (state.selectedId) fetchSessionTree(state.selectedId);
    });

    el("btn-kill-tree").addEventListener("click", handleKillClick);
    el("btn-copy-id").addEventListener("click", handleCopyId);
    el("btn-refresh-health").addEventListener("click", fetchHealth);
    el("btn-refresh-audit").addEventListener("click", fetchAudit);
    el("btn-export-otlp").addEventListener("click", exportOtlp);
    el("btn-refresh-preflight").addEventListener("click", fetchPreflight);

    document.querySelectorAll(".audit-filter-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.auditCategory = btn.dataset.auditCat;
        document.querySelectorAll(".audit-filter-btn").forEach((b) => {
          b.classList.toggle("active", b === btn);
        });
        fetchAudit();
      });
    });

    el("connection-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      state.token = el("conn-token").value.trim();
      if (state.token) {
        localStorage.setItem(TOKEN_KEY, state.token);
      } else {
        localStorage.removeItem(TOKEN_KEY);
      }
      state.authFailed = false;
      updateAuthBanner();
      await fetchSessionsOnce();
      connectSse();
      if (state.authFailed) {
        showConnMessage("Server rejected the token (401 Unauthorized).", "error");
      } else {
        showConnMessage("Token saved and control plane connection reinitialized.", "ok");
      }
    });

    el("btn-test-conn").addEventListener("click", async () => {
      const ok = await fetchHealth();
      if (ok) {
        showConnMessage("Health endpoint reachable (200 OK).", "ok");
      } else {
        showConnMessage(`Health check failed: ${state.lastError}`, "error");
      }
    });

    el("btn-clear-token").addEventListener("click", async () => {
      state.token = "";
      el("conn-token").value = "";
      localStorage.removeItem(TOKEN_KEY);
      await fetchSessionsOnce();
      connectSse();
      showConnMessage("Token cleared.", "");
    });

    document.addEventListener("keydown", (e) => {
      if (e.key === "/" && state.view === "sessions") {
        const tag = (document.activeElement && document.activeElement.tagName) || "";
        if (tag !== "INPUT" && tag !== "TEXTAREA") {
          e.preventDefault();
          el("session-search").focus();
        }
      }
    });
  }

  async function init() {
    el("conn-token").value = state.token;
    bindEvents();
    renderHealthAndChrome();
    renderTelemetry();
    renderInspector();
    await fetchHealth();
    await fetchSessionsOnce();
    connectSse();
  }

  init();
})();
