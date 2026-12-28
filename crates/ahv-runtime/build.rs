use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=../ahv-ebpf/src/main.rs");
    println!("cargo:rerun-if-changed=../ahv-ebpf/Cargo.toml");
    println!("cargo:rerun-if-changed=../ahv-ebpf-common/src/lib.rs");

    if env::var_os("CARGO_FEATURE_EBPF").is_none() {
        return;
    }

    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR must be set"));
    let ebpf_target_dir = out_dir.join("ebpf-target");
    let manifest_path = PathBuf::from("../ahv-ebpf/Cargo.toml");

    let status = Command::new("cargo")
        .args([
            "+nightly",
            "build",
            "--manifest-path",
            manifest_path.to_str().expect("valid UTF-8 manifest path"),
            "--target",
            "bpfel-unknown-none",
            "-Z",
            "build-std=core",
            "--release",
            "--offline",
            "--target-dir",
            ebpf_target_dir.to_str().expect("valid UTF-8 target dir"),
        ])
        .env_remove("RUSTC")
        .env_remove("RUSTC_WRAPPER")
        .env_remove("RUSTC_WORKSPACE_WRAPPER")
        .env_remove("RUSTUP_TOOLCHAIN")
        .env_remove("CARGO_ENCODED_RUSTFLAGS")
        .env_remove("RUSTFLAGS")
        .env_remove("CLIPPY_ARGS")
        .status()
        .expect("failed to invoke cargo +nightly to build ahv-ebpf");

    if !status.success() {
        panic!("ahv-ebpf build failed with status: {status}");
    }

    let built = ebpf_target_dir
        .join("bpfel-unknown-none")
        .join("release")
        .join("ahv-ebpf");
    let dest = out_dir.join("ahv-ebpf");
    fs::copy(&built, &dest).unwrap_or_else(|e| {
        panic!(
            "failed to copy built eBPF object from {} to {}: {e}",
            built.display(),
            dest.display()
        )
    });
}
