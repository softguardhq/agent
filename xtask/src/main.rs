//! xtask — build + run orchestration.
//!
//! Usage:
//!   cargo xtask build-ebpf            # compile the kernel BPF object
//!   cargo xtask build                 # build userspace + ebpf
//!   cargo xtask run -- [agent flags]  # build + run (Linux only)
//!
//! Why xtask? The BPF crate lives in its own workspace targeting
//! `bpfel-unknown-none` with nightly + -Zbuild-std=core. A single
//! `cargo build` from the root won't compile it — xtask bridges the gap.

use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus};

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(about = "softguard-agent build helper")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Compile the kernel-side eBPF programs.
    BuildEbpf {
        #[arg(long, default_value = "release")]
        profile: String,
    },
    /// Build both crates (ebpf + userspace).
    Build {
        #[arg(long, default_value = "release")]
        profile: String,
    },
    /// Build and run the agent (Linux only). Trailing args are forwarded.
    Run {
        #[arg(trailing_var_arg = true)]
        args: Vec<String>,
    },
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::BuildEbpf { profile } => build_ebpf(&profile),
        Cmd::Build { profile } => {
            build_ebpf(&profile)?;
            build_userspace(&profile)
        }
        Cmd::Run { args } => {
            build_ebpf("debug")?;
            build_userspace("debug")?;
            run_agent(&args)
        }
    }
}

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("xtask lives under workspace root")
        .to_path_buf()
}

fn run(mut cmd: Command) -> Result<ExitStatus> {
    eprintln!("$ {cmd:?}");
    let status = cmd.status().context("spawning cargo")?;
    if !status.success() {
        bail!("command exited with {status}");
    }
    Ok(status)
}

fn build_ebpf(profile: &str) -> Result<()> {
    let mut cmd = Command::new("cargo");
    cmd.current_dir(workspace_root().join("softguard-agent-ebpf"))
        .arg("+nightly")
        .arg("build")
        .arg("-Z")
        .arg("build-std=core")
        .arg("--target")
        .arg("bpfel-unknown-none");
    if profile == "release" {
        cmd.arg("--release");
    }
    run(cmd).map(|_| ())
}

fn build_userspace(profile: &str) -> Result<()> {
    let mut cmd = Command::new("cargo");
    cmd.current_dir(workspace_root())
        .arg("build")
        .arg("-p")
        .arg("softguard-agent");
    if profile == "release" {
        cmd.arg("--release");
    }
    run(cmd).map(|_| ())
}

fn run_agent(extra: &[String]) -> Result<()> {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = extra;
        bail!("`xtask run` only works on Linux (eBPF programs won't load elsewhere)");
    }

    #[cfg(target_os = "linux")]
    {
        let ebpf_obj = workspace_root()
            .join("softguard-agent-ebpf")
            .join("target")
            .join("bpfel-unknown-none")
            .join("debug")
            .join("softguard-agent-ebpf");

        let agent_bin = workspace_root()
            .join("target")
            .join("debug")
            .join("softguard-agent");

        let mut cmd = Command::new(&agent_bin);
        cmd.env("SOFTGUARD_EBPF_OBJECT", &ebpf_obj);
        cmd.args(extra);
        run(cmd).map(|_| ())
    }
}
