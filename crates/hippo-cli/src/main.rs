mod agent;
mod completions;
mod review;

use agent::{
    ensure_provider_policy, run_coding_agent, run_parallel_coding_agents, AgentRunOptions,
    ProviderPreset,
};
use clap::{CommandFactory, Parser, Subcommand};
use completions::{generate_completions, CompletionShell};
use hippo_core::Hippofile;
use hippo_mcp::McpServer;
use hippo_proxy::gateway::{read_audit_jsonl, GatewayConfig, RunningGateway};
use hippo_proxy::ZeroTrustBroker;
use hippo_snap::BranchStore;
use hippo_vmm::guest_bridge::LocalGuestBridge;
use hippo_vmm::libkrun_runner::{
    build_libkrun_launch_spec, enter_libkrun_microvm, inspect_rootfs, LibkrunLaunchSpec,
    RootfsStatus,
};
use hippo_vmm::registry::VmRegistry;
use hippo_vmm::rootfs::{
    list_staged_rootfs, pull_oci_image_to_rootfs, remove_staged_rootfs, stage_rootfs_from_tarball,
};
use hippo_vmm::sandbox::{run_in_sandbox, SandboxExecConfig};
use hippo_vmm::VmState;
use review::{render_mcp_client_config, run_branch_review, McpClientKind};
use std::fs;
use std::path::PathBuf;

#[derive(Parser)]
#[command(
    name = "hippo",
    version,
    about = "Hippo — AI-First Virtualization & Agent Sandbox Runtime"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Inspect a project directory and synthesize a least-privilege Hippofile.toml
    Init {
        #[arg(short, long, default_value = ".")]
        dir: PathBuf,
        #[arg(short, long)]
        force: bool,
    },
    /// Probe host hypervisor backend and Copy-on-Write filesystem readiness
    Doctor,
    /// Validate a Hippofile.toml specification and zero-trust secret policies
    Validate {
        #[arg(default_value = "Hippofile.toml")]
        path: PathBuf,
    },
    /// Create 1 or N parallel Copy-on-Write workspace branches in .hippo-state/worktrees
    Fork {
        /// Branch name (or prefix when --count > 1)
        #[arg(default_value = "agent")]
        name: String,
        /// Number of parallel isolated CoW branches to create
        #[arg(short = 'n', long, default_value_t = 1)]
        count: usize,
        /// Host workspace root directory
        #[arg(short, long, default_value = ".")]
        workspace: PathBuf,
    },
    /// List active Copy-on-Write workspace branches and pending change counts
    Branches {
        #[arg(short, long, default_value = ".")]
        workspace: PathBuf,
    },
    /// Show Git-style filesystem diff (or unified patch) for a tracked CoW branch
    Diff {
        branch: String,
        /// Show full Git-style unified diff patch instead of file summary
        #[arg(short, long)]
        patch: bool,
        #[arg(short, long, default_value = ".")]
        workspace: PathBuf,
    },
    /// Interactively inspect patches and apply or discard modified CoW branches
    Review {
        /// Optional branch name (omit to review all tracked branches with pending changes)
        branch: Option<String>,
        /// Print summaries and unified patches non-interactively without prompting
        #[arg(long)]
        summary: bool,
        #[arg(short, long, default_value = ".")]
        workspace: PathBuf,
    },
    /// Atomically apply changes from a CoW branch back to the host workspace with 3-way conflict checks
    Apply {
        branch: String,
        /// Overwrite even if host files changed since the fork baseline
        #[arg(short, long)]
        force: bool,
        /// Automatically discard the CoW branch after a successful apply
        #[arg(short, long)]
        discard: bool,
        #[arg(short, long, default_value = ".")]
        workspace: PathBuf,
    },
    /// Discard and clean up a Copy-on-Write branch worktree
    Discard {
        branch: String,
        #[arg(short, long, default_value = ".")]
        workspace: PathBuf,
    },
    /// Save or list instant Copy-on-Write checkpoints inside a tracked branch
    Checkpoint {
        branch: String,
        /// Checkpoint label to create (omit with --list to list checkpoints)
        label: Option<String>,
        /// List saved checkpoints for this branch
        #[arg(short, long)]
        list: bool,
        #[arg(short, long, default_value = ".")]
        workspace: PathBuf,
    },
    /// Roll back a tracked CoW branch to a previously saved checkpoint label
    Rollback {
        branch: String,
        label: String,
        #[arg(short, long, default_value = ".")]
        workspace: PathBuf,
    },
    /// Clean up unchanged CoW branches (or --all) and stopped VM records in .hippo-state
    Prune {
        /// Also remove branches that have unmerged file changes
        #[arg(short, long)]
        all: bool,
        #[arg(short, long, default_value = ".")]
        workspace: PathBuf,
    },
    /// Show tracked VMs and active CoW workspace branches
    Ps {
        #[arg(short, long, default_value = ".")]
        workspace: PathBuf,
    },
    /// Manage persisted VM lifecycle entries in .hippo-state/vms.json
    Vm {
        #[command(subcommand)]
        action: VmCommands,
    },
    /// Manage staged Linux rootfs images for libkrun micro-VMs (.hippo-state/rootfs/)
    Rootfs {
        #[command(subcommand)]
        action: RootfsCommands,
    },
    /// Execute an arbitrary command inside an isolated Copy-on-Write branch & zero-trust network proxy
    Run {
        /// CoW branch name to create or reuse
        #[arg(short, long, default_value = "sandbox-run")]
        branch: String,
        #[arg(short, long, default_value = ".")]
        workspace: PathBuf,
        #[arg(long, default_value = "Hippofile.toml")]
        hippofile: PathBuf,
        /// Optional wall-clock execution timeout in seconds
        #[arg(long)]
        timeout: Option<u64>,
        /// Command and arguments to run inside the sandbox
        #[arg(required = true, trailing_var_arg = true)]
        command: Vec<String>,
    },
    /// Run Hippo's built-in sandboxed coding agent through the Zero-Trust Proxy Gateway
    Agent {
        /// Coding or system task prompt for the sandboxed agent
        prompt: String,
        /// Provider preset configuring default host, path, key env, keychain service, and model
        #[arg(long, value_enum, default_value_t = ProviderPreset::Openrouter)]
        provider: ProviderPreset,
        /// Model identifier override (defaults to the selected --provider preset model)
        #[arg(short, long)]
        model: Option<String>,
        /// CoW branch name to create or reuse (or prefix when --count > 1)
        #[arg(short, long, default_value = "agent-task")]
        branch: String,
        /// Number of parallel isolated CoW agent attempts to race (1..=16)
        #[arg(short = 'n', long, default_value_t = 1)]
        count: usize,
        /// Optional verification command (e.g. 'cargo test') run inside each branch after completion
        #[arg(long)]
        verify: Option<String>,
        /// Upstream API hostname override (defaults to --provider preset)
        #[arg(long)]
        api_host: Option<String>,
        /// Upstream chat-completions path override (defaults to --provider preset)
        #[arg(long)]
        api_path: Option<String>,
        /// Host secret environment variable name override (defaults to --provider preset)
        #[arg(long)]
        key_env: Option<String>,
        /// Host system keychain service name override (defaults to --provider preset)
        #[arg(long)]
        keychain_service: Option<String>,
        /// Maximum agent tool-calling turns
        #[arg(long, default_value_t = 8)]
        max_steps: usize,
        #[arg(short, long, default_value = ".")]
        workspace: PathBuf,
        #[arg(long, default_value = "Hippofile.toml")]
        hippofile: PathBuf,
    },
    /// Show the immutable outbound network & secret-injection audit log (.hippo-state/audit.jsonl)
    Audit {
        #[arg(short, long, default_value = ".")]
        workspace: PathBuf,
        /// Show only the last N audit events
        #[arg(short = 'n', long)]
        tail: Option<usize>,
        /// Show only blocked domain / exfiltration events
        #[arg(long)]
        blocked_only: bool,
        /// Output raw JSONL lines instead of formatted summary rows
        #[arg(long)]
        json: bool,
    },
    /// Manage host system keychain secrets used by hippo-proxy (never exposed to guests)
    Secret {
        #[command(subcommand)]
        action: SecretCommands,
    },
    /// Run the standalone Zero-Trust HTTP/HTTPS proxy & secret-injection gateway
    Proxy {
        #[command(subcommand)]
        action: ProxyCommands,
    },
    /// Model Context Protocol (MCP) server & tool schema commands
    Mcp {
        #[command(subcommand)]
        action: McpCommands,
    },
    /// Generate shell completion scripts for bash, zsh, or fish
    Completions {
        #[arg(value_enum)]
        shell: CompletionShell,
    },
    /// Internal child-process helper invoked to enter a configured libkrun micro-VM
    #[command(name = "__libkrun-enter", hide = true)]
    InternalLibkrunEnter {
        #[arg(long)]
        config_json: PathBuf,
    },
}

#[derive(Subcommand)]
enum VmCommands {
    /// Boot and register a VM from Hippofile.toml (enforces 2-macOS-guest host kernel cap)
    Boot {
        /// Optional CoW branch name to create/attach
        #[arg(short, long)]
        branch: Option<String>,
        /// Attempt to launch a live hardware-isolated libkrun micro-VM process (requires libkrun + staged [rootfs])
        #[arg(long)]
        microvm: bool,
        #[arg(short, long, default_value = ".")]
        workspace: PathBuf,
        #[arg(long, default_value = "Hippofile.toml")]
        hippofile: PathBuf,
    },
    /// Execute a command inside a running tracked VM's isolated CoW branch
    Exec {
        /// Tracked VM ID from `hippo ps` / `hippo vm boot`
        vm_id: String,
        /// Optional wall-clock execution timeout in seconds
        #[arg(long)]
        timeout: Option<u64>,
        /// Route execution through the framed hippo-guestd Unix/TCP RPC bridge
        #[arg(long)]
        via_guestd: bool,
        #[arg(short, long, default_value = ".")]
        workspace: PathBuf,
        /// Command and arguments to execute
        #[arg(required = true, trailing_var_arg = true)]
        command: Vec<String>,
    },
    /// Mark a tracked VM instance as stopped
    Stop {
        vm_id: String,
        #[arg(short, long, default_value = ".")]
        workspace: PathBuf,
    },
    /// Remove stopped VM records from .hippo-state/vms.json
    Prune {
        #[arg(short, long, default_value = ".")]
        workspace: PathBuf,
    },
}

#[derive(Subcommand)]
enum RootfsCommands {
    /// Inspect [rootfs] readiness in Hippofile.toml and host libkrun availability
    Status {
        #[arg(short, long, default_value = ".")]
        workspace: PathBuf,
        #[arg(long, default_value = "Hippofile.toml")]
        hippofile: PathBuf,
    },
    /// Pull an OCI Linux container image (e.g. 'alpine:3.21') into .hippo-state/rootfs/ (no Docker required)
    Pull {
        image: String,
        #[arg(long)]
        name: Option<String>,
        #[arg(short, long, default_value = ".")]
        workspace: PathBuf,
    },
    /// Import a local .tar / .tar.gz Linux rootfs archive into .hippo-state/rootfs/
    Import {
        tarball: PathBuf,
        #[arg(long)]
        name: String,
        #[arg(short, long, default_value = ".")]
        workspace: PathBuf,
    },
    /// List staged rootfs directories in .hippo-state/rootfs/
    List {
        #[arg(short, long, default_value = ".")]
        workspace: PathBuf,
    },
    /// Remove a staged rootfs directory
    Remove {
        name: String,
        #[arg(short, long, default_value = ".")]
        workspace: PathBuf,
    },
}

#[derive(Subcommand)]
enum SecretCommands {
    /// Store a secret in the macOS login Keychain reading from stdin (avoids shell history leakage)
    Set {
        /// Keychain service identifier (e.g. 'hippo.openrouter.api_key')
        service: String,
    },
    /// Inspect which Hippofile.toml secrets are loaded in the host vault (redacted; never prints values)
    Status {
        #[arg(short, long, default_value = ".")]
        workspace: PathBuf,
        #[arg(long, default_value = "Hippofile.toml")]
        hippofile: PathBuf,
    },
    /// Delete a secret from the macOS login Keychain
    Delete {
        /// Keychain service identifier to remove
        service: String,
    },
}

#[derive(Subcommand)]
enum ProxyCommands {
    /// Start the standalone hippo-proxy HTTP/CONNECT & zero-CA secret-injection gateway
    Start {
        /// Local loopback TCP port to listen on (0 for ephemeral port)
        #[arg(short, long, default_value_t = 8080)]
        port: u16,
        #[arg(short, long, default_value = ".")]
        workspace: PathBuf,
        #[arg(long, default_value = "Hippofile.toml")]
        hippofile: PathBuf,
    },
}

#[derive(Subcommand)]
enum McpCommands {
    /// Start the live JSON-RPC 2.0 MCP server over stdio (or a multi-client Unix domain socket)
    Serve {
        #[arg(short, long, default_value = ".")]
        workspace: PathBuf,
        #[arg(long, default_value = "Hippofile.toml")]
        hippofile: PathBuf,
        /// Optional Unix domain socket path for multi-client daemon mode instead of stdio
        #[arg(long)]
        unix: Option<PathBuf>,
    },
    /// Print built-in MCP tool schemas as JSON
    Tools,
    /// Print ready-to-paste MCP client configuration JSON for Claude, Cursor, VS Code, or generic hosts
    Config {
        #[arg(long, value_enum, default_value_t = McpClientKind::Generic)]
        client: McpClientKind,
        #[arg(short, long, default_value = ".")]
        workspace: PathBuf,
        #[arg(long)]
        hippofile: Option<PathBuf>,
        #[arg(long)]
        unix: Option<PathBuf>,
    },
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    match cli.command {
        Commands::Init { dir, force } => {
            let target = dir.join("Hippofile.toml");
            if target.exists() && !force {
                return Err(format!(
                    "{} already exists (pass --force to overwrite)",
                    target.display()
                )
                .into());
            }
            let canonical = fs::canonicalize(&dir)?;
            let spec = Hippofile::synthesize_for_project(&canonical);
            let rendered = spec.to_toml_pretty()?;
            fs::write(&target, rendered)?;
            println!(
                "Synthesized {} for '{}' ({:?} via {:?}, {} allowlisted domains)",
                target.display(),
                spec.name,
                spec.guest_os,
                spec.engine,
                spec.network.allow_domains.len()
            );
        }
        Commands::Doctor => {
            let caps = hippo_vmm_sys::probe_host_capabilities();
            println!("Hippo Runtime v{}", env!("CARGO_PKG_VERSION"));
            println!("Architecture     : {}", caps.os_arch);
            println!("Host VMM Backend : {}", caps.backend_summary);
            println!(
                "Hardware Virt    : {}",
                if caps.hardware_virt_available {
                    "AVAILABLE"
                } else {
                    "UNAVAILABLE / UNPRIVILEGED"
                }
            );
            println!("Native CoW FS    : {}", caps.native_cow_fs);
            println!(
                "libkrun Micro-VM : {}",
                caps.libkrun_library.as_deref().unwrap_or(
                    "NOT INSTALLED (optional: `brew install slp/krun/libkrun` on macOS)"
                )
            );
            println!(
                "Sandbox Isolation: {}",
                hippo_vmm::sandbox::probe_sandbox_backend()
            );
            println!(
                "macOS Guest Cap  : 2 concurrent (Virtualization.framework host kernel limit)"
            );
            println!("Linux Micro-VMs  : Unlimited parallel branches (libkrun / KVM)");
        }
        Commands::Validate { path } => {
            let spec = Hippofile::from_file(&path)?;
            let broker = ZeroTrustBroker::from_system_vault(spec.clone());
            println!(
                "VALID: '{}' ({:?} via {:?}, {} vCPUs, {} MiB RAM, {} zero-trust secrets, {} allowlisted domains)",
                spec.name,
                spec.guest_os,
                spec.engine,
                spec.vcpus,
                spec.memory_mib,
                spec.secrets.len(),
                spec.network.allow_domains.len()
            );
            for (env_k, placeholder) in broker.guest_safe_env() {
                let loaded = if broker.has_secret_for(&env_k) {
                    "host secret ready"
                } else {
                    "not yet in host vault"
                };
                println!("  guest-env: {env_k}={placeholder} ({loaded})");
            }
        }
        Commands::Fork {
            name,
            count,
            workspace,
        } => {
            let store = BranchStore::new(&workspace)?;
            let created = store.create_parallel_branches(&name, count)?;
            for b in created {
                println!(
                    "Forked '{}' -> {} (native CoW: {}, {} baseline files)",
                    b.branch_name,
                    b.branch_path.display(),
                    b.used_native_cow,
                    b.baseline_hashes.len()
                );
            }
        }
        Commands::Branches { workspace } => {
            let store = BranchStore::new(&workspace)?;
            let list = store.list_branches()?;
            if list.is_empty() {
                println!("No active CoW branches.");
            } else {
                for b in list {
                    let diff_len = store
                        .diff_branch(&b.branch_name)
                        .map(|d| d.len())
                        .unwrap_or(0);
                    println!(
                        "{}\tcow={}\tchanges={}\t{}",
                        b.branch_name,
                        b.used_native_cow,
                        diff_len,
                        b.branch_path.display()
                    );
                }
            }
        }
        Commands::Diff {
            branch,
            patch,
            workspace,
        } => {
            let store = BranchStore::new(&workspace)?;
            if patch {
                let diff_text = store.diff_branch_patch(&branch)?;
                if diff_text.is_empty() {
                    println!("No filesystem changes in branch '{branch}'.");
                } else {
                    print!("{diff_text}");
                }
            } else {
                let changes = store.diff_branch(&branch)?;
                if changes.is_empty() {
                    println!("No filesystem changes in branch '{branch}'.");
                } else {
                    for c in changes {
                        println!("{:?}\t{}", c.kind, c.relative_path);
                    }
                }
            }
        }
        Commands::Review {
            branch,
            summary,
            workspace,
        } => {
            let store = BranchStore::new(&workspace)?;
            let stdin = std::io::stdin();
            let stdout = std::io::stdout();
            let mut reader = stdin.lock();
            let mut writer = stdout.lock();
            let stats =
                run_branch_review(&store, branch.as_deref(), summary, &mut reader, &mut writer)?;
            if stats.reviewed > 0 && !summary {
                println!(
                    "\nReviewed {} branch(es): {} applied, {} discarded, {} skipped.",
                    stats.reviewed, stats.applied, stats.discarded, stats.skipped
                );
            }
        }
        Commands::Apply {
            branch,
            force,
            discard,
            workspace,
        } => {
            let store = BranchStore::new(&workspace)?;
            let report = store.apply_branch(&branch, force)?;
            println!(
                "Applied '{}' (+{} added, ~{} modified, -{} deleted)",
                report.branch_name, report.added, report.modified, report.deleted
            );
            if discard {
                store.discard_branch(&branch)?;
                println!("Discarded branch '{branch}'.");
            }
        }
        Commands::Discard { branch, workspace } => {
            let store = BranchStore::new(&workspace)?;
            store.discard_branch(&branch)?;
            println!("Discarded branch '{branch}'.");
        }
        Commands::Checkpoint {
            branch,
            label,
            list,
            workspace,
        } => {
            let store = BranchStore::new(&workspace)?;
            if list || label.is_none() {
                let ckpts = store.list_checkpoints(&branch)?;
                if ckpts.is_empty() {
                    println!("No checkpoints saved for branch '{branch}'.");
                } else {
                    println!("{:<24} {:<6} PATH", "LABEL", "COW");
                    for c in ckpts {
                        println!(
                            "{:<24} {:<6} {}",
                            c.label,
                            c.used_native_cow,
                            c.checkpoint_path.display()
                        );
                    }
                }
            } else if let Some(lbl) = label {
                let ckpt = store.create_checkpoint(&branch, &lbl)?;
                println!(
                    "Saved checkpoint '{}' for branch '{}' (native CoW: {})",
                    ckpt.label, ckpt.branch_name, ckpt.used_native_cow
                );
            }
        }
        Commands::Rollback {
            branch,
            label,
            workspace,
        } => {
            let store = BranchStore::new(&workspace)?;
            let ckpt = store.rollback_to_checkpoint(&branch, &label)?;
            println!(
                "Rolled back branch '{}' to checkpoint '{}'.",
                ckpt.branch_name, ckpt.label
            );
        }
        Commands::Prune { all, workspace } => {
            let store = BranchStore::new(&workspace)?;
            let pruned_branches = store.prune_branches(all)?;
            let reg = VmRegistry::new(&workspace)?;
            let pruned_vms = reg.prune_stopped()?;
            println!(
                "Pruned {} CoW branch(es) and {} stopped VM record(s).",
                pruned_branches.len(),
                pruned_vms
            );
            for b in pruned_branches {
                println!("  discarded branch: {b}");
            }
        }
        Commands::Ps { workspace } => {
            let reg = VmRegistry::new(&workspace)?;
            let vms = reg.list()?;
            println!("=== Tracked VMs ({}) ===", vms.len());
            if vms.is_empty() {
                println!("  (none)");
            } else {
                println!(
                    "  {:<24} {:<10} {:<16} {:<6} BRANCH",
                    "VM ID", "STATE", "GUEST/ENGINE", "CID"
                );
                for v in vms {
                    println!(
                        "  {:<24} {:<10} {:<16} {:<6} {}",
                        v.instance.id,
                        format!("{:?}", v.instance.state),
                        format!(
                            "{:?}/{:?}",
                            v.instance.spec.guest_os, v.instance.spec.engine
                        ),
                        v.instance.vsock_cid,
                        v.branch_name.as_deref().unwrap_or("-")
                    );
                }
            }

            let store = BranchStore::new(&workspace)?;
            let branches = store.list_branches()?;
            println!("\n=== CoW Branches ({}) ===", branches.len());
            if branches.is_empty() {
                println!("  (none)");
            } else {
                println!("  {:<24} {:<6} {:<9} PATH", "BRANCH", "COW", "CHANGES");
                for b in branches {
                    let changes = store
                        .diff_branch(&b.branch_name)
                        .map(|d| d.len())
                        .unwrap_or(0);
                    println!(
                        "  {:<24} {:<6} {:<9} {}",
                        b.branch_name,
                        b.used_native_cow,
                        changes,
                        b.branch_path.display()
                    );
                }
            }
        }
        Commands::Vm { action } => match action {
            VmCommands::Boot {
                branch,
                microvm,
                workspace,
                hippofile,
            } => {
                let spec = if hippofile.exists() {
                    Hippofile::from_file(&hippofile)?
                } else {
                    Hippofile::synthesize_for_project(&workspace)
                };
                if let Some(ref bname) = branch {
                    let store = BranchStore::new(&workspace)?;
                    if store.load_branch(bname).is_err() {
                        store.create_branch(bname)?;
                    }
                }
                let reg = VmRegistry::new(&workspace)?;
                let vm = reg.boot(spec.clone(), branch.clone(), None)?;
                println!(
                    "Booted VM '{}' (cid={}, guest={:?}, engine={:?}, branch={})",
                    vm.instance.id,
                    vm.instance.vsock_cid,
                    vm.instance.spec.guest_os,
                    vm.instance.spec.engine,
                    vm.branch_name.as_deref().unwrap_or("-")
                );
                if microvm {
                    let ws_canon = fs::canonicalize(&workspace)?;
                    let Some(krun_path) = hippo_vmm_sys::probe_libkrun_library() else {
                        return Err(
                            "libkrun library not installed. Install with `brew install slp/krun/libkrun` on macOS or your Linux package manager (or set HIPPO_LIBKRUN_PATH)."
                                .into(),
                        );
                    };
                    let rootfs_dir = match inspect_rootfs(&spec, &ws_canon) {
                        RootfsStatus::Ready(p) => p,
                        RootfsStatus::ImageNotStaged { image, .. } => {
                            return Err(format!(
                                "rootfs image '{image}' is not staged yet. Run: hippo rootfs pull {image}"
                            )
                            .into());
                        }
                        RootfsStatus::MissingPath(p) => {
                            return Err(format!(
                                "configured rootfs_path does not exist: {}",
                                p.display()
                            )
                            .into());
                        }
                        RootfsStatus::NotConfigured => {
                            return Err(
                                "no [rootfs] section configured in Hippofile.toml (set image = \"alpine:3.21\" or rootfs_path = \"...\")"
                                    .into(),
                            );
                        }
                    };

                    let store = BranchStore::new(&ws_canon)?;
                    let bname = vm
                        .branch_name
                        .clone()
                        .unwrap_or_else(|| vm.instance.id.clone());
                    let wb = match store.load_branch(&bname) {
                        Ok(b) => b,
                        Err(_) => store.create_branch(&bname)?,
                    };
                    let runtime_dir = ws_canon
                        .join(".hippo-state")
                        .join("sandbox-runtime")
                        .join(&vm.instance.id);
                    fs::create_dir_all(&runtime_dir)?;

                    let broker = ZeroTrustBroker::from_system_vault(spec.clone());
                    let guestd_exec = spec
                        .rootfs
                        .as_ref()
                        .and_then(|r| r.guestd_path.as_deref())
                        .unwrap_or("/bin/sh");
                    let launch = build_libkrun_launch_spec(
                        &spec,
                        &rootfs_dir,
                        &wb.branch_path,
                        &runtime_dir,
                        &broker.guest_safe_env(),
                        guestd_exec,
                        &[],
                    )?;
                    let cfg_path = runtime_dir.join("libkrun.json");
                    fs::write(&cfg_path, serde_json::to_vec_pretty(&launch)?)?;
                    let current_exe = std::env::current_exe()?;
                    let child = std::process::Command::new(current_exe)
                        .arg("__libkrun-enter")
                        .arg("--config-json")
                        .arg(&cfg_path)
                        .spawn()?;
                    println!(
                        "Launched libkrun micro-VM child PID {} via {} (rootfs: {})",
                        child.id(),
                        krun_path,
                        rootfs_dir.display()
                    );
                }
            }
            VmCommands::Exec {
                vm_id,
                timeout,
                via_guestd,
                workspace,
                command,
            } => {
                let reg = VmRegistry::new(&workspace)?;
                let vm = reg
                    .get(&vm_id)?
                    .ok_or_else(|| format!("unknown VM '{vm_id}' (run `hippo ps` to list VMs)"))?;
                if vm.instance.state != VmState::Running {
                    return Err(format!(
                        "VM '{}' is not running (state: {:?})",
                        vm_id, vm.instance.state
                    )
                    .into());
                }

                let branch_name = vm
                    .branch_name
                    .clone()
                    .unwrap_or_else(|| vm.instance.id.clone());
                let store = BranchStore::new(&workspace)?;
                let wb = match store.load_branch(&branch_name) {
                    Ok(b) => b,
                    Err(_) => store.create_branch(&branch_name)?,
                };
                let state_dir = fs::canonicalize(&workspace)?.join(".hippo-state");
                let runtime_dir = state_dir.join("sandbox-runtime").join(&wb.branch_name);

                if via_guestd {
                    let mut bridge = LocalGuestBridge::start(&wb.branch_path, &runtime_dir)?;
                    let resp = bridge.call(&hippo_guestd::GuestRequest::Exec {
                        program: command[0].clone(),
                        args: command[1..].to_vec(),
                        cwd: None,
                        timeout_secs: timeout,
                    })?;
                    bridge.stop();
                    match resp {
                        hippo_guestd::GuestResponse::ExecResult {
                            exit_code,
                            stdout,
                            stderr,
                            timed_out,
                        } => {
                            print!("{stdout}");
                            eprint!("{stderr}");
                            let changes = store.diff_branch(&wb.branch_name)?;
                            eprintln!(
                                "\n[hippo][vm={}] Exit={} | TimedOut={} | Transport=hippo-guestd | Branch='{}' ({} file changes)",
                                vm_id, exit_code, timed_out, wb.branch_name, changes.len()
                            );
                            if exit_code != 0 {
                                std::process::exit(exit_code);
                            }
                        }
                        hippo_guestd::GuestResponse::Error { message } => {
                            return Err(format!("hippo-guestd error: {message}").into());
                        }
                        other => {
                            return Err(format!("unexpected guestd response: {other:?}").into());
                        }
                    }
                } else {
                    let spec = vm.instance.spec.clone();
                    let secret_rules = spec.secrets.clone();
                    let broker = ZeroTrustBroker::from_system_vault(spec);
                    let mut gateway = RunningGateway::start(
                        broker,
                        GatewayConfig {
                            vm_id: vm_id.clone(),
                            audit_jsonl_path: Some(state_dir.join("audit.jsonl")),
                            allow_loopback_http_upstream: false,
                        },
                    )?;
                    let mut guest_env = gateway.guest_safe_env();
                    for rule in &secret_rules {
                        guest_env.push((
                            format!("HIPPO_GATEWAY_{}", rule.env_var),
                            gateway.https_gateway_url(&rule.inject_host, ""),
                        ));
                    }
                    let cfg = SandboxExecConfig {
                        branch_dir: wb.branch_path.clone(),
                        runtime_dir,
                        proxy_port: gateway.listen_addr().port(),
                        guest_env,
                        timeout_secs: timeout,
                    };
                    let res = run_in_sandbox(&cfg, &command[0], &command[1..])?;
                    print!("{}", res.stdout);
                    eprint!("{}", res.stderr);
                    let audit = gateway.snapshot_audit_events();
                    gateway.stop();
                    let changes = store.diff_branch(&wb.branch_name)?;
                    eprintln!(
                        "\n[hippo][vm={}] Exit={} | TimedOut={} | Sandbox={} (kernel={}) | Branch='{}' ({} file changes) | ProxyEvents={}",
                        vm_id,
                        res.exit_code,
                        res.timed_out,
                        res.sandbox_backend,
                        res.kernel_enforced,
                        wb.branch_name,
                        changes.len(),
                        audit.len()
                    );
                    if res.exit_code != 0 {
                        std::process::exit(res.exit_code);
                    }
                }
            }
            VmCommands::Stop { vm_id, workspace } => {
                let reg = VmRegistry::new(&workspace)?;
                let stopped = reg.stop(&vm_id)?;
                println!("Stopped VM '{}'.", stopped.instance.id);
            }
            VmCommands::Prune { workspace } => {
                let reg = VmRegistry::new(&workspace)?;
                let count = reg.prune_stopped()?;
                println!("Pruned {count} stopped VM record(s).");
            }
        },
        Commands::Rootfs { action } => match action {
            RootfsCommands::Status {
                workspace,
                hippofile,
            } => {
                let ws_canon = fs::canonicalize(&workspace)?;
                let spec = if hippofile.exists() {
                    Hippofile::from_file(&hippofile)?
                } else {
                    Hippofile::synthesize_for_project(&ws_canon)
                };
                let caps = hippo_vmm_sys::probe_host_capabilities();
                println!(
                    "libkrun Library : {}",
                    caps.libkrun_library
                        .as_deref()
                        .unwrap_or("NOT INSTALLED (brew install slp/krun/libkrun)")
                );
                match inspect_rootfs(&spec, &ws_canon) {
                    RootfsStatus::Ready(p) => println!("Rootfs Status   : READY ({})", p.display()),
                    RootfsStatus::MissingPath(p) => {
                        println!("Rootfs Status   : MISSING PATH ({})", p.display())
                    }
                    RootfsStatus::ImageNotStaged {
                        image,
                        expected_dir,
                    } => {
                        println!("Rootfs Status   : NOT STAGED (image '{image}')");
                        println!("Expected Dir    : {}", expected_dir.display());
                        println!("Next Step       : hippo rootfs pull {image}");
                    }
                    RootfsStatus::NotConfigured => {
                        println!("Rootfs Status   : NOT CONFIGURED in Hippofile.toml ([rootfs])");
                    }
                }
            }
            RootfsCommands::Pull {
                image,
                name,
                workspace,
            } => {
                println!("Pulling OCI Linux image '{image}'...");
                let staged = pull_oci_image_to_rootfs(&image, &workspace, name.as_deref())?;
                println!(
                    "Staged rootfs '{}' at {} ({} layer(s), arch={})",
                    staged.name,
                    staged.path.display(),
                    staged.layers_extracted,
                    staged.arch
                );
            }
            RootfsCommands::Import {
                tarball,
                name,
                workspace,
            } => {
                let staged = stage_rootfs_from_tarball(&tarball, &workspace, &name)?;
                println!(
                    "Imported rootfs '{}' -> {} (source: {})",
                    staged.name,
                    staged.path.display(),
                    staged.source
                );
            }
            RootfsCommands::List { workspace } => {
                let list = list_staged_rootfs(&workspace)?;
                if list.is_empty() {
                    println!("No staged rootfs directories in .hippo-state/rootfs.");
                } else {
                    println!("{:<28} {:<8} {:<8} SOURCE", "NAME", "ARCH", "LAYERS");
                    for r in list {
                        println!(
                            "{:<28} {:<8} {:<8} {}",
                            r.name, r.arch, r.layers_extracted, r.source
                        );
                    }
                }
            }
            RootfsCommands::Remove { name, workspace } => {
                remove_staged_rootfs(&workspace, &name)?;
                println!("Removed staged rootfs '{name}'.");
            }
        },
        Commands::Run {
            branch,
            workspace,
            hippofile,
            timeout,
            command,
        } => {
            let spec = if hippofile.exists() {
                Hippofile::from_file(&hippofile)?
            } else {
                ensure_provider_policy(
                    Hippofile::synthesize_for_project(&workspace),
                    "openrouter.ai",
                    "OPENROUTER_API_KEY",
                    "hippo.openrouter.api_key",
                )
            };
            let secret_rules = spec.secrets.clone();
            let broker = ZeroTrustBroker::from_system_vault(spec);
            let guest_env = broker.guest_safe_env();

            let store = BranchStore::new(&workspace)?;
            let wb = match store.load_branch(&branch) {
                Ok(b) => b,
                Err(_) => store.create_branch(&branch)?,
            };

            let state_dir = fs::canonicalize(&workspace)?.join(".hippo-state");
            let mut gateway = RunningGateway::start(
                broker,
                GatewayConfig {
                    vm_id: format!("run-{}", wb.branch_name),
                    audit_jsonl_path: Some(state_dir.join("audit.jsonl")),
                    allow_loopback_http_upstream: false,
                },
            )?;

            let mut guest_env_with_urls = guest_env;
            for rule in &secret_rules {
                guest_env_with_urls.push((
                    format!("HIPPO_GATEWAY_{}", rule.env_var),
                    gateway.https_gateway_url(&rule.inject_host, ""),
                ));
            }
            guest_env_with_urls.push((
                "OPENROUTER_BASE_URL".into(),
                gateway.https_gateway_url("openrouter.ai", "/api/v1"),
            ));
            guest_env_with_urls.push((
                "OPENAI_BASE_URL".into(),
                gateway.https_gateway_url("openrouter.ai", "/api/v1"),
            ));

            let cfg = SandboxExecConfig {
                branch_dir: wb.branch_path.clone(),
                runtime_dir: state_dir.join("sandbox-runtime").join(&wb.branch_name),
                proxy_port: gateway.listen_addr().port(),
                guest_env: guest_env_with_urls,
                timeout_secs: timeout,
            };

            let res = run_in_sandbox(&cfg, &command[0], &command[1..])?;
            print!("{}", res.stdout);
            eprint!("{}", res.stderr);

            let audit = gateway.snapshot_audit_events();
            gateway.stop();

            let changes = store.diff_branch(&wb.branch_name)?;
            eprintln!(
                "\n[hippo] Exit={} | TimedOut={} | Sandbox={} (kernel={}) | Branch='{}' ({} file changes) | ProxyEvents={}",
                res.exit_code,
                res.timed_out,
                res.sandbox_backend,
                res.kernel_enforced,
                wb.branch_name,
                changes.len(),
                audit.len()
            );
            if res.exit_code != 0 {
                std::process::exit(res.exit_code);
            }
        }
        Commands::Agent {
            prompt,
            provider,
            model,
            branch,
            count,
            verify,
            api_host,
            api_path,
            key_env,
            keychain_service,
            max_steps,
            workspace,
            hippofile,
        } => {
            let defaults = provider.defaults();
            let opts = AgentRunOptions {
                workspace: workspace.clone(),
                hippofile,
                branch_name: branch.clone(),
                prompt,
                model: model.unwrap_or_else(|| defaults.model.to_string()),
                api_host: api_host.unwrap_or_else(|| defaults.api_host.to_string()),
                api_path: api_path.unwrap_or_else(|| defaults.api_path.to_string()),
                key_env: key_env.unwrap_or_else(|| defaults.key_env.to_string()),
                keychain_service: keychain_service
                    .unwrap_or_else(|| defaults.keychain_service.to_string()),
                requires_api_key: defaults.requires_api_key,
                local_http_upstream: defaults.local_http_upstream,
                max_steps,
                verify_command: verify,
                loopback_test_authority: None,
            };

            if count <= 1 {
                let summary = run_coding_agent(&opts)?;
                println!("\n=== Agent Response ===\n{}", summary.final_answer);
                if let Some(passed) = summary.verify_passed {
                    let status = if passed { "PASS" } else { "FAIL" };
                    println!(
                        "\n=== Verification: {status} (exit {:?}) ===",
                        summary.verify_exit_code
                    );
                    if let Some(ref out) = summary.verify_output {
                        if !out.trim().is_empty() {
                            println!("{}", out.trim());
                        }
                    }
                }

                let store = BranchStore::new(&workspace)?;
                let changes = store.diff_branch(&summary.branch_name)?;
                println!(
                    "\n=== CoW Branch '{}' Diff ({} files, {} proxy calls, {} steps, {} tokens [in={} out={}], {}ms) ===",
                    summary.branch_name,
                    changes.len(),
                    summary.proxy_requests,
                    summary.steps_taken,
                    summary.total_tokens,
                    summary.prompt_tokens,
                    summary.completion_tokens,
                    summary.elapsed_ms
                );
                if changes.is_empty() {
                    println!("  (no workspace files modified)");
                } else {
                    for c in changes {
                        println!("  {:?}\t{}", c.kind, c.relative_path);
                    }
                    println!(
                        "\nHost workspace is untouched. Run `hippo diff {} --patch` to inspect, `hippo apply {}` to merge, or `hippo discard {}` to drop.",
                        summary.branch_name, summary.branch_name, summary.branch_name
                    );
                }
            } else {
                let results = run_parallel_coding_agents(&opts, count)?;
                println!(
                    "\n=== Parallel Agent Race Results ({} branches) ===",
                    results.len()
                );
                println!(
                    "{:<22} {:<8} {:<6} {:<8} {:<7} {:<8} TIME",
                    "BRANCH", "STATUS", "STEPS", "CHANGES", "PROXY", "TOKENS"
                );
                for r in &results {
                    let status = if r.error.is_some() {
                        "ERROR"
                    } else if r.verify_passed == Some(true) {
                        "PASS"
                    } else if r.verify_passed == Some(false) {
                        "FAIL"
                    } else {
                        "DONE"
                    };
                    println!(
                        "{:<22} {:<8} {:<6} {:<8} {:<7} {:<8} {}ms",
                        r.branch_name,
                        status,
                        r.steps_taken,
                        r.changed_files,
                        r.proxy_requests,
                        r.total_tokens,
                        r.elapsed_ms
                    );
                    if let Some(ref err) = r.error {
                        eprintln!("  [{}] error: {err}", r.branch_name);
                    }
                }
                if let Some(top) = results.first() {
                    println!(
                        "\nTop ranked branch: '{}'. Inspect with `hippo diff {} --patch` or merge with `hippo apply {}`.",
                        top.branch_name, top.branch_name, top.branch_name
                    );
                }
            }
        }
        Commands::Audit {
            workspace,
            tail,
            blocked_only,
            json,
        } => {
            let audit_file = workspace.join(".hippo-state").join("audit.jsonl");
            let mut events = read_audit_jsonl(&audit_file)?;
            if blocked_only {
                events.retain(|e| !e.allowed);
            }
            if let Some(n) = tail {
                if events.len() > n {
                    events = events.split_off(events.len() - n);
                }
            }
            if events.is_empty() {
                println!("No matching proxy audit events recorded.");
            } else if json {
                for ev in events {
                    println!("{}", serde_json::to_string(&ev)?);
                }
            } else {
                println!(
                    "{:<7} {:<20} {:<28} {:<18} REASON",
                    "STATUS", "VM", "HOST", "SECRET"
                );
                for ev in events {
                    let status = if ev.allowed { "ALLOW" } else { "BLOCK" };
                    println!(
                        "{:<7} {:<20} {:<28} {:<18} {}",
                        status,
                        ev.vm_id,
                        ev.target_host,
                        ev.secret_injected.as_deref().unwrap_or("-"),
                        ev.reason
                    );
                }
            }
        }
        Commands::Secret { action } => match action {
            SecretCommands::Set { service } => {
                #[cfg(target_os = "macos")]
                {
                    use std::io::{self, BufRead};
                    eprint!(
                        "Paste secret for macOS Keychain service '{service}' (followed by Enter): "
                    );
                    let mut line = String::new();
                    io::stdin().lock().read_line(&mut line)?;
                    let trimmed = line.trim();
                    if trimmed.is_empty() {
                        return Err("secret cannot be empty".into());
                    }
                    hippo_proxy::store_macos_keychain_secret(&service, trimmed)?;
                    println!("Saved secret in macOS Keychain under service '{service}'.");
                }
                #[cfg(not(target_os = "macos"))]
                {
                    let _ = service;
                    return Err(
                        "Keychain storage helper is macOS-specific; set HIPPO_HOST_SECRET_<ENV_VAR> on Linux/Windows."
                            .into(),
                    );
                }
            }
            SecretCommands::Status {
                workspace,
                hippofile,
            } => {
                let spec = if hippofile.exists() {
                    Hippofile::from_file(&hippofile)?
                } else {
                    Hippofile::synthesize_for_project(&workspace)
                };
                let broker = ZeroTrustBroker::from_system_vault(spec.clone());
                if spec.secrets.is_empty() {
                    println!("No [[secrets]] rules configured in manifest.");
                } else {
                    println!(
                        "{:<24} {:<8} {:<28} KEYCHAIN_SERVICE",
                        "ENV_VAR", "STATUS", "INJECT_HOST"
                    );
                    for s in &spec.secrets {
                        let status = if broker.has_secret_for(&s.env_var) {
                            "READY"
                        } else {
                            "MISSING"
                        };
                        println!(
                            "{:<24} {:<8} {:<28} {}",
                            s.env_var, status, s.inject_host, s.keychain_service
                        );
                    }
                }
            }
            SecretCommands::Delete { service } => {
                #[cfg(target_os = "macos")]
                {
                    hippo_proxy::delete_macos_keychain_secret(&service)?;
                    println!("Deleted secret for service '{service}' from macOS Keychain.");
                }
                #[cfg(not(target_os = "macos"))]
                {
                    let _ = service;
                    return Err(
                        "Keychain delete helper is macOS-specific; unset HIPPO_HOST_SECRET_<ENV_VAR> on Linux/Windows."
                            .into(),
                    );
                }
            }
        },
        Commands::Proxy { action } => match action {
            ProxyCommands::Start {
                port,
                workspace,
                hippofile,
            } => {
                let spec = if hippofile.exists() {
                    Hippofile::from_file(&hippofile)?
                } else {
                    Hippofile::synthesize_for_project(&workspace)
                };
                let secret_rules = spec.secrets.clone();
                let allow_domains = spec.network.allow_domains.clone();
                let broker = ZeroTrustBroker::from_system_vault(spec);
                let state_dir = fs::canonicalize(&workspace)?.join(".hippo-state");
                let audit_path = state_dir.join("audit.jsonl");

                let bind_addr = format!("127.0.0.1:{port}");
                let gateway = RunningGateway::start_on_addr(
                    &bind_addr,
                    broker,
                    GatewayConfig {
                        vm_id: "standalone-proxy".into(),
                        audit_jsonl_path: Some(audit_path.clone()),
                        allow_loopback_http_upstream: false,
                    },
                )?;

                let url = gateway.base_url();
                println!("Hippo Zero-Trust Proxy listening on {url}");
                println!("Audit log     : {}", audit_path.display());
                println!("Allow domains : {}", allow_domains.join(", "));
                println!("\nExport in any sandbox or shell:");
                println!("  export HTTP_PROXY={url}");
                println!("  export HTTPS_PROXY={url}");
                println!("  export NO_PROXY=127.0.0.1,localhost");
                for rule in &secret_rules {
                    println!("  export {}={}", rule.env_var, rule.placeholder);
                    println!(
                        "  export HIPPO_GATEWAY_{}={}",
                        rule.env_var,
                        gateway.https_gateway_url(&rule.inject_host, "")
                    );
                }
                println!("\nPress Ctrl+C to stop.");
                loop {
                    std::thread::sleep(std::time::Duration::from_secs(60));
                }
            }
        },
        Commands::Mcp { action } => match action {
            McpCommands::Serve {
                workspace,
                hippofile,
                unix,
            } => {
                let spec = if hippofile.exists() {
                    Hippofile::from_file(&hippofile)?
                } else {
                    Hippofile::synthesize_for_project(&workspace)
                };
                let mut server = McpServer::new(&workspace, spec);
                if let Some(sock_path) = unix {
                    #[cfg(unix)]
                    {
                        eprintln!(
                            "[hippo-mcp] listening on unix://{} (workspace: {})",
                            sock_path.display(),
                            workspace.display()
                        );
                        server.serve_unix(&sock_path)?;
                    }
                    #[cfg(not(unix))]
                    {
                        let _ = sock_path;
                        return Err("MCP --unix socket mode is supported on macOS and Linux; omit --unix for stdio mode on Windows.".into());
                    }
                } else {
                    server.serve_stdio()?;
                }
            }
            McpCommands::Tools => {
                let tools = hippo_mcp::builtin_mcp_tools();
                println!("{}", serde_json::to_string_pretty(&tools)?);
            }
            McpCommands::Config {
                client,
                workspace,
                hippofile,
                unix,
            } => {
                let ws_canon = fs::canonicalize(&workspace)?;
                let hf_canon = hippofile.map(|p| fs::canonicalize(&p).unwrap_or(p));
                let cfg = render_mcp_client_config(
                    client,
                    &ws_canon,
                    hf_canon.as_deref(),
                    unix.as_deref(),
                );
                println!("{}", serde_json::to_string_pretty(&cfg)?);
            }
        },
        Commands::Completions { shell } => {
            let cmd = Cli::command();
            print!("{}", generate_completions(shell, &cmd));
        }
        Commands::InternalLibkrunEnter { config_json } => {
            let raw = fs::read_to_string(&config_json)?;
            let launch: LibkrunLaunchSpec = serde_json::from_str(&raw)?;
            enter_libkrun_microvm(launch)?;
        }
    }
    Ok(())
}
