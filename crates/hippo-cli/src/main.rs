use clap::{Parser, Subcommand};
use hippo_core::Hippofile;
use hippo_mcp::McpServer;
use hippo_proxy::ZeroTrustBroker;
use hippo_snap::BranchStore;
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
    /// Show Git-style filesystem diff for a tracked CoW branch (or between two explicit paths)
    Diff {
        /// Tracked branch name in .hippo-state (or origin directory if --raw-branch is passed)
        branch: String,
        #[arg(short, long, default_value = ".")]
        workspace: PathBuf,
    },
    /// Atomically apply changes from a CoW branch back to the host workspace with 3-way conflict checks
    Apply {
        branch: String,
        /// Overwrite even if host files changed since the fork baseline
        #[arg(short, long)]
        force: bool,
        #[arg(short, long, default_value = ".")]
        workspace: PathBuf,
    },
    /// Discard and clean up a Copy-on-Write branch worktree
    Discard {
        branch: String,
        #[arg(short, long, default_value = ".")]
        workspace: PathBuf,
    },
    /// Model Context Protocol (MCP) server & tool schema commands
    Mcp {
        #[command(subcommand)]
        action: McpCommands,
    },
}

#[derive(Subcommand)]
enum McpCommands {
    /// Start the live JSON-RPC 2.0 MCP server over stdio for MCP-compatible AI agents
    Serve {
        #[arg(short, long, default_value = ".")]
        workspace: PathBuf,
        #[arg(long, default_value = "Hippofile.toml")]
        hippofile: PathBuf,
    },
    /// Print built-in MCP tool schemas as JSON
    Tools,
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
                println!("  guest-env: {env_k}={placeholder} (real secret isolated on host)");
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
        Commands::Diff { branch, workspace } => {
            let store = BranchStore::new(&workspace)?;
            let changes = store.diff_branch(&branch)?;
            if changes.is_empty() {
                println!("No filesystem changes in branch '{branch}'.");
            } else {
                for c in changes {
                    println!("{:?}\t{}", c.kind, c.relative_path);
                }
            }
        }
        Commands::Apply {
            branch,
            force,
            workspace,
        } => {
            let store = BranchStore::new(&workspace)?;
            let report = store.apply_branch(&branch, force)?;
            println!(
                "Applied '{}' (+{} added, ~{} modified, -{} deleted)",
                report.branch_name, report.added, report.modified, report.deleted
            );
        }
        Commands::Discard { branch, workspace } => {
            let store = BranchStore::new(&workspace)?;
            store.discard_branch(&branch)?;
            println!("Discarded branch '{branch}'.");
        }
        Commands::Mcp { action } => match action {
            McpCommands::Serve {
                workspace,
                hippofile,
            } => {
                let spec = if hippofile.exists() {
                    Hippofile::from_file(&hippofile)?
                } else {
                    Hippofile::synthesize_for_project(&workspace)
                };
                let mut server = McpServer::new(&workspace, spec);
                server.serve_stdio()?;
            }
            McpCommands::Tools => {
                let tools = hippo_mcp::builtin_mcp_tools();
                println!("{}", serde_json::to_string_pretty(&tools)?);
            }
        },
    }
    Ok(())
}
