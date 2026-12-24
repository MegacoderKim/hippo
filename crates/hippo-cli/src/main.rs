use clap::{Parser, Subcommand};
use hippo_core::Hippofile;
use hippo_vmm::{LocalScheduler, VmBackend};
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
    /// Probe host hypervisor backend and Copy-on-Write filesystem readiness
    Doctor,
    /// Validate a Hippofile.toml specification and zero-trust secret policies
    Validate {
        #[arg(default_value = "Hippofile.toml")]
        path: PathBuf,
    },
    /// Create a fast Copy-on-Write workspace fork (APFS clonefile on macOS)
    Fork {
        /// Source workspace directory
        #[arg(default_value = ".")]
        source: PathBuf,
        /// Destination directory for the isolated branch
        dest: PathBuf,
        /// Logical branch label
        #[arg(short, long, default_value = "agent-branch-1")]
        name: String,
    },
    /// Show Git-style filesystem diff between an original workspace and a forked branch
    Diff { origin: PathBuf, branch: PathBuf },
    /// Print built-in MCP server tool schemas exposed to AI coding & computer-use agents
    McpTools,
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    match cli.command {
        Commands::Doctor => {
            let sched = LocalScheduler::new();
            println!("Hippo Runtime v{}", env!("CARGO_PKG_VERSION"));
            println!("Host VMM Backend : {}", sched.backend_name());
            println!("macOS Guest Cap  : 2 concurrent (Apple Virtualization.framework SLA)");
            println!("Linux Micro-VMs  : Unlimited parallel branches (libkrun / KVM)");
        }
        Commands::Validate { path } => {
            let spec = Hippofile::from_file(&path)?;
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
        }
        Commands::Fork { source, dest, name } => {
            let branch = hippo_snap::fork_workspace(&source, &dest, &name)?;
            println!(
                "Forked '{}' -> {} (native APFS CoW: {})",
                branch.branch_name,
                branch.branch_path.display(),
                branch.used_native_cow
            );
        }
        Commands::Diff { origin, branch } => {
            let changes = hippo_snap::diff_workspace(&origin, &branch)?;
            if changes.is_empty() {
                println!("No filesystem changes.");
            } else {
                for c in changes {
                    println!("{:?}\t{}", c.kind, c.relative_path);
                }
            }
        }
        Commands::McpTools => {
            let tools = hippo_mcp::builtin_mcp_tools();
            println!("{}", serde_json::to_string_pretty(&tools)?);
        }
    }
    Ok(())
}
