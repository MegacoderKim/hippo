mod agent;

use agent::{
    ensure_provider_policy, run_coding_agent, run_parallel_coding_agents, AgentRunOptions,
};
use clap::{Parser, Subcommand};
use hippo_core::Hippofile;
use hippo_mcp::McpServer;
use hippo_proxy::gateway::{GatewayConfig, RunningGateway};
use hippo_proxy::ZeroTrustBroker;
use hippo_snap::BranchStore;
use hippo_vmm::sandbox::{run_in_sandbox, SandboxExecConfig};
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
        /// Model identifier on the OpenAI/OpenRouter-compatible provider
        #[arg(short, long, default_value = "openrouter/auto")]
        model: String,
        /// CoW branch name to create or reuse (or prefix when --count > 1)
        #[arg(short, long, default_value = "agent-task")]
        branch: String,
        /// Number of parallel isolated CoW agent attempts to race (1..=16)
        #[arg(short = 'n', long, default_value_t = 1)]
        count: usize,
        /// Optional verification command (e.g. 'cargo test') run inside each branch after completion
        #[arg(long)]
        verify: Option<String>,
        /// Upstream HTTPS API hostname
        #[arg(long, default_value = "openrouter.ai")]
        api_host: String,
        /// Upstream chat-completions path
        #[arg(long, default_value = "/api/v1/chat/completions")]
        api_path: String,
        /// Host secret environment variable name (scrubbed to dummy placeholder inside sandbox)
        #[arg(long, default_value = "OPENROUTER_API_KEY")]
        key_env: String,
        /// Host system keychain service name
        #[arg(long, default_value = "hippo.openrouter.api_key")]
        keychain_service: String,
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
    },
    /// Manage host system keychain secrets used by hippo-proxy (never exposed to guests)
    Secret {
        #[command(subcommand)]
        action: SecretCommands,
    },
    /// Model Context Protocol (MCP) server & tool schema commands
    Mcp {
        #[command(subcommand)]
        action: McpCommands,
    },
}

#[derive(Subcommand)]
enum SecretCommands {
    /// Store a secret in the macOS login Keychain reading from stdin (avoids shell history leakage)
    Set {
        /// Keychain service identifier (e.g. 'hippo.openrouter.api_key')
        service: String,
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
            let opts = AgentRunOptions {
                workspace: workspace.clone(),
                hippofile,
                branch_name: branch.clone(),
                prompt,
                model,
                api_host,
                api_path,
                key_env,
                keychain_service,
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
                    "\n=== CoW Branch '{}' Diff ({} files, {} proxy calls, {} steps) ===",
                    summary.branch_name,
                    changes.len(),
                    summary.proxy_requests,
                    summary.steps_taken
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
                    "{:<22} {:<8} {:<6} {:<8} {:<7}",
                    "BRANCH", "STATUS", "STEPS", "CHANGES", "PROXY"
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
                        "{:<22} {:<8} {:<6} {:<8} {:<7}",
                        r.branch_name, status, r.steps_taken, r.changed_files, r.proxy_requests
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
        Commands::Audit { workspace } => {
            let audit_file = workspace.join(".hippo-state").join("audit.jsonl");
            if !audit_file.exists() {
                println!("No proxy audit events recorded yet.");
            } else {
                let raw = fs::read_to_string(audit_file)?;
                for line in raw.lines() {
                    println!("{line}");
                }
            }
        }
        Commands::Secret { action } => {
            match action {
                SecretCommands::Set { service } => {
                    #[cfg(target_os = "macos")]
                    {
                        use std::io::{self, BufRead};
                        eprint!("Paste secret for macOS Keychain service '{service}' (followed by Enter): ");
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
            }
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
