use clap::ValueEnum;
use hippo_core::{Hippofile, SecretRule};
use hippo_proxy::gateway::{GatewayConfig, RunningGateway};
use hippo_proxy::ZeroTrustBroker;
use hippo_snap::BranchStore;
use hippo_vmm::sandbox::{run_in_sandbox, SandboxExecConfig};
use serde_json::{json, Value};
use std::fs;
use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ProviderPreset {
    Openrouter,
    Openai,
    Gemini,
    Ollama,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProviderDefaults {
    pub model: &'static str,
    pub api_host: &'static str,
    pub api_path: &'static str,
    pub key_env: &'static str,
    pub keychain_service: &'static str,
    pub requires_api_key: bool,
    pub local_http_upstream: bool,
}

impl ProviderPreset {
    pub fn defaults(self) -> ProviderDefaults {
        match self {
            ProviderPreset::Openrouter => ProviderDefaults {
                model: "openrouter/auto",
                api_host: "openrouter.ai",
                api_path: "/api/v1/chat/completions",
                key_env: "OPENROUTER_API_KEY",
                keychain_service: "hippo.openrouter.api_key",
                requires_api_key: true,
                local_http_upstream: false,
            },
            ProviderPreset::Openai => ProviderDefaults {
                model: "gpt-4o-mini",
                api_host: "api.openai.com",
                api_path: "/v1/chat/completions",
                key_env: "OPENAI_API_KEY",
                keychain_service: "hippo.openai.api_key",
                requires_api_key: true,
                local_http_upstream: false,
            },
            ProviderPreset::Gemini => ProviderDefaults {
                model: "gemini-2.5-flash",
                api_host: "generativelanguage.googleapis.com",
                api_path: "/v1beta/openai/chat/completions",
                key_env: "GEMINI_API_KEY",
                keychain_service: "hippo.gemini.api_key",
                requires_api_key: true,
                local_http_upstream: false,
            },
            ProviderPreset::Ollama => ProviderDefaults {
                model: "qwen2.5-coder:7b",
                api_host: "127.0.0.1:11434",
                api_path: "/v1/chat/completions",
                key_env: "OLLAMA_API_KEY",
                keychain_service: "hippo.ollama.api_key",
                requires_api_key: false,
                local_http_upstream: true,
            },
        }
    }
}

#[derive(Clone)]
pub struct AgentRunOptions {
    pub workspace: PathBuf,
    pub hippofile: PathBuf,
    pub branch_name: String,
    pub prompt: String,
    pub model: String,
    pub api_host: String,
    pub api_path: String,
    pub key_env: String,
    pub keychain_service: String,
    /// When false (e.g., local Ollama), allows running without a host vault secret.
    pub requires_api_key: bool,
    /// When true (e.g., local Ollama at 127.0.0.1:11434), forwards via `/http/<api_host>` instead of HTTPS.
    pub local_http_upstream: bool,
    pub max_steps: usize,
    /// Optional shell verification command (e.g. `cargo test`) run inside the branch after completion.
    pub verify_command: Option<String>,
    /// Used strictly by local unit tests to hit a loopback mock chat-completions server.
    pub loopback_test_authority: Option<String>,
}

#[derive(Debug, Clone)]
pub struct AgentRunSummary {
    pub branch_name: String,
    pub final_answer: String,
    pub steps_taken: usize,
    pub proxy_requests: usize,
    pub changed_files: usize,
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
    pub total_tokens: u64,
    pub elapsed_ms: u128,
    pub verify_passed: Option<bool>,
    pub verify_exit_code: Option<i32>,
    pub verify_output: Option<String>,
    pub error: Option<String>,
}

/// Ensures `spec` allowlists `api_host` and defines a zero-trust placeholder rule for `key_env`
/// so users can run `hippo agent` against OpenRouter (`openrouter.ai`) out of the box even before
/// hand-editing `Hippofile.toml`.
pub fn ensure_provider_policy(
    mut spec: Hippofile,
    api_host: &str,
    key_env: &str,
    keychain_service: &str,
) -> Hippofile {
    let host_only = api_host.split(':').next().unwrap_or(api_host);
    if !spec
        .network
        .allow_domains
        .iter()
        .any(|d| d.eq_ignore_ascii_case(host_only))
    {
        spec.network.allow_domains.push(host_only.to_string());
    }
    if !spec
        .secrets
        .iter()
        .any(|s| s.env_var == key_env && s.inject_host.eq_ignore_ascii_case(host_only))
    {
        spec.secrets.push(SecretRule {
            env_var: key_env.to_string(),
            placeholder: format!("hippo_placeholder_{}_0001", key_env.to_ascii_lowercase()),
            inject_host: host_only.to_string(),
            header_name: "Authorization".to_string(),
            header_prefix: Some("Bearer ".to_string()),
            keychain_service: keychain_service.to_string(),
        });
    }
    spec
}

pub fn run_coding_agent(
    opts: &AgentRunOptions,
) -> Result<AgentRunSummary, Box<dyn std::error::Error>> {
    let base_spec = if opts.hippofile.exists() {
        Hippofile::from_file(&opts.hippofile)?
    } else {
        Hippofile::synthesize_for_project(&opts.workspace)
    };
    let spec = ensure_provider_policy(
        base_spec,
        &opts.api_host,
        &opts.key_env,
        &opts.keychain_service,
    );

    let broker = ZeroTrustBroker::from_system_vault(spec.clone());
    if opts.requires_api_key && !broker.has_secret_for(&opts.key_env) {
        return Err(format!(
            "No host secret found for '{}'.\n\
             Store it safely in your macOS Keychain (never enters guest RAM):\n\
               hippo secret set {}\n\
             Or pass it on the host command line for a one-off run:\n\
               {}=<your-key> hippo agent \"{}\"",
            opts.key_env, opts.keychain_service, opts.key_env, opts.prompt
        )
        .into());
    }

    let placeholder = broker
        .guest_safe_env()
        .into_iter()
        .find(|(k, _)| k == &opts.key_env)
        .map(|(_, v)| v)
        .unwrap_or_else(|| "hippo_placeholder_local_0001".to_string());
    let guest_env = broker.guest_safe_env();

    let store = BranchStore::new(&opts.workspace)?;
    let branch = match store.load_branch(&opts.branch_name) {
        Ok(existing) => existing,
        Err(_) => store.create_branch(&opts.branch_name)?,
    };

    let state_dir = fs::canonicalize(&opts.workspace)?.join(".hippo-state");
    let audit_path = state_dir.join("audit.jsonl");
    let runtime_dir = state_dir.join("sandbox-runtime").join(&branch.branch_name);

    let mut gateway = RunningGateway::start(
        broker,
        GatewayConfig {
            vm_id: format!("agent-{}", branch.branch_name),
            audit_jsonl_path: Some(audit_path),
            allow_loopback_http_upstream: opts.loopback_test_authority.is_some()
                || opts.local_http_upstream,
        },
    )?;

    println!(
        "[hippo] Branch '{}' ready at {} (native CoW: {})",
        branch.branch_name,
        branch.branch_path.display(),
        branch.used_native_cow
    );
    println!(
        "[hippo] Zero-Trust Proxy listening on {} -> https://{} (sandbox uses placeholder '{}')",
        gateway.base_url(),
        opts.api_host,
        placeholder
    );

    let sandbox_cfg = SandboxExecConfig {
        branch_dir: branch.branch_path.clone(),
        runtime_dir,
        proxy_port: gateway.listen_addr().port(),
        guest_env,
        timeout_secs: Some(60),
    };

    let tools = agent_tool_definitions();
    let mut messages = vec![
        json!({
            "role": "system",
            "content": "You are an autonomous coding & systems agent executing inside an isolated Hippo Copy-on-Write sandbox branch. \
                        Host files outside your workspace and direct internet access are blocked by the OS kernel. \
                        Use the provided tools (list_files, search_files, read_file, edit_file, write_file, run_sandboxed_command) to inspect, search, edit, build, and verify your work cleanly, then give a concise summary."
        }),
        json!({
            "role": "user",
            "content": opts.prompt
        }),
    ];

    let run_started = Instant::now();
    let mut final_answer = String::new();
    let mut steps_taken = 0;
    let mut prompt_tokens = 0u64;
    let mut completion_tokens = 0u64;
    let mut total_tokens = 0u64;

    for step in 1..=opts.max_steps {
        steps_taken = step;
        let step_started = Instant::now();
        let payload = json!({
            "model": opts.model,
            "messages": messages,
            "tools": tools,
            "tool_choice": "auto"
        });

        let gateway_route = if let Some(ref loop_auth) = opts.loopback_test_authority {
            format!("/http/{loop_auth}{}", opts.api_path)
        } else if opts.local_http_upstream {
            format!("/http/{}{}", opts.api_host, opts.api_path)
        } else {
            format!("/https/{}{}", opts.api_host, opts.api_path)
        };

        let resp_json = post_json_via_gateway(
            gateway.listen_addr(),
            &gateway_route,
            &placeholder,
            &payload,
            opts.loopback_test_authority.is_some(),
        )?;

        if let Some(usage) = resp_json.get("usage") {
            let p = usage
                .get("prompt_tokens")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let c = usage
                .get("completion_tokens")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let t = usage
                .get("total_tokens")
                .and_then(Value::as_u64)
                .unwrap_or(p + c);
            prompt_tokens += p;
            completion_tokens += c;
            total_tokens += t;
        }

        if let Some(err_obj) = resp_json.get("error") {
            return Err(format!("Upstream model API error: {err_obj}").into());
        }

        let msg = resp_json
            .get("choices")
            .and_then(|c| c.get(0))
            .and_then(|c| c.get("message"))
            .cloned()
            .ok_or_else(|| format!("Unexpected chat-completions response: {resp_json}"))?;

        messages.push(msg.clone());

        let tool_calls = msg
            .get("tool_calls")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();

        if tool_calls.is_empty() {
            final_answer = msg
                .get("content")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            println!(
                "[hippo][{}][step {step}] completed in {}ms (tokens={total_tokens})",
                branch.branch_name,
                step_started.elapsed().as_millis()
            );
            break;
        }

        for tc in tool_calls {
            let call_id = tc
                .get("id")
                .and_then(Value::as_str)
                .unwrap_or("call_0")
                .to_string();
            let fn_name = tc
                .get("function")
                .and_then(|f| f.get("name"))
                .and_then(Value::as_str)
                .unwrap_or("");
            let raw_args = tc
                .get("function")
                .and_then(|f| f.get("arguments"))
                .and_then(Value::as_str)
                .unwrap_or("{}");
            let parsed_args: Value = serde_json::from_str(raw_args).unwrap_or_else(|_| json!({}));

            println!(
                "[hippo][{}][step {step}] ({}ms) tool -> {fn_name}({raw_args})",
                branch.branch_name,
                step_started.elapsed().as_millis()
            );
            let tool_output = execute_sandboxed_tool(fn_name, &parsed_args, &sandbox_cfg);

            messages.push(json!({
                "role": "tool",
                "tool_call_id": call_id,
                "content": tool_output
            }));
        }
    }

    let (verify_passed, verify_exit_code, verify_output) =
        if let Some(ref verify_cmd) = opts.verify_command {
            let (prog, prog_args) = if cfg!(target_os = "windows") {
                ("cmd.exe", vec!["/C".to_string(), verify_cmd.clone()])
            } else {
                ("/bin/sh", vec!["-c".to_string(), verify_cmd.clone()])
            };
            match run_in_sandbox(&sandbox_cfg, prog, &prog_args) {
                Ok(res) => {
                    let combined = format!("{}{}", res.stdout, res.stderr);
                    (
                        Some(res.exit_code == 0 && !res.timed_out),
                        Some(res.exit_code),
                        Some(truncate_str(&combined, 4_000)),
                    )
                }
                Err(e) => (
                    Some(false),
                    Some(-1),
                    Some(format!("verification error: {e}")),
                ),
            }
        } else {
            (None, None, None)
        };

    let changed_files = store
        .diff_branch(&branch.branch_name)
        .map(|d| d.len())
        .unwrap_or(0);
    let proxy_requests = gateway.snapshot_audit_events().len();
    gateway.stop();

    Ok(AgentRunSummary {
        branch_name: branch.branch_name,
        final_answer,
        steps_taken,
        proxy_requests,
        changed_files,
        prompt_tokens,
        completion_tokens,
        total_tokens,
        elapsed_ms: run_started.elapsed().as_millis(),
        verify_passed,
        verify_exit_code,
        verify_output,
        error: None,
    })
}

/// Runs `count` isolated sandboxed coding agents concurrently across parallel Copy-on-Write
/// branches (`<branch>-1` .. `<branch>-<count>`), optionally running `verify_command` in each
/// branch and returning results ranked with verified passing branches first.
pub fn run_parallel_coding_agents(
    opts: &AgentRunOptions,
    count: usize,
) -> Result<Vec<AgentRunSummary>, Box<dyn std::error::Error>> {
    if count == 0 || count > 16 {
        return Err(format!("parallel agent count must be in 1..=16 (got {count})").into());
    }
    if count == 1 {
        return Ok(vec![run_coding_agent(opts)?]);
    }

    // Pre-create CoW branches sequentially on the parent thread before fanning out.
    let store = BranchStore::new(&opts.workspace)?;
    let mut branch_names = Vec::with_capacity(count);
    for i in 1..=count {
        let name = format!("{}-{i}", opts.branch_name);
        if store.load_branch(&name).is_err() {
            store.create_branch(&name)?;
        }
        branch_names.push(name);
    }

    let mut handles = Vec::with_capacity(count);
    for name in branch_names {
        let mut branch_opts = opts.clone();
        branch_opts.branch_name = name.clone();
        handles.push(std::thread::spawn(move || {
            match run_coding_agent(&branch_opts) {
                Ok(summary) => summary,
                Err(err) => AgentRunSummary {
                    branch_name: name,
                    final_answer: String::new(),
                    steps_taken: 0,
                    proxy_requests: 0,
                    changed_files: 0,
                    prompt_tokens: 0,
                    completion_tokens: 0,
                    total_tokens: 0,
                    elapsed_ms: 0,
                    verify_passed: branch_opts.verify_command.as_ref().map(|_| false),
                    verify_exit_code: None,
                    verify_output: None,
                    error: Some(err.to_string()),
                },
            }
        }));
    }

    let mut results = Vec::with_capacity(count);
    for h in handles {
        match h.join() {
            Ok(summary) => results.push(summary),
            Err(_) => {
                return Err("parallel agent worker thread panicked".into());
            }
        }
    }

    // Rank: verified PASS first, then non-error runs, then fewer steps, then branch name.
    results.sort_by(|a, b| {
        let rank = |s: &AgentRunSummary| -> u8 {
            if s.error.is_some() {
                3
            } else if s.verify_passed == Some(true) {
                0
            } else if s.verify_passed.is_none() {
                1
            } else {
                2
            }
        };
        rank(a)
            .cmp(&rank(b))
            .then_with(|| a.steps_taken.cmp(&b.steps_taken))
            .then_with(|| a.branch_name.cmp(&b.branch_name))
    });

    Ok(results)
}

fn execute_sandboxed_tool(name: &str, args: &Value, cfg: &SandboxExecConfig) -> String {
    match name {
        "list_files" => {
            let rel = args.get("path").and_then(Value::as_str).unwrap_or(".");
            match resolve_confined_path(&cfg.branch_dir, rel) {
                Ok(dir) => match fs::read_dir(&dir) {
                    Ok(entries) => {
                        let mut names: Vec<String> = entries
                            .flatten()
                            .filter_map(|e| {
                                let n = e.file_name().to_string_lossy().to_string();
                                if n == ".git" || n == "target" || n == ".hippo-state" {
                                    return None;
                                }
                                let suffix = if e.path().is_dir() { "/" } else { "" };
                                Some(format!("{n}{suffix}"))
                            })
                            .collect();
                        names.sort();
                        names.join("\n")
                    }
                    Err(e) => format!("error reading directory: {e}"),
                },
                Err(e) => e,
            }
        }
        "read_file" => {
            let Some(rel) = args.get("path").and_then(Value::as_str) else {
                return "missing 'path'".into();
            };
            match resolve_confined_path(&cfg.branch_dir, rel) {
                Ok(p) => fs::read_to_string(&p)
                    .map(|s| truncate_str(&s, 12_000))
                    .unwrap_or_else(|e| format!("error reading file: {e}")),
                Err(e) => e,
            }
        }
        "edit_file" => {
            let Some(rel) = args.get("path").and_then(Value::as_str) else {
                return "missing 'path'".into();
            };
            let Some(old_string) = args.get("old_string").and_then(Value::as_str) else {
                return "missing 'old_string'".into();
            };
            let Some(new_string) = args.get("new_string").and_then(Value::as_str) else {
                return "missing 'new_string'".into();
            };
            if old_string.is_empty() {
                return "error: 'old_string' cannot be empty".into();
            }
            let replace_all = args
                .get("replace_all")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            match resolve_confined_path(&cfg.branch_dir, rel) {
                Ok(p) => match fs::read_to_string(&p) {
                    Ok(existing) => {
                        let matches = existing.matches(old_string).count();
                        if matches == 0 {
                            return format!("error: old_string not found in '{rel}'");
                        }
                        if matches > 1 && !replace_all {
                            return format!(
                                "error: old_string matched {matches} times in '{rel}'; include more surrounding lines or pass replace_all: true"
                            );
                        }
                        let updated = if replace_all {
                            existing.replace(old_string, new_string)
                        } else {
                            existing.replacen(old_string, new_string, 1)
                        };
                        match fs::write(&p, &updated) {
                            Ok(()) => format!(
                                "replaced {} occurrence(s) in {rel} ({} bytes)",
                                if replace_all { matches } else { 1 },
                                updated.len()
                            ),
                            Err(e) => format!("error writing file: {e}"),
                        }
                    }
                    Err(e) => format!("error reading file: {e}"),
                },
                Err(e) => e,
            }
        }
        "search_files" => {
            let Some(pattern) = args.get("pattern").and_then(Value::as_str) else {
                return "missing 'pattern'".into();
            };
            if pattern.is_empty() {
                return "error: 'pattern' cannot be empty".into();
            }
            let rel = args.get("path").and_then(Value::as_str).unwrap_or(".");
            let max_matches = args
                .get("max_matches")
                .and_then(Value::as_u64)
                .unwrap_or(50)
                .clamp(1, 200) as usize;
            match resolve_confined_path(&cfg.branch_dir, rel) {
                Ok(root) => {
                    let mut hits = Vec::new();
                    search_files_recursive(&cfg.branch_dir, &root, pattern, max_matches, &mut hits);
                    if hits.is_empty() {
                        format!("no matches found for '{pattern}'")
                    } else {
                        truncate_str(&hits.join("\n"), 12_000)
                    }
                }
                Err(e) => e,
            }
        }
        "write_file" => {
            let Some(rel) = args.get("path").and_then(Value::as_str) else {
                return "missing 'path'".into();
            };
            let content = args.get("content").and_then(Value::as_str).unwrap_or("");
            match resolve_confined_path(&cfg.branch_dir, rel) {
                Ok(p) => {
                    if let Some(parent) = p.parent() {
                        if let Err(e) = fs::create_dir_all(parent) {
                            return format!("error creating parent dir: {e}");
                        }
                    }
                    match fs::write(&p, content) {
                        Ok(()) => format!("wrote {} bytes to {rel}", content.len()),
                        Err(e) => format!("error writing file: {e}"),
                    }
                }
                Err(e) => e,
            }
        }
        "run_sandboxed_command" => {
            let Some(cmd_line) = args.get("command").and_then(Value::as_str) else {
                return "missing 'command'".into();
            };
            let (prog, prog_args) = if cfg!(target_os = "windows") {
                ("cmd.exe", vec!["/C".to_string(), cmd_line.to_string()])
            } else {
                ("/bin/sh", vec!["-c".to_string(), cmd_line.to_string()])
            };
            match run_in_sandbox(cfg, prog, &prog_args) {
                Ok(res) => serde_json::json!({
                    "exit_code": res.exit_code,
                    "timed_out": res.timed_out,
                    "kernel_enforced": res.kernel_enforced,
                    "sandbox_backend": res.sandbox_backend,
                    "stdout": truncate_str(&res.stdout, 8_000),
                    "stderr": truncate_str(&res.stderr, 8_000),
                })
                .to_string(),
                Err(e) => format!("sandbox execution error: {e}"),
            }
        }
        other => format!("unknown tool '{other}'"),
    }
}

fn resolve_confined_path(root: &Path, rel: &str) -> Result<PathBuf, String> {
    let rel_path = Path::new(rel);
    if rel_path.is_absolute() {
        return Err("absolute paths are not allowed; use relative workspace paths".into());
    }
    let mut clean = root.to_path_buf();
    for comp in rel_path.components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(part) => {
                if part == ".git" || part == ".hippo-state" {
                    return Err("access to .git and .hippo-state is restricted".into());
                }
                clean.push(part);
            }
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err("path traversal ('..') outside CoW branch is denied".into());
            }
        }
    }
    Ok(clean)
}

fn truncate_str(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let mut end = max_bytes;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...\n[truncated]", &s[..end])
}

fn search_files_recursive(
    branch_root: &Path,
    cur: &Path,
    pattern: &str,
    max_matches: usize,
    out: &mut Vec<String>,
) {
    if out.len() >= max_matches {
        return;
    }
    let Ok(meta) = fs::symlink_metadata(cur) else {
        return;
    };
    if meta.is_file() {
        let Ok(bytes) = fs::read(cur) else {
            return;
        };
        if bytes.contains(&0) {
            return;
        }
        let Ok(text) = std::str::from_utf8(&bytes) else {
            return;
        };
        let rel = cur
            .strip_prefix(branch_root)
            .unwrap_or(cur)
            .to_string_lossy()
            .replace('\\', "/");
        for (idx, line) in text.lines().enumerate() {
            if line.contains(pattern) {
                out.push(format!("{rel}:{}: {}", idx + 1, line.trim_end()));
                if out.len() >= max_matches {
                    return;
                }
            }
        }
        return;
    }
    if meta.is_dir() {
        let Ok(entries) = fs::read_dir(cur) else {
            return;
        };
        let mut paths: Vec<PathBuf> = entries
            .flatten()
            .filter_map(|e| {
                let name = e.file_name();
                if name == ".git" || name == "target" || name == ".hippo-state" {
                    return None;
                }
                Some(e.path())
            })
            .collect();
        paths.sort();
        for p in paths {
            search_files_recursive(branch_root, &p, pattern, max_matches, out);
            if out.len() >= max_matches {
                return;
            }
        }
    }
}

fn post_json_via_gateway(
    gateway_addr: std::net::SocketAddr,
    gateway_route: &str,
    placeholder_token: &str,
    payload: &Value,
    fast_retry_for_tests: bool,
) -> io::Result<Value> {
    let body = serde_json::to_vec(payload).map_err(io::Error::other)?;
    let max_attempts = 3usize;
    let mut last_err = io::Error::other("gateway request did not run");

    for attempt in 1..=max_attempts {
        match send_single_gateway_post(gateway_addr, gateway_route, placeholder_token, &body) {
            Ok((status_code, json_val)) => {
                let is_retryable = matches!(status_code, 429 | 502 | 503 | 504);
                if is_retryable && attempt < max_attempts {
                    let wait_ms = if fast_retry_for_tests {
                        25 * attempt as u64
                    } else {
                        250 * (1u64 << (attempt - 1))
                    };
                    std::thread::sleep(Duration::from_millis(wait_ms));
                    continue;
                }
                return Ok(json_val);
            }
            Err(e) => {
                last_err = e;
                if attempt < max_attempts {
                    let wait_ms = if fast_retry_for_tests {
                        25 * attempt as u64
                    } else {
                        250 * (1u64 << (attempt - 1))
                    };
                    std::thread::sleep(Duration::from_millis(wait_ms));
                }
            }
        }
    }
    Err(last_err)
}

fn send_single_gateway_post(
    gateway_addr: std::net::SocketAddr,
    gateway_route: &str,
    placeholder_token: &str,
    body: &[u8],
) -> io::Result<(u16, Value)> {
    let mut stream = TcpStream::connect(gateway_addr)?;
    write!(
        stream,
        "POST {gateway_route} HTTP/1.1\r\nHost: {gateway_addr}\r\nAuthorization: Bearer {placeholder_token}\r\nHTTP-Referer: https://megacoderkim.github.io/hippo/\r\nX-Title: Hippo Sandbox Runtime\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )?;
    stream.write_all(body)?;
    stream.flush()?;

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw)?;
    let (hdr_end, sep_len) = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|p| (p, 4))
        .or_else(|| raw.windows(2).position(|w| w == b"\n\n").map(|p| (p, 2)))
        .unwrap_or((0, 0));

    let status_code = String::from_utf8_lossy(&raw[..hdr_end])
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(200);

    let json_slice = &raw[hdr_end + sep_len..];
    let parsed = serde_json::from_slice(json_slice).map_err(|e| {
        io::Error::other(format!(
            "invalid JSON from gateway ({}): {}",
            e,
            String::from_utf8_lossy(&raw)
        ))
    })?;
    Ok((status_code, parsed))
}

fn agent_tool_definitions() -> Value {
    json!([
        {
            "type": "function",
            "function": {
                "name": "list_files",
                "description": "List files and directories inside the isolated Copy-on-Write workspace branch.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "path": { "type": "string", "description": "Relative directory path (default '.')" }
                    }
                }
            }
        },
        {
            "type": "function",
            "function": {
                "name": "read_file",
                "description": "Read a text file inside the isolated Copy-on-Write workspace branch.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "path": { "type": "string" }
                    },
                    "required": ["path"]
                }
            }
        },
        {
            "type": "function",
            "function": {
                "name": "search_files",
                "description": "Search for a substring pattern across text files inside the isolated CoW branch, returning file:line matches.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "pattern": { "type": "string" },
                        "path": { "type": "string", "description": "Optional relative file or directory (default '.')" },
                        "max_matches": { "type": "integer", "minimum": 1, "maximum": 200, "default": 50 }
                    },
                    "required": ["pattern"]
                }
            }
        },
        {
            "type": "function",
            "function": {
                "name": "edit_file",
                "description": "Replace an exact substring inside a file in the isolated CoW branch without rewriting the whole file.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "path": { "type": "string" },
                        "old_string": { "type": "string" },
                        "new_string": { "type": "string" },
                        "replace_all": { "type": "boolean", "default": false }
                    },
                    "required": ["path", "old_string", "new_string"]
                }
            }
        },
        {
            "type": "function",
            "function": {
                "name": "write_file",
                "description": "Create or overwrite a file inside the isolated Copy-on-Write workspace branch (host workspace stays untouched until hippo apply).",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "path": { "type": "string" },
                        "content": { "type": "string" }
                    },
                    "required": ["path", "content"]
                }
            }
        },
        {
            "type": "function",
            "function": {
                "name": "run_sandboxed_command",
                "description": "Execute a shell command inside the OS-sandboxed Copy-on-Write branch (direct internet & host credential reads are blocked).",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "command": { "type": "string" }
                    },
                    "required": ["command"]
                }
            }
        }
    ])
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader};
    use std::net::TcpListener;
    use std::thread;

    #[test]
    fn end_to_end_agent_loop_calls_tools_in_cow_sandbox_via_zero_trust_gateway() {
        let tmp = std::env::temp_dir().join(format!("hippo-agent-e2e-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();
        fs::write(tmp.join("README.txt"), "hello host\n").unwrap();

        // Mock OpenRouter server handling 2 turns:
        // Turn 1 -> calls write_file("created_by_agent.txt", "sandboxed!\n")
        // Turn 2 -> returns final assistant message after verifying real secret was injected
        let mock_srv = TcpListener::bind("127.0.0.1:0").unwrap();
        let mock_addr = mock_srv.local_addr().unwrap();
        let srv_thread = thread::spawn(move || {
            for turn in 0..2 {
                let (mut sock, _) = mock_srv.accept().unwrap();
                let mut reader = BufReader::new(&sock);
                let mut content_len = 0usize;
                let mut saw_real_secret = false;
                loop {
                    let mut line = String::new();
                    reader.read_line(&mut line).unwrap();
                    if line == "\r\n" || line == "\n" || line.is_empty() {
                        break;
                    }
                    if line.to_ascii_lowercase().starts_with("authorization:")
                        && line.contains("Bearer sk-or-REAL-KEY-777")
                    {
                        saw_real_secret = true;
                    }
                    if let Some((k, v)) = line.split_once(':') {
                        if k.trim().eq_ignore_ascii_case("content-length") {
                            content_len = v.trim().parse().unwrap_or(0);
                        }
                    }
                }
                let mut req_body = vec![0u8; content_len];
                if content_len > 0 {
                    reader.read_exact(&mut req_body).unwrap();
                }
                assert!(
                    saw_real_secret,
                    "hippo-proxy must inject real OpenRouter key"
                );

                let reply = if turn == 0 {
                    json!({
                        "usage": { "prompt_tokens": 120, "completion_tokens": 30, "total_tokens": 150 },
                        "choices": [{
                            "message": {
                                "role": "assistant",
                                "content": null,
                                "tool_calls": [{
                                    "id": "call_1",
                                    "type": "function",
                                    "function": {
                                        "name": "write_file",
                                        "arguments": "{\"path\":\"created_by_agent.txt\",\"content\":\"sandboxed!\\n\"}"
                                    }
                                }]
                            }
                        }]
                    })
                } else {
                    json!({
                        "usage": { "prompt_tokens": 180, "completion_tokens": 20, "total_tokens": 200 },
                        "choices": [{
                            "message": {
                                "role": "assistant",
                                "content": "Created created_by_agent.txt inside the CoW sandbox."
                            }
                        }]
                    })
                };
                let bytes = serde_json::to_vec(&reply).unwrap();
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    bytes.len()
                );
                sock.write_all(hdr.as_bytes()).unwrap();
                sock.write_all(&bytes).unwrap();
                let _ = sock.flush();
                let _ = sock.shutdown(std::net::Shutdown::Write);
            }
        });

        std::env::set_var("HIPPO_HOST_SECRET_TEST_OR_KEY", "sk-or-REAL-KEY-777");

        let summary = run_coding_agent(&AgentRunOptions {
            workspace: tmp.clone(),
            hippofile: tmp.join("Hippofile.toml"),
            branch_name: "e2e-branch".into(),
            prompt: "Create created_by_agent.txt".into(),
            model: "test/model".into(),
            api_host: "127.0.0.1".into(),
            api_path: "/api/v1/chat/completions".into(),
            key_env: "TEST_OR_KEY".into(),
            keychain_service: "hippo.test.or".into(),
            requires_api_key: true,
            local_http_upstream: false,
            max_steps: 4,
            verify_command: Some(if cfg!(target_os = "windows") {
                "type created_by_agent.txt".into()
            } else {
                "grep -q 'sandboxed!' created_by_agent.txt".into()
            }),
            loopback_test_authority: Some(mock_addr.to_string()),
        })
        .unwrap();

        srv_thread.join().unwrap();
        assert_eq!(summary.steps_taken, 2);
        assert_eq!(summary.proxy_requests, 2);
        assert_eq!(summary.changed_files, 1);
        assert_eq!(summary.prompt_tokens, 300);
        assert_eq!(summary.completion_tokens, 50);
        assert_eq!(summary.total_tokens, 350);
        assert_eq!(summary.verify_passed, Some(true));
        assert!(summary.final_answer.contains("created_by_agent.txt"));

        // Host workspace MUST still be untouched until hippo apply!
        assert!(!tmp.join("created_by_agent.txt").exists());
        let store = BranchStore::new(&tmp).unwrap();
        let diff = store.diff_branch("e2e-branch").unwrap();
        assert_eq!(diff.len(), 1);
        assert_eq!(diff[0].relative_path, "created_by_agent.txt");

        // Applying merges it cleanly to host!
        store.apply_branch("e2e-branch", false).unwrap();
        assert_eq!(
            fs::read_to_string(tmp.join("created_by_agent.txt")).unwrap(),
            "sandboxed!\n"
        );

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn parallel_agent_racing_ranks_verified_passing_branch_first() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;

        let tmp = std::env::temp_dir().join(format!("hippo-race-e2e-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();
        fs::write(tmp.join("result.txt"), "todo\n").unwrap();

        let mock_srv = TcpListener::bind("127.0.0.1:0").unwrap();
        let mock_addr = mock_srv.local_addr().unwrap();
        let first_turn_counter = Arc::new(AtomicUsize::new(0));
        let counter_bg = Arc::clone(&first_turn_counter);

        // Handle 4 total HTTP calls (2 branches x 2 turns each) concurrently.
        let srv_thread = thread::spawn(move || {
            let mut workers = Vec::new();
            for _ in 0..4 {
                let (mut sock, _) = mock_srv.accept().unwrap();
                let cnt = Arc::clone(&counter_bg);
                workers.push(thread::spawn(move || {
                    let mut reader = BufReader::new(&sock);
                    let mut content_len = 0usize;
                    loop {
                        let mut line = String::new();
                        reader.read_line(&mut line).unwrap();
                        if line == "\r\n" || line == "\n" || line.is_empty() {
                            break;
                        }
                        if let Some((k, v)) = line.split_once(':') {
                            if k.trim().eq_ignore_ascii_case("content-length") {
                                content_len = v.trim().parse().unwrap_or(0);
                            }
                        }
                    }
                    let mut req_body = vec![0u8; content_len];
                    if content_len > 0 {
                        reader.read_exact(&mut req_body).unwrap();
                    }
                    let body_json: Value = serde_json::from_slice(&req_body).unwrap();
                    let messages = body_json["messages"].as_array().unwrap();
                    let is_second_turn = messages.iter().any(|m| m["role"] == "tool");

                    let reply = if !is_second_turn {
                        let slot = cnt.fetch_add(1, Ordering::SeqCst);
                        let content_val = if slot == 0 { "PASS\n" } else { "FAIL\n" };
                        let args_str = serde_json::to_string(&json!({
                            "path": "result.txt",
                            "content": content_val
                        }))
                        .unwrap();
                        json!({
                            "choices": [{
                                "message": {
                                    "role": "assistant",
                                    "content": null,
                                    "tool_calls": [{
                                        "id": format!("call_{slot}"),
                                        "type": "function",
                                        "function": {
                                            "name": "write_file",
                                            "arguments": args_str
                                        }
                                    }]
                                }
                            }]
                        })
                    } else {
                        json!({
                            "choices": [{
                                "message": {
                                    "role": "assistant",
                                    "content": "Updated result.txt."
                                }
                            }]
                        })
                    };
                    let bytes = serde_json::to_vec(&reply).unwrap();
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        bytes.len()
                    );
                    sock.write_all(hdr.as_bytes()).unwrap();
                    sock.write_all(&bytes).unwrap();
                    let _ = sock.flush();
                    let _ = sock.shutdown(std::net::Shutdown::Write);
                }));
            }
            for w in workers {
                w.join().unwrap();
            }
        });

        std::env::set_var("HIPPO_HOST_SECRET_TEST_RACE_KEY", "sk-race-REAL-KEY");

        let verify_cmd = if cfg!(target_os = "windows") {
            "findstr /C:PASS result.txt".to_string()
        } else {
            "grep -q '^PASS$' result.txt".to_string()
        };

        let results = run_parallel_coding_agents(
            &AgentRunOptions {
                workspace: tmp.clone(),
                hippofile: tmp.join("Hippofile.toml"),
                branch_name: "race".into(),
                prompt: "Write PASS to result.txt".into(),
                model: "test/model".into(),
                api_host: "127.0.0.1".into(),
                api_path: "/api/v1/chat/completions".into(),
                key_env: "TEST_RACE_KEY".into(),
                keychain_service: "hippo.test.race".into(),
                requires_api_key: true,
                local_http_upstream: false,
                max_steps: 4,
                verify_command: Some(verify_cmd),
                loopback_test_authority: Some(mock_addr.to_string()),
            },
            2,
        )
        .unwrap();

        srv_thread.join().unwrap();
        assert_eq!(results.len(), 2);
        // Ranked #1 MUST be the branch whose verification passed!
        assert_eq!(results[0].verify_passed, Some(true));
        assert_eq!(results[1].verify_passed, Some(false));
        // Host workspace remains untouched
        assert_eq!(
            fs::read_to_string(tmp.join("result.txt")).unwrap(),
            "todo\n"
        );

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn provider_presets_resolve_expected_defaults() {
        let or = ProviderPreset::Openrouter.defaults();
        assert_eq!(or.api_host, "openrouter.ai");
        assert!(or.requires_api_key);
        assert!(!or.local_http_upstream);

        let oai = ProviderPreset::Openai.defaults();
        assert_eq!(oai.api_host, "api.openai.com");
        assert_eq!(oai.key_env, "OPENAI_API_KEY");

        let gem = ProviderPreset::Gemini.defaults();
        assert_eq!(gem.api_host, "generativelanguage.googleapis.com");
        assert_eq!(gem.key_env, "GEMINI_API_KEY");

        let ol = ProviderPreset::Ollama.defaults();
        assert_eq!(ol.api_host, "127.0.0.1:11434");
        assert!(!ol.requires_api_key);
        assert!(ol.local_http_upstream);
    }

    #[test]
    fn edit_file_and_search_files_enforce_confinement_and_uniqueness() {
        let tmp = std::env::temp_dir().join(format!("hippo-tools-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(tmp.join("src")).unwrap();
        fs::write(tmp.join("src/app.rs"), "let x = 1;\nlet y = 1;\n").unwrap();

        let cfg = SandboxExecConfig {
            branch_dir: tmp.clone(),
            runtime_dir: tmp.join(".runtime"),
            proxy_port: 1,
            guest_env: vec![],
            timeout_secs: Some(5),
        };

        let found = execute_sandboxed_tool("search_files", &json!({ "pattern": "let " }), &cfg);
        assert!(found.contains("src/app.rs:1: let x = 1;"));
        assert!(found.contains("src/app.rs:2: let y = 1;"));

        let ambig = execute_sandboxed_tool(
            "edit_file",
            &json!({ "path": "src/app.rs", "old_string": "1", "new_string": "2" }),
            &cfg,
        );
        assert!(ambig.contains("matched 2 times"));

        let ok = execute_sandboxed_tool(
            "edit_file",
            &json!({ "path": "src/app.rs", "old_string": "let x = 1;", "new_string": "let x = 42;" }),
            &cfg,
        );
        assert!(ok.contains("replaced 1 occurrence"));
        assert_eq!(
            fs::read_to_string(tmp.join("src/app.rs")).unwrap(),
            "let x = 42;\nlet y = 1;\n"
        );

        let esc = execute_sandboxed_tool(
            "edit_file",
            &json!({ "path": "../escape.txt", "old_string": "a", "new_string": "b" }),
            &cfg,
        );
        assert!(esc.contains("denied"));

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn post_json_via_gateway_retries_transient_429_before_succeeding() {
        let srv = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = srv.local_addr().unwrap();
        let handle = thread::spawn(move || {
            for attempt in 0..2 {
                let (mut sock, _) = srv.accept().unwrap();
                let mut reader = BufReader::new(&sock);
                let mut content_len = 0usize;
                loop {
                    let mut line = String::new();
                    reader.read_line(&mut line).unwrap();
                    if line == "\r\n" || line == "\n" || line.is_empty() {
                        break;
                    }
                    if let Some((k, v)) = line.split_once(':') {
                        if k.trim().eq_ignore_ascii_case("content-length") {
                            content_len = v.trim().parse().unwrap_or(0);
                        }
                    }
                }
                let mut req_body = vec![0u8; content_len];
                if content_len > 0 {
                    reader.read_exact(&mut req_body).unwrap();
                }

                let (status, body) = if attempt == 0 {
                    (
                        "429 Too Many Requests",
                        br#"{"error":"rate_limited"}"#.as_slice(),
                    )
                } else {
                    ("200 OK", br#"{"ok":true}"#.as_slice())
                };
                let hdr = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                sock.write_all(hdr.as_bytes()).unwrap();
                sock.write_all(body).unwrap();
                let _ = sock.flush();
                let _ = sock.shutdown(std::net::Shutdown::Write);
            }
        });

        let resp = post_json_via_gateway(
            addr,
            "/https/example.com/v1/chat/completions",
            "hippo_placeholder_retry",
            &json!({"model":"test"}),
            true,
        )
        .unwrap();
        handle.join().unwrap();
        assert_eq!(resp["ok"], true);
    }
}
