use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

#[derive(Debug, Clone)]
pub struct SandboxExecConfig {
    /// Isolated Copy-on-Write branch directory where reads/writes are permitted.
    pub branch_dir: PathBuf,
    /// Dedicated scratch & sandbox HOME root inside `.hippo-state/sandbox-runtime/<branch>`.
    pub runtime_dir: PathBuf,
    /// Local `hippo-proxy` port (`127.0.0.1:<proxy_port>`); all other outbound TCP/UDP is blocked on macOS.
    pub proxy_port: u16,
    /// Safe dummy placeholder environment variables (`AI_API_KEY=hippo_placeholder_...`, etc.).
    pub guest_env: Vec<(String, String)>,
    /// Optional wall-clock execution timeout in seconds (kills child process with exit_code 124 on expiry).
    pub timeout_secs: Option<u64>,
}

#[derive(Debug, Clone)]
pub struct SandboxExecResult {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub kernel_enforced: bool,
    pub sandbox_backend: String,
    pub timed_out: bool,
}

/// Reports the active OS process-sandbox isolation backend available on this host.
pub fn probe_sandbox_backend() -> &'static str {
    #[cfg(target_os = "macos")]
    {
        if Path::new("/usr/bin/sandbox-exec").exists() {
            "macOS XNU Seatbelt (/usr/bin/sandbox-exec)"
        } else {
            "Environment Scrubbing Only"
        }
    }
    #[cfg(target_os = "linux")]
    {
        if detect_working_bwrap().is_some() {
            "Linux Bubblewrap (bwrap mount/PID namespace)"
        } else {
            "Environment Scrubbing Only (install bubblewrap for Linux kernel isolation)"
        }
    }
    #[cfg(target_os = "windows")]
    {
        "Environment Scrubbing Only (Windows AppContainer/Job sandbox planned)"
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        "Environment Scrubbing Only"
    }
}

/// Executes a command inside `config.branch_dir` with a 100% scrubbed environment (no host secrets)
/// and OS-enforced isolation:
/// - macOS: XNU Seatbelt (`sandbox-exec`) blocking outbound internet except `localhost:<proxy_port>`,
///   inbound network listeners, all writes outside `branch_dir`/`runtime_dir`, sensitive host
///   credential paths, and sibling `.hippo-state` branches/audit logs.
/// - Linux: Bubblewrap (`bwrap`) read-only rootfs, private PID namespace, masked host `$HOME`,
///   and read-write mounts restricted strictly to `branch_dir` and `runtime_dir` (when available).
pub fn run_in_sandbox(
    config: &SandboxExecConfig,
    program: &str,
    args: &[String],
) -> io::Result<SandboxExecResult> {
    let branch_canon = fs::canonicalize(&config.branch_dir)?;
    fs::create_dir_all(&config.runtime_dir)?;
    let runtime_canon = fs::canonicalize(&config.runtime_dir)?;
    let sandbox_home = runtime_canon.join("home");
    let sandbox_tmp = runtime_canon.join("tmp");
    fs::create_dir_all(&sandbox_home)?;
    fs::create_dir_all(&sandbox_tmp)?;

    let safe_path = std::env::var("PATH").unwrap_or_else(|_| {
        "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin".into()
    });

    let (mut cmd, kernel_enforced, sandbox_backend) = build_os_sandboxed_command(
        program,
        args,
        &branch_canon,
        &runtime_canon,
        config.proxy_port,
        &safe_path,
    )?;

    cmd.current_dir(&branch_canon);
    cmd.stdin(Stdio::null());
    cmd.stdout(Stdio::piped());
    cmd.stderr(Stdio::piped());
    cmd.env_clear();
    cmd.env("PATH", safe_path);
    #[cfg(target_os = "windows")]
    {
        for win_var in ["SystemRoot", "SYSTEMROOT", "COMSPEC", "WINDIR"] {
            if let Ok(v) = std::env::var(win_var) {
                cmd.env(win_var, v);
            }
        }
    }
    cmd.env("HOME", &sandbox_home);
    cmd.env("TMPDIR", &sandbox_tmp);
    cmd.env("TEMP", &sandbox_tmp);
    cmd.env("TMP", &sandbox_tmp);
    cmd.env("LANG", "en_US.UTF-8");
    cmd.env("TERM", "xterm-256color");
    let proxy_url = format!("http://127.0.0.1:{}", config.proxy_port);
    cmd.env("HIPPO_SANDBOX", "1");
    cmd.env("HIPPO_PROXY_URL", &proxy_url);
    // Export standard proxy variables so cargo, npm, pip, git, go, and curl automatically
    // route outbound HTTPS/HTTP traffic through hippo-proxy while NO_PROXY prevents recursion
    // when calling local /https/<host>/... secret-injection gateway routes.
    cmd.env("HTTP_PROXY", &proxy_url);
    cmd.env("HTTPS_PROXY", &proxy_url);
    cmd.env("http_proxy", &proxy_url);
    cmd.env("https_proxy", &proxy_url);
    cmd.env("ALL_PROXY", &proxy_url);
    cmd.env("all_proxy", &proxy_url);
    cmd.env("NO_PROXY", "127.0.0.1,localhost");
    cmd.env("no_proxy", "127.0.0.1,localhost");
    for (k, v) in &config.guest_env {
        cmd.env(k, v);
    }

    let mut child = cmd.spawn()?;

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    let stdout_reader = thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut r) = stdout_pipe {
            let _ = r.read_to_end(&mut buf);
        }
        buf
    });
    let stderr_reader = thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut r) = stderr_pipe {
            let _ = r.read_to_end(&mut buf);
        }
        buf
    });

    let (exit_code, timed_out) = if let Some(secs) = config.timeout_secs {
        let deadline = Instant::now() + Duration::from_secs(secs.max(1));
        loop {
            if let Some(status) = child.try_wait()? {
                break (status.code().unwrap_or(-1), false);
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                break (124, true);
            }
            thread::sleep(Duration::from_millis(15));
        }
    } else {
        let status = child.wait()?;
        (status.code().unwrap_or(-1), false)
    };

    let stdout_bytes = stdout_reader.join().unwrap_or_default();
    let stderr_bytes = stderr_reader.join().unwrap_or_default();

    Ok(SandboxExecResult {
        exit_code,
        stdout: String::from_utf8_lossy(&stdout_bytes).to_string(),
        stderr: String::from_utf8_lossy(&stderr_bytes).to_string(),
        kernel_enforced,
        sandbox_backend: sandbox_backend.to_string(),
        timed_out,
    })
}

#[cfg(target_os = "macos")]
fn build_os_sandboxed_command(
    program: &str,
    args: &[String],
    branch_canon: &Path,
    runtime_canon: &Path,
    proxy_port: u16,
    _safe_path: &str,
) -> io::Result<(Command, bool, &'static str)> {
    let sbpl_path = runtime_canon.join("seatbelt.sb");
    let profile = generate_macos_seatbelt_profile(branch_canon, runtime_canon, proxy_port);
    fs::write(&sbpl_path, profile)?;

    let mut cmd = Command::new("/usr/bin/sandbox-exec");
    cmd.arg("-f").arg(&sbpl_path).arg(program).args(args);
    Ok((cmd, true, "macos-seatbelt"))
}

#[cfg(target_os = "linux")]
fn detect_working_bwrap() -> Option<&'static str> {
    use std::sync::OnceLock;
    static BWRAP_BIN: OnceLock<Option<&'static str>> = OnceLock::new();
    *BWRAP_BIN.get_or_init(|| {
        for candidate in ["/usr/bin/bwrap", "bwrap"] {
            let ok = Command::new(candidate)
                .args(["--ro-bind", "/", "/", "--", "/bin/true"])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
            if ok {
                return Some(candidate);
            }
        }
        None
    })
}

#[cfg(target_os = "linux")]
fn build_os_sandboxed_command(
    program: &str,
    args: &[String],
    branch_canon: &Path,
    runtime_canon: &Path,
    _proxy_port: u16,
    safe_path: &str,
) -> io::Result<(Command, bool, &'static str)> {
    let Some(bwrap_bin) = detect_working_bwrap() else {
        let mut cmd = Command::new(program);
        cmd.args(args);
        return Ok((cmd, false, "env-scrub-only"));
    };

    let mut cmd = Command::new(bwrap_bin);
    cmd.args([
        "--ro-bind",
        "/",
        "/",
        "--dev",
        "/dev",
        "--proc",
        "/proc",
        "--tmpfs",
        "/tmp",
        "--unshare-pid",
        "--new-session",
        "--die-with-parent",
    ]);

    // Mask real host $HOME with an empty tmpfs so ~/.ssh, ~/.aws, ~/.gnupg, etc. are invisible,
    // while re-exposing non-sensitive toolchain bin dirs present in PATH read-only.
    if let Ok(real_home) = std::env::var("HOME") {
        let home_path = Path::new(&real_home);
        let canon_home = fs::canonicalize(home_path).unwrap_or_else(|_| home_path.to_path_buf());
        if canon_home.is_dir() && canon_home != Path::new("/") {
            cmd.arg("--tmpfs").arg(&canon_home);
            for entry in std::env::split_paths(safe_path) {
                let canon_entry = fs::canonicalize(&entry).unwrap_or(entry);
                if canon_entry.starts_with(&canon_home)
                    && canon_entry.is_dir()
                    && !is_sensitive_home_subpath(&canon_home, &canon_entry)
                {
                    cmd.arg("--ro-bind").arg(&canon_entry).arg(&canon_entry);
                }
            }
        }
    }

    // Mask sibling .hippo-state directories/audit logs if branch lives under .hippo-state/worktrees/<branch>
    if let Some(hippo_state) = infer_hippo_state_root(branch_canon) {
        cmd.arg("--tmpfs").arg(&hippo_state);
    }

    cmd.arg("--bind")
        .arg(branch_canon)
        .arg(branch_canon)
        .arg("--bind")
        .arg(runtime_canon)
        .arg(runtime_canon)
        .arg("--chdir")
        .arg(branch_canon)
        .arg("--")
        .arg(program)
        .args(args);

    Ok((cmd, true, "linux-bwrap"))
}

#[cfg(target_os = "linux")]
fn is_sensitive_home_subpath(home: &Path, path: &Path) -> bool {
    let Ok(rel) = path.strip_prefix(home) else {
        return false;
    };
    let Some(first) = rel.components().next() else {
        return true;
    };
    let first_str = first.as_os_str().to_string_lossy();
    matches!(
        first_str.as_ref(),
        ".ssh"
            | ".aws"
            | ".gnupg"
            | ".kube"
            | ".docker"
            | ".azure"
            | ".gcloud"
            | ".config"
            | ".password-store"
            | ".terraform.d"
    )
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn build_os_sandboxed_command(
    program: &str,
    args: &[String],
    _branch_canon: &Path,
    _runtime_canon: &Path,
    _proxy_port: u16,
    _safe_path: &str,
) -> io::Result<(Command, bool, &'static str)> {
    let mut cmd = Command::new(program);
    cmd.args(args);
    Ok((cmd, false, "env-scrub-only"))
}

/// If `branch_canon` is `<workspace>/.hippo-state/worktrees/<branch>`, returns `<workspace>/.hippo-state`
/// so the sandbox can deny reads to sibling branches, metadata JSON, and audit logs.
#[cfg(any(target_os = "macos", target_os = "linux"))]
fn infer_hippo_state_root(branch_canon: &Path) -> Option<PathBuf> {
    let worktrees_dir = branch_canon.parent()?;
    if worktrees_dir.file_name().and_then(|n| n.to_str()) != Some("worktrees") {
        return None;
    }
    let state_dir = worktrees_dir.parent()?;
    if state_dir.file_name().and_then(|n| n.to_str()) == Some(".hippo-state") {
        Some(state_dir.to_path_buf())
    } else {
        None
    }
}

#[cfg(target_os = "macos")]
fn generate_macos_seatbelt_profile(
    branch_canon: &Path,
    runtime_canon: &Path,
    proxy_port: u16,
) -> String {
    let branch_s = escape_sbpl_path(branch_canon);
    let runtime_s = escape_sbpl_path(runtime_canon);

    let mut deny_sensitive_reads = String::new();
    if let Ok(real_home) = std::env::var("HOME") {
        let home_path = Path::new(&real_home);
        let canon_home = fs::canonicalize(home_path).unwrap_or_else(|_| home_path.to_path_buf());
        let hs = escape_sbpl_path(&canon_home);
        for rel in [
            ".ssh",
            ".aws",
            ".gnupg",
            ".config",
            ".kube",
            ".docker",
            ".azure",
            ".gcloud",
            ".terraform.d",
            ".gem",
            ".password-store",
            "Library/Keychains",
            "Library/Cookies",
            "Library/Safari",
            "Library/Application Support/Google/Chrome",
            "Library/Application Support/Arc",
            "Library/Application Support/Firefox",
            "Library/Containers/com.apple.Safari",
        ] {
            deny_sensitive_reads.push_str(&format!("(deny file-read* (subpath \"{hs}/{rel}\"))\n"));
        }
        for file_rel in [
            ".netrc",
            ".npmrc",
            ".pypirc",
            ".env",
            ".git-credentials",
            ".vault-token",
            ".zsh_history",
            ".bash_history",
            ".histfile",
            ".cargo/credentials",
            ".cargo/credentials.toml",
        ] {
            deny_sensitive_reads.push_str(&format!(
                "(deny file-read* (literal \"{hs}/{file_rel}\"))\n"
            ));
        }
    }

    let hippo_state_isolation = if let Some(hippo_state) = infer_hippo_state_root(branch_canon) {
        let state_s = escape_sbpl_path(&hippo_state);
        format!(
            ";; 1b. Isolate sibling CoW branches, metadata, and audit logs under .hippo-state\n\
             (deny file-read* (subpath \"{state_s}\"))\n\
             (allow file-read*\n\
                 (subpath \"{branch_s}\")\n\
                 (subpath \"{runtime_s}\"))\n"
        )
    } else {
        String::new()
    };

    format!(
        r#"(version 1)
(allow default)

;; 1. Block reading sensitive host user credential directories & files
{deny_sensitive_reads}
{hippo_state_isolation}
;; 2. Default-deny all filesystem writes outside the isolated CoW branch & scratch runtime
(deny file-write*)
(allow file-write*
    (subpath "{branch_s}")
    (subpath "{runtime_s}")
    (literal "/dev/null")
    (literal "/dev/zero")
    (literal "/dev/tty")
    (literal "/dev/dtracehelper")
    (regex #"^/dev/ttys[0-9]+$"))

;; 3. Default-deny inbound listeners and outbound IP networking; force all HTTP/HTTPS through hippo-proxy
(deny network-inbound)
(deny network-outbound)
(allow network-outbound (remote unix-socket))
(allow network-outbound (remote tcp "localhost:{proxy_port}"))
"#
    )
}

#[cfg(target_os = "macos")]
fn escape_sbpl_path(p: &Path) -> String {
    p.to_string_lossy()
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn scrubbed_env_hides_host_secrets_and_exposes_placeholders() {
        let tmp = std::env::temp_dir().join(format!("hippo-sbx-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let hippo_state = tmp.join(".hippo-state");
        let branch = hippo_state.join("worktrees").join("branch-a");
        let sibling = hippo_state.join("worktrees").join("branch-b");
        let runtime = hippo_state.join("sandbox-runtime").join("branch-a");
        let host_outside = tmp.join("host_repo_file.txt");
        let audit_file = hippo_state.join("audit.jsonl");

        fs::create_dir_all(&branch).unwrap();
        fs::create_dir_all(&sibling).unwrap();
        fs::write(&host_outside, "untouched\n").unwrap();
        fs::write(sibling.join("secret.txt"), "sibling-only\n").unwrap();
        fs::write(&audit_file, "{\"allowed\":true}\n").unwrap();

        // Simulate a host env variable that must NEVER leak into the sandbox
        std::env::set_var("HIPPO_TEST_HOST_ONLY_SECRET", "top-secret-do-not-leak");

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let proxy_port = listener.local_addr().unwrap().port();

        let cfg = SandboxExecConfig {
            branch_dir: branch.clone(),
            runtime_dir: runtime,
            proxy_port,
            guest_env: vec![(
                "OPENROUTER_API_KEY".into(),
                "hippo_placeholder_test_key".into(),
            )],
            timeout_secs: Some(15),
        };

        if cfg!(target_os = "windows") {
            let res = run_in_sandbox(
                &cfg,
                "cmd.exe",
                &["/C".into(), "echo %OPENROUTER_API_KEY%".into()],
            )
            .unwrap();
            assert_eq!(res.exit_code, 0);
            assert!(!res.timed_out);
            assert!(res.stdout.contains("hippo_placeholder_test_key"));
        } else {
            // Verify placeholder & proxy env are visible, host secret is wiped, and CoW branch write works
            let res = run_in_sandbox(
                &cfg,
                "/bin/sh",
                &[
                    "-c".into(),
                    "printf '%s|%s|%s|%s' \"$OPENROUTER_API_KEY\" \"$HIPPO_TEST_HOST_ONLY_SECRET\" \"$HTTPS_PROXY\" \"$NO_PROXY\" && echo ok > inside.txt".into(),
                ],
            )
            .unwrap();
            assert_eq!(res.exit_code, 0, "stderr: {}", res.stderr);
            assert!(!res.timed_out);
            assert_eq!(
                res.stdout,
                format!(
                    "hippo_placeholder_test_key||http://127.0.0.1:{proxy_port}|127.0.0.1,localhost"
                )
            );
            assert!(branch.join("inside.txt").exists());

            // On macOS, verify XNU Seatbelt blocks host writes, sibling branch reads, audit reads, and direct internet!
            #[cfg(target_os = "macos")]
            {
                assert!(res.kernel_enforced);
                assert_eq!(res.sandbox_backend, "macos-seatbelt");

                let write_escape = run_in_sandbox(
                    &cfg,
                    "/bin/sh",
                    &[
                        "-c".into(),
                        format!("echo hacked > '{}'", host_outside.display()),
                    ],
                )
                .unwrap();
                assert_ne!(
                    write_escape.exit_code, 0,
                    "XNU Seatbelt must block writes outside CoW branch"
                );
                assert_eq!(fs::read_to_string(&host_outside).unwrap(), "untouched\n");

                let sibling_read = run_in_sandbox(
                    &cfg,
                    "/bin/cat",
                    &[sibling.join("secret.txt").to_string_lossy().to_string()],
                )
                .unwrap();
                assert_ne!(
                    sibling_read.exit_code, 0,
                    "XNU Seatbelt must block reading sibling CoW branches"
                );

                let audit_read = run_in_sandbox(
                    &cfg,
                    "/bin/cat",
                    &[audit_file.to_string_lossy().to_string()],
                )
                .unwrap();
                assert_ne!(
                    audit_read.exit_code, 0,
                    "XNU Seatbelt must block reading .hippo-state/audit.jsonl"
                );

                // Direct connection to a non-proxy port must be blocked by XNU Seatbelt
                let other_listener = TcpListener::bind("127.0.0.1:0").unwrap();
                let blocked_port = other_listener.local_addr().unwrap().port();
                let net_escape = run_in_sandbox(
                    &cfg,
                    "/usr/bin/curl",
                    &[
                        "-sS".into(),
                        "--max-time".into(),
                        "2".into(),
                        format!("http://127.0.0.1:{blocked_port}/"),
                    ],
                )
                .unwrap();
                assert_ne!(
                    net_escape.exit_code, 0,
                    "XNU Seatbelt must block TCP connections bypassing hippo-proxy port"
                );
            }

            // Timeout enforcement check
            let mut short_cfg = cfg.clone();
            short_cfg.timeout_secs = Some(1);
            let timed = run_in_sandbox(&short_cfg, "/bin/sleep", &["5".into()]).unwrap();
            assert!(timed.timed_out);
            assert_eq!(timed.exit_code, 124);
        }

        let _ = fs::remove_dir_all(&tmp);
    }
}
