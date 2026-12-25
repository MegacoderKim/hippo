use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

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
}

#[derive(Debug, Clone)]
pub struct SandboxExecResult {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub kernel_enforced: bool,
}

/// Executes a command inside `config.branch_dir` with a 100% scrubbed environment (no host secrets)
/// and, on macOS, an XNU Seatbelt (`sandbox-exec`) mandatory access control profile blocking:
/// - All direct internet connections (only `localhost:<proxy_port>` is reachable)
/// - All writes outside `branch_dir` and `runtime_dir` (host repo is read-only protected)
/// - All reads to sensitive user credential paths (`~/.ssh`, `~/.aws`, `~/.gnupg`, Keychains, Cookies)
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

    let (mut cmd, kernel_enforced) = build_os_sandboxed_command(
        program,
        args,
        &branch_canon,
        &runtime_canon,
        config.proxy_port,
    )?;

    cmd.current_dir(&branch_canon);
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
    cmd.env("HIPPO_SANDBOX", "1");
    cmd.env(
        "HIPPO_PROXY_URL",
        format!("http://127.0.0.1:{}", config.proxy_port),
    );
    for (k, v) in &config.guest_env {
        cmd.env(k, v);
    }

    let Output {
        status,
        stdout,
        stderr,
    } = cmd.output()?;

    Ok(SandboxExecResult {
        exit_code: status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&stdout).to_string(),
        stderr: String::from_utf8_lossy(&stderr).to_string(),
        kernel_enforced,
    })
}

#[cfg(target_os = "macos")]
fn build_os_sandboxed_command(
    program: &str,
    args: &[String],
    branch_canon: &Path,
    runtime_canon: &Path,
    proxy_port: u16,
) -> io::Result<(Command, bool)> {
    let sbpl_path = runtime_canon.join("seatbelt.sb");
    let profile = generate_macos_seatbelt_profile(branch_canon, runtime_canon, proxy_port);
    fs::write(&sbpl_path, profile)?;

    let mut cmd = Command::new("/usr/bin/sandbox-exec");
    cmd.arg("-f").arg(&sbpl_path).arg(program).args(args);
    Ok((cmd, true))
}

#[cfg(not(target_os = "macos"))]
fn build_os_sandboxed_command(
    program: &str,
    args: &[String],
    _branch_canon: &Path,
    _runtime_canon: &Path,
    _proxy_port: u16,
) -> io::Result<(Command, bool)> {
    let mut cmd = Command::new(program);
    cmd.args(args);
    Ok((cmd, false))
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
            "Library/Keychains",
            "Library/Cookies",
        ] {
            deny_sensitive_reads.push_str(&format!("(deny file-read* (subpath \"{hs}/{rel}\"))\n"));
        }
        for file_rel in [".netrc", ".npmrc", ".pypirc", ".env"] {
            deny_sensitive_reads.push_str(&format!(
                "(deny file-read* (literal \"{hs}/{file_rel}\"))\n"
            ));
        }
    }

    format!(
        r#"(version 1)
(allow default)

;; 1. Block reading sensitive host user credential directories & files
{deny_sensitive_reads}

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

;; 3. Default-deny outbound IP networking; force all HTTP/HTTPS traffic through hippo-proxy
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
        let branch = tmp.join("branch");
        let runtime = tmp.join("runtime");
        let host_outside = tmp.join("host_repo_file.txt");
        fs::create_dir_all(&branch).unwrap();
        fs::write(&host_outside, "untouched\n").unwrap();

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
        };

        if cfg!(target_os = "windows") {
            let res = run_in_sandbox(
                &cfg,
                "cmd.exe",
                &["/C".into(), "echo %OPENROUTER_API_KEY%".into()],
            )
            .unwrap();
            assert_eq!(res.exit_code, 0);
            assert!(res.stdout.contains("hippo_placeholder_test_key"));
        } else {
            // Verify placeholder is visible, host secret is wiped, and CoW branch write works
            let res = run_in_sandbox(
                &cfg,
                "/bin/sh",
                &[
                    "-c".into(),
                    "printf '%s|%s' \"$OPENROUTER_API_KEY\" \"$HIPPO_TEST_HOST_ONLY_SECRET\" && echo ok > inside.txt".into(),
                ],
            )
            .unwrap();
            assert_eq!(res.exit_code, 0, "stderr: {}", res.stderr);
            assert_eq!(res.stdout, "hippo_placeholder_test_key|");
            assert!(branch.join("inside.txt").exists());

            // On macOS, verify XNU Seatbelt blocks writing to host_outside AND blocks direct internet!
            #[cfg(target_os = "macos")]
            {
                assert!(res.kernel_enforced);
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
        }

        let _ = fs::remove_dir_all(&tmp);
    }
}
