use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

/// Default `virtio-vsock` port inside the guest micro-VM where `hippo-guestd` listens.
pub const HIPPO_GUEST_VSOCK_PORT: u32 = 5190;

/// Maximum length-prefixed RPC frame size (16 MiB) to protect host & guest memory.
pub const MAX_FRAME_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum GuestRequest {
    Ping,
    Exec {
        program: String,
        args: Vec<String>,
        cwd: Option<String>,
        #[serde(default)]
        timeout_secs: Option<u64>,
    },
    ReadFile {
        path: String,
    },
    WriteFile {
        path: String,
        contents: String,
    },
    AccessibilitySnapshot,
    CaptureFramePng,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum GuestResponse {
    Pong {
        guest_version: String,
        os: String,
        arch: String,
    },
    ExecResult {
        exit_code: i32,
        stdout: String,
        stderr: String,
        timed_out: bool,
    },
    FileContent {
        path: String,
        contents: String,
    },
    FileWritten {
        path: String,
        bytes_written: usize,
    },
    Error {
        message: String,
    },
}

/// Writes a 4-byte big-endian length-prefixed JSON frame to `writer`.
pub fn write_frame<W: Write, T: Serialize>(writer: &mut W, msg: &T) -> io::Result<()> {
    let payload = serde_json::to_vec(msg).map_err(io::Error::other)?;
    if payload.len() > MAX_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "RPC frame size {} exceeds limit of {} bytes",
                payload.len(),
                MAX_FRAME_BYTES
            ),
        ));
    }
    let len = payload.len() as u32;
    writer.write_all(&len.to_be_bytes())?;
    writer.write_all(&payload)?;
    writer.flush()
}

/// Reads a 4-byte big-endian length-prefixed JSON frame from `reader`.
/// Returns `Ok(None)` on clean EOF before the header begins.
pub fn read_frame<R: Read, T: DeserializeOwned>(reader: &mut R) -> io::Result<Option<T>> {
    let mut header = [0u8; 4];
    let mut read_so_far = 0usize;
    while read_so_far < 4 {
        let n = reader.read(&mut header[read_so_far..])?;
        if n == 0 {
            if read_so_far == 0 {
                return Ok(None);
            }
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated RPC frame length header",
            ));
        }
        read_so_far += n;
    }

    let len = u32::from_be_bytes(header) as usize;
    if len == 0 || len > MAX_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid RPC frame size {len} (max {MAX_FRAME_BYTES})"),
        ));
    }

    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload)?;
    let decoded = serde_json::from_slice(&payload)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    Ok(Some(decoded))
}

/// In-guest RPC daemon dispatching `GuestRequest`s confined strictly to `workspace_root`.
#[derive(Debug, Clone)]
pub struct GuestDaemon {
    workspace_root: PathBuf,
}

impl GuestDaemon {
    pub fn new(workspace_root: impl AsRef<Path>) -> io::Result<Self> {
        let canon = fs::canonicalize(workspace_root.as_ref())?;
        Ok(Self {
            workspace_root: canon,
        })
    }

    pub fn workspace_root(&self) -> &Path {
        &self.workspace_root
    }

    /// Serves sequential framed RPC requests over any bidirectional stream (`virtio-vsock`,
    /// Unix socket bridge, or TCP loopback) until the client closes the connection.
    pub fn serve_stream<S: Read + Write>(&self, stream: &mut S) -> io::Result<()> {
        while let Some(req) = read_frame::<S, GuestRequest>(stream)? {
            let resp = self.handle_request(req);
            write_frame(stream, &resp)?;
        }
        Ok(())
    }

    /// Dispatches a single `GuestRequest` and returns its `GuestResponse`.
    pub fn handle_request(&self, req: GuestRequest) -> GuestResponse {
        match req {
            GuestRequest::Ping => GuestResponse::Pong {
                guest_version: env!("CARGO_PKG_VERSION").to_string(),
                os: std::env::consts::OS.to_string(),
                arch: std::env::consts::ARCH.to_string(),
            },
            GuestRequest::Exec {
                program,
                args,
                cwd,
                timeout_secs,
            } => self.handle_exec(&program, &args, cwd.as_deref(), timeout_secs),
            GuestRequest::ReadFile { path } => match self.resolve_confined_path(&path) {
                Ok(target) => match fs::read_to_string(&target) {
                    Ok(contents) => GuestResponse::FileContent { path, contents },
                    Err(e) => GuestResponse::Error {
                        message: format!("failed to read '{path}': {e}"),
                    },
                },
                Err(msg) => GuestResponse::Error { message: msg },
            },
            GuestRequest::WriteFile { path, contents } => match self.resolve_confined_path(&path) {
                Ok(target) => {
                    if let Some(parent) = target.parent() {
                        if let Err(e) = fs::create_dir_all(parent) {
                            return GuestResponse::Error {
                                message: format!("failed to create parent dirs for '{path}': {e}"),
                            };
                        }
                    }
                    match fs::write(&target, &contents) {
                        Ok(()) => GuestResponse::FileWritten {
                            path,
                            bytes_written: contents.len(),
                        },
                        Err(e) => GuestResponse::Error {
                            message: format!("failed to write '{path}': {e}"),
                        },
                    }
                }
                Err(msg) => GuestResponse::Error { message: msg },
            },
            GuestRequest::AccessibilitySnapshot => GuestResponse::Error {
                message: "accessibility snapshot requires an active GUI guest session".to_string(),
            },
            GuestRequest::CaptureFramePng => GuestResponse::Error {
                message: "frame capture requires an active GUI guest display".to_string(),
            },
        }
    }

    fn resolve_confined_path(&self, rel: &str) -> Result<PathBuf, String> {
        let rel_path = Path::new(rel);
        if rel_path.is_absolute() {
            return Err("absolute paths are rejected; use paths relative to workspace".to_string());
        }
        let mut out = self.workspace_root.clone();
        for comp in rel_path.components() {
            match comp {
                Component::CurDir => {}
                Component::Normal(part) => {
                    if part == ".git" || part == ".hippo-state" {
                        return Err(
                            "access to .git and .hippo-state is restricted in guestd".to_string()
                        );
                    }
                    out.push(part);
                }
                Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                    return Err("path traversal outside guest workspace is denied".to_string());
                }
            }
        }
        Ok(out)
    }

    fn handle_exec(
        &self,
        program: &str,
        args: &[String],
        cwd: Option<&str>,
        timeout_secs: Option<u64>,
    ) -> GuestResponse {
        let work_dir = match cwd {
            Some(rel) if !rel.trim().is_empty() => match self.resolve_confined_path(rel) {
                Ok(p) => p,
                Err(msg) => return GuestResponse::Error { message: msg },
            },
            _ => self.workspace_root.clone(),
        };

        let mut cmd = Command::new(program);
        cmd.args(args)
            .current_dir(&work_dir)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) => {
                return GuestResponse::Error {
                    message: format!("failed to spawn '{program}': {e}"),
                };
            }
        };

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

        let (exit_code, timed_out) = if let Some(secs) = timeout_secs {
            let deadline = Instant::now() + Duration::from_secs(secs.max(1));
            loop {
                match child.try_wait() {
                    Ok(Some(status)) => break (status.code().unwrap_or(-1), false),
                    Ok(None) => {
                        if Instant::now() >= deadline {
                            let _ = child.kill();
                            let _ = child.wait();
                            break (124, true);
                        }
                        thread::sleep(Duration::from_millis(15));
                    }
                    Err(e) => {
                        return GuestResponse::Error {
                            message: format!("wait failed: {e}"),
                        };
                    }
                }
            }
        } else {
            match child.wait() {
                Ok(status) => (status.code().unwrap_or(-1), false),
                Err(e) => {
                    return GuestResponse::Error {
                        message: format!("wait failed: {e}"),
                    };
                }
            }
        };

        let stdout = String::from_utf8_lossy(&stdout_reader.join().unwrap_or_default()).to_string();
        let stderr = String::from_utf8_lossy(&stderr_reader.join().unwrap_or_default()).to_string();

        GuestResponse::ExecResult {
            exit_code,
            stdout,
            stderr,
            timed_out,
        }
    }
}

/// Typed host-side RPC client talking to `hippo-guestd` over any stream (`TcpStream`,
/// `UnixStream`, or `virtio-vsock` bridge).
pub struct GuestClient<S> {
    stream: S,
}

impl<S: Read + Write> GuestClient<S> {
    pub fn new(stream: S) -> Self {
        Self { stream }
    }

    pub fn call(&mut self, req: &GuestRequest) -> io::Result<GuestResponse> {
        write_frame(&mut self.stream, req)?;
        read_frame(&mut self.stream)?.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "hippo-guestd closed connection before sending response",
            )
        })
    }

    pub fn ping(&mut self) -> io::Result<GuestResponse> {
        self.call(&GuestRequest::Ping)
    }

    pub fn exec(
        &mut self,
        program: impl Into<String>,
        args: Vec<String>,
        cwd: Option<String>,
        timeout_secs: Option<u64>,
    ) -> io::Result<GuestResponse> {
        self.call(&GuestRequest::Exec {
            program: program.into(),
            args,
            cwd,
            timeout_secs,
        })
    }

    pub fn read_file(&mut self, path: impl Into<String>) -> io::Result<GuestResponse> {
        self.call(&GuestRequest::ReadFile { path: path.into() })
    }

    pub fn write_file(
        &mut self,
        path: impl Into<String>,
        contents: impl Into<String>,
    ) -> io::Result<GuestResponse> {
        self.call(&GuestRequest::WriteFile {
            path: path.into(),
            contents: contents.into(),
        })
    }
}

impl GuestClient<TcpStream> {
    pub fn connect_tcp(addr: impl std::net::ToSocketAddrs) -> io::Result<Self> {
        let stream = TcpStream::connect(addr)?;
        Ok(Self::new(stream))
    }
}

/// Runs a multi-client TCP RPC server for `hippo-guestd` until `shutdown` becomes `true`.
pub fn serve_tcp_listener(
    listener: TcpListener,
    daemon: Arc<GuestDaemon>,
    shutdown: Arc<AtomicBool>,
) -> io::Result<()> {
    listener.set_nonblocking(true)?;
    while !shutdown.load(Ordering::SeqCst) {
        match listener.accept() {
            Ok((mut stream, _peer)) => {
                if shutdown.load(Ordering::SeqCst) {
                    break;
                }
                let _ = stream.set_nonblocking(false);
                let d = Arc::clone(&daemon);
                thread::spawn(move || {
                    let _ = d.serve_stream(&mut stream);
                });
            }
            Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(10));
            }
            Err(_) => {
                thread::sleep(Duration::from_millis(20));
            }
        }
    }
    Ok(())
}

#[cfg(unix)]
pub mod unix_transport {
    use super::*;
    use std::os::unix::net::{UnixListener, UnixStream};

    impl GuestClient<UnixStream> {
        pub fn connect_unix(path: impl AsRef<Path>) -> io::Result<Self> {
            let stream = UnixStream::connect(path)?;
            Ok(Self::new(stream))
        }
    }

    /// Runs a multi-client Unix domain socket server (used for `libkrun` / `Virtualization.framework`
    /// `virtio-vsock` host bridges) until `shutdown` becomes `true`.
    pub fn serve_unix_listener(
        listener: UnixListener,
        daemon: Arc<GuestDaemon>,
        shutdown: Arc<AtomicBool>,
    ) -> io::Result<()> {
        listener.set_nonblocking(true)?;
        while !shutdown.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((mut stream, _addr)) => {
                    if shutdown.load(Ordering::SeqCst) {
                        break;
                    }
                    let _ = stream.set_nonblocking(false);
                    let d = Arc::clone(&daemon);
                    thread::spawn(move || {
                        let _ = d.serve_stream(&mut stream);
                    });
                }
                Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => {
                    thread::sleep(Duration::from_millis(20));
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn framing_roundtrips_and_rejects_oversized_headers() {
        let mut buf = Vec::new();
        write_frame(&mut buf, &GuestRequest::Ping).unwrap();
        let mut cursor = Cursor::new(buf);
        let decoded: Option<GuestRequest> = read_frame(&mut cursor).unwrap();
        assert_eq!(decoded, Some(GuestRequest::Ping));
        assert_eq!(read_frame::<_, GuestRequest>(&mut cursor).unwrap(), None);

        // Oversized frame header (> 16 MiB) must be rejected immediately
        let huge_len = (MAX_FRAME_BYTES as u32) + 1;
        let mut bad_cursor = Cursor::new(huge_len.to_be_bytes().to_vec());
        let err = read_frame::<_, GuestRequest>(&mut bad_cursor).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn guestd_rejects_path_traversal_and_serves_tcp_rpc_lifecycle() {
        let tmp = std::env::temp_dir().join(format!("hippo-guestd-tcp-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();

        let daemon = Arc::new(GuestDaemon::new(&tmp).unwrap());
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let shutdown = Arc::new(AtomicBool::new(false));
        let shutdown_bg = Arc::clone(&shutdown);
        let daemon_bg = Arc::clone(&daemon);

        let srv = thread::spawn(move || {
            serve_tcp_listener(listener, daemon_bg, shutdown_bg).unwrap();
        });

        let mut client = GuestClient::connect_tcp(addr).unwrap();

        // 1. Ping
        assert!(matches!(client.ping().unwrap(), GuestResponse::Pong { .. }));

        // 2. Write & read confined file
        assert_eq!(
            client
                .write_file("sub/hello.txt", "hello guestd\n")
                .unwrap(),
            GuestResponse::FileWritten {
                path: "sub/hello.txt".into(),
                bytes_written: 13,
            }
        );
        assert_eq!(
            client.read_file("sub/hello.txt").unwrap(),
            GuestResponse::FileContent {
                path: "sub/hello.txt".into(),
                contents: "hello guestd\n".into(),
            }
        );

        // 3. Reject path traversal & absolute paths
        assert!(matches!(
            client.read_file("../outside.txt").unwrap(),
            GuestResponse::Error { .. }
        ));
        assert!(matches!(
            client.write_file("/etc/evil.txt", "nope").unwrap(),
            GuestResponse::Error { .. }
        ));

        // 4. Execute command inside confined subdir
        let exec_resp = if cfg!(target_os = "windows") {
            client
                .exec(
                    "cmd.exe",
                    vec!["/C".into(), "type hello.txt".into()],
                    Some("sub".into()),
                    Some(10),
                )
                .unwrap()
        } else {
            client
                .exec(
                    "/bin/cat",
                    vec!["hello.txt".into()],
                    Some("sub".into()),
                    Some(10),
                )
                .unwrap()
        };
        match exec_resp {
            GuestResponse::ExecResult {
                exit_code,
                stdout,
                timed_out,
                ..
            } => {
                assert_eq!(exit_code, 0);
                assert!(!timed_out);
                assert!(stdout.contains("hello guestd"));
            }
            other => panic!("unexpected exec response: {other:?}"),
        }

        // 5. Timeout enforcement
        #[cfg(not(target_os = "windows"))]
        {
            let timed = client
                .exec("/bin/sleep", vec!["5".into()], None, Some(1))
                .unwrap();
            assert!(matches!(
                timed,
                GuestResponse::ExecResult {
                    exit_code: 124,
                    timed_out: true,
                    ..
                }
            ));
        }

        drop(client);
        shutdown.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(addr);
        srv.join().unwrap();
        let _ = fs::remove_dir_all(&tmp);
    }

    #[cfg(unix)]
    #[test]
    fn guestd_serves_unix_socket_vsock_bridge_transport() {
        use std::os::unix::net::{UnixListener, UnixStream};

        let tmp = std::env::temp_dir().join(format!("hippo-guestd-unix-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();
        let sock_path = tmp.join("guestd.sock");

        let daemon = Arc::new(GuestDaemon::new(&tmp).unwrap());
        let listener = UnixListener::bind(&sock_path).unwrap();
        let shutdown = Arc::new(AtomicBool::new(false));
        let shutdown_bg = Arc::clone(&shutdown);
        let daemon_bg = Arc::clone(&daemon);

        let srv = thread::spawn(move || {
            unix_transport::serve_unix_listener(listener, daemon_bg, shutdown_bg).unwrap();
        });

        let mut client = GuestClient::connect_unix(&sock_path).unwrap();
        match client.ping().unwrap() {
            GuestResponse::Pong { guest_version, .. } => {
                assert!(!guest_version.is_empty());
            }
            other => panic!("unexpected ping response: {other:?}"),
        }

        drop(client);
        shutdown.store(true, Ordering::SeqCst);
        let _ = UnixStream::connect(&sock_path);
        srv.join().unwrap();
        let _ = fs::remove_dir_all(&tmp);
    }
}
