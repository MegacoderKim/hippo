use hippo_guestd::{serve_tcp_listener, GuestClient, GuestDaemon, GuestRequest, GuestResponse};
use std::io;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::Path;
#[cfg(unix)]
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};

/// Transport endpoint for talking to a `hippo-guestd` daemon inside a micro-VM or local bridge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GuestEndpoint {
    Tcp(SocketAddr),
    #[cfg(unix)]
    Unix(PathBuf),
}

impl GuestEndpoint {
    pub fn display_uri(&self) -> String {
        match self {
            GuestEndpoint::Tcp(addr) => format!("tcp://{addr}"),
            #[cfg(unix)]
            GuestEndpoint::Unix(path) => format!("unix://{}", path.display()),
        }
    }

    /// Sends a single framed RPC request to this endpoint and returns the response.
    pub fn call(&self, req: &GuestRequest) -> io::Result<GuestResponse> {
        match self {
            GuestEndpoint::Tcp(addr) => {
                let mut client = GuestClient::connect_tcp(addr)?;
                client.call(req)
            }
            #[cfg(unix)]
            GuestEndpoint::Unix(path) => {
                let mut client = GuestClient::connect_unix(path)?;
                client.call(req)
            }
        }
    }
}

/// Manages a live local `hippo-guestd` RPC endpoint bound to a CoW branch directory,
/// mirroring the exact framed protocol used over `virtio-vsock` Unix socket bridges.
pub struct LocalGuestBridge {
    endpoint: GuestEndpoint,
    shutdown: Arc<AtomicBool>,
    join_handle: Option<JoinHandle<()>>,
    #[cfg(unix)]
    cleanup_socket: Option<PathBuf>,
}

impl LocalGuestBridge {
    /// Spawns a background `hippo-guestd` RPC server rooted at `branch_dir`.
    /// Uses a Unix domain socket under `runtime_dir/guestd.sock` on Unix (matching `libkrun`
    /// vsock-to-Unix bridging) and loopback TCP `127.0.0.1:0` on Windows.
    pub fn start(branch_dir: impl AsRef<Path>, runtime_dir: impl AsRef<Path>) -> io::Result<Self> {
        let daemon = Arc::new(GuestDaemon::new(branch_dir)?);
        let shutdown = Arc::new(AtomicBool::new(false));

        #[cfg(unix)]
        {
            use std::os::unix::net::UnixListener;
            use std::time::{SystemTime, UNIX_EPOCH};
            std::fs::create_dir_all(runtime_dir.as_ref())?;
            let preferred = std::fs::canonicalize(runtime_dir.as_ref())?.join("guestd.sock");
            // macOS sockaddr_un.sun_path is limited to 104 bytes (SUN_LEN); fall back to a short
            // /tmp socket path when the workspace path is deeply nested.
            let sock_path = if preferred.as_os_str().len() < 96 {
                preferred
            } else {
                let nanos = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_nanos())
                    .unwrap_or(0);
                PathBuf::from(format!(
                    "/tmp/hippo-gd-{}-{}.sock",
                    std::process::id(),
                    nanos
                ))
            };
            if sock_path.exists() {
                let _ = std::fs::remove_file(&sock_path);
            }
            let listener = UnixListener::bind(&sock_path)?;
            let shutdown_bg = Arc::clone(&shutdown);
            let handle = thread::spawn(move || {
                let _ = hippo_guestd::unix_transport::serve_unix_listener(
                    listener,
                    daemon,
                    shutdown_bg,
                );
            });
            Ok(Self {
                endpoint: GuestEndpoint::Unix(sock_path.clone()),
                shutdown,
                join_handle: Some(handle),
                cleanup_socket: Some(sock_path),
            })
        }

        #[cfg(not(unix))]
        {
            let _ = runtime_dir;
            let listener = TcpListener::bind("127.0.0.1:0")?;
            let addr = listener.local_addr()?;
            let shutdown_bg = Arc::clone(&shutdown);
            let handle = thread::spawn(move || {
                let _ = serve_tcp_listener(listener, daemon, shutdown_bg);
            });
            Ok(Self {
                endpoint: GuestEndpoint::Tcp(addr),
                shutdown,
                join_handle: Some(handle),
            })
        }
    }

    pub fn endpoint(&self) -> &GuestEndpoint {
        &self.endpoint
    }

    pub fn call(&self, req: &GuestRequest) -> io::Result<GuestResponse> {
        self.endpoint.call(req)
    }

    pub fn stop(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        match &self.endpoint {
            GuestEndpoint::Tcp(addr) => {
                let _ = TcpStream::connect(addr);
            }
            #[cfg(unix)]
            GuestEndpoint::Unix(path) => {
                let _ = std::os::unix::net::UnixStream::connect(path);
            }
        }
        if let Some(h) = self.join_handle.take() {
            let _ = h.join();
        }
        #[cfg(unix)]
        if let Some(sock) = self.cleanup_socket.take() {
            let _ = std::fs::remove_file(sock);
        }
    }
}

impl Drop for LocalGuestBridge {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(unix)]
#[allow(dead_code)]
fn _keep_tcp_imports_used_on_unix() {
    let _ = (
        std::any::type_name::<TcpListener>(),
        std::any::type_name::<TcpStream>(),
        serve_tcp_listener as fn(TcpListener, Arc<GuestDaemon>, Arc<AtomicBool>) -> io::Result<()>,
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn local_guest_bridge_executes_framed_rpc_against_branch() {
        let tmp = std::env::temp_dir().join(format!("hippo-bridge-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let branch = tmp.join("branch");
        let runtime = tmp.join("runtime");
        fs::create_dir_all(&branch).unwrap();

        let mut bridge = LocalGuestBridge::start(&branch, &runtime).unwrap();
        assert!(!bridge.endpoint().display_uri().is_empty());

        assert!(matches!(
            bridge.call(&GuestRequest::Ping).unwrap(),
            GuestResponse::Pong { .. }
        ));
        assert!(matches!(
            bridge
                .call(&GuestRequest::WriteFile {
                    path: "notes.txt".into(),
                    contents: "via-guestd\n".into(),
                })
                .unwrap(),
            GuestResponse::FileWritten {
                bytes_written: 11,
                ..
            }
        ));
        assert_eq!(
            bridge
                .call(&GuestRequest::ReadFile {
                    path: "notes.txt".into(),
                })
                .unwrap(),
            GuestResponse::FileContent {
                path: "notes.txt".into(),
                contents: "via-guestd\n".into(),
            }
        );

        bridge.stop();
        let _ = fs::remove_dir_all(&tmp);
    }

    #[cfg(unix)]
    #[test]
    fn local_guest_bridge_handles_deep_paths_exceeding_unix_sun_len() {
        let tmp = std::env::temp_dir().join(format!("hippo-deep-sock-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let branch = tmp.join("branch");
        let deep_runtime = tmp
            .join("very-long-directory-segment-one")
            .join("very-long-directory-segment-two")
            .join("very-long-directory-segment-three")
            .join("sandbox-runtime");
        fs::create_dir_all(&branch).unwrap();

        let mut bridge = LocalGuestBridge::start(&branch, &deep_runtime).unwrap();
        assert!(matches!(
            bridge.call(&GuestRequest::Ping).unwrap(),
            GuestResponse::Pong { .. }
        ));
        bridge.stop();
        let _ = fs::remove_dir_all(&tmp);
    }
}
