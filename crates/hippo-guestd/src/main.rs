use hippo_guestd::{serve_tcp_listener, GuestDaemon, HIPPO_GUEST_VSOCK_PORT};
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut workspace = PathBuf::from(".");
    let mut tcp_addr: Option<String> = None;
    #[cfg(unix)]
    let mut unix_path: Option<PathBuf> = None;

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--workspace" | "-w" => {
                let val = args.next().ok_or("missing value for --workspace")?;
                workspace = PathBuf::from(val);
            }
            "--tcp" => {
                let val = args.next().ok_or("missing value for --tcp")?;
                tcp_addr = Some(val);
            }
            #[cfg(unix)]
            "--unix" => {
                let val = args.next().ok_or("missing value for --unix")?;
                unix_path = Some(PathBuf::from(val));
            }
            "--help" | "-h" => {
                println!(
                    "hippo-guestd v{} — In-guest RPC daemon (default vsock port {})",
                    env!("CARGO_PKG_VERSION"),
                    HIPPO_GUEST_VSOCK_PORT
                );
                println!("Usage: hippo-guestd [--workspace <DIR>] [--tcp <ADDR:PORT>] [--unix <SOCK_PATH>]");
                return Ok(());
            }
            other => {
                return Err(format!("unknown argument '{other}' (pass --help for usage)").into());
            }
        }
    }

    let daemon = Arc::new(GuestDaemon::new(&workspace)?);
    let shutdown = Arc::new(AtomicBool::new(false));

    #[cfg(unix)]
    if let Some(sock) = unix_path {
        if sock.exists() {
            let _ = std::fs::remove_file(&sock);
        }
        let listener = std::os::unix::net::UnixListener::bind(&sock)?;
        eprintln!(
            "[hippo-guestd] listening on unix://{} (workspace: {})",
            sock.display(),
            daemon.workspace_root().display()
        );
        hippo_guestd::unix_transport::serve_unix_listener(listener, daemon, shutdown)?;
        return Ok(());
    }

    let bind_addr = tcp_addr.unwrap_or_else(|| format!("127.0.0.1:{HIPPO_GUEST_VSOCK_PORT}"));
    let listener = TcpListener::bind(&bind_addr)?;
    eprintln!(
        "[hippo-guestd] listening on tcp://{bind_addr} (workspace: {})",
        daemon.workspace_root().display()
    );
    serve_tcp_listener(listener, daemon, shutdown)?;
    Ok(())
}
