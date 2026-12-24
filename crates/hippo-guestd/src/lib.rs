use serde::{Deserialize, Serialize};

/// Default `virtio-vsock` port inside the guest micro-VM where `hippo-guestd` listens.
pub const HIPPO_GUEST_VSOCK_PORT: u32 = 5190;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum GuestRequest {
    Ping,
    Exec {
        program: String,
        args: Vec<String>,
        cwd: Option<String>,
    },
    AccessibilitySnapshot,
    CaptureFramePng,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum GuestResponse {
    Pong {
        guest_version: String,
    },
    ExecResult {
        exit_code: i32,
        stdout: String,
        stderr: String,
    },
    Error {
        message: String,
    },
}
