use hippo_core::{GuestOs, HippoError, Hippofile};
use hippo_guestd::HIPPO_GUEST_VSOCK_PORT;
use hippo_vmm_sys::{LibkrunRuntime, LibkrunVmConfig};
use serde::{Deserialize, Serialize};
use std::io;
use std::path::{Path, PathBuf};

/// Readiness status of the Linux rootfs declared in `Hippofile.toml` `[rootfs]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RootfsStatus {
    Ready(PathBuf),
    MissingPath(PathBuf),
    ImageNotStaged {
        image: String,
        expected_dir: PathBuf,
    },
    NotConfigured,
}

/// Serializable launch specification passed to the `hippo __libkrun-enter` child process.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LibkrunLaunchSpec {
    pub vcpus: u8,
    pub memory_mib: u32,
    pub rootfs_dir: PathBuf,
    pub workspace_virtiofs_tag: Option<String>,
    pub workspace_host_dir: Option<PathBuf>,
    pub vsock_port: Option<u32>,
    pub vsock_unix_socket: Option<PathBuf>,
    pub workdir: String,
    pub exec_path: String,
    pub argv: Vec<String>,
    pub envp: Vec<String>,
}

impl From<LibkrunLaunchSpec> for LibkrunVmConfig {
    fn from(s: LibkrunLaunchSpec) -> Self {
        Self {
            vcpus: s.vcpus,
            memory_mib: s.memory_mib,
            rootfs_dir: s.rootfs_dir,
            workspace_virtiofs_tag: s.workspace_virtiofs_tag,
            workspace_host_dir: s.workspace_host_dir,
            vsock_port: s.vsock_port,
            vsock_unix_socket: s.vsock_unix_socket,
            workdir: s.workdir,
            exec_path: s.exec_path,
            argv: s.argv,
            envp: s.envp,
        }
    }
}

/// Checks whether a local Linux rootfs directory is staged and ready for `libkrun` boot.
pub fn inspect_rootfs(spec: &Hippofile, workspace_root: &Path) -> RootfsStatus {
    let Some(ref rootfs) = spec.rootfs else {
        return RootfsStatus::NotConfigured;
    };
    if let Some(ref raw_path) = rootfs.rootfs_path {
        let p = PathBuf::from(raw_path);
        let resolved = if p.is_absolute() {
            p
        } else {
            workspace_root.join(p)
        };
        if resolved.is_dir() {
            return RootfsStatus::Ready(resolved);
        }
        return RootfsStatus::MissingPath(resolved);
    }
    if let Some(ref image) = rootfs.image {
        let slug: String = image
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                    c.to_ascii_lowercase()
                } else {
                    '-'
                }
            })
            .collect();
        let expected_dir = workspace_root
            .join(".hippo-state")
            .join("rootfs")
            .join(slug.trim_matches('-'));
        if expected_dir.is_dir() {
            return RootfsStatus::Ready(expected_dir);
        }
        return RootfsStatus::ImageNotStaged {
            image: image.clone(),
            expected_dir,
        };
    }
    RootfsStatus::NotConfigured
}

/// Assembles a zero-trust `LibkrunLaunchSpec` from a validated `Hippofile`, mounting `branch_dir`
/// via `virtiofs`, bridging `virtio-vsock` to `runtime_dir/vsock.sock`, and passing ONLY scrubbed
/// placeholder environment variables into the guest.
pub fn build_libkrun_launch_spec(
    spec: &Hippofile,
    rootfs_dir: &Path,
    branch_dir: &Path,
    runtime_dir: &Path,
    guest_safe_env: &[(String, String)],
    exec_path: &str,
    argv: &[String],
) -> Result<LibkrunLaunchSpec, HippoError> {
    spec.validate()?;
    if spec.guest_os != GuestOs::Linux {
        return Err(HippoError::Validation(
            "libkrun micro-VM boot requires guest_os = 'linux'".into(),
        ));
    }

    let vsock_port = spec
        .rootfs
        .as_ref()
        .and_then(|r| r.vsock_port)
        .unwrap_or(HIPPO_GUEST_VSOCK_PORT);

    let mut envp = vec![
        "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".to_string(),
        "HOME=/root".to_string(),
        "TERM=xterm-256color".to_string(),
        "HIPPO_MICROVM=1".to_string(),
    ];
    for (k, v) in guest_safe_env {
        envp.push(format!("{k}={v}"));
    }

    Ok(LibkrunLaunchSpec {
        vcpus: spec.vcpus,
        memory_mib: spec.memory_mib,
        rootfs_dir: rootfs_dir.to_path_buf(),
        workspace_virtiofs_tag: Some("workspace".to_string()),
        workspace_host_dir: Some(branch_dir.to_path_buf()),
        vsock_port: Some(vsock_port),
        vsock_unix_socket: Some(runtime_dir.join("vsock.sock")),
        workdir: spec.workspace.guest_mount.clone(),
        exec_path: exec_path.to_string(),
        argv: argv.to_vec(),
        envp,
    })
}

/// Loads `libkrun` dynamically and enters the micro-VM in the current process.
/// Callers should run this inside a dedicated helper child process (`hippo __libkrun-enter`).
pub fn enter_libkrun_microvm(launch: LibkrunLaunchSpec) -> io::Result<()> {
    let runtime = LibkrunRuntime::load()?;
    let cfg: LibkrunVmConfig = launch.into();
    runtime.boot_microvm(&cfg)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hippo_core::{
        EgressDefault, NetworkPolicy, RootfsConfig, VmmEngine, WorkspaceConfig, WorkspaceMode,
    };
    use std::fs;

    fn linux_spec(rootfs: Option<RootfsConfig>) -> Hippofile {
        Hippofile {
            name: "krun-test".into(),
            guest_os: GuestOs::Linux,
            engine: VmmEngine::Libkrun,
            vcpus: 2,
            memory_mib: 1024,
            workspace: WorkspaceConfig {
                host_path: ".".into(),
                guest_mount: "/workspace".into(),
                mode: WorkspaceMode::Cow,
            },
            network: NetworkPolicy {
                default_policy: EgressDefault::Deny,
                allow_domains: vec![],
            },
            rootfs,
            secrets: vec![],
        }
    }

    #[test]
    fn inspects_rootfs_states_and_builds_scrubbed_libkrun_launch_spec() {
        let tmp = std::env::temp_dir().join(format!("hippo-krun-spec-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let rootfs_dir = tmp.join("my-rootfs");
        fs::create_dir_all(&rootfs_dir).unwrap();

        assert_eq!(
            inspect_rootfs(&linux_spec(None), &tmp),
            RootfsStatus::NotConfigured
        );

        let spec_with_path = linux_spec(Some(RootfsConfig {
            image: None,
            rootfs_path: Some("my-rootfs".into()),
            guestd_path: Some("/usr/local/bin/hippo-guestd".into()),
            vsock_port: Some(5190),
        }));
        assert_eq!(
            inspect_rootfs(&spec_with_path, &tmp),
            RootfsStatus::Ready(rootfs_dir.clone())
        );

        let launch = build_libkrun_launch_spec(
            &spec_with_path,
            &rootfs_dir,
            &tmp.join("branch"),
            &tmp.join("runtime"),
            &[("AI_API_KEY".into(), "hippo_placeholder_ai_1".into())],
            "/usr/local/bin/hippo-guestd",
            &["--workspace".into(), "/workspace".into()],
        )
        .unwrap();

        assert_eq!(launch.vcpus, 2);
        assert_eq!(launch.memory_mib, 1024);
        assert_eq!(launch.vsock_port, Some(5190));
        assert_eq!(launch.workspace_virtiofs_tag.as_deref(), Some("workspace"));
        assert!(launch
            .envp
            .iter()
            .any(|e| e == "AI_API_KEY=hippo_placeholder_ai_1"));

        let _ = fs::remove_dir_all(&tmp);
    }
}
