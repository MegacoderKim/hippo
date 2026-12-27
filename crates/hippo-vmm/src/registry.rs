use crate::{VmInstance, VmState};
use hippo_core::{GuestOs, HippoError, Hippofile, MAX_CONCURRENT_MACOS_GUESTS};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PersistedVm {
    pub instance: VmInstance,
    pub branch_name: Option<String>,
    pub guestd_endpoint: Option<String>,
    pub created_unix_secs: u64,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct VmRegistryState {
    next_cid: u32,
    vms: Vec<PersistedVm>,
}

/// Persistent host VM registry backed by `<workspace>/.hippo-state/vms.json`.
/// Tracks active & stopped VM instances across CLI and MCP invocations while enforcing
/// the 2-VM macOS guest host kernel limit.
pub struct VmRegistry {
    state_file: PathBuf,
}

impl VmRegistry {
    pub fn new(workspace_root: impl AsRef<Path>) -> io::Result<Self> {
        let root = fs::canonicalize(workspace_root.as_ref())?;
        Ok(Self {
            state_file: root.join(".hippo-state").join("vms.json"),
        })
    }

    fn load_state(&self) -> io::Result<VmRegistryState> {
        if !self.state_file.exists() {
            return Ok(VmRegistryState {
                next_cid: 3,
                vms: Vec::new(),
            });
        }
        let raw = fs::read_to_string(&self.state_file)?;
        let mut st: VmRegistryState = serde_json::from_str(&raw)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        if st.next_cid < 3 {
            st.next_cid = 3;
        }
        Ok(st)
    }

    fn save_state(&self, state: &VmRegistryState) -> io::Result<()> {
        if let Some(parent) = self.state_file.parent() {
            fs::create_dir_all(parent)?;
        }
        let bytes = serde_json::to_vec_pretty(state).map_err(io::Error::other)?;
        fs::write(&self.state_file, bytes)
    }

    pub fn list(&self) -> io::Result<Vec<PersistedVm>> {
        Ok(self.load_state()?.vms)
    }

    pub fn get(&self, vm_id: &str) -> io::Result<Option<PersistedVm>> {
        Ok(self
            .load_state()?
            .vms
            .into_iter()
            .find(|v| v.instance.id == vm_id))
    }

    pub fn active_macos_guests(&self) -> io::Result<usize> {
        let st = self.load_state()?;
        Ok(st
            .vms
            .iter()
            .filter(|v| {
                v.instance.state == VmState::Running && v.instance.spec.guest_os == GuestOs::Macos
            })
            .count())
    }

    pub fn boot(
        &self,
        spec: Hippofile,
        branch_name: Option<String>,
        guestd_endpoint: Option<String>,
    ) -> Result<PersistedVm, HippoError> {
        spec.validate()?;
        let mut st = self.load_state().map_err(|source| HippoError::Io {
            path: self.state_file.display().to_string(),
            source,
        })?;

        let active_macos = st
            .vms
            .iter()
            .filter(|v| {
                v.instance.state == VmState::Running && v.instance.spec.guest_os == GuestOs::Macos
            })
            .count();

        if spec.guest_os == GuestOs::Macos && active_macos + 1 > MAX_CONCURRENT_MACOS_GUESTS {
            return Err(HippoError::PlatformLimit(format!(
                "Virtualization.framework host kernel limit permits at most {} concurrent macOS guest VMs (active: {}). Stop an existing macOS VM or use Linux micro-VMs (libkrun).",
                MAX_CONCURRENT_MACOS_GUESTS, active_macos
            )));
        }

        let cid = st.next_cid;
        st.next_cid += 1;
        let created_unix_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);

        let entry = PersistedVm {
            instance: VmInstance {
                id: format!("{}-{}", spec.name, cid),
                parent_id: None,
                spec,
                state: VmState::Running,
                vsock_cid: cid,
            },
            branch_name,
            guestd_endpoint,
            created_unix_secs,
        };
        st.vms.push(entry.clone());
        self.save_state(&st).map_err(|source| HippoError::Io {
            path: self.state_file.display().to_string(),
            source,
        })?;
        Ok(entry)
    }

    pub fn stop(&self, vm_id: &str) -> Result<PersistedVm, HippoError> {
        let mut st = self.load_state().map_err(|source| HippoError::Io {
            path: self.state_file.display().to_string(),
            source,
        })?;
        let vm = st
            .vms
            .iter_mut()
            .find(|v| v.instance.id == vm_id)
            .ok_or_else(|| HippoError::Validation(format!("unknown VM '{vm_id}'")))?;
        vm.instance.state = VmState::Stopped;
        let updated = vm.clone();
        self.save_state(&st).map_err(|source| HippoError::Io {
            path: self.state_file.display().to_string(),
            source,
        })?;
        Ok(updated)
    }

    /// Removes all stopped VM records from `.hippo-state/vms.json` and returns how many were pruned.
    pub fn prune_stopped(&self) -> io::Result<usize> {
        let mut st = self.load_state()?;
        let before = st.vms.len();
        st.vms.retain(|v| v.instance.state != VmState::Stopped);
        let removed = before - st.vms.len();
        if removed > 0 {
            self.save_state(&st)?;
        }
        Ok(removed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hippo_core::{EgressDefault, NetworkPolicy, VmmEngine, WorkspaceConfig, WorkspaceMode};

    fn macos_spec(name: &str) -> Hippofile {
        Hippofile {
            name: name.into(),
            guest_os: GuestOs::Macos,
            engine: VmmEngine::MacosVz,
            vcpus: 4,
            memory_mib: 4096,
            workspace: WorkspaceConfig {
                host_path: ".".into(),
                guest_mount: "/workspace".into(),
                mode: WorkspaceMode::Cow,
            },
            network: NetworkPolicy {
                default_policy: EgressDefault::Deny,
                allow_domains: vec![],
            },
            rootfs: None,
            secrets: vec![],
        }
    }

    #[test]
    fn registry_persists_vms_enforces_macos_limit_and_prunes_stopped() {
        let tmp = std::env::temp_dir().join(format!("hippo-vmreg-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();

        let reg = VmRegistry::new(&tmp).unwrap();
        let vm1 = reg
            .boot(macos_spec("mac"), Some("b1".into()), None)
            .unwrap();
        let _vm2 = reg
            .boot(macos_spec("mac"), Some("b2".into()), None)
            .unwrap();

        // Reloading from disk must still enforce the 2-macOS-guest limit!
        let reg2 = VmRegistry::new(&tmp).unwrap();
        assert!(reg2.boot(macos_spec("mac"), None, None).is_err());

        // Stopping vm1 frees a macOS slot
        reg2.stop(&vm1.instance.id).unwrap();
        assert_eq!(reg2.active_macos_guests().unwrap(), 1);
        let _vm3 = reg2.boot(macos_spec("mac"), None, None).unwrap();
        assert_eq!(reg2.prune_stopped().unwrap(), 1);
        assert_eq!(reg2.list().unwrap().len(), 2);

        let _ = fs::remove_dir_all(&tmp);
    }
}
