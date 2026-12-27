pub mod guest_bridge;
pub mod libkrun_runner;
pub mod registry;
pub mod rootfs;
pub mod sandbox;

use hippo_core::{GuestOs, HippoError, Hippofile, MAX_CONCURRENT_MACOS_GUESTS};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum VmState {
    Created,
    Running,
    PausedCheckpointed,
    Stopped,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VmInstance {
    pub id: String,
    pub parent_id: Option<String>,
    pub spec: Hippofile,
    pub state: VmState,
    pub vsock_cid: u32,
}

/// Portable cross-OS hypervisor trait implemented by macOS (`libkrun` + `Virtualization.framework`),
/// Linux (`KVM`), and Windows (`WHPX / OpenVMM`).
pub trait VmBackend {
    fn backend_name(&self) -> &'static str;
    fn boot(&mut self, spec: Hippofile) -> Result<VmInstance, HippoError>;
    fn fork_checkpoint(
        &mut self,
        source_id: &str,
        branches: usize,
    ) -> Result<Vec<VmInstance>, HippoError>;
    fn stop(&mut self, vm_id: &str) -> Result<(), HippoError>;
}

/// Host admission & lifecycle scheduler enforcing the 2-VM macOS guest host kernel limit
/// while permitting unlimited Linux micro-VM branches.
#[derive(Default)]
pub struct LocalScheduler {
    instances: Vec<VmInstance>,
    next_cid: u32,
}

impl LocalScheduler {
    pub fn new() -> Self {
        Self {
            instances: Vec::new(),
            next_cid: 3, // CIDs 0, 1, 2 are reserved by virtio-vsock spec
        }
    }

    pub fn active_macos_guests(&self) -> usize {
        self.instances
            .iter()
            .filter(|vm| vm.state == VmState::Running && vm.spec.guest_os == GuestOs::Macos)
            .count()
    }

    fn check_admission(&self, guest_os: GuestOs, requested: usize) -> Result<(), HippoError> {
        if guest_os == GuestOs::Macos
            && self.active_macos_guests() + requested > MAX_CONCURRENT_MACOS_GUESTS
        {
            return Err(HippoError::PlatformLimit(format!(
                "Virtualization.framework host kernel limit permits at most {} concurrent macOS guest VMs (active: {}, requested: {}). Use Linux micro-VMs (libkrun) for N-way parallel agent branching.",
                MAX_CONCURRENT_MACOS_GUESTS,
                self.active_macos_guests(),
                requested
            )));
        }
        Ok(())
    }
}

impl VmBackend for LocalScheduler {
    fn backend_name(&self) -> &'static str {
        hippo_vmm_sys::host_hypervisor_probe()
    }

    fn boot(&mut self, spec: Hippofile) -> Result<VmInstance, HippoError> {
        spec.validate()?;
        self.check_admission(spec.guest_os, 1)?;
        let cid = self.next_cid;
        self.next_cid += 1;
        let inst = VmInstance {
            id: format!("{}-{}", spec.name, cid),
            parent_id: None,
            spec,
            state: VmState::Running,
            vsock_cid: cid,
        };
        self.instances.push(inst.clone());
        Ok(inst)
    }

    fn fork_checkpoint(
        &mut self,
        source_id: &str,
        branches: usize,
    ) -> Result<Vec<VmInstance>, HippoError> {
        let src = self
            .instances
            .iter()
            .find(|v| v.id == source_id)
            .cloned()
            .ok_or_else(|| HippoError::Validation(format!("unknown VM '{source_id}'")))?;
        self.check_admission(src.spec.guest_os, branches)?;

        let mut out = Vec::with_capacity(branches);
        for idx in 0..branches {
            let cid = self.next_cid;
            self.next_cid += 1;
            let mut branch_spec = src.spec.clone();
            branch_spec.name = format!("{}-branch-{}", src.spec.name, idx + 1);
            let forked = VmInstance {
                id: format!("{}-b{}", src.id, idx + 1),
                parent_id: Some(src.id.clone()),
                spec: branch_spec,
                state: VmState::Running,
                vsock_cid: cid,
            };
            self.instances.push(forked.clone());
            out.push(forked);
        }
        Ok(out)
    }

    fn stop(&mut self, vm_id: &str) -> Result<(), HippoError> {
        let vm = self
            .instances
            .iter_mut()
            .find(|v| v.id == vm_id)
            .ok_or_else(|| HippoError::Validation(format!("unknown VM '{vm_id}'")))?;
        vm.state = VmState::Stopped;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hippo_core::{EgressDefault, NetworkPolicy, VmmEngine, WorkspaceConfig, WorkspaceMode};

    fn sample_spec(guest_os: GuestOs, engine: VmmEngine) -> Hippofile {
        Hippofile {
            name: "agent".into(),
            guest_os,
            engine,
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
            rootfs: None,
            secrets: vec![],
        }
    }

    #[test]
    fn enforces_two_macos_guest_limit_but_allows_many_linux_branches() {
        let mut sched = LocalScheduler::new();
        let m1 = sched
            .boot(sample_spec(GuestOs::Macos, VmmEngine::MacosVz))
            .unwrap();
        let _m2 = sched
            .boot(sample_spec(GuestOs::Macos, VmmEngine::MacosVz))
            .unwrap();
        assert!(sched.fork_checkpoint(&m1.id, 1).is_err());

        let linux_root = sched
            .boot(sample_spec(GuestOs::Linux, VmmEngine::Libkrun))
            .unwrap();
        let branches = sched.fork_checkpoint(&linux_root.id, 8).unwrap();
        assert_eq!(branches.len(), 8);
    }
}
