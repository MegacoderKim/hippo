#![deny(clippy::undocumented_unsafe_blocks)]
//! Thin, manually audited FFI boundary for OS hypervisor and Copy-on-Write primitives.
//! All other crates in the Hippo workspace enforce `#![forbid(unsafe_code)]`.

use std::io;
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostCapabilities {
    pub os_arch: &'static str,
    pub backend_summary: &'static str,
    pub hardware_virt_available: bool,
    pub native_cow_fs: &'static str,
}

#[cfg(target_os = "macos")]
mod macos_ffi {
    use std::ffi::CString;
    use std::io;
    use std::os::unix::ffi::OsStrExt;
    use std::path::Path;

    extern "C" {
        fn clonefile(src: *const std::ffi::c_char, dst: *const std::ffi::c_char, flags: u32)
            -> i32;
        fn sysctlbyname(
            name: *const std::ffi::c_char,
            oldp: *mut std::ffi::c_void,
            oldlenp: *mut usize,
            newp: *const std::ffi::c_void,
            newlen: usize,
        ) -> i32;
    }

    pub fn apfs_clonefile(src: &Path, dst: &Path) -> io::Result<()> {
        let c_src = CString::new(src.as_os_str().as_bytes())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "interior NUL in src path"))?;
        let c_dst = CString::new(dst.as_os_str().as_bytes())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "interior NUL in dst path"))?;

        // SAFETY: Both `c_src` and `c_dst` are valid NUL-terminated C strings that outlive
        // the synchronous `clonefile` libSystem syscall; flags = 0 requests default CoW semantics.
        let rc = unsafe { clonefile(c_src.as_ptr(), c_dst.as_ptr(), 0) };
        if rc == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    pub fn hypervisor_framework_supported() -> bool {
        let Ok(name) = CString::new("kern.hv_support") else {
            return false;
        };
        let mut val: i32 = 0;
        let mut size = std::mem::size_of::<i32>();
        // SAFETY: `name` is a valid NUL-terminated string, `val` and `size` point to properly
        // aligned stack storage for a 32-bit integer sysctl read, and `newp` is null (read-only).
        let rc = unsafe {
            sysctlbyname(
                name.as_ptr(),
                (&mut val as *mut i32).cast::<std::ffi::c_void>(),
                &mut size,
                std::ptr::null(),
                0,
            )
        };
        rc == 0 && val == 1
    }
}

#[cfg(target_os = "linux")]
mod linux_ffi {
    use std::fs::{self, File};
    use std::io;
    use std::os::unix::io::AsRawFd;
    use std::path::Path;

    // Linux <linux/fs.h> FICLONE ioctl request code on x86_64 & aarch64.
    const FICLONE: libc_ulong = 0x4004_9409;
    #[allow(non_camel_case_types)]
    type libc_ulong = std::ffi::c_ulong;

    extern "C" {
        fn ioctl(fd: std::ffi::c_int, request: libc_ulong, ...) -> std::ffi::c_int;
    }

    fn clone_single_file_reflink(src: &Path, dst: &Path) -> io::Result<()> {
        let src_file = File::open(src)?;
        let dst_file = File::create(dst)?;
        // SAFETY: Both `src_file` and `dst_file` are open valid file descriptors owned by this
        // scope; `FICLONE` takes the source fd by value as its third variadic integer argument.
        let rc = unsafe { ioctl(dst_file.as_raw_fd(), FICLONE, src_file.as_raw_fd()) };
        if rc == 0 {
            let perms = src_file.metadata()?.permissions();
            fs::set_permissions(dst, perms)?;
            Ok(())
        } else {
            let err = io::Error::last_os_error();
            let _ = fs::remove_file(dst);
            Err(err)
        }
    }

    pub fn reflink_clone_tree(src: &Path, dst: &Path) -> io::Result<()> {
        let meta = fs::symlink_metadata(src)?;
        if meta.is_file() {
            return clone_single_file_reflink(src, dst);
        }
        fs::create_dir_all(dst)?;
        for entry in fs::read_dir(src)? {
            let entry = entry?;
            let name = entry.file_name();
            if name == "target" || name == ".hippo-state" {
                continue;
            }
            let s = entry.path();
            let d = dst.join(name);
            let emeta = fs::symlink_metadata(&s)?;
            if emeta.is_dir() {
                reflink_clone_tree(&s, &d)?;
            } else if emeta.is_file() {
                clone_single_file_reflink(&s, &d)?;
            }
        }
        Ok(())
    }

    pub fn kvm_available() -> bool {
        Path::new("/dev/kvm").exists()
    }
}

/// Performs an instantaneous OS-native Copy-on-Write clone when supported:
/// - macOS: APFS `clonefile(2)` directory/file zero-copy clone
/// - Linux: `FICLONE` `ioctl` reflink tree clone (Btrfs / XFS / bcachefs)
pub fn try_native_cow_clone(src: &Path, dst: &Path) -> io::Result<()> {
    #[cfg(target_os = "macos")]
    {
        macos_ffi::apfs_clonefile(src, dst)
    }
    #[cfg(target_os = "linux")]
    {
        linux_ffi::reflink_clone_tree(src, dst)
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = (src, dst);
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "native CoW clone requires macOS APFS or Linux FICLONE filesystem",
        ))
    }
}

/// Probes host OS virtualization support and Copy-on-Write filesystem drivers.
pub fn probe_host_capabilities() -> HostCapabilities {
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    {
        HostCapabilities {
            os_arch: "macos-aarch64",
            backend_summary:
                "macOS Apple Silicon (Hypervisor.framework / libkrun + Virtualization.framework)",
            hardware_virt_available: macos_ffi::hypervisor_framework_supported(),
            native_cow_fs: "APFS clonefile(2)",
        }
    }
    #[cfg(all(target_os = "macos", not(target_arch = "aarch64")))]
    {
        HostCapabilities {
            os_arch: "macos-x86_64",
            backend_summary: "macOS x86_64 (Hypervisor.framework + Virtualization.framework)",
            hardware_virt_available: macos_ffi::hypervisor_framework_supported(),
            native_cow_fs: "APFS clonefile(2)",
        }
    }
    #[cfg(target_os = "linux")]
    {
        HostCapabilities {
            os_arch: std::env::consts::ARCH,
            backend_summary: "Linux (/dev/kvm + libkrun / rust-vmm)",
            hardware_virt_available: linux_ffi::kvm_available(),
            native_cow_fs: "Linux FICLONE ioctl reflink (Btrfs/XFS)",
        }
    }
    #[cfg(target_os = "windows")]
    {
        HostCapabilities {
            os_arch: std::env::consts::ARCH,
            backend_summary: "Windows (WHPX / HCS + OpenVMM)",
            hardware_virt_available: false,
            native_cow_fs: "User-space copy fallback (ReFS BlockClone planned)",
        }
    }
}

/// Detects host hardware virtualization availability summary.
pub fn host_hypervisor_probe() -> &'static str {
    probe_host_capabilities().backend_summary
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probes_host_capabilities_cleanly() {
        let caps = probe_host_capabilities();
        assert!(!caps.backend_summary.is_empty());
        assert!(!caps.os_arch.is_empty());
    }
}
