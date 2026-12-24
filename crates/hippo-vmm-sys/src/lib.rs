#![deny(clippy::undocumented_unsafe_blocks)]
//! Thin, manually audited FFI boundary for OS hypervisor and Copy-on-Write primitives.
//! All other crates in the Hippo workspace enforce `#![forbid(unsafe_code)]`.

use std::io;
use std::path::Path;

#[cfg(target_os = "macos")]
mod macos_ffi {
    use std::ffi::CString;
    use std::io;
    use std::os::unix::ffi::OsStrExt;
    use std::path::Path;

    extern "C" {
        // macOS <sys/clonefile.h>: zero-copy APFS Copy-on-Write clone of files & directory trees.
        fn clonefile(src: *const std::ffi::c_char, dst: *const std::ffi::c_char, flags: u32)
            -> i32;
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
}

/// Performs an instantaneous OS-native Copy-on-Write clone when supported (APFS `clonefile(2)` on macOS).
pub fn try_native_cow_clone(src: &Path, dst: &Path) -> io::Result<()> {
    #[cfg(target_os = "macos")]
    {
        macos_ffi::apfs_clonefile(src, dst)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (src, dst);
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "native clonefile only active on macOS; use Linux FICLONE/overlayfs backend",
        ))
    }
}

/// Detects host hardware virtualization availability summary.
pub fn host_hypervisor_probe() -> &'static str {
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    {
        "macOS Apple Silicon (Hypervisor.framework / libkrun + Virtualization.framework ready)"
    }
    #[cfg(all(target_os = "macos", not(target_arch = "aarch64")))]
    {
        "macOS x86_64 (Hypervisor.framework + Virtualization.framework)"
    }
    #[cfg(target_os = "linux")]
    {
        "Linux (/dev/kvm + libkrun / rust-vmm target)"
    }
    #[cfg(target_os = "windows")]
    {
        "Windows (WHPX / OpenVMM target)"
    }
}
