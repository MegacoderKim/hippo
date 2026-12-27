#![deny(clippy::undocumented_unsafe_blocks)]
//! Thin, manually audited FFI boundary for OS hypervisor and Copy-on-Write primitives.
//! All other crates in the Hippo workspace enforce `#![forbid(unsafe_code)]`.

use std::io;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostCapabilities {
    pub os_arch: &'static str,
    pub backend_summary: &'static str,
    pub hardware_virt_available: bool,
    pub native_cow_fs: &'static str,
    pub libkrun_library: Option<String>,
}

/// Configuration for launching a hardware-isolated Linux micro-VM via `libkrun`.
#[derive(Debug, Clone)]
pub struct LibkrunVmConfig {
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

    /// Performs an APFS CoW clone of `src` to `dst`.
    /// When cloning a workspace directory into a nested worktree (e.g. `.hippo-state/worktrees/<name>`)
    /// or when `.hippo-state`/`target` exist at the top level, clones each top-level entry individually
    /// via `clonefile(2)` so APFS never rejects the nested destination with `EINVAL` and skips state/build dirs.
    pub fn apfs_clone_tree(src: &Path, dst: &Path) -> io::Result<()> {
        let meta = std::fs::symlink_metadata(src)?;
        if !meta.is_dir() {
            return apfs_clonefile(src, dst);
        }
        let needs_entry_clone = dst.starts_with(src)
            || src.join(".hippo-state").exists()
            || src.join("target").exists();
        if !needs_entry_clone {
            return apfs_clonefile(src, dst);
        }

        std::fs::create_dir_all(dst)?;
        for entry in std::fs::read_dir(src)? {
            let entry = entry?;
            let name = entry.file_name();
            if name == ".hippo-state" || name == "target" {
                continue;
            }
            let s = entry.path();
            let d = dst.join(name);
            if let Err(err) = apfs_clonefile(&s, &d) {
                let _ = std::fs::remove_dir_all(dst);
                return Err(err);
            }
        }
        Ok(())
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

#[cfg(any(target_os = "macos", target_os = "linux"))]
mod libkrun_dl {
    use super::LibkrunVmConfig;
    use std::ffi::{c_char, c_int, c_void, CString};
    use std::io;
    use std::os::unix::ffi::OsStrExt;
    use std::path::Path;

    const RTLD_NOW: c_int = 0x2;
    #[cfg(target_os = "macos")]
    const RTLD_LOCAL: c_int = 0x4;
    #[cfg(target_os = "linux")]
    const RTLD_LOCAL: c_int = 0x0;

    extern "C" {
        fn dlopen(filename: *const c_char, flags: c_int) -> *mut c_void;
        fn dlsym(handle: *mut c_void, symbol: *const c_char) -> *mut c_void;
        fn dlclose(handle: *mut c_void) -> c_int;
    }

    type FnCreateCtx = unsafe extern "C" fn() -> i32;
    type FnFreeCtx = unsafe extern "C" fn(ctx_id: u32) -> i32;
    type FnSetVmConfig = unsafe extern "C" fn(ctx_id: u32, num_vcpus: u8, ram_mib: u32) -> i32;
    type FnSetRoot = unsafe extern "C" fn(ctx_id: u32, root_path: *const c_char) -> i32;
    type FnAddVirtiofs =
        unsafe extern "C" fn(ctx_id: u32, c_tag: *const c_char, c_path: *const c_char) -> i32;
    type FnAddVsockPort2 = unsafe extern "C" fn(
        ctx_id: u32,
        port: u32,
        c_filepath: *const c_char,
        listen: bool,
    ) -> i32;
    type FnSetWorkdir = unsafe extern "C" fn(ctx_id: u32, workdir_path: *const c_char) -> i32;
    type FnSetExec = unsafe extern "C" fn(
        ctx_id: u32,
        exec_path: *const c_char,
        argv: *const *const c_char,
        envp: *const *const c_char,
    ) -> i32;
    type FnStartEnter = unsafe extern "C" fn(ctx_id: u32) -> i32;

    fn candidate_library_paths() -> Vec<String> {
        let mut out = Vec::new();
        if let Ok(explicit) = std::env::var("HIPPO_LIBKRUN_PATH") {
            let trimmed = explicit.trim();
            if !trimmed.is_empty() {
                out.push(trimmed.to_string());
            }
        }
        #[cfg(target_os = "macos")]
        {
            out.push("/opt/homebrew/lib/libkrun.dylib".to_string());
            out.push("/usr/local/lib/libkrun.dylib".to_string());
            out.push("libkrun.dylib".to_string());
        }
        #[cfg(target_os = "linux")]
        {
            out.push("libkrun.so.1".to_string());
            out.push("libkrun.so".to_string());
            out.push("/usr/lib/libkrun.so.1".to_string());
            out.push("/usr/lib64/libkrun.so.1".to_string());
            out.push("/usr/local/lib/libkrun.so.1".to_string());
        }
        out
    }

    /// Probes whether `libkrun` is dynamically loadable on this host and returns the resolved path.
    pub fn probe_libkrun_library() -> Option<String> {
        let sym_name = CString::new("krun_create_ctx").ok()?;
        for candidate in candidate_library_paths() {
            let Ok(c_path) = CString::new(candidate.as_str()) else {
                continue;
            };
            // SAFETY: `c_path` is a valid NUL-terminated string; RTLD_NOW | RTLD_LOCAL loads
            // symbols into a private handle without mutating global symbol resolution.
            let handle = unsafe { dlopen(c_path.as_ptr(), RTLD_NOW | RTLD_LOCAL) };
            if handle.is_null() {
                continue;
            }
            // SAFETY: `handle` is non-null from `dlopen`, and `sym_name` is NUL-terminated.
            let sym = unsafe { dlsym(handle, sym_name.as_ptr()) };
            // SAFETY: `handle` is a valid non-null handle returned by `dlopen` above.
            let _ = unsafe { dlclose(handle) };
            if !sym.is_null() {
                return Some(candidate);
            }
        }
        None
    }

    fn resolve_symbol(handle: *mut c_void, name: &str) -> io::Result<*mut c_void> {
        let c_name = CString::new(name)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid symbol name"))?;
        // SAFETY: `handle` is an open `dlopen` handle owned by `LibkrunRuntime`, and `c_name` is NUL-terminated.
        let ptr = unsafe { dlsym(handle, c_name.as_ptr()) };
        if ptr.is_null() {
            Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("libkrun symbol '{name}' not found"),
            ))
        } else {
            Ok(ptr)
        }
    }

    fn path_to_cstring(p: &Path, label: &str) -> io::Result<CString> {
        CString::new(p.as_os_str().as_bytes()).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("interior NUL in {label}"),
            )
        })
    }

    /// Dynamically loaded `libkrun` runtime handle wrapping the official C API.
    pub struct LibkrunRuntime {
        handle: *mut c_void,
        library_path: String,
        krun_create_ctx: FnCreateCtx,
        krun_free_ctx: FnFreeCtx,
        krun_set_vm_config: FnSetVmConfig,
        krun_set_root: FnSetRoot,
        krun_add_virtiofs: FnAddVirtiofs,
        krun_add_vsock_port2: FnAddVsockPort2,
        krun_set_workdir: FnSetWorkdir,
        krun_set_exec: FnSetExec,
        krun_start_enter: FnStartEnter,
    }

    impl LibkrunRuntime {
        pub fn load() -> io::Result<Self> {
            let mut last_err = io::Error::new(
                io::ErrorKind::NotFound,
                "libkrun shared library not found (install via `brew install slp/krun/libkrun` on macOS or package manager on Linux, or set HIPPO_LIBKRUN_PATH)",
            );

            for candidate in candidate_library_paths() {
                let Ok(c_path) = CString::new(candidate.as_str()) else {
                    continue;
                };
                // SAFETY: `c_path` is a valid NUL-terminated string.
                let handle = unsafe { dlopen(c_path.as_ptr(), RTLD_NOW | RTLD_LOCAL) };
                if handle.is_null() {
                    continue;
                }

                let init = (|| -> io::Result<Self> {
                    let s_create = resolve_symbol(handle, "krun_create_ctx")?;
                    let s_free = resolve_symbol(handle, "krun_free_ctx")?;
                    let s_cfg = resolve_symbol(handle, "krun_set_vm_config")?;
                    let s_root = resolve_symbol(handle, "krun_set_root")?;
                    let s_vfs = resolve_symbol(handle, "krun_add_virtiofs")?;
                    let s_vsock = resolve_symbol(handle, "krun_add_vsock_port2")?;
                    let s_wd = resolve_symbol(handle, "krun_set_workdir")?;
                    let s_exec = resolve_symbol(handle, "krun_set_exec")?;
                    let s_start = resolve_symbol(handle, "krun_start_enter")?;

                    // SAFETY: Every pointer was resolved from `libkrun` by its documented C ABI
                    // symbol name and transmuted to the matching `extern "C"` signature from `libkrun.h`.
                    unsafe {
                        Ok(Self {
                            handle,
                            library_path: candidate.clone(),
                            krun_create_ctx: std::mem::transmute::<*mut c_void, FnCreateCtx>(
                                s_create,
                            ),
                            krun_free_ctx: std::mem::transmute::<*mut c_void, FnFreeCtx>(s_free),
                            krun_set_vm_config: std::mem::transmute::<*mut c_void, FnSetVmConfig>(
                                s_cfg,
                            ),
                            krun_set_root: std::mem::transmute::<*mut c_void, FnSetRoot>(s_root),
                            krun_add_virtiofs: std::mem::transmute::<*mut c_void, FnAddVirtiofs>(
                                s_vfs,
                            ),
                            krun_add_vsock_port2: std::mem::transmute::<*mut c_void, FnAddVsockPort2>(
                                s_vsock,
                            ),
                            krun_set_workdir: std::mem::transmute::<*mut c_void, FnSetWorkdir>(
                                s_wd,
                            ),
                            krun_set_exec: std::mem::transmute::<*mut c_void, FnSetExec>(s_exec),
                            krun_start_enter: std::mem::transmute::<*mut c_void, FnStartEnter>(
                                s_start,
                            ),
                        })
                    }
                })();

                match init {
                    Ok(rt) => return Ok(rt),
                    Err(e) => {
                        // SAFETY: `handle` is a valid open `dlopen` handle that failed symbol lookup.
                        let _ = unsafe { dlclose(handle) };
                        last_err = e;
                    }
                }
            }

            Err(last_err)
        }

        pub fn library_path(&self) -> &str {
            &self.library_path
        }

        /// Configures and enters a `libkrun` micro-VM.
        /// Note: `krun_start_enter` takes over the calling process until the micro-VM exits;
        /// invoke this inside a dedicated helper child process.
        pub fn boot_microvm(&self, cfg: &LibkrunVmConfig) -> io::Result<()> {
            if !cfg.rootfs_dir.is_dir() {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    format!(
                        "libkrun rootfs directory does not exist: {}",
                        cfg.rootfs_dir.display()
                    ),
                ));
            }
            let c_root = path_to_cstring(&cfg.rootfs_dir, "rootfs_dir")?;
            let c_workdir = CString::new(cfg.workdir.as_str())
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid workdir"))?;
            let c_exec = CString::new(cfg.exec_path.as_str())
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid exec_path"))?;

            let c_argv: Vec<CString> = cfg
                .argv
                .iter()
                .map(|a| CString::new(a.as_str()))
                .collect::<Result<_, _>>()
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid argv string"))?;
            let mut argv_ptrs: Vec<*const c_char> = c_argv.iter().map(|s| s.as_ptr()).collect();
            argv_ptrs.push(std::ptr::null());

            let c_envp: Vec<CString> = cfg
                .envp
                .iter()
                .map(|e| CString::new(e.as_str()))
                .collect::<Result<_, _>>()
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid envp string"))?;
            let mut envp_ptrs: Vec<*const c_char> = c_envp.iter().map(|s| s.as_ptr()).collect();
            envp_ptrs.push(std::ptr::null());

            // SAFETY: `krun_create_ctx` takes no arguments and returns a context id >= 0 or negative errno.
            let ctx_rc = unsafe { (self.krun_create_ctx)() };
            if ctx_rc < 0 {
                return Err(io::Error::other(format!(
                    "krun_create_ctx failed with code {ctx_rc}"
                )));
            }
            let ctx_id = ctx_rc as u32;

            let setup_result: io::Result<()> = (|| {
                // SAFETY: `ctx_id` is a live context from `krun_create_ctx`.
                let rc = unsafe { (self.krun_set_vm_config)(ctx_id, cfg.vcpus, cfg.memory_mib) };
                if rc < 0 {
                    return Err(io::Error::other(format!(
                        "krun_set_vm_config failed with code {rc}"
                    )));
                }

                // SAFETY: `c_root` is a valid NUL-terminated path outliving the call.
                let rc = unsafe { (self.krun_set_root)(ctx_id, c_root.as_ptr()) };
                if rc < 0 {
                    return Err(io::Error::other(format!(
                        "krun_set_root failed with code {rc}"
                    )));
                }

                if let (Some(tag), Some(host_dir)) =
                    (&cfg.workspace_virtiofs_tag, &cfg.workspace_host_dir)
                {
                    let c_tag = CString::new(tag.as_str()).map_err(|_| {
                        io::Error::new(io::ErrorKind::InvalidInput, "invalid virtiofs tag")
                    })?;
                    let c_host = path_to_cstring(host_dir, "workspace_host_dir")?;
                    // SAFETY: Both `c_tag` and `c_host` are valid NUL-terminated C strings.
                    let rc = unsafe {
                        (self.krun_add_virtiofs)(ctx_id, c_tag.as_ptr(), c_host.as_ptr())
                    };
                    if rc < 0 {
                        return Err(io::Error::other(format!(
                            "krun_add_virtiofs failed with code {rc}"
                        )));
                    }
                }

                if let (Some(port), Some(sock)) = (&cfg.vsock_port, &cfg.vsock_unix_socket) {
                    let c_sock = path_to_cstring(sock, "vsock_unix_socket")?;
                    // SAFETY: `c_sock` is a valid NUL-terminated path; `listen = true` tells
                    // libkrun to expose the host Unix socket listener bridged to guest vsock `port`.
                    let rc = unsafe {
                        (self.krun_add_vsock_port2)(ctx_id, *port, c_sock.as_ptr(), true)
                    };
                    if rc < 0 {
                        return Err(io::Error::other(format!(
                            "krun_add_vsock_port2 failed with code {rc}"
                        )));
                    }
                }

                // SAFETY: `c_workdir` is a valid NUL-terminated C string.
                let rc = unsafe { (self.krun_set_workdir)(ctx_id, c_workdir.as_ptr()) };
                if rc < 0 {
                    return Err(io::Error::other(format!(
                        "krun_set_workdir failed with code {rc}"
                    )));
                }

                // SAFETY: `c_exec`, `argv_ptrs`, and `envp_ptrs` are NUL-terminated and live until return.
                let rc = unsafe {
                    (self.krun_set_exec)(
                        ctx_id,
                        c_exec.as_ptr(),
                        argv_ptrs.as_ptr(),
                        envp_ptrs.as_ptr(),
                    )
                };
                if rc < 0 {
                    return Err(io::Error::other(format!(
                        "krun_set_exec failed with code {rc}"
                    )));
                }

                Ok(())
            })();

            if let Err(err) = setup_result {
                // SAFETY: `ctx_id` is still owned by us and has not entered execution.
                let _ = unsafe { (self.krun_free_ctx)(ctx_id) };
                return Err(err);
            }

            // SAFETY: `ctx_id` is fully configured and all C strings remain alive across the call.
            let enter_rc = unsafe { (self.krun_start_enter)(ctx_id) };
            if enter_rc < 0 {
                // SAFETY: `krun_start_enter` failed before taking over the process.
                let _ = unsafe { (self.krun_free_ctx)(ctx_id) };
                return Err(io::Error::other(format!(
                    "krun_start_enter failed with code {enter_rc}"
                )));
            }
            Ok(())
        }
    }

    impl Drop for LibkrunRuntime {
        fn drop(&mut self) {
            if !self.handle.is_null() {
                // SAFETY: `self.handle` was opened by `dlopen` in `LibkrunRuntime::load` and is closed once.
                let _ = unsafe { dlclose(self.handle) };
                self.handle = std::ptr::null_mut();
            }
        }
    }
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
pub use libkrun_dl::LibkrunRuntime;

/// Stub runtime on platforms without `libkrun` support (Windows).
#[cfg(not(any(target_os = "macos", target_os = "linux")))]
pub struct LibkrunRuntime;

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
impl LibkrunRuntime {
    pub fn load() -> io::Result<Self> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "libkrun micro-VM runtime is supported on macOS and Linux hosts",
        ))
    }

    pub fn library_path(&self) -> &str {
        ""
    }

    pub fn boot_microvm(&self, _cfg: &LibkrunVmConfig) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "libkrun micro-VM runtime is supported on macOS and Linux hosts",
        ))
    }
}

/// Probes whether `libkrun` is installed and dynamically loadable on this host.
pub fn probe_libkrun_library() -> Option<String> {
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    {
        libkrun_dl::probe_libkrun_library()
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        None
    }
}

/// Performs an instantaneous OS-native Copy-on-Write clone when supported:
/// - macOS: APFS `clonefile(2)` directory/file zero-copy clone
/// - Linux: `FICLONE` `ioctl` reflink tree clone (Btrfs / XFS / bcachefs)
pub fn try_native_cow_clone(src: &Path, dst: &Path) -> io::Result<()> {
    #[cfg(target_os = "macos")]
    {
        macos_ffi::apfs_clone_tree(src, dst)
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

/// Probes host OS virtualization support, `libkrun` availability, and Copy-on-Write drivers.
pub fn probe_host_capabilities() -> HostCapabilities {
    let libkrun_library = probe_libkrun_library();
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    {
        HostCapabilities {
            os_arch: "macos-aarch64",
            backend_summary:
                "macOS ARM64 (Hypervisor.framework / libkrun + Virtualization.framework)",
            hardware_virt_available: macos_ffi::hypervisor_framework_supported(),
            native_cow_fs: "APFS clonefile(2)",
            libkrun_library,
        }
    }
    #[cfg(all(target_os = "macos", not(target_arch = "aarch64")))]
    {
        HostCapabilities {
            os_arch: "macos-x86_64",
            backend_summary: "macOS x86_64 (Hypervisor.framework + Virtualization.framework)",
            hardware_virt_available: macos_ffi::hypervisor_framework_supported(),
            native_cow_fs: "APFS clonefile(2)",
            libkrun_library,
        }
    }
    #[cfg(target_os = "linux")]
    {
        HostCapabilities {
            os_arch: std::env::consts::ARCH,
            backend_summary: "Linux (/dev/kvm + libkrun / rust-vmm)",
            hardware_virt_available: linux_ffi::kvm_available(),
            native_cow_fs: "Linux FICLONE ioctl reflink (Btrfs/XFS)",
            libkrun_library,
        }
    }
    #[cfg(target_os = "windows")]
    {
        HostCapabilities {
            os_arch: std::env::consts::ARCH,
            backend_summary: "Windows (WHPX / HCS + OpenVMM)",
            hardware_virt_available: false,
            native_cow_fs: "User-space copy fallback (ReFS BlockClone planned)",
            libkrun_library,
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

    #[test]
    fn libkrun_load_returns_clean_result_without_panicking() {
        // Either libkrun is installed and loads cleanly, or it returns a structured NotFound/Unsupported error.
        match LibkrunRuntime::load() {
            Ok(rt) => assert!(!rt.library_path().is_empty()),
            Err(e) => assert!(matches!(
                e.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::Unsupported
            )),
        }
    }
}
