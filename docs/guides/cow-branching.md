# Copy-on-Write Branching & 3-Way Merge

Mounting a host repository raw into an autonomous coding agent's environment means a single destructive shell command (`rm -rf`, failed database/schema codegen, or poisoned build script) immediately damages your working tree.

`hippo-snap` solves this with **Copy-on-Write (CoW) Workspace Overlays** and **3-way baseline conflict detection**.

---

## How CoW Branching Works Under the Hood

1. **Baseline Content Fingerprinting:**
   When `hippo fork <name>` runs, `hippo-snap` walks the workspace (ignoring `.git`, `target`, and `.hippo-state`) and computes a deterministic 64-bit FNV-1a hash for every file, storing the snapshot metadata in `.hippo-state/branches/<name>.json`.
2. **Kernel Zero-Copy Clone (`hippo-vmm-sys`):**
   - **macOS (APFS):** Invokes the Darwin `clonefile(src, dst, 0)` syscall (`<sys/clonefile.h>`), creating an atomic Copy-on-Write directory clone in milliseconds.
   - **Linux (Btrfs / XFS / bcachefs):** Walks directory entries and invokes `ioctl(dst_fd, FICLONE, src_fd)` (`0x40049409`) so data extents are shared until mutated.
   - **Fallback:** On filesystems without reflink support (such as `ext4` or standard Windows NTFS), `hippo-snap` transparently falls back to a clean user-space recursive copy and sets `used_native_cow = false`.

---

## 3-Way Host-Drift Conflict Detection

When multiple agents work in parallel (`hippo fork attempt -n 4`), merging two branches blindly would cause the second branch to overwrite changes merged from the first.

During `hippo apply <branch>`, `BranchStore::apply_branch` compares three states for every file touched by the agent:

- **Baseline hash (`B`)**: File hash recorded when `<branch>` was forked.
- **Branch hash (`A`)**: Current file state inside `.hippo-state/worktrees/<branch>`.
- **Current Host hash (`H`)**: Current file state in your host workspace right now.

| Agent Action (`B → A`) | Host State (`B vs H`) | Outcome |
| :--- | :--- | :--- |
| Unchanged (`A == B`) | Any (`H != B` allowed) | Ignored — host edits are preserved untouched |
| Modified (`A != B`) | Unchanged (`H == B`) | Applied cleanly to host |
| Deleted (`A = ∅`) | Unchanged (`H == B`) | Deleted cleanly on host |
| Added (`B = ∅`) | Absent (`H = ∅`) or identical (`H == A`) | Created cleanly on host |
| Modified / Deleted / Added | **Drifted (`H != B`)** | **Aborts with `SnapError::HostConflict` (zero files written)** |

Pass `--force` (`hippo apply <branch> --force`) only when you intentionally want the branch's version to overwrite newer host edits.
