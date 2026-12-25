use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum SnapError {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("invalid branch name '{0}' (use ASCII alphanumeric, '-', or '_')")]
    InvalidBranchName(String),
    #[error("branch '{0}' not found in .hippo-state")]
    BranchNotFound(String),
    #[error("host workspace conflict on {0:?}: host files changed after fork (pass --force to overwrite)")]
    HostConflict(Vec<String>),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ChangeKind {
    Added,
    Modified,
    Deleted,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileChange {
    pub relative_path: String,
    pub kind: ChangeKind,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkspaceBranch {
    pub branch_name: String,
    pub origin_path: PathBuf,
    pub branch_path: PathBuf,
    pub used_native_cow: bool,
    pub created_unix_secs: u64,
    #[serde(default)]
    pub baseline_hashes: BTreeMap<String, u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApplyReport {
    pub branch_name: String,
    pub added: usize,
    pub modified: usize,
    pub deleted: usize,
}

/// Manages `.hippo-state/branches/*.json` and `.hippo-state/worktrees/*` for N-way parallel
/// Copy-on-Write agent forks, diffing, 3-way conflict-checked merging, and cleanup.
pub struct BranchStore {
    origin_root: PathBuf,
    state_root: PathBuf,
}

impl BranchStore {
    pub fn new(origin_root: impl AsRef<Path>) -> io::Result<Self> {
        let origin_root = fs::canonicalize(origin_root.as_ref())?;
        let state_root = origin_root.join(".hippo-state");
        Ok(Self {
            origin_root,
            state_root,
        })
    }

    fn branches_meta_dir(&self) -> PathBuf {
        self.state_root.join("branches")
    }

    fn worktrees_dir(&self) -> PathBuf {
        self.state_root.join("worktrees")
    }

    fn meta_file(&self, name: &str) -> PathBuf {
        self.branches_meta_dir().join(format!("{name}.json"))
    }

    pub fn create_branch(&self, name: &str) -> Result<WorkspaceBranch, SnapError> {
        validate_branch_name(name)?;
        fs::create_dir_all(self.branches_meta_dir())?;
        fs::create_dir_all(self.worktrees_dir())?;

        let dest = self.worktrees_dir().join(name);
        let mut branch = fork_workspace(&self.origin_root, &dest, name)?;

        // If APFS clonefile cloned `.hippo-state` inside the worktree, prune the nested state dir
        let nested_state = branch.branch_path.join(".hippo-state");
        if nested_state.exists() {
            let _ = fs::remove_dir_all(&nested_state);
        }

        fs::write(self.meta_file(name), serde_json::to_vec_pretty(&branch)?)?;
        branch.origin_path = self.origin_root.clone();
        Ok(branch)
    }

    /// Creates `count` parallel CoW branches (`<prefix>-1` .. `<prefix>-<count>`).
    pub fn create_parallel_branches(
        &self,
        prefix: &str,
        count: usize,
    ) -> Result<Vec<WorkspaceBranch>, SnapError> {
        validate_branch_name(prefix)?;
        if count == 0 || count > 64 {
            return Err(SnapError::InvalidBranchName(format!(
                "branch count must be in 1..=64 (got {count})"
            )));
        }
        if count == 1 {
            return Ok(vec![self.create_branch(prefix)?]);
        }
        let mut out = Vec::with_capacity(count);
        for i in 1..=count {
            let name = format!("{prefix}-{i}");
            out.push(self.create_branch(&name)?);
        }
        Ok(out)
    }

    pub fn load_branch(&self, name: &str) -> Result<WorkspaceBranch, SnapError> {
        validate_branch_name(name)?;
        let meta_path = self.meta_file(name);
        if !meta_path.exists() {
            return Err(SnapError::BranchNotFound(name.into()));
        }
        let raw = fs::read_to_string(meta_path)?;
        Ok(serde_json::from_str(&raw)?)
    }

    pub fn list_branches(&self) -> Result<Vec<WorkspaceBranch>, SnapError> {
        let dir = self.branches_meta_dir();
        if !dir.exists() {
            return Ok(Vec::new());
        }
        let mut list = Vec::new();
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) == Some("json") {
                let raw = fs::read_to_string(&path)?;
                let b: WorkspaceBranch = serde_json::from_str(&raw)?;
                list.push(b);
            }
        }
        list.sort_by(|a, b| a.branch_name.cmp(&b.branch_name));
        Ok(list)
    }

    pub fn diff_branch(&self, name: &str) -> Result<Vec<FileChange>, SnapError> {
        let b = self.load_branch(name)?;
        Ok(diff_workspace(&self.origin_root, &b.branch_path)?)
    }

    /// Merges changes from `name` back into the host workspace, checking `baseline_hashes`
    /// first to prevent clobbering concurrent edits on the host unless `force == true`.
    pub fn apply_branch(&self, name: &str, force: bool) -> Result<ApplyReport, SnapError> {
        let b = self.load_branch(name)?;
        let mut host_files = BTreeMap::new();
        let mut branch_files = BTreeMap::new();
        collect_files(&self.origin_root, &self.origin_root, &mut host_files)?;
        collect_files(&b.branch_path, &b.branch_path, &mut branch_files)?;

        // Determine what the agent actually changed relative to the fork baseline
        let mut agent_changes: Vec<(String, ChangeKind)> = Vec::new();
        for (rel, &base_hash) in &b.baseline_hashes {
            match branch_files.get(rel) {
                None => agent_changes.push((rel.clone(), ChangeKind::Deleted)),
                Some(bytes) if fnv1a_64(bytes) != base_hash => {
                    agent_changes.push((rel.clone(), ChangeKind::Modified));
                }
                Some(_) => {}
            }
        }
        for rel in branch_files.keys() {
            if !b.baseline_hashes.contains_key(rel) {
                agent_changes.push((rel.clone(), ChangeKind::Added));
            }
        }

        if !force {
            let mut conflicts = Vec::new();
            for (rel, kind) in &agent_changes {
                match kind {
                    ChangeKind::Added => {
                        if let Some(host_bytes) = host_files.get(rel) {
                            if Some(host_bytes) != branch_files.get(rel) {
                                conflicts.push(rel.clone());
                            }
                        }
                    }
                    ChangeKind::Modified | ChangeKind::Deleted => {
                        let base_hash = b.baseline_hashes.get(rel).copied();
                        let current_host_hash = host_files.get(rel).map(|v| fnv1a_64(v));
                        if current_host_hash != base_hash {
                            conflicts.push(rel.clone());
                        }
                    }
                }
            }
            if !conflicts.is_empty() {
                conflicts.sort();
                return Err(SnapError::HostConflict(conflicts));
            }
        }

        let (mut added, mut modified, mut deleted) = (0, 0, 0);
        for (rel, kind) in agent_changes {
            let target = self.origin_root.join(&rel);
            match kind {
                ChangeKind::Added => {
                    if let Some(parent) = target.parent() {
                        fs::create_dir_all(parent)?;
                    }
                    if let Some(bytes) = branch_files.get(&rel) {
                        fs::write(&target, bytes)?;
                        added += 1;
                    }
                }
                ChangeKind::Modified => {
                    if let Some(parent) = target.parent() {
                        fs::create_dir_all(parent)?;
                    }
                    if let Some(bytes) = branch_files.get(&rel) {
                        fs::write(&target, bytes)?;
                        modified += 1;
                    }
                }
                ChangeKind::Deleted => {
                    if target.exists() {
                        fs::remove_file(&target)?;
                        deleted += 1;
                    }
                }
            }
        }

        Ok(ApplyReport {
            branch_name: name.into(),
            added,
            modified,
            deleted,
        })
    }

    pub fn discard_branch(&self, name: &str) -> Result<(), SnapError> {
        let b = self.load_branch(name)?;
        let expected_prefix = self.worktrees_dir();
        if b.branch_path.starts_with(&expected_prefix) && b.branch_path.exists() {
            fs::remove_dir_all(&b.branch_path)?;
        }
        let meta = self.meta_file(name);
        if meta.exists() {
            fs::remove_file(meta)?;
        }
        Ok(())
    }
}

pub fn validate_branch_name(name: &str) -> Result<(), SnapError> {
    if name.is_empty()
        || name.len() > 64
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(SnapError::InvalidBranchName(name.into()));
    }
    Ok(())
}

/// Forks a host workspace directory into an isolated branch directory using macOS APFS `clonefile(2)`
/// or Linux `FICLONE` reflinks (falling back to recursive copy on filesystems without CoW support).
pub fn fork_workspace(
    origin: impl AsRef<Path>,
    branch_dest: impl AsRef<Path>,
    branch_name: impl Into<String>,
) -> io::Result<WorkspaceBranch> {
    let origin_path = origin.as_ref().to_path_buf();
    let branch_path = branch_dest.as_ref().to_path_buf();

    if branch_path.exists() {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!(
                "branch destination already exists: {}",
                branch_path.display()
            ),
        ));
    }

    let mut orig_files = BTreeMap::new();
    collect_files(&origin_path, &origin_path, &mut orig_files)?;
    let baseline_hashes = orig_files
        .iter()
        .map(|(k, v)| (k.clone(), fnv1a_64(v)))
        .collect();

    if let Some(parent) = branch_path.parent() {
        fs::create_dir_all(parent)?;
    }

    let used_native_cow = match hippo_vmm_sys::try_native_cow_clone(&origin_path, &branch_path) {
        Ok(()) => true,
        Err(_) => {
            copy_dir_fallback(&origin_path, &branch_path)?;
            false
        }
    };

    let created_unix_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    Ok(WorkspaceBranch {
        branch_name: branch_name.into(),
        origin_path,
        branch_path,
        used_native_cow,
        created_unix_secs,
        baseline_hashes,
    })
}

/// Computes a deterministic Git-style file diff between the original workspace and an agent's forked branch.
pub fn diff_workspace(origin: &Path, branch: &Path) -> io::Result<Vec<FileChange>> {
    let mut orig_files = BTreeMap::new();
    let mut branch_files = BTreeMap::new();
    collect_files(origin, origin, &mut orig_files)?;
    collect_files(branch, branch, &mut branch_files)?;

    let mut changes = Vec::new();
    for (rel, orig_bytes) in &orig_files {
        match branch_files.get(rel) {
            None => changes.push(FileChange {
                relative_path: rel.clone(),
                kind: ChangeKind::Deleted,
            }),
            Some(b_bytes) if b_bytes != orig_bytes => changes.push(FileChange {
                relative_path: rel.clone(),
                kind: ChangeKind::Modified,
            }),
            Some(_) => {}
        }
    }
    for rel in branch_files.keys() {
        if !orig_files.contains_key(rel) {
            changes.push(FileChange {
                relative_path: rel.clone(),
                kind: ChangeKind::Added,
            });
        }
    }
    changes.sort_by(|a, b| a.relative_path.cmp(&b.relative_path));
    Ok(changes)
}

fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash
}

fn collect_files(root: &Path, cur: &Path, out: &mut BTreeMap<String, Vec<u8>>) -> io::Result<()> {
    for entry in fs::read_dir(cur)? {
        let entry = entry?;
        let path = entry.path();
        let name = entry.file_name();
        if name == ".git" || name == "target" || name == ".hippo-state" {
            continue;
        }
        let meta = fs::symlink_metadata(&path)?;
        if meta.is_dir() {
            collect_files(root, &path, out)?;
        } else if meta.is_file() {
            let rel = path
                .strip_prefix(root)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            out.insert(rel, fs::read(&path)?);
        }
    }
    Ok(())
}

fn copy_dir_fallback(src: &Path, dst: &Path) -> io::Result<()> {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let name = entry.file_name();
        if name == "target" || name == ".hippo-state" {
            continue;
        }
        let s = entry.path();
        let d = dst.join(name);
        let meta = fs::symlink_metadata(&s)?;
        if meta.is_dir() {
            copy_dir_fallback(&s, &d)?;
        } else if meta.is_file() {
            fs::copy(&s, &d)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cow_fork_and_diff_detects_agent_edits_without_mutating_host() {
        let base = std::env::temp_dir().join(format!("hippo-snap-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let origin = base.join("origin");
        let branch_dir = base.join("branch-1");
        fs::create_dir_all(&origin).unwrap();
        fs::write(origin.join("main.rs"), "fn main() {}\n").unwrap();
        fs::write(origin.join("old.txt"), "remove me\n").unwrap();

        let branch = fork_workspace(&origin, &branch_dir, "agent-attempt-1").unwrap();
        #[cfg(target_os = "macos")]
        assert!(
            branch.used_native_cow,
            "should use APFS clonefile(2) on macOS"
        );

        fs::write(
            branch.branch_path.join("main.rs"),
            "fn main() { println!(\"hi\"); }\n",
        )
        .unwrap();
        fs::write(
            branch.branch_path.join("added.rs"),
            "pub const X: i32 = 1;\n",
        )
        .unwrap();
        fs::remove_file(branch.branch_path.join("old.txt")).unwrap();

        assert_eq!(
            fs::read_to_string(origin.join("main.rs")).unwrap(),
            "fn main() {}\n"
        );
        assert!(origin.join("old.txt").exists());

        let diff = diff_workspace(&origin, &branch.branch_path).unwrap();
        assert_eq!(
            diff,
            vec![
                FileChange {
                    relative_path: "added.rs".into(),
                    kind: ChangeKind::Added
                },
                FileChange {
                    relative_path: "main.rs".into(),
                    kind: ChangeKind::Modified
                },
                FileChange {
                    relative_path: "old.txt".into(),
                    kind: ChangeKind::Deleted
                },
            ]
        );
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn branch_store_parallel_forks_conflict_detection_apply_and_discard() {
        let base = std::env::temp_dir().join(format!("hippo-store-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        fs::write(base.join("app.rs"), "pub fn v() -> i32 { 1 }\n").unwrap();

        let store = BranchStore::new(&base).unwrap();
        let branches = store.create_parallel_branches("agent", 2).unwrap();
        assert_eq!(branches.len(), 2);
        assert_eq!(store.list_branches().unwrap().len(), 2);

        // Agent 1 edits app.rs and creates util.rs
        fs::write(
            branches[0].branch_path.join("app.rs"),
            "pub fn v() -> i32 { 2 }\n",
        )
        .unwrap();
        fs::write(
            branches[0].branch_path.join("util.rs"),
            "pub const OK: bool = true;\n",
        )
        .unwrap();

        // Agent 2 edits app.rs differently
        fs::write(
            branches[1].branch_path.join("app.rs"),
            "pub fn v() -> i32 { 99 }\n",
        )
        .unwrap();

        // Apply Agent 1 cleanly
        let report = store.apply_branch("agent-1", false).unwrap();
        assert_eq!(
            report,
            ApplyReport {
                branch_name: "agent-1".into(),
                added: 1,
                modified: 1,
                deleted: 0,
            }
        );
        assert_eq!(
            fs::read_to_string(base.join("app.rs")).unwrap(),
            "pub fn v() -> i32 { 2 }\n"
        );

        // Applying Agent 2 without --force MUST detect host drift conflict on app.rs!
        let err = store.apply_branch("agent-2", false).unwrap_err();
        assert!(
            matches!(err, SnapError::HostConflict(ref paths) if paths == &vec!["app.rs".to_string()])
        );

        // Force apply overrides conflict when explicitly requested
        store.apply_branch("agent-2", true).unwrap();
        assert_eq!(
            fs::read_to_string(base.join("app.rs")).unwrap(),
            "pub fn v() -> i32 { 99 }\n"
        );

        // Discard both branches
        store.discard_branch("agent-1").unwrap();
        store.discard_branch("agent-2").unwrap();
        assert!(store.list_branches().unwrap().is_empty());

        let _ = fs::remove_dir_all(&base);
    }
}
