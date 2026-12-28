use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Read};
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
    #[error("checkpoint '{label}' already exists for branch '{branch}'")]
    CheckpointAlreadyExists { branch: String, label: String },
    #[error("checkpoint '{label}' not found for branch '{branch}'")]
    CheckpointNotFound { branch: String, label: String },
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BranchCheckpoint {
    pub branch_name: String,
    pub label: String,
    pub checkpoint_path: PathBuf,
    pub used_native_cow: bool,
    pub created_unix_secs: u64,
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

    fn checkpoints_branch_dir(&self, branch_name: &str) -> PathBuf {
        self.state_root.join("checkpoints").join(branch_name)
    }

    fn checkpoint_meta_file(&self, branch_name: &str, label: &str) -> PathBuf {
        self.checkpoints_branch_dir(branch_name)
            .join(format!("{label}.json"))
    }

    fn checkpoint_tree_dir(&self, branch_name: &str, label: &str) -> PathBuf {
        self.checkpoints_branch_dir(branch_name).join(label)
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

    /// Computes the deterministic list of changes authored inside `name`, compared against the
    /// branch's fork baseline so unrelated edits or new files on the host do not pollute the diff.
    pub fn diff_branch(&self, name: &str) -> Result<Vec<FileChange>, SnapError> {
        let b = self.load_branch(name)?;
        let mut branch_hashes = BTreeMap::new();
        collect_file_hashes(&b.branch_path, &b.branch_path, &mut branch_hashes)?;

        let mut changes = Vec::new();
        for (rel, &base_hash) in &b.baseline_hashes {
            match branch_hashes.get(rel) {
                None => changes.push(FileChange {
                    relative_path: rel.clone(),
                    kind: ChangeKind::Deleted,
                }),
                Some(&b_hash) if b_hash != base_hash => changes.push(FileChange {
                    relative_path: rel.clone(),
                    kind: ChangeKind::Modified,
                }),
                Some(_) => {}
            }
        }
        for rel in branch_hashes.keys() {
            if !b.baseline_hashes.contains_key(rel) {
                changes.push(FileChange {
                    relative_path: rel.clone(),
                    kind: ChangeKind::Added,
                });
            }
        }
        changes.sort_by(|a, b| a.relative_path.cmp(&b.relative_path));
        Ok(changes)
    }

    /// Generates a Git-style unified diff patch (`--- a/...`, `+++ b/...`) for files actually
    /// added, modified, or deleted by `name` relative to its fork baseline.
    pub fn diff_branch_patch(&self, name: &str) -> Result<String, SnapError> {
        let b = self.load_branch(name)?;
        let changes = self.diff_branch(name)?;
        let mut patch = String::new();
        for change in changes {
            let host_path = self.origin_root.join(&change.relative_path);
            let branch_path = b.branch_path.join(&change.relative_path);
            match change.kind {
                ChangeKind::Added => {
                    let new_bytes = fs::read(&branch_path)?;
                    format_file_unified_diff(
                        &change.relative_path,
                        None,
                        Some(&new_bytes),
                        &mut patch,
                    );
                }
                ChangeKind::Modified => {
                    let old_bytes = fs::read(&host_path).unwrap_or_default();
                    let new_bytes = fs::read(&branch_path)?;
                    format_file_unified_diff(
                        &change.relative_path,
                        Some(&old_bytes),
                        Some(&new_bytes),
                        &mut patch,
                    );
                }
                ChangeKind::Deleted => {
                    let old_bytes = fs::read(&host_path).unwrap_or_default();
                    format_file_unified_diff(
                        &change.relative_path,
                        Some(&old_bytes),
                        None,
                        &mut patch,
                    );
                }
            }
        }
        Ok(patch)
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
        let ckpts = self.checkpoints_branch_dir(name);
        if ckpts.exists() {
            let _ = fs::remove_dir_all(ckpts);
        }
        Ok(())
    }

    /// Saves an instantaneous Copy-on-Write checkpoint of a tracked branch's current state
    /// under `.hippo-state/checkpoints/<branch>/<label>`.
    pub fn create_checkpoint(
        &self,
        branch_name: &str,
        label: &str,
    ) -> Result<BranchCheckpoint, SnapError> {
        validate_branch_name(branch_name)?;
        validate_branch_name(label)?;
        let branch = self.load_branch(branch_name)?;

        let ckpt_dir = self.checkpoint_tree_dir(branch_name, label);
        let ckpt_meta = self.checkpoint_meta_file(branch_name, label);
        if ckpt_dir.exists() || ckpt_meta.exists() {
            return Err(SnapError::CheckpointAlreadyExists {
                branch: branch_name.to_string(),
                label: label.to_string(),
            });
        }
        fs::create_dir_all(self.checkpoints_branch_dir(branch_name))?;

        let used_native_cow =
            match hippo_vmm_sys::try_native_cow_clone(&branch.branch_path, &ckpt_dir) {
                Ok(()) => true,
                Err(_) => {
                    copy_dir_fallback(&branch.branch_path, &ckpt_dir)?;
                    false
                }
            };

        let created_unix_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);

        let ckpt = BranchCheckpoint {
            branch_name: branch_name.to_string(),
            label: label.to_string(),
            checkpoint_path: ckpt_dir,
            used_native_cow,
            created_unix_secs,
        };
        fs::write(&ckpt_meta, serde_json::to_vec_pretty(&ckpt)?)?;
        Ok(ckpt)
    }

    /// Lists all saved checkpoints for `branch_name` sorted chronologically then by label.
    pub fn list_checkpoints(&self, branch_name: &str) -> Result<Vec<BranchCheckpoint>, SnapError> {
        let _ = self.load_branch(branch_name)?;
        let dir = self.checkpoints_branch_dir(branch_name);
        if !dir.exists() {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let p = entry.path();
            if p.extension().and_then(|e| e.to_str()) == Some("json") {
                let raw = fs::read_to_string(&p)?;
                let ckpt: BranchCheckpoint = serde_json::from_str(&raw)?;
                out.push(ckpt);
            }
        }
        out.sort_by(|a, b| {
            a.created_unix_secs
                .cmp(&b.created_unix_secs)
                .then_with(|| a.label.cmp(&b.label))
        });
        Ok(out)
    }

    /// Restores a tracked branch worktree back to a saved checkpoint while preserving the
    /// branch's fork baseline hashes and keeping the checkpoint reusable.
    pub fn rollback_to_checkpoint(
        &self,
        branch_name: &str,
        label: &str,
    ) -> Result<BranchCheckpoint, SnapError> {
        validate_branch_name(branch_name)?;
        validate_branch_name(label)?;
        let branch = self.load_branch(branch_name)?;
        let ckpt_meta = self.checkpoint_meta_file(branch_name, label);
        if !ckpt_meta.exists() {
            return Err(SnapError::CheckpointNotFound {
                branch: branch_name.to_string(),
                label: label.to_string(),
            });
        }
        let ckpt: BranchCheckpoint = serde_json::from_str(&fs::read_to_string(&ckpt_meta)?)?;
        if !ckpt.checkpoint_path.exists() {
            return Err(SnapError::CheckpointNotFound {
                branch: branch_name.to_string(),
                label: label.to_string(),
            });
        }

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let staging = self.worktrees_dir().join(format!(
            ".{}.rollback-{}-{}",
            branch_name,
            std::process::id(),
            nanos
        ));

        let clone_res = match hippo_vmm_sys::try_native_cow_clone(&ckpt.checkpoint_path, &staging) {
            Ok(()) => Ok(()),
            Err(_) => copy_dir_fallback(&ckpt.checkpoint_path, &staging),
        };
        if let Err(err) = clone_res {
            let _ = fs::remove_dir_all(&staging);
            return Err(err.into());
        }

        let expected_prefix = self.worktrees_dir();
        if branch.branch_path.starts_with(&expected_prefix) && branch.branch_path.exists() {
            fs::remove_dir_all(&branch.branch_path)?;
        }
        fs::rename(&staging, &branch.branch_path)?;
        Ok(ckpt)
    }

    /// Discards tracked branches with zero pending changes (or all tracked branches when
    /// `include_dirty == true`), returning the names of pruned branches.
    pub fn prune_branches(&self, include_dirty: bool) -> Result<Vec<String>, SnapError> {
        let branches = self.list_branches()?;
        let mut pruned = Vec::new();
        for b in branches {
            let should_prune = if include_dirty {
                true
            } else {
                self.diff_branch(&b.branch_name)?.is_empty()
            };
            if should_prune {
                self.discard_branch(&b.branch_name)?;
                pruned.push(b.branch_name);
            }
        }
        Ok(pruned)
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

    let mut baseline_hashes = BTreeMap::new();
    collect_file_hashes(&origin_path, &origin_path, &mut baseline_hashes)?;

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

/// Computes a deterministic Git-style unified diff patch between `origin` and `branch`.
/// Binary files are summarized with `Binary files ... differ` instead of emitting raw bytes.
pub fn diff_workspace_patch(origin: &Path, branch: &Path) -> io::Result<String> {
    let mut orig_files = BTreeMap::new();
    let mut branch_files = BTreeMap::new();
    collect_files(origin, origin, &mut orig_files)?;
    collect_files(branch, branch, &mut branch_files)?;

    let mut all_paths: Vec<String> = orig_files
        .keys()
        .chain(branch_files.keys())
        .cloned()
        .collect();
    all_paths.sort();
    all_paths.dedup();

    let mut patch = String::new();
    for rel in all_paths {
        let old_opt = orig_files.get(&rel).map(Vec::as_slice);
        let new_opt = branch_files.get(&rel).map(Vec::as_slice);
        if old_opt == new_opt {
            continue;
        }
        format_file_unified_diff(&rel, old_opt, new_opt, &mut patch);
    }

    Ok(patch)
}

fn is_probably_binary(bytes: &[u8]) -> bool {
    bytes.contains(&0) || std::str::from_utf8(bytes).is_err()
}

fn split_text_lines(text: &str) -> Vec<&str> {
    if text.is_empty() {
        return Vec::new();
    }
    text.split('\n')
        .map(|line| line.strip_suffix('\r').unwrap_or(line))
        .collect()
}

fn split_lines_preserve_trailing(text: &str) -> (Vec<&str>, bool) {
    if text.is_empty() {
        return (Vec::new(), true);
    }
    let has_trailing_nl = text.ends_with('\n');
    let trimmed = text.strip_suffix('\n').unwrap_or(text);
    let lines = split_text_lines(trimmed);
    (lines, has_trailing_nl)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EditOp<'a> {
    Context(&'a str),
    Delete(&'a str),
    Insert(&'a str),
}

fn compute_line_ops<'a>(old_lines: &[&'a str], new_lines: &[&'a str]) -> Vec<EditOp<'a>> {
    // Strip common prefix and suffix first to keep DP tiny on typical edits.
    let mut prefix = 0;
    while prefix < old_lines.len()
        && prefix < new_lines.len()
        && old_lines[prefix] == new_lines[prefix]
    {
        prefix += 1;
    }

    let mut suffix = 0;
    while suffix + prefix < old_lines.len()
        && suffix + prefix < new_lines.len()
        && old_lines[old_lines.len() - 1 - suffix] == new_lines[new_lines.len() - 1 - suffix]
    {
        suffix += 1;
    }

    let old_mid = &old_lines[prefix..old_lines.len() - suffix];
    let new_mid = &new_lines[prefix..new_lines.len() - suffix];

    let mut ops = Vec::with_capacity(old_lines.len() + new_lines.len());
    for &line in &old_lines[..prefix] {
        ops.push(EditOp::Context(line));
    }

    const MAX_DP_CELLS: usize = 4_000_000;
    let m = old_mid.len();
    let n = new_mid.len();

    if m == 0 {
        for &line in new_mid {
            ops.push(EditOp::Insert(line));
        }
    } else if n == 0 {
        for &line in old_mid {
            ops.push(EditOp::Delete(line));
        }
    } else if m.saturating_mul(n) > MAX_DP_CELLS {
        // Guard against quadratic memory blowup on massive files.
        for &line in old_mid {
            ops.push(EditOp::Delete(line));
        }
        for &line in new_mid {
            ops.push(EditOp::Insert(line));
        }
    } else {
        // Bottom-up LCS table over the trimmed differing middle region.
        let cols = n + 1;
        let mut dp = vec![0u32; (m + 1) * cols];
        for i in (0..m).rev() {
            for j in (0..n).rev() {
                dp[i * cols + j] = if old_mid[i] == new_mid[j] {
                    dp[(i + 1) * cols + (j + 1)] + 1
                } else {
                    dp[(i + 1) * cols + j].max(dp[i * cols + (j + 1)])
                };
            }
        }
        let (mut i, mut j) = (0, 0);
        while i < m && j < n {
            if old_mid[i] == new_mid[j] {
                ops.push(EditOp::Context(old_mid[i]));
                i += 1;
                j += 1;
            } else if dp[(i + 1) * cols + j] >= dp[i * cols + (j + 1)] {
                ops.push(EditOp::Delete(old_mid[i]));
                i += 1;
            } else {
                ops.push(EditOp::Insert(new_mid[j]));
                j += 1;
            }
        }
        while i < m {
            ops.push(EditOp::Delete(old_mid[i]));
            i += 1;
        }
        while j < n {
            ops.push(EditOp::Insert(new_mid[j]));
            j += 1;
        }
    }

    for &line in &old_lines[old_lines.len() - suffix..] {
        ops.push(EditOp::Context(line));
    }

    ops
}

fn format_file_unified_diff(
    rel: &str,
    old_bytes: Option<&[u8]>,
    new_bytes: Option<&[u8]>,
    out: &mut String,
) {
    let old_label = if old_bytes.is_some() {
        format!("a/{rel}")
    } else {
        "/dev/null".to_string()
    };
    let new_label = if new_bytes.is_some() {
        format!("b/{rel}")
    } else {
        "/dev/null".to_string()
    };

    out.push_str(&format!("diff --git a/{rel} b/{rel}\n"));

    if old_bytes.is_some_and(is_probably_binary) || new_bytes.is_some_and(is_probably_binary) {
        out.push_str(&format!(
            "Binary files {old_label} and {new_label} differ\n"
        ));
        return;
    }

    let old_str = old_bytes
        .and_then(|b| std::str::from_utf8(b).ok())
        .unwrap_or("");
    let new_str = new_bytes
        .and_then(|b| std::str::from_utf8(b).ok())
        .unwrap_or("");

    let (old_lines, old_has_nl) = split_lines_preserve_trailing(old_str);
    let (new_lines, new_has_nl) = split_lines_preserve_trailing(new_str);

    out.push_str(&format!("--- {old_label}\n"));
    out.push_str(&format!("+++ {new_label}\n"));

    let ops = compute_line_ops(&old_lines, &new_lines);
    let change_indices: Vec<usize> = ops
        .iter()
        .enumerate()
        .filter_map(|(idx, op)| (!matches!(op, EditOp::Context(_))).then_some(idx))
        .collect();

    if change_indices.is_empty() {
        if old_has_nl != new_has_nl {
            // Only trailing newline differed
            if !old_lines.is_empty() {
                let last_idx = old_lines.len();
                out.push_str(&format!("@@ -{last_idx},1 +{last_idx},1 @@\n"));
                out.push_str(&format!("-{}\n", old_lines[last_idx - 1]));
                if !old_has_nl {
                    out.push_str("\\ No newline at end of file\n");
                }
                out.push_str(&format!("+{}\n", new_lines[last_idx - 1]));
                if !new_has_nl {
                    out.push_str("\\ No newline at end of file\n");
                }
            }
        }
        return;
    }

    // Precompute 1-based old/new line numbers before each op
    let mut old_pos = Vec::with_capacity(ops.len() + 1);
    let mut new_pos = Vec::with_capacity(ops.len() + 1);
    let (mut o_line, mut n_line) = (1usize, 1usize);
    for op in &ops {
        old_pos.push(o_line);
        new_pos.push(n_line);
        match op {
            EditOp::Context(_) => {
                o_line += 1;
                n_line += 1;
            }
            EditOp::Delete(_) => {
                o_line += 1;
            }
            EditOp::Insert(_) => {
                n_line += 1;
            }
        }
    }
    old_pos.push(o_line);
    new_pos.push(n_line);

    const CONTEXT: usize = 3;
    let mut hunks: Vec<(usize, usize)> = Vec::new();
    for idx in change_indices {
        let start = idx.saturating_sub(CONTEXT);
        let end = (idx + CONTEXT + 1).min(ops.len());
        if let Some(last) = hunks.last_mut() {
            if start <= last.1 {
                last.1 = last.1.max(end);
                continue;
            }
        }
        hunks.push((start, end));
    }

    for (h_start, h_end) in hunks {
        let old_count = old_pos[h_end] - old_pos[h_start];
        let new_count = new_pos[h_end] - new_pos[h_start];
        let old_start = if old_count == 0 {
            old_pos[h_start].saturating_sub(1)
        } else {
            old_pos[h_start]
        };
        let new_start = if new_count == 0 {
            new_pos[h_start].saturating_sub(1)
        } else {
            new_pos[h_start]
        };

        out.push_str(&format!(
            "@@ -{old_start},{old_count} +{new_start},{new_count} @@\n"
        ));

        for (i, op) in ops.iter().enumerate().take(h_end).skip(h_start) {
            match op {
                EditOp::Context(line) => {
                    out.push(' ');
                    out.push_str(line);
                    out.push('\n');
                }
                EditOp::Delete(line) => {
                    out.push('-');
                    out.push_str(line);
                    out.push('\n');
                    if !old_has_nl && old_pos[i] == old_lines.len() {
                        out.push_str("\\ No newline at end of file\n");
                    }
                }
                EditOp::Insert(line) => {
                    out.push('+');
                    out.push_str(line);
                    out.push('\n');
                    if !new_has_nl && new_pos[i] == new_lines.len() {
                        out.push_str("\\ No newline at end of file\n");
                    }
                }
            }
        }
    }
}

fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash
}

fn hash_file_streaming(path: &Path) -> io::Result<u64> {
    let mut file = fs::File::open(path)?;
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    let mut buf = [0u8; 8192];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        for &b in &buf[..n] {
            hash ^= u64::from(b);
            hash = hash.wrapping_mul(0x0100_0000_01b3);
        }
    }
    Ok(hash)
}

fn collect_file_hashes(root: &Path, cur: &Path, out: &mut BTreeMap<String, u64>) -> io::Result<()> {
    for entry in fs::read_dir(cur)? {
        let entry = entry?;
        let path = entry.path();
        let name = entry.file_name();
        if name == ".git" || name == "target" || name == ".hippo-state" {
            continue;
        }
        let meta = fs::symlink_metadata(&path)?;
        if meta.is_dir() {
            collect_file_hashes(root, &path, out)?;
        } else if meta.is_file() {
            let rel = path
                .strip_prefix(root)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            out.insert(rel, hash_file_streaming(&path)?);
        }
    }
    Ok(())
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
        } else if meta.file_type().is_symlink() {
            #[cfg(unix)]
            {
                let link_target = fs::read_link(&s)?;
                std::os::unix::fs::symlink(link_target, &d)?;
            }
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
        #[cfg(target_os = "macos")]
        assert!(
            branches[0].used_native_cow && branches[1].used_native_cow,
            "BranchStore forks into .hippo-state/worktrees must use native APFS clonefile(2)"
        );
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

    #[test]
    fn unified_patch_diff_renders_added_modified_deleted_and_binary_files() {
        let base = std::env::temp_dir().join(format!("hippo-patch-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        fs::write(base.join("lib.rs"), "line1\nline2\nline3\nline4\n").unwrap();
        fs::write(base.join("remove.txt"), "goodbye\n").unwrap();
        fs::write(base.join("blob.bin"), [0u8, 1, 2, 3]).unwrap();

        let store = BranchStore::new(&base).unwrap();
        let branch = store.create_branch("patch-try").unwrap();

        fs::write(
            branch.branch_path.join("lib.rs"),
            "line1\nline2-edited\nline3\nline4\n",
        )
        .unwrap();
        fs::write(
            branch.branch_path.join("added.rs"),
            "pub const N: u8 = 7;\n",
        )
        .unwrap();
        fs::remove_file(branch.branch_path.join("remove.txt")).unwrap();
        fs::write(branch.branch_path.join("blob.bin"), [0u8, 9, 9, 9]).unwrap();

        let patch = store.diff_branch_patch("patch-try").unwrap();
        assert!(patch
            .contains("--- /dev/null\n+++ b/added.rs\n@@ -0,0 +1,1 @@\n+pub const N: u8 = 7;\n"));
        assert!(patch.contains("Binary files a/blob.bin and b/blob.bin differ\n"));
        assert!(patch.contains("--- a/lib.rs\n+++ b/lib.rs\n"));
        assert!(patch.contains("-line2\n+line2-edited\n"));
        assert!(patch.contains("--- a/remove.txt\n+++ /dev/null\n@@ -1,1 +0,0 @@\n-goodbye\n"));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn branch_diff_ignores_unrelated_host_edits_and_new_host_files() {
        let base = std::env::temp_dir().join(format!("hippo-drift-diff-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        fs::write(base.join("shared.txt"), "initial\n").unwrap();
        fs::write(base.join("branch_only.txt"), "before\n").unwrap();

        let store = BranchStore::new(&base).unwrap();
        let branch = store.create_branch("drift-check").unwrap();

        // Agent edits branch_only.txt
        fs::write(branch.branch_path.join("branch_only.txt"), "after\n").unwrap();

        // Meanwhile, host edits shared.txt and creates a brand-new host_notes.txt!
        fs::write(base.join("shared.txt"), "host-modified-after-fork\n").unwrap();
        fs::write(base.join("host_notes.txt"), "created-on-host\n").unwrap();

        // Branch diff must ONLY report branch_only.txt — NOT shared.txt or host_notes.txt!
        let diff = store.diff_branch("drift-check").unwrap();
        assert_eq!(
            diff,
            vec![FileChange {
                relative_path: "branch_only.txt".into(),
                kind: ChangeKind::Modified,
            }]
        );
        let patch = store.diff_branch_patch("drift-check").unwrap();
        assert!(patch.contains("a/branch_only.txt"));
        assert!(!patch.contains("shared.txt"));
        assert!(!patch.contains("host_notes.txt"));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn prune_branches_keeps_dirty_branches_unless_include_dirty_is_true() {
        let base = std::env::temp_dir().join(format!("hippo-prune-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        fs::write(base.join("a.txt"), "hello\n").unwrap();

        let store = BranchStore::new(&base).unwrap();
        let _clean = store.create_branch("clean-b").unwrap();
        let dirty = store.create_branch("dirty-b").unwrap();
        fs::write(dirty.branch_path.join("a.txt"), "changed\n").unwrap();

        let pruned_clean = store.prune_branches(false).unwrap();
        assert_eq!(pruned_clean, vec!["clean-b".to_string()]);
        assert_eq!(store.list_branches().unwrap().len(), 1);

        let pruned_all = store.prune_branches(true).unwrap();
        assert_eq!(pruned_all, vec!["dirty-b".to_string()]);
        assert!(store.list_branches().unwrap().is_empty());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn branch_checkpoints_save_list_rollback_and_cleanup_on_discard() {
        let base = std::env::temp_dir().join(format!("hippo-ckpt-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        fs::write(base.join("app.rs"), "pub const V: i32 = 1;\n").unwrap();

        let store = BranchStore::new(&base).unwrap();
        let branch = store.create_branch("feat").unwrap();

        // Step 1: working edit + checkpoint "good-v2"
        fs::write(branch.branch_path.join("app.rs"), "pub const V: i32 = 2;\n").unwrap();
        fs::write(branch.branch_path.join("helper.rs"), "pub fn ok() {}\n").unwrap();
        let ckpt = store.create_checkpoint("feat", "good-v2").unwrap();
        assert_eq!(ckpt.label, "good-v2");
        #[cfg(target_os = "macos")]
        assert!(ckpt.used_native_cow);
        assert_eq!(store.list_checkpoints("feat").unwrap().len(), 1);
        assert!(store.create_checkpoint("feat", "good-v2").is_err());

        // Step 2: destructive broken edit
        fs::write(branch.branch_path.join("app.rs"), "BROKEN SYNTAX\n").unwrap();
        fs::write(branch.branch_path.join("junk.txt"), "delete me\n").unwrap();

        // Step 3: rollback to "good-v2" restores exact checkpoint state and preserves baseline diff
        store.rollback_to_checkpoint("feat", "good-v2").unwrap();
        assert_eq!(
            fs::read_to_string(branch.branch_path.join("app.rs")).unwrap(),
            "pub const V: i32 = 2;\n"
        );
        assert!(branch.branch_path.join("helper.rs").exists());
        assert!(!branch.branch_path.join("junk.txt").exists());
        assert_eq!(store.diff_branch("feat").unwrap().len(), 2);

        // Step 4: checkpoint remains reusable and is cleaned up when branch is discarded
        store.discard_branch("feat").unwrap();
        assert!(!base.join(".hippo-state/checkpoints/feat").exists());

        let _ = fs::remove_dir_all(&base);
    }
}
