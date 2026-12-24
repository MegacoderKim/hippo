use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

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
}

/// Forks a host workspace directory into an isolated branch directory using macOS APFS `clonefile(2)`
/// zero-copy Copy-on-Write (falling back to recursive copy on filesystems without reflink support).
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

    Ok(WorkspaceBranch {
        branch_name: branch_name.into(),
        origin_path,
        branch_path,
        used_native_cow,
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
        if s.is_dir() {
            copy_dir_fallback(&s, &d)?;
        } else {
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

        // Mutate inside forked branch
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

        // Host origin must remain completely untouched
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
}
