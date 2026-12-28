use clap::ValueEnum;
use hippo_snap::{BranchStore, SnapError};
use serde_json::{json, Value};
use std::io::{BufRead, Write};
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum McpClientKind {
    Generic,
    Claude,
    Cursor,
    Vscode,
}

/// Renders a ready-to-paste JSON MCP configuration snippet for common IDE & CLI agents.
pub fn render_mcp_client_config(
    client: McpClientKind,
    workspace_canon: &Path,
    hippofile_canon: Option<&Path>,
    unix_socket: Option<&Path>,
) -> Value {
    let mut args = vec![
        "mcp".to_string(),
        "serve".to_string(),
        "--workspace".to_string(),
        workspace_canon.to_string_lossy().to_string(),
    ];
    if let Some(hf) = hippofile_canon {
        args.push("--hippofile".to_string());
        args.push(hf.to_string_lossy().to_string());
    }
    if let Some(sock) = unix_socket {
        args.push("--unix".to_string());
        args.push(sock.to_string_lossy().to_string());
    }

    match client {
        McpClientKind::Vscode => json!({
            "servers": {
                "hippo": {
                    "type": "stdio",
                    "command": "hippo",
                    "args": args
                }
            }
        }),
        McpClientKind::Generic | McpClientKind::Claude | McpClientKind::Cursor => json!({
            "mcpServers": {
                "hippo": {
                    "command": "hippo",
                    "args": args
                }
            }
        }),
    }
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct ReviewSummary {
    pub reviewed: usize,
    pub applied: usize,
    pub discarded: usize,
    pub skipped: usize,
}

/// Walks through a specific branch (or all dirty tracked CoW branches when `target_branch` is `None`),
/// displaying file summaries and optional unified patches, and applying/discarding per user choices.
pub fn run_branch_review<R: BufRead, W: Write>(
    store: &BranchStore,
    target_branch: Option<&str>,
    summary_only: bool,
    input: &mut R,
    out: &mut W,
) -> Result<ReviewSummary, Box<dyn std::error::Error>> {
    let candidates: Vec<String> = if let Some(name) = target_branch {
        let _ = store.load_branch(name)?;
        vec![name.to_string()]
    } else {
        let mut dirty = Vec::new();
        for b in store.list_branches()? {
            if !store.diff_branch(&b.branch_name)?.is_empty() {
                dirty.push(b.branch_name);
            }
        }
        dirty
    };

    if candidates.is_empty() {
        writeln!(out, "No CoW branches with pending changes to review.")?;
        return Ok(ReviewSummary::default());
    }

    let mut stats = ReviewSummary::default();
    for branch_name in candidates {
        let branch = store.load_branch(&branch_name)?;
        let changes = store.diff_branch(&branch_name)?;
        let ckpts = store.list_checkpoints(&branch_name).unwrap_or_default();
        stats.reviewed += 1;

        writeln!(
            out,
            "\n=== Branch '{}' (cow={}, changes={}, checkpoints={}) ===",
            branch.branch_name,
            branch.used_native_cow,
            changes.len(),
            ckpts.len()
        )?;
        if changes.is_empty() {
            writeln!(out, "  (no filesystem changes)")?;
        } else {
            for c in &changes {
                writeln!(out, "  {:?}\t{}", c.kind, c.relative_path)?;
            }
        }

        if summary_only {
            let patch = store.diff_branch_patch(&branch_name)?;
            if !patch.is_empty() {
                writeln!(out, "\n{patch}")?;
            }
            stats.skipped += 1;
            continue;
        }

        loop {
            write!(
                out,
                "Action for '{}' [p=patch, a=apply, A=apply+discard, d=discard, s=skip, q=quit]: ",
                branch_name
            )?;
            out.flush()?;

            let mut choice = String::new();
            let n = input.read_line(&mut choice)?;
            if n == 0 {
                // Clean EOF stops interactive loop safely
                return Ok(stats);
            }
            match choice.trim() {
                "p" => {
                    let patch = store.diff_branch_patch(&branch_name)?;
                    if patch.is_empty() {
                        writeln!(out, "(empty patch)")?;
                    } else {
                        writeln!(out, "\n{patch}")?;
                    }
                }
                "a" | "A" => {
                    let discard_after = choice.trim() == "A";
                    match store.apply_branch(&branch_name, false) {
                        Ok(report) => {
                            writeln!(
                                out,
                                "Applied '{}' (+{} added, ~{} modified, -{} deleted)",
                                report.branch_name, report.added, report.modified, report.deleted
                            )?;
                            stats.applied += 1;
                            if discard_after {
                                store.discard_branch(&branch_name)?;
                                writeln!(out, "Discarded branch '{branch_name}'.")?;
                                stats.discarded += 1;
                            }
                            break;
                        }
                        Err(SnapError::HostConflict(paths)) => {
                            writeln!(
                                out,
                                "Host conflict detected on {paths:?}. Press 'f' to force apply, or 's' to skip."
                            )?;
                        }
                        Err(e) => return Err(e.into()),
                    }
                }
                "f" => {
                    let report = store.apply_branch(&branch_name, true)?;
                    writeln!(
                        out,
                        "Force-applied '{}' (+{} added, ~{} modified, -{} deleted)",
                        report.branch_name, report.added, report.modified, report.deleted
                    )?;
                    stats.applied += 1;
                    break;
                }
                "d" => {
                    store.discard_branch(&branch_name)?;
                    writeln!(out, "Discarded branch '{branch_name}'.")?;
                    stats.discarded += 1;
                    break;
                }
                "s" | "" => {
                    writeln!(out, "Skipped branch '{branch_name}'.")?;
                    stats.skipped += 1;
                    break;
                }
                "q" => {
                    writeln!(out, "Review ended.")?;
                    return Ok(stats);
                }
                other => {
                    writeln!(
                        out,
                        "Unknown choice '{other}' (use p, a, A, f, d, s, or q)."
                    )?;
                }
            }
        }
    }

    Ok(stats)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::io::Cursor;

    #[test]
    fn renders_mcp_config_for_standard_and_vscode_clients() {
        let ws = Path::new("/tmp/my-repo");
        let hf = Path::new("/tmp/my-repo/Hippofile.toml");

        let claude = render_mcp_client_config(McpClientKind::Claude, ws, Some(hf), None);
        assert_eq!(claude["mcpServers"]["hippo"]["command"], "hippo");
        let args = claude["mcpServers"]["hippo"]["args"].as_array().unwrap();
        assert!(args.iter().any(|a| a == "--hippofile"));

        let vscode = render_mcp_client_config(
            McpClientKind::Vscode,
            ws,
            None,
            Some(Path::new("/tmp/hippo.sock")),
        );
        assert_eq!(vscode["servers"]["hippo"]["type"], "stdio");
        assert!(vscode["servers"]["hippo"]["args"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a == "--unix"));
    }

    #[test]
    fn interactive_review_previews_patch_applies_winner_and_discards_loser() {
        let base = std::env::temp_dir().join(format!("hippo-review-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        fs::write(base.join("app.txt"), "v1\n").unwrap();

        let store = BranchStore::new(&base).unwrap();
        let b1 = store.create_branch("attempt-1").unwrap();
        let b2 = store.create_branch("attempt-2").unwrap();
        fs::write(b1.branch_path.join("app.txt"), "v2-winner\n").unwrap();
        fs::write(b2.branch_path.join("app.txt"), "v2-loser\n").unwrap();

        // Scripted responses: for attempt-1 preview patch ('p') then apply+discard ('A');
        // for attempt-2 discard ('d').
        let mut input = Cursor::new(b"p\nA\nd\n".to_vec());
        let mut output = Vec::new();
        let stats = run_branch_review(&store, None, false, &mut input, &mut output).unwrap();
        let rendered = String::from_utf8_lossy(&output);

        assert_eq!(
            stats,
            ReviewSummary {
                reviewed: 2,
                applied: 1,
                discarded: 2,
                skipped: 0,
            }
        );
        assert!(rendered.contains("+v2-winner"));
        assert_eq!(
            fs::read_to_string(base.join("app.txt")).unwrap(),
            "v2-winner\n"
        );
        assert!(store.list_branches().unwrap().is_empty());

        let _ = fs::remove_dir_all(&base);
    }
}
