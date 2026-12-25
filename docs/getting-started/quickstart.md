# 5-Minute Quickstart

This walkthrough takes you from an existing codebase to a validated `Hippofile.toml`, parallel Copy-on-Write agent branches, 3-way conflict-checked merging, and a live MCP stdio connection.

## 1. Synthesize a Least-Privilege `Hippofile.toml`

Run `hippo init` inside any project directory:

```bash
cd /path/to/your/project
hippo init
```

Hippo inspects your repository markers (`Cargo.toml`, `package.json`, `pyproject.toml`, `go.mod`, or `*.xcodeproj`) and generates a `Hippofile.toml` that allowlists **only** the package registries your stack uses, plus zero-trust secret placeholders:

```bash
hippo validate Hippofile.toml
```

```text
VALID: 'your-project' (Linux via Libkrun, 4 vCPUs, 4096 MiB RAM, 2 zero-trust secrets, 8 allowlisted domains)
  guest-env: ANTHROPIC_API_KEY=hippo_placeholder_anthropic_key_0001 (real secret isolated on host)
  guest-env: GITHUB_TOKEN=hippo_placeholder_github_pat_0001 (real secret isolated on host)
```

---

## 2. Create Parallel Copy-on-Write Agent Branches

Before letting multiple coding agents attempt refactors or migrations concurrently, fork isolated CoW worktrees under `.hippo-state/worktrees/`:

```bash
hippo fork refactor -n 3
hippo branches
```

```text
refactor-1	cow=true	changes=0	/path/to/your/project/.hippo-state/worktrees/refactor-1
refactor-2	cow=true	changes=0	/path/to/your/project/.hippo-state/worktrees/refactor-2
refactor-3	cow=true	changes=0	/path/to/your/project/.hippo-state/worktrees/refactor-3
```

!!! tip "Zero-Copy Speed on macOS & Linux"
    On macOS APFS (`clonefile(2)`) and Linux Btrfs/XFS (`FICLONE`), cloning a multi-gigabyte repository consumes zero duplicate data blocks until files are actually modified inside a branch.

---

## 3. Inspect Diffs & Merge with 3-Way Conflict Protection

Suppose an agent running in `refactor-1` modifies `src/lib.rs` and adds `src/new_module.rs`. Preview its exact changes without touching your host tree:

```bash
hippo diff refactor-1
```

```text
Added   	src/new_module.rs
Modified	src/lib.rs
```

Apply the winning branch back to your host workspace:

```bash
hippo apply refactor-1
```

If you (or another merged branch) edited `src/lib.rs` on the host *after* `refactor-2` was forked, attempting `hippo apply refactor-2` automatically blocks clobbering:

```text
Error: host workspace conflict on ["src/lib.rs"]: host files changed after fork (pass --force to overwrite)
```

Clean up unused branches when finished:

```bash
hippo discard refactor-1
hippo discard refactor-2
hippo discard refactor-3
```

---

## 4. Connect Your Coding Agent via MCP

Register `hippo mcp serve` in Claude Code, Cursor, Codex, or Antigravity—see [MCP Server & Coding Agents](../guides/mcp-integration.md) for full configuration snippets.
