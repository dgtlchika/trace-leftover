# trace-leftover

A read-only scanner that finds secret-like leftovers in AI agent session records.

AI coding agents keep full session records on your disk — prompts, tool calls, everything you pasted into them. If a secret (an API key, a token, a password) ever went through one of those sessions, it may still be sitting there in plaintext, long after you deleted the session from the UI.

**trace-leftover scans those records and shows you what is left behind — masked, offline, and read-only.**

## Why this exists

On 2026-11-29, I measured this on two machines (a Linux VM running Codex CLI 0.164.0-alpha.9, and a Windows PC running Codex CLI 0.172.0) with dummy marker strings:

- A marker pasted into a Codex CLI session remained in plaintext in the session records under `~/.codex/sessions` **and** in the SQLite databases.
- The marker **survived `codex delete`** — the rollout file was deleted, but the marker was still present in both SQLite databases (including WAL).
- With `--ephemeral`, the marker did **not** remain.
- The same pattern reproduced identically on both versions and both operating systems.

In other words: "deleted" sessions can leave secrets behind. This tool exists to make those leftovers visible.

## v0.1 scope

- **Codex CLI** — scan `~/.codex` session records and SQLite databases for secret-like strings.
- **Claude Code** — scan `~/.claude` session records the same way.
- Findings are displayed **masked** (only a short prefix/suffix is shown, enough to identify which secret it is — never the full value).
- Runs on Windows, macOS and Linux.

## Design principles

- **Read-only.** The scanner never modifies, moves or deletes anything it finds. Cleanup is your decision, done with your own tools.
- **Masked output.** Reports never contain a full secret value.
- **No network access.** Everything runs locally and offline.

## Status

Early development. v0.1 covers the two scanners above; other agents may follow.

---

*Built by [Digital Basement](https://github.com/dgtlchika) — measured, not guessed.*
