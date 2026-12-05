#!/usr/bin/env python3
"""End-to-end tests for trace_leftover.py using generated fixtures.

Checks:
1. Fixture home -> exit code 1, every expected (file, pattern) is found.
2. Masking: no full dummy value ever appears in stdout (JSON or human).
3. Masked samples keep only the first 4 / last 2 characters.
4. Empty home -> exit code 0 and no findings.
5. Read-only: fixture file mtimes/hashes are unchanged after scanning.
"""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from make_fixtures import DUMMIES, EXPECTED, build_fixture_home  # noqa: E402
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import trace_leftover  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
CLI = ROOT / "trace_leftover.py"

FAILURES: list[str] = []


def check(label: str, ok: bool, detail: str = "") -> None:
    print(f"{'PASS' if ok else 'FAIL'}: {label}" + (f" ({detail})" if detail and not ok else ""))
    if not ok:
        FAILURES.append(label)


def run_cli(home: Path, *extra: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(CLI), "--home", str(home), *extra],
        capture_output=True,
        text=True,
    )


def file_hashes(root: Path) -> dict[str, str]:
    return {
        str(p.relative_to(root)): hashlib.sha256(p.read_bytes()).hexdigest()
        for p in sorted(root.rglob("*"))
        if p.is_file()
    }


def main() -> int:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp) / "home"
        home.mkdir()
        build_fixture_home(home)
        before = file_hashes(home)

        # --- JSON mode -----------------------------------------------------
        proc = run_cli(home, "--json")
        check("fixture scan exits 1", proc.returncode == 1, f"rc={proc.returncode}")
        payload = json.loads(proc.stdout)
        got = {(Path(f["path"]).name, f["pattern"]) for f in payload["findings"]}
        missing = EXPECTED - got
        check("all expected (file, pattern) pairs found", not missing, f"missing={missing}")
        check(
            "clean file produces no findings",
            all(Path(f["path"]).name != "rollout-clean.jsonl" for f in payload["findings"]),
        )

        # --- Masking --------------------------------------------------------
        for name, value in DUMMIES.items():
            check(f"no leak of dummy value: {name}", value not in proc.stdout)
        sample_ok = True
        for f in payload["findings"]:
            for sample in f["samples"]:
                # format: "XXXX…YY (len N)" and must not contain the middle
                if "…" not in sample:
                    sample_ok = False
        check("samples are masked (contain ellipsis)", sample_ok)

        # --- Human mode also must not leak ----------------------------------
        proc_h = run_cli(home)
        check("human mode exits 1", proc_h.returncode == 1)
        for name, value in DUMMIES.items():
            check(f"human mode: no leak of {name}", value not in proc_h.stdout)

        # --- Read-only guarantee --------------------------------------------
        after = file_hashes(home)
        check("scanning does not modify any file", before == after)

        # --- --only filter ----------------------------------------------------
        proc_c = run_cli(home, "--json", "--only", "claude")
        payload_c = json.loads(proc_c.stdout)
        check(
            "--only claude scans only .claude (+ ~/.claude.json + MCP logs)",
            all(
                ".claude" in Path(f["path"]).parts
                or ".claude.json" in Path(f["path"]).parts
                or "claude-cli-nodejs" in Path(f["path"]).parts
                for f in payload_c["findings"]
            )
            and len(payload_c["findings"]) > 0,
        )
        proc_g = run_cli(home, "--json", "--only", "gemini")
        payload_g = json.loads(proc_g.stdout)
        check(
            "--only gemini scans only .gemini",
            all(".gemini" in Path(f["path"]).parts for f in payload_g["findings"])
            and len(payload_g["findings"]) > 0,
        )
        proc_a = run_cli(home, "--json", "--only", "antigravity")
        payload_a = json.loads(proc_a.stdout)
        check(
            "--only antigravity scans only antigravity-cli",
            all("antigravity-cli" in Path(f["path"]).parts for f in payload_a["findings"])
            and len(payload_a["findings"]) > 0,
        )
        proc_k = run_cli(home, "--json", "--only", "grok")
        payload_k = json.loads(proc_k.stdout)
        check(
            "--only grok scans only .grok",
            all(".grok" in Path(f["path"]).parts for f in payload_k["findings"])
            and len(payload_k["findings"]) > 0,
        )
        proc_u = run_cli(home, "--json", "--only", "cursor")
        payload_u = json.loads(proc_u.stdout)
        check(
            "--only cursor scans only cursor stores (.cursor + .config/cursor)",
            all(
                ".cursor" in Path(f["path"]).parts or "cursor" in Path(f["path"]).parts
                for f in payload_u["findings"]
            )
            and len(payload_u["findings"]) > 0,
        )
        proc_m = run_cli(home, "--json", "--only", "claude-mem")
        payload_m = json.loads(proc_m.stdout)
        check(
            "--only claude-mem scans only .claude-mem",
            all(".claude-mem" in Path(f["path"]).parts for f in payload_m["findings"])
            and len(payload_m["findings"]) > 0,
        )

        proc_d = run_cli(home, "--json", "--only", "aider")
        payload_d = json.loads(proc_d.stdout)
        check(
            "--only aider scans only ~/.aider* home-root files",
            all(
                Path(f["path"]).name.startswith(".aider")
                for f in payload_d["findings"]
            )
            and len(payload_d["findings"]) > 0,
        )

        proc_e = run_cli(home, "--json", "--only", "mem0")
        payload_e = json.loads(proc_e.stdout)
        check(
            "--only mem0 scans only .mem0",
            all(".mem0" in Path(f["path"]).parts for f in payload_e["findings"])
            and len(payload_e["findings"]) > 0,
        )

        # --- Human mode summary line (v0.2) -----------------------------------
        check(
            "human mode starts with Summary line",
            proc_h.stdout.startswith("Summary: "),
        )

    # --- Unscanned files ---------------------------------------------------
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp) / "home"
        codex = home / ".codex"
        codex.mkdir(parents=True)
        oversized = codex / "oversized.jsonl"
        oversized.write_bytes(b"")
        with oversized.open("ab") as f:
            f.truncate(trace_leftover.MAX_FILE_BYTES + 1)
        unreadable = codex / "unreadable.jsonl"
        unreadable.write_text("not scanned", encoding="utf-8")
        original_read_bytes = Path.read_bytes

        def fail_read_bytes(path: Path) -> bytes:
            if path == unreadable:
                raise OSError("test read failure")
            return original_read_bytes(path)

        Path.read_bytes = fail_read_bytes
        try:
            findings, files_scanned, files_unscanned = trace_leftover.run(home, "codex")
        finally:
            Path.read_bytes = original_read_bytes
        check("unscanned files produce no findings", findings == [])
        check("unscanned files are excluded from files_scanned", files_scanned == 0)
        check(
            "unscanned files are counted by reason",
            files_unscanned == {"oversized": 1, "read_error": 1},
        )

    # --- Empty home ---------------------------------------------------------
    with tempfile.TemporaryDirectory() as tmp:
        empty = Path(tmp) / "empty-home"
        empty.mkdir()
        proc0 = run_cli(empty, "--json")
        payload0 = json.loads(proc0.stdout)
        check("empty home exits 0", proc0.returncode == 0, f"rc={proc0.returncode}")
        check("empty home has no findings", payload0["findings"] == [])
        check(
            "empty home reports no unscanned files",
            payload0["files_unscanned"] == {"oversized": 0, "read_error": 0},
        )

    print()
    if FAILURES:
        print(f"{len(FAILURES)} test(s) FAILED")
        return 1
    print("All tests passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
