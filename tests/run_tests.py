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
import os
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


def test_baseline() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        home = root / "home"
        codex = home / ".codex"
        codex.mkdir(parents=True)
        source = codex / "records.jsonl"
        old = DUMMIES["openai_api_key"]
        new = old[:4] + "B" * (len(old) - 6) + old[-2:]
        source.write_text(old + "\n" + old, encoding="utf-8")
        baseline = root / "baseline.json"

        created = run_cli(home, "--only", "codex", "--json", "--write-baseline", str(baseline))
        data = json.loads(baseline.read_text(encoding="utf-8"))
        check("baseline creation retains normal findings and exit status",
              created.returncode == 1 and json.loads(created.stdout)["total_findings"] == 2)
        check("baseline stores one fingerprint per distinct value",
              data["version"] == 1 and len(data["findings"]) == 1
              and data["findings"][0]["path"] == ".codex/records.jsonl")
        check("baseline does not contain secret or masked sample",
              old not in baseline.read_text(encoding="utf-8")
              and trace_leftover.mask(old.encode()) not in baseline.read_text(encoding="utf-8"))
        unchanged = run_cli(home, "--only", "codex", "--json", "--baseline", str(baseline))
        check("baseline suppresses known findings and exits 0",
              unchanged.returncode == 0 and json.loads(unchanged.stdout)["findings"] == [])
        human = run_cli(home, "--only", "codex", "--baseline", str(baseline))
        check("baseline suppresses known findings in human output",
              human.returncode == 0 and "No new secret-like leftovers found." in human.stdout)

        source.write_text(old + "\n" + old + "\n" + new, encoding="utf-8")
        diff = run_cli(home, "--only", "codex", "--json", "--baseline", str(baseline))
        findings = json.loads(diff.stdout)["findings"]
        check("new value with same mask is reported without known occurrences",
              diff.returncode == 1 and len(findings) == 1 and findings[0]["count"] == 1
              and findings[0]["samples"] == [trace_leftover.mask(new.encode())])
        other = codex / "other.jsonl"
        other.write_text(old, encoding="utf-8")
        diff = run_cli(home, "--only", "codex", "--json", "--baseline", str(baseline))
        check("known value in a new file is reported",
              {Path(f["path"]).name for f in json.loads(diff.stdout)["findings"]}
              == {"records.jsonl", "other.jsonl"})

        before = baseline.read_bytes()
        overwrite = run_cli(home, "--only", "codex", "--write-baseline", str(baseline))
        check("baseline creation refuses to overwrite an existing file",
              overwrite.returncode == 2 and baseline.read_bytes() == before)
        missing = run_cli(home, "--only", "codex", "--baseline", str(root / "missing.json"))
        check("missing baseline fails without output", missing.returncode == 2 and not missing.stdout)
        for content in ("not json", '{"version": 2, "findings": []}',
                        '{"version": 1, "findings": [{"path": "x"}]}'):
            invalid = root / "invalid.json"
            invalid.write_text(content, encoding="utf-8")
            proc = run_cli(home, "--only", "codex", "--baseline", str(invalid))
            check("invalid baseline fails without output", proc.returncode == 2 and not proc.stdout)
        conflict = run_cli(home, "--baseline", str(baseline), "--write-baseline", str(root / "new.json"))
        check("baseline options are mutually exclusive", conflict.returncode == 2)


def test_pattern_summary() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp) / "home"
        codex = home / ".codex"
        codex.mkdir(parents=True)
        first = codex / "first.jsonl"
        second = codex / "second.jsonl"
        openai = DUMMIES["openai_api_key"]
        github = DUMMIES["github_token_classic"]
        first.write_text("\n".join([openai, openai, github]), encoding="utf-8")
        second.write_text("\n".join([openai, github, github]), encoding="utf-8")

        human = run_cli(home, "--only", "codex")
        json_result = run_cli(home, "--only", "codex", "--json")
        findings = json.loads(json_result.stdout)["findings"]
        check("pattern summary sums occurrences across files",
              human.returncode == 1 and human.stdout.endswith(
                  "Findings by pattern:\n  github_token_classic: 3\n  openai_api_key: 3\n"))
        check("individual finding lines remain unchanged",
              all(f"  [{f['pattern']}] x{f['count']}: {', '.join(f['samples'])}" in human.stdout
                  for f in findings))

        baseline = Path(tmp) / "baseline.json"
        run_cli(home, "--only", "codex", "--write-baseline", str(baseline))
        (codex / "third.jsonl").write_text(github, encoding="utf-8")
        filtered = run_cli(home, "--only", "codex", "--baseline", str(baseline))
        check("pattern summary excludes baseline findings and zero-count patterns",
              filtered.returncode == 1 and filtered.stdout.endswith(
                  "Findings by pattern:\n  github_token_classic: 1\n"))
        (codex / "third.jsonl").unlink()
        empty = run_cli(home, "--only", "codex", "--baseline", str(baseline))
        check("no pattern summary when there are no findings",
              empty.returncode == 0 and "Findings by pattern:" not in empty.stdout)


def test_nix() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        build_fixture_home(home)
        nix = home / ".config" / "nix"
        candidate = nix / "nix.conf"
        token = DUMMIES["nix_token"]
        content = (
            "# access-tokens = ignored.example=" + token + "\n"
            "other-setting = ignored.example=" + token + "\n"
            "access-tokens = github.com=" + token
            + " gitlab.example=PAT:" + token
            + "\tgitlab.com=OAuth2:" + token + " # ignored.example=" + token + "\n"
            "access-tokens = short.example=x empty.example= malformed\n"
        )
        candidate.write_text(content, encoding="utf-8")
        (nix / "nix.conf.backup").write_text(content, encoding="utf-8")
        selected = run_cli(home, "--only", "nix", "--json")
        human = run_cli(home, "--only", "nix")
        findings = json.loads(selected.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "nix_access_token"]
        check("nix detects all host tokens", selected.returncode == 1
              and len(matches) == 1 and matches[0]["count"] == 4
              and set(matches[0]["samples"]) == {
                  "github.com=" + trace_leftover.mask(token.encode()),
                  "gitlab.example=" + trace_leftover.mask(("PAT:" + token).encode()),
                  "gitlab.com=" + trace_leftover.mask(("OAuth2:" + token).encode()),
              })
        check("nix masks short tokens",
              trace_leftover.scan_bytes(b"access-tokens = short.example=x\n", ".config/nix/nix.conf")
              ["nix_access_token"]["samples"] == ["short.example=****"])
        check("nix masks token values in JSON and human output",
              token not in selected.stdout and token not in human.stdout)
        check("nix selector scans only the target", all(
              Path(f["path"]) == candidate for f in findings))
        check("nix pattern is path guarded", all(
              "nix_access_token" not in trace_leftover.scan_bytes(content.encode(), path)
              for path in (".codex/records.jsonl", ".config/nix/nix.conf.backup",
                           "other/.config/nix/nix.conf", ".config/other/nix.conf")))
        clean = run_cli(home / "nix-clean", "--only", "nix", "--json")
        check("nix config without access-tokens is clean",
              clean.returncode == 0 and json.loads(clean.stdout)["findings"] == [])


def test_conda() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        candidate = home / ".condarc"
        token = DUMMIES["conda_token"]
        password = DUMMIES["conda_password"]
        content = (
            "channels:\n"
            "  - https://conda.anaconda.org/t/" + token + "/channel\n"
            "  - https://user:" + password + "@example.com/t/" + token + "/channel\n"
            "  - ftp://user:" + "x" + "@[::1]/t/" + token + "/channel\n"
            "  - https://conda.anaconda.org/conda-forge\n"
            "custom_channels:\n"
            "  private: 'https://user:" + password + "@example.com/path'\n"
            "channel_alias: \"https://example.com/t/" + token + "/alias\"\n"
        )
        candidate.write_text(content, encoding="utf-8")
        (home / ".codex" / "sessions").mkdir(parents=True)
        (home / ".codex" / "sessions" / "other.jsonl").write_text(
            DUMMIES["github_token_classic"], encoding="utf-8")

        def probes() -> dict[str, bool]:
            default = run_cli(home, "--json")
            selected = run_cli(home, "--only", "conda", "--json")
            if default.returncode not in (0, 1) or selected.returncode not in (0, 1):
                return {"default": False, "selector": False}
            default_findings = json.loads(default.stdout)["findings"]
            selected_findings = json.loads(selected.stdout)["findings"]
            return {
                "default": any(Path(f["path"]).name == ".condarc"
                               and f["pattern"] == "condarc_channel_secret" for f in default_findings),
                "selector": selected.returncode == 1 and len(selected_findings) == 1
                and selected_findings[0]["pattern"] == "condarc_channel_secret"
                and selected_findings[0]["count"] == 7
                and Path(selected_findings[0]["path"]) == candidate,
            }

        check("conda default and selector discover only the expected target", all(probes().values()))
        selected = run_cli(home, "--only", "conda", "--json")
        human = run_cli(home, "--only", "conda")
        check("conda output masks token and password", all(
              secret not in output for secret in (token, password) for output in (selected.stdout, human.stdout))
              and candidate.read_text(encoding="utf-8") == content)
        matches = trace_leftover.scan_bytes(content.encode(), ".condarc").get("condarc_channel_secret", {})
        check("conda captures the secret components", matches.get("count") == 7
              and set(matches.get("samples", [])) == {trace_leftover.mask(token.encode()),
                                                       trace_leftover.mask(password.encode()), "****"})
        check("conda pattern is path guarded", "condarc_channel_secret" not in
              trace_leftover.scan_bytes(content.encode(), ".codex/records.jsonl"))
        baseline = home / "baseline.json"
        created = run_cli(home, "--only", "conda", "--json", "--write-baseline", str(baseline))
        filtered = run_cli(home, "--only", "conda", "--json", "--baseline", str(baseline))
        check("conda baseline suppresses both secret types", created.returncode == 1
              and filtered.returncode == 0 and json.loads(filtered.stdout)["findings"] == []
              and token not in baseline.read_text(encoding="utf-8")
              and password not in baseline.read_text(encoding="utf-8"))
        candidate.write_text(
            "channels:\n  - https://conda.anaconda.org/conda-forge\n"
            "  - https://user@example.com/path\n  - https://example.com/t//channel\n"
            "channel_alias: https://example.com/path\n",
            encoding="utf-8",
        )
        clean = run_cli(home, "--only", "conda", "--json")
        check("tokenless conda URLs produce no findings", clean.returncode == 0
              and json.loads(clean.stdout)["findings"] == [])
        candidate.write_text(content, encoding="utf-8")
        candidate.rename(home / ".condarc.broken")
        failed = {name for name, passed in probes().items() if not passed}
        check("breaking conda path fails exactly both discovery checks",
              failed == {"default", "selector"}, f"failed={failed}")
def test_pip() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        paths = [home / ".config" / "pip" / "pip.conf", home / ".pip" / "pip.conf"]
        secrets = [DUMMIES["pip_index_password"], DUMMIES["pip_extra_index_password"]]
        contents = [
            "[global]\nindex-url = https://fixture:" + secrets[0] + "@index.example.com/simple\n",
            "[global]\nextra-index-url =\n  https://fixture:" + secrets[1] + "@index.example.com/simple\n",
        ]
        for path, content in zip(paths, contents):
            path.parent.mkdir(parents=True)
            path.write_text(content, encoding="utf-8")

        result = run_cli(home, "--only", "pip", "--json")
        if result.returncode not in (0, 1):
            check("--only pip accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "pip_index_password"]
        check("pip detects passwords in both candidate files",
              result.returncode == 1 and len(matches) == 2
              and {Path(f["path"]) for f in matches} == set(paths)
              and all(f["count"] == 1 for f in matches))
        check("pip captures and masks only passwords",
              {s for f in matches for s in f["samples"]}
              == {trace_leftover.mask(secret.encode()) for secret in secrets}
              and all(secret not in result.stdout for secret in secrets))
        check("pip pattern is guarded to exact candidate paths",
              all("pip_index_password" not in trace_leftover.scan_bytes(contents[0].encode(), path)
                  for path in (".codex/records.jsonl", ".config/other/pip.conf", ".pip/pip.conf.bak")))
        special = (b"https://fixture:" + b"p%40ss:word" + b"@index.example.com/simple "
                   + b"https://" + b":x" + b"@index.example.com/simple")
        special_matches = trace_leftover.scan_bytes(special, ".pip/pip.conf")["pip_index_password"]
        check("pip handles encoded, colon-containing and short passwords",
              special_matches["count"] == 2
              and special_matches["samples"] == [trace_leftover.mask(b"p%40ss:word"), "****"])

        for path in paths:
            path.write_text(
                "[global]\nindex-url = https://index.example.com:443/simple\n"
                "extra-index-url = https://fixture@index.example.com/simple\n"
                "  https://fixture:" + "@index.example.com/simple\n"
                "  https://index.example.com/path@other.example.com/simple\n",
                encoding="utf-8",
            )
        clean = run_cli(home, "--only", "pip", "--json")
        check("pip URLs without passwords produce no findings",
              clean.returncode == 0 and not json.loads(clean.stdout)["findings"])
        for path, content in zip(paths, contents):
            path.write_text(content, encoding="utf-8")

        before = {(f["path"], f["pattern"]) for f in findings}
        for path in paths:
            broken_path = path.with_name("pip.conf.broken")
            path.rename(broken_path)
            broken = run_cli(home, "--only", "pip", "--json")
            after = {(f["path"], f["pattern"]) for f in json.loads(broken.stdout)["findings"]}
            check(f"breaking {path.relative_to(home)} removes exactly its expected pair",
                  broken.returncode == 1 and before - after == {(str(path), "pip_index_password")}
                  and not after - before)
            broken_path.rename(path)


def test_kafkactl() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        build_fixture_home(home)
        config = home / ".config" / "kafkactl" / "config.yml"
        result = run_cli(home, "--only", "kafkactl", "--json")
        if result.returncode not in (0, 1):
            check("--only kafkactl accepts the selector", False, result.stderr)
            return
        matches = [f for f in json.loads(result.stdout)["findings"]
                   if f["pattern"] == "kafkactl_credential"]
        secrets = [DUMMIES["kafkactl_" + key] for key in
                   ("sasl_password", "tls_passphrase", "registry_password")]
        check("kafkactl detects all context credentials",
              result.returncode == 1 and len(matches) == 1 and matches[0]["count"] == 3
              and matches[0]["samples"] == [trace_leftover.mask(s.encode()) for s in secrets])
        human = run_cli(home, "--only", "kafkactl")
        check("kafkactl values are masked in JSON and human output",
              all(s not in result.stdout and s not in human.stdout for s in secrets))
        check("kafkactl pattern is path guarded",
              "kafkactl_credential" not in trace_leftover.scan_bytes(
                  config.read_bytes(), ".config/other/config.yml"))

        content = (
            "password: outside\ncontexts:\n"
            "  anonymous:\n    brokers: [localhost:9092]\n"
            "    sasl:\n      password: ''\n"
            "  remote:\n"
            "    sasl:\n      password: \"short#value\" # comment\n"
            "    tls:\n      certKeyPassphrase: 'phrase with spaces'\n"
            "    registry:\n      password: null\n"
            "    schemaRegistry:\n      password: registry#value # comment\n"
            "      tls:\n        certKeyPassphrase: >-\n          block-secret\n"
            "    unrelated:\n      password: outside\n"
            "    description: |\n      sasl:\n        password: decoy\n"
            "other:\n  sasl:\n    password: outside\n"
        ).encode()
        values = [m.group(group) for m, group in trace_leftover.iter_kafkactl_credentials(content)]
        check("kafkactl respects context paths, YAML scalars and empty values",
              values == [b"short#value", b"phrase with spaces", b"registry#value", b"block-secret"])
        flow = (
            b"contexts: {remote: {brokers: [localhost:9092], sasl: {password: 'flow secret'},\n"
            b"  tls: {certKeyPassphrase: \"flow#phrase\"}, registry: {password: flow-secret}}}\n"
        )
        values = [m.group(group) for m, group in trace_leftover.iter_kafkactl_credentials(flow)]
        check("kafkactl detects nested and multiline flow mappings",
              values == [b"flow secret", b"flow#phrase", b"flow-secret"])
        config.write_bytes(content)
        for alternate in (home / ".kafkactl" / "config.yml",
                          home / "AppData" / "Roaming" / "kafkactl" / "config.yml"):
            alternate.parent.mkdir(parents=True, exist_ok=True)
            config.rename(alternate)
            found = run_cli(home, "--only", "kafkactl", "--json")
            check("kafkactl scans " + str(alternate.relative_to(home)),
                  any(f["pattern"] == "kafkactl_credential" and f["count"] == 4
                      for f in json.loads(found.stdout)["findings"]))
            alternate.rename(config)
        custom = home / "custom-appdata" / "kafkactl" / "config.yml"
        custom.parent.mkdir(parents=True)
        config.rename(custom)
        old_appdata = os.environ.get("APPDATA")
        try:
            os.environ["APPDATA"] = str(custom.parent.parent)
            found = run_cli(home, "--only", "kafkactl", "--json")
            check("kafkactl scans custom APPDATA under the selected home",
                  any(f["pattern"] == "kafkactl_credential" and f["count"] == 4
                      for f in json.loads(found.stdout)["findings"]))
        finally:
            if old_appdata is None:
                del os.environ["APPDATA"]
            else:
                os.environ["APPDATA"] = old_appdata
        custom.unlink()
        config.write_text(
            "contexts:\n  anonymous:\n    sasl:\n      password: []\n"
            "    registry:\n      password: {}\n", encoding="utf-8")
        unrelated = home / ".codex" / "unrelated.yml"
        unrelated.write_bytes(b"contexts:\n  x:\n    sasl:\n      password: " + secrets[0].encode() + b"\n")
        check("kafkactl skips unrelated YAML files",
              run_cli(home, "--only", "kafkactl", "--json").returncode == 0)


def test_clash() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        config = home / ".config" / "clash" / "config.yaml"
        config.parent.mkdir(parents=True)
        content = (
            "password: outside\n"
            "proxies: # proxy list\n"
            "  - name: block\n"
            "    password: short\n"
            "  - {name: inline, type: ss, password: 'with spaces!'}\n"
            "  - name: quoted\n"
            '    password: "punct!@#$%" # comment\n'
            "  - name: hash\n"
            "    password: hash#value # comment\n"
            '  - {name: "ok, password: decoy", type: ss} # , password: decoy\n'
            "  # password: commented\n"
            "proxy-groups:\n"
            "  - name: unrelated\n"
            "    password: outside\n"
        )
        config.write_text(content, encoding="utf-8")
        result = run_cli(home, "--only", "clash", "--json")
        if result.returncode not in (0, 1):
            check("--only clash accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "clash_proxy_password"]
        check("clash finds proxy passwords in block and inline entries",
              result.returncode == 1 and len(matches) == 1 and matches[0]["count"] == 4
              and all(Path(f["path"]) == config for f in findings))
        check("clash passwords are masked",
              all(value not in result.stdout for value in ("short", "with spaces!", "punct!@#$%", "hash#value")))
        check("clash captures complete bare values",
              [m.group(group) for m, group in trace_leftover.iter_clash_proxy_passwords(content.encode())]
              == [b"short", b"with spaces!", b"punct!@#$%", b"hash#value"])
        check("clash pattern is path guarded",
              "clash_proxy_password" not in trace_leftover.scan_bytes(
                  content.encode(), ".config/other/config.yaml"))
        check("clash finds passwords in a one-line proxy list",
              [m.group(group) for m, group in trace_leftover.iter_clash_proxy_passwords(
                  b"proxies: [{name: inline, password: 'one line'}]\n")]
              == [b"one line"])
        config.rename(config.with_name("config.yaml.broken"))
        broken = run_cli(home, "--only", "clash", "--json")
        check("breaking clash candidate path makes --only clash empty",
              broken.returncode == 0 and not json.loads(broken.stdout)["findings"])


def test_mailrc() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        mailrc = home / ".mailrc"
        mailrc.write_text(
            "account fixture {\n"
            " set smtp-auth-password" + "=short\n"
            " set smtp-auth-password" + "=hash#value\n"
            " set smtp-auth-password" + "='with spaces!'\n"
            " set smtp-auth-password" + "=\"punct!@#$%\"\n"
            "}\n"
            "machine mail.example login user password 'machine secret' port 993\n"
            "# set smtp-auth-password" + "=commented\n"
            "echo set smtp-auth-password" + "=unrelated\n"
            "set smtp-auth-password" + "=$reference\n"
            "set smtp-auth-passwordeval=command\n"
            "machine mail.example login passwordless\n",
            encoding="utf-8",
        )
        result = run_cli(home, "--only", "mailrc", "--json")
        if result.returncode not in (0, 1):
            check("--only mailrc accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "mailrc_password"]
        check("mailrc detects only password values", result.returncode == 1
              and len(matches) == 1 and matches[0]["count"] == 5
              and all(Path(f["path"]).name == ".mailrc" for f in findings))
        check("mailrc values are masked", all(value not in result.stdout
              for value in ("short", "hash#value", "with spaces!", "punct!@#$%", "machine secret")))
        check("mailrc captures complete unquoted values",
              trace_leftover.mask(b"hash#value") in matches[0]["samples"])
        check("mailrc pattern does not affect other targets",
              "mailrc_password" not in trace_leftover.scan_bytes(
                  b"set smtp-auth-password" + b"=somevalue\n", ".codex/records.jsonl"))

        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        mailrc.rename(home / ".mailrc.broken")
        broken = run_cli(home, "--only", "mailrc", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking mailrc path removes the expected pair",
              (before - after) == {(".mailrc", "mailrc_password")})
        check("breaking mailrc path makes --only mailrc empty",
              broken.returncode == 0 and not after)
def test_kodi() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        candidate = home / ".kodi" / "userdata" / "passwords.xml"
        candidate.parent.mkdir(parents=True)
        secret = DUMMIES["kodi_source_password"]
        candidate.write_text(
            "<passwords>\n"
            " <path><from>smb://host/share/</from><to>smb://user:" + secret + "@host/share/</to></path>\n"
            " <path><to pathversion=\"1\">ftp://fixture:" + "a%40b:cd&amp;ef" + "@host/share</to></path>\n"
            " <path><to>smb://host/share/</to></path>\n"
            " <path><to>smb://user@host/share/</to></path>\n"
            " <path><to>smb://host/share/user:pass@other/</to></path>\n"
            "</passwords>\n", encoding="utf-8",
        )
        result = run_cli(home, "--only", "kodi", "--json")
        if result.returncode not in (0, 1):
            check("--only kodi accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "kodi_source_password"]
        check("kodi detects only source passwords", result.returncode == 1
              and len(matches) == 1 and matches[0]["count"] == 2
              and all(Path(f["path"]) == candidate for f in findings))
        check("kodi captures and masks password components",
              bool(matches) and trace_leftover.mask(secret.encode()) in matches[0]["samples"]
              and trace_leftover.mask(b"a%40b:cd&amp;ef") in matches[0]["samples"]
              and secret not in result.stdout and "a%40b:cd&amp;ef" not in result.stdout)
        check("kodi pattern is restricted to its exact path",
              "kodi_source_password" not in trace_leftover.scan_bytes(
                  candidate.read_bytes(), ".other/userdata/passwords.xml"))
        candidate.write_text("<passwords><path><to>smb://host/share/</to></path></passwords>",
                             encoding="utf-8")
        clean = run_cli(home, "--only", "kodi", "--json")
        check("kodi source without userinfo has no findings",
              clean.returncode == 0 and not json.loads(clean.stdout)["findings"])


def test_semgrep() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        build_fixture_home(home)
        secrets = (DUMMIES["semgrep_api_token"], DUMMIES["semgrep_guardian_token"])
        result = run_cli(home, "--only", "semgrep", "--json")
        if result.returncode not in (0, 1):
            check("--only semgrep accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        pairs = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        check("semgrep detects both credential files", result.returncode == 1
              and {("settings.yml", "semgrep_api_token"),
                   ("guardian.yml", "semgrep_guardian_oauth_token")} <= pairs
              and all(Path(f["path"]).parent.name == ".semgrep" for f in findings))
        human = run_cli(home, "--only", "semgrep")
        check("semgrep values are masked in JSON and human output",
              all(secret not in result.stdout and secret not in human.stdout for secret in secrets)
              and all(trace_leftover.mask(secret.encode()) in result.stdout for secret in secrets))
        for field in ("access_token", "refresh_token", "id_token", "oauth_token"):
            data = f'  {field}: "{secrets[1]}" # comment\n'.encode()
            match = trace_leftover.scan_bytes(data, ".semgrep/guardian.yml")
            check(f"semgrep guardian detects {field}",
                  match.get("semgrep_guardian_oauth_token", {}).get("samples")
                  == [trace_leftover.mask(secrets[1].encode())])
        for field, pattern, path in (
            ("api_token", "semgrep_api_token", ".semgrep/settings.yml"),
            ("access_token", "semgrep_guardian_oauth_token", ".semgrep/guardian.yml"),
        ):
            for value in ("", "''", '""', "null", "~", "# comment"):
                check(f"semgrep ignores empty {field}: {value!r}",
                      pattern not in trace_leftover.scan_bytes(f"{field}: {value}\n".encode(), path))
            data = f"{field}: {secrets[0]}\n".encode()
            other = ".semgrep/guardian.yml" if field == "api_token" else ".semgrep/settings.yml"
            check(f"semgrep {field} pattern is restricted to its file",
                  all(pattern not in trace_leftover.scan_bytes(data, p)
                      for p in (other, ".codex/records.jsonl", ".other/settings.yml")))
        for name in ("settings.yml", "guardian.yml"):
            (home / ".semgrep" / name).rename(home / ".semgrep" / (name + ".broken"))
        missing = run_cli(home, "--only", "semgrep", "--json")
        check("semgrep ignores renamed credential files",
              missing.returncode == 0 and not json.loads(missing.stdout)["findings"])


def test_matrix_commander() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        config_dir = home / ".config" / "matrix-commander"
        config_dir.mkdir(parents=True)
        config_file = config_dir / "credentials.json"
        config_file.write_text(
            "{\n"
            "  \"homeserver\": \"https://matrix.example.org\",\n"
            "  \"user_id\": \"@dummy:matrix.example.org\",\n"
            "  \"access_token\": \"" + DUMMIES["matrix_commander_access_token"] + "\",\n"
            "  \"device_id\": \"DUMMYDEVICE\",\n"
            "  \"room_id\": \"!dummyroom:matrix.example.org\"\n"
            "}\n",
            encoding="utf-8")
        result = run_cli(home, "--only", "matrix-commander", "--json")
        if result.returncode not in (0, 1):
            check("--only matrix-commander accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        ga = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("matrix-commander detects the stored access token",
              result.returncode == 1 and len(ga) == 1 and ga[0]["count"] == 1
              and all(Path(f["path"]).name == "credentials.json" for f in findings))
        check("matrix-commander access token is masked",
              DUMMIES["matrix_commander_access_token"] not in result.stdout)
        config_file.rename(config_dir / "credentials.json.broken")
        broken = run_cli(home, "--only", "matrix-commander", "--json")
        check("breaking the matrix-commander file path makes --only matrix-commander empty",
              broken.returncode == 0
              and json.loads(broken.stdout)["findings"] == [])
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        config_dir = home / ".config" / "matrix-commander"
        config_dir.mkdir(parents=True)
        (config_dir / "credentials.json").write_text(
            "{\n"
            "  \"homeserver\": \"https://matrix.example.org\",\n"
            "  \"user_id\": \"@dummy:matrix.example.org\"\n"
            "}\n",
            encoding="utf-8")
        clean = run_cli(home, "--only", "matrix-commander", "--json")
        check("matrix-commander file without a token does not fire",
              clean.returncode == 0
              and json.loads(clean.stdout)["findings"] == [])


def test_twarc() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        config_file = home / ".twarc"
        config_file.write_text(
            "{\n"
            "  \"consumer_key\": \"" + DUMMIES["twarc_consumer_key"] + "\",\n"
            "  \"consumer_secret\": \"" + DUMMIES["twarc_consumer_secret"] + "\",\n"
            "  \"access_token\": \"" + DUMMIES["twarc_access_token"] + "\",\n"
            "  \"access_token_secret\": \"" + DUMMIES["twarc_access_token_secret"] + "\",\n"
            "  \"bearer_token\": \"" + DUMMIES["twarc_bearer_token"] + "\"\n"
            "}\n",
            encoding="utf-8")
        result = run_cli(home, "--only", "twarc", "--json")
        if result.returncode not in (0, 1):
            check("--only twarc accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        ga = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("twarc detects the stored credentials",
              result.returncode == 1 and len(ga) == 1 and ga[0]["count"] == 4
              and all(Path(f["path"]).name == ".twarc" for f in findings))
        check("twarc credentials are masked",
              DUMMIES["twarc_consumer_secret"] not in result.stdout
              and DUMMIES["twarc_access_token"] not in result.stdout
              and DUMMIES["twarc_access_token_secret"] not in result.stdout
              and DUMMIES["twarc_bearer_token"] not in result.stdout)
        config_file.rename(home / ".twarc.broken")
        broken = run_cli(home, "--only", "twarc", "--json")
        check("breaking the twarc file path makes --only twarc empty",
              broken.returncode == 0
              and json.loads(broken.stdout)["findings"] == [])
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        (home / ".twarc").write_text(
            "{\n"
            "  \"screen_name\": \"dummy\"\n"
            "}\n",
            encoding="utf-8")
        clean = run_cli(home, "--only", "twarc", "--json")
        check("twarc file without a secret does not fire",
              clean.returncode == 0
              and json.loads(clean.stdout)["findings"] == [])


def test_kubelogin() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        cache_dir = home / ".kube" / "cache" / "oidc-login"
        cache_dir.mkdir(parents=True)
        (cache_dir / "f0e1d2c3b4a59687f0e1d2c3b4a59687f0e1d2c3b4a59687f0e1d2c3b4a59687").write_text(
            "{\"id_token\": \"" + DUMMIES["kubelogin_id_token"] + "\", "
            "\"refresh_token\": \"" + DUMMIES["kubelogin_refresh_token"] + "\", "
            "\"token_type\": \"Bearer\"}\n",
            encoding="utf-8")
        (cache_dir / "f0e1d2c3b4a59687f0e1d2c3b4a59687f0e1d2c3b4a59687f0e1d2c3b4a59687.lock").write_text("", encoding="utf-8")
        result = run_cli(home, "--only", "kubelogin", "--json")
        if result.returncode not in (0, 1):
            check("--only kubelogin accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        jwt = [f for f in findings if f["pattern"] == "jwt"]
        ga = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("kubelogin detects the cached ID token and refresh token",
              result.returncode == 1 and len(jwt) == 1 and jwt[0]["count"] == 1
              and len(ga) == 1 and ga[0]["count"] == 2
              and all("oidc-login" in Path(f["path"]).parts for f in findings)
              and all(not f["path"].endswith(".lock") for f in findings))
        check("kubelogin tokens are masked",
              DUMMIES["kubelogin_id_token"] not in result.stdout
              and DUMMIES["kubelogin_refresh_token"] not in result.stdout)
        cache_dir.rename(home / ".kube" / "cache" / "oidc-login.broken")
        broken = run_cli(home, "--only", "kubelogin", "--json")
        check("breaking the kubelogin cache path makes --only kubelogin empty",
              broken.returncode == 0
              and json.loads(broken.stdout)["findings"] == [])
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        cache_dir = home / ".kube" / "cache" / "oidc-login"
        cache_dir.mkdir(parents=True)
        (cache_dir / "f0e1d2c3b4a59687f0e1d2c3b4a59687f0e1d2c3b4a59687f0e1d2c3b4a59687").write_text(
            "{\"token_type\": \"Bearer\"}\n",
            encoding="utf-8")
        clean = run_cli(home, "--only", "kubelogin", "--json")
        check("kubelogin cache entry without a secret does not fire",
              clean.returncode == 0
              and json.loads(clean.stdout)["findings"] == [])


def test_minikube() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        mk_dir = home / ".minikube"
        profile_dir = mk_dir / "profiles" / "minikube"
        profile_dir.mkdir(parents=True)
        key_text = (DUMMIES["private_key_block"] + "\n"
                    "-----END PRIVATE KEY-----\n")
        (mk_dir / "ca.key").write_text(key_text, encoding="utf-8")
        client_key = profile_dir / "client.key"
        client_key.write_text(key_text, encoding="utf-8")
        (profile_dir / "client.crt").write_text(
            "-----BEGIN CERTIFICATE-----\nfixture\n-----END CERTIFICATE-----\n",
            encoding="utf-8")
        result = run_cli(home, "--only", "minikube", "--json")
        if result.returncode not in (0, 1):
            check("--only minikube accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        pk = [f for f in findings if f["pattern"] == "private_key_block"]
        check("minikube detects the stored PEM private keys",
              result.returncode == 1 and len(pk) == 2
              and all(f["count"] == 1 for f in pk)
              and {Path(f["path"]).name for f in pk} == {"ca.key", "client.key"})
        check("minikube values are masked",
              DUMMIES["private_key_block"] not in result.stdout)
        client_key.rename(profile_dir / "client.key.broken")
        broken = run_cli(home, "--only", "minikube", "--json")
        broken_findings = json.loads(broken.stdout)["findings"]
        check("breaking the minikube client key path drops that finding",
              broken.returncode == 1 and len(broken_findings) == 1
              and Path(broken_findings[0]["path"]).name == "ca.key")
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        profile_dir = home / ".minikube" / "profiles" / "minikube"
        profile_dir.mkdir(parents=True)
        (profile_dir / "client.crt").write_text(
            "-----BEGIN CERTIFICATE-----\nfixture\n-----END CERTIFICATE-----\n",
            encoding="utf-8")
        clean = run_cli(home, "--only", "minikube", "--json")
        check("minikube tree without key files does not fire",
              clean.returncode == 0
              and json.loads(clean.stdout)["findings"] == [])


def test_semaphore() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        config_file = home / ".sem.yaml"
        config_file.write_text(
            "contexts:\n"
            "  dummy.semaphoreci.com:\n"
            "    token: " + DUMMIES["semaphore_token"] + "\n"
            "active-context: dummy.semaphoreci.com\n",
            encoding="utf-8")
        result = run_cli(home, "--only", "semaphore", "--json")
        if result.returncode not in (0, 1):
            check("--only semaphore accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        ga = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("semaphore detects the stored API token",
              result.returncode == 1 and len(ga) == 1 and ga[0]["count"] == 1
              and all(Path(f["path"]).name == ".sem.yaml" for f in findings))
        check("semaphore token is masked",
              DUMMIES["semaphore_token"] not in result.stdout)
        config_file.rename(home / ".sem.yaml.broken")
        broken = run_cli(home, "--only", "semaphore", "--json")
        check("breaking the semaphore config path makes --only semaphore empty",
              broken.returncode == 0
              and json.loads(broken.stdout)["findings"] == [])
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        (home / ".sem.yaml").write_text(
            "contexts:\n"
            "  dummy.semaphoreci.com:\n"
            "    host: dummy.semaphoreci.com\n"
            "active-context: dummy.semaphoreci.com\n",
            encoding="utf-8")
        clean = run_cli(home, "--only", "semaphore", "--json")
        check("semaphore file without a secret does not fire",
              clean.returncode == 0
              and json.loads(clean.stdout)["findings"] == [])


def test_jenkins_cli() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        config_file = home / ".jenkins.toml"
        config_file.write_text(
            "[config]\n"
            "timeout = 30\n"
            "\n"
            "[[jenkins]]\n"
            "name = \"SIT\"\n"
            "url = \"https://jenkins-sit.example.com\"\n"
            "user = \"dummy-user\"\n"
            "token = \"" + DUMMIES["jenkins_cli_token"] + "\"\n",
            encoding="utf-8")
        result = run_cli(home, "--only", "jenkins-cli", "--json")
        if result.returncode not in (0, 1):
            check("--only jenkins-cli accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        ga = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("jenkins-cli detects the stored API token",
              result.returncode == 1 and len(ga) == 1 and ga[0]["count"] == 1
              and all(Path(f["path"]).name == ".jenkins.toml" for f in findings))
        check("jenkins-cli token is masked",
              DUMMIES["jenkins_cli_token"] not in result.stdout)
        config_file.rename(home / ".jenkins.toml.broken")
        broken = run_cli(home, "--only", "jenkins-cli", "--json")
        check("breaking the jenkins-cli config path makes --only jenkins-cli empty",
              broken.returncode == 0
              and json.loads(broken.stdout)["findings"] == [])
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        (home / ".jenkins.toml").write_text(
            "[config]\n"
            "timeout = 30\n"
            "\n"
            "[[jenkins]]\n"
            "name = \"SIT\"\n"
            "url = \"https://jenkins-sit.example.com\"\n"
            "user = \"dummy-user\"\n",
            encoding="utf-8")
        clean = run_cli(home, "--only", "jenkins-cli", "--json")
        check("jenkins-cli file without a secret does not fire",
              clean.returncode == 0
              and json.loads(clean.stdout)["findings"] == [])


def test_openfaas() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        openfaas_dir = home / ".openfaas"
        openfaas_dir.mkdir(parents=True)
        config_file = openfaas_dir / "config.yml"
        config_file.write_text(
            "auths:\n"
            "- gateway: http://127.0.0.1:8080\n"
            "  auth: basic\n"
            "  token: " + DUMMIES["openfaas_token"] + "\n",
            encoding="utf-8")
        result = run_cli(home, "--only", "openfaas", "--json")
        if result.returncode not in (0, 1):
            check("--only openfaas accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        ga = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("openfaas detects the stored basic-auth token",
              result.returncode == 1 and len(ga) == 1 and ga[0]["count"] == 1
              and all(Path(f["path"]).name == "config.yml" for f in findings))
        check("openfaas token is masked",
              DUMMIES["openfaas_token"] not in result.stdout)
        config_file.rename(openfaas_dir / "config.yml.broken")
        broken = run_cli(home, "--only", "openfaas", "--json")
        check("breaking the openfaas config path makes --only openfaas empty",
              broken.returncode == 0
              and json.loads(broken.stdout)["findings"] == [])
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        openfaas_dir = home / ".openfaas"
        openfaas_dir.mkdir(parents=True)
        (openfaas_dir / "config.yml").write_text(
            "auths:\n"
            "- gateway: http://127.0.0.1:8080\n"
            "  auth: basic\n",
            encoding="utf-8")
        clean = run_cli(home, "--only", "openfaas", "--json")
        check("openfaas file without a secret does not fire",
              clean.returncode == 0
              and json.loads(clean.stdout)["findings"] == [])


def test_cdsapi() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        cdsapirc = home / ".cdsapirc"
        cdsapirc.write_text(
            "url: https://cds.climate.copernicus.eu/api\n"
            "key: " + DUMMIES["cdsapi_key"] + "\n"
            "verify: 0\n",
            encoding="utf-8",
        )
        result = run_cli(home, "--only", "cdsapi", "--json")
        if result.returncode not in (0, 1):
            check("--only cdsapi accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "cdsapi_key"]
        check("cdsapi detects the key value", result.returncode == 1
              and len(matches) == 1 and matches[0]["count"] == 1
              and all(Path(f["path"]).name == ".cdsapirc" for f in matches))
        check("cdsapi values are masked", DUMMIES["cdsapi_key"] not in result.stdout)
        check("cdsapi pattern does not affect other targets",
              "cdsapi_key" not in trace_leftover.scan_bytes(
                  b"key: " + DUMMIES["cdsapi_key"].encode() + b"\n", ".codex/records.jsonl"))

        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        cdsapirc.rename(home / ".cdsapirc.broken")
        broken = run_cli(home, "--only", "cdsapi", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking cdsapi path removes the expected pair",
              (before - after) == {(".cdsapirc", "cdsapi_key")})
        check("breaking cdsapi path makes --only cdsapi empty",
              broken.returncode == 0 and not after)


def test_dbeaver() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp) / "home"
        roots = (
            home / ".local" / "share" / "DBeaverData",
            home / "Library" / "DBeaverData",
            home / "AppData" / "Roaming" / "DBeaverData",
        )
        secret = DUMMIES["dbeaver_blob"]
        stores = []
        for root in roots:
            directory = root / "workspace6" / "project" / ".dbeaver"
            directory.mkdir(parents=True)
            store = directory / "credentials-config.json"
            store.write_bytes(b"\x00\xff" + secret.encode())
            stores.append(store)
        outside = home / "other" / ".dbeaver" / "credentials-config.json"
        outside.parent.mkdir(parents=True)
        outside.write_bytes(secret.encode())
        empty = roots[0] / "workspace6" / "empty" / ".dbeaver" / "credentials-config.json"
        empty.parent.mkdir(parents=True)
        empty.write_bytes(b"")
        nested = roots[0] / "workspace6" / "project" / "nested" / ".dbeaver" / "credentials-config.json"
        nested.parent.mkdir(parents=True)
        nested.write_bytes(secret.encode())

        result = run_cli(home, "--only", "dbeaver", "--json")
        if result.returncode not in (0, 1):
            check("--only dbeaver accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        check("dbeaver reports non-empty stores in each workspace root only",
              result.returncode == 1 and len(findings) == 3
              and {Path(f["path"]) for f in findings} == set(stores)
              and all(f["pattern"] == "dbeaver_credential_store" and f["count"] == 1
                      and f["samples"] == [] for f in findings))
        human = run_cli(home, "--only", "dbeaver")
        check("dbeaver never displays credential store bytes",
              secret not in result.stdout and secret not in human.stdout)
        baseline = Path(tmp) / "baseline.json"
        created = run_cli(home, "--only", "dbeaver", "--write-baseline", str(baseline))
        suppressed = run_cli(home, "--only", "dbeaver", "--baseline", str(baseline), "--json")
        check("dbeaver stores participate in baselines",
              created.returncode == 1 and secret not in baseline.read_text(encoding="utf-8")
              and suppressed.returncode == 0 and not json.loads(suppressed.stdout)["findings"])
        for store in stores:
            store.unlink()
        missing = run_cli(home, "--only", "dbeaver", "--json")
        check("dbeaver ignores unrelated and empty files",
              missing.returncode == 0 and not json.loads(missing.stdout)["findings"])


def test_dbeaver_data_sources() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp) / "home"
        directory = (home / ".local" / "share" / "DBeaverData"
                     / "workspace6" / "project" / ".dbeaver")
        directory.mkdir(parents=True)
        payload = {
            "folders": {},
            "connections": {
                "a": {"name": "fixture-alpha-conn", "save-password": True,
                      "configuration": {"host": "fixture.invalid", "user": "fixtureuser"}},
                "b": {"name": "fixture-beta-conn", "save-password": True,
                      "configuration": {"host": "fixture.invalid", "user": "fixtureuser"}},
                "c": {"name": "fixture-gamma-conn", "save-password": False,
                      "configuration": {"host": "fixture.invalid", "user": "fixtureuser"}},
                "d": {"name": "fixture-delta-conn",
                      "configuration": {"host": "fixture.invalid", "user": "fixtureuser"}},
            },
        }
        target = directory / "data-sources.json"
        target.write_text(json.dumps(payload), encoding="utf-8")
        outside = home / "other" / ".dbeaver" / "data-sources.json"
        outside.parent.mkdir(parents=True)
        outside.write_text(json.dumps(payload), encoding="utf-8")

        result = run_cli(home, "--only", "dbeaver", "--json")
        findings = json.loads(result.stdout)["findings"] if result.returncode in (0, 1) else []
        check("dbeaver counts save-password connections in workspace roots only",
              result.returncode == 1 and len(findings) == 1
              and Path(findings[0]["path"]) == target
              and findings[0]["pattern"] == "dbeaver_save_password"
              and findings[0]["count"] == 2 and findings[0]["samples"] == [])
        human = run_cli(home, "--only", "dbeaver")
        check("dbeaver never displays data-sources connection details",
              "fixture-alpha-conn" not in result.stdout
              and "fixture-alpha-conn" not in human.stdout
              and "fixtureuser" not in result.stdout)
        baseline = Path(tmp) / "baseline.json"
        created = run_cli(home, "--only", "dbeaver", "--write-baseline", str(baseline))
        suppressed = run_cli(home, "--only", "dbeaver", "--baseline", str(baseline), "--json")
        check("dbeaver save-password findings participate in baselines",
              created.returncode == 1 and suppressed.returncode == 0
              and not json.loads(suppressed.stdout)["findings"])
        target.write_text(json.dumps({"connections": {
            "c": {"name": "fixture-gamma-conn", "save-password": False}}}), encoding="utf-8")
        none_result = run_cli(home, "--only", "dbeaver", "--json")
        check("dbeaver ignores data-sources without save-password connections",
              none_result.returncode == 0 and not json.loads(none_result.stdout)["findings"])
        target.write_bytes(b"{not json")
        broken = run_cli(home, "--only", "dbeaver", "--json")
        check("dbeaver ignores malformed data-sources.json",
              broken.returncode == 0 and not json.loads(broken.stdout)["findings"])


def test_remmina() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        directory = home / ".local" / "share" / "remmina"
        directory.mkdir(parents=True)
        secret = DUMMIES["remmina_password"]
        connection = directory / "fixture.remmina"
        connection.write_text(
            "[remmina]\npassword=" + secret + "\n", encoding="utf-8"
        )
        (directory / "empty.remmina").write_text(
            "[remmina]\npassword=\npassword=  \n", encoding="utf-8"
        )
        (directory / "other.txt").write_text("password" + "=" + secret + "\n", encoding="utf-8")
        nested = directory / "nested"
        nested.mkdir()
        (nested / "nested.remmina").write_text("password" + "=" + secret + "\n", encoding="utf-8")

        result = run_cli(home, "--only", "remmina", "--json")
        if result.returncode not in (0, 1):
            check("--only remmina accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "remmina_password"]
        check("remmina detects only non-empty top-level connection passwords",
              result.returncode == 1 and len(matches) == 1 and matches[0]["count"] == 1
              and all(Path(f["path"]).name == "fixture.remmina" for f in findings))
        human = run_cli(home, "--only", "remmina")
        check("remmina values are masked in JSON and human output",
              secret not in result.stdout and secret not in human.stdout
              and trace_leftover.mask(secret.encode()) in result.stdout)
        data = b"password" + b"=" + secret.encode() + b"\n"
        check("remmina pattern is restricted to top-level connection paths",
              all("remmina_password" not in trace_leftover.scan_bytes(data, path)
                  for path in (".codex/fixture.remmina",
                               ".local/share/remmina/fixture.txt",
                               ".local/share/remmina/nested/fixture.remmina")))
        check("remmina pattern anchors the password line and accepts CRLF",
              "remmina_password" not in trace_leftover.scan_bytes(
                  b"# " + data,
                  ".local/share/remmina/fixture.remmina")
              and trace_leftover.scan_bytes(
                  data[:-1] + b"\r\n", ".local/share/remmina/fixture.remmina"
              )["remmina_password"]["count"] == 1)

        connection.rename(directory / "fixture.remmina.broken")
        broken = run_cli(home, "--only", "remmina", "--json")
        check("breaking remmina path makes --only remmina empty",
              broken.returncode == 0 and json.loads(broken.stdout)["findings"] == [])


def test_ecmwfapi() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        ecmwfapirc = home / ".ecmwfapirc"
        ecmwfapirc.write_text(
            "{\n"
            '    "url"   : "https://api.ecmwf.int/v1",\n'
            '    "key"   : "' + DUMMIES["ecmwfapi_key"] + '",\n'
            '    "email" : "fixture@example.com"\n'
            "}\n",
            encoding="utf-8",
        )
        result = run_cli(home, "--only", "ecmwfapi", "--json")
        if result.returncode not in (0, 1):
            check("--only ecmwfapi accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "ecmwfapi_key"]
        check("ecmwfapi detects the key value", result.returncode == 1
              and len(matches) == 1 and matches[0]["count"] == 1
              and all(Path(f["path"]).name == ".ecmwfapirc" for f in matches))
        check("ecmwfapi values are masked", DUMMIES["ecmwfapi_key"] not in result.stdout)
        check("ecmwfapi pattern does not affect other targets",
              "ecmwfapi_key" not in trace_leftover.scan_bytes(
                  b'"key"   : "' + DUMMIES["ecmwfapi_key"].encode() + b'",\n', ".codex/records.jsonl"))

        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        ecmwfapirc.rename(home / ".ecmwfapirc.broken")
        broken = run_cli(home, "--only", "ecmwfapi", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking ecmwfapi path removes the expected pair",
              (before - after) == {(".ecmwfapirc", "ecmwfapi_key")})
        check("breaking ecmwfapi path makes --only ecmwfapi empty",
              broken.returncode == 0 and not after)


def test_twurl() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        twurlrc = home / ".twurlrc"
        twurlrc.write_text(
            "---\n"
            "profiles:\n"
            "  fixtureuser:\n"
            "    " + DUMMIES["twurl_consumer_key"] + ":\n"
            "      consumer_secret: " + DUMMIES["twurl_consumer_secret"] + "\n"
            "      token: " + DUMMIES["twurl_token"] + "\n"
            "      secret: " + DUMMIES["twurl_secret"] + "\n"
            "default_profile:\n"
            "- fixtureuser\n"
            "- " + DUMMIES["twurl_consumer_key"] + "\n",
            encoding="utf-8",
        )
        result = run_cli(home, "--only", "twurl", "--json")
        if result.returncode not in (0, 1):
            check("--only twurl accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "twurl_credential"]
        check("twurl detects the credential values", result.returncode == 1
              and len(matches) == 1 and matches[0]["count"] == 3
              and all(Path(f["path"]).name == ".twurlrc" for f in matches))
        check("twurl values are masked",
              DUMMIES["twurl_consumer_secret"] not in result.stdout
              and DUMMIES["twurl_token"] not in result.stdout
              and DUMMIES["twurl_secret"] not in result.stdout)
        check("twurl pattern does not affect other targets",
              "twurl_credential" not in trace_leftover.scan_bytes(
                  b"consumer_secret: " + DUMMIES["twurl_consumer_secret"].encode() + b"\n", ".codex/records.jsonl"))

        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        twurlrc.rename(home / ".twurlrc.broken")
        broken = run_cli(home, "--only", "twurl", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking twurl path removes the expected pairs",
              (before - after) == {(".twurlrc", "twurl_credential"),
                                   (".twurlrc", "generic_assignment")})
        check("breaking twurl path makes --only twurl empty",
              broken.returncode == 0 and not after)


def test_cmus() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        cfgdir = home / ".config" / "cmus"
        cfgdir.mkdir(parents=True)
        rc = cfgdir / "rc"
        rc.write_text(
            "set listen=127.0.0.1\n"
            "set passwd=" + DUMMIES["cmus_passwd"] + "\n",
            encoding="utf-8",
        )
        result = run_cli(home, "--only", "cmus", "--json")
        if result.returncode not in (0, 1):
            check("--only cmus accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "cmus_passwd"]
        check("cmus detects the passwd value", result.returncode == 1
              and len(matches) == 1 and matches[0]["count"] == 1
              and all(Path(f["path"]).name == "rc" for f in matches))
        check("cmus values are masked",
              DUMMIES["cmus_passwd"] not in result.stdout)
        check("cmus pattern does not affect other targets",
              "cmus_passwd" not in trace_leftover.scan_bytes(
                  b"set passwd=" + DUMMIES["cmus_passwd"].encode() + b"\n", ".codex/records.jsonl"))
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        rc.rename(cfgdir / "rc.broken")
        broken = run_cli(home, "--only", "cmus", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking cmus path removes the expected pairs",
              (before - after) == {("rc", "cmus_passwd"),
                                   ("rc", "generic_assignment")})
        check("breaking cmus path makes --only cmus empty",
              broken.returncode == 0 and not after)


def test_ytdlp() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        cfgdir = home / ".config" / "yt-dlp"
        cfgdir.mkdir(parents=True)
        conf = cfgdir / "config"
        conf.write_text(
            "--ignore-errors\n"
            "--password " + DUMMIES["ytdlp_password"] + "\n",
            encoding="utf-8",
        )
        result = run_cli(home, "--only", "yt-dlp", "--json")
        if result.returncode not in (0, 1):
            check("--only yt-dlp accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "ytdlp_password"]
        check("yt-dlp detects the password value", result.returncode == 1
              and len(matches) == 1 and matches[0]["count"] == 1
              and all(Path(f["path"]).name == "config" for f in matches))
        check("yt-dlp values are masked",
              DUMMIES["ytdlp_password"] not in result.stdout)
        check("yt-dlp pattern does not affect other targets",
              "ytdlp_password" not in trace_leftover.scan_bytes(
                  b"--password " + DUMMIES["ytdlp_password"].encode() + b"\n", ".codex/records.jsonl"))
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        conf.rename(cfgdir / "config.broken")
        broken = run_cli(home, "--only", "yt-dlp", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking yt-dlp path removes the expected pairs",
              (before - after) == {("config", "ytdlp_password"),
                                   ("config", "fetchmail_password")})
        check("breaking yt-dlp path makes --only yt-dlp empty",
              broken.returncode == 0 and not after)


def test_mycli() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        conf = home / ".myclirc"
        conf.write_text(
            "[alias_dsn]\n"
            "fixturedb = mysql://fixture_user:" + DUMMIES["mycli_dsn_password"] + "@localhost:3306/fixturedb\n",
            encoding="utf-8",
        )
        result = run_cli(home, "--only", "mycli", "--json")
        if result.returncode not in (0, 1):
            check("--only mycli accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "mycli_dsn_password"]
        check("mycli detects the DSN password value", result.returncode == 1
              and len(matches) == 1 and matches[0]["count"] == 1
              and all(Path(f["path"]).name == ".myclirc" for f in matches))
        check("mycli values are masked",
              DUMMIES["mycli_dsn_password"] not in result.stdout)
        check("mycli pattern does not affect other targets",
              "mycli_dsn_password" not in trace_leftover.scan_bytes(
                  b"fixturedb = mysql://fixture_user:" + DUMMIES["mycli_dsn_password"].encode() + b"@localhost:3306/fixturedb\n", ".codex/records.jsonl"))
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        conf.rename(home / ".myclirc.broken")
        broken = run_cli(home, "--only", "mycli", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking mycli path removes the expected pairs",
              (before - after) == {(".myclirc", "mycli_dsn_password"),
                                   (".myclirc", "database_connection_url")})
        check("breaking mycli path makes --only mycli empty",
              broken.returncode == 0 and not after)


def test_pgcli() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        conf_dir = home / ".config" / "pgcli"
        conf_dir.mkdir(parents=True)
        conf = conf_dir / "config"
        conf.write_text(
            "[alias_dsn]\n"
            "fixturedb = postgresql://fixture_user:" + DUMMIES["pgcli_dsn_password"] + "@localhost:5432/fixturedb\n",
            encoding="utf-8",
        )
        result = run_cli(home, "--only", "pgcli", "--json")
        if result.returncode not in (0, 1):
            check("--only pgcli accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "pgcli_dsn_password"]
        check("pgcli detects the DSN password value", result.returncode == 1
              and len(matches) == 1 and matches[0]["count"] == 1
              and all(Path(f["path"]).name == "config" for f in matches))
        check("pgcli values are masked",
              DUMMIES["pgcli_dsn_password"] not in result.stdout)
        check("pgcli pattern does not affect other targets",
              "pgcli_dsn_password" not in trace_leftover.scan_bytes(
                  b"fixturedb = postgresql://fixture_user:" + DUMMIES["pgcli_dsn_password"].encode() + b"@localhost:5432/fixturedb\n", ".codex/records.jsonl"))
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        conf.rename(conf_dir / "config.broken")
        broken = run_cli(home, "--only", "pgcli", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking pgcli path removes the expected pairs",
              (before - after) == {("config", "pgcli_dsn_password"),
                                   ("config", "database_connection_url")})
        check("breaking pgcli path makes --only pgcli empty",
              broken.returncode == 0 and not after)


def test_harlequin() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        conf = home / ".harlequin.toml"
        conf.write_text(
            "[profiles.fixturepg]\n"
            "adapter = \"postgres\"\n"
            "password = \"" + DUMMIES["harlequin_password"] + "\"\n",
            encoding="utf-8",
        )
        result = run_cli(home, "--only", "harlequin", "--json")
        if result.returncode not in (0, 1):
            check("--only harlequin accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "harlequin_password"]
        check("harlequin detects the profile password value", result.returncode == 1
              and len(matches) == 1 and matches[0]["count"] == 1
              and all(Path(f["path"]).name == ".harlequin.toml" for f in matches))
        check("harlequin values are masked",
              DUMMIES["harlequin_password"] not in result.stdout)
        check("harlequin pattern does not affect other targets",
              "harlequin_password" not in trace_leftover.scan_bytes(
                  b"password = \"" + DUMMIES["harlequin_password"].encode() + b"\"\n", ".codex/records.jsonl"))
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        conf.rename(home / ".harlequin.toml.broken")
        broken = run_cli(home, "--only", "harlequin", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking harlequin path removes the expected pairs",
              (before - after) == {(".harlequin.toml", "harlequin_password"),
                                   (".harlequin.toml", "generic_assignment")})
        check("breaking harlequin path makes --only harlequin empty",
              broken.returncode == 0 and not after)


def test_sq() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        conf_dir = home / ".config" / "sq"
        conf_dir.mkdir(parents=True)
        conf = conf_dir / "sq.yml"
        conf.write_text(
            "sources:\n"
            "    - handle: \"@fixturepg\"\n"
            "      driver: postgres\n"
            "      location: postgres://fixture_user:" + DUMMIES["sq_dsn_password"] + "@localhost:5432/fixturedb\n",
            encoding="utf-8",
        )
        result = run_cli(home, "--only", "sq", "--json")
        if result.returncode not in (0, 1):
            check("--only sq accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "sq_dsn_password"]
        check("sq detects the DSN password value", result.returncode == 1
              and len(matches) == 1 and matches[0]["count"] == 1
              and all(Path(f["path"]).name == "sq.yml" for f in matches))
        check("sq values are masked",
              DUMMIES["sq_dsn_password"] not in result.stdout)
        check("sq pattern does not affect other targets",
              "sq_dsn_password" not in trace_leftover.scan_bytes(
                  b"      location: postgres://fixture_user:" + DUMMIES["sq_dsn_password"].encode() + b"@localhost:5432/fixturedb\n", ".codex/records.jsonl"))
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        conf.rename(conf_dir / "sq.yml.broken")
        broken = run_cli(home, "--only", "sq", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking sq path removes the expected pairs",
              (before - after) == {("sq.yml", "sq_dsn_password"),
                                   ("sq.yml", "database_connection_url")})
        check("breaking sq path makes --only sq empty",
              broken.returncode == 0 and not after)


def test_usql() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        conf_dir = home / ".config" / "usql"
        conf_dir.mkdir(parents=True)
        conf = conf_dir / "config.yaml"
        conf.write_text(
            "connections:\n"
            "    fixturepg: postgres://fixture_user:" + DUMMIES["usql_dsn_password"] + "@localhost:5432/fixturedb\n",
            encoding="utf-8",
        )
        result = run_cli(home, "--only", "usql", "--json")
        if result.returncode not in (0, 1):
            check("--only usql accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "usql_dsn_password"]
        check("usql detects the DSN password value", result.returncode == 1
              and len(matches) == 1 and matches[0]["count"] == 1
              and all(Path(f["path"]).name == "config.yaml" for f in matches))
        check("usql values are masked",
              DUMMIES["usql_dsn_password"] not in result.stdout)
        check("usql pattern does not affect other targets",
              "usql_dsn_password" not in trace_leftover.scan_bytes(
                  b"    fixturepg: postgres://fixture_user:" + DUMMIES["usql_dsn_password"].encode() + b"@localhost:5432/fixturedb\n", ".codex/records.jsonl"))
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        conf.rename(conf_dir / "config.yaml.broken")
        broken = run_cli(home, "--only", "usql", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking usql path removes the expected pairs",
              (before - after) == {("config.yaml", "usql_dsn_password"),
                                   ("config.yaml", "database_connection_url")})
        check("breaking usql path makes --only usql empty",
              broken.returncode == 0 and not after)


def test_meli() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        conf_dir = home / ".config" / "meli"
        conf_dir.mkdir(parents=True)
        conf = conf_dir / "config.toml"
        conf.write_text(
            "[accounts.fixture]\n"
            "server_password = \"" + DUMMIES["meli_server_password"] + "\"\n",
            encoding="utf-8",
        )
        result = run_cli(home, "--only", "meli", "--json")
        if result.returncode not in (0, 1):
            check("--only meli accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "meli_server_password"]
        check("meli detects the server password value", result.returncode == 1
              and len(matches) == 1 and matches[0]["count"] == 1
              and all(Path(f["path"]).name == "config.toml" for f in matches))
        check("meli values are masked",
              DUMMIES["meli_server_password"] not in result.stdout)
        check("meli pattern does not affect other targets",
              "meli_server_password" not in trace_leftover.scan_bytes(
                  b"server_password = \"" + DUMMIES["meli_server_password"].encode() + b"\"\n", ".codex/records.jsonl"))
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        conf.rename(conf_dir / "config.toml.broken")
        broken = run_cli(home, "--only", "meli", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking meli path removes the expected pairs",
              (before - after) == {("config.toml", "meli_server_password"),
                                   ("config.toml", "generic_assignment")})
        check("breaking meli path makes --only meli empty",
              broken.returncode == 0 and not after)


def test_homeassistant() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        storage = home / ".homeassistant" / ".storage"
        storage.mkdir(parents=True)
        auth = storage / "auth"
        auth.write_text(
        json.dumps({
            "version": 1,
            "minor_version": 1,
            "key": "auth",
            "data": {
                "users": [{
                    "id": "fixture-user-id",
                    "name": "Fixture User",
                    "is_owner": True,
                    "is_active": True,
                }],
                "credentials": [],
                "refresh_tokens": [{
                    "id": "fixture-refresh-token-id",
                    "user_id": "fixture-user-id",
                    "client_id": "https://example.invalid/",
                    "client_name": "Fixture Browser",
                    "client_icon": None,
                    "token_type": "normal",
                    "token": DUMMIES["homeassistant_refresh_token"],
                    "jwt_key": DUMMIES["homeassistant_jwt_key"],
                    "expire_at": None,
                    "last_used_at": None,
                    "access_token_expiration": 1800,
                }],
                "access_tokens": [],
            },
        }, indent=2),
            encoding="utf-8")
        result = run_cli(home, "--only", "homeassistant", "--json")
        if result.returncode not in (0, 1):
            check("--only homeassistant accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "homeassistant_auth_token"]
        check("homeassistant detects the stored refresh token and jwt_key",
              result.returncode == 1 and len(matches) == 1 and matches[0]["count"] == 2
              and all(Path(f["path"]).name == "auth" for f in matches))
        check("homeassistant values are masked",
              DUMMIES["homeassistant_refresh_token"] not in result.stdout
              and DUMMIES["homeassistant_jwt_key"] not in result.stdout)
        check("homeassistant pattern does not affect other paths",
              "homeassistant_auth_token" not in trace_leftover.scan_bytes(
                  b'{"token": "' + DUMMIES["homeassistant_refresh_token"].encode() + b'"}',
                  ".codex/records.jsonl"))
        auth.rename(storage / "auth.broken")
        broken = run_cli(home, "--only", "homeassistant", "--json")
        check("breaking the homeassistant auth path makes --only homeassistant empty",
              broken.returncode == 0
              and json.loads(broken.stdout)["findings"] == [])
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        storage = home / ".homeassistant" / ".storage"
        storage.mkdir(parents=True)
        (storage / "auth").write_text(
            json.dumps({
                "version": 1,
                "key": "auth",
                "data": {
                    "users": [{"id": "fixture-user-id", "name": "Fixture User"}],
                    "credentials": [],
                    "refresh_tokens": [],
                    "access_tokens": [],
                },
            }, indent=2),
            encoding="utf-8")
        clean = run_cli(home, "--only", "homeassistant", "--json")
        check("homeassistant auth store without tokens does not fire",
              clean.returncode == 0
              and json.loads(clean.stdout)["findings"] == [])


def test_prism_launcher() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        datadir = home / ".local" / "share" / "PrismLauncher"
        datadir.mkdir(parents=True)
        accounts = datadir / "accounts.json"
        accounts.write_text(
        json.dumps({
            "accounts": [{
                "entityID": "00000000441cc123",
                "type": "MSA",
                "msa": {
                    "user_id": "00000000441cc123",
                    "access_token": DUMMIES["generic_assignment"],
                    "access_token_expires_in": 86400,
                    "refresh_token": DUMMIES["generic_assignment"],
                    "token_type": "Bearer",
                },
                "profile": {"name": "FixturePlayer", "id": "2533274790395904"},
            }],
            "activeAccountLocalId": "00000000441cc123",
        }, indent=4),
            encoding="utf-8")
        result = run_cli(home, "--only", "prism-launcher", "--json")
        if result.returncode not in (0, 1):
            check("--only prism-launcher accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("prism-launcher detects the stored MSA tokens",
              result.returncode == 1 and len(matches) == 1 and matches[0]["count"] == 2
              and all(Path(f["path"]).name == "accounts.json" for f in matches))
        check("prism-launcher values are masked",
              DUMMIES["generic_assignment"] not in result.stdout)
        accounts.rename(datadir / "accounts.json.broken")
        broken = run_cli(home, "--only", "prism-launcher", "--json")
        check("breaking the prism-launcher accounts path makes --only prism-launcher empty",
              broken.returncode == 0
              and json.loads(broken.stdout)["findings"] == [])
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        datadir = (home / ".var" / "app" / "org.prismlauncher.PrismLauncher"
                   / "data" / "PrismLauncher")
        datadir.mkdir(parents=True)
        (datadir / "accounts.json").write_text(
        json.dumps({
            "accounts": [{
                "entityID": "00000000441cc123",
                "type": "MSA",
                "msa": {
                    "user_id": "00000000441cc123",
                    "access_token": DUMMIES["generic_assignment"],
                    "access_token_expires_in": 86400,
                    "refresh_token": DUMMIES["generic_assignment"],
                    "token_type": "Bearer",
                },
                "profile": {"name": "FixturePlayer", "id": "2533274790395904"},
            }],
            "activeAccountLocalId": "00000000441cc123",
        }, indent=4),
            encoding="utf-8")
        result = run_cli(home, "--only", "prism-launcher", "--json")
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("prism-launcher detects the stored MSA tokens at the Flatpak path",
              result.returncode == 1 and len(matches) == 1 and matches[0]["count"] == 2)
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        datadir = home / ".local" / "share" / "PrismLauncher"
        datadir.mkdir(parents=True)
        (datadir / "accounts.json").write_text(
            json.dumps({
                "accounts": [{
                    "entityID": "00000000441cc123",
                    "type": "MSA",
                    "profile": {"name": "FixturePlayer", "id": "2533274790395904"},
                }],
                "activeAccountLocalId": "00000000441cc123",
            }, indent=4),
            encoding="utf-8")
        clean = run_cli(home, "--only", "prism-launcher", "--json")
        check("prism-launcher accounts file without tokens does not fire",
              clean.returncode == 0
              and json.loads(clean.stdout)["findings"] == [])


def test_shopify_cli() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        storedir = home / ".config" / "shopify-cli-kit-nodejs"
        storedir.mkdir(parents=True)
        config = storedir / "config.json"
        config.write_text(
        json.dumps({
            "currentSession": {
                "accessToken": DUMMIES["generic_assignment"],
                "refreshToken": DUMMIES["generic_assignment"],
                "expiresAt": "2026-12-31T00:00:00.000Z",
                "scopes": ["read_themes", "write_themes"],
            },
            "accounts": {
                "shop": {"domain": "fixture-store.myshopify.com"},
            },
        }, indent=4),
            encoding="utf-8")
        result = run_cli(home, "--only", "shopify-cli", "--json")
        if result.returncode not in (0, 1):
            check("--only shopify-cli accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("shopify-cli detects the stored session tokens",
              result.returncode == 1 and len(matches) == 1 and matches[0]["count"] == 2
              and all(Path(f["path"]).name == "config.json" for f in matches))
        check("shopify-cli values are masked",
              DUMMIES["generic_assignment"] not in result.stdout)
        config.rename(storedir / "config.json.broken")
        broken = run_cli(home, "--only", "shopify-cli", "--json")
        check("breaking the shopify-cli store path makes --only shopify-cli empty",
              broken.returncode == 0
              and json.loads(broken.stdout)["findings"] == [])
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        storedir = home / ".config" / "shopify-cli-store-nodejs"
        storedir.mkdir(parents=True)
        (storedir / "config.json").write_text(
        json.dumps({
            "currentSession": {
                "accessToken": DUMMIES["generic_assignment"],
                "refreshToken": DUMMIES["generic_assignment"],
                "expiresAt": "2026-12-31T00:00:00.000Z",
                "scopes": ["read_themes", "write_themes"],
            },
            "accounts": {
                "shop": {"domain": "fixture-store.myshopify.com"},
            },
        }, indent=4),
            encoding="utf-8")
        result = run_cli(home, "--only", "shopify-cli", "--json")
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("shopify-cli detects the stored session tokens at the store-nodejs path",
              result.returncode == 1 and len(matches) == 1 and matches[0]["count"] == 2)
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        storedir = home / ".config" / "shopify-cli-kit-nodejs"
        storedir.mkdir(parents=True)
        (storedir / "config.json").write_text(
            json.dumps({
                "accounts": {
                    "shop": {"domain": "fixture-store.myshopify.com"},
                },
            }, indent=4),
            encoding="utf-8")
        clean = run_cli(home, "--only", "shopify-cli", "--json")
        check("shopify-cli store file without tokens does not fire",
              clean.returncode == 0
              and json.loads(clean.stdout)["findings"] == [])


def test_chainstack() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        confdir = home / ".config" / "chainstack"
        confdir.mkdir(parents=True)
        config = confdir / "config.yaml"
        config.write_text(
        "current_context: cloud\n"
        "contexts:\n"
        "  cloud:\n"
        "    api_key: " + DUMMIES["generic_assignment"] + "\n",
            encoding="utf-8")
        result = run_cli(home, "--only", "chainstack", "--json")
        if result.returncode not in (0, 1):
            check("--only chainstack accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("chainstack detects the stored API key",
              result.returncode == 1 and len(matches) == 1 and matches[0]["count"] == 1
              and all(Path(f["path"]).name == "config.yaml" for f in matches))
        check("chainstack values are masked",
              DUMMIES["generic_assignment"] not in result.stdout)
        config.rename(confdir / "config.yaml.broken")
        broken = run_cli(home, "--only", "chainstack", "--json")
        check("breaking the chainstack config path makes --only chainstack empty",
              broken.returncode == 0
              and json.loads(broken.stdout)["findings"] == [])
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        confdir = home / ".config" / "chainstack"
        confdir.mkdir(parents=True)
        (confdir / "config.yaml").write_text(
            "current_context: cloud\n",
            encoding="utf-8")
        clean = run_cli(home, "--only", "chainstack", "--json")
        check("chainstack config file without an API key does not fire",
              clean.returncode == 0
              and json.loads(clean.stdout)["findings"] == [])


def test_datocms() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        confdir = home / ".config" / "datocms"
        confdir.mkdir(parents=True)
        config = confdir / "credentials.json"
        config.write_text(
        "{\n"
        "  \"access_token\": \"" + DUMMIES["generic_assignment"] + "\",\n"
        "  \"refresh_token\": \"" + DUMMIES["generic_assignment"] + "\"\n"
        "}\n",
            encoding="utf-8")
        result = run_cli(home, "--only", "datocms", "--json")
        if result.returncode not in (0, 1):
            check("--only datocms accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("datocms detects the stored credentials",
              result.returncode == 1 and len(matches) == 1 and matches[0]["count"] == 2
              and all(Path(f["path"]).name == "credentials.json" for f in matches))
        check("datocms values are masked",
              DUMMIES["generic_assignment"] not in result.stdout)
        config.rename(confdir / "credentials.json.broken")
        broken = run_cli(home, "--only", "datocms", "--json")
        check("breaking the datocms credentials path makes --only datocms empty",
              broken.returncode == 0
              and json.loads(broken.stdout)["findings"] == [])
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        confdir = home / ".config" / "datocms"
        confdir.mkdir(parents=True)
        (confdir / "credentials.json").write_text(
            "{\"siteId\": \"12345\"}\n",
            encoding="utf-8")
        clean = run_cli(home, "--only", "datocms", "--json")
        check("datocms credentials file without tokens does not fire",
              clean.returncode == 0
              and json.loads(clean.stdout)["findings"] == [])


def test_ocm() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        confdir = home / ".config" / "ocm"
        confdir.mkdir(parents=True)
        config = confdir / "ocm.json"
        config.write_text(
        "{\n"
        "  \"access_token\": \"" + DUMMIES["generic_assignment"] + "\",\n"
        "  \"refresh_token\": \"" + DUMMIES["generic_assignment"] + "\",\n"
        "  \"client_id\": \"cloud-services\",\n"
        "  \"client_secret\": \"" + DUMMIES["generic_assignment"] + "\",\n"
        "  \"url\": \"https://api.openshift.com\",\n"
        "  \"token_url\": \"https://sso.redhat.com/auth/realms/redhat-external/protocol/openid-connect/token\"\n"
        "}\n",
            encoding="utf-8")
        result = run_cli(home, "--only", "ocm", "--json")
        if result.returncode not in (0, 1):
            check("--only ocm accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("ocm detects the stored tokens and client secret",
              result.returncode == 1 and len(matches) == 1 and matches[0]["count"] == 3
              and all(Path(f["path"]).name == "ocm.json" for f in matches))
        check("ocm values are masked",
              DUMMIES["generic_assignment"] not in result.stdout)
        config.rename(confdir / "ocm.json.broken")
        broken = run_cli(home, "--only", "ocm", "--json")
        check("breaking the ocm config path makes --only ocm empty",
              broken.returncode == 0
              and json.loads(broken.stdout)["findings"] == [])
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        confdir = home / ".config" / "ocm"
        confdir.mkdir(parents=True)
        (confdir / "ocm.json").write_text(
            "{\"url\": \"https://api.openshift.com\", \"client_id\": \"cloud-services\"}\n",
            encoding="utf-8")
        clean = run_cli(home, "--only", "ocm", "--json")
        check("ocm config file without secrets does not fire",
              clean.returncode == 0
              and json.loads(clean.stdout)["findings"] == [])


def test_cachix() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        confdir = home / ".config" / "cachix"
        confdir.mkdir(parents=True)
        dhall = confdir / "cachix.dhall"
        dhall.write_text(
            "{ authToken = \"" + DUMMIES["cachix_auth_token"] + "\"\n"
            ", binaryCaches = [ { name = \"mycache\"\n"
            "                   , secretKey = \"" + DUMMIES["cachix_signing_key"] + "\" } ]\n"
            "}\n",
            encoding="utf-8")
        result = run_cli(home, "--only", "cachix", "--json")
        if result.returncode not in (0, 1):
            check("--only cachix accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "cachix_signing_key"]
        check("cachix detects the stored signing key",
              result.returncode == 1 and len(matches) == 1 and matches[0]["count"] == 1
              and all(Path(f["path"]).name == "cachix.dhall" for f in matches))
        check("cachix values are masked",
              DUMMIES["cachix_signing_key"] not in result.stdout
              and DUMMIES["cachix_auth_token"] not in result.stdout)
        check("cachix pattern does not affect other targets",
              "cachix_signing_key" not in trace_leftover.scan_bytes(
                  dhall.read_bytes(), ".config/other/cachix.dhall"))
        dhall.rename(confdir / "cachix.dhall.broken")
        broken = run_cli(home, "--only", "cachix", "--json")
        check("breaking the cachix config path makes --only cachix empty",
              broken.returncode == 0
              and json.loads(broken.stdout)["findings"] == [])
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        confdir = home / ".config" / "cachix"
        confdir.mkdir(parents=True)
        (confdir / "cachix.dhall").write_text(
            "{ binaryCaches = [] }\n",
            encoding="utf-8")
        clean = run_cli(home, "--only", "cachix", "--json")
        check("cachix config file without secrets does not fire",
              clean.returncode == 0
              and json.loads(clean.stdout)["findings"] == [])


def test_openbao() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        token_file = home / ".vault-token"
        token_file.write_text(DUMMIES["openbao_token"] + "\n", encoding="utf-8")
        result = run_cli(home, "--only", "vault", "--json")
        if result.returncode not in (0, 1):
            check("--only vault accepts the selector (openbao)", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "openbao_token"]
        check("openbao detects the stored s.-prefixed token",
              result.returncode == 1 and len(matches) == 1 and matches[0]["count"] == 1
              and all(Path(f["path"]).name == ".vault-token" for f in matches))
        check("openbao values are masked",
              DUMMIES["openbao_token"] not in result.stdout)
        check("openbao pattern does not affect other targets",
              "openbao_token" not in trace_leftover.scan_bytes(
                  token_file.read_bytes(), ".config/other/.vault-token"))
        token_file.rename(home / ".vault-token.broken")
        broken = run_cli(home, "--only", "vault", "--json")
        check("breaking the token path makes --only vault empty (openbao)",
              broken.returncode == 0
              and json.loads(broken.stdout)["findings"] == [])
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        (home / ".vault-token").write_text("not-a-token\n", encoding="utf-8")
        clean = run_cli(home, "--only", "vault", "--json")
        check("token file without a token shape does not fire (openbao)",
              clean.returncode == 0
              and json.loads(clean.stdout)["findings"] == [])


def test_onedrive() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        confdir = home / ".config" / "onedrive"
        confdir.mkdir(parents=True)
        token = confdir / "refresh_token"
        token.write_text(
            DUMMIES["onedrive_refresh_token"] + "\n",
            encoding="utf-8")
        result = run_cli(home, "--only", "onedrive", "--json")
        if result.returncode not in (0, 1):
            check("--only onedrive accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "onedrive_refresh_token"]
        check("onedrive detects the stored refresh token",
              result.returncode == 1 and len(matches) == 1 and matches[0]["count"] == 1
              and all(Path(f["path"]).name == "refresh_token" for f in matches))
        check("onedrive values are masked",
              DUMMIES["onedrive_refresh_token"] not in result.stdout)
        check("onedrive pattern does not affect other targets",
              "onedrive_refresh_token" not in trace_leftover.scan_bytes(
                  (DUMMIES["onedrive_refresh_token"] + "\n").encode(), ".config/other/refresh_token"))
        token.rename(confdir / "refresh_token.broken")
        broken = run_cli(home, "--only", "onedrive", "--json")
        check("breaking the onedrive refresh token path makes --only onedrive empty",
              broken.returncode == 0
              and json.loads(broken.stdout)["findings"] == [])
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        confdir = home / ".config" / "onedrive"
        confdir.mkdir(parents=True)
        (confdir / "refresh_token").write_text(
            "placeholder\n",
            encoding="utf-8")
        clean = run_cli(home, "--only", "onedrive", "--json")
        check("onedrive refresh token file without a token does not fire",
              clean.returncode == 0
              and json.loads(clean.stdout)["findings"] == [])


def test_qinglong() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        confdir = home / ".config" / "qinglong"
        confdir.mkdir(parents=True)
        config = confdir / "cli.json"
        config.write_text(
        "{\n"
        "  \"url\": \"https://ql.example.com\",\n"
        "  \"client_id\": \"dummy-client-id\",\n"
        "  \"client_secret\": \"" + DUMMIES["generic_assignment"] + "\",\n"
        "  \"token\": \"" + DUMMIES["generic_assignment"] + "\",\n"
        "  \"refresh_token\": \"" + DUMMIES["generic_assignment"] + "\"\n"
        "}\n",
            encoding="utf-8")
        result = run_cli(home, "--only", "qinglong", "--json")
        if result.returncode not in (0, 1):
            check("--only qinglong accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("qinglong detects the stored credentials and token",
              result.returncode == 1 and len(matches) == 1 and matches[0]["count"] == 3
              and all(Path(f["path"]).name == "cli.json" for f in matches))
        check("qinglong values are masked",
              DUMMIES["generic_assignment"] not in result.stdout)
        config.rename(confdir / "cli.json.broken")
        broken = run_cli(home, "--only", "qinglong", "--json")
        check("breaking the qinglong config path makes --only qinglong empty",
              broken.returncode == 0
              and json.loads(broken.stdout)["findings"] == [])
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        confdir = home / ".config" / "qinglong"
        confdir.mkdir(parents=True)
        (confdir / "cli.json").write_text(
            "{\"url\": \"https://ql.example.com\", \"client_id\": \"dummy-client-id\"}\n",
            encoding="utf-8")
        clean = run_cli(home, "--only", "qinglong", "--json")
        check("qinglong config file without secrets does not fire",
              clean.returncode == 0
              and json.loads(clean.stdout)["findings"] == [])


def test_odbc() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        odbc_ini = home / ".odbc.ini"
        odbc_ini.write_text(
            "[fixturedb]\n"
            "Driver = ODBC Driver 18 for SQL Server\n"
            "Server = tcp:fixture.example.invalid,1433\n"
            "Database = fixture\n"
            "UID = fixtureuser\n"
            "PWD = " + DUMMIES["odbc_pwd"] + "\n"
            "[fixturedb2]\n"
            "PWD=" + DUMMIES["odbc_pwd"] + "\n",
            encoding="utf-8")
        result = run_cli(home, "--only", "odbc", "--json")
        if result.returncode not in (0, 1):
            check("--only odbc accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "odbc_pwd"]
        check("odbc detects the stored PWD passwords",
              result.returncode == 1 and len(matches) == 1 and matches[0]["count"] == 2
              and all(Path(f["path"]).name == ".odbc.ini" for f in matches))
        check("odbc values are masked",
              DUMMIES["odbc_pwd"] not in result.stdout)
        check("odbc pattern does not affect other targets",
              "odbc_pwd" not in trace_leftover.scan_bytes(
                  b"PWD = " + DUMMIES["odbc_pwd"].encode() + b"\n", ".config/other/config.ini"))
        odbc_ini.rename(home / ".odbc.ini.broken")
        broken = run_cli(home, "--only", "odbc", "--json")
        check("breaking the odbc DSN file path makes --only odbc empty",
              broken.returncode == 0
              and json.loads(broken.stdout)["findings"] == [])
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        (home / ".odbc.ini").write_text(
            "[fixturedb]\nDriver = ODBC Driver 18 for SQL Server\nDatabase = fixture\nUID = fixtureuser\n",
            encoding="utf-8")
        clean = run_cli(home, "--only", "odbc", "--json")
        check("odbc DSN file without passwords does not fire",
              clean.returncode == 0
              and json.loads(clean.stdout)["findings"] == [])


def test_s3fs() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        passwd = home / ".passwd-s3fs"
        passwd.write_text(
            DUMMIES["aws_access_key_id"] + ":" + DUMMIES["s3fs_secret_access_key"] + "\n"
            "examplebucket:" + DUMMIES["aws_access_key_id"] + ":" + DUMMIES["s3fs_secret_access_key"] + "\n",
            encoding="utf-8")
        result = run_cli(home, "--only", "s3fs", "--json")
        if result.returncode not in (0, 1):
            check("--only s3fs accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "s3fs_secret_access_key"]
        check("s3fs detects the stored secret access keys",
              result.returncode == 1 and len(matches) == 1 and matches[0]["count"] == 2
              and all(Path(f["path"]).name == ".passwd-s3fs" for f in matches))
        check("s3fs values are masked",
              DUMMIES["s3fs_secret_access_key"] not in result.stdout)
        check("s3fs pattern does not affect other targets",
              "s3fs_secret_access_key" not in trace_leftover.scan_bytes(
                  DUMMIES["aws_access_key_id"].encode() + b":" + DUMMIES["s3fs_secret_access_key"].encode() + b"\n", ".aws/credentials"))
        passwd.rename(home / ".passwd-s3fs.broken")
        broken = run_cli(home, "--only", "s3fs", "--json")
        check("breaking the s3fs password file path makes --only s3fs empty",
              broken.returncode == 0
              and json.loads(broken.stdout)["findings"] == [])
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        (home / ".passwd-s3fs").write_text(
            "# s3fs password file\n",
            encoding="utf-8")
        clean = run_cli(home, "--only", "s3fs", "--json")
        check("s3fs password file without credentials does not fire",
              clean.returncode == 0
              and json.loads(clean.stdout)["findings"] == [])


def test_pipecatcloud() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        confdir = home / ".config" / "pipecatcloud"
        confdir.mkdir(parents=True)
        config = confdir / "pipecatcloud.toml"
        config.write_text(
        "token = \"" + DUMMIES["generic_assignment"] + "\"\n"
        "refresh_token = \"" + DUMMIES["kubelogin_refresh_token"] + "\"\n"
        "token_expires_at = 1799999999.0\n"
        "org = \"example-org\"\n"
        "\n"
        "[example-org]\n"
        "default_public_key = \"" + DUMMIES["generic_password"] + "\"\n"
        "default_public_key_name = \"example-key\"\n",
            encoding="utf-8")
        result = run_cli(home, "--only", "pipecatcloud", "--json")
        if result.returncode not in (0, 1):
            check("--only pipecatcloud accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        by_pattern = {f["pattern"]: f for f in findings}
        generic = by_pattern.get("generic_assignment")
        check("pipecatcloud detects the stored credentials",
              result.returncode == 1
              and generic is not None and generic["count"] == 2
              and all(Path(f["path"]).name == "pipecatcloud.toml" for f in findings))
        check("pipecatcloud values are masked",
              DUMMIES["generic_assignment"] not in result.stdout
              and DUMMIES["kubelogin_refresh_token"] not in result.stdout)
        config.rename(confdir / "pipecatcloud.toml.broken")
        broken = run_cli(home, "--only", "pipecatcloud", "--json")
        check("breaking the pipecatcloud config path makes --only pipecatcloud empty",
              broken.returncode == 0
              and json.loads(broken.stdout)["findings"] == [])
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        confdir = home / ".config" / "pipecatcloud"
        confdir.mkdir(parents=True)
        (confdir / "pipecatcloud.toml").write_text(
            "token_expires_at = 1799999999.0\n"
            "org = \"example-org\"\n"
            "\n"
            "[example-org]\n"
            "default_public_key_name = \"example-key\"\n",
            encoding="utf-8")
        clean = run_cli(home, "--only", "pipecatcloud", "--json")
        check("pipecatcloud config file without secrets does not fire",
              clean.returncode == 0
              and json.loads(clean.stdout)["findings"] == [])


def test_e2b() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        confdir = home / ".e2b"
        confdir.mkdir(parents=True)
        config = confdir / "config.json"
        config.write_text(
        "{\n"
        "  \"email\": \"user@example.com\",\n"
        "  \"accessToken\": \"" + DUMMIES["generic_assignment"] + "\",\n"
        "  \"teamName\": \"example-team\",\n"
        "  \"teamId\": \"12345\",\n"
        "  \"teamApiKey\": \"" + DUMMIES["e2b_api_key"] + "\"\n"
        "}\n",
            encoding="utf-8")
        result = run_cli(home, "--only", "e2b", "--json")
        if result.returncode not in (0, 1):
            check("--only e2b accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        by_pattern = {f["pattern"]: f for f in findings}
        generic = by_pattern.get("generic_assignment")
        teamkey = by_pattern.get("e2b_api_key")
        check("e2b detects the stored credentials",
              result.returncode == 1
              and generic is not None and generic["count"] == 2
              and teamkey is not None and teamkey["count"] == 1
              and all(Path(f["path"]).name == "config.json" for f in findings))
        check("e2b values are masked",
              DUMMIES["generic_assignment"] not in result.stdout
              and DUMMIES["e2b_api_key"] not in result.stdout)
        config.rename(confdir / "config.json.broken")
        broken = run_cli(home, "--only", "e2b", "--json")
        check("breaking the e2b config path makes --only e2b empty",
              broken.returncode == 0
              and json.loads(broken.stdout)["findings"] == [])
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        confdir = home / ".e2b"
        confdir.mkdir(parents=True)
        (confdir / "config.json").write_text(
            "{\"email\": \"user@example.com\", \"teamId\": \"12345\"}\n",
            encoding="utf-8")
        clean = run_cli(home, "--only", "e2b", "--json")
        check("e2b config file without secrets does not fire",
              clean.returncode == 0
              and json.loads(clean.stdout)["findings"] == [])


def test_exercism() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        confdir = home / ".config" / "exercism"
        confdir.mkdir(parents=True)
        conf = confdir / "user.json"
        conf.write_text(
            json.dumps({
                "token": DUMMIES["generic_assignment"],
                "workspace": "/home/fixture/exercism",
            }, indent=2),
            encoding="utf-8")
        result = run_cli(home, "--only", "exercism", "--json")
        if result.returncode not in (0, 1):
            check("--only exercism accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("exercism detects the stored API token",
              result.returncode == 1 and len(matches) == 1 and matches[0]["count"] == 1
              and all(Path(f["path"]).name == "user.json" for f in matches))
        check("exercism values are masked",
              DUMMIES["generic_assignment"] not in result.stdout)
        conf.rename(confdir / "user.json.broken")
        broken = run_cli(home, "--only", "exercism", "--json")
        check("breaking the exercism config path makes --only exercism empty",
              broken.returncode == 0
              and json.loads(broken.stdout)["findings"] == [])
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        confdir = home / ".config" / "exercism"
        confdir.mkdir(parents=True)
        (confdir / "user.json").write_text(
            json.dumps({"workspace": "/home/fixture/exercism"}, indent=2),
            encoding="utf-8")
        clean = run_cli(home, "--only", "exercism", "--json")
        check("exercism config file without a token does not fire",
              clean.returncode == 0
              and json.loads(clean.stdout)["findings"] == [])


def test_webex_cli() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        confdir = home / ".config" / "webex-cli"
        confdir.mkdir(parents=True)
        conf = confdir / "credentials.json"
        conf.write_text(
            json.dumps({
                "access_token": DUMMIES["generic_assignment"],
                "refresh_token": DUMMIES["generic_assignment"],
                "token_type": "Bearer",
            }, indent=2),
            encoding="utf-8")
        result = run_cli(home, "--only", "webex-cli", "--json")
        if result.returncode not in (0, 1):
            check("--only webex-cli accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("webex-cli detects the stored OAuth tokens",
              result.returncode == 1 and len(matches) == 1 and matches[0]["count"] == 2
              and all(Path(f["path"]).name == "credentials.json" for f in matches))
        check("webex-cli values are masked",
              DUMMIES["generic_assignment"] not in result.stdout)
        conf.rename(confdir / "credentials.json.broken")
        broken = run_cli(home, "--only", "webex-cli", "--json")
        check("breaking the webex-cli credentials path makes --only webex-cli empty",
              broken.returncode == 0
              and json.loads(broken.stdout)["findings"] == [])
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        confdir = home / ".config" / "webex-cli"
        confdir.mkdir(parents=True)
        (confdir / "credentials.json").write_text(
            json.dumps({"token_type": "Bearer"}, indent=2),
            encoding="utf-8")
        clean = run_cli(home, "--only", "webex-cli", "--json")
        check("webex-cli credentials file without tokens does not fire",
              clean.returncode == 0
              and json.loads(clean.stdout)["findings"] == [])


def test_mqttx_cli() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        confdir = home / ".mqttx-cli"
        confdir.mkdir(parents=True)
        conf = confdir / "config"
        conf.write_text(
            "[default]\n"
            "output = text\n"
            "[mqtt]\n"
            "host = broker.example.com\n"
            "port = 1883\n"
            "username = admin\n"
            f"password = {DUMMIES['generic_assignment']}\n",
            encoding="utf-8")
        result = run_cli(home, "--only", "mqttx-cli", "--json")
        if result.returncode not in (0, 1):
            check("--only mqttx-cli accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("mqttx-cli detects the stored broker password",
              result.returncode == 1 and len(matches) == 1 and matches[0]["count"] == 1
              and all(Path(f["path"]).name == "config" for f in matches))
        check("mqttx-cli values are masked",
              DUMMIES["generic_assignment"] not in result.stdout)
        conf.rename(confdir / "config.broken")
        broken = run_cli(home, "--only", "mqttx-cli", "--json")
        check("breaking the mqttx-cli config path makes --only mqttx-cli empty",
              broken.returncode == 0
              and json.loads(broken.stdout)["findings"] == [])
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        confdir = home / ".mqttx-cli"
        confdir.mkdir(parents=True)
        (confdir / "config").write_text(
            "[mqtt]\nhost = broker.example.com\nport = 1883\n",
            encoding="utf-8")
        clean = run_cli(home, "--only", "mqttx-cli", "--json")
        check("mqttx-cli config file without a password does not fire",
              clean.returncode == 0
              and json.loads(clean.stdout)["findings"] == [])


def test_electrum() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        wallets = home / ".electrum" / "wallets"
        wallets.mkdir(parents=True)
        wallet = wallets / "default_wallet"
        wallet.write_text(
            "{\"keystore\": {\"type\": \"bip32\", "
            f"\"xprv\": \"{DUMMIES['electrum_xprv']}\", "
            "\"xpub\": \"xpubDummyPublicKeyOnlyNoSecretValue00000000000000000000000000000000000000000000000000000000000000000000000000000\"}, "
            f"\"seed\": \"{DUMMIES['electrum_seed']}\", "
            "\"seed_type\": \"standard\", \"use_encryption\": false, "
            "\"wallet_type\": \"standard\"}\n",
            encoding="utf-8")
        result = run_cli(home, "--only", "electrum", "--json")
        if result.returncode not in (0, 1):
            check("--only electrum accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        xprv_matches = [f for f in findings if f["pattern"] == "electrum_xprv"]
        seed_matches = [f for f in findings if f["pattern"] == "electrum_seed"]
        check("electrum detects the stored master private key and seed",
              result.returncode == 1 and len(xprv_matches) == 1 and xprv_matches[0]["count"] == 1
              and len(seed_matches) == 1 and seed_matches[0]["count"] == 1
              and all(Path(f["path"]).name == "default_wallet" for f in xprv_matches + seed_matches))
        check("electrum values are masked",
              DUMMIES["electrum_xprv"] not in result.stdout
              and DUMMIES["electrum_seed"] not in result.stdout)
        check("electrum patterns do not fire outside .electrum/wallets",
              "electrum_xprv" not in trace_leftover.scan_bytes(
                  wallet.read_bytes(), "other/default_wallet")
              and "electrum_seed" not in trace_leftover.scan_bytes(
                  wallet.read_bytes(), ".electrum/default_wallet"))
        (home / ".electrum").rename(home / ".electrum-broken")
        broken = run_cli(home, "--only", "electrum", "--json")
        check("breaking the electrum wallets path makes --only electrum empty",
              broken.returncode == 0
              and json.loads(broken.stdout)["findings"] == [])
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        wallets = home / ".electrum" / "wallets"
        wallets.mkdir(parents=True)
        (wallets / "default_wallet").write_text(
            "{\"data\": \"RU5DUllQVEVEQkxPQg==\", \"use_encryption\": true}\n",
            encoding="utf-8")
        encrypted = run_cli(home, "--only", "electrum", "--json")
        check("encrypted electrum wallet does not fire",
              encrypted.returncode == 0
              and json.loads(encrypted.stdout)["findings"] == [])
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        wallets = home / ".electrum" / "wallets"
        wallets.mkdir(parents=True)
        (wallets / "watchonly_wallet").write_text(
            "{\"wallet_type\": \"standard\", \"use_encryption\": false}\n",
            encoding="utf-8")
        clean = run_cli(home, "--only", "electrum", "--json")
        check("electrum wallet file without secrets does not fire",
              clean.returncode == 0
              and json.loads(clean.stdout)["findings"] == [])


def test_twitch_cli() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        confdir = home / ".config" / "twitch-cli"
        confdir.mkdir(parents=True)
        conf = confdir / ".twitch-cli.env"
        conf.write_text(
            "CLIENTID=Twdummyclientid000000000000x\n"
            "CLIENTSECRET=" + DUMMIES["twitch_cli_secret"] + "\n",
            encoding="utf-8")
        result = run_cli(home, "--only", "twitch-cli", "--json")
        if result.returncode not in (0, 1):
            check("--only twitch-cli accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "twitch_cli_secret"]
        check("twitch-cli detects the stored client secret",
              result.returncode == 1 and len(matches) == 1 and matches[0]["count"] == 1
              and all(Path(f["path"]).name == ".twitch-cli.env" for f in matches))
        check("twitch-cli values are masked",
              DUMMIES["twitch_cli_secret"] not in result.stdout)
        check("twitch-cli pattern does not affect other targets",
              "twitch_cli_secret" not in trace_leftover.scan_bytes(
                  b"CLIENTSECRET=" + DUMMIES["twitch_cli_secret"].encode() + b"\n", ".davmail.properties"))
        check("twitch-cli access and refresh token lines also fire the dedicated pattern",
              "twitch_cli_secret" in trace_leftover.scan_bytes(
                  b"ACCESSTOKEN=" + DUMMIES["twitch_cli_secret"].encode() + b"\n", ".config/twitch-cli/.twitch-cli.env")
              and "twitch_cli_secret" in trace_leftover.scan_bytes(
                  b"REFRESHTOKEN=" + DUMMIES["twitch_cli_secret"].encode() + b"\n", ".twitch-cli/.twitch-cli.env"))
        check("twitch-cli commented-out and empty secret lines do not fire the dedicated pattern",
              "twitch_cli_secret" not in trace_leftover.scan_bytes(
                  b"#CLIENTSECRET=" + DUMMIES["twitch_cli_secret"].encode() + b"\n", ".config/twitch-cli/.twitch-cli.env")
              and "twitch_cli_secret" not in trace_leftover.scan_bytes(
                  b"CLIENTSECRET=\n", ".config/twitch-cli/.twitch-cli.env"))
        conf.rename(confdir / ".twitch-cli.env.broken")
        broken = run_cli(home, "--only", "twitch-cli", "--json")
        check("breaking the twitch-cli config path makes --only twitch-cli empty",
              broken.returncode == 0
              and json.loads(broken.stdout)["findings"] == [])
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        legacy = home / ".twitch-cli"
        legacy.mkdir()
        (legacy / ".twitch-cli.env").write_text(
            "CLIENTSECRET=" + DUMMIES["twitch_cli_secret"] + "\n",
            encoding="utf-8")
        result = run_cli(home, "--only", "twitch-cli", "--json")
        findings = json.loads(result.stdout)["findings"] if result.returncode in (0, 1) else []
        check("twitch-cli legacy config location is also scanned",
              result.returncode == 1
              and any(f["pattern"] == "twitch_cli_secret" for f in findings))
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        confdir = home / ".config" / "twitch-cli"
        confdir.mkdir(parents=True)
        (confdir / ".twitch-cli.env").write_text(
            "CLIENTID=Twdummyclientid000000000000x\n"
            "DISABLE_UPDATE_CHECKS=true\n",
            encoding="utf-8")
        clean = run_cli(home, "--only", "twitch-cli", "--json")
        check("twitch-cli config file without a secret does not fire",
              clean.returncode == 0
              and json.loads(clean.stdout)["findings"] == [])


def test_davmail() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        conf = home / ".davmail.properties"
        conf.write_text(
            "# DavMail settings\n"
            "davmail.server=true\n"
            "davmail.mode=EWS\n"
            "davmail.url=https://exchange.example.com/EWS/Exchange.asmx\n"
            "davmail.imapPort=1143\n"
            "davmail.ssl.keystoreType=PKCS12\n"
            "davmail.ssl.keystoreFile=/home/testuser/davmail.p12\n"
            "davmail.ssl.keystorePass=" + DUMMIES["davmail_password"] + "\n",
            encoding="utf-8")
        result = run_cli(home, "--only", "davmail", "--json")
        if result.returncode not in (0, 1):
            check("--only davmail accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "davmail_password"]
        check("davmail detects the stored keystore password",
              result.returncode == 1 and len(matches) == 1 and matches[0]["count"] == 1
              and all(Path(f["path"]).name == ".davmail.properties" for f in matches))
        check("davmail values are masked",
              DUMMIES["davmail_password"] not in result.stdout)
        check("davmail pattern does not affect other targets",
              "davmail_password" not in trace_leftover.scan_bytes(
                  b"davmail.ssl.keystorePass=" + DUMMIES["davmail_password"].encode() + b"\n", ".config/calcurse/caldav/config"))
        check("davmail proxyPassword and keyPass lines also fire the dedicated pattern",
              "davmail_password" in trace_leftover.scan_bytes(
                  b"davmail.proxyPassword=" + DUMMIES["davmail_password"].encode() + b"\n", ".davmail.properties")
              and "davmail_password" in trace_leftover.scan_bytes(
                  b"davmail.ssl.keyPass=" + DUMMIES["davmail_password"].encode() + b"\n", ".davmail.properties"))
        check("davmail commented-out and empty password lines do not fire the dedicated pattern",
              "davmail_password" not in trace_leftover.scan_bytes(
                  b"#davmail.ssl.keystorePass=" + DUMMIES["davmail_password"].encode() + b"\n", ".davmail.properties")
              and "davmail_password" not in trace_leftover.scan_bytes(
                  b"davmail.ssl.keystorePass=\n", ".davmail.properties"))
        conf.rename(home / ".davmail.properties.broken")
        broken = run_cli(home, "--only", "davmail", "--json")
        check("breaking the davmail settings path makes --only davmail empty",
              broken.returncode == 0
              and json.loads(broken.stdout)["findings"] == [])
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        (home / ".davmail.properties").write_text(
            "davmail.server=true\n"
            "davmail.mode=EWS\n"
            "davmail.url=https://exchange.example.com/EWS/Exchange.asmx\n"
            "davmail.imapPort=1143\n",
            encoding="utf-8")
        clean = run_cli(home, "--only", "davmail", "--json")
        check("davmail settings file without a password does not fire",
              clean.returncode == 0
              and json.loads(clean.stdout)["findings"] == [])


def test_calcurse() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        conf_dir = home / ".config" / "calcurse" / "caldav"
        conf_dir.mkdir(parents=True)
        conf = conf_dir / "config"
        conf.write_text(
            "[General]\n"
            "Binary = calcurse\n"
            "Hostname = cloud.example.com\n"
            "AuthMethod = basic\n"
            "HTTPS = Yes\n"
            "\n"
            "[Auth]\n"
            "Username = testuser\n"
            "Password = " + DUMMIES["calcurse_caldav_password"] + "\n",
            encoding="utf-8")
        result = run_cli(home, "--only", "calcurse", "--json")
        if result.returncode not in (0, 1):
            check("--only calcurse accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "calcurse_caldav_password"]
        check("calcurse detects the stored CalDAV password",
              result.returncode == 1 and len(matches) == 1 and matches[0]["count"] == 1
              and all(Path(f["path"]).name == "config" for f in matches))
        check("calcurse values are masked",
              DUMMIES["calcurse_caldav_password"] not in result.stdout)
        check("calcurse pattern does not affect other targets",
              "calcurse_caldav_password" not in trace_leftover.scan_bytes(
                  b"Password = " + DUMMIES["calcurse_caldav_password"].encode() + b"\n", ".config/pimsync/pimsync.conf"))
        check("calcurse PasswordCommand form does not fire the dedicated pattern",
              "calcurse_caldav_password" not in trace_leftover.scan_bytes(
                  b"PasswordCommand = pass baikal\n", ".config/calcurse/caldav/config"))
        conf.rename(conf_dir / "config.broken")
        broken = run_cli(home, "--only", "calcurse", "--json")
        check("breaking the calcurse config path makes --only calcurse empty",
              broken.returncode == 0
              and json.loads(broken.stdout)["findings"] == [])
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        legacy_dir = home / ".calcurse" / "caldav"
        legacy_dir.mkdir(parents=True)
        (legacy_dir / "config").write_text(
            "[Auth]\n"
            "Username = testuser\n"
            "Password = " + DUMMIES["calcurse_caldav_password"] + "\n",
            encoding="utf-8")
        legacy = run_cli(home, "--only", "calcurse", "--json")
        legacy_matches = [f for f in json.loads(legacy.stdout)["findings"]
                          if f["pattern"] == "calcurse_caldav_password"]
        check("calcurse legacy ~/.calcurse config is scanned",
              legacy.returncode == 1 and len(legacy_matches) == 1)
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        conf_dir = home / ".config" / "calcurse" / "caldav"
        conf_dir.mkdir(parents=True)
        (conf_dir / "config").write_text(
            "[General]\n"
            "Binary = calcurse\n"
            "Hostname = cloud.example.com\n"
            "HTTPS = Yes\n",
            encoding="utf-8")
        clean = run_cli(home, "--only", "calcurse", "--json")
        check("calcurse config file without a password does not fire",
              clean.returncode == 0
              and json.loads(clean.stdout)["findings"] == [])


def test_gandi() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        conf_dir = home / ".config" / "gandi"
        conf_dir.mkdir(parents=True)
        conf = conf_dir / "config.yaml"
        conf.write_text(
            "api:\n"
            "    host: https://api.gandi.net/xmlrpc/\n"
            "    key: " + DUMMIES["gandi_api_key"] + "\n",
            encoding="utf-8")
        result = run_cli(home, "--only", "gandi", "--json")
        if result.returncode not in (0, 1):
            check("--only gandi accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "gandi_api_key"]
        check("gandi detects the stored API key",
              result.returncode == 1 and len(matches) == 1 and matches[0]["count"] == 1
              and all(Path(f["path"]).name == "config.yaml" for f in matches))
        check("gandi values are masked",
              DUMMIES["gandi_api_key"] not in result.stdout)
        check("gandi pattern does not affect other targets",
              "gandi_api_key" not in trace_leftover.scan_bytes(
                  b"api:\n    key: " + DUMMIES["gandi_api_key"].encode() + b"\n", ".config/pimsync/pimsync.conf"))
        conf.rename(conf_dir / "config.yaml.broken")
        broken = run_cli(home, "--only", "gandi", "--json")
        check("breaking the gandi config path makes --only gandi empty",
              broken.returncode == 0
              and json.loads(broken.stdout)["findings"] == [])
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        conf_dir = home / ".config" / "gandi"
        conf_dir.mkdir(parents=True)
        (conf_dir / "config.yaml").write_text(
            "api:\n"
            "    host: https://api.gandi.net/xmlrpc/\n"
            "defaults:\n"
            "    domain: example.com\n",
            encoding="utf-8")
        clean = run_cli(home, "--only", "gandi", "--json")
        check("gandi config file without an API key does not fire",
              clean.returncode == 0
              and json.loads(clean.stdout)["findings"] == [])


def test_pimsync() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        conf_dir = home / ".config" / "pimsync"
        conf_dir.mkdir(parents=True)
        conf = conf_dir / "pimsync.conf"
        conf.write_text(
            "storage calendars_remote {\n"
            "    type caldav\n"
            "    url https://caldav.example.com/\n"
            "    username hugo@example.com\n"
            "    password " + DUMMIES["pimsync_password"] + "\n"
            "}\n",
            encoding="utf-8")
        result = run_cli(home, "--only", "pimsync", "--json")
        if result.returncode not in (0, 1):
            check("--only pimsync accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "pimsync_password"]
        check("pimsync detects the stored CalDAV password",
              result.returncode == 1 and len(matches) == 1 and matches[0]["count"] == 1
              and all(Path(f["path"]).name == "pimsync.conf" for f in matches))
        check("pimsync values are masked",
              DUMMIES["pimsync_password"] not in result.stdout)
        check("pimsync pattern does not affect other targets",
              "pimsync_password" not in trace_leftover.scan_bytes(
                  b"password " + DUMMIES["pimsync_password"].encode() + b"\n", ".config/senpai/senpai.scfg"))
        conf.rename(conf_dir / "pimsync.conf.broken")
        broken = run_cli(home, "--only", "pimsync", "--json")
        check("breaking the pimsync config path makes --only pimsync empty",
              broken.returncode == 0
              and json.loads(broken.stdout)["findings"] == [])
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        conf_dir = home / ".config" / "pimsync"
        conf_dir.mkdir(parents=True)
        (conf_dir / "pimsync.conf").write_text(
            "storage calendars_remote {\n"
            "    type caldav\n"
            "    url https://caldav.example.com/\n"
            "    username hugo@example.com\n"
            "}\n",
            encoding="utf-8")
        clean = run_cli(home, "--only", "pimsync", "--json")
        check("pimsync config file without a password directive does not fire",
              clean.returncode == 0
              and json.loads(clean.stdout)["findings"] == [])
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        conf_dir = home / ".config" / "pimsync"
        conf_dir.mkdir(parents=True)
        (conf_dir / "pimsync.conf").write_text(
            "storage calendars_remote {\n"
            "    type caldav\n"
            "    url https://caldav.example.com/\n"
            "    username hugo@example.com\n"
            "    password {\n"
            "        cmd hiq -dFpassword proto=caldavs username=hugo@example.com\n"
            "    }\n"
            "}\n",
            encoding="utf-8")
        fetched = run_cli(home, "--only", "pimsync", "--json")
        check("pimsync password cmd block (secret-storage form) does not fire",
              fetched.returncode == 0
              and json.loads(fetched.stdout)["findings"] == [])


def test_ncspot() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        cred_dir = home / ".cache" / "ncspot" / "librespot"
        cred_dir.mkdir(parents=True)
        cred = cred_dir / "credentials.json"
        cred.write_text(
            "{\"username\": \"fixture\", \"auth_type\": 1, "
            "\"auth_data\": \"" + DUMMIES["ncspot_auth_data"] + "\"}",
            encoding="utf-8")
        result = run_cli(home, "--only", "ncspot", "--json")
        if result.returncode not in (0, 1):
            check("--only ncspot accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "ncspot_auth_data"]
        check("ncspot detects the stored librespot credentials blob",
              result.returncode == 1 and len(matches) == 1 and matches[0]["count"] == 1
              and all(Path(f["path"]).name == "credentials.json" for f in matches))
        check("ncspot values are masked",
              DUMMIES["ncspot_auth_data"] not in result.stdout)
        check("ncspot pattern does not affect other targets",
              "ncspot_auth_data" not in trace_leftover.scan_bytes(
                  b'{"auth_data": "' + DUMMIES["ncspot_auth_data"].encode() + b'"}', ".codex/records.jsonl"))
        cred.rename(cred_dir / "credentials.json.broken")
        broken = run_cli(home, "--only", "ncspot", "--json")
        check("breaking the ncspot credentials path makes --only ncspot empty",
              broken.returncode == 0
              and json.loads(broken.stdout)["findings"] == [])
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        cred_dir = home / ".cache" / "ncspot" / "librespot"
        cred_dir.mkdir(parents=True)
        (cred_dir / "credentials.json").write_text(
            "{\"username\": \"fixture\", \"auth_type\": 1}",
            encoding="utf-8")
        clean = run_cli(home, "--only", "ncspot", "--json")
        check("ncspot credentials file without auth_data does not fire",
              clean.returncode == 0
              and json.loads(clean.stdout)["findings"] == [])


def test_nicotine() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        conf_dir = home / ".config" / "nicotine"
        conf_dir.mkdir(parents=True)
        conf = conf_dir / "config"
        conf.write_text(
            "[server]\n"
            "login = fixture\n"
            "passw = " + DUMMIES["nicotine_password"] + "\n",
            encoding="utf-8")
        result = run_cli(home, "--only", "nicotine", "--json")
        if result.returncode not in (0, 1):
            check("--only nicotine accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "nicotine_password"]
        check("nicotine detects the stored Soulseek password",
              result.returncode == 1 and len(matches) == 1 and matches[0]["count"] == 1
              and all(Path(f["path"]).name == "config" for f in matches))
        check("nicotine values are masked",
              DUMMIES["nicotine_password"] not in result.stdout)
        check("nicotine pattern does not affect other targets",
              "nicotine_password" not in trace_leftover.scan_bytes(
                  b"passw = " + DUMMIES["nicotine_password"].encode() + b"\n", ".codex/records.jsonl"))
        conf.rename(conf_dir / "config.broken")
        broken = run_cli(home, "--only", "nicotine", "--json")
        check("breaking the nicotine config path makes --only nicotine empty",
              broken.returncode == 0
              and json.loads(broken.stdout)["findings"] == [])
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        conf_dir = home / ".config" / "nicotine"
        conf_dir.mkdir(parents=True)
        (conf_dir / "config").write_text(
            "[server]\n"
            "login = fixture\n",
            encoding="utf-8")
        clean = run_cli(home, "--only", "nicotine", "--json")
        check("nicotine config without a password does not fire",
              clean.returncode == 0
              and json.loads(clean.stdout)["findings"] == [])


def test_catgirl() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        conf_dir = home / ".config" / "catgirl"
        conf_dir.mkdir(parents=True)
        conf = conf_dir / "libera"
        conf.write_text(
            "host = irc.libera.chat\n"
            "nick = fixture\n"
            "pass = " + DUMMIES["catgirl_password"] + "\n"
            "sasl-plain = fixture:" + DUMMIES["catgirl_sasl_password"] + "\n",
            encoding="utf-8")
        result = run_cli(home, "--only", "catgirl", "--json")
        if result.returncode not in (0, 1):
            check("--only catgirl accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "catgirl_password"]
        check("catgirl detects the stored server and SASL passwords",
              result.returncode == 1 and len(matches) == 1 and matches[0]["count"] == 2
              and all(Path(f["path"]).name == "libera" for f in matches))
        check("catgirl values are masked",
              DUMMIES["catgirl_password"] not in result.stdout
              and DUMMIES["catgirl_sasl_password"] not in result.stdout)
        check("catgirl pattern does not affect other targets",
              "catgirl_password" not in trace_leftover.scan_bytes(
                  b"pass = " + DUMMIES["catgirl_password"].encode() + b"\n", ".codex/records.jsonl"))
        conf_dir.rename(home / ".config" / "catgirl.broken")
        broken = run_cli(home, "--only", "catgirl", "--json")
        check("breaking the catgirl config directory makes --only catgirl empty",
              broken.returncode == 0
              and json.loads(broken.stdout)["findings"] == [])
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        conf_dir = home / ".config" / "catgirl"
        conf_dir.mkdir(parents=True)
        (conf_dir / "libera").write_text(
            "host = irc.libera.chat\n"
            "nick = fixture\n",
            encoding="utf-8")
        clean = run_cli(home, "--only", "catgirl", "--json")
        check("catgirl config without a password does not fire",
              clean.returncode == 0
              and json.loads(clean.stdout)["findings"] == [])


def test_senpai() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        conf_dir = home / ".config" / "senpai"
        conf_dir.mkdir(parents=True)
        conf = conf_dir / "senpai.scfg"
        conf.write_text(
            "address irc.libera.chat\n"
            "nickname fixture\n"
            "password " + DUMMIES["senpai_password"] + "\n"
            "password-cmd gopass show irc/fixture\n",
            encoding="utf-8",
        )
        result = run_cli(home, "--only", "senpai", "--json")
        if result.returncode not in (0, 1):
            check("--only senpai accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "senpai_password"]
        check("senpai detects the SASL password value", result.returncode == 1
              and len(matches) == 1 and matches[0]["count"] == 1
              and all(Path(f["path"]).name == "senpai.scfg" for f in matches))
        check("senpai values are masked",
              DUMMIES["senpai_password"] not in result.stdout)
        check("senpai pattern does not affect other targets",
              "senpai_password" not in trace_leftover.scan_bytes(
                  b"password " + DUMMIES["senpai_password"].encode() + b"\n", ".codex/records.jsonl"))
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        conf.rename(conf_dir / "senpai.scfg.broken")
        broken = run_cli(home, "--only", "senpai", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking senpai path removes the expected pairs",
              (before - after) == {("senpai.scfg", "senpai_password"),
                                   ("senpai.scfg", "msmtp_password"),
                                   ("senpai.scfg", "mpop_password"),
                                   ("senpai.scfg", "fetchmail_password"),
                                   ("senpai.scfg", "sitecopy_password")})
        check("breaking senpai path makes --only senpai empty",
              broken.returncode == 0 and not after)


def test_sylpheed() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        cfgdir = home / ".sylpheed-2.0"
        cfgdir.mkdir(parents=True)
        cfg = cfgdir / "accountrc"
        cfg.write_text(
            "password=" + DUMMIES["sylpheed_password"] + "\n"
            "password=short\n",
            encoding="utf-8",
        )
        result = run_cli(home, "--only", "sylpheed", "--json")
        if result.returncode not in (0, 1):
            check("--only sylpheed accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "sylpheed_password"]
        check("sylpheed detects the account password", result.returncode == 1
              and len(matches) == 1 and matches[0]["count"] == 1
              and all(Path(f["path"]).name == "accountrc" for f in matches))
        check("sylpheed values are masked", DUMMIES["sylpheed_password"] not in result.stdout)
        check("sylpheed pattern does not affect other targets",
              "sylpheed_password" not in trace_leftover.scan_bytes(
                  b"password=" + DUMMIES["sylpheed_password"].encode(), ".codex/records.jsonl"))
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        cfg.rename(cfgdir / "accountrc.broken")
        broken = run_cli(home, "--only", "sylpheed", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking sylpheed path removes the expected pairs",
              (before - after) == {("accountrc", "sylpheed_password"),
                                    ("accountrc", "generic_assignment"),
                                    ("accountrc", "gftp_password"),
                                    ("accountrc", "profanity_password")})
        check("breaking sylpheed path makes --only sylpheed empty",
              broken.returncode == 0 and not after)


def test_slrn() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        conf = home / ".slrnrc"
        conf.write_text(
            "nnrpaccess news.example.com fixture " + DUMMIES["slrn_password"] + "\n"
            "nnrpaccess news.example.com fixture \"\"\n",
            encoding="utf-8",
        )
        result = run_cli(home, "--only", "slrn", "--json")
        if result.returncode not in (0, 1):
            check("--only slrn accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "slrn_password"]
        check("slrn detects the NNTP password value", result.returncode == 1
              and len(matches) == 1 and matches[0]["count"] == 1
              and all(Path(f["path"]).name == ".slrnrc" for f in matches))
        check("slrn values are masked",
              DUMMIES["slrn_password"] not in result.stdout)
        check("slrn pattern does not affect other targets",
              "slrn_password" not in trace_leftover.scan_bytes(
                  b"nnrpaccess news.example.com fixture " + DUMMIES["slrn_password"].encode() + b"\n", ".codex/records.jsonl"))
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        conf.rename(home / ".slrnrc.broken")
        broken = run_cli(home, "--only", "slrn", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking slrn path removes the expected pair",
              (before - after) == {(".slrnrc", "slrn_password")})
        check("breaking slrn path makes --only slrn empty",
              broken.returncode == 0 and not after)


def test_bip() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        bip_dir = home / ".bip"
        bip_dir.mkdir(parents=True, exist_ok=True)
        conf = bip_dir / "bip.conf"
        conf.write_text(
            "user {\n"
            "    name = \"fixture\";\n"
            "    connection {\n"
            "        name = \"fixture\";\n"
            "        password = \"" + DUMMIES["bip_password"] + "\";\n"
            "    };\n"
            "};\n"
            "password = \"short\";\n",
            encoding="utf-8",
        )
        result = run_cli(home, "--only", "bip", "--json")
        if result.returncode not in (0, 1):
            check("--only bip accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "bip_password"]
        check("bip detects the IRC server password value", result.returncode == 1
              and len(matches) == 1 and matches[0]["count"] == 1
              and all(Path(f["path"]).name == "bip.conf" for f in matches))
        check("bip values are masked",
              DUMMIES["bip_password"] not in result.stdout)
        check("bip pattern does not affect other targets",
              "bip_password" not in trace_leftover.scan_bytes(
                  b"password = \"" + DUMMIES["bip_password"].encode() + b"\";", ".codex/records.jsonl"))
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        conf.rename(bip_dir / "bip.conf.broken")
        broken = run_cli(home, "--only", "bip", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking bip path removes the expected pairs",
              (before - after) == {("bip.conf", "bip_password"), ("bip.conf", "irssi_password"), ("bip.conf", "generic_assignment")})
        check("breaking bip path makes --only bip empty",
              broken.returncode == 0 and not after)


def test_pan() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        pan_dir = home / ".pan2"
        pan_dir.mkdir(parents=True, exist_ok=True)
        conf = pan_dir / "servers.xml"
        conf.write_text(
            "<server><username>fixture</username><password>"
            + DUMMIES["pan_password"] + "</password></server>\n"
            "<server><password>short</password></server>\n",
            encoding="utf-8",
        )
        result = run_cli(home, "--only", "pan", "--json")
        if result.returncode not in (0, 1):
            check("--only pan accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "pan_password"]
        check("pan detects the NNTP password value", result.returncode == 1
              and len(matches) == 1 and matches[0]["count"] == 1
              and all(Path(f["path"]).name == "servers.xml" for f in matches))
        check("pan values are masked",
              DUMMIES["pan_password"] not in result.stdout)
        check("pan pattern does not affect other targets",
              "pan_password" not in trace_leftover.scan_bytes(
                  b"<password>" + DUMMIES["pan_password"].encode() + b"</password>", ".codex/records.jsonl"))
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        conf.rename(pan_dir / "servers.xml.broken")
        broken = run_cli(home, "--only", "pan", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking pan path removes the expected pairs",
              (before - after) == {("servers.xml", "pan_password"), ("servers.xml", "maven_settings_password"), ("servers.xml", "clickhouse_password"), ("servers.xml", "pidgin_password")})
        check("breaking pan path makes --only pan empty",
              broken.returncode == 0 and not after)


def test_tin() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        conf = home / ".newsauth"
        conf.write_text(
            "news.example.com " + DUMMIES["tin_password"] + " fixture\n"
            "news2.example.com short\n",
            encoding="utf-8",
        )
        result = run_cli(home, "--only", "tin", "--json")
        if result.returncode not in (0, 1):
            check("--only tin accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "tin_password"]
        check("tin detects the NNTP password value", result.returncode == 1
              and len(matches) == 1 and matches[0]["count"] == 1
              and all(Path(f["path"]).name == ".newsauth" for f in matches))
        check("tin values are masked",
              DUMMIES["tin_password"] not in result.stdout)
        check("tin pattern does not affect other targets",
              "tin_password" not in trace_leftover.scan_bytes(
                  b"news.example.com " + DUMMIES["tin_password"].encode() + b" fixture\n", ".codex/records.jsonl"))
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        conf.rename(home / ".newsauth.broken")
        broken = run_cli(home, "--only", "tin", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking tin path removes the expected pair",
              (before - after) == {(".newsauth", "tin_password")})
        check("breaking tin path makes --only tin empty",
              broken.returncode == 0 and not after)


def test_httpie() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        build_fixture_home(home)
        candidate = (
            home / ".config" / "httpie" / "sessions"
            / "api.example.com" / "session.json"
        )
        without_auth = (
            home / ".config" / "httpie" / "sessions"
            / "public.example.com" / "session.json"
        )
        result = run_cli(home, "--only", "httpie", "--json")
        if result.returncode not in (0, 1):
            check("--only httpie accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "httpie_session_authorization"]
        check("httpie detects Authorization values only",
              result.returncode == 1 and len(matches) == 1
              and matches[0]["count"] == 1
              and matches[0]["path"] == str(candidate)
              and all(Path(f["path"]) != without_auth for f in findings))
        check("httpie Authorization values are masked",
              DUMMIES["httpie_session_authorization"] not in result.stdout)
        check("httpie pattern does not affect other targets",
              "httpie_session_authorization" not in trace_leftover.scan_bytes(
                  json.dumps({"headers": {
                      "Authorization": DUMMIES["httpie_session_authorization"],
                  }}).encode(), ".codex/records.jsonl"))

        before = {(f["path"], f["pattern"]) for f in findings}
        candidate.rename(candidate.with_name("session.json.broken"))
        broken = run_cli(home, "--only", "httpie", "--json")
        after = {(f["path"], f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        expected = (str(candidate), "httpie_session_authorization")
        check("breaking HTTPie path removes exactly the expected pair",
              (before - after) == {expected})
        check("breaking HTTPie path makes --only httpie empty",
              broken.returncode == 0 and not after)


def test_xh() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        build_fixture_home(home)
        candidate = home / ".config" / "xh" / "sessions" / "api.example.com_443" / "named.json"
        httpie = home / ".config" / "httpie" / "sessions" / "api.example.com" / "session.json"
        names = {"xh_session_authorization", "xh_session_cookie", "xh_session_auth"}
        result = run_cli(home, "--only", "xh", "--json")
        if result.returncode not in (0, 1):
            check("--only xh accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] in names]
        check("xh detects named session credentials", result.returncode == 1
              and {f["pattern"] for f in matches} == names
              and all(f["path"] == str(candidate) and f["count"] == 1 for f in matches))
        human = run_cli(home, "--only", "xh")
        check("xh credentials are masked in JSON and human output",
              all(DUMMIES[name] not in result.stdout + human.stdout for name in names)
              and all(trace_leftover.mask(DUMMIES[name].encode()) in result.stdout for name in names))
        check("xh and HTTPie patterns are isolated",
              not (names & trace_leftover.scan_bytes(httpie.read_bytes(),
                   ".config/httpie/sessions/api.example.com/session.json").keys())
              and "httpie_session_authorization" not in trace_leftover.scan_bytes(
                  candidate.read_bytes(), ".config/xh/sessions/api.example.com_443/named.json")
              and not (names & trace_leftover.scan_bytes(candidate.read_bytes(), ".codex/records.jsonl").keys()))
        check("xh selector scans only xh sessions",
              all(f["path"] == str(candidate) for f in findings))

        legacy = {
            "headers": {"Authorization": DUMMIES["xh_session_authorization"]},
            "cookies": {"session": {"value": DUMMIES["xh_session_cookie"]}},
        }
        legacy_data = json.dumps(legacy).encode()
        check("xh detects legacy headers and cookies",
              {"xh_session_authorization", "xh_session_cookie"} <=
              trace_leftover.scan_bytes(legacy_data, ".config/xh/sessions/example/legacy.json").keys())
        check("xh guards reject other paths and malformed JSON",
              all(not (names & trace_leftover.scan_bytes(legacy_data, path).keys()) for path in (
                  ".config/xh/session.json", ".config/xh/sessions/example/named.txt",
                  ".config/xh/sessions/example/nested/named.json",
                  ".config/xh/other/example/named.json"))
              and not (names & trace_leftover.scan_bytes(b"{invalid", ".config/xh/sessions/example/named.json").keys()))
        candidate.rename(candidate.with_suffix(".json.broken"))
        broken = run_cli(home, "--only", "xh", "--json")
        check("renaming xh session removes findings",
              broken.returncode == 0 and not json.loads(broken.stdout)["findings"])


def test_tut() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        tut_dir = home / ".config" / "tut"
        tut_dir.mkdir(parents=True)
        accounts = tut_dir / "accounts.toml"
        accounts.write_text(
            "[[Accounts]]\n"
            "Name = \"me@example.social\"\n"
            "Server = \"https://example.social\"\n"
            "ClientID = \"dummyclientid\"\n"
            "ClientSecret = \"" + DUMMIES["generic_assignment"] + "\"\n"
            "AccessToken = \"" + DUMMIES["generic_assignment"] + "\"\n",
            encoding="utf-8")
        result = run_cli(home, "--only", "tut", "--json")
        if result.returncode not in (0, 1):
            check("--only tut accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        ga = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("tut detects the stored client secret and access token",
              result.returncode == 1 and len(ga) == 1
              and ga[0]["count"] == 2)
        check("tut values are masked",
              DUMMIES["generic_assignment"] not in result.stdout)
        accounts.rename(tut_dir / "accounts.toml.broken")
        broken = run_cli(home, "--only", "tut", "--json")
        check("breaking the tut accounts path drops the findings",
              broken.returncode == 0
              and json.loads(broken.stdout)["findings"] == [])
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        tut_dir = home / ".config" / "tut"
        tut_dir.mkdir(parents=True)
        (tut_dir / "accounts.toml").write_text(
            "[[Accounts]]\n"
            "Name = \"me@example.social\"\n"
            "Server = \"https://example.social\"\n"
            "ClientID = \"dummyclientid\"\n",
            encoding="utf-8")
        clean = run_cli(home, "--only", "tut", "--json")
        check("tut accounts file without secrets does not fire",
              clean.returncode == 0
              and json.loads(clean.stdout)["findings"] == [])


def test_toot() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        build_fixture_home(home)
        candidate = home / ".config" / "toot" / "config.json"
        original = candidate.read_bytes()
        tokens = [DUMMIES["toot_access_token"], DUMMIES["toot_second_access_token"]]

        def probes() -> dict[str, bool]:
            default = run_cli(home, "--json")
            selected = run_cli(home, "--only", "toot", "--json")
            return {
                "default": any(f["pattern"] == "toot_access_token"
                               for f in json.loads(default.stdout)["findings"]),
                "selector": any(f["pattern"] == "toot_access_token"
                                for f in json.loads(selected.stdout)["findings"]),
            }

        check("toot found by default and selector", all(probes().values()))
        selected = run_cli(home, "--only", "toot", "--json")
        findings = json.loads(selected.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "toot_access_token"]
        check("toot reports both account tokens from only its config",
              selected.returncode == 1 and len(matches) == 1 and matches[0]["count"] == 2
              and set(matches[0]["samples"]) == {trace_leftover.mask(t.encode()) for t in tokens}
              and all(Path(f["path"]) == candidate for f in findings))
        human = run_cli(home, "--only", "toot")
        check("toot output is masked and scan is read-only",
              all(t not in selected.stdout and t not in human.stdout for t in tokens)
              and candidate.read_bytes() == original)
        path = ".config/toot/config.json"
        compact = json.dumps({"users": {"one": {"access_token": tokens[0]},
                                        "two": {"access_token": tokens[1]}}}).encode()
        invalid = b'{"not_access_token":"value","access_token":null,"access_token":"","access_token_hint":"value"}'
        check("toot pattern handles compact JSON and rejects unrelated fields and empty values",
              trace_leftover.scan_bytes(compact, path).get("toot_access_token", {}).get("count") == 2
              and "toot_access_token" not in trace_leftover.scan_bytes(invalid, path))
        check("toot pattern is guarded by the exact path",
              all("toot_access_token" not in trace_leftover.scan_bytes(compact, other)
                  for other in (".codex/config.json", ".config/toot/config.json.bak",
                                ".config/other/toot/config.json")))
        candidate.rename(candidate.with_name("config.json.disabled"))
        failed = {name for name, passed in probes().items() if not passed}
        check("breaking toot candidate path fails exactly both discovery checks",
              failed == {"default", "selector"}, f"failed={failed}")
def test_cloudflared() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        directory = home / ".cloudflared"
        directory.mkdir()
        secret = DUMMIES["cloudflared_tunnel_secret"]
        data = json.dumps({"AccountTag": "fixture", "TunnelSecret": secret,
                           "TunnelID": "fixture"}).encode()
        (directory / "first.json").write_bytes(data)
        (directory / "second.json").write_bytes(
            ('{\n  "TunnelSecret" : "' + secret + '"\n}').encode())
        (directory / "ignored.txt").write_bytes(data)
        nested = directory / "nested"
        nested.mkdir()
        (nested / "ignored.json").write_bytes(data)
        (directory / "directory.json").mkdir()

        result = run_cli(home, "--only", "cloudflared", "--json")
        if result.returncode not in (0, 1):
            check("--only cloudflared accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "cloudflared_tunnel_secret"]
        check("cloudflared scans only top-level JSON files", result.returncode == 1
              and {Path(f["path"]).relative_to(home).as_posix() for f in matches} == {
                  ".cloudflared/first.json", ".cloudflared/second.json"}
              and all(f["count"] == 1 for f in matches)
              and all(Path(f["path"]).name in {"first.json", "second.json"} for f in findings))
        check("cloudflared masks the entire padded secret",
              secret not in result.stdout and all(
                  f["samples"] == [trace_leftover.mask(secret.encode())] for f in matches))
        check("cloudflared pattern is guarded to top-level JSON files",
              all("cloudflared_tunnel_secret" not in trace_leftover.scan_bytes(data, path)
                  for path in (".codex/first.json", ".cloudflared/first.txt",
                               ".cloudflared/nested/first.json", "other/.cloudflared/first.json")))
        check("cloudflared ignores empty and non-string secrets",
              all("cloudflared_tunnel_secret" not in trace_leftover.scan_bytes(
                  value, ".cloudflared/first.json")
                  for value in (b'{"TunnelSecret": ""}', b'{"TunnelSecret": null}')))
def test_sentinelhub() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        cfgdir = home / ".config" / "sentinelhub"
        cfgdir.mkdir(parents=True)
        cfg = cfgdir / "config.toml"
        cfg.write_text(
            "[default-profile]\n"
            'sh_client_id = "fixture-client-id"\n'
            'sh_client_secret = "' + DUMMIES["sentinelhub_client_secret"] + '"\n',
            encoding="utf-8",
        )
        result = run_cli(home, "--only", "sentinelhub", "--json")
        if result.returncode not in (0, 1):
            check("--only sentinelhub accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "sentinelhub_client_secret"]
        check("sentinelhub detects the secret value", result.returncode == 1
              and len(matches) == 1 and matches[0]["count"] == 1
              and all(Path(f["path"]).name == "config.toml" for f in matches))
        check("sentinelhub values are masked", DUMMIES["sentinelhub_client_secret"] not in result.stdout)
        check("sentinelhub pattern does not affect other targets",
              "sentinelhub_client_secret" not in trace_leftover.scan_bytes(
                  b'sh_client_secret = "' + DUMMIES["sentinelhub_client_secret"].encode() + b'"\n', ".codex/records.jsonl"))

        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        cfg.rename(cfgdir / "config.toml.broken")
        broken = run_cli(home, "--only", "sentinelhub", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking sentinelhub path removes the expected pair",
              (before - after) == {("config.toml", "sentinelhub_client_secret"),
                                    ("config.toml", "generic_assignment")})
        check("breaking sentinelhub path makes --only sentinelhub empty",
              broken.returncode == 0 and not after)


def test_ncmpc() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        cfgdir = home / ".config" / "ncmpc"
        cfgdir.mkdir(parents=True)
        cfg = cfgdir / "config"
        cfg.write_text(
            "host = localhost\n"
            "password = " + DUMMIES["ncmpc_password"] + "\n"
            "password = short\n",
            encoding="utf-8",
        )
        result = run_cli(home, "--only", "ncmpc", "--json")
        if result.returncode not in (0, 1):
            check("--only ncmpc accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "ncmpc_password"]
        check("ncmpc detects the MPD password", result.returncode == 1
              and len(matches) == 1 and matches[0]["count"] == 1
              and all(Path(f["path"]).name == "config" for f in matches))
        check("ncmpc values are masked", DUMMIES["ncmpc_password"] not in result.stdout)
        check("ncmpc pattern does not affect other targets",
              "ncmpc_password" not in trace_leftover.scan_bytes(
                  b"password = " + DUMMIES["ncmpc_password"].encode(), ".codex/records.jsonl"))
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        cfg.rename(cfgdir / "config.broken")
        broken = run_cli(home, "--only", "ncmpc", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking ncmpc path removes the expected pairs",
              (before - after) == {("config", "ncmpc_password"),
                                    ("config", "generic_assignment")})
        check("breaking ncmpc path makes --only ncmpc empty",
              broken.returncode == 0 and not after)


def test_ncmpcpp() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        cfgdir = home / ".config" / "ncmpcpp"
        cfgdir.mkdir(parents=True)
        cfg = cfgdir / "config"
        cfg.write_text(
            "mpd_host = localhost\n"
            "mpd_password = \"" + DUMMIES["ncmpcpp_mpd_password"] + "\"\n",
            encoding="utf-8",
        )
        result = run_cli(home, "--only", "ncmpcpp", "--json")
        if result.returncode not in (0, 1):
            check("--only ncmpcpp accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "ncmpcpp_mpd_password"]
        check("ncmpcpp detects the MPD password", result.returncode == 1
              and len(matches) == 1 and matches[0]["count"] == 1
              and all(Path(f["path"]).name == "config" for f in matches))
        check("ncmpcpp values are masked", DUMMIES["ncmpcpp_mpd_password"] not in result.stdout)
        check("ncmpcpp pattern does not affect other targets",
              "ncmpcpp_mpd_password" not in trace_leftover.scan_bytes(
                  b'mpd_password = "' + DUMMIES["ncmpcpp_mpd_password"].encode() + b'"\n', ".codex/records.jsonl"))
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        cfg.rename(cfgdir / "config.broken")
        broken = run_cli(home, "--only", "ncmpcpp", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking ncmpcpp path removes the expected pairs",
              (before - after) == {("config", "ncmpcpp_mpd_password"),
                                    ("config", "generic_assignment")})
        check("breaking ncmpcpp path makes --only ncmpcpp empty",
              broken.returncode == 0 and not after)


def test_pianobar() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        cfgdir = home / ".config" / "pianobar"
        cfgdir.mkdir(parents=True)
        cfg = cfgdir / "config"
        cfg.write_text(
            "user = dummy@example.com\n"
"password = " + DUMMIES["pianobar_password"] + "\n",
            encoding="utf-8",
        )
        result = run_cli(home, "--only", "pianobar", "--json")
        if result.returncode not in (0, 1):
            check("--only pianobar accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "pianobar_password"]
        check("pianobar detects the plaintext password", result.returncode == 1
              and len(matches) == 1 and matches[0]["count"] == 1
              and all(Path(f["path"]).name == "config" for f in matches))
        check("pianobar values are masked", DUMMIES["pianobar_password"] not in result.stdout)
        check("pianobar pattern does not affect other targets",
              "pianobar_password" not in trace_leftover.scan_bytes(
b"password = " + DUMMIES["pianobar_password"].encode() + b"\n", ".codex/records.jsonl"))
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        cfg.rename(cfgdir / "config.broken")
        broken = run_cli(home, "--only", "pianobar", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking pianobar path removes the expected pairs",
              (before - after) == {("config", "pianobar_password"),
                                    ("config", "generic_assignment")})
        check("breaking pianobar path makes --only pianobar empty",
              broken.returncode == 0 and not after)


def test_vdirsyncer() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        cfgdir = home / ".config" / "vdirsyncer"
        cfgdir.mkdir(parents=True)
        cfg = cfgdir / "config"
        cfg.write_text(
            '[storage remote]\ntype = "caldav"\nusername = "dummy"\npassword = "'
            + DUMMIES["vdirsyncer_password"] + '"\n',
            encoding="utf-8",
        )
        result = run_cli(home, "--only", "vdirsyncer", "--json")
        if result.returncode not in (0, 1):
            check("--only vdirsyncer accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "vdirsyncer_password"]
        check("vdirsyncer detects the plaintext password", result.returncode == 1
              and len(matches) == 1 and matches[0]["count"] == 1
              and all(Path(f["path"]).name == "config" for f in matches))
        check("vdirsyncer values are masked", DUMMIES["vdirsyncer_password"] not in result.stdout)
        check("vdirsyncer pattern does not affect other targets",
              "vdirsyncer_password" not in trace_leftover.scan_bytes(
b'password = "' + DUMMIES["vdirsyncer_password"].encode() + b'"\n', ".codex/records.jsonl"))
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        cfg.rename(cfgdir / "config.broken")
        broken = run_cli(home, "--only", "vdirsyncer", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking vdirsyncer path removes the expected pairs",
              ("config", "vdirsyncer_password") in (before - after))
        check("breaking vdirsyncer path makes --only vdirsyncer empty",
              broken.returncode == 0 and not after)


def test_curlrc() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        cfg = home / ".curlrc"
        cfg.write_text(
            'user = "dummyuser:'
            + DUMMIES["curlrc_password"] + '"\n',
            encoding="utf-8",
        )
        result = run_cli(home, "--only", "curlrc", "--json")
        if result.returncode not in (0, 1):
            check("--only curlrc accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "curlrc_password"]
        check("curlrc detects the plaintext password", result.returncode == 1
              and len(matches) == 1 and matches[0]["count"] == 1
              and all(Path(f["path"]).name == ".curlrc" for f in matches))
        check("curlrc values are masked", DUMMIES["curlrc_password"] not in result.stdout)
        check("curlrc pattern does not affect other targets",
              "curlrc_password" not in trace_leftover.scan_bytes(
b'user = "dummyuser:' + DUMMIES["curlrc_password"].encode() + b'"\n', ".codex/records.jsonl"))
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        cfg.rename(home / ".curlrc.broken")
        broken = run_cli(home, "--only", "curlrc", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking curlrc path removes the expected pairs",
              (".curlrc", "curlrc_password") in (before - after))
        check("breaking curlrc path makes --only curlrc empty",
              broken.returncode == 0 and not after)


def test_taskwarrior() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        cfg = home / ".taskrc"
        cfg.write_text(
            'taskd.credentials=dummyorg/dummyuser/'
            + DUMMIES["taskd_credentials_key"] + '\n',
            encoding="utf-8",
        )
        result = run_cli(home, "--only", "taskwarrior", "--json")
        if result.returncode not in (0, 1):
            check("--only taskwarrior accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "taskd_credentials_key"]
        check("taskwarrior detects the taskd credential key", result.returncode == 1
              and len(matches) == 1 and matches[0]["count"] == 1
              and all(Path(f["path"]).name == ".taskrc" for f in matches))
        check("taskwarrior values are masked", DUMMIES["taskd_credentials_key"] not in result.stdout)
        check("taskwarrior pattern does not affect other targets",
              "taskd_credentials_key" not in trace_leftover.scan_bytes(
b'taskd.credentials=dummyorg/dummyuser/' + DUMMIES["taskd_credentials_key"].encode() + b'\n', ".codex/records.jsonl"))
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        cfg.rename(home / ".taskrc.broken")
        broken = run_cli(home, "--only", "taskwarrior", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking taskwarrior path removes the expected pairs",
              (".taskrc", "taskd_credentials_key") in (before - after))
        check("breaking taskwarrior path makes --only taskwarrior empty",
              broken.returncode == 0 and not after)


def test_poezio() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        cfgdir = home / ".config" / "poezio"
        cfgdir.mkdir(parents=True)
        cfg = cfgdir / "poezio.cfg"
        cfg.write_text(
            '[Poezio]\njid = dummy@example.com\npassword = '
            + DUMMIES["poezio_password"] + '\n',
            encoding="utf-8",
        )
        result = run_cli(home, "--only", "poezio", "--json")
        if result.returncode not in (0, 1):
            check("--only poezio accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "poezio_password"]
        check("poezio detects the plaintext password", result.returncode == 1
              and len(matches) == 1 and matches[0]["count"] == 1
              and all(Path(f["path"]).name == "poezio.cfg" for f in matches))
        check("poezio values are masked", DUMMIES["poezio_password"] not in result.stdout)
        check("poezio pattern does not affect other targets",
              "poezio_password" not in trace_leftover.scan_bytes(
b'password = ' + DUMMIES["poezio_password"].encode() + b'\n', ".codex/records.jsonl"))
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        cfg.rename(cfgdir / "poezio.cfg.broken")
        broken = run_cli(home, "--only", "poezio", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking poezio path removes the expected pairs",
              ("poezio.cfg", "poezio_password") in (before - after))
        check("breaking poezio path makes --only poezio empty",
              broken.returncode == 0 and not after)


def test_fdm() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        cfg = home / ".fdm.conf"
        cfg.write_text(
            'account "work" imaps server "mail.example.com" user "dummy" pass "'
            + DUMMIES["fdm_password"] + '" folder "INBOX"\n',
            encoding="utf-8",
        )
        result = run_cli(home, "--only", "fdm", "--json")
        if result.returncode not in (0, 1):
            check("--only fdm accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "fdm_password"]
        check("fdm detects the plaintext password", result.returncode == 1
              and len(matches) == 1 and matches[0]["count"] == 1
              and all(Path(f["path"]).name == ".fdm.conf" for f in matches))
        check("fdm values are masked", DUMMIES["fdm_password"] not in result.stdout)
        check("fdm pattern does not affect other targets",
              "fdm_password" not in trace_leftover.scan_bytes(
b'pass "' + DUMMIES["fdm_password"].encode() + b'"\n', ".codex/records.jsonl"))
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        cfg.rename(home / ".fdm.conf.broken")
        broken = run_cli(home, "--only", "fdm", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking fdm path removes the expected pairs",
              (before - after) == {(".fdm.conf", "fdm_password"),
                                    (".fdm.conf", "fetchmail_password")})
        check("breaking fdm path makes --only fdm empty",
              broken.returncode == 0 and not after)


def test_sublime_music() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        cfgdir = home / ".config" / "sublime-music"
        cfgdir.mkdir(parents=True)
        cfg = cfgdir / "config.json"
        cfg.write_text(
            '{\n'
            '  "adapter_config": {\n'
            '    "subsonic": {\n'
            '      "password": ["plaintext", "' + DUMMIES["sublime_music_plaintext_secret"] + '"]\n'
            '    }\n'
            '  }\n'
            '}\n',
            encoding="utf-8",
        )
        result = run_cli(home, "--only", "sublime-music", "--json")
        if result.returncode not in (0, 1):
            check("--only sublime-music accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "sublime_music_plaintext_secret"]
        check("sublime-music detects the plaintext-stored password", result.returncode == 1
              and len(matches) == 1 and matches[0]["count"] == 1
              and all(Path(f["path"]).name == "config.json" for f in matches))
        check("sublime-music values are masked", DUMMIES["sublime_music_plaintext_secret"] not in result.stdout)
        check("sublime-music pattern does not affect other targets",
              "sublime_music_plaintext_secret" not in trace_leftover.scan_bytes(
                  b'"password": ["plaintext", "' + DUMMIES["sublime_music_plaintext_secret"].encode() + b'"]\n', ".codex/records.jsonl"))
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        cfg.rename(cfgdir / "config.json.broken")
        broken = run_cli(home, "--only", "sublime-music", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking sublime-music path removes the expected pairs",
              (before - after) == {("config.json", "sublime_music_plaintext_secret")})
        check("breaking sublime-music path makes --only sublime-music empty",
              broken.returncode == 0 and not after)


def test_mpd() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        cfgdir = home / ".config" / "mpd"
        cfgdir.mkdir(parents=True)
        cfg = cfgdir / "mpd.conf"
        cfg.write_text(
            'music_directory "~/music"\n'
            'password "' + DUMMIES["mpd_password"] + '@read,add,control,admin"\n',
            encoding="utf-8",
        )
        result = run_cli(home, "--only", "mpd", "--json")
        if result.returncode not in (0, 1):
            check("--only mpd accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "mpd_password"]
        check("mpd detects the password value", result.returncode == 1
              and len(matches) == 1 and matches[0]["count"] == 1
              and all(Path(f["path"]).name == "mpd.conf" for f in matches))
        check("mpd values are masked", DUMMIES["mpd_password"] not in result.stdout)
        check("mpd pattern does not affect other targets",
              "mpd_password" not in trace_leftover.scan_bytes(
                  b'password "' + DUMMIES["mpd_password"].encode() + b'@read,add"\n', ".codex/records.jsonl"))
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        cfg.rename(cfgdir / "mpd.conf.broken")
        broken = run_cli(home, "--only", "mpd", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking mpd path removes the expected pairs",
              (before - after) == {("mpd.conf", "mpd_password"),
                                   ("mpd.conf", "fetchmail_password")})
        check("breaking mpd path makes --only mpd empty",
              broken.returncode == 0 and not after)


def test_mopidy() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        cfgdir = home / ".config" / "mopidy"
        cfgdir.mkdir(parents=True)
        cfg = cfgdir / "mopidy.conf"
        cfg.write_text(
            "[spotify]\n"
            "enabled = true\n"
            "username = fixtureuser\n"
            "password = " + DUMMIES["mopidy_password"] + "\n"
            "bitrate = 320\n",
            encoding="utf-8",
        )
        result = run_cli(home, "--only", "mopidy", "--json")
        if result.returncode not in (0, 1):
            check("--only mopidy accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "mopidy_password"]
        check("mopidy detects the password value", result.returncode == 1
              and len(matches) == 1 and matches[0]["count"] == 1
              and all(Path(f["path"]).name == "mopidy.conf" for f in matches))
        check("mopidy values are masked", DUMMIES["mopidy_password"] not in result.stdout)
        check("mopidy pattern does not affect other targets",
              "mopidy_password" not in trace_leftover.scan_bytes(
                  b"password = " + DUMMIES["mopidy_password"].encode() + b"\n", ".codex/records.jsonl"))
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        cfg.rename(cfgdir / "mopidy.conf.broken")
        broken = run_cli(home, "--only", "mopidy", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking mopidy path removes the expected pairs",
              (before - after) == {("mopidy.conf", "mopidy_password"),
                                   ("mopidy.conf", "generic_assignment")})
        check("breaking mopidy path makes --only mopidy empty",
              broken.returncode == 0 and not after)


def test_mongosh() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        cfgdir = home / ".mongodb" / "mongosh"
        cfgdir.mkdir(parents=True)
        hist = cfgdir / "mongosh_repl_history"
        hist.write_text(
            'Mongo("mongodb://tracefixture:'
            + DUMMIES["mongosh_uri_password"]
            + '@db.example.invalid:27017/app")\n'
            "db.runCommand({ping: 1})\n",
            encoding="utf-8",
        )
        result = run_cli(home, "--only", "mongosh", "--json")
        if result.returncode not in (0, 1):
            check("--only mongosh accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "database_connection_url"]
        check("mongosh detects the connection-string password", result.returncode == 1
              and len(matches) == 1 and matches[0]["count"] == 1
              and all(Path(f["path"]).name == "mongosh_repl_history" for f in matches))
        check("mongosh values are masked", DUMMIES["mongosh_uri_password"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist.rename(cfgdir / "mongosh_repl_history.broken")
        broken = run_cli(home, "--only", "mongosh", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking mongosh path removes the expected pairs",
              (before - after) == {("mongosh_repl_history", "database_connection_url")})
        check("breaking mongosh path makes --only mongosh empty",
              broken.returncode == 0 and not after)


def test_dbshell_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        hist = home / ".dbshell"
        hist.write_text(
            'Mongo("mongodb://tracefixture:'
            + DUMMIES["dbshell_uri_password"]
            + '@db.example.invalid:27017/app")\n'
            "db.runCommand({ping: 1})\n",
            encoding="utf-8",
        )
        result = run_cli(home, "--only", "dbshell-history", "--json")
        if result.returncode not in (0, 1):
            check("--only dbshell-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "database_connection_url"]
        check("dbshell-history detects the connection-string password", result.returncode == 1
              and len(matches) == 1 and matches[0]["count"] == 1
              and all(Path(f["path"]).name == ".dbshell" for f in matches))
        check("dbshell-history values are masked", DUMMIES["dbshell_uri_password"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist.rename(home / ".dbshell.broken")
        broken = run_cli(home, "--only", "dbshell-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking dbshell-history path removes the expected pairs",
              (before - after) == {(".dbshell", "database_connection_url")})
        check("breaking dbshell-history path makes --only dbshell-history empty",
              broken.returncode == 0 and not after)


def test_flink_sql_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        hist = home / ".flink-sql-history"
        hist.write_text(
            "CREATE TABLE t (id INT) WITH ('connector' = 'jdbc', "
            "'url' = 'jdbc:postgresql://db.example.invalid:5432/app', "
            "'username' = 'fixtureuser', 'password' = '"
            + DUMMIES["flink_sql_history_password"]
            + "');\n"
            "SELECT * FROM t;\n",
            encoding="utf-8",
        )
        result = run_cli(home, "--only", "flink-sql-history", "--json")
        if result.returncode not in (0, 1):
            check("--only flink-sql-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("flink-sql-history detects the connector password", result.returncode == 1
              and len(matches) == 1 and matches[0]["count"] == 1
              and all(Path(f["path"]).name == ".flink-sql-history" for f in matches))
        check("flink-sql-history values are masked", DUMMIES["flink_sql_history_password"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist.rename(home / ".flink-sql-history.broken")
        broken = run_cli(home, "--only", "flink-sql-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking flink-sql-history path removes the expected pairs",
              (before - after) == {(".flink-sql-history", "generic_assignment")})
        check("breaking flink-sql-history path makes --only flink-sql-history empty",
              broken.returncode == 0 and not after)


def test_impala_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        hist = home / ".impalahistory"
        hist.write_text(
            "CREATE EXTERNAL TABLE t (id INT) STORED BY JDBC "
            "TBLPROPERTIES ('database.type' = 'POSTGRESQL', "
            "'jdbc.url' = 'jdbc:postgresql://db.example.invalid:5432/app', "
            "'jdbc.user' = 'fixtureuser', 'jdbc.password' = '"
            + DUMMIES["impala_history_password"]
            + "');\n"
            "SELECT * FROM t;\n",
            encoding="utf-8",
        )
        result = run_cli(home, "--only", "impala-history", "--json")
        if result.returncode not in (0, 1):
            check("--only impala-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("impala-history detects the jdbc password", result.returncode == 1
              and len(matches) == 1 and matches[0]["count"] == 1
              and all(Path(f["path"]).name == ".impalahistory" for f in matches))
        check("impala-history values are masked", DUMMIES["impala_history_password"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist.rename(home / ".impalahistory.broken")
        broken = run_cli(home, "--only", "impala-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking impala-history path removes the expected pairs",
              (before - after) == {(".impalahistory", "generic_assignment")})
        check("breaking impala-history path makes --only impala-history empty",
              broken.returncode == 0 and not after)


def test_jboss_cli_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        hist = home / ".jboss-cli-history"
        hist.write_text(
            "data-source add --name=ExampleDS "
            "--jndi-name=java:jboss/datasources/ExampleDS "
            "--driver-name=h2 "
            "--connection-url=jdbc:h2:mem:test "
            "--user-name=fixtureuser --password="
            + DUMMIES["jboss_cli_history_password"]
            + "\n"
            "ls\n",
            encoding="utf-8",
        )
        result = run_cli(home, "--only", "jboss-cli-history", "--json")
        if result.returncode not in (0, 1):
            check("--only jboss-cli-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("jboss-cli-history detects the datasource password", result.returncode == 1
              and len(matches) == 1 and matches[0]["count"] == 1
              and all(Path(f["path"]).name == ".jboss-cli-history" for f in matches))
        check("jboss-cli-history values are masked", DUMMIES["jboss_cli_history_password"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist.rename(home / ".jboss-cli-history.broken")
        broken = run_cli(home, "--only", "jboss-cli-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking jboss-cli-history path removes the expected pairs",
              (before - after) == {(".jboss-cli-history", "generic_assignment")})
        check("breaking jboss-cli-history path makes --only jboss-cli-history empty",
              broken.returncode == 0 and not after)


def test_ksh_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        hist = home / ".sh_history"
        hist.write_text(
            "DB_PASSWORD="
            + DUMMIES["ksh_history_password"]
            + "\n"
            "ls -la\n",
            encoding="utf-8",
        )
        result = run_cli(home, "--only", "ksh-history", "--json")
        if result.returncode not in (0, 1):
            check("--only ksh-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("ksh-history detects the password assignment", result.returncode == 1
              and len(matches) == 1 and matches[0]["count"] == 1
              and all(Path(f["path"]).name == ".sh_history" for f in matches))
        check("ksh-history values are masked", DUMMIES["ksh_history_password"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist.rename(home / ".sh_history.broken")
        broken = run_cli(home, "--only", "ksh-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking ksh-history path removes the expected pairs",
              (before - after) == {(".sh_history", "generic_assignment")})
        check("breaking ksh-history path makes --only ksh-history empty",
              broken.returncode == 0 and not after)


def test_cbq_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        hist = home / ".cbq_history"
        hist.write_text(
            "CREATE USER fixtureuser WITH PASSWORD '"
            + DUMMIES["cbq_history_password"]
            + "'\n"
            "SELECT * FROM `travel-sample` LIMIT 10;\n",
            encoding="utf-8",
        )
        result = run_cli(home, "--only", "cbq-history", "--json")
        if result.returncode not in (0, 1):
            check("--only cbq-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "fetchmail_password"]
        check("cbq-history detects the CREATE USER password", result.returncode == 1
              and len(matches) == 1 and matches[0]["count"] == 1
              and all(Path(f["path"]).name == ".cbq_history" for f in matches))
        check("cbq-history values are masked", DUMMIES["cbq_history_password"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist.rename(home / ".cbq_history.broken")
        broken = run_cli(home, "--only", "cbq-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking cbq-history path removes the expected pairs",
              (before - after) == {(".cbq_history", "fetchmail_password")})
        check("breaking cbq-history path makes --only cbq-history empty",
              broken.returncode == 0 and not after)


def test_rabbitmqadmin() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        conf = home / ".rabbitmqadmin.conf"
        conf.write_text(
            "[host_normal]\n"
            "hostname = localhost\n"
            "port = 15672\n"
            "username = fixtureuser\n"
            "password = "
            + DUMMIES["rabbitmqadmin_password"]
            + "\n"
            "vhost = /\n",
            encoding="utf-8",
        )
        result = run_cli(home, "--only", "rabbitmqadmin", "--json")
        if result.returncode not in (0, 1):
            check("--only rabbitmqadmin accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("rabbitmqadmin detects the node password", result.returncode == 1
              and len(matches) == 1 and matches[0]["count"] == 1
              and all(Path(f["path"]).name == ".rabbitmqadmin.conf" for f in matches))
        check("rabbitmqadmin values are masked", DUMMIES["rabbitmqadmin_password"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        conf.rename(home / ".rabbitmqadmin.conf.broken")
        broken = run_cli(home, "--only", "rabbitmqadmin", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking rabbitmqadmin path removes the expected pairs",
              (before - after) == {(".rabbitmqadmin.conf", "generic_assignment")})
        check("breaking rabbitmqadmin path makes --only rabbitmqadmin empty",
              broken.returncode == 0 and not after)


def test_bpython_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        hist = home / ".pythonhist"
        hist.write_text(
            "conn = psycopg2.connect('postgres://tracefixture:"
            + DUMMIES["bpython_history_uri_password"]
            + "@db.example.invalid:5432/app')\n"
            "API_KEY = '"
            + DUMMIES["bpython_history_api_key"]
            + "'\n"
            "print(42)\n",
            encoding="utf-8",
        )
        result = run_cli(home, "--only", "bpython-history", "--json")
        if result.returncode not in (0, 1):
            check("--only bpython-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "database_connection_url"]
        check("bpython-history detects the connection-string password", result.returncode == 1
              and len(matches) == 1 and matches[0]["count"] == 1
              and all(Path(f["path"]).name == ".pythonhist" for f in matches))
        keys = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("bpython-history detects the API key assignment",
              len(keys) == 1 and keys[0]["count"] == 1)
        check("bpython-history values are masked",
              DUMMIES["bpython_history_uri_password"] not in result.stdout
              and DUMMIES["bpython_history_api_key"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist.rename(home / ".pythonhist.broken")
        broken = run_cli(home, "--only", "bpython-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking bpython-history path removes the expected pairs",
              (before - after) == {(".pythonhist", "database_connection_url"),
                                   (".pythonhist", "generic_assignment")})
        check("breaking bpython-history path makes --only bpython-history empty",
              broken.returncode == 0 and not after)


def test_ptpython_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        hist1 = home / ".local" / "share" / "ptpython" / "history"
        hist1.parent.mkdir(parents=True)
        body = (
            "conn = psycopg2.connect('postgres://tracefixture:"
            + DUMMIES["ptpython_history_uri_password"]
            + "@db.example.invalid:5432/app')\n"
            "API_KEY = '"
            + DUMMIES["ptpython_history_api_key"]
            + "'\n"
            "print(42)\n"
        )
        hist1.write_text(body, encoding="utf-8")
        hist2 = home / ".ptpython" / "history"
        hist2.parent.mkdir(parents=True)
        hist2.write_text(body, encoding="utf-8")
        result = run_cli(home, "--only", "ptpython-history", "--json")
        if result.returncode not in (0, 1):
            check("--only ptpython-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "database_connection_url"]
        check("ptpython-history detects the connection-string passwords", result.returncode == 1
              and len(matches) == 2 and all(m["count"] == 1 for m in matches)
              and all(Path(f["path"]).name == "history" for f in matches))
        keys = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("ptpython-history detects the API key assignments",
              len(keys) == 2 and all(k["count"] == 1 for k in keys))
        check("ptpython-history values are masked",
              DUMMIES["ptpython_history_uri_password"] not in result.stdout
              and DUMMIES["ptpython_history_api_key"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist1.rename(home / ".local" / "share" / "ptpython" / "history.broken")
        hist2.rename(home / ".ptpython" / "history.broken")
        broken = run_cli(home, "--only", "ptpython-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking ptpython-history paths removes the expected pairs",
              (before - after) == {("history", "database_connection_url"),
                                   ("history", "generic_assignment")})
        check("breaking ptpython-history paths makes --only ptpython-history empty",
              broken.returncode == 0 and not after)


def test_python_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        hist = home / ".python_history"
        hist.write_text(
            "conn = psycopg2.connect('postgres://tracefixture:"
            + DUMMIES["python_history_uri_password"]
            + "@db.example.invalid:5432/app')\n"
            "API_KEY = '"
            + DUMMIES["python_history_api_key"]
            + "'\n"
            "print(42)\n",
            encoding="utf-8",
        )
        result = run_cli(home, "--only", "python-history", "--json")
        if result.returncode not in (0, 1):
            check("--only python-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "database_connection_url"]
        check("python-history detects the connection-string password", result.returncode == 1
              and len(matches) == 1 and matches[0]["count"] == 1
              and all(Path(f["path"]).name == ".python_history" for f in matches))
        keys = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("python-history detects the API key assignment",
              len(keys) == 1 and keys[0]["count"] == 1)
        check("python-history values are masked",
              DUMMIES["python_history_uri_password"] not in result.stdout
              and DUMMIES["python_history_api_key"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist.rename(home / ".python_history.broken")
        broken = run_cli(home, "--only", "python-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking python-history path removes the expected pairs",
              (before - after) == {(".python_history", "database_connection_url"),
                                   (".python_history", "generic_assignment")})
        check("breaking python-history path makes --only python-history empty",
              broken.returncode == 0 and not after)


def test_node_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        hist = home / ".node_repl_history"
        hist.write_text(
            "const conn = 'postgres://tracefixture:"
            + DUMMIES["node_history_uri_password"]
            + "@db.example.invalid:5432/app'\n"
            "const API_KEY = '"
            + DUMMIES["node_history_api_key"]
            + "'\n"
            "1 + 1\n",
            encoding="utf-8",
        )
        result = run_cli(home, "--only", "node-history", "--json")
        if result.returncode not in (0, 1):
            check("--only node-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "database_connection_url"]
        check("node-history detects the connection-string password", result.returncode == 1
              and len(matches) == 1 and matches[0]["count"] == 1
              and all(Path(f["path"]).name == ".node_repl_history" for f in matches))
        keys = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("node-history detects the API key assignment",
              len(keys) == 1 and keys[0]["count"] == 1)
        check("node-history values are masked",
              DUMMIES["node_history_uri_password"] not in result.stdout
              and DUMMIES["node_history_api_key"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist.rename(home / ".node_repl_history.broken")
        broken = run_cli(home, "--only", "node-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking node-history path removes the expected pairs",
              (before - after) == {(".node_repl_history", "database_connection_url"),
                                   (".node_repl_history", "generic_assignment")})
        check("breaking node-history path makes --only node-history empty",
              broken.returncode == 0 and not after)


def test_bun_repl_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        hist = home / ".bun_repl_history"
        hist.write_text(
            "const conn = new URL('postgres://tracefixture:"
            + DUMMIES["bun_repl_history_uri_password"]
            + "@db.example.invalid:5432/app')\n"
            "const API_KEY = '"
            + DUMMIES["bun_repl_history_api_key"]
            + "'\n"
            "1 + 1\n",
            encoding="utf-8",
        )
        result = run_cli(home, "--only", "bun-repl-history", "--json")
        if result.returncode not in (0, 1):
            check("--only bun-repl-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "database_connection_url"]
        check("bun-repl-history detects the connection-string password", result.returncode == 1
              and len(matches) == 1 and matches[0]["count"] == 1
              and all(Path(f["path"]).name == ".bun_repl_history" for f in matches))
        keys = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("bun-repl-history detects the API key assignment",
              len(keys) == 1 and keys[0]["count"] == 1)
        check("bun-repl-history values are masked",
              DUMMIES["bun_repl_history_uri_password"] not in result.stdout
              and DUMMIES["bun_repl_history_api_key"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist.rename(home / ".bun_repl_history.broken")
        broken = run_cli(home, "--only", "bun-repl-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking bun-repl-history path removes the expected pairs",
              (before - after) == {(".bun_repl_history", "database_connection_url"),
                                   (".bun_repl_history", "generic_assignment")})
        check("breaking bun-repl-history path makes --only bun-repl-history empty",
              broken.returncode == 0 and not after)


def test_deno_repl_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        body = (
            "const conn = new URL('postgres://tracefixture:"
            + DUMMIES["deno_repl_history_uri_password"]
            + "@db.example.invalid:5432/app')\n"
            "const API_KEY = '"
            + DUMMIES["deno_repl_history_api_key"]
            + "'\n"
            "1 + 1\n"
        )
        hists = []
        for rel in (
            Path(".cache") / "deno" / "deno_history.txt",
            Path("Library") / "Caches" / "deno" / "deno_history.txt",
            Path("AppData") / "Local" / "deno" / "deno_history.txt",
        ):
            hist = home / rel
            hist.parent.mkdir(parents=True, exist_ok=True)
            hist.write_text(body, encoding="utf-8")
            hists.append(hist)
        result = run_cli(home, "--only", "deno-repl-history", "--json")
        if result.returncode not in (0, 1):
            check("--only deno-repl-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "database_connection_url"]
        check("deno-repl-history detects the connection-string passwords", result.returncode == 1
              and len(matches) == 3 and all(m["count"] == 1 for m in matches)
              and all(Path(f["path"]).name == "deno_history.txt" for f in matches))
        keys = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("deno-repl-history detects the API key assignments",
              len(keys) == 3 and all(k["count"] == 1 for k in keys))
        check("deno-repl-history values are masked",
              DUMMIES["deno_repl_history_uri_password"] not in result.stdout
              and DUMMIES["deno_repl_history_api_key"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        for hist in hists:
            hist.rename(hist.with_name("deno_history.txt.broken"))
        broken = run_cli(home, "--only", "deno-repl-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking deno-repl-history paths removes the expected pairs",
              (before - after) == {("deno_history.txt", "database_connection_url"),
                                   ("deno_history.txt", "generic_assignment")})
        check("breaking deno-repl-history paths makes --only deno-repl-history empty",
              broken.returncode == 0 and not after)


def test_lldb_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        hist_dir = home / ".lldb"
        hist_dir.mkdir(parents=True, exist_ok=True)
        hist = hist_dir / "lldb-history"
        hist.write_text(
            'expr char *conn = "mysql://tracefixture:'
            + DUMMIES["lldb_history_uri_password"]
            + '@db.example.invalid:3306/app"\n'
            'expr char *API_KEY = "'
            + DUMMIES["lldb_history_api_key"]
            + '"\n'
            "breakpoint set --name main\n",
            encoding="utf-8",
        )
        result = run_cli(home, "--only", "lldb-history", "--json")
        if result.returncode not in (0, 1):
            check("--only lldb-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "database_connection_url"]
        check("lldb-history detects the connection-string password", result.returncode == 1
              and len(matches) == 1 and matches[0]["count"] == 1
              and all(Path(f["path"]).name == "lldb-history" for f in matches))
        keys = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("lldb-history detects the API key assignment",
              len(keys) == 1 and keys[0]["count"] == 1)
        check("lldb-history values are masked",
              DUMMIES["lldb_history_uri_password"] not in result.stdout
              and DUMMIES["lldb_history_api_key"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist.rename(hist.with_name("lldb-history.broken"))
        broken = run_cli(home, "--only", "lldb-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking lldb-history path removes the expected pairs",
              (before - after) == {("lldb-history", "database_connection_url"),
                                   ("lldb-history", "generic_assignment")})
        check("breaking lldb-history path makes --only lldb-history empty",
              broken.returncode == 0 and not after)


def test_ammonite_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        hist_dir = home / ".ammonite"
        hist_dir.mkdir(parents=True, exist_ok=True)
        hist = hist_dir / "history"
        hist.write_text(
            json.dumps([
                'val conn = "mysql://tracefixture:'
                + DUMMIES["ammonite_history_uri_password"]
                + '@db.example.invalid:3306/app"',
                'val API_KEY = "'
                + DUMMIES["ammonite_history_api_key"]
                + '"',
                "val x = 1 + 1",
            ]) + "\n",
            encoding="utf-8",
        )
        result = run_cli(home, "--only", "ammonite-history", "--json")
        if result.returncode not in (0, 1):
            check("--only ammonite-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "database_connection_url"]
        check("ammonite-history detects the connection-string password", result.returncode == 1
              and len(matches) == 1 and matches[0]["count"] == 1
              and all(Path(f["path"]).name == "history" for f in matches))
        keys = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("ammonite-history detects the API key assignment",
              len(keys) == 1 and keys[0]["count"] == 1)
        check("ammonite-history values are masked",
              DUMMIES["ammonite_history_uri_password"] not in result.stdout
              and DUMMIES["ammonite_history_api_key"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist.rename(hist.with_name("history.broken"))
        broken = run_cli(home, "--only", "ammonite-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking ammonite-history path removes the expected pairs",
              (before - after) == {("history", "database_connection_url"),
                                   ("history", "generic_assignment")})
        check("breaking ammonite-history path makes --only ammonite-history empty",
              broken.returncode == 0 and not after)


def test_psysh_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        hist_dir = home / ".config" / "psysh"
        hist_dir.mkdir(parents=True, exist_ok=True)
        hist = hist_dir / "psysh_history"
        hist.write_text(
            '$dsn = "mysql://tracefixture:'
            + DUMMIES["psysh_history_uri_password"]
            + '@db.example.invalid:3306/app";\n'
            '$API_KEY = "'
            + DUMMIES["psysh_history_api_key"]
            + '";\n'
            "$x = 1 + 1;\n",
            encoding="utf-8",
        )
        result = run_cli(home, "--only", "psysh-history", "--json")
        if result.returncode not in (0, 1):
            check("--only psysh-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "database_connection_url"]
        check("psysh-history detects the connection-string password", result.returncode == 1
              and len(matches) == 1 and matches[0]["count"] == 1
              and all(Path(f["path"]).name == "psysh_history" for f in matches))
        keys = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("psysh-history detects the API key assignment",
              len(keys) == 1 and keys[0]["count"] == 1)
        check("psysh-history values are masked",
              DUMMIES["psysh_history_uri_password"] not in result.stdout
              and DUMMIES["psysh_history_api_key"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist.rename(hist.with_name("psysh_history.broken"))
        broken = run_cli(home, "--only", "psysh-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking psysh-history path removes the expected pairs",
              (before - after) == {("psysh_history", "database_connection_url"),
                                   ("psysh_history", "generic_assignment")})
        check("breaking psysh-history path makes --only psysh-history empty",
              broken.returncode == 0 and not after)


def test_atuin_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        hist_dir = home / ".local" / "share" / "atuin"
        hist_dir.mkdir(parents=True, exist_ok=True)
        hist = hist_dir / "history.db"
        hist.write_bytes(
            b"SQLite format 3\x00"
            + b"\x00" * 64
            + (
                "psql postgres://tracefixture:"
                + DUMMIES["atuin_history_uri_password"]
                + "@db.example.invalid:5432/app\n"
                "export OPENAI_API_KEY="
                + DUMMIES["atuin_history_api_key"]
                + "\n"
                "ls -la ~/workspace\n"
            ).encode("utf-8"),
        )
        result = run_cli(home, "--only", "atuin-history", "--json")
        if result.returncode not in (0, 1):
            check("--only atuin-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "database_connection_url"]
        check("atuin-history detects the connection-string password", result.returncode == 1
              and len(matches) == 1 and matches[0]["count"] == 1
              and all(Path(f["path"]).name == "history.db" for f in matches))
        keys = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("atuin-history detects the API key assignment",
              len(keys) == 1 and keys[0]["count"] == 1)
        check("atuin-history values are masked",
              DUMMIES["atuin_history_uri_password"] not in result.stdout
              and DUMMIES["atuin_history_api_key"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist.rename(hist.with_name("history.db.broken"))
        broken = run_cli(home, "--only", "atuin-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking atuin-history path removes the expected pairs",
              (before - after) == {("history.db", "database_connection_url"),
                                   ("history.db", "generic_assignment")})
        check("breaking atuin-history path makes --only atuin-history empty",
              broken.returncode == 0 and not after)


def test_mcfly_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        hist_dir = home / ".local" / "share" / "mcfly"
        hist_dir.mkdir(parents=True, exist_ok=True)
        hist = hist_dir / "history.db"
        hist.write_bytes(
            b"SQLite format 3\x00"
            + b"\x00" * 64
            + (
                "psql postgres://tracefixture:"
                + DUMMIES["mcfly_history_uri_password"]
                + "@db.example.invalid:5432/app\n"
                "export OPENAI_API_KEY="
                + DUMMIES["mcfly_history_api_key"]
                + "\n"
                "ls -la ~/workspace\n"
            ).encode("utf-8"),
        )
        result = run_cli(home, "--only", "mcfly-history", "--json")
        if result.returncode not in (0, 1):
            check("--only mcfly-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "database_connection_url"]
        check("mcfly-history detects the connection-string password", result.returncode == 1
              and len(matches) == 1 and matches[0]["count"] == 1
              and all(Path(f["path"]).name == "history.db" for f in matches))
        keys = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("mcfly-history detects the API key assignment",
              len(keys) == 1 and keys[0]["count"] == 1)
        check("mcfly-history values are masked",
              DUMMIES["mcfly_history_uri_password"] not in result.stdout
              and DUMMIES["mcfly_history_api_key"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist.rename(hist.with_name("history.db.broken"))
        broken = run_cli(home, "--only", "mcfly-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking mcfly-history path removes the expected pairs",
              (before - after) == {("history.db", "database_connection_url"),
                                   ("history.db", "generic_assignment")})
        check("breaking mcfly-history path makes --only mcfly-history empty",
              broken.returncode == 0 and not after)


def test_swipl_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        hist_dir = home / ".config" / "swi-prolog" / "dir-history"
        hist_dir.mkdir(parents=True, exist_ok=True)
        hist = hist_dir / "NBSWY3DPEB3W64TDFQ"
        hist.write_bytes(
            (
                "psql postgres://tracefixture:"
                + DUMMIES["swipl_history_uri_password"]
                + "@db.example.invalid:5432/app\n"
                "export OPENAI_API_KEY="
                + DUMMIES["swipl_history_api_key"]
                + "\n"
                "member(X, [a,b,c]), writeln(X).\n"
            ).encode("utf-8"),
        )
        result = run_cli(home, "--only", "swipl-history", "--json")
        if result.returncode not in (0, 1):
            check("--only swipl-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "database_connection_url"]
        check("swipl-history detects the connection-string password", result.returncode == 1
              and len(matches) == 1 and matches[0]["count"] == 1
              and all(Path(f["path"]).name == "NBSWY3DPEB3W64TDFQ" for f in matches))
        keys = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("swipl-history detects the API key assignment",
              len(keys) == 1 and keys[0]["count"] == 1)
        check("swipl-history values are masked",
              DUMMIES["swipl_history_uri_password"] not in result.stdout
              and DUMMIES["swipl_history_api_key"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist_dir.rename(hist_dir.with_name("dir-history.broken"))
        broken = run_cli(home, "--only", "swipl-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking swipl-history path removes the expected pairs",
              (before - after) == {("NBSWY3DPEB3W64TDFQ", "database_connection_url"),
                                   ("NBSWY3DPEB3W64TDFQ", "generic_assignment")})
        check("breaking swipl-history path makes --only swipl-history empty",
              broken.returncode == 0 and not after)


def test_erlang_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        hist_dir = home / ".cache" / "erlang-history"
        hist_dir.mkdir(parents=True, exist_ok=True)
        hist = hist_dir / "erlang-shell-log.1"
        hist.write_bytes(
            (
                "psql postgres://tracefixture:"
                + DUMMIES["erlang_history_uri_password"]
                + "@db.example.invalid:5432/app\n"
                "export OPENAI_API_KEY="
                + DUMMIES["erlang_history_api_key"]
                + "\n"
                "lists:reverse([1,2,3]).\n"
            ).encode("utf-8"),
        )
        result = run_cli(home, "--only", "erlang-history", "--json")
        if result.returncode not in (0, 1):
            check("--only erlang-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "database_connection_url"]
        check("erlang-history detects the connection-string password", result.returncode == 1
              and len(matches) == 1 and matches[0]["count"] == 1
              and all(Path(f["path"]).name == "erlang-shell-log.1" for f in matches))
        keys = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("erlang-history detects the API key assignment",
              len(keys) == 1 and keys[0]["count"] == 1)
        check("erlang-history values are masked",
              DUMMIES["erlang_history_uri_password"] not in result.stdout
              and DUMMIES["erlang_history_api_key"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist_dir.rename(hist_dir.with_name("erlang-history.broken"))
        broken = run_cli(home, "--only", "erlang-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking erlang-history path removes the expected pairs",
              (before - after) == {("erlang-shell-log.1", "database_connection_url"),
                                   ("erlang-shell-log.1", "generic_assignment")})
        check("breaking erlang-history path makes --only erlang-history empty",
              broken.returncode == 0 and not after)


def test_racket_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        racket_dir = home / ".config" / "racket"
        racket_dir.mkdir(parents=True, exist_ok=True)
        hist = racket_dir / "racket-prefs.rktd"
        _bs = chr(92)
        _q = chr(34)
        racket_text = (
            "((readline:history\n"
            + "  (" + _q + "(define conn " + _bs + _q + "postgres://tracefixture:"
            + DUMMIES["racket_history_uri_password"]
            + "@db.example.invalid:5432/app" + _bs + _q + ")" + _q + "\n"
            + "   " + _q + _bs + _q + "export OPENAI_API_KEY=" + DUMMIES["racket_history_api_key"]
            + _bs + _q + _q + "\n"
            + "   " + _q + "(list->string (reverse (string->list " + _bs + _q + "abc" + _bs + _q + ")))" + _q + "))\n"
        )
        hist.write_text(racket_text, encoding="utf-8")
        result = run_cli(home, "--only", "racket-history", "--json")
        if result.returncode not in (0, 1):
            check("--only racket-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "database_connection_url"]
        check("racket-history detects the connection-string password", result.returncode == 1
              and len(matches) == 1 and matches[0]["count"] == 1
              and all(Path(f["path"]).name == "racket-prefs.rktd" for f in matches))
        keys = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("racket-history detects the API key assignment",
              len(keys) == 1 and keys[0]["count"] == 1)
        check("racket-history values are masked",
              DUMMIES["racket_history_uri_password"] not in result.stdout
              and DUMMIES["racket_history_api_key"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist.rename(hist.with_name("racket-prefs.rktd.broken"))
        broken = run_cli(home, "--only", "racket-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking racket-history path removes the expected pairs",
              (before - after) == {("racket-prefs.rktd", "database_connection_url"),
                                   ("racket-prefs.rktd", "generic_assignment")})
        check("breaking racket-history path makes --only racket-history empty",
              broken.returncode == 0 and not after)


def test_chez_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        hist = home / ".chezscheme_history"
        hist.write_text(
            '(define conn "postgres://tracefixture:'
            + DUMMIES["chez_history_uri_password"]
            + '@db.example.invalid:5432/app")\n'
            '(system "OPENAI_API_KEY='
            + DUMMIES["chez_history_api_key"]
            + ' ./run-tests")\n'
            '(reverse (string->list "abc"))\n',
            encoding="utf-8",
        )
        result = run_cli(home, "--only", "chez-history", "--json")
        if result.returncode not in (0, 1):
            check("--only chez-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "database_connection_url"]
        check("chez-history detects the connection-string password",
              result.returncode == 1 and len(matches) == 1
              and matches[0]["count"] == 1)
        keys = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("chez-history detects the API key assignment",
              len(keys) == 1 and keys[0]["count"] == 1)
        check("chez-history values are masked",
              DUMMIES["chez_history_uri_password"] not in result.stdout
              and DUMMIES["chez_history_api_key"] not in result.stdout)
        before = {(f["path"], f["pattern"]) for f in findings}
        hist.rename(hist.with_name(hist.name + ".broken"))
        broken = run_cli(home, "--only", "chez-history", "--json")
        after = {(f["path"], f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking chez-history path removes the expected pairs",
              len(before - after) == 2)
        check("breaking chez-history path makes --only chez-history empty",
              broken.returncode == 0 and not after)


def test_lein_repl_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        lein_dir = home / ".lein"
        lein_dir.mkdir()
        hist = lein_dir / "repl-history"
        hist.write_text(
            '(def conn "postgres://tracefixture:'
            + DUMMIES["lein_repl_history_uri_password"]
            + '@db.example.invalid:5432/app")\n'
            '(def db-password "'
            + DUMMIES["lein_repl_history_password"]
            + '")\n'
            '(+ 1 2)\n',
            encoding="utf-8",
        )
        result = run_cli(home, "--only", "lein-repl-history", "--json")
        if result.returncode not in (0, 1):
            check("--only lein-repl-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "database_connection_url"]
        check("lein-repl-history detects the connection-string password",
              result.returncode == 1 and len(matches) == 1
              and matches[0]["count"] == 1)
        keys = [f for f in findings if f["pattern"] == "fetchmail_password"]
        check("lein-repl-history detects the password definition",
              len(keys) == 1 and keys[0]["count"] == 1)
        check("lein-repl-history values are masked",
              DUMMIES["lein_repl_history_uri_password"] not in result.stdout
              and DUMMIES["lein_repl_history_password"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist.rename(lein_dir / "repl-history.broken")
        broken = run_cli(home, "--only", "lein-repl-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking lein-repl-history path removes the expected pairs",
              (before - after) == {("repl-history", "database_connection_url"),
                                   ("repl-history", "fetchmail_password")})
        check("breaking lein-repl-history path makes --only lein-repl-history empty",
              broken.returncode == 0 and not after)


def test_scilab_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        ver_dir = home / ".Scilab" / "scilab-2026.1.0"
        ver_dir.mkdir(parents=True, exist_ok=True)
        hist = ver_dir / ".history.scilab"
        hist.write_text(
            'conn = "postgres://tracefixture:'
            + DUMMIES["scilab_history_uri_password"]
            + '@db.example.invalid:5432/app"\n'
            'api_key = "'
            + DUMMIES["scilab_history_api_key"]
            + '"\n'
            'x = 1 + 2\n',
            encoding="utf-8",
        )
        result = run_cli(home, "--only", "scilab-history", "--json")
        if result.returncode not in (0, 1):
            check("--only scilab-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "database_connection_url"]
        check("scilab-history detects the connection-string password",
              result.returncode == 1 and len(matches) == 1
              and matches[0]["count"] == 1)
        keys = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("scilab-history detects the API key assignment",
              len(keys) == 1 and keys[0]["count"] == 1)
        check("scilab-history values are masked",
              DUMMIES["scilab_history_uri_password"] not in result.stdout
              and DUMMIES["scilab_history_api_key"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist.rename(ver_dir / ".history.scilab.broken")
        broken = run_cli(home, "--only", "scilab-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking scilab-history path removes the expected pairs",
              (before - after) == {(".history.scilab", "database_connection_url"),
                                   (".history.scilab", "generic_assignment")})
        check("breaking scilab-history path makes --only scilab-history empty",
              broken.returncode == 0 and not after)


def test_gremlin_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        hist = home / ".gremlin_groovy_history"
        hist.write_text(
            'System.setProperty("jdbc.url", "postgres://tracefixture:'
            + DUMMIES["gremlin_history_uri_password"]
            + '@db.example.invalid:5432/app")\n'
            'OPENAI_API_KEY = "'
            + DUMMIES["gremlin_history_api_key"]
            + '"\n'
            "g = traversal().withRemote('localhost')\n",
            encoding="utf-8",
        )
        result = run_cli(home, "--only", "gremlin-history", "--json")
        if result.returncode not in (0, 1):
            check("--only gremlin-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "database_connection_url"]
        check("gremlin-history detects the connection-string password",
              result.returncode == 1 and len(matches) == 1
              and matches[0]["count"] == 1)
        keys = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("gremlin-history detects the API key assignment",
              len(keys) == 1 and keys[0]["count"] == 1)
        check("gremlin-history values are masked",
              DUMMIES["gremlin_history_uri_password"] not in result.stdout
              and DUMMIES["gremlin_history_api_key"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist.rename(home / ".gremlin_groovy_history.broken")
        broken = run_cli(home, "--only", "gremlin-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking gremlin-history path removes the expected pairs",
              (before - after) == {(".gremlin_groovy_history", "database_connection_url"),
                                   (".gremlin_groovy_history", "generic_assignment")})
        check("breaking gremlin-history path makes --only gremlin-history empty",
              broken.returncode == 0 and not after)


def test_gap_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        hist = home / ".gap_hist"
        hist.write_text(
            'conn := "postgres://tracefixture:'
            + DUMMIES["gap_history_uri_password"]
            + '@db.example.invalid:5432/app";\n'
            'OPENAI_API_KEY = "'
            + DUMMIES["gap_history_api_key"]
            + '";\n'
            "x := 1 + 2;\n",
            encoding="utf-8",
        )
        result = run_cli(home, "--only", "gap-history", "--json")
        if result.returncode not in (0, 1):
            check("--only gap-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "database_connection_url"]
        check("gap-history detects the connection-string password",
              result.returncode == 1 and len(matches) == 1
              and matches[0]["count"] == 1)
        keys = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("gap-history detects the API key assignment",
              len(keys) == 1 and keys[0]["count"] == 1)
        check("gap-history values are masked",
              DUMMIES["gap_history_uri_password"] not in result.stdout
              and DUMMIES["gap_history_api_key"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist.rename(home / ".gap_hist.broken")
        broken = run_cli(home, "--only", "gap-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking gap-history path removes the expected pairs",
              (before - after) == {(".gap_hist", "database_connection_url"),
                                   (".gap_hist", "generic_assignment")})
        check("breaking gap-history path makes --only gap-history empty",
              broken.returncode == 0 and not after)


def test_gp_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        hist = home / ".gp_history"
        hist.write_text(
            'conn = "postgres://tracefixture:'
            + DUMMIES["gp_history_uri_password"]
            + '@db.example.invalid:5432/app";\n'
            'OPENAI_API_KEY = "'
            + DUMMIES["gp_history_api_key"]
            + '";\n'
            "factor(2^67-1)\n",
            encoding="utf-8",
        )
        result = run_cli(home, "--only", "gp-history", "--json")
        if result.returncode not in (0, 1):
            check("--only gp-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "database_connection_url"]
        check("gp-history detects the connection-string password",
              result.returncode == 1 and len(matches) == 1
              and matches[0]["count"] == 1)
        keys = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("gp-history detects the API key assignment",
              len(keys) == 1 and keys[0]["count"] == 1)
        check("gp-history values are masked",
              DUMMIES["gp_history_uri_password"] not in result.stdout
              and DUMMIES["gp_history_api_key"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist.rename(home / ".gp_history.broken")
        broken = run_cli(home, "--only", "gp-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking gp-history path removes the expected pairs",
              (before - after) == {(".gp_history", "database_connection_url"),
                                   (".gp_history", "generic_assignment")})
        check("breaking gp-history path makes --only gp-history empty",
              broken.returncode == 0 and not after)


def test_crash_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        hist_dir = home / ".local" / "share" / "Crate"
        hist_dir.mkdir(parents=True)
        hist = hist_dir / "crash_history"
        hist.write_text(
            "CREATE USER app WITH (password = '"
            + DUMMIES["crash_history_password"]
            + "');\n"
            "SELECT 1;\n",
            encoding="utf-8",
        )
        result = run_cli(home, "--only", "crash-history", "--json")
        if result.returncode not in (0, 1):
            check("--only crash-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("crash-history detects the CREATE USER password",
              result.returncode == 1 and len(matches) == 1
              and matches[0]["count"] == 1)
        check("crash-history values are masked",
              DUMMIES["crash_history_password"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist.rename(hist_dir / "crash_history.broken")
        broken = run_cli(home, "--only", "crash-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking crash-history path removes the expected pairs",
              (before - after) == {("crash_history", "generic_assignment")})
        check("breaking crash-history path makes --only crash-history empty",
              broken.returncode == 0 and not after)


def test_ionosctl() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        cfg_dir = home / ".config" / "ionosctl"
        cfg_dir.mkdir(parents=True)
        cfg_json = cfg_dir / "config.json"
        cfg_json.write_text(
            '{"username": "user@example.invalid", "password": "'
            + DUMMIES["ionosctl_password"]
            + '", "api-url": "https://api.ionos.com/cloudapi/v6"}\n',
            encoding="utf-8",
        )
        cfg_yaml = cfg_dir / "config.yaml"
        cfg_yaml.write_text(
            "profiles:\n"
            "  - name: user\n"
            "    credentials:\n"
            "      token: " + DUMMIES["ionosctl_token"] + "\n",
            encoding="utf-8",
        )
        result = run_cli(home, "--only", "ionosctl", "--json")
        if result.returncode not in (0, 1):
            check("--only ionosctl accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        ga_files = {Path(f["path"]).name for f in findings
                    if f["pattern"] == "generic_assignment"}
        check("ionosctl detects the config.json password and config.yaml token",
              result.returncode == 1
              and ga_files == {"config.json", "config.yaml"})
        check("ionosctl values are masked",
              DUMMIES["ionosctl_password"] not in result.stdout
              and DUMMIES["ionosctl_token"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        cfg_yaml.rename(cfg_dir / "config.yaml.broken")
        partial = run_cli(home, "--only", "ionosctl", "--json")
        mid = {(Path(f["path"]).name, f["pattern"])
               for f in json.loads(partial.stdout)["findings"]}
        check("breaking ionosctl config.yaml path removes exactly its expected pair",
              (before - mid) == {("config.yaml", "generic_assignment")})
        cfg_json.rename(cfg_dir / "config.json.broken")
        broken = run_cli(home, "--only", "ionosctl", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking both ionosctl paths makes --only ionosctl empty",
              broken.returncode == 0 and not after)


def test_stackit() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        cred_dir = home / ".stackit"
        cred_dir.mkdir(parents=True)
        cred = cred_dir / "credentials.json"
        cred.write_text(
            "{\n"
            '  "STACKIT_SERVICE_ACCOUNT_EMAIL": "sa@sa-stackit.cloud",\n'
            '  "STACKIT_SERVICE_ACCOUNT_TOKEN": "'
            + DUMMIES["stackit_token"] + '"\n'
            "}\n",
            encoding="utf-8",
        )
        result = run_cli(home, "--only", "stackit", "--json")
        if result.returncode not in (0, 1):
            check("--only stackit accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        ga_files = {Path(f["path"]).name for f in findings
                    if f["pattern"] == "generic_assignment"}
        check("stackit detects the credentials.json token",
              result.returncode == 1
              and ga_files == {"credentials.json"})
        check("stackit values are masked",
              DUMMIES["stackit_token"] not in result.stdout)
        cred.rename(cred_dir / "credentials.json.broken")
        broken = run_cli(home, "--only", "stackit", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking the stackit path makes --only stackit empty",
              broken.returncode == 0 and not after)


def test_radian_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        lines = (
            'url <- "postgres://tracefixture:'
            + DUMMIES["radian_history_uri_password"]
            + '@db.example.invalid:5432/app"\n'
            'api_key = "'
            + DUMMIES["radian_history_api_key"]
            + '"\n'
            "x <- 1:10\n"
        )
        hist = home / ".radian_history"
        hist.write_text(lines, encoding="utf-8")
        result = run_cli(home, "--only", "radian-history", "--json")
        if result.returncode not in (0, 1):
            check("--only radian-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "database_connection_url"]
        check("radian-history detects the connection-string password",
              result.returncode == 1 and len(matches) == 1
              and all(m["count"] == 1 for m in matches)
              and all(Path(f["path"]).name == ".radian_history" for f in matches))
        keys = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("radian-history detects the API key assignment",
              len(keys) == 1 and all(k["count"] == 1 for k in keys))
        check("radian-history values are masked",
              DUMMIES["radian_history_uri_password"] not in result.stdout
              and DUMMIES["radian_history_api_key"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist.rename(home / ".radian_history.broken")
        broken = run_cli(home, "--only", "radian-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking radian-history path removes the expected pairs",
              (before - after) == {(".radian_history", "database_connection_url"),
                                   (".radian_history", "generic_assignment")})
        check("breaking radian-history path makes --only radian-history empty",
              broken.returncode == 0 and not after)


def test_pry_xdg_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        lines = (
            'dsn = "mysql://tracefixture:'
            + DUMMIES["pry_xdg_history_uri_password"]
            + '@db.example.invalid:3306/app\n'
            'api_key = "'
            + DUMMIES["pry_xdg_history_api_key"]
            + '"\n'
            "1 + 1\n"
        )
        hist = home / ".local" / "share" / "pry" / "pry_history"
        hist.parent.mkdir(parents=True)
        hist.write_text(lines, encoding="utf-8")
        result = run_cli(home, "--only", "pry-xdg-history", "--json")
        if result.returncode not in (0, 1):
            check("--only pry-xdg-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        du = [f for f in findings if f["pattern"] == "database_connection_url" and Path(f["path"]).name == "pry_history"]
        ga = [f for f in findings if f["pattern"] == "generic_assignment" and Path(f["path"]).name == "pry_history"]
        check("pry-xdg-history detects the connection-string password and the API key assignment",
              result.returncode == 1 and len(du) == 1 and len(ga) == 1)
        check("pry-xdg-history values are masked",
              DUMMIES["pry_xdg_history_uri_password"] not in result.stdout
              and DUMMIES["pry_xdg_history_api_key"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist.rename(home / "pry_history.broken")
        broken = run_cli(home, "--only", "pry-xdg-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"]) for f in json.loads(broken.stdout)["findings"]}
        check("breaking pry-xdg-history path removes the expected pairs",
              (before - after) == {("pry_history", "database_connection_url"), ("pry_history", "generic_assignment")})
        check("breaking pry-xdg-history path makes --only pry-xdg-history empty",
              broken.returncode == 0 and not after)


def test_pry_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        hist = home / ".pry_history"
        hist.write_text(
            'dsn = "mysql://tracefixture:'
            + DUMMIES["pry_history_uri_password"]
            + '@db.example.invalid:3306/app"\n'
            'api_key = "'
            + DUMMIES["pry_history_api_key"]
            + '"\n'
            "1 + 1\n",
            encoding="utf-8",
        )
        result = run_cli(home, "--only", "pry-history", "--json")
        if result.returncode not in (0, 1):
            check("--only pry-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "database_connection_url"]
        check("pry-history detects the connection-string password", result.returncode == 1
              and len(matches) == 1 and matches[0]["count"] == 1
              and all(Path(f["path"]).name == ".pry_history" for f in matches))
        keys = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("pry-history detects the API key assignment",
              len(keys) == 1 and keys[0]["count"] == 1)
        check("pry-history values are masked",
              DUMMIES["pry_history_uri_password"] not in result.stdout
              and DUMMIES["pry_history_api_key"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist.rename(home / ".pry_history.broken")
        broken = run_cli(home, "--only", "pry-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking pry-history path removes the expected pairs",
              (before - after) == {(".pry_history", "database_connection_url"),
                                   (".pry_history", "generic_assignment")})
        check("breaking pry-history path makes --only pry-history empty",
              broken.returncode == 0 and not after)


def test_yacas_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        hist = home / ".yacas_history"
        hist.write_text(
            'dsn := "postgres://tracefixture:'
            + DUMMIES["yacas_history_uri_password"]
            + '@db.example.invalid:5432/app";\n'
            'api_key = "'
            + DUMMIES["yacas_history_api_key"]
            + '";\n'
            "2 + 2;\n",
            encoding="utf-8",
        )
        result = run_cli(home, "--only", "yacas-history", "--json")
        if result.returncode not in (0, 1):
            check("--only yacas-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "database_connection_url"]
        check("yacas-history detects the connection-string password", result.returncode == 1
              and len(matches) == 1 and matches[0]["count"] == 1
              and all(Path(f["path"]).name == ".yacas_history" for f in matches))
        keys = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("yacas-history detects the API key assignment",
              len(keys) == 1 and keys[0]["count"] == 1)
        check("yacas-history values are masked",
              DUMMIES["yacas_history_uri_password"] not in result.stdout
              and DUMMIES["yacas_history_api_key"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist.rename(home / ".yacas_history.broken")
        broken = run_cli(home, "--only", "yacas-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking yacas-history path removes the expected pairs",
              (before - after) == {(".yacas_history", "database_connection_url"),
                                   (".yacas_history", "generic_assignment")})
        check("breaking yacas-history path makes --only yacas-history empty",
              broken.returncode == 0 and not after)


def test_qalc_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        hist_dir = home / ".local" / "state" / "qalculate"
        hist_dir.mkdir(parents=True)
        hist = hist_dir / "qalc.history"
        hist.write_text(
            'dsn = "postgres://tracefixture:'
            + DUMMIES["qalc_history_uri_password"]
            + '@db.example.invalid:5432/app"\n'
            'api_key = "'
            + DUMMIES["qalc_history_api_key"]
            + '"\n'
            "2 + 2\n",
            encoding="utf-8",
        )
        result = run_cli(home, "--only", "qalc-history", "--json")
        if result.returncode not in (0, 1):
            check("--only qalc-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "database_connection_url"]
        check("qalc-history detects the connection-string password", result.returncode == 1
              and len(matches) == 1 and matches[0]["count"] == 1
              and all(Path(f["path"]).name == "qalc.history" for f in matches))
        keys = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("qalc-history detects the API key assignment",
              len(keys) == 1 and keys[0]["count"] == 1)
        check("qalc-history values are masked",
              DUMMIES["qalc_history_uri_password"] not in result.stdout
              and DUMMIES["qalc_history_api_key"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist.rename(hist_dir / "qalc.history.broken")
        broken = run_cli(home, "--only", "qalc-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking qalc-history path removes the expected pairs",
              (before - after) == {("qalc.history", "database_connection_url"),
                                   ("qalc.history", "generic_assignment")})
        check("breaking qalc-history path makes --only qalc-history empty",
              broken.returncode == 0 and not after)


def test_csi_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        hist = home / ".csi_history"
        hist.write_text(
            'dsn = "postgres://tracefixture:'
            + DUMMIES["csi_history_uri_password"]
            + '@db.example.invalid:5432/app"\n'
            'api_key = "'
            + DUMMIES["csi_history_api_key"]
            + '"\n'
            "(+ 1 2)\n",
            encoding="utf-8",
        )
        result = run_cli(home, "--only", "csi-history", "--json")
        if result.returncode not in (0, 1):
            check("--only csi-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "database_connection_url"]
        check("csi-history detects the connection-string password", result.returncode == 1
              and len(matches) == 1 and matches[0]["count"] == 1
              and all(Path(f["path"]).name == ".csi_history" for f in matches))
        keys = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("csi-history detects the API key assignment",
              len(keys) == 1 and keys[0]["count"] == 1)
        check("csi-history values are masked",
              DUMMIES["csi_history_uri_password"] not in result.stdout
              and DUMMIES["csi_history_api_key"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist.rename(home / ".csi_history.broken")
        broken = run_cli(home, "--only", "csi-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking csi-history path removes the expected pairs",
              (before - after) == {(".csi_history", "database_connection_url"),
                                   (".csi_history", "generic_assignment")})
        check("breaking csi-history path makes --only csi-history empty",
              broken.returncode == 0 and not after)


def test_gosh_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        hist = home / ".gosh_history"
        hist.write_text(
            'dsn = "postgres://tracefixture:'
            + DUMMIES["gosh_history_uri_password"]
            + '@db.example.invalid:5432/app"\n'
            'api_key = "'
            + DUMMIES["gosh_history_api_key"]
            + '"\n'
            "(+ 1 2)\n",
            encoding="utf-8",
        )
        result = run_cli(home, "--only", "gosh-history", "--json")
        if result.returncode not in (0, 1):
            check("--only gosh-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "database_connection_url"]
        check("gosh-history detects the connection-string password", result.returncode == 1
              and len(matches) == 1 and matches[0]["count"] == 1
              and all(Path(f["path"]).name == ".gosh_history" for f in matches))
        keys = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("gosh-history detects the API key assignment",
              len(keys) == 1 and keys[0]["count"] == 1)
        check("gosh-history values are masked",
              DUMMIES["gosh_history_uri_password"] not in result.stdout
              and DUMMIES["gosh_history_api_key"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist.rename(home / ".gosh_history.broken")
        broken = run_cli(home, "--only", "gosh-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking gosh-history path removes the expected pairs",
              (before - after) == {(".gosh_history", "database_connection_url"),
                                   (".gosh_history", "generic_assignment")})
        check("breaking gosh-history path makes --only gosh-history empty",
              broken.returncode == 0 and not after)


def test_hy_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        hist = home / ".hy-history"
        hist.write_text(
            'dsn = "postgres://tracefixture:'
            + DUMMIES["hy_history_uri_password"]
            + '@db.example.invalid:5432/app"\n'
            'api_key = "'
            + DUMMIES["hy_history_api_key"]
            + '"\n'
            "(+ 1 2)\n",
            encoding="utf-8",
        )
        result = run_cli(home, "--only", "hy-history", "--json")
        if result.returncode not in (0, 1):
            check("--only hy-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "database_connection_url"]
        check("hy-history detects the connection-string password", result.returncode == 1
              and len(matches) == 1 and matches[0]["count"] == 1
              and all(Path(f["path"]).name == ".hy-history" for f in matches))
        keys = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("hy-history detects the API key assignment",
              len(keys) == 1 and keys[0]["count"] == 1)
        check("hy-history values are masked",
              DUMMIES["hy_history_uri_password"] not in result.stdout
              and DUMMIES["hy_history_api_key"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist.rename(home / ".hy-history.broken")
        broken = run_cli(home, "--only", "hy-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking hy-history path removes the expected pairs",
              (before - after) == {(".hy-history", "database_connection_url"),
                                   (".hy-history", "generic_assignment")})
        check("breaking hy-history path makes --only hy-history empty",
              broken.returncode == 0 and not after)


def test_macaulay2_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        histdir = home / ".Macaulay2"
        histdir.mkdir(parents=True)
        hist = histdir / "history.m2"
        hist.write_text(
            'dsn = "postgres://tracefixture:'
            + DUMMIES["macaulay2_history_uri_password"]
            + '@db.example.invalid:5432/app"\n'
            'api_key = "'
            + DUMMIES["macaulay2_history_api_key"]
            + '"\n'
            "R = QQ[x,y]\n",
            encoding="utf-8",
        )
        result = run_cli(home, "--only", "macaulay2-history", "--json")
        if result.returncode not in (0, 1):
            check("--only macaulay2-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "database_connection_url"]
        check("macaulay2-history detects the connection-string password", result.returncode == 1
              and len(matches) == 1 and matches[0]["count"] == 1
              and all(Path(f["path"]).name == "history.m2" for f in matches))
        keys = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("macaulay2-history detects the API key assignment",
              len(keys) == 1 and keys[0]["count"] == 1)
        check("macaulay2-history values are masked",
              DUMMIES["macaulay2_history_uri_password"] not in result.stdout
              and DUMMIES["macaulay2_history_api_key"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist.rename(histdir / "history.m2.broken")
        broken = run_cli(home, "--only", "macaulay2-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking macaulay2-history path removes the expected pairs",
              (before - after) == {("history.m2", "database_connection_url"),
                                   ("history.m2", "generic_assignment")})
        check("breaking macaulay2-history path makes --only macaulay2-history empty",
              broken.returncode == 0 and not after)


def test_ksql_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        hist = home / ".ksql-history"
        hist.write_text(
            'connection_url = "postgres://tracefixture:'
            + DUMMIES["ksql_history_uri_password"]
            + '@db.example.invalid:5432/app"\n'
            'api_key = "'
            + DUMMIES["ksql_history_api_key"]
            + '"\n'
            "SELECT * FROM s EMIT CHANGES;\n",
            encoding="utf-8",
        )
        result = run_cli(home, "--only", "ksql-history", "--json")
        if result.returncode not in (0, 1):
            check("--only ksql-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "database_connection_url"]
        check("ksql-history detects the connection-string password", result.returncode == 1
              and len(matches) == 1 and matches[0]["count"] == 1
              and all(Path(f["path"]).name == ".ksql-history" for f in matches))
        keys = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("ksql-history detects the API key assignment",
              len(keys) == 1 and keys[0]["count"] == 1)
        check("ksql-history values are masked",
              DUMMIES["ksql_history_uri_password"] not in result.stdout
              and DUMMIES["ksql_history_api_key"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist.rename(home / ".ksql-history.broken")
        broken = run_cli(home, "--only", "ksql-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking ksql-history path removes the expected pairs",
              (before - after) == {(".ksql-history", "database_connection_url"),
                                   (".ksql-history", "generic_assignment")})
        check("breaking ksql-history path makes --only ksql-history empty",
              broken.returncode == 0 and not after)


def test_pig_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        hist = home / ".pig_history"
        hist.write_text(
            'dsn = "postgres://tracefixture:'
            + DUMMIES["pig_history_uri_password"]
            + '@db.example.invalid:5432/app"\n'
            'api_key = "'
            + DUMMIES["pig_history_api_key"]
            + '"\n'
            "customers = LOAD 'customers.txt' USING PigStorage(',');\n",
            encoding="utf-8",
        )
        result = run_cli(home, "--only", "pig-history", "--json")
        if result.returncode not in (0, 1):
            check("--only pig-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "database_connection_url"]
        check("pig-history detects the connection-string password", result.returncode == 1
              and len(matches) == 1 and matches[0]["count"] == 1
              and all(Path(f["path"]).name == ".pig_history" for f in matches))
        keys = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("pig-history detects the API key assignment",
              len(keys) == 1 and keys[0]["count"] == 1)
        check("pig-history values are masked",
              DUMMIES["pig_history_uri_password"] not in result.stdout
              and DUMMIES["pig_history_api_key"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist.rename(home / ".pig_history.broken")
        broken = run_cli(home, "--only", "pig-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking pig-history path removes the expected pairs",
              (before - after) == {(".pig_history", "database_connection_url"),
                                   (".pig_history", "generic_assignment")})
        check("breaking pig-history path makes --only pig-history empty",
              broken.returncode == 0 and not after)


def test_singular_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        hist = home / ".singularhistory"
        hist.write_text(
            'dsn = "postgres://tracefixture:'
            + DUMMIES["singular_history_uri_password"]
            + '@db.example.invalid:5432/app"\n'
            'api_key = "'
            + DUMMIES["singular_history_api_key"]
            + '"\n'
            "ring r = 0, (x,y), dp;\n",
            encoding="utf-8",
        )
        result = run_cli(home, "--only", "singular-history", "--json")
        if result.returncode not in (0, 1):
            check("--only singular-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "database_connection_url"]
        check("singular-history detects the connection-string password", result.returncode == 1
              and len(matches) == 1 and matches[0]["count"] == 1
              and all(Path(f["path"]).name == ".singularhistory" for f in matches))
        keys = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("singular-history detects the API key assignment",
              len(keys) == 1 and keys[0]["count"] == 1)
        check("singular-history values are masked",
              DUMMIES["singular_history_uri_password"] not in result.stdout
              and DUMMIES["singular_history_api_key"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist.rename(home / ".singularhistory.broken")
        broken = run_cli(home, "--only", "singular-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking singular-history path removes the expected pairs",
              (before - after) == {(".singularhistory", "database_connection_url"),
                                   (".singularhistory", "generic_assignment")})
        check("breaking singular-history path makes --only singular-history empty",
              broken.returncode == 0 and not after)


def test_numbat_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        hist_dir = home / ".local" / "share" / "numbat"
        hist_dir.mkdir(parents=True)
        hist = hist_dir / "history"
        hist.write_text(
            'let dsn = "postgres://tracefixture:'
            + DUMMIES["numbat_history_uri_password"]
            + '@db.example.invalid:5432/app"\n'
            'let api_key = "'
            + DUMMIES["numbat_history_api_key"]
            + '"\n'
            "2 meter -> centimeter\n",
            encoding="utf-8",
        )
        result = run_cli(home, "--only", "numbat-history", "--json")
        if result.returncode not in (0, 1):
            check("--only numbat-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "database_connection_url"]
        check("numbat-history detects the connection-string password", result.returncode == 1
              and len(matches) == 1 and matches[0]["count"] == 1
              and all(Path(f["path"]).name == "history" for f in matches))
        keys = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("numbat-history detects the API key assignment",
              len(keys) == 1 and keys[0]["count"] == 1)
        check("numbat-history values are masked",
              DUMMIES["numbat_history_uri_password"] not in result.stdout
              and DUMMIES["numbat_history_api_key"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist.rename(hist_dir / "history.broken")
        broken = run_cli(home, "--only", "numbat-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking numbat-history path removes the expected pairs",
              (before - after) == {("history", "database_connection_url"),
                                   ("history", "generic_assignment")})
        check("breaking numbat-history path makes --only numbat-history empty",
              broken.returncode == 0 and not after)


def test_idris_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        hist_dir = home / ".idris" / "repl"
        hist_dir.mkdir(parents=True)
        hist = hist_dir / "history"
        hist.write_text(
            'dsn = "postgres://tracefixture:'
            + DUMMIES["idris_history_uri_password"]
            + '@db.example.invalid:5432/app"\n'
            'api_key = "'
            + DUMMIES["idris_history_api_key"]
            + '"\n'
            ":t plus\n",
            encoding="utf-8",
        )
        result = run_cli(home, "--only", "idris-history", "--json")
        if result.returncode not in (0, 1):
            check("--only idris-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "database_connection_url"]
        check("idris-history detects the connection-string password", result.returncode == 1
              and len(matches) == 1 and matches[0]["count"] == 1
              and all(Path(f["path"]).name == "history" for f in matches))
        keys = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("idris-history detects the API key assignment",
              len(keys) == 1 and keys[0]["count"] == 1)
        check("idris-history values are masked",
              DUMMIES["idris_history_uri_password"] not in result.stdout
              and DUMMIES["idris_history_api_key"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist.rename(hist_dir / "history.broken")
        broken = run_cli(home, "--only", "idris-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking idris-history path removes the expected pairs",
              (before - after) == {("history", "database_connection_url"),
                                   ("history", "generic_assignment")})
        check("breaking idris-history path makes --only idris-history empty",
              broken.returncode == 0 and not after)


def test_gore_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        hist_dir = home / ".gore"
        hist_dir.mkdir(parents=True)
        hist = hist_dir / "history"
        hist.write_text(
            'dsn := "postgres://tracefixture:'
            + DUMMIES["gore_history_uri_password"]
            + '@db.example.invalid:5432/app"\n'
            'api_key = "'
            + DUMMIES["gore_history_api_key"]
            + '"\n'
            'fmt.Println("hello")\n',
            encoding="utf-8",
        )
        result = run_cli(home, "--only", "gore-history", "--json")
        if result.returncode not in (0, 1):
            check("--only gore-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "database_connection_url"]
        check("gore-history detects the connection-string password", result.returncode == 1
              and len(matches) == 1 and matches[0]["count"] == 1
              and all(Path(f["path"]).name == "history" for f in matches))
        keys = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("gore-history detects the API key assignment",
              len(keys) == 1 and keys[0]["count"] == 1)
        check("gore-history values are masked",
              DUMMIES["gore_history_uri_password"] not in result.stdout
              and DUMMIES["gore_history_api_key"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist.rename(hist_dir / "history.broken")
        broken = run_cli(home, "--only", "gore-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking gore-history path removes the expected pairs",
              (before - after) == {("history", "database_connection_url"),
                                   ("history", "generic_assignment")})
        check("breaking gore-history path makes --only gore-history empty",
              broken.returncode == 0 and not after)


def test_gambit_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        hist = home / ".gambit_history"
        hist.write_text(
            'dsn = "postgres://tracefixture:'
            + DUMMIES["gambit_history_uri_password"]
            + '@db.example.invalid:5432/app"\n'
            'api_key = "'
            + DUMMIES["gambit_history_api_key"]
            + '"\n'
            '(+ 1 2)\n',
            encoding="utf-8",
        )
        result = run_cli(home, "--only", "gambit-history", "--json")
        if result.returncode not in (0, 1):
            check("--only gambit-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "database_connection_url"]
        check("gambit-history detects the connection-string password", result.returncode == 1
              and len(matches) == 1 and matches[0]["count"] == 1
              and all(Path(f["path"]).name == ".gambit_history" for f in matches))
        keys = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("gambit-history detects the API key assignment",
              len(keys) == 1 and keys[0]["count"] == 1)
        check("gambit-history values are masked",
              DUMMIES["gambit_history_uri_password"] not in result.stdout
              and DUMMIES["gambit_history_api_key"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist.rename(home / ".gambit_history.broken")
        broken = run_cli(home, "--only", "gambit-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking gambit-history path removes the expected pairs",
              (before - after) == {(".gambit_history", "database_connection_url"),
                                   (".gambit_history", "generic_assignment")})
        check("breaking gambit-history path makes --only gambit-history empty",
              broken.returncode == 0 and not after)


def test_hilbish_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        unixdir = home / ".local" / "share" / "hilbish"
        unixdir.mkdir(parents=True)
        unixhist = unixdir / ".hilbish-history"
        windir = home / "AppData" / "Roaming" / "hilbish"
        windir.mkdir(parents=True)
        winhist = windir / ".hilbish-history"
        body = (
            'export DSN="postgres://tracefixture:'
            + DUMMIES["hilbish_history_uri_password"]
            + '@db.example.invalid:5432/app"\n'
            'export API_KEY="'
            + DUMMIES["hilbish_history_api_key"]
            + '"\n'
            'ls -la\n'
        )
        unixhist.write_text(body, encoding="utf-8")
        winhist.write_text(body, encoding="utf-8")
        result = run_cli(home, "--only", "hilbish-history", "--json")
        if result.returncode not in (0, 1):
            check("--only hilbish-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "database_connection_url"]
        check("hilbish-history detects the connection-string password in both locations",
              result.returncode == 1 and len(matches) == 2
              and all(m["count"] == 1 for m in matches)
              and all(Path(f["path"]).name == ".hilbish-history" for f in matches))
        keys = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("hilbish-history detects the API key assignment in both locations",
              len(keys) == 2 and all(k["count"] == 1 for k in keys))
        check("hilbish-history values are masked",
              DUMMIES["hilbish_history_uri_password"] not in result.stdout
              and DUMMIES["hilbish_history_api_key"] not in result.stdout)
        before = {(f["path"], f["pattern"]) for f in findings}
        unixhist.rename(unixdir / ".hilbish-history.broken")
        partial = run_cli(home, "--only", "hilbish-history", "--json")
        after_partial = {(f["path"], f["pattern"]) for f in json.loads(partial.stdout)["findings"]}
        check("breaking the unix hilbish-history path removes only its pairs",
              (before - after_partial) == {(str(unixhist), "database_connection_url"),
                                           (str(unixhist), "generic_assignment")})
        winhist.rename(windir / ".hilbish-history.broken")
        broken = run_cli(home, "--only", "hilbish-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking both hilbish-history paths makes --only hilbish-history empty",
              broken.returncode == 0 and not after)


def test_osh_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        dirs = [
            home / ".local" / "share" / "oils",
            home / ".config" / "oils",
            home / ".config" / "oil",
        ]
        body = (
            'export DSN="postgres://tracefixture:'
            + DUMMIES["osh_history_uri_password"]
            + '@db.example.invalid:5432/app"\n'
            'export API_KEY="'
            + DUMMIES["osh_history_api_key"]
            + '"\n'
            'ls -la\n'
        )
        hists = []
        for d in dirs:
            d.mkdir(parents=True)
            h = d / "osh_history"
            h.write_text(body, encoding="utf-8")
            hists.append(h)
        result = run_cli(home, "--only", "osh-history", "--json")
        if result.returncode not in (0, 1):
            check("--only osh-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "database_connection_url"]
        check("osh-history detects the connection-string password in all locations",
              result.returncode == 1 and len(matches) == 3
              and all(m["count"] == 1 for m in matches)
              and all(Path(f["path"]).name == "osh_history" for f in matches))
        keys = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("osh-history detects the API key assignment in all locations",
              len(keys) == 3 and all(k["count"] == 1 for k in keys))
        check("osh-history values are masked",
              DUMMIES["osh_history_uri_password"] not in result.stdout
              and DUMMIES["osh_history_api_key"] not in result.stdout)
        before = {(f["path"], f["pattern"]) for f in findings}
        hists[0].rename(dirs[0] / "osh_history.broken")
        partial = run_cli(home, "--only", "osh-history", "--json")
        after_partial = {(f["path"], f["pattern"]) for f in json.loads(partial.stdout)["findings"]}
        check("breaking the first osh-history path removes only its pairs",
              (before - after_partial) == {(str(hists[0]), "database_connection_url"),
                                           (str(hists[0]), "generic_assignment")})
        for h, d in zip(hists[1:], dirs[1:]):
            h.rename(d / "osh_history.broken")
        broken = run_cli(home, "--only", "osh-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking all osh-history paths makes --only osh-history empty",
              broken.returncode == 0 and not after)


def test_ion_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        d = home / ".local" / "share" / "ion"
        d.mkdir(parents=True)
        hist = d / "history"
        hist.write_text(
            'export DSN="postgres://tracefixture:'
            + DUMMIES["ion_history_uri_password"]
            + '@db.example.invalid:5432/app"\n'
            'export API_KEY="'
            + DUMMIES["ion_history_api_key"]
            + '"\n'
            'ls -la\n',
            encoding="utf-8",
        )
        result = run_cli(home, "--only", "ion-history", "--json")
        if result.returncode not in (0, 1):
            check("--only ion-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "database_connection_url"]
        check("ion-history detects the connection-string password",
              result.returncode == 1 and len(matches) == 1
              and all(m["count"] == 1 for m in matches)
              and all(Path(f["path"]).name == "history" for f in matches))
        keys = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("ion-history detects the API key assignment",
              len(keys) == 1 and all(k["count"] == 1 for k in keys))
        check("ion-history values are masked",
              DUMMIES["ion_history_uri_password"] not in result.stdout
              and DUMMIES["ion_history_api_key"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist.rename(d / "history.broken")
        broken = run_cli(home, "--only", "ion-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking ion-history path removes the expected pairs",
              (before - after) == {("history", "database_connection_url"),
                                   ("history", "generic_assignment")})
        check("breaking ion-history path makes --only ion-history empty",
              broken.returncode == 0 and not after)


def test_basex_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        lines = (
            'declare variable $dsn := "postgres://tracefixture:'
            + DUMMIES["basex_history_uri_password"]
            + '@db.example.invalid:5432/app";\n'
            'api_key = "'
            + DUMMIES["basex_history_api_key"]
            + '"\n'
            'for $x in 1 to 10 return $x\n'
        )
        hist1 = home / ".basexhistory"
        hist1.write_text(lines, encoding="utf-8")
        d2 = home / "basex"
        d2.mkdir(parents=True)
        hist2 = d2 / ".basexhistory"
        hist2.write_text(lines, encoding="utf-8")
        result = run_cli(home, "--only", "basex-history", "--json")
        if result.returncode not in (0, 1):
            check("--only basex-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "database_connection_url"]
        check("basex-history detects the connection-string password",
              result.returncode == 1 and len(matches) == 2
              and all(m["count"] == 1 for m in matches)
              and all(Path(f["path"]).name == ".basexhistory" for f in matches))
        keys = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("basex-history detects the API key assignment",
              len(keys) == 2 and all(k["count"] == 1 for k in keys))
        check("basex-history values are masked",
              DUMMIES["basex_history_uri_password"] not in result.stdout
              and DUMMIES["basex_history_api_key"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist1.rename(home / ".basexhistory.broken")
        hist2.rename(d2 / ".basexhistory.broken")
        broken = run_cli(home, "--only", "basex-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking basex-history path removes the expected pairs",
              (before - after) == {(".basexhistory", "database_connection_url"),
                                   (".basexhistory", "generic_assignment")})
        check("breaking basex-history path makes --only basex-history empty",
              broken.returncode == 0 and not after)


def test_rakudo_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        lines = (
            'my $dsn = "postgres://tracefixture:'
            + DUMMIES["rakudo_history_uri_password"]
            + '@db.example.invalid:5432/app";\n'
            'api_key = "'
            + DUMMIES["rakudo_history_api_key"]
            + '"\n'
            'say 1 + 2\n'
        )
        d1 = home / ".raku"
        d1.mkdir(parents=True)
        hist1 = d1 / "rakudo-history"
        hist1.write_text(lines, encoding="utf-8")
        d2 = home / ".perl6"
        d2.mkdir(parents=True)
        hist2 = d2 / "rakudo-history"
        hist2.write_text(lines, encoding="utf-8")
        result = run_cli(home, "--only", "rakudo-history", "--json")
        if result.returncode not in (0, 1):
            check("--only rakudo-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "database_connection_url"]
        check("rakudo-history detects the connection-string password",
              result.returncode == 1 and len(matches) == 2
              and all(m["count"] == 1 for m in matches)
              and all(Path(f["path"]).name == "rakudo-history" for f in matches))
        keys = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("rakudo-history detects the API key assignment",
              len(keys) == 2 and all(k["count"] == 1 for k in keys))
        check("rakudo-history values are masked",
              DUMMIES["rakudo_history_uri_password"] not in result.stdout
              and DUMMIES["rakudo_history_api_key"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist1.rename(d1 / "rakudo-history.broken")
        hist2.rename(d2 / "rakudo-history.broken")
        broken = run_cli(home, "--only", "rakudo-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking rakudo-history path removes the expected pairs",
              (before - after) == {("rakudo-history", "database_connection_url"),
                                   ("rakudo-history", "generic_assignment")})
        check("breaking rakudo-history path makes --only rakudo-history empty",
              broken.returncode == 0 and not after)


def test_vcli_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        lines = (
            "SELECT 'postgres://tracefixture:"
            + DUMMIES["vcli_history_uri_password"]
            + "@db.example.invalid:5432/app';\n"
            'api_key = "'
            + DUMMIES["vcli_history_api_key"]
            + '"\n'
            "SELECT 1;\n"
        )
        hist1 = home / ".vcli-history"
        hist1.write_text(lines, encoding="utf-8")
        result = run_cli(home, "--only", "vcli-history", "--json")
        if result.returncode not in (0, 1):
            check("--only vcli-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "database_connection_url"]
        check("vcli-history detects the connection-string password",
              result.returncode == 1 and len(matches) == 1
              and all(m["count"] == 1 for m in matches)
              and all(Path(f["path"]).name == ".vcli-history" for f in matches))
        keys = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("vcli-history detects the API key assignment",
              len(keys) == 1 and all(k["count"] == 1 for k in keys))
        check("vcli-history values are masked",
              DUMMIES["vcli_history_uri_password"] not in result.stdout
              and DUMMIES["vcli_history_api_key"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist1.rename(home / ".vcli-history.broken")
        broken = run_cli(home, "--only", "vcli-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking vcli-history path removes the expected pairs",
              (before - after) == {(".vcli-history", "database_connection_url"),
                                   (".vcli-history", "generic_assignment")})
        check("breaking vcli-history path makes --only vcli-history empty",
              broken.returncode == 0 and not after)


def test_babashka_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        lines = (
            '(def dsn "postgres://tracefixture:'
            + DUMMIES["babashka_history_uri_password"]
            + '@db.example.invalid:5432/app")\n'
            'api_key = "'
            + DUMMIES["babashka_history_api_key"]
            + '"\n'
            "(+ 1 2)\n"
        )
        hist1 = home / ".bb_repl_history"
        hist1.write_text(lines, encoding="utf-8")
        result = run_cli(home, "--only", "babashka-history", "--json")
        if result.returncode not in (0, 1):
            check("--only babashka-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "database_connection_url"]
        check("babashka-history detects the connection-string password",
              result.returncode == 1 and len(matches) == 1
              and all(m["count"] == 1 for m in matches)
              and all(Path(f["path"]).name == ".bb_repl_history" for f in matches))
        keys = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("babashka-history detects the API key assignment",
              len(keys) == 1 and all(k["count"] == 1 for k in keys))
        check("babashka-history values are masked",
              DUMMIES["babashka_history_uri_password"] not in result.stdout
              and DUMMIES["babashka_history_api_key"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist1.rename(home / ".bb_repl_history.broken")
        broken = run_cli(home, "--only", "babashka-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking babashka-history path removes the expected pairs",
              (before - after) == {(".bb_repl_history", "database_connection_url"),
                                   (".bb_repl_history", "generic_assignment")})
        check("breaking babashka-history path makes --only babashka-history empty",
              broken.returncode == 0 and not after)


def test_lftp_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        lines = (
            "open ftp://tracefixture:"
            + DUMMIES["lftp_history_uri_password"]
            + "@ftp.example.invalid/pub\n"
            'api_key = "'
            + DUMMIES["lftp_history_api_key"]
            + '"\n'
            "ls\n"
        )
        hist1_dir = home / ".local" / "share" / "lftp"
        hist1_dir.mkdir(parents=True)
        hist1 = hist1_dir / "rl_history"
        hist1.write_text(lines, encoding="utf-8")
        hist2_dir = home / ".lftp"
        hist2_dir.mkdir(parents=True)
        hist2 = hist2_dir / "rl_history"
        hist2.write_text(
            "open ftp://tracefixture:"
            + DUMMIES["lftp_history_uri_password"]
            + "@ftp.example.invalid/pub\n",
            encoding="utf-8")
        result = run_cli(home, "--only", "lftp-history", "--json")
        if result.returncode not in (0, 1):
            check("--only lftp-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "lftp_password"]
        check("lftp-history detects the open-line password in both locations",
              result.returncode == 1 and len(matches) == 2
              and all(m["count"] == 1 for m in matches)
              and all(Path(f["path"]).name == "rl_history" for f in matches))
        keys = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("lftp-history detects the API key assignment",
              len(keys) == 1 and all(k["count"] == 1 for k in keys))
        check("lftp-history values are masked",
              DUMMIES["lftp_history_uri_password"] not in result.stdout
              and DUMMIES["lftp_history_api_key"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist1.rename(hist1_dir / "rl_history.broken")
        hist2.rename(hist2_dir / "rl_history.broken")
        broken = run_cli(home, "--only", "lftp-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking lftp-history paths removes the expected pairs",
              (before - after) == {("rl_history", "lftp_password"),
                                   ("rl_history", "generic_assignment")})
        check("breaking lftp-history paths makes --only lftp-history empty",
              broken.returncode == 0 and not after)


def test_sqsh_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        lines = (
            "SELECT 'postgres://tracefixture:"
            + DUMMIES["sqsh_history_uri_password"]
            + "@db.example.invalid:5432/app';\n"
            'api_key = "'
            + DUMMIES["sqsh_history_api_key"]
            + '"\n'
            "SELECT 1\n"
        )
        hist1 = home / ".sqsh_history"
        hist1.write_text(lines, encoding="utf-8")
        result = run_cli(home, "--only", "sqsh-history", "--json")
        if result.returncode not in (0, 1):
            check("--only sqsh-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "database_connection_url"]
        check("sqsh-history detects the connection-string password",
              result.returncode == 1 and len(matches) == 1
              and all(m["count"] == 1 for m in matches)
              and all(Path(f["path"]).name == ".sqsh_history" for f in matches))
        keys = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("sqsh-history detects the API key assignment",
              len(keys) == 1 and all(k["count"] == 1 for k in keys))
        check("sqsh-history values are masked",
              DUMMIES["sqsh_history_uri_password"] not in result.stdout
              and DUMMIES["sqsh_history_api_key"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist1.rename(home / ".sqsh_history.broken")
        broken = run_cli(home, "--only", "sqsh-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking sqsh-history path removes the expected pairs",
              (before - after) == {(".sqsh_history", "database_connection_url"),
                                   (".sqsh_history", "generic_assignment")})
        check("breaking sqsh-history path makes --only sqsh-history empty",
              broken.returncode == 0 and not after)


def test_aws_shell_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        lines = (
            'ec2 run-instances --user-data "postgres://tracefixture:'
            + DUMMIES["aws_shell_history_uri_password"]
            + '@db.example.invalid:5432/app"\n'
            'api_key = "'
            + DUMMIES["aws_shell_history_api_key"]
            + '"\n'
            "ec2 describe-instances\n"
        )
        d1 = home / ".aws" / "shell"
        d1.mkdir(parents=True)
        hist1 = d1 / "history"
        hist1.write_text(lines, encoding="utf-8")
        result = run_cli(home, "--only", "aws-shell-history", "--json")
        if result.returncode not in (0, 1):
            check("--only aws-shell-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "database_connection_url"]
        check("aws-shell-history detects the connection-string password",
              result.returncode == 1 and len(matches) == 1
              and all(m["count"] == 1 for m in matches)
              and all(Path(f["path"]).name == "history" for f in matches))
        keys = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("aws-shell-history detects the API key assignment",
              len(keys) == 1 and all(k["count"] == 1 for k in keys))
        check("aws-shell-history values are masked",
              DUMMIES["aws_shell_history_uri_password"] not in result.stdout
              and DUMMIES["aws_shell_history_api_key"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist1.rename(d1 / "history.broken")
        broken = run_cli(home, "--only", "aws-shell-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking aws-shell-history path removes the expected pairs",
              (before - after) == {("history", "database_connection_url"),
                                   ("history", "generic_assignment")})
        check("breaking aws-shell-history path makes --only aws-shell-history empty",
              broken.returncode == 0 and not after)


def test_osquery_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        lines = (
            'SELECT * FROM processes WHERE name = "postgres://tracefixture:'
            + DUMMIES["osquery_history_uri_password"]
            + '@db.example.invalid:5432/app"\n'
            'api_key = "'
            + DUMMIES["osquery_history_api_key"]
            + '"\n'
            "SELECT pid, name FROM processes;\n"
        )
        d1 = home / ".osquery"
        d1.mkdir(parents=True)
        hist1 = d1 / ".history"
        hist1.write_text(lines, encoding="utf-8")
        result = run_cli(home, "--only", "osquery-history", "--json")
        if result.returncode not in (0, 1):
            check("--only osquery-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "database_connection_url"]
        check("osquery-history detects the connection-string password",
              result.returncode == 1 and len(matches) == 1
              and all(m["count"] == 1 for m in matches)
              and all(Path(f["path"]).name == ".history" for f in matches))
        keys = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("osquery-history detects the API key assignment",
              len(keys) == 1 and all(k["count"] == 1 for k in keys))
        check("osquery-history values are masked",
              DUMMIES["osquery_history_uri_password"] not in result.stdout
              and DUMMIES["osquery_history_api_key"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist1.rename(d1 / ".history.broken")
        broken = run_cli(home, "--only", "osquery-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking osquery-history path removes the expected pairs",
              (before - after) == {(".history", "database_connection_url"),
                                   (".history", "generic_assignment")})
        check("breaking osquery-history path makes --only osquery-history empty",
              broken.returncode == 0 and not after)


def test_bendsql_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        lines = (
            "SELECT 'postgres://tracefixture:"
            + DUMMIES["bendsql_history_uri_password"]
            + "@db.example.invalid:5432/app';\n"
            'api_key = "'
            + DUMMIES["bendsql_history_api_key"]
            + '"\n'
            "SELECT number FROM numbers(3);\n"
        )
        hist1 = home / ".bendsql_history"
        hist1.write_text(lines, encoding="utf-8")
        result = run_cli(home, "--only", "bendsql-history", "--json")
        if result.returncode not in (0, 1):
            check("--only bendsql-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "database_connection_url"]
        check("bendsql-history detects the connection-string password",
              result.returncode == 1 and len(matches) == 1
              and all(m["count"] == 1 for m in matches)
              and all(Path(f["path"]).name == ".bendsql_history" for f in matches))
        keys = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("bendsql-history detects the API key assignment",
              len(keys) == 1 and all(k["count"] == 1 for k in keys))
        check("bendsql-history values are masked",
              DUMMIES["bendsql_history_uri_password"] not in result.stdout
              and DUMMIES["bendsql_history_api_key"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist1.rename(home / ".bendsql_history.broken")
        broken = run_cli(home, "--only", "bendsql-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking bendsql-history path removes the expected pairs",
              (before - after) == {(".bendsql_history", "database_connection_url"),
                                   (".bendsql_history", "generic_assignment")})
        check("breaking bendsql-history path makes --only bendsql-history empty",
              broken.returncode == 0 and not after)


def test_nebula_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        lines = (
            "RETURN 'postgres://tracefixture:"
            + DUMMIES["nebula_history_uri_password"]
            + "@db.example.invalid:5432/app';\n"
            'api_key = "'
            + DUMMIES["nebula_history_api_key"]
            + '"\n'
            "SHOW HOSTS;\n"
        )
        hist1 = home / ".nebula_history"
        hist1.write_text(lines, encoding="utf-8")
        result = run_cli(home, "--only", "nebula-history", "--json")
        if result.returncode not in (0, 1):
            check("--only nebula-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "database_connection_url"]
        check("nebula-history detects the connection-string password",
              result.returncode == 1 and len(matches) == 1
              and all(m["count"] == 1 for m in matches)
              and all(Path(f["path"]).name == ".nebula_history" for f in matches))
        keys = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("nebula-history detects the API key assignment",
              len(keys) == 1 and all(k["count"] == 1 for k in keys))
        check("nebula-history values are masked",
              DUMMIES["nebula_history_uri_password"] not in result.stdout
              and DUMMIES["nebula_history_api_key"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist1.rename(home / ".nebula_history.broken")
        broken = run_cli(home, "--only", "nebula-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking nebula-history path removes the expected pairs",
              (before - after) == {(".nebula_history", "database_connection_url"),
                                   (".nebula_history", "generic_assignment")})
        check("breaking nebula-history path makes --only nebula-history empty",
              broken.returncode == 0 and not after)


def test_edgedb_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        lines = (
            "SELECT 'postgres://tracefixture:"
            + DUMMIES["edgedb_history_uri_password"]
            + "@db.example.invalid:5432/app';\n"
            'api_key = "'
            + DUMMIES["edgedb_history_api_key"]
            + '"\n'
            "SELECT 1;\n"
        )
        hist_dir = home / ".local" / "share" / "edgedb"
        hist_dir.mkdir(parents=True)
        hist1 = hist_dir / "edgeql.history"
        hist1.write_text(lines, encoding="utf-8")
        result = run_cli(home, "--only", "edgedb-history", "--json")
        if result.returncode not in (0, 1):
            check("--only edgedb-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "database_connection_url"]
        check("edgedb-history detects the connection-string password",
              result.returncode == 1 and len(matches) == 1
              and all(m["count"] == 1 for m in matches)
              and all(Path(f["path"]).name == "edgeql.history" for f in matches))
        keys = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("edgedb-history detects the API key assignment",
              len(keys) == 1 and all(k["count"] == 1 for k in keys))
        check("edgedb-history values are masked",
              DUMMIES["edgedb_history_uri_password"] not in result.stdout
              and DUMMIES["edgedb_history_api_key"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist1.rename(hist_dir / "edgeql.history.broken")
        broken = run_cli(home, "--only", "edgedb-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking edgedb-history path removes the expected pairs",
              (before - after) == {("edgeql.history", "database_connection_url"),
                                   ("edgeql.history", "generic_assignment")})
        check("breaking edgedb-history path makes --only edgedb-history empty",
              broken.returncode == 0 and not after)


def test_dbsqlcli_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        lines = (
            "SELECT 'postgres://tracefixture:"
            + DUMMIES["dbsqlcli_history_uri_password"]
            + "@db.example.invalid:5432/app';\n"
            'api_key = "'
            + DUMMIES["dbsqlcli_history_api_key"]
            + '"\n'
            "SELECT 1;\n"
        )
        hist_dir = home / ".dbsqlcli"
        hist_dir.mkdir(parents=True)
        hist1 = hist_dir / "history"
        hist1.write_text(lines, encoding="utf-8")
        result = run_cli(home, "--only", "dbsqlcli-history", "--json")
        if result.returncode not in (0, 1):
            check("--only dbsqlcli-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "database_connection_url"]
        check("dbsqlcli-history detects the connection-string password",
              result.returncode == 1 and len(matches) == 1
              and all(m["count"] == 1 for m in matches)
              and all(Path(f["path"]).name == "history" for f in matches))
        keys = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("dbsqlcli-history detects the API key assignment",
              len(keys) == 1 and all(k["count"] == 1 for k in keys))
        check("dbsqlcli-history values are masked",
              DUMMIES["dbsqlcli_history_uri_password"] not in result.stdout
              and DUMMIES["dbsqlcli_history_api_key"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist1.rename(hist_dir / "history.broken")
        broken = run_cli(home, "--only", "dbsqlcli-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking dbsqlcli-history path removes the expected pairs",
              (before - after) == {("history", "database_connection_url"),
                                   ("history", "generic_assignment")})
        check("breaking dbsqlcli-history path makes --only dbsqlcli-history empty",
              broken.returncode == 0 and not after)


def test_yash_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        lines = (
            "psql postgres://tracefixture:"
            + DUMMIES["yash_history_uri_password"]
            + "@db.example.invalid:5432/app\n"
            'OPENAI_API_KEY="'
            + DUMMIES["yash_history_api_key"]
            + '"\n'
            "ls -la\n"
        )
        hist1 = home / ".yash_history"
        hist1.write_text(lines, encoding="utf-8")
        result = run_cli(home, "--only", "yash-history", "--json")
        if result.returncode not in (0, 1):
            check("--only yash-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "database_connection_url"]
        check("yash-history detects the connection-string password",
              result.returncode == 1 and len(matches) == 1
              and all(m["count"] == 1 for m in matches)
              and all(Path(f["path"]).name == ".yash_history" for f in matches))
        keys = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("yash-history detects the API key assignment",
              len(keys) == 1 and all(k["count"] == 1 for k in keys))
        check("yash-history values are masked",
              DUMMIES["yash_history_uri_password"] not in result.stdout
              and DUMMIES["yash_history_api_key"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist1.rename(home / ".yash_history.broken")
        broken = run_cli(home, "--only", "yash-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking yash-history path removes the expected pairs",
              (before - after) == {(".yash_history", "database_connection_url"),
                                   (".yash_history", "generic_assignment")})
        check("breaking yash-history path makes --only yash-history empty",
              broken.returncode == 0 and not after)


def test_gfsh_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        lines = (
            "connect postgres://tracefixture:"
            + DUMMIES["gfsh_history_uri_password"]
            + "@db.example.invalid:5432/app\n"
            'api_key = "'
            + DUMMIES["gfsh_history_api_key"]
            + '"\n'
            "list members\n"
        )
        hist_dir = home / ".geode"
        hist_dir.mkdir(parents=True, exist_ok=True)
        hist1 = hist_dir / ".gfsh.history"
        hist1.write_text(lines, encoding="utf-8")
        result = run_cli(home, "--only", "gfsh-history", "--json")
        if result.returncode not in (0, 1):
            check("--only gfsh-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "database_connection_url"]
        check("gfsh-history detects the connection-string password",
              result.returncode == 1 and len(matches) == 1
              and all(m["count"] == 1 for m in matches)
              and all(Path(f["path"]).name == ".gfsh.history" for f in matches))
        keys = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("gfsh-history detects the API key assignment",
              len(keys) == 1 and all(k["count"] == 1 for k in keys))
        check("gfsh-history values are masked",
              DUMMIES["gfsh_history_uri_password"] not in result.stdout
              and DUMMIES["gfsh_history_api_key"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist1.rename(hist_dir / ".gfsh.history.broken")
        broken = run_cli(home, "--only", "gfsh-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking gfsh-history path removes the expected pairs",
              (before - after) == {(".gfsh.history", "database_connection_url"),
                                   (".gfsh.history", "generic_assignment")})
        check("breaking gfsh-history path makes --only gfsh-history empty",
              broken.returncode == 0 and not after)


def test_fauna_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        lines = (
            "connect postgres://tracefixture:"
            + DUMMIES["fauna_history_uri_password"]
            + "@db.example.invalid:5432/app\n"
            'api_key = "'
            + DUMMIES["fauna_history_api_key"]
            + '"\n'
            "Database.all()\n"
        )
        hist_dir = home / ".fauna"
        hist_dir.mkdir(parents=True, exist_ok=True)
        hist1 = hist_dir / "history"
        hist1.write_text(lines, encoding="utf-8")
        result = run_cli(home, "--only", "fauna-history", "--json")
        if result.returncode not in (0, 1):
            check("--only fauna-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "database_connection_url"]
        check("fauna-history detects the connection-string password",
              result.returncode == 1 and len(matches) == 1
              and all(m["count"] == 1 for m in matches)
              and all(Path(f["path"]).name == "history" for f in matches))
        keys = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("fauna-history detects the API key assignment",
              len(keys) == 1 and all(k["count"] == 1 for k in keys))
        check("fauna-history values are masked",
              DUMMIES["fauna_history_uri_password"] not in result.stdout
              and DUMMIES["fauna_history_api_key"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist1.rename(hist_dir / "history.broken")
        broken = run_cli(home, "--only", "fauna-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking fauna-history path removes the expected pairs",
              (before - after) == {("history", "database_connection_url"),
                                   ("history", "generic_assignment")})
        check("breaking fauna-history path makes --only fauna-history empty",
              broken.returncode == 0 and not after)


def test_typedb_admin_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        lines = (
            "connect postgres://tracefixture:"
            + DUMMIES["typedb_admin_history_uri_password"]
            + "@db.example.invalid:5432/app\n"
            'api_key = "'
            + DUMMIES["typedb_admin_history_api_key"]
            + '"\n'
            "server status\n"
        )
        hist1 = home / ".typedb_admin_history"
        hist1.write_text(lines, encoding="utf-8")
        result = run_cli(home, "--only", "typedb-admin-history", "--json")
        if result.returncode not in (0, 1):
            check("--only typedb-admin-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "database_connection_url"]
        check("typedb-admin-history detects the connection-string password",
              result.returncode == 1 and len(matches) == 1
              and all(m["count"] == 1 for m in matches)
              and all(Path(f["path"]).name == ".typedb_admin_history" for f in matches))
        keys = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("typedb-admin-history detects the API key assignment",
              len(keys) == 1 and all(k["count"] == 1 for k in keys))
        check("typedb-admin-history values are masked",
              DUMMIES["typedb_admin_history_uri_password"] not in result.stdout
              and DUMMIES["typedb_admin_history_api_key"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist1.rename(home / ".typedb_admin_history.broken")
        broken = run_cli(home, "--only", "typedb-admin-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking typedb-admin-history path removes the expected pairs",
              (before - after) == {(".typedb_admin_history", "database_connection_url"),
                                   (".typedb_admin_history", "generic_assignment")})
        check("breaking typedb-admin-history path makes --only typedb-admin-history empty",
              broken.returncode == 0 and not after)


def test_csvq_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        lines = (
            "SELECT 'postgres://tracefixture:"
            + DUMMIES["csvq_history_uri_password"]
            + "@db.example.invalid:5432/app';\n"
            'api_key = "'
            + DUMMIES["csvq_history_api_key"]
            + '"\n'
            "SELECT 1;\n"
        )
        hist1 = home / ".csvq_history"
        hist1.write_text(lines, encoding="utf-8")
        result = run_cli(home, "--only", "csvq-history", "--json")
        if result.returncode not in (0, 1):
            check("--only csvq-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "database_connection_url"]
        check("csvq-history detects the connection-string password",
              result.returncode == 1 and len(matches) == 1
              and all(m["count"] == 1 for m in matches)
              and all(Path(f["path"]).name == ".csvq_history" for f in matches))
        keys = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("csvq-history detects the API key assignment",
              len(keys) == 1 and all(k["count"] == 1 for k in keys))
        check("csvq-history values are masked",
              DUMMIES["csvq_history_uri_password"] not in result.stdout
              and DUMMIES["csvq_history_api_key"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist1.rename(home / ".csvq_history.broken")
        broken = run_cli(home, "--only", "csvq-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking csvq-history path removes the expected pairs",
              (before - after) == {(".csvq_history", "database_connection_url"),
                                   (".csvq_history", "generic_assignment")})
        check("breaking csvq-history path makes --only csvq-history empty",
              broken.returncode == 0 and not after)


def test_limbo_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        lines = (
            "SELECT 'postgres://tracefixture:"
            + DUMMIES["limbo_history_uri_password"]
            + "@db.example.invalid:5432/app';\n"
            'api_key = "'
            + DUMMIES["limbo_history_api_key"]
            + '"\n'
            "SELECT 1;\n"
        )
        hist1 = home / ".limbo_history"
        hist1.write_text(lines, encoding="utf-8")
        result = run_cli(home, "--only", "limbo-history", "--json")
        if result.returncode not in (0, 1):
            check("--only limbo-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "database_connection_url"]
        check("limbo-history detects the connection-string password",
              result.returncode == 1 and len(matches) == 1
              and all(m["count"] == 1 for m in matches)
              and all(Path(f["path"]).name == ".limbo_history" for f in matches))
        keys = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("limbo-history detects the API key assignment",
              len(keys) == 1 and all(k["count"] == 1 for k in keys))
        check("limbo-history values are masked",
              DUMMIES["limbo_history_uri_password"] not in result.stdout
              and DUMMIES["limbo_history_api_key"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist1.rename(home / ".limbo_history.broken")
        broken = run_cli(home, "--only", "limbo-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking limbo-history path removes the expected pairs",
              (before - after) == {(".limbo_history", "database_connection_url"),
                                   (".limbo_history", "generic_assignment")})
        check("breaking limbo-history path makes --only limbo-history empty",
              broken.returncode == 0 and not after)


def test_gdasql_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        lines = (
            "SELECT set_config('conn', 'postgres://tracefixture:"
            + DUMMIES["gdasql_history_uri_password"]
            + "@db.example.invalid:5432/app');\n"
            'api_key = "'
            + DUMMIES["gdasql_history_api_key"]
            + '"\n'
            "SELECT 1;\n"
        )
        cache_dir = home / ".cache" / "libgda"
        cache_dir.mkdir(parents=True)
        hist1 = cache_dir / "gdadsl_history"
        hist1.write_text(lines, encoding="utf-8")
        hist2 = home / ".gdasql_history"
        hist2.write_text(
            "SELECT set_config('conn', 'postgres://tracefixture:"
            + DUMMIES["gdasql_history_uri_password"]
            + "@db.example.invalid:5432/app');\n"
            "SELECT 1;\n", encoding="utf-8")
        result = run_cli(home, "--only", "gdasql-history", "--json")
        if result.returncode not in (0, 1):
            check("--only gdasql-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "database_connection_url"]
        check("gdasql-history detects the connection-string password in both files",
              result.returncode == 1 and len(matches) == 2
              and all(m["count"] == 1 for m in matches)
              and {Path(f["path"]).name for f in matches} == {"gdadsl_history", ".gdasql_history"})
        keys = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("gdasql-history detects the API key assignment",
              len(keys) == 1 and all(k["count"] == 1 for k in keys))
        check("gdasql-history values are masked",
              DUMMIES["gdasql_history_uri_password"] not in result.stdout
              and DUMMIES["gdasql_history_api_key"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist1.rename(cache_dir / "gdadsl_history.broken")
        hist2.rename(home / ".gdasql_history.broken")
        broken = run_cli(home, "--only", "gdasql-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking gdasql-history paths removes the expected pairs",
              (before - after) == {("gdadsl_history", "database_connection_url"),
                                   ("gdadsl_history", "generic_assignment"),
                                   (".gdasql_history", "database_connection_url")})
        check("breaking gdasql-history paths makes --only gdasql-history empty",
              broken.returncode == 0 and not after)


def test_fdbcli_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        lines = (
            "set app_config 'postgres://tracefixture:"
            + DUMMIES["fdbcli_history_uri_password"]
            + "@db.example.invalid:5432/app';\n"
            'api_key = "'
            + DUMMIES["fdbcli_history_api_key"]
            + '"\n'
            "status\n"
        )
        hist1 = home / ".fdbcli_history"
        hist1.write_text(lines, encoding="utf-8")
        result = run_cli(home, "--only", "fdbcli-history", "--json")
        if result.returncode not in (0, 1):
            check("--only fdbcli-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "database_connection_url"]
        check("fdbcli-history detects the connection-string password",
              result.returncode == 1 and len(matches) == 1
              and all(m["count"] == 1 for m in matches)
              and all(Path(f["path"]).name == ".fdbcli_history" for f in matches))
        keys = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("fdbcli-history detects the API key assignment",
              len(keys) == 1 and all(k["count"] == 1 for k in keys))
        check("fdbcli-history values are masked",
              DUMMIES["fdbcli_history_uri_password"] not in result.stdout
              and DUMMIES["fdbcli_history_api_key"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist1.rename(home / ".fdbcli_history.broken")
        broken = run_cli(home, "--only", "fdbcli-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking fdbcli-history path removes the expected pairs",
              (before - after) == {(".fdbcli_history", "database_connection_url"),
                                   (".fdbcli_history", "generic_assignment")})
        check("breaking fdbcli-history path makes --only fdbcli-history empty",
              broken.returncode == 0 and not after)


def test_rqlite_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        lines = (
            "SELECT 'postgres://tracefixture:"
            + DUMMIES["rqlite_history_uri_password"]
            + "@db.example.invalid:5432/app';\n"
            'api_key = "'
            + DUMMIES["rqlite_history_api_key"]
            + '"\n'
            "SELECT * FROM foo;\n"
        )
        hist1 = home / ".rqlite_history"
        hist1.write_text(lines, encoding="utf-8")
        result = run_cli(home, "--only", "rqlite-history", "--json")
        if result.returncode not in (0, 1):
            check("--only rqlite-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "database_connection_url"]
        check("rqlite-history detects the connection-string password",
              result.returncode == 1 and len(matches) == 1
              and all(m["count"] == 1 for m in matches)
              and all(Path(f["path"]).name == ".rqlite_history" for f in matches))
        keys = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("rqlite-history detects the API key assignment",
              len(keys) == 1 and all(k["count"] == 1 for k in keys))
        check("rqlite-history values are masked",
              DUMMIES["rqlite_history_uri_password"] not in result.stdout
              and DUMMIES["rqlite_history_api_key"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist1.rename(home / ".rqlite_history.broken")
        broken = run_cli(home, "--only", "rqlite-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking rqlite-history path removes the expected pairs",
              (before - after) == {(".rqlite_history", "database_connection_url"),
                                   (".rqlite_history", "generic_assignment")})
        check("breaking rqlite-history path makes --only rqlite-history empty",
              broken.returncode == 0 and not after)


def test_mgconsole_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        lines = (
            "RETURN 'postgres://tracefixture:"
            + DUMMIES["mgconsole_history_uri_password"]
            + "@db.example.invalid:5432/app';\n"
            'api_key = "'
            + DUMMIES["mgconsole_history_api_key"]
            + '"\n'
            "MATCH (n) RETURN n;\n"
        )
        mg_dir = home / ".memgraph"
        mg_dir.mkdir(parents=True, exist_ok=True)
        hist1 = mg_dir / "client_history"
        hist1.write_text(lines, encoding="utf-8")
        result = run_cli(home, "--only", "mgconsole-history", "--json")
        if result.returncode not in (0, 1):
            check("--only mgconsole-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "database_connection_url"]
        check("mgconsole-history detects the connection-string password",
              result.returncode == 1 and len(matches) == 1
              and all(m["count"] == 1 for m in matches)
              and all(Path(f["path"]).name == "client_history" for f in matches))
        keys = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("mgconsole-history detects the API key assignment",
              len(keys) == 1 and all(k["count"] == 1 for k in keys))
        check("mgconsole-history values are masked",
              DUMMIES["mgconsole_history_uri_password"] not in result.stdout
              and DUMMIES["mgconsole_history_api_key"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist1.rename(mg_dir / "client_history.broken")
        broken = run_cli(home, "--only", "mgconsole-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking mgconsole-history path removes the expected pairs",
              (before - after) == {("client_history", "database_connection_url"),
                                   ("client_history", "generic_assignment")})
        check("breaking mgconsole-history path makes --only mgconsole-history empty",
              broken.returncode == 0 and not after)


def test_orientdb_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        lines = (
            "SELECT 'postgres://tracefixture:"
            + DUMMIES["orientdb_history_uri_password"]
            + "@db.example.invalid:5432/app';\n"
            'api_key = "'
            + DUMMIES["orientdb_history_api_key"]
            + '"\n'
            "SELECT * FROM Person;\n"
        )
        hist1 = home / ".orientdb_history"
        hist1.write_text(lines, encoding="utf-8")
        result = run_cli(home, "--only", "orientdb-history", "--json")
        if result.returncode not in (0, 1):
            check("--only orientdb-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "database_connection_url"]
        check("orientdb-history detects the connection-string password",
              result.returncode == 1 and len(matches) == 1
              and all(m["count"] == 1 for m in matches)
              and all(Path(f["path"]).name == ".orientdb_history" for f in matches))
        keys = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("orientdb-history detects the API key assignment",
              len(keys) == 1 and all(k["count"] == 1 for k in keys))
        check("orientdb-history values are masked",
              DUMMIES["orientdb_history_uri_password"] not in result.stdout
              and DUMMIES["orientdb_history_api_key"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist1.rename(home / ".orientdb_history.broken")
        broken = run_cli(home, "--only", "orientdb-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking orientdb-history path removes the expected pairs",
              (before - after) == {(".orientdb_history", "database_connection_url"),
                                   (".orientdb_history", "generic_assignment")})
        check("breaking orientdb-history path makes --only orientdb-history empty",
              broken.returncode == 0 and not after)


def test_isql_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        lines = (
            "SELECT 'postgres://tracefixture:"
            + DUMMIES["isql_history_uri_password"]
            + "@db.example.invalid:5432/app';\n"
            'api_key = "'
            + DUMMIES["isql_history_api_key"]
            + '"\n'
            "SELECT * FROM users;\n"
        )
        hist1 = home / ".isql_history"
        hist1.write_text(lines, encoding="utf-8")
        result = run_cli(home, "--only", "isql-history", "--json")
        if result.returncode not in (0, 1):
            check("--only isql-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "database_connection_url"]
        check("isql-history detects the connection-string password",
              result.returncode == 1 and len(matches) == 1
              and all(m["count"] == 1 for m in matches)
              and all(Path(f["path"]).name == ".isql_history" for f in matches))
        keys = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("isql-history detects the API key assignment",
              len(keys) == 1 and all(k["count"] == 1 for k in keys))
        check("isql-history values are masked",
              DUMMIES["isql_history_uri_password"] not in result.stdout
              and DUMMIES["isql_history_api_key"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist1.rename(home / ".isql_history.broken")
        broken = run_cli(home, "--only", "isql-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking isql-history path removes the expected pairs",
              (before - after) == {(".isql_history", "database_connection_url"),
                                   (".isql_history", "generic_assignment")})
        check("breaking isql-history path makes --only isql-history empty",
              broken.returncode == 0 and not after)


def test_taos_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        lines = (
            "SELECT 'postgres://tracefixture:"
            + DUMMIES["taos_history_uri_password"]
            + "@db.example.invalid:5432/app';\n"
            'api_key = "'
            + DUMMIES["taos_history_api_key"]
            + '"\n'
            "SHOW DATABASES;\n"
        )
        hist1 = home / ".taos_history"
        hist1.write_text(lines, encoding="utf-8")
        result = run_cli(home, "--only", "taos-history", "--json")
        if result.returncode not in (0, 1):
            check("--only taos-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "database_connection_url"]
        check("taos-history detects the connection-string password",
              result.returncode == 1 and len(matches) == 1
              and all(m["count"] == 1 for m in matches)
              and all(Path(f["path"]).name == ".taos_history" for f in matches))
        keys = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("taos-history detects the API key assignment",
              len(keys) == 1 and all(k["count"] == 1 for k in keys))
        check("taos-history values are masked",
              DUMMIES["taos_history_uri_password"] not in result.stdout
              and DUMMIES["taos_history_api_key"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist1.rename(home / ".taos_history.broken")
        broken = run_cli(home, "--only", "taos-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking taos-history path removes the expected pairs",
              (before - after) == {(".taos_history", "database_connection_url"),
                                   (".taos_history", "generic_assignment")})
        check("breaking taos-history path makes --only taos-history empty",
              broken.returncode == 0 and not after)


def test_ladybug_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        lines = (
            "SELECT 'postgres://tracefixture:"
            + DUMMIES["ladybug_history_uri_password"]
            + "@db.example.invalid:5432/app';\n"
            'api_key = "'
            + DUMMIES["ladybug_history_api_key"]
            + '"\n'
            "MATCH (n) RETURN n;\n"
        )
        ladybug_dir = home / ".lbdb"
        ladybug_dir.mkdir(parents=True, exist_ok=True)
        hist1 = ladybug_dir / "history.txt"
        hist1.write_text(lines, encoding="utf-8")
        result = run_cli(home, "--only", "ladybug-history", "--json")
        if result.returncode not in (0, 1):
            check("--only ladybug-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "database_connection_url"]
        check("ladybug-history detects the connection-string password",
              result.returncode == 1 and len(matches) == 1
              and all(m["count"] == 1 for m in matches)
              and all(Path(f["path"]).name == "history.txt" for f in matches))
        keys = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("ladybug-history detects the API key assignment",
              len(keys) == 1 and all(k["count"] == 1 for k in keys))
        check("ladybug-history values are masked",
              DUMMIES["ladybug_history_uri_password"] not in result.stdout
              and DUMMIES["ladybug_history_api_key"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist1.rename(ladybug_dir / "history.txt.broken")
        broken = run_cli(home, "--only", "ladybug-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking ladybug-history path removes the expected pairs",
              (before - after) == {("history.txt", "database_connection_url"),
                                   ("history.txt", "generic_assignment")})
        check("breaking ladybug-history path makes --only ladybug-history empty",
              broken.returncode == 0 and not after)


def test_less_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        lines = (
            ".shell\n"
            "!psql postgres://tracefixture:"
            + DUMMIES["less_history_uri_password"]
            + "@db.example.invalid:5432/app\n"
            ".search\n"
            'api_key = "'
            + DUMMIES["less_history_api_key"]
            + '"\n'
            "TODO\n"
        )
        hist1 = home / ".lesshst"
        hist1.write_text(lines, encoding="utf-8")
        result = run_cli(home, "--only", "less-history", "--json")
        if result.returncode not in (0, 1):
            check("--only less-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "database_connection_url"]
        check("less-history detects the connection-string password",
              result.returncode == 1 and len(matches) == 1
              and all(m["count"] == 1 for m in matches)
              and all(Path(f["path"]).name == ".lesshst" for f in matches))
        keys = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("less-history detects the API key assignment",
              len(keys) == 1 and all(k["count"] == 1 for k in keys))
        check("less-history values are masked",
              DUMMIES["less_history_uri_password"] not in result.stdout
              and DUMMIES["less_history_api_key"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist1.rename(home / ".lesshst.broken")
        broken = run_cli(home, "--only", "less-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking less-history path removes the expected pairs",
              (before - after) == {(".lesshst", "database_connection_url"),
                                   (".lesshst", "generic_assignment")})
        check("breaking less-history path makes --only less-history empty",
              broken.returncode == 0 and not after)


def test_msf_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        msf_dir = home / ".msf4"
        msf_dir.mkdir(parents=True, exist_ok=True)
        lines = (
            "db_connect postgresql://tracefixture:"
            + DUMMIES["msf_history_uri_password"]
            + "@db.example.invalid:5432/msf\n"
            'api_key = "'
            + DUMMIES["msf_history_api_key"]
            + '"\n'
            "use exploit/multi/handler\n"
        )
        hist1 = msf_dir / "history"
        hist1.write_text(lines, encoding="utf-8")
        result = run_cli(home, "--only", "msf-history", "--json")
        if result.returncode not in (0, 1):
            check("--only msf-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "database_connection_url"]
        check("msf-history detects the connection-string password",
              result.returncode == 1 and len(matches) == 1
              and all(m["count"] == 1 for m in matches)
              and all(Path(f["path"]).name == "history" for f in matches))
        keys = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("msf-history detects the API key assignment",
              len(keys) == 1 and all(k["count"] == 1 for k in keys))
        check("msf-history values are masked",
              DUMMIES["msf_history_uri_password"] not in result.stdout
              and DUMMIES["msf_history_api_key"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist1.rename(msf_dir / "history.broken")
        broken = run_cli(home, "--only", "msf-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking msf-history path removes the expected pairs",
              (before - after) == {("history", "database_connection_url"),
                                   ("history", "generic_assignment")})
        check("breaking msf-history path makes --only msf-history empty",
              broken.returncode == 0 and not after)


def test_accumulo_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        lines = (
            "postgres://tracefixture:"
            + DUMMIES["accumulo_history_uri_password"]
            + "@db.example.invalid:5432/app\n"
            'api_key = "'
            + DUMMIES["accumulo_history_api_key"]
            + '"\n'
            "scan -t users\n"
        )
        histdir = home / ".accumulo"
        histdir.mkdir(parents=True, exist_ok=True)
        hist1 = histdir / "shell_history.txt"
        hist1.write_text(lines, encoding="utf-8")
        result = run_cli(home, "--only", "accumulo-history", "--json")
        if result.returncode not in (0, 1):
            check("--only accumulo-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "database_connection_url"]
        check("accumulo-history detects the connection-string password",
              result.returncode == 1 and len(matches) == 1
              and all(m["count"] == 1 for m in matches)
              and all(Path(f["path"]).name == "shell_history.txt" for f in matches))
        keys = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("accumulo-history detects the API key assignment",
              len(keys) == 1 and all(k["count"] == 1 for k in keys))
        check("accumulo-history values are masked",
              DUMMIES["accumulo_history_uri_password"] not in result.stdout
              and DUMMIES["accumulo_history_api_key"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist1.rename(histdir / "shell_history.txt.broken")
        broken = run_cli(home, "--only", "accumulo-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking accumulo-history path removes the expected pairs",
              (before - after) == {("shell_history.txt", "database_connection_url"),
                                   ("shell_history.txt", "generic_assignment")})
        check("breaking accumulo-history path makes --only accumulo-history empty",
              broken.returncode == 0 and not after)


def test_viminfo() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        lines = (
            "# Command Line History (newest to oldest):\n"
            ":!psql postgres://tracefixture:"
            + DUMMIES["viminfo_uri_password"]
            + "@db.example.invalid:5432/app\n"
            ':let api_key = "'
            + DUMMIES["viminfo_api_key"]
            + '"\n'
            ":wq\n"
        )
        hist1 = home / ".viminfo"
        hist1.write_text(lines, encoding="utf-8")
        result = run_cli(home, "--only", "viminfo", "--json")
        if result.returncode not in (0, 1):
            check("--only viminfo accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "database_connection_url"]
        check("viminfo detects the connection-string password",
              result.returncode == 1 and len(matches) == 1
              and all(m["count"] == 1 for m in matches)
              and all(Path(f["path"]).name == ".viminfo" for f in matches))
        keys = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("viminfo detects the API key assignment",
              len(keys) == 1 and all(k["count"] == 1 for k in keys))
        check("viminfo values are masked",
              DUMMIES["viminfo_uri_password"] not in result.stdout
              and DUMMIES["viminfo_api_key"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist1.rename(home / ".viminfo.broken")
        broken = run_cli(home, "--only", "viminfo", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking viminfo path removes the expected pairs",
              (before - after) == {(".viminfo", "database_connection_url"),
                                   (".viminfo", "generic_assignment")})
        check("breaking viminfo path makes --only viminfo empty",
              broken.returncode == 0 and not after)


def test_kuzu_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        lines = (
            "SELECT 'postgres://tracefixture:"
            + DUMMIES["kuzu_history_uri_password"]
            + "@db.example.invalid:5432/app';\n"
            'api_key = "'
            + DUMMIES["kuzu_history_api_key"]
            + '"\n'
            "MATCH (n) RETURN n;\n"
        )
        kuzu_dir = home / ".kuzu"
        kuzu_dir.mkdir(parents=True, exist_ok=True)
        hist1 = kuzu_dir / "history.txt"
        hist1.write_text(lines, encoding="utf-8")
        result = run_cli(home, "--only", "kuzu-history", "--json")
        if result.returncode not in (0, 1):
            check("--only kuzu-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "database_connection_url"]
        check("kuzu-history detects the connection-string password",
              result.returncode == 1 and len(matches) == 1
              and all(m["count"] == 1 for m in matches)
              and all(Path(f["path"]).name == "history.txt" for f in matches))
        keys = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("kuzu-history detects the API key assignment",
              len(keys) == 1 and all(k["count"] == 1 for k in keys))
        check("kuzu-history values are masked",
              DUMMIES["kuzu_history_uri_password"] not in result.stdout
              and DUMMIES["kuzu_history_api_key"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist1.rename(kuzu_dir / "history.txt.broken")
        broken = run_cli(home, "--only", "kuzu-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking kuzu-history path removes the expected pairs",
              (before - after) == {("history.txt", "database_connection_url"),
                                   ("history.txt", "generic_assignment")})
        check("breaking kuzu-history path makes --only kuzu-history empty",
              broken.returncode == 0 and not after)


def test_athenacli_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        lines = (
            "SELECT 'postgres://tracefixture:"
            + DUMMIES["athenacli_history_uri_password"]
            + "@db.example.invalid:5432/app';\n"
            'api_key = "'
            + DUMMIES["athenacli_history_api_key"]
            + '"\n'
            "SELECT 1;\n"
        )
        d1 = home / ".athenacli"
        d1.mkdir(parents=True)
        hist1 = d1 / "history"
        hist1.write_text(lines, encoding="utf-8")
        result = run_cli(home, "--only", "athenacli-history", "--json")
        if result.returncode not in (0, 1):
            check("--only athenacli-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "database_connection_url"]
        check("athenacli-history detects the connection-string password",
              result.returncode == 1 and len(matches) == 1
              and all(m["count"] == 1 for m in matches)
              and all(Path(f["path"]).name == "history" for f in matches))
        keys = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("athenacli-history detects the API key assignment",
              len(keys) == 1 and all(k["count"] == 1 for k in keys))
        check("athenacli-history values are masked",
              DUMMIES["athenacli_history_uri_password"] not in result.stdout
              and DUMMIES["athenacli_history_api_key"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist1.rename(d1 / "history.broken")
        broken = run_cli(home, "--only", "athenacli-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking athenacli-history path removes the expected pairs",
              (before - after) == {("history", "database_connection_url"),
                                   ("history", "generic_assignment")})
        check("breaking athenacli-history path makes --only athenacli-history empty",
              broken.returncode == 0 and not after)


def test_litecli_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        lines = (
            "SELECT 'postgres://tracefixture:"
            + DUMMIES["litecli_history_uri_password"]
            + "@db.example.invalid:5432/app';\n"
            'api_key = "'
            + DUMMIES["litecli_history_api_key"]
            + '"\n'
            "SELECT 1;\n"
        )
        d1 = home / ".config" / "litecli"
        d1.mkdir(parents=True)
        hist1 = d1 / "history"
        hist1.write_text(lines, encoding="utf-8")
        d2 = home / "AppData" / "Local" / "dbcli" / "litecli"
        d2.mkdir(parents=True)
        hist2 = d2 / "history"
        hist2.write_text(lines, encoding="utf-8")
        result = run_cli(home, "--only", "litecli-history", "--json")
        if result.returncode not in (0, 1):
            check("--only litecli-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "database_connection_url"]
        check("litecli-history detects the connection-string password",
              result.returncode == 1 and len(matches) == 2
              and all(m["count"] == 1 for m in matches)
              and all(Path(f["path"]).name == "history" for f in matches))
        keys = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("litecli-history detects the API key assignment",
              len(keys) == 2 and all(k["count"] == 1 for k in keys))
        check("litecli-history values are masked",
              DUMMIES["litecli_history_uri_password"] not in result.stdout
              and DUMMIES["litecli_history_api_key"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist1.rename(d1 / "history.broken")
        hist2.rename(d2 / "history.broken")
        broken = run_cli(home, "--only", "litecli-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking litecli-history path removes the expected pairs",
              (before - after) == {("history", "database_connection_url"),
                                   ("history", "generic_assignment")})
        check("breaking litecli-history path makes --only litecli-history empty",
              broken.returncode == 0 and not after)


def test_sqlite_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        files = []
        for hist in (home / ".local" / "state" / "sqlite_history",
                     home / ".sqlite_history"):
            hist.parent.mkdir(parents=True, exist_ok=True)
            hist.write_text(
                '.open "mysql://tracefixture:'
                + DUMMIES["sqlite_history_uri_password"]
                + '@db.example.invalid:3306/app"\n'
                ".open file:app.db?password="
                + DUMMIES["sqlite_history_uri_param"]
                + "\n"
                "SELECT 42;\n",
                encoding="utf-8",
            )
            files.append(hist)
        result = run_cli(home, "--only", "sqlite-history", "--json")
        if result.returncode not in (0, 1):
            check("--only sqlite-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "database_connection_url"]
        check("sqlite-history detects the connection-string password in both files",
              result.returncode == 1 and len(matches) == 2
              and all(m["count"] == 1 for m in matches)
              and {Path(m["path"]).name for m in matches} == {"sqlite_history", ".sqlite_history"})
        keys = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("sqlite-history detects the URI password parameter in both files",
              len(keys) == 2 and all(k["count"] == 1 for k in keys))
        check("sqlite-history values are masked",
              DUMMIES["sqlite_history_uri_password"] not in result.stdout
              and DUMMIES["sqlite_history_uri_param"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        for hist in files:
            hist.rename(hist.with_name(hist.name + ".broken"))
        broken = run_cli(home, "--only", "sqlite-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking sqlite-history paths removes the expected pairs",
              (before - after) == {("sqlite_history", "database_connection_url"),
                                   ("sqlite_history", "generic_assignment"),
                                   (".sqlite_history", "database_connection_url"),
                                   (".sqlite_history", "generic_assignment")})
        check("breaking sqlite-history paths makes --only sqlite-history empty",
              broken.returncode == 0 and not after)


def test_fish_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        hist = home / ".local" / "share" / "fish" / "fish_history"
        hist.parent.mkdir(parents=True, exist_ok=True)
        hist.write_text(
            '- cmd: set -gx DATABASE_URL "mysql://tracefixture:'
            + DUMMIES["fish_history_uri_password"]
            + '@db.example.invalid:3306/app"\n'
            "  when: 1700000000\n"
            '- cmd: set -gx OPENAI_API_KEY "'
            + DUMMIES["fish_history_openai_key"]
            + '"\n'
            "  when: 1700000001\n"
            "- cmd: echo hello\n",
            encoding="utf-8",
        )
        result = run_cli(home, "--only", "fish-history", "--json")
        if result.returncode not in (0, 1):
            check("--only fish-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "database_connection_url"]
        check("fish-history detects the connection-string password",
              result.returncode == 1 and len(matches) == 1
              and matches[0]["count"] == 1)
        keys = [f for f in findings if f["pattern"] == "openai_api_key"]
        check("fish-history detects the API key set command",
              len(keys) == 1 and keys[0]["count"] == 1)
        check("fish-history values are masked",
              DUMMIES["fish_history_uri_password"] not in result.stdout
              and DUMMIES["fish_history_openai_key"] not in result.stdout)
        before = {(f["path"], f["pattern"]) for f in findings}
        hist.rename(hist.with_name(hist.name + ".broken"))
        broken = run_cli(home, "--only", "fish-history", "--json")
        after = {(f["path"], f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking fish-history path removes the expected pairs",
              len(before - after) == 2)
        check("breaking fish-history path makes --only fish-history empty",
              broken.returncode == 0 and not after)


def test_nushell_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        nudir = home / ".config" / "nushell"
        nudir.mkdir(parents=True)
        lines = (
            '$env.DATABASE_URL = "postgres://tracefixture:'
            + DUMMIES["nushell_history_uri_password"]
            + '@db.example.invalid:5432/app"\n'
            '$env.API_KEY = "'
            + DUMMIES["nushell_history_api_key"]
            + '"\n'
            "ls\n"
        )
        (nudir / "history.txt").write_text(lines, encoding="utf-8")
        (nudir / "history.sqlite3").write_text(lines, encoding="utf-8")
        result = run_cli(home, "--only", "nushell-history", "--json")
        if result.returncode not in (0, 1):
            check("--only nushell-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "database_connection_url"]
        check("nushell-history detects the connection-string password in both files",
              result.returncode == 1 and len(matches) == 2
              and all(m["count"] == 1 for m in matches))
        keys = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("nushell-history detects the API key assignment in both files",
              len(keys) == 2 and all(k["count"] == 1 for k in keys))
        check("nushell-history values are masked",
              DUMMIES["nushell_history_uri_password"] not in result.stdout
              and DUMMIES["nushell_history_api_key"] not in result.stdout)
        before = {(f["path"], f["pattern"]) for f in findings}
        nudir.rename(home / ".config" / "nushell.broken")
        broken = run_cli(home, "--only", "nushell-history", "--json")
        after = {(f["path"], f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking nushell-history path removes the expected pairs",
              len(before - after) == 4)
        check("breaking nushell-history path makes --only nushell-history empty",
              broken.returncode == 0 and not after)


def test_elvish_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        elidir = home / ".local" / "state" / "elvish"
        elidir.mkdir(parents=True)
        lines = (
            'set-env DATABASE_URL postgres://appuser:'
            + DUMMIES["elvish_history_uri_password"]
            + '@db.example.invalid:5432/app\n'
            'var API_KEY = "'
            + DUMMIES["elvish_history_api_key"]
            + '"\n'
            "ls\n"
        )
        (elidir / "db.bolt").write_text(lines, encoding="utf-8")
        result = run_cli(home, "--only", "elvish-history", "--json")
        if result.returncode not in (0, 1):
            check("--only elvish-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "database_connection_url"]
        check("elvish-history detects the connection-string password",
              result.returncode == 1 and len(matches) == 1
              and all(m["count"] == 1 for m in matches))
        keys = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("elvish-history detects the API key assignment",
              len(keys) == 1 and all(k["count"] == 1 for k in keys))
        check("elvish-history values are masked",
              DUMMIES["elvish_history_uri_password"] not in result.stdout
              and DUMMIES["elvish_history_api_key"] not in result.stdout)
        before = {(f["path"], f["pattern"]) for f in findings}
        elidir.rename(home / ".local" / "state" / "elvish.broken")
        broken = run_cli(home, "--only", "elvish-history", "--json")
        after = {(f["path"], f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking elvish-history path removes the expected pairs",
              len(before - after) == 2)
        check("breaking elvish-history path makes --only elvish-history empty",
              broken.returncode == 0 and not after)


def test_tcsh_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        lines = (
            'setenv DATABASE_URL postgres://appuser:'
            + DUMMIES["tcsh_history_uri_password"]
            + '@db.example.invalid:5432/app\n'
            'set API_KEY = "'
            + DUMMIES["tcsh_history_api_key"]
            + '"\n'
            "ls\n"
        )
        (home / ".history").write_text(lines, encoding="utf-8")
        result = run_cli(home, "--only", "tcsh-history", "--json")
        if result.returncode not in (0, 1):
            check("--only tcsh-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "database_connection_url"]
        check("tcsh-history detects the connection-string password",
              result.returncode == 1 and len(matches) == 1
              and all(m["count"] == 1 for m in matches))
        keys = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("tcsh-history detects the API key assignment",
              len(keys) == 1 and all(k["count"] == 1 for k in keys))
        check("tcsh-history values are masked",
              DUMMIES["tcsh_history_uri_password"] not in result.stdout
              and DUMMIES["tcsh_history_api_key"] not in result.stdout)
        before = {(f["path"], f["pattern"]) for f in findings}
        (home / ".history").rename(home / ".history.broken")
        broken = run_cli(home, "--only", "tcsh-history", "--json")
        after = {(f["path"], f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking tcsh-history path removes the expected pairs",
              len(before - after) == 2)
        check("breaking tcsh-history path makes --only tcsh-history empty",
              broken.returncode == 0 and not after)


def test_ash_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        lines = (
            'export DATABASE_URL=postgres://appuser:'
            + DUMMIES["ash_history_uri_password"]
            + '@db.example.invalid:5432/app\n'
            'export API_KEY="'
            + DUMMIES["ash_history_api_key"]
            + '"\n'
            "ls\n"
        )
        hist = home / ".ash_history"
        hist.write_text(lines, encoding="utf-8")
        result = run_cli(home, "--only", "ash-history", "--json")
        if result.returncode not in (0, 1):
            check("--only ash-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        du = [f for f in findings if f["pattern"] == "database_connection_url" and Path(f["path"]).name == ".ash_history"]
        ga = [f for f in findings if f["pattern"] == "generic_assignment" and Path(f["path"]).name == ".ash_history"]
        check("ash-history detects the connection-string password and the API key assignment",
              result.returncode == 1 and len(du) == 1 and len(ga) == 1)
        check("ash-history values are masked",
              DUMMIES["ash_history_uri_password"] not in result.stdout
              and DUMMIES["ash_history_api_key"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist.rename(home / ".ash_history.broken")
        broken = run_cli(home, "--only", "ash-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"]) for f in json.loads(broken.stdout)["findings"]}
        check("breaking ash-history path removes the expected pairs",
              (before - after) == {(".ash_history", "database_connection_url"), (".ash_history", "generic_assignment")})
        check("breaking ash-history path makes --only ash-history empty",
              broken.returncode == 0 and not after)


def test_planck_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        lines = (
            '(def dsn "postgres://appuser:'
            + DUMMIES["planck_history_uri_password"]
            + '@db.example.invalid:5432/app")\n'
            'api_key = "'
            + DUMMIES["planck_history_api_key"]
            + '"\n'
            "(+ 1 2)\n"
        )
        hist = home / ".planck_history"
        hist.write_text(lines, encoding="utf-8")
        result = run_cli(home, "--only", "planck-history", "--json")
        if result.returncode not in (0, 1):
            check("--only planck-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        du = [f for f in findings if f["pattern"] == "database_connection_url" and Path(f["path"]).name == ".planck_history"]
        ga = [f for f in findings if f["pattern"] == "generic_assignment" and Path(f["path"]).name == ".planck_history"]
        check("planck-history detects the connection-string password and the API key assignment",
              result.returncode == 1 and len(du) == 1 and len(ga) == 1)
        check("planck-history values are masked",
              DUMMIES["planck_history_uri_password"] not in result.stdout
              and DUMMIES["planck_history_api_key"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist.rename(home / ".planck_history.broken")
        broken = run_cli(home, "--only", "planck-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"]) for f in json.loads(broken.stdout)["findings"]}
        check("breaking planck-history path removes the expected pairs",
              (before - after) == {(".planck_history", "database_connection_url"), (".planck_history", "generic_assignment")})
        check("breaking planck-history path makes --only planck-history empty",
              broken.returncode == 0 and not after)


def test_evcxr_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        lines = (
            'let dsn = "postgres://appuser:'
            + DUMMIES["evcxr_history_uri_password"]
            + '@db.example.invalid:5432/app";\n'
            'api_key = "'
            + DUMMIES["evcxr_history_api_key"]
            + '"\n'
            "let x = 5;\n"
        )
        hist_dir = home / ".config" / "evcxr"
        hist_dir.mkdir(parents=True)
        hist = hist_dir / "history.txt"
        hist.write_text(lines, encoding="utf-8")
        result = run_cli(home, "--only", "evcxr-history", "--json")
        if result.returncode not in (0, 1):
            check("--only evcxr-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        du = [f for f in findings if f["pattern"] == "database_connection_url" and Path(f["path"]).name == "history.txt"]
        ga = [f for f in findings if f["pattern"] == "generic_assignment" and Path(f["path"]).name == "history.txt"]
        check("evcxr-history detects the connection-string password and the API key assignment",
              result.returncode == 1 and len(du) == 1 and len(ga) == 1)
        check("evcxr-history values are masked",
              DUMMIES["evcxr_history_uri_password"] not in result.stdout
              and DUMMIES["evcxr_history_api_key"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist.rename(hist_dir / "history.txt.broken")
        broken = run_cli(home, "--only", "evcxr-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"]) for f in json.loads(broken.stdout)["findings"]}
        check("breaking evcxr-history path removes the expected pairs",
              (before - after) == {("history.txt", "database_connection_url"), ("history.txt", "generic_assignment")})
        check("breaking evcxr-history path makes --only evcxr-history empty",
              broken.returncode == 0 and not after)


def test_abs_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        lines = (
            'dsn = "postgres://appuser:'
            + DUMMIES["abs_history_uri_password"]
            + '@db.example.invalid:5432/app"\n'
            'api_key = "'
            + DUMMIES["abs_history_api_key"]
            + '"\n'
            'echo("hello")\n'
        )
        hist = home / ".abs_history"
        hist.write_text(lines, encoding="utf-8")
        result = run_cli(home, "--only", "abs-history", "--json")
        if result.returncode not in (0, 1):
            check("--only abs-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        du = [f for f in findings if f["pattern"] == "database_connection_url" and Path(f["path"]).name == ".abs_history"]
        ga = [f for f in findings if f["pattern"] == "generic_assignment" and Path(f["path"]).name == ".abs_history"]
        check("abs-history detects the connection-string password and the API key assignment",
              result.returncode == 1 and len(du) == 1 and len(ga) == 1)
        check("abs-history values are masked",
              DUMMIES["abs_history_uri_password"] not in result.stdout
              and DUMMIES["abs_history_api_key"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist.rename(home / ".abs_history.broken")
        broken = run_cli(home, "--only", "abs-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"]) for f in json.loads(broken.stdout)["findings"]}
        check("breaking abs-history path removes the expected pairs",
              (before - after) == {(".abs_history", "database_connection_url"), (".abs_history", "generic_assignment")})
        check("breaking abs-history path makes --only abs-history empty",
              broken.returncode == 0 and not after)


def test_coffee_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        lines = (
            'dsn = "postgres://appuser:'
            + DUMMIES["coffee_history_uri_password"]
            + '@db.example.invalid:5432/app"\n'
            'api_key = "'
            + DUMMIES["coffee_history_api_key"]
            + '"\n'
            'console.log "hello"\n'
        )
        hist = home / ".coffee_history"
        hist.write_text(lines, encoding="utf-8")
        result = run_cli(home, "--only", "coffee-history", "--json")
        if result.returncode not in (0, 1):
            check("--only coffee-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        du = [f for f in findings if f["pattern"] == "database_connection_url" and Path(f["path"]).name == ".coffee_history"]
        ga = [f for f in findings if f["pattern"] == "generic_assignment" and Path(f["path"]).name == ".coffee_history"]
        check("coffee-history detects the connection-string password and the API key assignment",
              result.returncode == 1 and len(du) == 1 and len(ga) == 1)
        check("coffee-history values are masked",
              DUMMIES["coffee_history_uri_password"] not in result.stdout
              and DUMMIES["coffee_history_api_key"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist.rename(home / ".coffee_history.broken")
        broken = run_cli(home, "--only", "coffee-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"]) for f in json.loads(broken.stdout)["findings"]}
        check("breaking coffee-history path removes the expected pairs",
              (before - after) == {(".coffee_history", "database_connection_url"), (".coffee_history", "generic_assignment")})
        check("breaking coffee-history path makes --only coffee-history empty",
              broken.returncode == 0 and not after)


def test_csharp_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        lines = (
            'var dsn = "postgres://appuser:'
            + DUMMIES["csharp_history_uri_password"]
            + '@db.example.invalid:5432/app";\n'
            'var api_key = "'
            + DUMMIES["csharp_history_api_key"]
            + '";\n'
            'Console.WriteLine("hello");\n'
        )
        config_dir = home / ".config"
        config_dir.mkdir(parents=True, exist_ok=True)
        hist = config_dir / "csharp.history"
        hist.write_text(lines, encoding="utf-8")
        result = run_cli(home, "--only", "csharp-history", "--json")
        if result.returncode not in (0, 1):
            check("--only csharp-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        du = [f for f in findings if f["pattern"] == "database_connection_url" and Path(f["path"]).name == "csharp.history"]
        ga = [f for f in findings if f["pattern"] == "generic_assignment" and Path(f["path"]).name == "csharp.history"]
        check("csharp-history detects the connection-string password and the API key assignment",
              result.returncode == 1 and len(du) == 1 and len(ga) == 1)
        check("csharp-history values are masked",
              DUMMIES["csharp_history_uri_password"] not in result.stdout
              and DUMMIES["csharp_history_api_key"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist.rename(config_dir / "csharp.history.broken")
        broken = run_cli(home, "--only", "csharp-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"]) for f in json.loads(broken.stdout)["findings"]}
        check("breaking csharp-history path removes the expected pairs",
              (before - after) == {("csharp.history", "database_connection_url"), ("csharp.history", "generic_assignment")})
        check("breaking csharp-history path makes --only csharp-history empty",
              broken.returncode == 0 and not after)


def test_libsql_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        lines = (
            ".open postgres://appuser:"
            + DUMMIES["libsql_history_uri_password"]
            + "@db.example.invalid:5432/app\n"
            'set api_key = "'
            + DUMMIES["libsql_history_api_key"]
            + '";\n'
            "SELECT 1;\n"
        )
        hist = home / ".libsql_history"
        hist.write_text(lines, encoding="utf-8")
        result = run_cli(home, "--only", "libsql-history", "--json")
        if result.returncode not in (0, 1):
            check("--only libsql-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        du = [f for f in findings if f["pattern"] == "database_connection_url" and Path(f["path"]).name == ".libsql_history"]
        ga = [f for f in findings if f["pattern"] == "generic_assignment" and Path(f["path"]).name == ".libsql_history"]
        check("libsql-history detects the connection-string password and the API key assignment",
              result.returncode == 1 and len(du) == 1 and len(ga) == 1)
        check("libsql-history values are masked",
              DUMMIES["libsql_history_uri_password"] not in result.stdout
              and DUMMIES["libsql_history_api_key"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist.rename(home / ".libsql_history.broken")
        broken = run_cli(home, "--only", "libsql-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"]) for f in json.loads(broken.stdout)["findings"]}
        check("breaking libsql-history path removes the expected pairs",
              (before - after) == {(".libsql_history", "database_connection_url"), (".libsql_history", "generic_assignment")})
        check("breaking libsql-history path makes --only libsql-history empty",
              broken.returncode == 0 and not after)


def test_micropython_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        lines = (
            'connect("postgres://appuser:'
            + DUMMIES["micropython_history_uri_password"]
            + '@db.example.invalid:5432/app")\n'
            'api_key = "'
            + DUMMIES["micropython_history_api_key"]
            + '"\n'
            "print(1 + 1)\n"
        )
        hist = home / ".micropython.history"
        hist.write_text(lines, encoding="utf-8")
        result = run_cli(home, "--only", "micropython-history", "--json")
        if result.returncode not in (0, 1):
            check("--only micropython-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        du = [f for f in findings if f["pattern"] == "database_connection_url" and Path(f["path"]).name == ".micropython.history"]
        ga = [f for f in findings if f["pattern"] == "generic_assignment" and Path(f["path"]).name == ".micropython.history"]
        check("micropython-history detects the connection-string password and the API key assignment",
              result.returncode == 1 and len(du) == 1 and len(ga) == 1)
        check("micropython-history values are masked",
              DUMMIES["micropython_history_uri_password"] not in result.stdout
              and DUMMIES["micropython_history_api_key"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist.rename(home / ".micropython.history.broken")
        broken = run_cli(home, "--only", "micropython-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"]) for f in json.loads(broken.stdout)["findings"]}
        check("breaking micropython-history path removes the expected pairs",
              (before - after) == {(".micropython.history", "database_connection_url"), (".micropython.history", "generic_assignment")})
        check("breaking micropython-history path makes --only micropython-history empty",
              broken.returncode == 0 and not after)


def test_gforth_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        lines = (
            's" postgres://appuser:'
            + DUMMIES["gforth_history_uri_password"]
            + '@db.example.invalid:5432/app" type\n'
            'api_key = "'
            + DUMMIES["gforth_history_api_key"]
            + '"\n'
            "1 2 + .\n"
        )
        gforth_dir = home / ".local" / "share" / "gforth"
        gforth_dir.mkdir(parents=True, exist_ok=True)
        hist1 = gforth_dir / "history"
        hist1.write_text(lines, encoding="utf-8")
        hist2 = home / ".gforth-history"
        hist2.write_text(lines, encoding="utf-8")
        result = run_cli(home, "--only", "gforth-history", "--json")
        if result.returncode not in (0, 1):
            check("--only gforth-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        du = [f for f in findings if f["pattern"] == "database_connection_url"]
        ga = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("gforth-history detects the connection-string password and the API key assignment",
              result.returncode == 1 and len(du) == 2 and len(ga) == 2)
        check("gforth-history values are masked",
              DUMMIES["gforth_history_uri_password"] not in result.stdout
              and DUMMIES["gforth_history_api_key"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist1.rename(gforth_dir / "history.broken")
        hist2.rename(home / ".gforth-history.broken")
        broken = run_cli(home, "--only", "gforth-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"]) for f in json.loads(broken.stdout)["findings"]}
        check("breaking gforth-history paths removes the expected pairs",
              (before - after) == {("history", "database_connection_url"), ("history", "generic_assignment"), (".gforth-history", "database_connection_url"), (".gforth-history", "generic_assignment")})
        check("breaking gforth-history paths makes --only gforth-history empty",
              broken.returncode == 0 and not after)


def test_root_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        lines = (
            'auto *s = TSQLServer::Connect("postgres://appuser:'
            + DUMMIES["root_history_uri_password"]
            + '@db.example.invalid:5432/app");\n'
            'std::string api_key = "'
            + DUMMIES["root_history_api_key"]
            + '";\n'
            "int x = 5;\n"
        )
        hist = home / ".root_hist"
        hist.write_text(lines, encoding="utf-8")
        result = run_cli(home, "--only", "root-history", "--json")
        if result.returncode not in (0, 1):
            check("--only root-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        du = [f for f in findings if f["pattern"] == "database_connection_url"]
        ga = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("root-history detects the connection-string password and the API key assignment",
              result.returncode == 1 and len(du) == 1 and len(ga) == 1)
        check("root-history values are masked",
              DUMMIES["root_history_uri_password"] not in result.stdout
              and DUMMIES["root_history_api_key"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist.rename(home / ".root_hist.broken")
        broken = run_cli(home, "--only", "root-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"]) for f in json.loads(broken.stdout)["findings"]}
        check("breaking root-history paths removes the expected pairs",
              (before - after) == {(".root_hist", "database_connection_url"), (".root_hist", "generic_assignment")})
        check("breaking root-history paths makes --only root-history empty",
              broken.returncode == 0 and not after)


def test_kalker_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        hist_dir = home / ".cache" / "kalker"
        hist_dir.mkdir(parents=True)
        lines = (
            'dsn = "postgres://appuser:'
            + DUMMIES["kalker_history_uri_password"]
            + '@db.example.invalid:5432/app"\n'
            'api_key = "'
            + DUMMIES["kalker_history_api_key"]
            + '"\n'
            "2 km -> m\n"
        )
        hist = hist_dir / "history.txt"
        hist.write_text(lines, encoding="utf-8")
        result = run_cli(home, "--only", "kalker-history", "--json")
        if result.returncode not in (0, 1):
            check("--only kalker-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        du = [f for f in findings if f["pattern"] == "database_connection_url"]
        ga = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("kalker-history detects the connection-string password and the API key assignment",
              result.returncode == 1 and len(du) == 1 and len(ga) == 1
              and all(Path(f["path"]).name == "history.txt" for f in findings))
        check("kalker-history values are masked",
              DUMMIES["kalker_history_uri_password"] not in result.stdout
              and DUMMIES["kalker_history_api_key"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist.rename(hist_dir / "history.txt.broken")
        broken = run_cli(home, "--only", "kalker-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"]) for f in json.loads(broken.stdout)["findings"]}
        check("breaking kalker-history paths removes the expected pairs",
              (before - after) == {("history.txt", "database_connection_url"), ("history.txt", "generic_assignment")})
        check("breaking kalker-history paths makes --only kalker-history empty",
              broken.returncode == 0 and not after)


def test_inim_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        hist_dir = home / ".config" / "inim"
        hist_dir.mkdir(parents=True)
        lines = (
            'let dsn = "postgres://appuser:'
            + DUMMIES["inim_history_uri_password"]
            + '@db.example.invalid:5432/app"\n'
            'var api_key = "'
            + DUMMIES["inim_history_api_key"]
            + '"\n'
            "echo 1 + 2\n"
        )
        hist = hist_dir / "history.nim"
        hist.write_text(lines, encoding="utf-8")
        result = run_cli(home, "--only", "inim-history", "--json")
        if result.returncode not in (0, 1):
            check("--only inim-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        du = [f for f in findings if f["pattern"] == "database_connection_url"]
        ga = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("inim-history detects the connection-string password and the API key assignment",
              result.returncode == 1 and len(du) == 1 and len(ga) == 1
              and all(Path(f["path"]).name == "history.nim" for f in findings))
        check("inim-history values are masked",
              DUMMIES["inim_history_uri_password"] not in result.stdout
              and DUMMIES["inim_history_api_key"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist.rename(hist_dir / "history.nim.broken")
        broken = run_cli(home, "--only", "inim-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"]) for f in json.loads(broken.stdout)["findings"]}
        check("breaking inim-history paths removes the expected pairs",
              (before - after) == {("history.nim", "database_connection_url"), ("history.nim", "generic_assignment")})
        check("breaking inim-history paths makes --only inim-history empty",
              broken.returncode == 0 and not after)


def test_jjs_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        lines = (
            'var dsn = "postgres://appuser:'
            + DUMMIES["jjs_history_uri_password"]
            + '@db.example.invalid:5432/app"\n'
            'var api_key = "'
            + DUMMIES["jjs_history_api_key"]
            + '"\n'
            "print(1 + 2)\n"
        )
        hist = home / ".jjs.history"
        hist.write_text(lines, encoding="utf-8")
        result = run_cli(home, "--only", "jjs-history", "--json")
        if result.returncode not in (0, 1):
            check("--only jjs-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        du = [f for f in findings if f["pattern"] == "database_connection_url"]
        ga = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("jjs-history detects the connection-string password and the API key assignment",
              result.returncode == 1 and len(du) == 1 and len(ga) == 1
              and all(Path(f["path"]).name == ".jjs.history" for f in findings))
        check("jjs-history values are masked",
              DUMMIES["jjs_history_uri_password"] not in result.stdout
              and DUMMIES["jjs_history_api_key"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist.rename(home / ".jjs.history.broken")
        broken = run_cli(home, "--only", "jjs-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"]) for f in json.loads(broken.stdout)["findings"]}
        check("breaking jjs-history paths removes the expected pairs",
              (before - after) == {(".jjs.history", "database_connection_url"), (".jjs.history", "generic_assignment")})
        check("breaking jjs-history paths makes --only jjs-history empty",
              broken.returncode == 0 and not after)


def test_lumo_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        lines = (
            '(def dsn "postgres://appuser:'
            + DUMMIES["lumo_history_uri_password"]
            + '@db.example.invalid:5432/app")\n'
            "(println (+ 1 2))\n"
        )
        hist = home / ".lumo_history"
        hist.write_text(lines, encoding="utf-8")
        result = run_cli(home, "--only", "lumo-history", "--json")
        if result.returncode not in (0, 1):
            check("--only lumo-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        du = [f for f in findings if f["pattern"] == "database_connection_url"]
        check("lumo-history detects the connection-string password",
              result.returncode == 1 and len(du) == 1
              and all(Path(f["path"]).name == ".lumo_history" for f in findings))
        check("lumo-history values are masked",
              DUMMIES["lumo_history_uri_password"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist.rename(home / ".lumo_history.broken")
        broken = run_cli(home, "--only", "lumo-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"]) for f in json.loads(broken.stdout)["findings"]}
        check("breaking lumo-history paths removes the expected pair",
              (before - after) == {(".lumo_history", "database_connection_url")})
        check("breaking lumo-history paths makes --only lumo-history empty",
              broken.returncode == 0 and not after)


def test_viro_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        lines = (
            "dsn: postgres://appuser:"
            + DUMMIES["viro_history_uri_password"]
            + "@db.example.invalid:5432/app\n"
            'api-key: "'
            + DUMMIES["viro_history_api_key"]
            + '"\n'
            "print 1 + 2\n"
        )
        hist = home / ".viro_history"
        hist.write_text(lines, encoding="utf-8")
        result = run_cli(home, "--only", "viro-history", "--json")
        if result.returncode not in (0, 1):
            check("--only viro-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        du = [f for f in findings if f["pattern"] == "database_connection_url"]
        ga = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("viro-history detects the connection-string password and the API key assignment",
              result.returncode == 1 and len(du) == 1 and len(ga) == 1
              and all(Path(f["path"]).name == ".viro_history" for f in findings))
        check("viro-history values are masked",
              DUMMIES["viro_history_uri_password"] not in result.stdout
              and DUMMIES["viro_history_api_key"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist.rename(home / ".viro_history.broken")
        broken = run_cli(home, "--only", "viro-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"]) for f in json.loads(broken.stdout)["findings"]}
        check("breaking viro-history paths removes the expected pairs",
              (before - after) == {(".viro_history", "database_connection_url"), (".viro_history", "generic_assignment")})
        check("breaking viro-history paths makes --only viro-history empty",
              broken.returncode == 0 and not after)


def test_qjs_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        lines = (
            'var dsn = "postgres://appuser:'
            + DUMMIES["qjs_history_uri_password"]
            + '@db.example.invalid:5432/app";\n'
            'var api_key = "'
            + DUMMIES["qjs_history_api_key"]
            + '";\n'
            "console.log(1 + 2)\n"
        )
        hist = home / ".qjs_history"
        hist.write_text(lines, encoding="utf-8")
        result = run_cli(home, "--only", "qjs-history", "--json")
        if result.returncode not in (0, 1):
            check("--only qjs-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        du = [f for f in findings if f["pattern"] == "database_connection_url"]
        ga = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("qjs-history detects the connection-string password and the API key assignment",
              result.returncode == 1 and len(du) == 1 and len(ga) == 1
              and all(Path(f["path"]).name == ".qjs_history" for f in findings))
        check("qjs-history values are masked",
              DUMMIES["qjs_history_uri_password"] not in result.stdout
              and DUMMIES["qjs_history_api_key"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist.rename(home / ".qjs_history.broken")
        broken = run_cli(home, "--only", "qjs-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"]) for f in json.loads(broken.stdout)["findings"]}
        check("breaking qjs-history paths removes the expected pairs",
              (before - after) == {(".qjs_history", "database_connection_url"), (".qjs_history", "generic_assignment")})
        check("breaking qjs-history paths makes --only qjs-history empty",
              broken.returncode == 0 and not after)


def test_gsql_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        lines = (
            "SELECT 'postgres://appuser:"
            + DUMMIES["gsql_history_uri_password"]
            + "@db.example.invalid:5432/app';\n"
            'set api_key = "'
            + DUMMIES["gsql_history_api_key"]
            + '";\n'
            "SELECT 1;\n"
        )
        hist = home / ".gsql_history"
        hist.write_text(lines, encoding="utf-8")
        result = run_cli(home, "--only", "gsql-history", "--json")
        if result.returncode not in (0, 1):
            check("--only gsql-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        du = [f for f in findings if f["pattern"] == "database_connection_url"]
        ga = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("gsql-history detects the connection-string password and the API key assignment",
              result.returncode == 1 and len(du) == 1 and len(ga) == 1
              and all(Path(f["path"]).name == ".gsql_history" for f in findings))
        check("gsql-history values are masked",
              DUMMIES["gsql_history_uri_password"] not in result.stdout
              and DUMMIES["gsql_history_api_key"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist.rename(home / ".gsql_history.broken")
        broken = run_cli(home, "--only", "gsql-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"]) for f in json.loads(broken.stdout)["findings"]}
        check("breaking gsql-history paths removes the expected pairs",
              (before - after) == {(".gsql_history", "database_connection_url"), (".gsql_history", "generic_assignment")})
        check("breaking gsql-history paths makes --only gsql-history empty",
              broken.returncode == 0 and not after)


def test_ts_node_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        lines = (
            'const dsn = "postgres://appuser:'
            + DUMMIES["ts_node_history_uri_password"]
            + '@db.example.invalid:5432/app";\n'
            'const api_key = "'
            + DUMMIES["ts_node_history_api_key"]
            + '";\n'
            "console.log(1 + 2);\n"
        )
        hist = home / ".ts_node_repl_history"
        hist.write_text(lines, encoding="utf-8")
        result = run_cli(home, "--only", "ts-node-history", "--json")
        if result.returncode not in (0, 1):
            check("--only ts-node-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        du = [f for f in findings if f["pattern"] == "database_connection_url"]
        ga = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("ts-node-history detects the connection-string password and the API key assignment",
              result.returncode == 1 and len(du) == 1 and len(ga) == 1
              and all(Path(f["path"]).name == ".ts_node_repl_history" for f in findings))
        check("ts-node-history values are masked",
              DUMMIES["ts_node_history_uri_password"] not in result.stdout
              and DUMMIES["ts_node_history_api_key"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist.rename(home / ".ts_node_repl_history.broken")
        broken = run_cli(home, "--only", "ts-node-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"]) for f in json.loads(broken.stdout)["findings"]}
        check("breaking ts-node-history paths removes the expected pairs",
              (before - after) == {(".ts_node_repl_history", "database_connection_url"), (".ts_node_repl_history", "generic_assignment")})
        check("breaking ts-node-history paths makes --only ts-node-history empty",
              broken.returncode == 0 and not after)


def test_helm_repositories() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        lines = (
            "apiVersion: \"\"\n"
            "repositories:\n"
            "- name: private-charts\n"
            "  password: " + DUMMIES["helm_repository_password"] + "\n"
            "  url: https://charts.example.invalid\n"
            "  username: appuser\n"
            "- name: public-charts\n"
            "  password: \"\"\n"
            "  url: https://charts-public.example.invalid\n"
        )
        repo_file = home / ".config" / "helm" / "repositories.yaml"
        repo_file.parent.mkdir(parents=True)
        repo_file.write_text(lines, encoding="utf-8")
        result = run_cli(home, "--only", "helm", "--json")
        if result.returncode not in (0, 1):
            check("--only helm accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        hr = [f for f in findings if f["pattern"] == "helm_repository_password"]
        check("helm detects the repositories.yaml password (and not the empty one)",
              result.returncode == 1 and len(hr) == 1
              and {f["pattern"] for f in findings} == {"helm_repository_password", "generic_assignment"}
              and all(Path(f["path"]).name == "repositories.yaml" for f in findings))
        check("helm repositories.yaml values are masked",
              DUMMIES["helm_repository_password"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        repo_file.rename(home / ".config" / "helm" / "repositories.yaml.broken")
        broken = run_cli(home, "--only", "helm", "--json")
        after = {(Path(f["path"]).name, f["pattern"]) for f in json.loads(broken.stdout)["findings"]}
        check("breaking helm repositories.yaml paths removes the expected pairs",
              (before - after) == {("repositories.yaml", "helm_repository_password"), ("repositories.yaml", "generic_assignment")})
        check("breaking helm repositories.yaml paths makes --only helm empty",
              broken.returncode == 0 and not after)


def test_ybsql_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        lines = (
            "SELECT 'postgres://appuser:"
            + DUMMIES["ybsql_history_uri_password"]
            + "@db.example.invalid:5432/app';\n"
            'set api_key = "'
            + DUMMIES["ybsql_history_api_key"]
            + '";\n'
            "SELECT 1;\n"
        )
        hist = home / ".ybsql_history"
        hist.write_text(lines, encoding="utf-8")
        result = run_cli(home, "--only", "ybsql-history", "--json")
        if result.returncode not in (0, 1):
            check("--only ybsql-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        du = [f for f in findings if f["pattern"] == "database_connection_url"]
        ga = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("ybsql-history detects the connection-string password and the API key assignment",
              result.returncode == 1 and len(du) == 1 and len(ga) == 1
              and all(Path(f["path"]).name == ".ybsql_history" for f in findings))
        check("ybsql-history values are masked",
              DUMMIES["ybsql_history_uri_password"] not in result.stdout
              and DUMMIES["ybsql_history_api_key"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist.rename(home / ".ybsql_history.broken")
        broken = run_cli(home, "--only", "ybsql-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"]) for f in json.loads(broken.stdout)["findings"]}
        check("breaking ybsql-history paths removes the expected pairs",
              (before - after) == {(".ybsql_history", "database_connection_url"), (".ybsql_history", "generic_assignment")})
        check("breaking ybsql-history paths makes --only ybsql-history empty",
              broken.returncode == 0 and not after)


def test_cryptol_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        lines = (
            'dsn = "postgres://appuser:'
            + DUMMIES["cryptol_history_uri_password"]
            + '@db.example.invalid:5432/app"\n'
            'api_key = "'
            + DUMMIES["cryptol_history_api_key"]
            + '"\n'
            "double x = x + x\n"
        )
        hist = home / ".cryptol_history"
        hist.write_text(lines, encoding="utf-8")
        result = run_cli(home, "--only", "cryptol-history", "--json")
        if result.returncode not in (0, 1):
            check("--only cryptol-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        du = [f for f in findings if f["pattern"] == "database_connection_url"]
        ga = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("cryptol-history detects the connection-string password and the API key assignment",
              result.returncode == 1 and len(du) == 1 and len(ga) == 1
              and all(Path(f["path"]).name == ".cryptol_history" for f in findings))
        check("cryptol-history values are masked",
              DUMMIES["cryptol_history_uri_password"] not in result.stdout
              and DUMMIES["cryptol_history_api_key"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist.rename(home / ".cryptol_history.broken")
        broken = run_cli(home, "--only", "cryptol-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"]) for f in json.loads(broken.stdout)["findings"]}
        check("breaking cryptol-history paths removes the expected pairs",
              (before - after) == {(".cryptol_history", "database_connection_url"), (".cryptol_history", "generic_assignment")})
        check("breaking cryptol-history paths makes --only cryptol-history empty",
              broken.returncode == 0 and not after)


def test_psci_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        lines = (
            'dsn = "postgres://appuser:'
            + DUMMIES["psci_history_uri_password"]
            + '@db.example.invalid:5432/app"\n'
            'api_key = "'
            + DUMMIES["psci_history_api_key"]
            + '"\n'
            "double x = x + x\n"
        )
        hist_dir = home / ".local" / "share" / "purescript"
        hist_dir.mkdir(parents=True)
        hist = hist_dir / "psci_history"
        hist.write_text(lines, encoding="utf-8")
        result = run_cli(home, "--only", "psci-history", "--json")
        if result.returncode not in (0, 1):
            check("--only psci-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        du = [f for f in findings if f["pattern"] == "database_connection_url"]
        ga = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("psci-history detects the connection-string password and the API key assignment",
              result.returncode == 1 and len(du) == 1 and len(ga) == 1
              and all(Path(f["path"]).name == "psci_history" for f in findings))
        check("psci-history values are masked",
              DUMMIES["psci_history_uri_password"] not in result.stdout
              and DUMMIES["psci_history_api_key"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist.rename(hist_dir / "psci_history.broken")
        broken = run_cli(home, "--only", "psci-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"]) for f in json.loads(broken.stdout)["findings"]}
        check("breaking psci-history paths removes the expected pairs",
              (before - after) == {("psci_history", "database_connection_url"), ("psci_history", "generic_assignment")})
        check("breaking psci-history paths makes --only psci-history empty",
              broken.returncode == 0 and not after)


def test_nickel_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        lines = (
            'let dsn = "postgres://appuser:'
            + DUMMIES["nickel_history_uri_password"]
            + '@db.example.invalid:5432/app"\n'
            'api_key = "'
            + DUMMIES["nickel_history_api_key"]
            + '"\n'
            "let double = fun x => x + x in double 21\n"
        )
        hist = home / ".nickel_history"
        hist.write_text(lines, encoding="utf-8")
        result = run_cli(home, "--only", "nickel-history", "--json")
        if result.returncode not in (0, 1):
            check("--only nickel-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        du = [f for f in findings if f["pattern"] == "database_connection_url"]
        ga = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("nickel-history detects the connection-string password and the API key assignment",
              result.returncode == 1 and len(du) == 1 and len(ga) == 1
              and all(Path(f["path"]).name == ".nickel_history" for f in findings))
        check("nickel-history values are masked",
              DUMMIES["nickel_history_uri_password"] not in result.stdout
              and DUMMIES["nickel_history_api_key"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist.rename(home / ".nickel_history.broken")
        broken = run_cli(home, "--only", "nickel-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"]) for f in json.loads(broken.stdout)["findings"]}
        check("breaking nickel-history paths removes the expected pairs",
              (before - after) == {(".nickel_history", "database_connection_url"), (".nickel_history", "generic_assignment")})
        check("breaking nickel-history paths makes --only nickel-history empty",
              broken.returncode == 0 and not after)


def test_tugboat_config() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        body = (
            "---\n"
            "authentication:\n"
            "access_token: " + DUMMIES["tugboat_access_token"] + "\n"
            "ssh:\n"
            "  ssh_user: root\n"
            "  ssh_key_path: \"~/.ssh/id_rsa\"\n"
            "  ssh_port: '22'\n"
            "defaults:\n"
            "  region: nyc2\n"
            "  image: ubuntu-14-04-x64\n"
            "  size: 512mb\n"
        )
        cfg = home / ".tugboat"
        cfg.write_text(body, encoding="utf-8")
        result = run_cli(home, "--only", "tugboat", "--json")
        if result.returncode not in (0, 1):
            check("--only tugboat accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        ga = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("tugboat detects the plaintext access token",
              result.returncode == 1 and len(ga) == 1 and ga[0]["count"] == 1
              and all(Path(f["path"]).name == ".tugboat" for f in findings))
        check("tugboat values are masked",
              DUMMIES["tugboat_access_token"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        cfg.rename(home / ".tugboat.broken")
        broken = run_cli(home, "--only", "tugboat", "--json")
        after = {(Path(f["path"]).name, f["pattern"]) for f in json.loads(broken.stdout)["findings"]}
        check("breaking tugboat path removes the expected pair",
              (before - after) == {(".tugboat", "generic_assignment")})
        check("breaking tugboat path makes --only tugboat empty",
              broken.returncode == 0 and not after)


def test_yafc() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        yafc_dir = home / ".yafc"
        yafc_dir.mkdir(parents=True)
        bookmarks = yafc_dir / "bookmarks"
        bookmarks.write_text(
            "machine ftp.example.com\n"
            "  login alice\n"
            "  password " + DUMMIES["yafc_bookmark_password"] + "\n"
            "machine ftp://bob:" + DUMMIES["yafc_url_password"] + "@ftp2.example.com\n"
            "  login bob\n",
            encoding="utf-8")
        (yafc_dir / "history").write_text(
            "open ftp://carol:" + DUMMIES["yafc_history_password"] + "@ftp3.example.com\n"
            "api_key = " + DUMMIES["yafc_history_api_key"] + "\n"
            "cd /pub\n"
            "get file.tar.gz\n",
            encoding="utf-8")
        result = run_cli(home, "--only", "yafc", "--json")
        if result.returncode not in (0, 1):
            check("--only yafc accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        pairs = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        check("yafc detects the bookmark password and history credentials",
              result.returncode == 1
              and ("bookmarks", "fetchmail_password") in pairs
              and ("bookmarks", "lftp_password") in pairs
              and ("history", "lftp_password") in pairs
              and ("history", "generic_assignment") in pairs)
        check("yafc values are masked",
              DUMMIES["yafc_bookmark_password"] not in result.stdout
              and DUMMIES["yafc_url_password"] not in result.stdout
              and DUMMIES["yafc_history_password"] not in result.stdout
              and DUMMIES["yafc_history_api_key"] not in result.stdout)
        before = pairs
        bookmarks.rename(yafc_dir / "bookmarks.broken")
        broken = run_cli(home, "--only", "yafc", "--json")
        after = {(Path(f["path"]).name, f["pattern"]) for f in json.loads(broken.stdout)["findings"]}
        check("breaking yafc bookmarks path removes the bookmark pairs",
              (before - after) == {("bookmarks", "fetchmail_password"),
                                   ("bookmarks", "lftp_password"),
                                   ("bookmarks", "mpop_password"),
                                   ("bookmarks", "msmtp_password"),
                                   ("bookmarks", "sitecopy_password")})
        yafc_dir.rename(home / ".yafc.broken")
        empty = run_cli(home, "--only", "yafc", "--json")
        check("breaking yafc path makes --only yafc empty",
              empty.returncode == 0
              and not json.loads(empty.stdout)["findings"])


def test_weex() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        dotfile = home / ".weexrc"
        dotfile.write_text(
            "[site1]\n"
            "HostName = ftp.example.com\n"
            "LoginName = alice\n"
            "Password = " + DUMMIES["weex_password"] + "\n"
            "SrcDir = /home/alice/site\n",
            encoding="utf-8")
        weex_dir = home / ".weex"
        weex_dir.mkdir(parents=True)
        (weex_dir / "weexrc").write_text(
            "[site2]\n"
            "HostName = ftp2.example.com\n"
            "LoginName = bob\n"
            "Password = " + DUMMIES["weex_dir_password"] + "\n",
            encoding="utf-8")
        result = run_cli(home, "--only", "weex", "--json")
        if result.returncode not in (0, 1):
            check("--only weex accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        pairs = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        check("weex detects the passwords in both config locations",
              result.returncode == 1
              and (".weexrc", "generic_assignment") in pairs
              and ("weexrc", "generic_assignment") in pairs)
        check("weex values are masked",
              DUMMIES["weex_password"] not in result.stdout
              and DUMMIES["weex_dir_password"] not in result.stdout)
        before = pairs
        dotfile.rename(home / ".weexrc.broken")
        broken = run_cli(home, "--only", "weex", "--json")
        after = {(Path(f["path"]).name, f["pattern"]) for f in json.loads(broken.stdout)["findings"]}
        check("breaking weex dotfile path removes its pair",
              (before - after) == {(".weexrc", "generic_assignment")})
        weex_dir.rename(home / ".weex.broken")
        empty = run_cli(home, "--only", "weex", "--json")
        check("breaking weex paths makes --only weex empty",
              empty.returncode == 0
              and not json.loads(empty.stdout)["findings"])


def test_w3m() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        w3m_dir = home / ".w3m"
        w3m_dir.mkdir(parents=True)
        passwd = w3m_dir / "passwd"
        passwd.write_text(
            "machine example.com\n"
            "port 443\n"
            "login alice\n"
            "passwd " + DUMMIES["w3m_password"] + "\n",
            encoding="utf-8")
        result = run_cli(home, "--only", "w3m", "--json")
        if result.returncode not in (0, 1):
            check("--only w3m accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        pairs = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        check("w3m detects the password in the passwd file",
              result.returncode == 1
              and ("passwd", "w3m_password") in pairs)
        check("w3m values are masked",
              DUMMIES["w3m_password"] not in result.stdout)
        passwd.rename(w3m_dir / "passwd.broken")
        empty = run_cli(home, "--only", "w3m", "--json")
        check("breaking w3m path makes --only w3m empty",
              empty.returncode == 0
              and not json.loads(empty.stdout)["findings"])


def test_visidata_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        visidata_dir = home / ".local" / "share" / "visidata"
        visidata_dir.mkdir(parents=True)
        hist = visidata_dir / "input_history.jsonl"
        hist.write_text(
            '"postgres://appuser:'
            + DUMMIES["visidata_history_uri_password"]
            + '@db.example.invalid:5432/app"\n'
            'api_key = "'
            + DUMMIES["visidata_history_api_key"]
            + '"\n'
            "sum(col('amount'))\n",
            encoding="utf-8")
        result = run_cli(home, "--only", "visidata-history", "--json")
        if result.returncode not in (0, 1):
            check("--only visidata-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        du = [f for f in findings if f["pattern"] == "database_connection_url"]
        ga = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("visidata-history detects the connection-string password and the API key assignment",
              result.returncode == 1 and len(du) == 1 and len(ga) == 1
              and all(Path(f["path"]).name == "input_history.jsonl" for f in findings))
        check("visidata-history values are masked",
              DUMMIES["visidata_history_uri_password"] not in result.stdout
              and DUMMIES["visidata_history_api_key"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist.rename(visidata_dir / "input_history.jsonl.broken")
        broken = run_cli(home, "--only", "visidata-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"]) for f in json.loads(broken.stdout)["findings"]}
        check("breaking visidata-history paths removes the expected pairs",
              (before - after) == {("input_history.jsonl", "database_connection_url"), ("input_history.jsonl", "generic_assignment")})
        check("breaking visidata-history paths makes --only visidata-history empty",
              broken.returncode == 0 and not after)


def test_winscp() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        cfgdir = home / "AppData" / "Roaming"
        cfgdir.mkdir(parents=True)
        cfg = cfgdir / "WinSCP.ini"
        cfg.write_text(
            "[Sessions\\fixture]\n"
            "HostName=example.com\n"
            "UserName=fixtureuser\n"
            "Password=" + DUMMIES["winscp_session_password"] + "\n",
            encoding="utf-8")
        result = run_cli(home, "--only", "winscp", "--json")
        if result.returncode not in (0, 1):
            check("--only winscp accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        ga = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("winscp detects the stored session password",
              result.returncode == 1 and len(ga) == 1 and ga[0]["count"] == 1
              and all(Path(f["path"]).name == "WinSCP.ini" for f in findings))
        check("winscp values are masked",
              DUMMIES["winscp_session_password"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        cfg.rename(cfgdir / "WinSCP.ini.broken")
        broken = run_cli(home, "--only", "winscp", "--json")
        after = {(Path(f["path"]).name, f["pattern"]) for f in json.loads(broken.stdout)["findings"]}
        check("breaking winscp paths removes the expected pairs",
              (before - after) == {("WinSCP.ini", "generic_assignment")})
        check("breaking winscp paths makes --only winscp empty",
              broken.returncode == 0 and not after)


def test_mremoteng() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        cfgdir = home / "AppData" / "Roaming" / "mRemoteNG"
        cfgdir.mkdir(parents=True)
        cfg = cfgdir / "confCons.xml"
        cfg.write_text(
            '<Connections Name="Connections">\n'
            '<Node Name="fixture" Type="Connection" '
            'Hostname="example.com" Username="fixtureuser" '
            'Password="' + DUMMIES["mremoteng_connection_password"] + '" />\n'
            "</Connections>\n",
            encoding="utf-8")
        result = run_cli(home, "--only", "mremoteng", "--json")
        if result.returncode not in (0, 1):
            check("--only mremoteng accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        ga = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("mremoteng detects the stored connection password",
              result.returncode == 1 and len(ga) == 1 and ga[0]["count"] == 1
              and all(Path(f["path"]).name == "confCons.xml" for f in findings))
        check("mremoteng values are masked",
              DUMMIES["mremoteng_connection_password"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        cfg.rename(cfgdir / "confCons.xml.broken")
        broken = run_cli(home, "--only", "mremoteng", "--json")
        after = {(Path(f["path"]).name, f["pattern"]) for f in json.loads(broken.stdout)["findings"]}
        check("breaking mremoteng paths removes the expected pairs",
              (before - after) == {("confCons.xml", "generic_assignment")})
        check("breaking mremoteng paths makes --only mremoteng empty",
              broken.returncode == 0 and not after)


def test_duplicacy() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        cfgdir = home / ".duplicacy"
        cfgdir.mkdir(parents=True)
        cfg = cfgdir / "preferences"
        cfg.write_text(
        '[\n'
        '  {\n'
        '    "name": "default",\n'
        '    "id": "fixture-repo",\n'
        '    "repository": "/home/fixture/Documents",\n'
        '    "storage": "s3:s3.example.com/fixture-bucket",\n'
        '    "encrypted": true,\n'
        '    "keys": {\n'
        '      "password": "' + DUMMIES["duplicacy_storage_password"] + '",\n'
        '      "s3_id": "' + DUMMIES["duplicacy_s3_id"] + '",\n'
        '      "s3_secret": "' + DUMMIES["duplicacy_s3_secret"] + '",\n'
        '      "b2_key": "' + DUMMIES["duplicacy_b2_key"] + '",\n'
        '      "azure_key": "' + DUMMIES["duplicacy_azure_key"] + '"\n'
        "    }\n"
        "  }\n"
        "]\n",
            encoding="utf-8")
        result = run_cli(home, "--only", "duplicacy", "--json")
        if result.returncode not in (0, 1):
            check("--only duplicacy accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        ga = [f for f in findings if f["pattern"] == "generic_assignment"]
        aws = [f for f in findings if f["pattern"] == "aws_access_key_id"]
        gp = [f for f in findings if f["pattern"] == "gallerydl_password"]
        ck = [f for f in findings if f["pattern"] == "duplicacy_cloud_key"]
        check("duplicacy detects the stored password, s3 secret/id and cloud keys",
              result.returncode == 1 and len(ga) == 1 and ga[0]["count"] == 2
              and len(aws) == 1 and aws[0]["count"] == 1
              and len(gp) == 1 and gp[0]["count"] == 1
              and len(ck) == 1 and ck[0]["count"] == 2
              and all(Path(f["path"]).name == "preferences" for f in findings))
        check("duplicacy values are masked",
              DUMMIES["duplicacy_storage_password"] not in result.stdout
              and DUMMIES["duplicacy_s3_id"] not in result.stdout
              and DUMMIES["duplicacy_s3_secret"] not in result.stdout
              and DUMMIES["duplicacy_b2_key"] not in result.stdout
              and DUMMIES["duplicacy_azure_key"] not in result.stdout)
        check("duplicacy pattern is path guarded",
              "duplicacy_cloud_key" not in trace_leftover.scan_bytes(
                  cfg.read_bytes(), ".codex/records.jsonl"))
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        cfg.rename(cfgdir / "preferences.broken")
        broken = run_cli(home, "--only", "duplicacy", "--json")
        after = {(Path(f["path"]).name, f["pattern"]) for f in json.loads(broken.stdout)["findings"]}
        check("breaking duplicacy paths removes the expected pairs",
              (before - after) == {("preferences", "generic_assignment"),
                                   ("preferences", "aws_access_key_id"),
                                   ("preferences", "gallerydl_password"),
                                   ("preferences", "duplicacy_cloud_key")})
        check("breaking duplicacy paths makes --only duplicacy empty",
              broken.returncode == 0 and not after)


def test_spotdl() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        cfgdir = home / ".config" / "spotdl"
        cfgdir.mkdir(parents=True)
        cfg = cfgdir / "config.json"
        cfg.write_text(
            "{\n"
            '  "client_id": "dummyclientid123456",\n'
            '  "client_secret": "' + DUMMIES["spotdl_client_secret"] + '"\n'
            "}\n",
            encoding="utf-8")
        result = run_cli(home, "--only", "spotdl", "--json")
        if result.returncode not in (0, 1):
            check("--only spotdl accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        ga = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("spotdl detects the plaintext client secret",
              result.returncode == 1 and len(ga) == 1 and ga[0]["count"] == 1
              and all(Path(f["path"]).name == "config.json" for f in findings))
        check("spotdl values are masked",
              DUMMIES["spotdl_client_secret"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        cfg.rename(cfgdir / "config.json.broken")
        broken = run_cli(home, "--only", "spotdl", "--json")
        after = {(Path(f["path"]).name, f["pattern"]) for f in json.loads(broken.stdout)["findings"]}
        check("breaking spotdl paths removes the expected pairs",
              ("config.json", "generic_assignment") in (before - after))
        check("breaking spotdl paths makes --only spotdl empty",
              broken.returncode == 0 and not after)
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        legacy = home / ".spotdl"
        legacy.mkdir(parents=True)
        (legacy / "config.json").write_text(
            "{\n"
            '  "client_secret": "' + DUMMIES["spotdl_client_secret"] + '"\n'
            "}\n",
            encoding="utf-8")
        leg = run_cli(home, "--only", "spotdl", "--json")
        check("spotdl legacy ~/.spotdl/config.json is scanned",
              leg.returncode == 1
              and json.loads(leg.stdout)["findings"] != [])
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        cfgdir = home / ".config" / "spotdl"
        cfgdir.mkdir(parents=True)
        (cfgdir / "config.json").write_text(
            "{\n"
            '  "output": "{title} - {artist}",\n'
            '  "format": "mp3"\n'
            "}\n",
            encoding="utf-8")
        clean = run_cli(home, "--only", "spotdl", "--json")
        check("spotdl config without a secret does not fire",
              clean.returncode == 0
              and json.loads(clean.stdout)["findings"] == [])


def test_openvpn() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        cfgdir = home / ".config" / "openvpn"
        cfgdir.mkdir(parents=True)
        cfg = cfgdir / "client.ovpn"
        cfg.write_text(
            "client\n"
            "dev tun\n"
            "proto udp\n"
            "remote vpn.example.com 1194\n"
            "<key>\n"
            + DUMMIES["private_key_block"] + "\n"
            "-----END PRIVATE KEY-----\n"
            "</key>\n",
            encoding="utf-8")
        result = run_cli(home, "--only", "openvpn", "--json")
        if result.returncode not in (0, 1):
            check("--only openvpn accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        pk = [f for f in findings if f["pattern"] == "private_key_block"]
        check("openvpn detects the embedded private key",
              result.returncode == 1 and len(pk) == 1 and pk[0]["count"] == 1
              and all(Path(f["path"]).name == "client.ovpn" for f in findings))
        check("openvpn key material is masked",
              DUMMIES["private_key_block"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        cfg.rename(cfgdir / "client.ovpn.broken")
        broken = run_cli(home, "--only", "openvpn", "--json")
        after = {(Path(f["path"]).name, f["pattern"]) for f in json.loads(broken.stdout)["findings"]}
        check("breaking openvpn paths removes the expected pairs",
              (before - after) == {("client.ovpn", "private_key_block")})
        check("breaking openvpn paths makes --only openvpn empty",
              broken.returncode == 0 and not after)
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        cfgdir = home / ".config" / "openvpn"
        cfgdir.mkdir(parents=True)
        (cfgdir / "client.ovpn").write_text(
            "client\n"
            "dev tun\n"
            "proto udp\n"
            "remote vpn.example.com 1194\n"
            "<ca>\n"
            "-----BEGIN CERTIFICATE-----\n"
            "-----END CERTIFICATE-----\n"
            "</ca>\n"
            "key client.key\n",
            encoding="utf-8")
        clean = run_cli(home, "--only", "openvpn", "--json")
        check("openvpn profiles without embedded secrets do not fire",
              clean.returncode == 0
              and json.loads(clean.stdout)["findings"] == [])


def test_lakefs() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        cfg = home / ".lakectl.yaml"
        cfg.write_text(
            'credentials:\n'
            '  access_key_id: ' + DUMMIES["lakefs_access_key_id"] + '\n'
            '  secret_access_key: ' + DUMMIES["lakefs_secret_access_key"] + '\n'
            'server:\n'
            '  endpoint_url: "http://localhost:8000"\n',
            encoding="utf-8")
        result = run_cli(home, "--only", "lakefs", "--json")
        if result.returncode not in (0, 1):
            check("--only lakefs accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        ak = [f for f in findings if f["pattern"] == "aws_access_key_id"]
        check("lakefs detects the access key pair",
              result.returncode == 1 and len(ak) == 1 and ak[0]["count"] == 1
              and all(Path(f["path"]).name == ".lakectl.yaml" for f in findings))
        check("lakefs credentials are masked",
              DUMMIES["lakefs_access_key_id"] not in result.stdout
              and DUMMIES["lakefs_secret_access_key"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        cfg.rename(home / ".lakectl.yaml.broken")
        broken = run_cli(home, "--only", "lakefs", "--json")
        after = {(Path(f["path"]).name, f["pattern"]) for f in json.loads(broken.stdout)["findings"]}
        check("breaking lakefs paths removes the expected pairs",
              (before - after) == {(".lakectl.yaml", "aws_access_key_id"),
                                   (".lakectl.yaml", "generic_assignment")})
        check("breaking lakefs paths makes --only lakefs empty",
              broken.returncode == 0 and not after)
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        (home / ".lakectl.yaml").write_text(
            'server:\n'
            '  endpoint_url: "http://localhost:8000"\n',
            encoding="utf-8")
        clean = run_cli(home, "--only", "lakefs", "--json")
        check("lakectl config without credentials does not fire",
              clean.returncode == 0
              and json.loads(clean.stdout)["findings"] == [])


def test_clevercloud() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        cfgdir = home / ".config" / "clever-cloud"
        cfgdir.mkdir(parents=True)
        cfg = cfgdir / "clever-tools.json"
        cfg.write_text(
            '{\n'
            '  "profiles": [\n'
            '    {"alias": "default",\n'
            '     "token": "' + DUMMIES["clevercloud_token"] + '",\n'
            '     "secret": "' + DUMMIES["clevercloud_secret"] + '"}\n'
            '  ]\n'
            '}\n',
            encoding="utf-8")
        result = run_cli(home, "--only", "clevercloud", "--json")
        if result.returncode not in (0, 1):
            check("--only clevercloud accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        ga = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("clevercloud detects the token and secret pair",
              result.returncode == 1 and len(ga) == 1 and ga[0]["count"] == 2
              and all(Path(f["path"]).name == "clever-tools.json" for f in findings))
        check("clevercloud credentials are masked",
              DUMMIES["clevercloud_token"] not in result.stdout
              and DUMMIES["clevercloud_secret"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        cfg.rename(cfgdir / "clever-tools.json.broken")
        broken = run_cli(home, "--only", "clevercloud", "--json")
        after = {(Path(f["path"]).name, f["pattern"]) for f in json.loads(broken.stdout)["findings"]}
        check("breaking clevercloud paths removes the expected pairs",
              (before - after) == {("clever-tools.json", "generic_assignment")})
        check("breaking clevercloud paths makes --only clevercloud empty",
              broken.returncode == 0 and not after)
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        cfgdir = home / ".config" / "clever-cloud"
        cfgdir.mkdir(parents=True)
        (cfgdir / "clever-tools.json").write_text(
            '{"profiles": [{"alias": "default"}]}\n',
            encoding="utf-8")
        clean = run_cli(home, "--only", "clevercloud", "--json")
        check("clever-tools config without credentials does not fire",
              clean.returncode == 0
              and json.loads(clean.stdout)["findings"] == [])


def test_serverless() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        cfg = home / ".serverlessrc"
        cfg.write_text(
            '{\n'
            '  "accessKeys": {"myorg": "' + DUMMIES["serverless_access_key"] + '"},\n'
            '  "licenseKeys": {"myorg": "' + DUMMIES["serverless_license_key"] + '"}\n'
            '}\n',
            encoding="utf-8")
        result = run_cli(home, "--only", "serverless", "--json")
        if result.returncode not in (0, 1):
            check("--only serverless accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        sk = [f for f in findings if f["pattern"] == "serverless_rc_key"]
        check("serverless detects the access key and license key pair",
              result.returncode == 1 and len(sk) == 1 and sk[0]["count"] == 2
              and all(Path(f["path"]).name == ".serverlessrc" for f in findings))
        check("serverless credentials are masked",
              DUMMIES["serverless_access_key"] not in result.stdout
              and DUMMIES["serverless_license_key"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        cfg.rename(home / ".serverlessrc.broken")
        broken = run_cli(home, "--only", "serverless", "--json")
        after = {(Path(f["path"]).name, f["pattern"]) for f in json.loads(broken.stdout)["findings"]}
        check("breaking serverless paths removes the expected pairs",
              (before - after) == {(".serverlessrc", "serverless_rc_key")})
        check("breaking serverless paths makes --only serverless empty",
              broken.returncode == 0 and not after)
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        (home / ".serverlessrc").write_text(
            '{\n'
            '  "frameworkVersion": "4.0.0",\n'
            '  "userId": "12345"\n'
            '}\n',
            encoding="utf-8")
        clean = run_cli(home, "--only", "serverless", "--json")
        check("serverless rc without credentials does not fire",
              clean.returncode == 0
              and json.loads(clean.stdout)["findings"] == [])


def test_ionic() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        cfgdir = home / ".ionic"
        cfgdir.mkdir(parents=True)
        cfg = cfgdir / "config.json"
        cfg.write_text(
            '{\n'
            '  "tokens": {\n'
            '    "telemetry": "' + DUMMIES["ionic_telemetry_token"] + '",\n'
            '    "user": "' + DUMMIES["ionic_user_token"] + '"\n'
            '  },\n'
            '  "user": {"id": "12345", "email": "dev@example.com"}\n'
            '}\n',
            encoding="utf-8")
        result = run_cli(home, "--only", "ionic", "--json")
        if result.returncode not in (0, 1):
            check("--only ionic accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        it = [f for f in findings if f["pattern"] == "ionic_user_token"]
        check("ionic detects the user token",
              result.returncode == 1 and len(it) == 1 and it[0]["count"] == 1
              and all(Path(f["path"]).name == "config.json" for f in findings))
        check("ionic credentials are masked",
              DUMMIES["ionic_user_token"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        cfg.rename(cfgdir / "config.json.broken")
        broken = run_cli(home, "--only", "ionic", "--json")
        after = {(Path(f["path"]).name, f["pattern"]) for f in json.loads(broken.stdout)["findings"]}
        check("breaking ionic paths removes the expected pairs",
              (before - after) == {("config.json", "ionic_user_token")})
        check("breaking ionic paths makes --only ionic empty",
              broken.returncode == 0 and not after)
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        cfgdir = home / ".ionic"
        cfgdir.mkdir(parents=True)
        (cfgdir / "config.json").write_text(
            '{\n'
            '  "user": {"id": "12345", "email": "dev@example.com"},\n'
            '  "telemetry": true\n'
            '}\n',
            encoding="utf-8")
        clean = run_cli(home, "--only", "ionic", "--json")
        check("ionic config without credentials does not fire",
              clean.returncode == 0
              and json.loads(clean.stdout)["findings"] == [])


def test_astra() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        cfg = home / ".astrarc"
        cfg.write_text(
            "[default]\n"
            "ASTRA_DB_APPLICATION_TOKEN=" + DUMMIES["astra_token"] + "\n",
            encoding="utf-8")
        result = run_cli(home, "--only", "astra", "--json")
        if result.returncode not in (0, 1):
            check("--only astra accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        at = [f for f in findings if f["pattern"] == "astra_application_token"]
        check("astra detects the application token",
              result.returncode == 1 and len(at) == 1 and at[0]["count"] == 1
              and all(Path(f["path"]).name == ".astrarc" for f in findings))
        check("astra credentials are masked",
              DUMMIES["astra_token"] not in result.stdout)
        cfg.rename(home / ".astrarc.broken")
        broken = run_cli(home, "--only", "astra", "--json")
        check("breaking the astra path makes --only astra empty",
              broken.returncode == 0
              and json.loads(broken.stdout)["findings"] == [])
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        cfgdir = home / ".config" / "astra"
        cfgdir.mkdir(parents=True)
        (cfgdir / ".astrarc").write_text(
            "[default]\n"
            "ASTRA_DB_APPLICATION_TOKEN=" + DUMMIES["astra_token"] + "\n",
            encoding="utf-8")
        xdg = run_cli(home, "--only", "astra", "--json")
        at = [f for f in json.loads(xdg.stdout)["findings"]
              if f["pattern"] == "astra_application_token"]
        check("astra scans the XDG config location",
              xdg.returncode == 1 and len(at) == 1 and at[0]["count"] == 1)
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        (home / ".astrarc").write_text(
            "[default]\nlabel = work\n",
            encoding="utf-8")
        clean = run_cli(home, "--only", "astra", "--json")
        check("astra file without credentials does not fire",
              clean.returncode == 0
              and json.loads(clean.stdout)["findings"] == [])


def test_storj() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        cfgdir = home / ".config" / "storj" / "uplink"
        cfgdir.mkdir(parents=True)
        cfg = cfgdir / "access.json"
        cfg.write_text(
            '{\n'
            '\t"Default": "default",\n'
            '\t"Accesses": {\n'
            '\t\t"default": "' + DUMMIES["storj_access_grant"] + '"\n'
            '\t}\n'
            '}\n',
            encoding="utf-8")
        result = run_cli(home, "--only", "storj", "--json")
        if result.returncode not in (0, 1):
            check("--only storj accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        sg = [f for f in findings if f["pattern"] == "storj_access_grant"]
        check("storj detects the access grant",
              result.returncode == 1 and len(sg) == 1 and sg[0]["count"] == 1
              and all(Path(f["path"]).name == "access.json" for f in findings))
        check("storj credentials are masked",
              DUMMIES["storj_access_grant"] not in result.stdout)
        cfg.rename(cfgdir / "access.json.broken")
        broken = run_cli(home, "--only", "storj", "--json")
        check("breaking the storj path makes --only storj empty",
              broken.returncode == 0
              and json.loads(broken.stdout)["findings"] == [])
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        legacydir = home / ".local" / "share" / "storj" / "uplink"
        legacydir.mkdir(parents=True)
        (legacydir / "config.yaml").write_text(
            "access: default\n"
            "accesses:\n"
            "  default: " + DUMMIES["storj_access_grant"] + "\n",
            encoding="utf-8")
        legacy = run_cli(home, "--only", "storj", "--json")
        sg = [f for f in json.loads(legacy.stdout)["findings"]
              if f["pattern"] == "storj_access_grant"]
        check("storj scans the legacy config.yaml location",
              legacy.returncode == 1 and len(sg) == 1 and sg[0]["count"] == 1)
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        macdir = home / "Library" / "Application Support" / "Storj" / "Uplink"
        macdir.mkdir(parents=True)
        (macdir / "access.json").write_text(
            '{\n'
            '\t"Default": "default",\n'
            '\t"Accesses": {\n'
            '\t\t"default": "' + DUMMIES["storj_access_grant"] + '"\n'
            '\t}\n'
            '}\n',
            encoding="utf-8")
        mac = run_cli(home, "--only", "storj", "--json")
        sg = [f for f in json.loads(mac.stdout)["findings"]
              if f["pattern"] == "storj_access_grant"]
        check("storj scans the macOS config location",
              mac.returncode == 1 and len(sg) == 1 and sg[0]["count"] == 1)
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        cfgdir = home / ".config" / "storj" / "uplink"
        cfgdir.mkdir(parents=True)
        (cfgdir / "access.json").write_text(
            '{\n\t"Default": "default",\n\t"Accesses": {}\n}\n',
            encoding="utf-8")
        clean = run_cli(home, "--only", "storj", "--json")
        check("storj file without credentials does not fire",
              clean.returncode == 0
              and json.loads(clean.stdout)["findings"] == [])


def test_replicate() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        cfgdir = home / ".config" / "replicate"
        cfgdir.mkdir(parents=True)
        cfg = cfgdir / "hosts"
        cfg.write_text(
            "api.replicate.com:\n"
            "    token: " + DUMMIES["replicate_api_token"] + "\n",
            encoding="utf-8")
        result = run_cli(home, "--only", "replicate", "--json")
        if result.returncode not in (0, 1):
            check("--only replicate accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        rt = [f for f in findings if f["pattern"] == "replicate_api_token"]
        check("replicate detects the API token",
              result.returncode == 1 and len(rt) == 1 and rt[0]["count"] == 1
              and all(Path(f["path"]).name == "hosts" for f in findings))
        check("replicate credentials are masked",
              DUMMIES["replicate_api_token"] not in result.stdout)
        cfg.rename(cfgdir / "hosts.broken")
        broken = run_cli(home, "--only", "replicate", "--json")
        check("breaking the replicate path makes --only replicate empty",
              broken.returncode == 0
              and json.loads(broken.stdout)["findings"] == [])
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        cfgdir = home / ".config" / "replicate"
        cfgdir.mkdir(parents=True)
        (cfgdir / "hosts").write_text(
            "api.replicate.com:\n"
            "    token: \n",
            encoding="utf-8")
        clean = run_cli(home, "--only", "replicate", "--json")
        check("replicate file without credentials does not fire",
              clean.returncode == 0
              and json.loads(clean.stdout)["findings"] == [])


def test_teleport() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        keydir = home / ".tsh" / "keys" / "teleport.example.com"
        keydir.mkdir(parents=True)
        sshkey = keydir / "alice"
        sshkey.write_text(
            "-----BEGIN OPENSSH PRIVATE KEY-----\n"
            + DUMMIES["teleport_key_body"] + "\n"
            "-----END OPENSSH PRIVATE KEY-----\n",
            encoding="utf-8")
        (keydir / "alice.key").write_text(
            "-----BEGIN PRIVATE KEY-----\n"
            + DUMMIES["teleport_key_body"] + "\n"
            "-----END PRIVATE KEY-----\n",
            encoding="utf-8")
        (keydir / "alice.pub").write_text(
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDummy alice@host\n",
            encoding="utf-8")
        result = run_cli(home, "--only", "teleport", "--json")
        if result.returncode not in (0, 1):
            check("--only teleport accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        pk = [f for f in findings if f["pattern"] == "private_key_block"]
        check("teleport detects the SSH and TLS private keys",
              result.returncode == 1 and len(pk) == 2
              and all(f["count"] == 1 for f in pk)
              and {Path(f["path"]).name for f in findings}
              == {"alice", "alice.key"})
        check("teleport key material is masked",
              DUMMIES["teleport_key_body"] not in result.stdout)
        (home / ".tsh" / "keys").rename(home / ".tsh" / "keys.broken")
        broken = run_cli(home, "--only", "teleport", "--json")
        check("breaking the teleport keys path makes --only teleport empty",
              broken.returncode == 0
              and json.loads(broken.stdout)["findings"] == [])
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        keydir = home / ".tsh" / "keys" / "teleport.example.com"
        keydir.mkdir(parents=True)
        (keydir / "alice.pub").write_text(
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDummy alice@host\n",
            encoding="utf-8")
        (keydir / "alice.crt").write_text(
            "-----BEGIN CERTIFICATE-----\n"
            + "Ce" * 32 + "\n"
            "-----END CERTIFICATE-----\n",
            encoding="utf-8")
        clean = run_cli(home, "--only", "teleport", "--json")
        check("teleport public material without private keys does not fire",
              clean.returncode == 0
              and json.loads(clean.stdout)["findings"] == [])


def test_terminus() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        tokens_dir = home / ".terminus" / "cache" / "tokens"
        tokens_dir.mkdir(parents=True)
        token_file = tokens_dir / "fixture@example.com"
        token_file.write_text(
            "{\n"
            '    "token": "' + DUMMIES["terminus_token"] + '",\n'
            '    "email": "fixture@example.com"\n'
            "}\n",
            encoding="utf-8")
        result = run_cli(home, "--only", "terminus", "--json")
        if result.returncode not in (0, 1):
            check("--only terminus accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        ga = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("terminus detects the saved machine token",
              result.returncode == 1 and len(ga) == 1 and ga[0]["count"] == 1
              and all(Path(f["path"]).name == "fixture@example.com" for f in findings))
        check("terminus machine token is masked",
              DUMMIES["terminus_token"] not in result.stdout)
        token_file.rename(home / "fixture@example.com.broken")
        broken = run_cli(home, "--only", "terminus", "--json")
        check("breaking the terminus token path makes --only terminus empty",
              broken.returncode == 0
              and json.loads(broken.stdout)["findings"] == [])
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        tokens_dir = home / ".terminus" / "cache" / "tokens"
        tokens_dir.mkdir(parents=True)
        (tokens_dir / "fixture@example.com").write_text(
            "{\n"
            '    "email": "fixture@example.com"\n'
            "}\n",
            encoding="utf-8")
        clean = run_cli(home, "--only", "terminus", "--json")
        check("terminus file without a token does not fire",
              clean.returncode == 0
              and json.loads(clean.stdout)["findings"] == [])


def test_truss() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        config_file = home / ".trussrc"
        config_file.write_text(
            "[baseten]\n"
            "remote_url = https://app.baseten.co\n"
            "api_key = " + DUMMIES["truss_api_key"] + "\n",
            encoding="utf-8")
        result = run_cli(home, "--only", "truss", "--json")
        if result.returncode not in (0, 1):
            check("--only truss accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        ga = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("truss detects the stored api key",
              result.returncode == 1 and len(ga) == 1 and ga[0]["count"] == 1
              and all(Path(f["path"]).name == ".trussrc" for f in findings))
        check("truss api key is masked",
              DUMMIES["truss_api_key"] not in result.stdout)
        config_file.rename(home / ".trussrc.broken")
        broken = run_cli(home, "--only", "truss", "--json")
        check("breaking the truss config path makes --only truss empty",
              broken.returncode == 0
              and json.loads(broken.stdout)["findings"] == [])
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        (home / ".trussrc").write_text(
            "[baseten]\nremote_url = https://app.baseten.co\n",
            encoding="utf-8")
        clean = run_cli(home, "--only", "truss", "--json")
        check("truss file without a secret does not fire",
              clean.returncode == 0
              and json.loads(clean.stdout)["findings"] == [])


def test_mmctl() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        mmctl_dir = home / ".config" / "mmctl"
        mmctl_dir.mkdir(parents=True)
        config_file = mmctl_dir / "config"
        config_file.write_text(
            "{\n"
            '    "local": {\n'
            '        "name": "local",\n'
            '        "username": "sysadmin",\n'
            '        "authToken": "' + DUMMIES["mmctl_auth_token"] + '",\n'
            '        "authMethod": "T",\n'
            '        "instanceUrl": "https://chat.example.com",\n'
            '        "active": true\n'
            "    }\n"
            "}\n",
            encoding="utf-8")
        result = run_cli(home, "--only", "mmctl", "--json")
        if result.returncode not in (0, 1):
            check("--only mmctl accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        ga = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("mmctl detects the stored auth token",
              result.returncode == 1 and len(ga) == 1 and ga[0]["count"] == 1
              and all(Path(f["path"]).name == "config" for f in findings))
        check("mmctl auth token is masked",
              DUMMIES["mmctl_auth_token"] not in result.stdout)
        config_file.rename(mmctl_dir / "config.broken")
        broken = run_cli(home, "--only", "mmctl", "--json")
        check("breaking the mmctl config path makes --only mmctl empty",
              broken.returncode == 0
              and json.loads(broken.stdout)["findings"] == [])
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        mmctl_dir = home / ".config" / "mmctl"
        mmctl_dir.mkdir(parents=True)
        (mmctl_dir / "config").write_text(
            "{\n"
            '    "local": {\n'
            '        "name": "local",\n'
            '        "username": "sysadmin",\n'
            '        "authToken": "",\n'
            '        "authMethod": "T",\n'
            '        "instanceUrl": "https://chat.example.com",\n'
            '        "active": true\n'
            "    }\n"
            "}\n",
            encoding="utf-8")
        clean = run_cli(home, "--only", "mmctl", "--json")
        check("mmctl file without a secret does not fire",
              clean.returncode == 0
              and json.loads(clean.stdout)["findings"] == [])


def test_madonctl() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        madonctl_dir = home / ".config" / "madonctl"
        madonctl_dir.mkdir(parents=True)
        config_file = madonctl_dir / "madonctl.yaml"
        config_file.write_text(
            "default:\n"
            "  instance: https://mastodon.social\n"
            "  login: user@example.com\n"
            '  access_token: "' + DUMMIES["madonctl_access_token"] + '"\n',
            encoding="utf-8")
        result = run_cli(home, "--only", "madonctl", "--json")
        if result.returncode not in (0, 1):
            check("--only madonctl accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        ga = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("madonctl detects the stored access token",
              result.returncode == 1 and len(ga) == 1 and ga[0]["count"] == 1
              and all(Path(f["path"]).name == "madonctl.yaml" for f in findings))
        check("madonctl access token is masked",
              DUMMIES["madonctl_access_token"] not in result.stdout)
        config_file.rename(madonctl_dir / "madonctl.yaml.broken")
        broken = run_cli(home, "--only", "madonctl", "--json")
        check("breaking the madonctl config path makes --only madonctl empty",
              broken.returncode == 0
              and json.loads(broken.stdout)["findings"] == [])
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        madonctl_dir = home / ".config" / "madonctl"
        madonctl_dir.mkdir(parents=True)
        (madonctl_dir / "madonctl.yaml").write_text(
            "default:\n"
            "  instance: https://mastodon.social\n"
            "  login: user@example.com\n",
            encoding="utf-8")
        clean = run_cli(home, "--only", "madonctl", "--json")
        check("madonctl file without a secret does not fire",
              clean.returncode == 0
              and json.loads(clean.stdout)["findings"] == [])


def test_vastai() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        key_dir = home / ".config" / "vastai"
        key_dir.mkdir(parents=True)
        key_file = key_dir / "vast_api_key"
        key_file.write_text(
            DUMMIES["vastai_api_key"] + "\n",
            encoding="utf-8")
        legacy_file = home / ".vast_api_key"
        legacy_file.write_text(
            DUMMIES["vastai_api_key"] + "\n",
            encoding="utf-8")
        result = run_cli(home, "--only", "vastai", "--json")
        if result.returncode not in (0, 1):
            check("--only vastai accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "vastai_api_key"]
        check("vastai detects the stored API keys in both documented files",
              result.returncode == 1 and len(matches) == 2
              and all(f["count"] == 1 for f in matches)
              and {Path(f["path"]).name for f in matches} == {"vast_api_key", ".vast_api_key"})
        check("vastai API key is masked",
              DUMMIES["vastai_api_key"] not in result.stdout)
        key_file.rename(key_dir / "vast_api_key.broken")
        legacy_file.rename(home / ".vast_api_key.broken")
        broken = run_cli(home, "--only", "vastai", "--json")
        check("breaking the vastai key file paths makes --only vastai empty",
              broken.returncode == 0
              and json.loads(broken.stdout)["findings"] == [])
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        key_dir = home / ".config" / "vastai"
        key_dir.mkdir(parents=True)
        (key_dir / "vast_api_key").write_text(
            "not-a-hex-key\n",
            encoding="utf-8")
        clean = run_cli(home, "--only", "vastai", "--json")
        check("vast_api_key without a hex key does not fire",
              clean.returncode == 0
              and json.loads(clean.stdout)["findings"] == [])


def test_chainctl() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        audience = home / ".cache" / "chainguard" / "https---console-api.enforce.dev"
        audience.mkdir(parents=True)
        oidc = audience / "oidc-token"
        oidc.write_text(
        DUMMIES["jwt_token"] + "\n",
            encoding="utf-8")
        (audience / "refresh-token").write_text(
        DUMMIES["jwt_token"] + "\n",
            encoding="utf-8")
        families = home / ".cache" / "chainguard" / ".refresh-families"
        families.mkdir(parents=True)
        (families / "refresh-family-fixture").write_text(
        DUMMIES["jwt_token"] + "\n",
            encoding="utf-8")
        result = run_cli(home, "--only", "chainctl", "--json")
        if result.returncode not in (0, 1):
            check("--only chainctl accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "jwt"]
        check("chainctl detects the cached access and refresh tokens",
              result.returncode == 1 and len(matches) == 3
              and all(f["count"] == 1 for f in matches)
              and {Path(f["path"]).name for f in matches}
              == {"oidc-token", "refresh-token", "refresh-family-fixture"})
        check("chainctl tokens are masked",
              DUMMIES["jwt_token"] not in result.stdout)
        oidc.rename(audience / "oidc-token.broken")
        broken = run_cli(home, "--only", "chainctl", "--json")
        broken_matches = [f for f in json.loads(broken.stdout)["findings"]
                          if f["pattern"] == "jwt"]
        check("breaking the chainctl oidc-token path drops that finding",
              broken.returncode == 1 and len(broken_matches) == 2
              and {Path(f["path"]).name for f in broken_matches}
              == {"refresh-token", "refresh-family-fixture"})
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        audience = home / ".cache" / "chainguard" / "https---console-api.enforce.dev"
        audience.mkdir(parents=True)
        (audience / "oidc-token").write_text(
            "not-a-token\n",
            encoding="utf-8")
        clean = run_cli(home, "--only", "chainctl", "--json")
        check("chainctl oidc-token without a token value does not fire",
              clean.returncode == 0
              and json.loads(clean.stdout)["findings"] == [])


def test_ossutil() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        config = home / ".ossutilconfig"
        config.write_text(
            "[Credentials]\n"
            "language=EN\n"
            "endpoint=oss-cn-hangzhou.aliyuncs.com\n"
            "accessKeyID=fixture-id\n"
            "accessKeySecret=" +
        DUMMIES["generic_assignment"] + "\n"            "stsToken=\n",
            encoding="utf-8")
        result = run_cli(home, "--only", "ossutil", "--json")
        if result.returncode not in (0, 1):
            check("--only ossutil accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("ossutil detects the stored AccessKey secret",
              result.returncode == 1 and len(matches) == 1
              and matches[0]["count"] == 1
              and Path(matches[0]["path"]).name == ".ossutilconfig")
        check("ossutil AccessKey secret is masked",
              DUMMIES["generic_assignment"] not in result.stdout)
        config.rename(home / ".ossutilconfig.broken")
        broken = run_cli(home, "--only", "ossutil", "--json")
        check("breaking the ossutil config path drops the finding",
              broken.returncode == 0
              and json.loads(broken.stdout)["findings"] == [])
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        (home / ".ossutilconfig").write_text(
            "[Credentials]\n"
            "accessKeyID=fixture-id\n"
            "accessKeySecret=not-a-secret\n",
            encoding="utf-8")
        clean = run_cli(home, "--only", "ossutil", "--json")
        check("ossutil config without a secret value does not fire",
              clean.returncode == 0
              and json.loads(clean.stdout)["findings"] == [])


def test_cloudsmith() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        config_dir = home / ".config" / "cloudsmith"
        config_dir.mkdir(parents=True)
        config = config_dir / "credentials.ini"
        config.write_text(
            "[default]\n"
            "api_key=" + DUMMIES["generic_assignment"] + "\n",
            encoding="utf-8")
        result = run_cli(home, "--only", "cloudsmith", "--json")
        if result.returncode not in (0, 1):
            check("--only cloudsmith accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("cloudsmith detects the stored API key",
              result.returncode == 1 and len(matches) == 1
              and matches[0]["count"] == 1
              and Path(matches[0]["path"]).name == "credentials.ini")
        check("cloudsmith API key is masked",
              DUMMIES["generic_assignment"] not in result.stdout)
        config.rename(config_dir / "credentials.ini.broken")
        broken = run_cli(home, "--only", "cloudsmith", "--json")
        check("breaking the cloudsmith credentials path drops the finding",
              broken.returncode == 0
              and json.loads(broken.stdout)["findings"] == [])
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        config_dir = home / ".config" / "cloudsmith"
        config_dir.mkdir(parents=True)
        (config_dir / "credentials.ini").write_text(
            "[default]\n"
            "api_key=not-a-secret\n",
            encoding="utf-8")
        clean = run_cli(home, "--only", "cloudsmith", "--json")
        check("cloudsmith credentials without a secret value does not fire",
              clean.returncode == 0
              and json.loads(clean.stdout)["findings"] == [])


def test_ggshield() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        config_dir = home / ".config" / "ggshield"
        config_dir.mkdir(parents=True)
        config = config_dir / "auth_config.yaml"
        config.write_text(
            "instances:\n"
            "- name: https://dashboard.gitguardian.com\n"
            "  slug: gitguardian\n"
            "  tokens:\n"
            "  - name: default\n"
            "    token: " + DUMMIES["generic_assignment"] + "\n",
            encoding="utf-8")
        result = run_cli(home, "--only", "ggshield", "--json")
        if result.returncode not in (0, 1):
            check("--only ggshield accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("ggshield detects the stored personal access token",
              result.returncode == 1 and len(matches) == 1
              and matches[0]["count"] == 1
              and Path(matches[0]["path"]).name == "auth_config.yaml")
        check("ggshield token is masked",
              DUMMIES["generic_assignment"] not in result.stdout)
        config.rename(config_dir / "auth_config.yaml.broken")
        broken = run_cli(home, "--only", "ggshield", "--json")
        check("breaking the ggshield auth config path drops the finding",
              broken.returncode == 0
              and json.loads(broken.stdout)["findings"] == [])
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        config_dir = home / ".config" / "ggshield"
        config_dir.mkdir(parents=True)
        (config_dir / "auth_config.yaml").write_text(
            "instances:\n"
            "- name: https://dashboard.gitguardian.com\n"
            "  slug: gitguardian\n",
            encoding="utf-8")
        clean = run_cli(home, "--only", "ggshield", "--json")
        check("ggshield auth config without a secret value does not fire",
              clean.returncode == 0
              and json.loads(clean.stdout)["findings"] == [])


def test_chunk_cli() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        config_dir = home / ".config" / "chunk"
        config_dir.mkdir(parents=True)
        config = config_dir / "config.json"
        config.write_text(
            "{\n"
            '  "anthropicAPIKey": "' + DUMMIES["anthropic_api_key"] + '",\n'
            '  "model": "claude-sonnet-4-6"\n'
            "}\n",
            encoding="utf-8")
        result = run_cli(home, "--only", "chunk-cli", "--json")
        if result.returncode not in (0, 1):
            check("--only chunk-cli accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "anthropic_api_key"]
        check("chunk-cli detects the stored Anthropic API key",
              result.returncode == 1 and len(matches) == 1
              and matches[0]["count"] == 1
              and Path(matches[0]["path"]).name == "config.json")
        check("chunk-cli API key value is masked",
              DUMMIES["anthropic_api_key"] not in result.stdout)
        config.rename(config_dir / "config.json.broken")
        broken = run_cli(home, "--only", "chunk-cli", "--json")
        check("breaking the Chunk CLI config path drops the finding",
              broken.returncode == 0
              and json.loads(broken.stdout)["findings"] == [])
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        config_dir = home / ".config" / "chunk"
        config_dir.mkdir(parents=True)
        (config_dir / "config.json").write_text(
            "{\n"
            '  "model": "claude-sonnet-4-6",\n'
            '  "telemetry": true\n'
            "}\n",
            encoding="utf-8")
        clean = run_cli(home, "--only", "chunk-cli", "--json")
        check("Chunk CLI config without credentials does not fire",
              clean.returncode == 0
              and json.loads(clean.stdout)["findings"] == [])


def test_metaflow() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        cfgdir = home / ".metaflowconfig"
        cfgdir.mkdir(parents=True)
        cfg = cfgdir / "config.json"
        cfg.write_text(
            '{\n  "METAFLOW_SERVICE_AUTH_KEY": "'
            + DUMMIES["metaflow_service_auth_key"] + '",\n'
            '  "METAFLOW_DEFAULT_METADATA": "service"\n}\n',
            encoding="utf-8")
        prof = cfgdir / "config_work.json"
        prof.write_text(
            '{\n  "METAFLOW_SERVICE_AUTH_KEY": "'
            + DUMMIES["metaflow_service_auth_key"] + '"\n}\n',
            encoding="utf-8")
        result = run_cli(home, "--only", "metaflow", "--json")
        if result.returncode not in (0, 1):
            check("--only metaflow accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        mk = [f for f in findings if f["pattern"] == "metaflow_service_auth_key"]
        by_name = {Path(f["path"]).name: f for f in mk}
        check("metaflow detects the saved config and profile auth keys",
              result.returncode == 1 and len(mk) == 2
              and by_name.get("config.json", {}).get("count") == 1
              and by_name.get("config_work.json", {}).get("count") == 1)
        check("metaflow credential values are masked",
              DUMMIES["metaflow_service_auth_key"] not in result.stdout)
        cfg.rename(cfgdir / "config.json.broken")
        prof.rename(cfgdir / "config_work.json.broken")
        broken = run_cli(home, "--only", "metaflow", "--json")
        check("breaking the metaflow file paths drops the findings",
              broken.returncode == 0
              and json.loads(broken.stdout)["findings"] == [])
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        cfgdir = home / ".metaflowconfig"
        cfgdir.mkdir(parents=True)
        (cfgdir / "config.json").write_text(
            '{\n  "METAFLOW_SERVICE_AUTH_KEY": ""\n}\n',
            encoding="utf-8")
        clean = run_cli(home, "--only", "metaflow", "--json")
        check("metaflow files without auth keys do not fire",
              clean.returncode == 0
              and json.loads(clean.stdout)["findings"] == [])


def test_airflow() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        d = home / "airflow"
        d.mkdir(parents=True)
        cfg = d / "airflow.cfg"
        cfg.write_text("[core]\nfernet_key = " + DUMMIES["airflow_fernet_key"] + "\n", encoding="utf-8")
        result = run_cli(home, "--only", "airflow", "--json")
        if result.returncode not in (0, 1):
            check("--only airflow accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        mk = [f for f in findings if f["pattern"] == "airflow_fernet_key"]
        check("airflow detects the saved fernet key",
              result.returncode == 1 and len(mk) == 1 and mk[0]["count"] == 1)
        check("airflow credential values are masked",
              DUMMIES["airflow_fernet_key"] not in result.stdout)
        cfg.rename(d / "airflow.cfg.broken")
        broken = run_cli(home, "--only", "airflow", "--json")
        check("breaking the airflow file path drops the findings",
              broken.returncode == 0 and json.loads(broken.stdout)["findings"] == [])
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        d = home / "airflow"
        d.mkdir(parents=True)
        (d / "airflow.cfg").write_text("[core]\nfernet_key = \n", encoding="utf-8")
        clean = run_cli(home, "--only", "airflow", "--json")
        check("airflow files without a fernet key do not fire",
              clean.returncode == 0 and json.loads(clean.stdout)["findings"] == [])


def test_convox() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        d = home / ".config" / "convox"
        d.mkdir(parents=True)
        auth = d / "auth"
        auth.write_text('{\n  "console.convox.com": "' + DUMMIES["convox_auth_token"] + '"\n}\n', encoding="utf-8")
        result = run_cli(home, "--only", "convox", "--json")
        if result.returncode not in (0, 1):
            check("--only convox accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        mk = [f for f in findings if f["pattern"] == "convox_auth_token"]
        check("convox detects the saved CLI token",
              result.returncode == 1 and len(mk) == 1 and mk[0]["count"] == 1)
        check("convox credential values are masked",
              DUMMIES["convox_auth_token"] not in result.stdout)
        auth.rename(d / "auth.broken")
        broken = run_cli(home, "--only", "convox", "--json")
        check("breaking the convox file path drops the findings",
              broken.returncode == 0 and json.loads(broken.stdout)["findings"] == [])
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        d = home / ".convox"
        d.mkdir(parents=True)
        (d / "auth").write_text('{\n  "rack.example.com": "' + DUMMIES["convox_auth_token"] + '"\n}\n', encoding="utf-8")
        legacy = run_cli(home, "--only", "convox", "--json")
        findings = json.loads(legacy.stdout)["findings"]
        mk = [f for f in findings if f["pattern"] == "convox_auth_token"]
        check("convox detects the legacy v2 auth file token",
              legacy.returncode == 1 and len(mk) == 1 and mk[0]["count"] == 1)
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        d = home / ".config" / "convox"
        d.mkdir(parents=True)
        (d / "auth").write_text('{\n  "console.convox.com": ""\n}\n', encoding="utf-8")
        clean = run_cli(home, "--only", "convox", "--json")
        check("convox files without a token do not fire",
              clean.returncode == 0 and json.loads(clean.stdout)["findings"] == [])


def test_auth0() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        d = home / ".config" / "auth0"
        d.mkdir(parents=True)
        cfg = d / "config.json"
        cfg.write_text(
            '{\n  "tenants": {\n    "example.auth0.com": {\n'
            '      "access_token": "' + DUMMIES["jwt_token"] + '"\n'
            '    }\n  }\n}\n',
            encoding="utf-8")
        result = run_cli(home, "--only", "auth0", "--json")
        if result.returncode not in (0, 1):
            check("--only auth0 accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        mk = [f for f in findings if f["pattern"] == "jwt"]
        check("auth0 detects the legacy inline access token",
              result.returncode == 1 and len(mk) == 1 and mk[0]["count"] == 1)
        check("auth0 credential values are masked",
              DUMMIES["jwt_token"] not in result.stdout)
        cfg.rename(d / "config.json.broken")
        broken = run_cli(home, "--only", "auth0", "--json")
        check("breaking the auth0 file path drops the findings",
              broken.returncode == 0 and json.loads(broken.stdout)["findings"] == [])
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        d = home / ".config" / "auth0"
        d.mkdir(parents=True)
        (d / "config.json").write_text('{\n  "tenants": {}\n}\n', encoding="utf-8")
        clean = run_cli(home, "--only", "auth0", "--json")
        check("auth0 files without a token do not fire",
              clean.returncode == 0 and json.loads(clean.stdout)["findings"] == [])


def test_goat() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        d = home / ".local" / "state" / "goat"
        d.mkdir(parents=True)
        cfg = d / "auth-session.json"
        cfg.write_text(
            '{\n  "did": "did:plc:abc123",\n'
            '  "password": "goat-app-password-dummy-0123456789",\n'
            '  "access_token": "' + DUMMIES["jwt_token"] + '",\n'
            '  "session_token": "' + DUMMIES["jwt_token"] + '",\n'
            '  "pds": "https://bsky.social"\n}\n',
            encoding="utf-8")
        result = run_cli(home, "--only", "goat", "--json")
        if result.returncode not in (0, 1):
            check("--only goat accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        mk = [f for f in findings if f["pattern"] == "jwt"]
        check("goat detects the saved access and refresh tokens",
              result.returncode == 1 and len(mk) == 1 and mk[0]["count"] == 2)
        check("goat credential values are masked",
              DUMMIES["jwt_token"] not in result.stdout)
        cfg.rename(d / "auth-session.json.broken")
        broken = run_cli(home, "--only", "goat", "--json")
        check("breaking the goat file path drops the findings",
              broken.returncode == 0 and json.loads(broken.stdout)["findings"] == [])
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        d = home / ".local" / "state" / "goat"
        d.mkdir(parents=True)
        (d / "auth-session.json").write_text(
            '{\n  "did": "did:plc:abc123",\n  "pds": "https://bsky.social"\n}\n', encoding="utf-8")
        clean = run_cli(home, "--only", "goat", "--json")
        check("goat files without a token do not fire",
              clean.returncode == 0 and json.loads(clean.stdout)["findings"] == [])


def test_sui() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        d = home / ".sui" / "sui_config"
        d.mkdir(parents=True)
        cfg = d / "sui.keystore"
        cfg.write_text(
            '[\n  "' + DUMMIES["sui_keystore_secret"] + '",\n'
            '  "AGVmZ2hpamtsbW5vcHFyc3R1dnd4eXp7fH1+f4CBgoOE"\n]\n',
            encoding="utf-8")
        result = run_cli(home, "--only", "sui", "--json")
        if result.returncode not in (0, 1):
            check("--only sui accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        mk = [f for f in findings if f["pattern"] == "sui_keystore_secret"]
        check("sui detects the stored keypair entries",
              result.returncode == 1 and len(mk) == 1 and mk[0]["count"] == 2)
        check("sui keypair values are masked",
              DUMMIES["sui_keystore_secret"] not in result.stdout)
        cfg.rename(d / "sui.keystore.broken")
        broken = run_cli(home, "--only", "sui", "--json")
        check("breaking the sui keystore path drops the findings",
              broken.returncode == 0 and json.loads(broken.stdout)["findings"] == [])
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        d = home / ".sui" / "sui_config"
        d.mkdir(parents=True)
        (d / "sui.keystore").write_text("[]\n", encoding="utf-8")
        clean = run_cli(home, "--only", "sui", "--json")
        check("sui keystore files without keys do not fire",
              clean.returncode == 0 and json.loads(clean.stdout)["findings"] == [])


def test_aptos() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        d = home / ".aptos"
        d.mkdir(parents=True)
        cfg = d / "config.yaml"
        cfg.write_text(
            '---\nprofiles:\n  default:\n    network: Testnet\n'
            '    private_key: ' + DUMMIES["aptos_private_key_secret"] + '\n'
            '    public_key: ed25519-pub-0x202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f\n'
            '  second:\n    network: Mainnet\n'
            '    private_key: ed25519-priv-0x' + "".join(f"{i:02x}" for i in range(101, 133)) + '\n',
            encoding="utf-8")
        result = run_cli(home, "--only", "aptos", "--json")
        if result.returncode not in (0, 1):
            check("--only aptos accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        mk = [f for f in findings if f["pattern"] == "aptos_private_key_secret"]
        check("aptos detects the stored profile private keys",
              result.returncode == 1 and len(mk) == 1 and mk[0]["count"] == 2)
        check("aptos private key values are masked",
              DUMMIES["aptos_private_key_secret"] not in result.stdout)
        cfg.rename(d / "config.yaml.broken")
        broken = run_cli(home, "--only", "aptos", "--json")
        check("breaking the aptos config path drops the findings",
              broken.returncode == 0 and json.loads(broken.stdout)["findings"] == [])
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        d = home / ".aptos"
        d.mkdir(parents=True)
        (d / "config.yaml").write_text(
            "---\nprofiles:\n  default:\n    network: Testnet\n", encoding="utf-8")
        clean = run_cli(home, "--only", "aptos", "--json")
        check("aptos config files without private keys do not fire",
              clean.returncode == 0 and json.loads(clean.stdout)["findings"] == [])


def test_near_cli() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        d = home / ".near-credentials" / "testnet"
        d.mkdir(parents=True)
        cfg = d / "fixture.testnet.json"
        cfg.write_text(
            '{"master_seed_phrase": "alpha bravo charlie delta echo foxtrot golf hotel india juliet kilo lima", '
            '"public_key": "ed25519:4BJRYfnu29GPWdksz7EMUbiqx5CKSZgov3AHQXemt18F", '
            '"private_key": "' + DUMMIES["near_private_key_secret"] + '"}\n',
            encoding="utf-8")
        per_key = d / "fixture.testnet"
        per_key.mkdir(parents=True)
        (per_key / "ed25519_4BJRYfnu29GPWdksz7EMUbiqx5CKSZgov3AHQXemt18F.json").write_text(
            '{"public_key": "ed25519:4BJRYfnu29GPWdksz7EMUbiqx5CKSZgov3AHQXemt18F", '
            '"private_key": "' + DUMMIES["near_private_key_secret"] + '"}\n',
            encoding="utf-8")
        result = run_cli(home, "--only", "near-cli", "--json")
        if result.returncode not in (0, 1):
            check("--only near-cli accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        mk = [f for f in findings if f["pattern"] == "near_private_key_secret"]
        check("near-cli detects the stored private keys in both layouts",
              result.returncode == 1 and len(mk) == 2 and all(f["count"] == 1 for f in mk))
        check("near private key values are masked",
              DUMMIES["near_private_key_secret"] not in result.stdout)
        cfg.rename(d / "fixture.testnet.json.broken")
        (per_key / "ed25519_4BJRYfnu29GPWdksz7EMUbiqx5CKSZgov3AHQXemt18F.json").rename(
            per_key / "ed25519_4BJRYfnu29GPWdksz7EMUbiqx5CKSZgov3AHQXemt18F.json.broken")
        broken = run_cli(home, "--only", "near-cli", "--json")
        check("breaking the near credentials paths drops the findings",
              broken.returncode == 0 and json.loads(broken.stdout)["findings"] == [])
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        d = home / ".near-credentials" / "testnet"
        d.mkdir(parents=True)
        (d / "fixture.testnet.json").write_text(
            '{"public_key": "ed25519:4BJRYfnu29GPWdksz7EMUbiqx5CKSZgov3AHQXemt18F"}\n', encoding="utf-8")
        clean = run_cli(home, "--only", "near-cli", "--json")
        check("near credentials files without private keys do not fire",
              clean.returncode == 0 and json.loads(clean.stdout)["findings"] == [])


def test_flow_cli() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        cfg = home / "flow.json"
        cfg.write_text(
            '{"accounts": {"emulator-account": {"address": "f8d6e0586b0a20c7", '
            '"key": "' + DUMMIES["flow_private_key_secret"] + '"}, '
            '"service-account": {"address": "f8d6e0586b0a20c8", '
            '"key": {"type": "hex", "index": 0, "sigAlgo": "ECDSA_P256", "hashAlgo": "SHA3_256", '
            '"privateKey": "' + DUMMIES["flow_private_key_secret"] + '"}}}}\n',
            encoding="utf-8")
        result = run_cli(home, "--only", "flow-cli", "--json")
        if result.returncode not in (0, 1):
            check("--only flow-cli accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        mk = [f for f in findings if f["pattern"] == "flow_private_key_secret"]
        check("flow-cli detects the stored private keys in both layouts",
              result.returncode == 1 and len(mk) == 1 and mk[0]["count"] == 2)
        check("flow private key values are masked",
              DUMMIES["flow_private_key_secret"] not in result.stdout)
        cfg.rename(home / "flow.json.broken")
        broken = run_cli(home, "--only", "flow-cli", "--json")
        check("breaking the flow config path drops the findings",
              broken.returncode == 0 and json.loads(broken.stdout)["findings"] == [])
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        (home / "flow.json").write_text(
            '{"accounts": {"a": {"address": "f8d6e0586b0a20c7", "key": "$FLOW_ACCOUNT_KEY"}}}\n',
            encoding="utf-8")
        clean = run_cli(home, "--only", "flow-cli", "--json")
        check("flow config files without plaintext private keys do not fire",
              clean.returncode == 0 and json.loads(clean.stdout)["findings"] == [])


def test_avalanche_cli() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        key_dir = home / ".avalanche-cli" / "key"
        key_dir.mkdir(parents=True)
        cfg = key_dir / "fixture.pk"
        cfg.write_text(DUMMIES["avalanche_private_key_secret"], encoding="utf-8")
        result = run_cli(home, "--only", "avalanche-cli", "--json")
        if result.returncode not in (0, 1):
            check("--only avalanche-cli accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        mk = [f for f in findings if f["pattern"] == "avalanche_private_key_secret"]
        check("avalanche-cli detects the stored bare-hex private key",
              result.returncode == 1 and len(mk) == 1 and mk[0]["count"] == 1)
        check("avalanche private key values are masked",
              DUMMIES["avalanche_private_key_secret"] not in result.stdout)
        cfg.rename(key_dir / "fixture.pk.broken")
        broken = run_cli(home, "--only", "avalanche-cli", "--json")
        check("breaking the avalanche key file path drops the findings",
              broken.returncode == 0 and json.loads(broken.stdout)["findings"] == [])
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        key_dir = home / ".avalanche-cli" / "key"
        key_dir.mkdir(parents=True)
        (key_dir / "fixture.pk").write_text("a1b2c3d4" * 4, encoding="utf-8")
        clean = run_cli(home, "--only", "avalanche-cli", "--json")
        check("avalanche key files without a full private key do not fire",
              clean.returncode == 0 and json.loads(clean.stdout)["findings"] == [])


def test_tezos_client() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        cfg_dir = home / ".tezos-client"
        cfg_dir.mkdir(parents=True)
        cfg = cfg_dir / "secret_keys"
        cfg.write_text(
            '[ { "name": "fixture", "value": "unencrypted:'
            + DUMMIES["tezos_secret_key_secret"] + '" } ]',
            encoding="utf-8")
        result = run_cli(home, "--only", "tezos-client", "--json")
        if result.returncode not in (0, 1):
            check("--only tezos-client accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        mk = [f for f in findings if f["pattern"] == "tezos_secret_key_secret"]
        check("tezos-client detects the stored unencrypted secret key",
              result.returncode == 1 and len(mk) == 1 and mk[0]["count"] == 1)
        check("tezos secret key values are masked",
              DUMMIES["tezos_secret_key_secret"] not in result.stdout)
        cfg.rename(cfg_dir / "secret_keys.broken")
        broken = run_cli(home, "--only", "tezos-client", "--json")
        check("breaking the tezos secret_keys path drops the findings",
              broken.returncode == 0 and json.loads(broken.stdout)["findings"] == [])
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        cfg_dir = home / ".tezos-client"
        cfg_dir.mkdir(parents=True)
        (cfg_dir / "secret_keys").write_text(
            '[ { "name": "fixture", "value": "unencrypted:edpkuBknW28nW72KG6RoHtYW7p12T6GKc7nAbwYX5m8Wd9sDVC9yav" } ]',
            encoding="utf-8")
        clean = run_cli(home, "--only", "tezos-client", "--json")
        check("tezos public keys alone do not fire",
              clean.returncode == 0 and json.loads(clean.stdout)["findings"] == [])


def test_lotus() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        key_dir = home / ".lotus" / "keystore"
        key_dir.mkdir(parents=True)
        cfg = key_dir / "MF2XI2BNNJ3XILLQOJUXMYLUMU"
        cfg.write_text(
            '{"Type":"secp256k1","PrivateKey":"'
            + DUMMIES["lotus_private_key_secret"] + '"}',
            encoding="utf-8")
        result = run_cli(home, "--only", "lotus", "--json")
        if result.returncode not in (0, 1):
            check("--only lotus accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        mk = [f for f in findings if f["pattern"] == "lotus_private_key_secret"]
        check("lotus detects the stored keystore private key",
              result.returncode == 1 and len(mk) == 1 and mk[0]["count"] == 1)
        check("lotus private key values are masked",
              DUMMIES["lotus_private_key_secret"] not in result.stdout)
        cfg.rename(home / ".lotus" / "MF2XI2BNNJ3XILLQOJUXMYLUMU.broken")
        broken = run_cli(home, "--only", "lotus", "--json")
        check("breaking the lotus keystore path drops the findings",
              broken.returncode == 0 and json.loads(broken.stdout)["findings"] == [])
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        key_dir = home / ".lotusminer" / "keystore"
        key_dir.mkdir(parents=True)
        (key_dir / "MF2XI2BNNJ3XILLQOJUXMYLUMU").write_text(
            '{"Type":"bls","PrivateKey":"'
            + DUMMIES["lotus_private_key_secret"] + '"}',
            encoding="utf-8")
        miner = run_cli(home, "--only", "lotus", "--json")
        findings = json.loads(miner.stdout)["findings"]
        mk = [f for f in findings if f["pattern"] == "lotus_private_key_secret"]
        check("lotus detects the miner keystore private key",
              miner.returncode == 1 and len(mk) == 1 and mk[0]["count"] == 1)
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        key_dir = home / ".lotus" / "keystore"
        key_dir.mkdir(parents=True)
        (key_dir / "MF2XI2BNNJ3XILLQOJUXMYLUMU").write_text(
            '{"Type":"secp256k1"}',
            encoding="utf-8")
        clean = run_cli(home, "--only", "lotus", "--json")
        check("lotus keystore entries without a private key do not fire",
              clean.returncode == 0 and json.loads(clean.stdout)["findings"] == [])


def test_bitwarden_cli() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        d = home / ".config" / "Bitwarden CLI"
        d.mkdir(parents=True)
        cfg = d / "data.json"
        cfg.write_text(
            '{\n  "global": {},\n'
            '  "12345678-1234-1234-1234-123456789012": {\n'
            '    "tokens": {\n'
            '      "accessToken": "' + DUMMIES["jwt_token"] + '",\n'
            '      "refreshToken": "bw-refresh-dummy-0123456789abcdef0123456789abcdef0123456789abcdef"\n'
            '    }\n  }\n}\n',
            encoding="utf-8")
        result = run_cli(home, "--only", "bitwarden-cli", "--json")
        if result.returncode not in (0, 1):
            check("--only bitwarden-cli accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        mk = [f for f in findings if f["pattern"] == "jwt"]
        check("bitwarden-cli detects the saved access token",
              result.returncode == 1 and len(mk) == 1 and mk[0]["count"] == 1)
        check("bitwarden-cli credential values are masked",
              DUMMIES["jwt_token"] not in result.stdout)
        cfg.rename(d / "data.json.broken")
        broken = run_cli(home, "--only", "bitwarden-cli", "--json")
        check("breaking the bitwarden-cli file path drops the findings",
              broken.returncode == 0 and json.loads(broken.stdout)["findings"] == [])
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        d = home / ".config" / "Bitwarden CLI"
        d.mkdir(parents=True)
        (d / "data.json").write_text(
            '{\n  "global": {},\n  "authenticatedAccounts": []\n}\n', encoding="utf-8")
        clean = run_cli(home, "--only", "bitwarden-cli", "--json")
        check("bitwarden-cli files without a token do not fire",
              clean.returncode == 0 and json.loads(clean.stdout)["findings"] == [])


def test_src_cli() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        cfg = home / "src-config.json"
        cfg.write_text(
            '{\n  "endpoint": "https://sourcegraph.example.com",\n'
            '  "accessToken": "' + DUMMIES["sourcegraph_access_token"] + '"\n}\n',
            encoding="utf-8")
        result = run_cli(home, "--only", "src-cli", "--json")
        if result.returncode not in (0, 1):
            check("--only src-cli accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        mk = [f for f in findings if f["pattern"] == "sourcegraph_access_token"]
        check("src-cli detects the saved access token",
              result.returncode == 1 and len(mk) == 1 and mk[0]["count"] == 1)
        check("src-cli credential values are masked",
              DUMMIES["sourcegraph_access_token"] not in result.stdout)
        cfg.rename(home / "src-config.json.broken")
        broken = run_cli(home, "--only", "src-cli", "--json")
        check("breaking the src-cli file path drops the findings",
              broken.returncode == 0 and json.loads(broken.stdout)["findings"] == [])
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        (home / "src-config.json").write_text(
            '{\n  "endpoint": "https://sourcegraph.example.com"\n}\n', encoding="utf-8")
        clean = run_cli(home, "--only", "src-cli", "--json")
        check("src-cli files without a token do not fire",
              clean.returncode == 0 and json.loads(clean.stdout)["findings"] == [])


def test_opentofu() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        rc = home / ".tofurc"
        rc.write_text(
            'credentials "app.terraform.io" {\n'
            '  token = "' + DUMMIES["hashicorp_tf_api_token"] + '"\n'
            '}\n',
            encoding="utf-8")
        cfgdir = home / ".config" / "opentofu"
        cfgdir.mkdir(parents=True)
        cred = cfgdir / "credentials.tfrc.json"
        cred.write_text(
            '{\n  "credentials": {\n    "app.terraform.io": {\n'
            '      "token": "' + DUMMIES["hashicorp_tf_api_token"] + '"\n'
            '    }\n  }\n}\n',
            encoding="utf-8")
        result = run_cli(home, "--only", "opentofu", "--json")
        if result.returncode not in (0, 1):
            check("--only opentofu accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        tf = [f for f in findings if f["pattern"] == "hashicorp_tf_api_token"]
        by_name = {Path(f["path"]).name: f for f in tf}
        check("opentofu detects the saved config and credentials tokens",
              result.returncode == 1 and len(tf) == 2
              and by_name.get(".tofurc", {}).get("count") == 1
              and by_name.get("credentials.tfrc.json", {}).get("count") == 1)
        check("opentofu credential values are masked",
              DUMMIES["hashicorp_tf_api_token"] not in result.stdout)
        rc.rename(home / ".tofurc.broken")
        cred.rename(cfgdir / "credentials.tfrc.json.broken")
        broken = run_cli(home, "--only", "opentofu", "--json")
        check("breaking the opentofu file paths drops the findings",
              broken.returncode == 0
              and json.loads(broken.stdout)["findings"] == [])
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        (home / ".tofurc").write_text(
            'credentials "app.terraform.io" {\n  token = ""\n}\n',
            encoding="utf-8")
        clean = run_cli(home, "--only", "opentofu", "--json")
        check("opentofu files without tokens do not fire",
              clean.returncode == 0
              and json.loads(clean.stdout)["findings"] == [])


def test_windmill() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        cfgdir = home / ".config" / "windmill"
        cfgdir.mkdir(parents=True)
        remotes = cfgdir / "remotes.ndjson"
        remotes.write_text(
            "{\"remote\": \"https://app.windmill.dev/\", "
            "\"workspaceId\": \"fixture\", \"name\": \"fixture\", "
            "\"token\": \""
            + DUMMIES["generic_assignment"] + "\"}\n",
            encoding="utf-8")
        instances = cfgdir / "instances.ndjson"
        instances.write_text(
            "{\"remote\": \"https://app.windmill.dev/\", "
            "\"name\": \"fixture\", "
            "\"token\": \""
            + DUMMIES["generic_assignment"] + "\", "
            "\"prefix\": \"\"}\n",
            encoding="utf-8")
        result = run_cli(home, "--only", "windmill", "--json")
        if result.returncode not in (0, 1):
            check("--only windmill accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        ga = [f for f in findings if f["pattern"] == "generic_assignment"]
        by_name = {Path(f["path"]).name: f for f in ga}
        check("windmill detects the saved remotes and instances tokens",
              result.returncode == 1 and len(ga) == 2
              and by_name.get("remotes.ndjson", {}).get("count") == 1
              and by_name.get("instances.ndjson", {}).get("count") == 1)
        check("windmill credential values are masked",
              DUMMIES["generic_assignment"] not in result.stdout)
        remotes.rename(cfgdir / "remotes.ndjson.broken")
        instances.rename(cfgdir / "instances.ndjson.broken")
        broken = run_cli(home, "--only", "windmill", "--json")
        check("breaking the windmill file paths drops the findings",
              broken.returncode == 0
              and json.loads(broken.stdout)["findings"] == [])
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        cfgdir = home / ".config" / "windmill"
        cfgdir.mkdir(parents=True)
        (cfgdir / "remotes.ndjson").write_text(
            "{\"remote\": \"https://app.windmill.dev/\", "
            "\"workspaceId\": \"fixture\", \"name\": \"fixture\", "
            "\"token\": \"\"}\n",
            encoding="utf-8")
        (cfgdir / "instances.ndjson").write_text(
            "{\"remote\": \"https://app.windmill.dev/\", "
            "\"name\": \"fixture\", "
            "\"token\": \"\", \"prefix\": \"\"}\n",
            encoding="utf-8")
        clean = run_cli(home, "--only", "windmill", "--json")
        check("windmill files without tokens do not fire",
              clean.returncode == 0
              and json.loads(clean.stdout)["findings"] == [])


def test_paperspace() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        psdir = home / ".paperspace"
        psdir.mkdir(parents=True)
        cfg = psdir / "config.json"
        cfg.write_text(
            "{\n"
            '  "apiKey": "'
            + DUMMIES["generic_assignment"] + '",\n'
            '  "name": "fixture-token"\n'
            "}\n",
            encoding="utf-8")
        creds = psdir / "credentials.toml"
        creds.write_text(
            "version = 1\n"
            "\n"
            "[keys]\n"
            'team-a = "'
            + DUMMIES["paperspace_api_key"] + '"\n'
            'team-b = "'
            + DUMMIES["paperspace_api_key"] + '"\n',
            encoding="utf-8")
        result = run_cli(home, "--only", "paperspace", "--json")
        if result.returncode not in (0, 1):
            check("--only paperspace accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        ga = [f for f in findings if f["pattern"] == "generic_assignment"
              and Path(f["path"]).name == "config.json"]
        pk = [f for f in findings if f["pattern"] == "paperspace_api_key"]
        check("paperspace detects the cached config.json apiKey",
              result.returncode == 1 and len(ga) == 1 and ga[0]["count"] == 1)
        check("paperspace detects both per-team credentials.toml API keys",
              len(pk) == 1 and pk[0]["count"] == 2)
        check("paperspace credential values are masked",
              DUMMIES["generic_assignment"] not in result.stdout
              and DUMMIES["paperspace_api_key"] not in result.stdout)
        cfg.rename(psdir / "config.json.broken")
        creds.rename(psdir / "credentials.toml.broken")
        broken = run_cli(home, "--only", "paperspace", "--json")
        check("breaking the paperspace file paths drops the findings",
              broken.returncode == 0
              and json.loads(broken.stdout)["findings"] == [])
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        psdir = home / ".paperspace"
        psdir.mkdir(parents=True)
        (psdir / "config.json").write_text(
            "{\n"
            '  "apiKey": "",\n'
            '  "name": ""\n'
            "}\n",
            encoding="utf-8")
        (psdir / "credentials.toml").write_text(
            "version = 1\n"
            "\n"
            "[keys]\n"
            'team-a = ""\n',
            encoding="utf-8")
        clean = run_cli(home, "--only", "paperspace", "--json")
        check("paperspace files without API keys do not fire",
              clean.returncode == 0
              and json.loads(clean.stdout)["findings"] == [])


def test_turborepo() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        cfgdir = home / ".config" / "turborepo"
        cfgdir.mkdir(parents=True)
        auth = cfgdir / "auth.json"
        auth.write_text(
            "{\n"
            '  "token": "'
            + DUMMIES["generic_assignment"] + '",\n'
            '  "refreshToken": "'
            + DUMMIES["generic_assignment"] + '",\n'
            '  "expiresAt": 1799999999\n'
            "}\n",
            encoding="utf-8")
        cfg = cfgdir / "config.json"
        cfg.write_text(
            "{\n"
            '  "token": "'
            + DUMMIES["generic_assignment"] + '"\n'
            "}\n",
            encoding="utf-8")
        result = run_cli(home, "--only", "turborepo", "--json")
        if result.returncode not in (0, 1):
            check("--only turborepo accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        ga = [f for f in findings if f["pattern"] == "generic_assignment"]
        by_name = {Path(f["path"]).name: f for f in ga}
        check("turborepo detects the saved auth and config tokens",
              result.returncode == 1 and len(ga) == 2
              and by_name.get("auth.json", {}).get("count") == 2
              and by_name.get("config.json", {}).get("count") == 1)
        check("turborepo credential values are masked",
              DUMMIES["generic_assignment"] not in result.stdout)
        auth.rename(cfgdir / "auth.json.broken")
        cfg.rename(cfgdir / "config.json.broken")
        broken = run_cli(home, "--only", "turborepo", "--json")
        check("breaking the turborepo file paths drops the findings",
              broken.returncode == 0
              and json.loads(broken.stdout)["findings"] == [])
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        cfgdir = home / ".config" / "turborepo"
        cfgdir.mkdir(parents=True)
        (cfgdir / "auth.json").write_text(
            "{\n"
            '  "token": "",\n'
            '  "refreshToken": ""\n'
            "}\n",
            encoding="utf-8")
        clean = run_cli(home, "--only", "turborepo", "--json")
        check("turborepo auth file without tokens does not fire",
              clean.returncode == 0
              and json.loads(clean.stdout)["findings"] == [])


def test_kcadm() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        cfgdir = home / ".keycloak"
        cfgdir.mkdir(parents=True)
        cfg = cfgdir / "kcadm.config"
        cfg.write_text(
            "{\n"
            '  "serverUrl": "http://localhost:8080",\n'
            '  "realm": "master",\n'
            '  "trustpass": "'
            + DUMMIES["kcadm_trustpass"] + '"\n'
            "}\n",
            encoding="utf-8")
        result = run_cli(home, "--only", "kcadm", "--json")
        if result.returncode not in (0, 1):
            check("--only kcadm accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        kc = [f for f in findings if f["pattern"] == "kcadm_trustpass"]
        check("kcadm detects the saved truststore password",
              result.returncode == 1 and len(kc) == 1
              and kc[0]["count"] == 1
              and Path(kc[0]["path"]).name == "kcadm.config")
        check("kcadm credential values are masked",
              DUMMIES["kcadm_trustpass"] not in result.stdout)
        cfg.rename(cfgdir / "kcadm.config.broken")
        broken = run_cli(home, "--only", "kcadm", "--json")
        check("breaking the kcadm config path drops the finding",
              broken.returncode == 0
              and json.loads(broken.stdout)["findings"] == [])
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        cfgdir = home / ".keycloak"
        cfgdir.mkdir(parents=True)
        (cfgdir / "kcadm.config").write_text(
            "{\n"
            '  "trustpass": ""\n'
            "}\n",
            encoding="utf-8")
        clean = run_cli(home, "--only", "kcadm", "--json")
        check("kcadm config file without a trustpass does not fire",
              clean.returncode == 0
              and json.loads(clean.stdout)["findings"] == [])


def test_zapier_cli() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        rc = home / ".zapierrc"
        rc.write_text(
            "{\n"
            '  "deployKey": "'
            + DUMMIES["zapier_deploy_key"] + '"\n'
            "}\n",
            encoding="utf-8")
        result = run_cli(home, "--only", "zapier-cli", "--json")
        if result.returncode not in (0, 1):
            check("--only zapier-cli accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        zp = [f for f in findings if f["pattern"] == "zapier_deploy_key"]
        check("zapier-cli detects the saved deploy key",
              result.returncode == 1 and len(zp) == 1
              and zp[0]["count"] == 1
              and Path(zp[0]["path"]).name == ".zapierrc")
        check("zapier-cli credential values are masked",
              DUMMIES["zapier_deploy_key"] not in result.stdout)
        rc.rename(home / ".zapierrc.broken")
        broken = run_cli(home, "--only", "zapier-cli", "--json")
        check("breaking the zapier-cli rc path drops the finding",
              broken.returncode == 0
              and json.loads(broken.stdout)["findings"] == [])
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        (home / ".zapierrc").write_text(
            "{\n"
            '  "deployKey": ""\n'
            "}\n",
            encoding="utf-8")
        clean = run_cli(home, "--only", "zapier-cli", "--json")
        check("zapier-cli rc file without a deploy key does not fire",
              clean.returncode == 0
              and json.loads(clean.stdout)["findings"] == [])


def test_argo_workflows() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        config_dir = home / ".config" / "argo"
        config_dir.mkdir(parents=True)
        tokens = config_dir / "tokens.json"
        tokens.write_text(
            "{\n"
            '  "https://argo.example.com:443": "'
            + DUMMIES["argo_workflows_token"] + '"\n'
            "}\n",
            encoding="utf-8")
        result = run_cli(home, "--only", "argo-workflows", "--json")
        if result.returncode not in (0, 1):
            check("--only argo-workflows accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        aw = [f for f in findings if f["pattern"] == "argo_workflows_token"]
        check("argo-workflows detects the saved SSO token",
              result.returncode == 1 and len(aw) == 1
              and aw[0]["count"] == 1
              and Path(aw[0]["path"]).name == "tokens.json")
        check("argo-workflows credential values are masked",
              DUMMIES["argo_workflows_token"] not in result.stdout)
        tokens.rename(config_dir / "tokens.json.broken")
        broken = run_cli(home, "--only", "argo-workflows", "--json")
        check("breaking the argo-workflows tokens path drops the finding",
              broken.returncode == 0
              and json.loads(broken.stdout)["findings"] == [])
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        config_dir = home / ".config" / "argo"
        config_dir.mkdir(parents=True)
        (config_dir / "tokens.json").write_text(
            "{\n"
            '  "https://argo.example.com:443": ""\n'
            "}\n",
            encoding="utf-8")
        clean = run_cli(home, "--only", "argo-workflows", "--json")
        check("argo-workflows tokens file without a token does not fire",
              clean.returncode == 0
              and json.loads(clean.stdout)["findings"] == [])


def test_vcluster() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        config_dir = home / ".vcluster"
        config_dir.mkdir(parents=True)
        config = config_dir / "config.json"
        config.write_text(
            "{\n"
            '  "platform": {\n'
            '    "host": "https://platform.example.com",\n'
            '    "accesskey": "' + DUMMIES["vcluster_access_key"] + '"\n'
            "  }\n"
            "}\n",
            encoding="utf-8")
        result = run_cli(home, "--only", "vcluster", "--json")
        if result.returncode not in (0, 1):
            check("--only vcluster accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        vc = [f for f in findings if f["pattern"] == "vcluster_access_key"]
        check("vcluster detects the stored platform access key",
              result.returncode == 1 and len(vc) == 1
              and vc[0]["count"] == 1
              and Path(vc[0]["path"]).name == "config.json")
        check("vcluster credential values are masked",
              DUMMIES["vcluster_access_key"] not in result.stdout)
        config.rename(config_dir / "config.json.broken")
        broken = run_cli(home, "--only", "vcluster", "--json")
        check("breaking the vcluster config path drops the finding",
              broken.returncode == 0
              and json.loads(broken.stdout)["findings"] == [])
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        config_dir = home / ".vcluster"
        config_dir.mkdir(parents=True)
        (config_dir / "config.json").write_text(
            "{\n"
            '  "platform": {\n'
            '    "host": "https://platform.example.com",\n'
            '    "virtualClusterAccessKey": "'
            + DUMMIES["vcluster_access_key"] + '"\n'
            "  }\n"
            "}\n",
            encoding="utf-8")
        alt = run_cli(home, "--only", "vcluster", "--json")
        alt_findings = json.loads(alt.stdout)["findings"]
        vc = [f for f in alt_findings if f["pattern"] == "vcluster_access_key"]
        check("vcluster detects the deprecated virtualClusterAccessKey",
              alt.returncode == 1 and len(vc) == 1 and vc[0]["count"] == 1)
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        config_dir = home / ".vcluster"
        config_dir.mkdir(parents=True)
        (config_dir / "config.json").write_text(
            "{\n"
            '  "platform": {\n'
            '    "host": "https://platform.example.com",\n'
            '    "insecure": false\n'
            "  }\n"
            "}\n",
            encoding="utf-8")
        clean = run_cli(home, "--only", "vcluster", "--json")
        check("vcluster config without a key does not fire",
              clean.returncode == 0
              and json.loads(clean.stdout)["findings"] == [])


def test_posthog_cli() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        config_dir = home / ".posthog"
        config_dir.mkdir(parents=True)
        config = config_dir / "credentials.json"
        config.write_text(
            "{\n"
            '  "https://us.posthog.com": {\n'
            '    "api_key": "' + DUMMIES["posthog_api_key"] + '",\n'
            '    "project_id": "12345",\n'
            '    "host": "https://us.posthog.com"\n'
            "  }\n"
            "}\n",
            encoding="utf-8")
        result = run_cli(home, "--only", "posthog-cli", "--json")
        if result.returncode not in (0, 1):
            check("--only posthog-cli accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        ph = [f for f in findings if f["pattern"] == "posthog_api_key"]
        check("posthog-cli detects the stored personal API key",
              result.returncode == 1 and len(ph) == 1
              and ph[0]["count"] == 1
              and Path(ph[0]["path"]).name == "credentials.json")
        check("posthog-cli credential values are masked",
              DUMMIES["posthog_api_key"] not in result.stdout)
        config.rename(config_dir / "credentials.json.broken")
        broken = run_cli(home, "--only", "posthog-cli", "--json")
        check("breaking the posthog-cli credentials path drops the finding",
              broken.returncode == 0
              and json.loads(broken.stdout)["findings"] == [])
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        config_dir = home / ".posthog"
        config_dir.mkdir(parents=True)
        (config_dir / "credentials.json").write_text(
            "{\n"
            '  "https://us.posthog.com": {\n'
            '    "project_id": "12345",\n'
            '    "host": "https://us.posthog.com"\n'
            "  }\n"
            "}\n",
            encoding="utf-8")
        clean = run_cli(home, "--only", "posthog-cli", "--json")
        check("posthog-cli credentials without a key do not fire",
              clean.returncode == 0
              and json.loads(clean.stdout)["findings"] == [])


def test_momento() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        config_dir = home / ".momento"
        config_dir.mkdir(parents=True)
        config = config_dir / "credentials"
        config.write_text(
            "[default]\n"
            "token=" + DUMMIES["generic_assignment"] + "\n"
            "api_key_v2=" + DUMMIES["momento_api_key_v2"] + "\n"
            "endpoint=api.example.com\n",
            encoding="utf-8")
        result = run_cli(home, "--only", "momento", "--json")
        if result.returncode not in (0, 1):
            check("--only momento accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        v2 = [f for f in findings if f["pattern"] == "momento_api_key_v2"]
        check("momento detects the stored v2 API key",
              result.returncode == 1 and len(v2) == 1
              and v2[0]["count"] == 1
              and Path(v2[0]["path"]).name == "credentials")
        ga = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("momento detects the stored v1 token via generic_assignment",
              len(ga) == 1 and ga[0]["count"] == 1)
        check("momento credential values are masked",
              DUMMIES["momento_api_key_v2"] not in result.stdout
              and DUMMIES["generic_assignment"] not in result.stdout)
        config.rename(config_dir / "credentials.broken")
        broken = run_cli(home, "--only", "momento", "--json")
        check("breaking the momento credentials path drops the finding",
              broken.returncode == 0
              and json.loads(broken.stdout)["findings"] == [])
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        config_dir = home / ".momento"
        config_dir.mkdir(parents=True)
        (config_dir / "credentials").write_text(
            "[default]\n"
            "endpoint=api.example.com\n",
            encoding="utf-8")
        clean = run_cli(home, "--only", "momento", "--json")
        check("momento credentials without a key do not fire",
              clean.returncode == 0
              and json.loads(clean.stdout)["findings"] == [])


def test_dagster_cloud() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        config_dir = home / ".dagster_cloud_cli"
        config_dir.mkdir(parents=True)
        config = config_dir / "config"
        config.write_text(
            "organization: myorg\n"
            "user_token: " + DUMMIES["generic_assignment"] + "\n"
            "default_deployment: prod\n",
            encoding="utf-8")
        result = run_cli(home, "--only", "dagster-cloud", "--json")
        if result.returncode not in (0, 1):
            check("--only dagster-cloud accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("dagster-cloud detects the stored user token",
              result.returncode == 1 and len(matches) == 1
              and matches[0]["count"] == 1
              and Path(matches[0]["path"]).name == "config")
        check("dagster-cloud user token value is masked",
              DUMMIES["generic_assignment"] not in result.stdout)
        config.rename(config_dir / "config.broken")
        broken = run_cli(home, "--only", "dagster-cloud", "--json")
        check("breaking the dagster-cloud config path drops the finding",
              broken.returncode == 0
              and json.loads(broken.stdout)["findings"] == [])
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        config_dir = home / ".dagster_cloud_cli"
        config_dir.mkdir(parents=True)
        (config_dir / "config").write_text(
            "organization: myorg\n"
            "default_deployment: prod\n",
            encoding="utf-8")
        clean = run_cli(home, "--only", "dagster-cloud", "--json")
        check("dagster-cloud config without a user token does not fire",
              clean.returncode == 0
              and json.loads(clean.stdout)["findings"] == [])


def test_dstack() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        config_dir = home / ".dstack"
        config_dir.mkdir(parents=True)
        config = config_dir / "config.yml"
        config.write_text(
            "projects:\n"
            "  - name: main\n"
            "    url: http://127.0.0.1:3000\n"
            "    token: " + DUMMIES["generic_assignment"] + "\n"
            "    default: true\n",
            encoding="utf-8")
        result = run_cli(home, "--only", "dstack", "--json")
        if result.returncode not in (0, 1):
            check("--only dstack accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("dstack detects the stored user token",
              result.returncode == 1 and len(matches) == 1
              and matches[0]["count"] == 1
              and Path(matches[0]["path"]).name == "config.yml")
        check("dstack user token value is masked",
              DUMMIES["generic_assignment"] not in result.stdout)
        config.rename(config_dir / "config.yml.broken")
        broken = run_cli(home, "--only", "dstack", "--json")
        check("breaking the dstack config path drops the finding",
              broken.returncode == 0
              and json.loads(broken.stdout)["findings"] == [])
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        config_dir = home / ".dstack"
        config_dir.mkdir(parents=True)
        (config_dir / "config.yml").write_text(
            "projects:\n"
            "  - name: main\n"
            "    url: http://127.0.0.1:3000\n"
            "    default: true\n",
            encoding="utf-8")
        clean = run_cli(home, "--only", "dstack", "--json")
        check("dstack config without a user token does not fire",
              clean.returncode == 0
              and json.loads(clean.stdout)["findings"] == [])


def test_upbound() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        config_dir = home / ".up"
        config_dir.mkdir(parents=True)
        config = config_dir / "config.json"
        config.write_text(
            "{\n"
            '  "upbound": {\n'
            '    "default": "default",\n'
            '    "profiles": {\n'
            '      "default": {\n'
            '        "id": "user@example.com",\n'
            '        "type": "user",\n'
            '        "session": "' + DUMMIES["upbound_session_token"] + '",\n'
            '        "account": "my-org"\n'
            "      }\n"
            "    }\n"
            "  }\n"
            "}\n",
            encoding="utf-8")
        result = run_cli(home, "--only", "upbound", "--json")
        if result.returncode not in (0, 1):
            check("--only upbound accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "upbound_session_token"]
        check("upbound detects the stored session token",
              result.returncode == 1 and len(matches) == 1
              and matches[0]["count"] == 1
              and Path(matches[0]["path"]).name == "config.json")
        check("upbound session token value is masked",
              DUMMIES["upbound_session_token"] not in result.stdout)
        config.rename(config_dir / "config.json.broken")
        broken = run_cli(home, "--only", "upbound", "--json")
        check("breaking the Upbound config path drops the finding",
              broken.returncode == 0
              and json.loads(broken.stdout)["findings"] == [])
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        config_dir = home / ".up"
        config_dir.mkdir(parents=True)
        (config_dir / "config.json").write_text(
            "{\n"
            '  "upbound": {\n'
            '    "default": "default",\n'
            '    "profiles": {\n'
            '      "default": {\n'
            '        "id": "user@example.com",\n'
            '        "type": "user",\n'
            '        "account": "my-org"\n'
            "      }\n"
            "    }\n"
            "  }\n"
            "}\n",
            encoding="utf-8")
        clean = run_cli(home, "--only", "upbound", "--json")
        check("Upbound config without a session token does not fire",
              clean.returncode == 0
              and json.loads(clean.stdout)["findings"] == [])


def test_codefresh() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        config = home / ".cfconfig"
        config.write_text(
            "current-context: default\n"
            "contexts:\n"
            "  default:\n"
            "    type: APIKeyContext\n"
            "    name: default\n"
            "    url: https://g.codefresh.io\n"
            "    apiKey: " + DUMMIES["codefresh_api_key"] + "\n",
            encoding="utf-8")
        result = run_cli(home, "--only", "codefresh", "--json")
        if result.returncode not in (0, 1):
            check("--only codefresh accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("codefresh detects the stored API key",
              result.returncode == 1 and len(matches) == 1
              and matches[0]["count"] == 1
              and Path(matches[0]["path"]).name == ".cfconfig")
        check("codefresh API key value is masked",
              DUMMIES["codefresh_api_key"] not in result.stdout)
        config.rename(home / ".cfconfig.broken")
        broken = run_cli(home, "--only", "codefresh", "--json")
        check("breaking the Codefresh config path drops the finding",
              broken.returncode == 0
              and json.loads(broken.stdout)["findings"] == [])
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        (home / ".cfconfig").write_text(
            "current-context: default\n"
            "contexts:\n"
            "  default:\n"
            "    type: APIKeyContext\n"
            "    name: default\n"
            "    url: https://g.codefresh.io\n",
            encoding="utf-8")
        clean = run_cli(home, "--only", "codefresh", "--json")
        check("Codefresh config without an API key does not fire",
              clean.returncode == 0
              and json.loads(clean.stdout)["findings"] == [])


def test_infisical() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        config_dir = home / ".infisical"
        config_dir.mkdir(parents=True)
        config = config_dir / "infisical-config.json"
        config.write_text(
            "{\n"
            '  "loggedInUserEmail": "user@example.com",\n'
            '  "vaultBackendType": "file",\n'
            '  "vaultBackendPassphrase": "' + DUMMIES["infisical_vault_passphrase"] + '"\n'
            "}\n",
            encoding="utf-8")
        result = run_cli(home, "--only", "infisical", "--json")
        if result.returncode not in (0, 1):
            check("--only infisical accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "infisical_vault_passphrase"]
        check("infisical detects the stored vault passphrase",
              result.returncode == 1 and len(matches) == 1
              and matches[0]["count"] == 1
              and Path(matches[0]["path"]).name == "infisical-config.json")
        check("infisical vault passphrase value is masked",
              DUMMIES["infisical_vault_passphrase"] not in result.stdout)
        config.rename(config_dir / "infisical-config.json.broken")
        broken = run_cli(home, "--only", "infisical", "--json")
        check("breaking the Infisical config path drops the finding",
              broken.returncode == 0
              and json.loads(broken.stdout)["findings"] == [])
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        config_dir = home / ".infisical"
        config_dir.mkdir(parents=True)
        (config_dir / "infisical-config.json").write_text(
            "{\n"
            '  "loggedInUserEmail": "user@example.com",\n'
            '  "vaultBackendType": "file"\n'
            "}\n",
            encoding="utf-8")
        clean = run_cli(home, "--only", "infisical", "--json")
        check("Infisical config without a passphrase does not fire",
              clean.returncode == 0
              and json.loads(clean.stdout)["findings"] == [])


def test_clerk_cli() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        config_dir = home / ".config" / "clerk-cli"
        config_dir.mkdir(parents=True)
        config = config_dir / "config.json"
        config.write_text(
            "{\n"
            '  "access_token": "' + DUMMIES["generic_assignment"] + '"\n'
            "}\n",
            encoding="utf-8")
        result = run_cli(home, "--only", "clerk-cli", "--json")
        if result.returncode not in (0, 1):
            check("--only clerk-cli accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("clerk-cli detects the stored credential value",
              result.returncode == 1 and len(matches) == 1
              and matches[0]["count"] == 1
              and Path(matches[0]["path"]).name == "config.json")
        check("clerk-cli credential value is masked",
              DUMMIES["generic_assignment"] not in result.stdout)
        config.rename(config_dir / "config.json.broken")
        broken = run_cli(home, "--only", "clerk-cli", "--json")
        check("breaking the Clerk CLI config path drops the finding",
              broken.returncode == 0
              and json.loads(broken.stdout)["findings"] == [])
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        config_dir = home / ".config" / "clerk-cli"
        config_dir.mkdir(parents=True)
        (config_dir / "config.json").write_text(
            "{\n"
            '  "active_app_id": "app_123",\n'
            '  "subdomain": "example"\n'
            "}\n",
            encoding="utf-8")
        clean = run_cli(home, "--only", "clerk-cli", "--json")
        check("Clerk CLI config without a secret value does not fire",
              clean.returncode == 0
              and json.loads(clean.stdout)["findings"] == [])


def test_akeyless() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        profiles_dir = home / ".akeyless" / "profiles"
        profiles_dir.mkdir(parents=True)
        config = profiles_dir / "default.toml"
        config.write_text(
            '["default"]\n'
            "access_id = 'p-fixture'\n"
            "access_type = 'access_key'\n"
            "access_key = '" + DUMMIES["generic_assignment"] + "'\n",
            encoding="utf-8")
        result = run_cli(home, "--only", "akeyless", "--json")
        if result.returncode not in (0, 1):
            check("--only akeyless accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "akeyless_access_key"]
        check("akeyless detects the stored access key",
              result.returncode == 1 and len(matches) == 1
              and matches[0]["count"] == 1
              and Path(matches[0]["path"]).name == "default.toml")
        check("akeyless access key is masked",
              DUMMIES["generic_assignment"] not in result.stdout)
        config.rename(profiles_dir / "default.toml.broken")
        broken = run_cli(home, "--only", "akeyless", "--json")
        check("breaking the akeyless profile path drops the finding",
              broken.returncode == 0
              and json.loads(broken.stdout)["findings"] == [])
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        profiles_dir = home / ".akeyless" / "profiles"
        profiles_dir.mkdir(parents=True)
        (profiles_dir / "default.toml").write_text(
            '["default"]\n'
            "access_key = 'xxxx'\n",
            encoding="utf-8")
        clean = run_cli(home, "--only", "akeyless", "--json")
        check("akeyless profile without a secret value does not fire",
              clean.returncode == 0
              and json.loads(clean.stdout)["findings"] == [])


def test_apptainer() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        confdir = home / ".apptainer"
        confdir.mkdir(parents=True)
        config = confdir / "remote.yaml"
        config.write_text(
        "Active: myremote\n"
        "Remotes:\n"
        "    myremote:\n"
        "        url: enterprise.example.com\n"
        "        token: " + DUMMIES["generic_assignment"] + "\n",
            encoding="utf-8")
        result = run_cli(home, "--only", "apptainer", "--json")
        if result.returncode not in (0, 1):
            check("--only apptainer accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("apptainer detects the stored remote token",
              result.returncode == 1 and len(matches) == 1 and matches[0]["count"] == 1
              and Path(matches[0]["path"]).name == "remote.yaml")
        check("apptainer token is masked",
              DUMMIES["generic_assignment"] not in result.stdout)
        config.rename(confdir / "remote.yaml.broken")
        broken = run_cli(home, "--only", "apptainer", "--json")
        check("breaking the apptainer remote.yaml path makes --only apptainer empty",
              broken.returncode == 0
              and json.loads(broken.stdout)["findings"] == [])
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        confdir = home / ".apptainer"
        confdir.mkdir(parents=True)
        (confdir / "remote.yaml").write_text(
            "Active: myremote\nRemotes:\n    myremote:\n        url: enterprise.example.com\n",
            encoding="utf-8")
        clean = run_cli(home, "--only", "apptainer", "--json")
        check("apptainer remote.yaml without a token does not fire",
              clean.returncode == 0
              and json.loads(clean.stdout)["findings"] == [])


def test_perforce() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        unix_file = home / ".p4tickets"
        unix_file.write_text(
            "perforce.example.com:1666=testuser:" + DUMMIES["perforce_ticket"] + "\n",
            encoding="utf-8")
        windows_file = home / "p4tickets.txt"
        windows_file.write_text(
            "perforce.example.com:1666=testuser:" + DUMMIES["perforce_ticket"] + "\n",
            encoding="utf-8")
        result = run_cli(home, "--only", "perforce", "--json")
        if result.returncode not in (0, 1):
            check("--only perforce accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "perforce_ticket"]
        check("perforce detects the stored tickets in both documented files",
              result.returncode == 1 and len(matches) == 2
              and all(f["count"] == 1 for f in matches)
              and {Path(f["path"]).name for f in matches} == {".p4tickets", "p4tickets.txt"})
        check("perforce ticket is masked",
              DUMMIES["perforce_ticket"] not in result.stdout)
        unix_file.rename(home / ".p4tickets.broken")
        windows_file.rename(home / "p4tickets.txt.broken")
        broken = run_cli(home, "--only", "perforce", "--json")
        check("breaking the perforce ticket file paths makes --only perforce empty",
              broken.returncode == 0
              and json.loads(broken.stdout)["findings"] == [])
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        (home / ".p4tickets").write_text(
            "perforce.example.com:1666=testuser:notaticket\n",
            encoding="utf-8")
        clean = run_cli(home, "--only", "perforce", "--json")
        check(".p4tickets without a ticket value does not fire",
              clean.returncode == 0
              and json.loads(clean.stdout)["findings"] == [])


def test_solana() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        keypair_dir = home / ".config" / "solana"
        keypair_dir.mkdir(parents=True)
        keypair_file = keypair_dir / "id.json"
        keypair_file.write_text(
            DUMMIES["solana_keypair_secret"] + "\n",
            encoding="utf-8")
        result = run_cli(home, "--only", "solana", "--json")
        if result.returncode not in (0, 1):
            check("--only solana accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "solana_keypair_secret"]
        check("solana detects the stored keypair secret",
              result.returncode == 1 and len(matches) == 1 and matches[0]["count"] == 1
              and all(Path(f["path"]).name == "id.json" for f in matches))
        check("solana keypair secret is masked",
              DUMMIES["solana_keypair_secret"] not in result.stdout)
        keypair_file.rename(keypair_dir / "id.json.broken")
        broken = run_cli(home, "--only", "solana", "--json")
        check("breaking the solana id.json path makes --only solana empty",
              broken.returncode == 0
              and json.loads(broken.stdout)["findings"] == [])
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        keypair_dir = home / ".config" / "solana"
        keypair_dir.mkdir(parents=True)
        (keypair_dir / "id.json").write_text(
            "[1, 2, 3]\n",
            encoding="utf-8")
        clean = run_cli(home, "--only", "solana", "--json")
        check("id.json without a 64-byte keypair array does not fire",
              clean.returncode == 0
              and json.loads(clean.stdout)["findings"] == [])


def test_onepassword_cli() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        config_dir = home / ".config" / "op"
        config_dir.mkdir(parents=True)
        config_file = config_dir / "config"
        config_file.write_text(
            "{\n"
            '  "latest_signin": "my",\n'
            '  "accounts": [{"shorthand": "my", "domain": "my.1password.com", '
            '"email": "user@example.com", "accountKey": "'
            + DUMMIES["onepassword_secret_key"] + '"}]\n'
            "}\n",
            encoding="utf-8")
        result = run_cli(home, "--only", "onepassword-cli", "--json")
        if result.returncode not in (0, 1):
            check("--only onepassword-cli accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "onepassword_secret_key"]
        check("onepassword-cli detects the stored secret key",
              result.returncode == 1 and len(matches) == 1 and matches[0]["count"] == 1
              and all(Path(f["path"]).name == "config" for f in matches))
        check("onepassword-cli secret key is masked",
              DUMMIES["onepassword_secret_key"] not in result.stdout)
        config_file.rename(config_dir / "config.broken")
        broken = run_cli(home, "--only", "onepassword-cli", "--json")
        check("breaking the op config path makes --only onepassword-cli empty",
              broken.returncode == 0
              and json.loads(broken.stdout)["findings"] == [])
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        config_dir = home / ".config" / "op"
        config_dir.mkdir(parents=True)
        (config_dir / "config").write_text(
            '{"accounts": [{"shorthand": "my", "domain": "my.1password.com", '
            '"email": "user@example.com"}]}\n',
            encoding="utf-8")
        clean = run_cli(home, "--only", "onepassword-cli", "--json")
        check("op config file without a secret key does not fire",
              clean.returncode == 0
              and json.loads(clean.stdout)["findings"] == [])


def test_zulip() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        config_file = home / ".zuliprc"
        config_file.write_text(
            "[api]\n"
            "email = user@example.com\n"
            "key=" + DUMMIES["zuliprc_api_key"] + "\n"
            "site = https://example.zulipchat.com\n",
            encoding="utf-8")
        result = run_cli(home, "--only", "zulip", "--json")
        if result.returncode not in (0, 1):
            check("--only zulip accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        zk = [f for f in findings if f["pattern"] == "zuliprc_api_key"]
        check("zulip detects the stored api key",
              result.returncode == 1 and len(zk) == 1 and zk[0]["count"] == 1
              and all(Path(f["path"]).name == ".zuliprc" for f in findings))
        check("zulip api key is masked",
              DUMMIES["zuliprc_api_key"] not in result.stdout)
        config_file.rename(home / ".zuliprc.broken")
        broken = run_cli(home, "--only", "zulip", "--json")
        check("breaking the zuliprc path makes --only zulip empty",
              broken.returncode == 0
              and json.loads(broken.stdout)["findings"] == [])
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        (home / ".zuliprc").write_text(
            "[api]\n"
            "email = user@example.com\n"
            "site = https://example.zulipchat.com\n",
            encoding="utf-8")
        clean = run_cli(home, "--only", "zulip", "--json")
        check("zuliprc file without a secret does not fire",
              clean.returncode == 0
              and json.loads(clean.stdout)["findings"] == [])


def test_bugwarrior() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        bugwarrior_dir = home / ".config" / "bugwarrior"
        bugwarrior_dir.mkdir(parents=True)
        config_file = bugwarrior_dir / "bugwarriorrc"
        config_file.write_text(
            "[general]\n"
            "  targets = my_github\n"
            "\n"
            "[my_github]\n"
            "  service = github\n"
            "  github.login = user\n"
            "  github.token = " + DUMMIES["bugwarrior_github_token"] + "\n"
            "  github.username = user\n",
            encoding="utf-8")
        result = run_cli(home, "--only", "bugwarrior", "--json")
        if result.returncode not in (0, 1):
            check("--only bugwarrior accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        ga = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("bugwarrior detects the stored github token",
              result.returncode == 1 and len(ga) == 1 and ga[0]["count"] == 1
              and all(Path(f["path"]).name == "bugwarriorrc" for f in findings))
        check("bugwarrior github token is masked",
              DUMMIES["bugwarrior_github_token"] not in result.stdout)
        config_file.rename(bugwarrior_dir / "bugwarriorrc.broken")
        broken = run_cli(home, "--only", "bugwarrior", "--json")
        check("breaking the bugwarrior config path makes --only bugwarrior empty",
              broken.returncode == 0
              and json.loads(broken.stdout)["findings"] == [])
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        bugwarrior_dir = home / ".config" / "bugwarrior"
        bugwarrior_dir.mkdir(parents=True)
        (bugwarrior_dir / "bugwarriorrc").write_text(
            "[general]\n"
            "  targets = my_github\n"
            "\n"
            "[my_github]\n"
            "  service = github\n"
            "  github.login = user\n"
            "  github.username = user\n",
            encoding="utf-8")
        clean = run_cli(home, "--only", "bugwarrior", "--json")
        check("bugwarrior file without a secret does not fire",
              clean.returncode == 0
              and json.loads(clean.stdout)["findings"] == [])


def test_depot() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        depot_dir = home / ".config" / "depot"
        depot_dir.mkdir(parents=True)
        config_file = depot_dir / "depot.yaml"
        config_file.write_text(
            "api_token: " + DUMMIES["depot_api_token"] + "\n",
            encoding="utf-8")
        result = run_cli(home, "--only", "depot", "--json")
        if result.returncode not in (0, 1):
            check("--only depot accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        ga = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("depot detects the stored api token",
              result.returncode == 1 and len(ga) == 1 and ga[0]["count"] == 1
              and all(Path(f["path"]).name == "depot.yaml" for f in findings))
        check("depot api token is masked",
              DUMMIES["depot_api_token"] not in result.stdout)
        config_file.rename(home / "depot.yaml.broken")
        broken = run_cli(home, "--only", "depot", "--json")
        check("breaking the depot config path makes --only depot empty",
              broken.returncode == 0
              and json.loads(broken.stdout)["findings"] == [])
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        depot_dir = home / ".config" / "depot"
        depot_dir.mkdir(parents=True)
        (depot_dir / "depot.yaml").write_text(
            "org_id: fixture-org\n",
            encoding="utf-8")
        clean = run_cli(home, "--only", "depot", "--json")
        check("depot file without a token does not fire",
              clean.returncode == 0
              and json.loads(clean.stdout)["findings"] == [])


def test_anyscale() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        anyscale_dir = home / ".anyscale"
        anyscale_dir.mkdir(parents=True)
        credentials_file = anyscale_dir / "credentials.json"
        credentials_file.write_text(
            "{\n"
            '    "cli_token": "' + DUMMIES["anyscale_cli_token"] + '"\n'
            "}\n",
            encoding="utf-8")
        result = run_cli(home, "--only", "anyscale", "--json")
        if result.returncode not in (0, 1):
            check("--only anyscale accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        ga = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("anyscale detects the stored cli token",
              result.returncode == 1 and len(ga) == 1 and ga[0]["count"] == 1
              and all(Path(f["path"]).name == "credentials.json" for f in findings))
        check("anyscale cli token is masked",
              DUMMIES["anyscale_cli_token"] not in result.stdout)
        credentials_file.rename(home / "credentials.json.broken")
        broken = run_cli(home, "--only", "anyscale", "--json")
        check("breaking the anyscale credentials path makes --only anyscale empty",
              broken.returncode == 0
              and json.loads(broken.stdout)["findings"] == [])
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        anyscale_dir = home / ".anyscale"
        anyscale_dir.mkdir(parents=True)
        (anyscale_dir / "credentials.json").write_text(
            "{\n"
            '    "host": "https://console.anyscale.com"\n'
            "}\n",
            encoding="utf-8")
        clean = run_cli(home, "--only", "anyscale", "--json")
        check("anyscale file without a token does not fire",
              clean.returncode == 0
              and json.loads(clean.stdout)["findings"] == [])


def test_coder() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        coder_dir = home / ".config" / "coderv2"
        coder_dir.mkdir(parents=True)
        session = coder_dir / "session"
        session.write_text(DUMMIES["coder_session_token"] + "\n",
                           encoding="utf-8")
        result = run_cli(home, "--only", "coder", "--json")
        if result.returncode not in (0, 1):
            check("--only coder accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        ct = [f for f in findings if f["pattern"] == "coder_session_token"]
        check("coder detects the session token",
              result.returncode == 1 and len(ct) == 1 and ct[0]["count"] == 1
              and all(Path(f["path"]).name == "session" for f in findings))
        check("coder session token is masked",
              DUMMIES["coder_session_token"] not in result.stdout)
        session.rename(coder_dir / "session.broken")
        broken = run_cli(home, "--only", "coder", "--json")
        check("breaking the coder session path makes --only coder empty",
              broken.returncode == 0
              and json.loads(broken.stdout)["findings"] == [])
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        coder_dir = home / ".config" / "coderv2"
        coder_dir.mkdir(parents=True)
        (coder_dir / "session").write_text("short\n", encoding="utf-8")
        clean = run_cli(home, "--only", "coder", "--json")
        check("coder file without a token does not fire",
              clean.returncode == 0
              and json.loads(clean.stdout)["findings"] == [])


def test_xurl() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        xurl_dir = home / ".xurl"
        xurl_dir.mkdir(parents=True)
        auth = xurl_dir / "auth.yml"
        auth.write_text(
            "apps:\n"
            "  my-app:\n"
            "    client_id: XurlDummyClientId1234567890\n"
            "    client_secret: " + DUMMIES["xurl_client_secret"] + "\n"
            "    oauth2_tokens:\n"
            "      alice:\n"
            "        type: oauth2\n"
            "        oauth2:\n"
            "          access_token: \"" + DUMMIES["xurl_access_token"] + "\"\n"
            "          refresh_token: \"" + DUMMIES["xurl_access_token"] + "\"\n"
            "    bearer_token:\n"
            "      type: bearer\n"
            "      bearer: \"" + DUMMIES["xurl_bearer_token"] + "\"\n"
            "default_app: my-app\n",
            encoding="utf-8")
        result = run_cli(home, "--only", "xurl", "--json")
        if result.returncode not in (0, 1):
            check("--only xurl accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        bt = [f for f in findings if f["pattern"] == "xurl_bearer_token"]
        ga = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("xurl detects the bearer token and the generic assignments",
              result.returncode == 1 and len(bt) == 1 and bt[0]["count"] == 1
              and len(ga) >= 1
              and all(Path(f["path"]).name == "auth.yml" for f in findings))
        check("xurl credentials are masked",
              DUMMIES["xurl_client_secret"] not in result.stdout
              and DUMMIES["xurl_access_token"] not in result.stdout
              and DUMMIES["xurl_bearer_token"] not in result.stdout)
        auth.rename(xurl_dir / "auth.yml.broken")
        broken = run_cli(home, "--only", "xurl", "--json")
        check("breaking the xurl auth path makes --only xurl empty",
              broken.returncode == 0
              and json.loads(broken.stdout)["findings"] == [])
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        xurl_dir = home / ".xurl"
        xurl_dir.mkdir(parents=True)
        (xurl_dir / "auth.yml").write_text(
            "apps:\n"
            "  my-app:\n"
            "    client_id: XurlDummyClientId1234567890\n"
            "    client_secret: \n"
            "    bearer_token:\n"
            "      type: bearer\n"
            "      bearer: \"\"\n",
            encoding="utf-8")
        clean = run_cli(home, "--only", "xurl", "--json")
        check("xurl file without credentials does not fire",
              clean.returncode == 0
              and json.loads(clean.stdout)["findings"] == [])


def test_acquia() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        cfgdir = home / ".acquia"
        cfgdir.mkdir(parents=True)
        cfg = cfgdir / "cloud_api.conf"
        cfg.write_text(
            '{\n'
            '  "acli_key": "' + DUMMIES["acquia_key"] + '",\n'
            '  "acli_secret": "' + DUMMIES["acquia_secret"] + '"\n'
            '}\n',
            encoding="utf-8")
        result = run_cli(home, "--only", "acquia", "--json")
        if result.returncode not in (0, 1):
            check("--only acquia accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        ga = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("acquia detects the API secret",
              result.returncode == 1 and len(ga) == 1 and ga[0]["count"] == 1
              and all(Path(f["path"]).name == "cloud_api.conf" for f in findings))
        check("acquia credentials are masked",
              DUMMIES["acquia_key"] not in result.stdout
              and DUMMIES["acquia_secret"] not in result.stdout)
        cfg.rename(cfgdir / "cloud_api.conf.broken")
        broken = run_cli(home, "--only", "acquia", "--json")
        check("breaking the acquia path makes --only acquia empty",
              broken.returncode == 0
              and json.loads(broken.stdout)["findings"] == [])
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        cfgdir = home / ".config" / "acquia"
        cfgdir.mkdir(parents=True)
        (cfgdir / "cloud_api.conf").write_text(
            '{\n'
            '  "acli_key": "' + DUMMIES["acquia_key"] + '",\n'
            '  "acli_secret": "' + DUMMIES["acquia_secret"] + '"\n'
            '}\n',
            encoding="utf-8")
        xdg = run_cli(home, "--only", "acquia", "--json")
        ga = [f for f in json.loads(xdg.stdout)["findings"]
              if f["pattern"] == "generic_assignment"]
        check("acquia scans the XDG config location",
              xdg.returncode == 1 and len(ga) == 1 and ga[0]["count"] == 1)
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        cfgdir = home / ".acquia"
        cfgdir.mkdir(parents=True)
        (cfgdir / "cloud_api.conf").write_text(
            '{\n  "label": "work"\n}\n',
            encoding="utf-8")
        clean = run_cli(home, "--only", "acquia", "--json")
        check("acquia file without credentials does not fire",
              clean.returncode == 0
              and json.loads(clean.stdout)["findings"] == [])


def test_mkcert() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        cadir = home / ".local" / "share" / "mkcert"
        cadir.mkdir(parents=True)
        key = cadir / "rootCA-key.pem"
        key.write_text(
            "-----BEGIN PRIVATE KEY-----\n"
            + DUMMIES["mkcert_ca_key_body"] + "\n"
            "-----END PRIVATE KEY-----\n",
            encoding="utf-8")
        result = run_cli(home, "--only", "mkcert", "--json")
        if result.returncode not in (0, 1):
            check("--only mkcert accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        pk = [f for f in findings if f["pattern"] == "private_key_block"]
        check("mkcert detects the root CA private key",
              result.returncode == 1 and len(pk) == 1 and pk[0]["count"] == 1
              and all(Path(f["path"]).name == "rootCA-key.pem" for f in findings))
        check("mkcert key material is masked",
              DUMMIES["mkcert_ca_key_body"] not in result.stdout)
        key.rename(cadir / "rootCA-key.pem.broken")
        broken = run_cli(home, "--only", "mkcert", "--json")
        check("breaking the mkcert path makes --only mkcert empty",
              broken.returncode == 0
              and json.loads(broken.stdout)["findings"] == [])
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        cadir = home / "AppData" / "Roaming" / "mkcert"
        cadir.mkdir(parents=True)
        (cadir / "rootCA-key.pem").write_text(
            "-----BEGIN PRIVATE KEY-----\n"
            + DUMMIES["mkcert_ca_key_body"] + "\n"
            "-----END PRIVATE KEY-----\n",
            encoding="utf-8")
        win = run_cli(home, "--only", "mkcert", "--json")
        pk = [f for f in json.loads(win.stdout)["findings"]
              if f["pattern"] == "private_key_block"]
        check("mkcert scans the Windows AppData Roaming location",
              win.returncode == 1 and len(pk) == 1 and pk[0]["count"] == 1)
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        cadir = home / "AppData" / "Local" / "mkcert"
        cadir.mkdir(parents=True)
        (cadir / "rootCA-key.pem").write_text(
            "-----BEGIN PRIVATE KEY-----\n"
            + DUMMIES["mkcert_ca_key_body"] + "\n"
            "-----END PRIVATE KEY-----\n",
            encoding="utf-8")
        winlocal = run_cli(home, "--only", "mkcert", "--json")
        pk = [f for f in json.loads(winlocal.stdout)["findings"]
              if f["pattern"] == "private_key_block"]
        check("mkcert scans the Windows LocalAppData location",
              winlocal.returncode == 1 and len(pk) == 1 and pk[0]["count"] == 1)
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        cadir = home / ".local" / "share" / "mkcert"
        cadir.mkdir(parents=True)
        (cadir / "rootCA.pem").write_text(
            "-----BEGIN CERTIFICATE-----\n"
            + "Ce" * 32 + "\n"
            "-----END CERTIFICATE-----\n",
            encoding="utf-8")
        clean = run_cli(home, "--only", "mkcert", "--json")
        check("mkcert certificate without the key does not fire",
              clean.returncode == 0
              and json.loads(clean.stdout)["findings"] == [])


def test_insomnia() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        cfgdir = home / ".config" / "Insomnia"
        cfgdir.mkdir(parents=True)
        env = cfgdir / "insomnia.Environment.db"
        env.write_text(
            '{"_id": "env_1", "name": "Production", "data": {"api_key": "' + DUMMIES["insomnia_env_api_key"] + '", "base_url": "https://api.example.com"}}\n',
            encoding="utf-8")
        req = cfgdir / "insomnia.Request.db"
        req.write_text(
            '{"_id": "req_1", "name": "Get Users", "url": "https://api.example.com/users", "method": "GET", "authentication": {"type": "bearer", "token": "' + DUMMIES["insomnia_request_token"] + '"}}\n',
            encoding="utf-8")
        result = run_cli(home, "--only", "insomnia", "--json")
        if result.returncode not in (0, 1):
            check("--only insomnia accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        ga = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("insomnia detects the env api_key and the request token",
              result.returncode == 1 and len(ga) == 2
              and all(f["count"] == 1 for f in ga)
              and {Path(f["path"]).name for f in ga}
              == {"insomnia.Environment.db", "insomnia.Request.db"})
        check("insomnia credentials are masked",
              DUMMIES["insomnia_env_api_key"] not in result.stdout
              and DUMMIES["insomnia_request_token"] not in result.stdout)
        env.rename(cfgdir / "insomnia.Environment.db.broken")
        req.rename(cfgdir / "insomnia.Request.db.broken")
        broken = run_cli(home, "--only", "insomnia", "--json")
        check("breaking insomnia paths makes --only insomnia empty",
              broken.returncode == 0
              and json.loads(broken.stdout)["findings"] == [])
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        cfgdir = home / "AppData" / "Roaming" / "Insomnia"
        cfgdir.mkdir(parents=True)
        (cfgdir / "insomnia.Environment.db").write_text(
            '{"_id": "env_1", "name": "Production", "data": {"api_key": "' + DUMMIES["insomnia_env_api_key"] + '"}}\n',
            encoding="utf-8")
        win = run_cli(home, "--only", "insomnia", "--json")
        ga = [f for f in json.loads(win.stdout)["findings"]
              if f["pattern"] == "generic_assignment"]
        check("insomnia scans the Windows AppData location",
              win.returncode == 1 and len(ga) == 1 and ga[0]["count"] == 1)
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        cfgdir = home / ".config" / "Insomnia"
        cfgdir.mkdir(parents=True)
        (cfgdir / "insomnia.Environment.db").write_text(
            '{"_id": "env_1", "name": "Production Env", "data": {"region": "us"}}\n',
            encoding="utf-8")
        (cfgdir / "insomnia.Request.db").write_text(
            '{"_id": "req_1", "name": "List Users", "method": "GET"}\n',
            encoding="utf-8")
        clean = run_cli(home, "--only", "insomnia", "--json")
        check("insomnia data without credentials does not fire",
              clean.returncode == 0
              and json.loads(clean.stdout)["findings"] == [])


def test_qovery() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        cfgdir = home / ".qovery"
        cfgdir.mkdir(parents=True)
        cfg = cfgdir / "context.json"
        cfg.write_text(
            '{\n'
            '  "access_token": "' + DUMMIES["qovery_access_token"] + '",\n'
            '  "access_token_expiration": "2026-12-25T00:00:00Z",\n'
            '  "refresh_token": "' + DUMMIES["qovery_refresh_token"] + '",\n'
            '  "organization_id": "123e4567-e89b-12d3-a456-426614174000"\n'
            '}\n',
            encoding="utf-8")
        result = run_cli(home, "--only", "qovery", "--json")
        if result.returncode not in (0, 1):
            check("--only qovery accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        ga = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("qovery detects the access and refresh tokens",
              result.returncode == 1 and len(ga) == 1 and ga[0]["count"] == 2
              and all(Path(f["path"]).name == "context.json" for f in findings))
        check("qovery credentials are masked",
              DUMMIES["qovery_access_token"] not in result.stdout
              and DUMMIES["qovery_refresh_token"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        cfg.rename(cfgdir / "context.json.broken")
        broken = run_cli(home, "--only", "qovery", "--json")
        after = {(Path(f["path"]).name, f["pattern"]) for f in json.loads(broken.stdout)["findings"]}
        check("breaking qovery paths removes the expected pairs",
              (before - after) == {("context.json", "generic_assignment")})
        check("breaking qovery paths makes --only qovery empty",
              broken.returncode == 0 and not after)
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        cfgdir = home / ".qovery"
        cfgdir.mkdir(parents=True)
        (cfgdir / "context.json").write_text(
            '{\n'
            '  "organization_id": "123e4567-e89b-12d3-a456-426614174000",\n'
            '  "project_id": "123e4567-e89b-12d3-a456-426614174001"\n'
            '}\n',
            encoding="utf-8")
        clean = run_cli(home, "--only", "qovery", "--json")
        check("qovery context without credentials does not fire",
              clean.returncode == 0
              and json.loads(clean.stdout)["findings"] == [])


def test_northflank() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        cfgdir = home / ".northflank"
        cfgdir.mkdir(parents=True)
        cfg = cfgdir / "config.json"
        cfg.write_text(
            '{\n'
            '  "contexts": [\n'
            '    {"name": "default", "apiToken": "' + DUMMIES["northflank_token"] + '"}\n'
            '  ]\n'
            '}\n',
            encoding="utf-8")
        result = run_cli(home, "--only", "northflank", "--json")
        if result.returncode not in (0, 1):
            check("--only northflank accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        ga = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("northflank detects the API token",
              result.returncode == 1 and len(ga) == 1 and ga[0]["count"] == 1
              and all(Path(f["path"]).name == "config.json" for f in findings))
        check("northflank credentials are masked",
              DUMMIES["northflank_token"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        cfg.rename(cfgdir / "config.json.broken")
        broken = run_cli(home, "--only", "northflank", "--json")
        after = {(Path(f["path"]).name, f["pattern"]) for f in json.loads(broken.stdout)["findings"]}
        check("breaking northflank paths removes the expected pairs",
              (before - after) == {("config.json", "generic_assignment")})
        check("breaking northflank paths makes --only northflank empty",
              broken.returncode == 0 and not after)
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        cfgdir = home / ".northflank"
        cfgdir.mkdir(parents=True)
        (cfgdir / "config.json").write_text(
            '{\n'
            '  "contexts": [\n'
            '    {"name": "default", "apiUrl": "https://api.northflank.com"}\n'
            '  ]\n'
            '}\n',
            encoding="utf-8")
        clean = run_cli(home, "--only", "northflank", "--json")
        check("northflank config without credentials does not fire",
              clean.returncode == 0
              and json.loads(clean.stdout)["findings"] == [])


def test_koyeb() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        cfg = home / ".koyeb.yaml"
        cfg.write_text(
            'token: ' + DUMMIES["koyeb_token"] + '\n',
            encoding="utf-8")
        result = run_cli(home, "--only", "koyeb", "--json")
        if result.returncode not in (0, 1):
            check("--only koyeb accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        ga = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("koyeb detects the personal access token",
              result.returncode == 1 and len(ga) == 1 and ga[0]["count"] == 1
              and all(Path(f["path"]).name == ".koyeb.yaml" for f in findings))
        check("koyeb credentials are masked",
              DUMMIES["koyeb_token"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        cfg.rename(home / ".koyeb.yaml.broken")
        broken = run_cli(home, "--only", "koyeb", "--json")
        after = {(Path(f["path"]).name, f["pattern"]) for f in json.loads(broken.stdout)["findings"]}
        check("breaking koyeb paths removes the expected pairs",
              (before - after) == {(".koyeb.yaml", "generic_assignment")})
        check("breaking koyeb paths makes --only koyeb empty",
              broken.returncode == 0 and not after)
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        (home / ".koyeb.yaml").write_text(
            'organization: myorg\n',
            encoding="utf-8")
        clean = run_cli(home, "--only", "koyeb", "--json")
        check("koyeb config without credentials does not fire",
              clean.returncode == 0
              and json.loads(clean.stdout)["findings"] == [])


def test_daytona() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        cfgdir = home / ".config" / "daytona"
        cfgdir.mkdir(parents=True)
        cfg = cfgdir / "config.json"
        cfg.write_text(
            '{\n'
            '  "activeProfile": "default",\n'
            '  "profiles": [\n'
            '    {"id": "default", "name": "default",\n'
            '     "api": {"url": "https://api.daytona.com",\n'
            '             "token": {"accessToken": "' + DUMMIES["daytona_access_token"] + '"}}}\n'
            '  ]\n'
            '}\n',
            encoding="utf-8")
        result = run_cli(home, "--only", "daytona", "--json")
        if result.returncode not in (0, 1):
            check("--only daytona accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        ga = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("daytona detects the access token",
              result.returncode == 1 and len(ga) == 1 and ga[0]["count"] == 1
              and all(Path(f["path"]).name == "config.json" for f in findings))
        check("daytona access token is masked",
              DUMMIES["daytona_access_token"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        cfg.rename(cfgdir / "config.json.broken")
        broken = run_cli(home, "--only", "daytona", "--json")
        after = {(Path(f["path"]).name, f["pattern"]) for f in json.loads(broken.stdout)["findings"]}
        check("breaking daytona paths removes the expected pairs",
              (before - after) == {("config.json", "generic_assignment"),
                                   ("config.json", "convex_access_token")})
        check("breaking daytona paths makes --only daytona empty",
              broken.returncode == 0 and not after)
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        cfgdir = home / ".config" / "daytona"
        cfgdir.mkdir(parents=True)
        (cfgdir / "config.json").write_text(
            '{"profiles": [{"api": {"url": "https://api.daytona.com"}}]}\n',
            encoding="utf-8")
        clean = run_cli(home, "--only", "daytona", "--json")
        check("daytona config without a token does not fire",
              clean.returncode == 0
              and json.loads(clean.stdout)["findings"] == [])


def test_runpod() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        cfgdir = home / ".runpod"
        cfgdir.mkdir(parents=True)
        cfg = cfgdir / "config.toml"
        cfg.write_text(
            'apikey = "' + DUMMIES["runpod_api_key"] + '"\n'
            'apiUrl = "https://api.runpod.io/graphql"\n'
            'restApiUrl = "https://api.runpod.io/v2"\n',
            encoding="utf-8")
        result = run_cli(home, "--only", "runpod", "--json")
        if result.returncode not in (0, 1):
            check("--only runpod accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        ga = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("runpod detects the api key",
              result.returncode == 1 and len(ga) == 1 and ga[0]["count"] == 1
              and all(Path(f["path"]).name == "config.toml" for f in findings))
        check("runpod api key is masked",
              DUMMIES["runpod_api_key"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        cfg.rename(cfgdir / "config.toml.broken")
        broken = run_cli(home, "--only", "runpod", "--json")
        after = {(Path(f["path"]).name, f["pattern"]) for f in json.loads(broken.stdout)["findings"]}
        check("breaking runpod paths removes the expected pairs",
              (before - after) == {("config.toml", "generic_assignment")})
        check("breaking runpod paths makes --only runpod empty",
              broken.returncode == 0 and not after)
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        cfgdir = home / ".runpod"
        cfgdir.mkdir(parents=True)
        (cfgdir / "config.toml").write_text(
            'apiUrl = "https://api.runpod.io/graphql"\n'
            'restApiUrl = "https://api.runpod.io/v2"\n',
            encoding="utf-8")
        clean = run_cli(home, "--only", "runpod", "--json")
        check("runpod config without an api key does not fire",
              clean.returncode == 0
              and json.loads(clean.stdout)["findings"] == [])


def test_spacectl() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        cfgdir = home / ".spacelift"
        cfgdir.mkdir(parents=True)
        cfg = cfgdir / "config.json"
        cfg.write_text(
            "{\n"
            '    "profiles": [\n'
            "        {\n"
            '            "alias": "my-account",\n'
            '            "credentials": {\n'
            '                "type": 1,\n'
            '                "endpoint": "https://example.app.spacelift.io",\n'
            '                "key_id": "01EXAMPLEKEYID",\n'
            '                "key_secret": "' + DUMMIES["spacectl_key_secret"] + '"\n'
            "            }\n"
            "        },\n"
            "        {\n"
            '            "alias": "token-account",\n'
            '            "credentials": {\n'
            '                "type": 3,\n'
            '                "endpoint": "https://example.app.spacelift.io",\n'
            '                "access_token": "' + DUMMIES["spacectl_access_token"] + '"\n'
            "            }\n"
            "        }\n"
            "    ],\n"
            '    "current_profile": "my-account"\n'
            "}\n",
            encoding="utf-8")
        result = run_cli(home, "--only", "spacectl", "--json")
        if result.returncode not in (0, 1):
            check("--only spacectl accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        ga = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("spacectl detects the key secret and access token",
              result.returncode == 1 and len(ga) == 1 and ga[0]["count"] == 2
              and all(Path(f["path"]).name == "config.json" for f in findings))
        check("spacectl values are masked",
              DUMMIES["spacectl_key_secret"] not in result.stdout
              and DUMMIES["spacectl_access_token"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        cfg.rename(cfgdir / "config.json.broken")
        broken = run_cli(home, "--only", "spacectl", "--json")
        after = {(Path(f["path"]).name, f["pattern"]) for f in json.loads(broken.stdout)["findings"]}
        check("breaking spacectl paths removes the expected pairs",
              (before - after) == {("config.json", "generic_assignment")})
        check("breaking spacectl paths makes --only spacectl empty",
              broken.returncode == 0 and not after)
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        cfgdir = home / ".spacelift"
        cfgdir.mkdir(parents=True)
        (cfgdir / "config.json").write_text(
            "{\n"
            '    "profiles": [\n'
            "        {\n"
            '            "alias": "my-account",\n'
            '            "credentials": {\n'
            '                "type": 1,\n'
            '                "endpoint": "https://example.app.spacelift.io",\n'
            '                "key_id": "01EXAMPLEKEYID"\n'
            "            }\n"
            "        }\n"
            "    ]\n"
            "}\n",
            encoding="utf-8")
        clean = run_cli(home, "--only", "spacectl", "--json")
        check("spacectl profiles without secrets do not fire",
              clean.returncode == 0
              and json.loads(clean.stdout)["findings"] == [])


def test_conan() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        cfgdir = home / ".conan2"
        cfgdir.mkdir(parents=True)
        cfg = cfgdir / "credentials.json"
        cfg.write_text(
            "{\n"
            '    "credentials": [\n'
            "        {\n"
            '            "remote": "default",\n'
            '            "user": "fixtureuser",\n'
            '            "password": "' + DUMMIES["conan_password"] + '"\n'
            "        }\n"
            "    ]\n"
            "}\n",
            encoding="utf-8")
        result = run_cli(home, "--only", "conan", "--json")
        if result.returncode not in (0, 1):
            check("--only conan accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        ga = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("conan detects the plaintext remote password",
              result.returncode == 1 and len(ga) == 1 and ga[0]["count"] == 1
              and all(Path(f["path"]).name == "credentials.json" for f in findings))
        check("conan values are masked",
              DUMMIES["conan_password"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        cfg.rename(cfgdir / "credentials.json.broken")
        broken = run_cli(home, "--only", "conan", "--json")
        after = {(Path(f["path"]).name, f["pattern"]) for f in json.loads(broken.stdout)["findings"]}
        check("breaking conan paths removes the expected pairs",
              ("credentials.json", "generic_assignment") in (before - after))
        check("breaking conan paths makes --only conan empty",
              broken.returncode == 0 and not after)
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        cfgdir = home / ".conan2"
        cfgdir.mkdir(parents=True)
        (cfgdir / "credentials.json").write_text(
            "{\n"
            '    "credentials": [\n'
            "        {\n"
            '            "remote": "default",\n'
            '            "user": "fixtureuser",\n'
            '            "password": ""\n'
            "        }\n"
            "    ]\n"
            "}\n",
            encoding="utf-8")
        clean = run_cli(home, "--only", "conan", "--json")
        check("conan credentials without a password do not fire",
              clean.returncode == 0
              and json.loads(clean.stdout)["findings"] == [])


def test_k6() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        cfgdir = home / ".config" / "k6"
        cfgdir.mkdir(parents=True)
        cfg = cfgdir / "config.json"
        cfg.write_text(
            "{\n"
            '  "collectors": {\n'
            '    "cloud": {\n'
            '      "token": "' + DUMMIES["k6_token"] + '"\n'
            "    }\n"
            "  }\n"
            "}\n",
            encoding="utf-8")
        result = run_cli(home, "--only", "k6", "--json")
        if result.returncode not in (0, 1):
            check("--only k6 accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        ga = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("k6 detects the plaintext cloud token",
              result.returncode == 1 and len(ga) == 1 and ga[0]["count"] == 1
              and all(Path(f["path"]).name == "config.json" for f in findings))
        check("k6 values are masked",
              DUMMIES["k6_token"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        cfg.rename(cfgdir / "config.json.broken")
        broken = run_cli(home, "--only", "k6", "--json")
        after = {(Path(f["path"]).name, f["pattern"]) for f in json.loads(broken.stdout)["findings"]}
        check("breaking k6 paths removes the expected pairs",
              ("config.json", "generic_assignment") in (before - after))
        check("breaking k6 paths makes --only k6 empty",
              broken.returncode == 0 and not after)
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        legacy = home / ".config" / "loadimpact" / "k6"
        legacy.mkdir(parents=True)
        (legacy / "config.json").write_text(
            "{\n"
            '  "collectors": {\n'
            '    "cloud": {\n'
            '      "token": "' + DUMMIES["k6_token"] + '"\n'
            "    }\n"
            "  }\n"
            "}\n",
            encoding="utf-8")
        leg = run_cli(home, "--only", "k6", "--json")
        check("k6 legacy loadimpact/k6 config.json is scanned",
              leg.returncode == 1
              and json.loads(leg.stdout)["findings"] != [])
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        macdir = home / "Library" / "Application Support" / "k6"
        macdir.mkdir(parents=True)
        (macdir / "config.json").write_text(
            "{\n"
            '  "collectors": {\n'
            '    "cloud": {\n'
            '      "token": "' + DUMMIES["k6_token"] + '"\n'
            "    }\n"
            "  }\n"
            "}\n",
            encoding="utf-8")
        mac = run_cli(home, "--only", "k6", "--json")
        check("k6 macOS config.json is scanned",
              mac.returncode == 1
              and json.loads(mac.stdout)["findings"] != [])
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        cfgdir = home / ".config" / "k6"
        cfgdir.mkdir(parents=True)
        (cfgdir / "config.json").write_text(
            "{\n"
            '  "vus": 10,\n'
            '  "duration": "30s"\n'
            "}\n",
            encoding="utf-8")
        clean = run_cli(home, "--only", "k6", "--json")
        check("k6 config without a token does not fire",
              clean.returncode == 0
              and json.loads(clean.stdout)["findings"] == [])


def test_bundler() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        cfgdir = home / ".bundle"
        cfgdir.mkdir(parents=True)
        cfg = cfgdir / "config"
        cfg.write_text(
            "---\n"
            'BUNDLE_GEMS__EXAMPLE__COM: "fixtureuser:' + DUMMIES["bundler_password"] + '"\n'
            'BUNDLE_PATH: "vendor/bundle"\n',
            encoding="utf-8")
        result = run_cli(home, "--only", "bundler", "--json")
        if result.returncode not in (0, 1):
            check("--only bundler accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        bc = [f for f in findings if f["pattern"] == "bundler_source_credentials"]
        check("bundler detects the plaintext gem source credentials",
              result.returncode == 1 and len(bc) == 1 and bc[0]["count"] == 1
              and all(Path(f["path"]).name == "config" for f in findings))
        check("bundler values are masked",
              DUMMIES["bundler_password"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        cfg.rename(cfgdir / "config.broken")
        broken = run_cli(home, "--only", "bundler", "--json")
        after = {(Path(f["path"]).name, f["pattern"]) for f in json.loads(broken.stdout)["findings"]}
        check("breaking bundler paths removes the expected pairs",
              ("config", "bundler_source_credentials") in (before - after))
        check("breaking bundler paths makes --only bundler empty",
              broken.returncode == 0 and not after)
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        cfgdir = home / ".bundle"
        cfgdir.mkdir(parents=True)
        (cfgdir / "config").write_text(
            "---\n"
            'BUNDLE_PATH: "vendor/bundle"\n'
            'BUNDLE_MIRROR__HTTPS://RUBYGEMS__ORG/: "https://mirror.example.com"\n'
            'BUNDLE_JOBS: "4"\n',
            encoding="utf-8")
        clean = run_cli(home, "--only", "bundler", "--json")
        check("bundler config without credentials does not fire",
              clean.returncode == 0
              and json.loads(clean.stdout)["findings"] == [])


def test_megatools() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        rc = home / ".megarc"
        rc.write_text(
            "[Login]\n"
            "Username = user@example.com\n"
            "Password = " + DUMMIES["megatools_password"] + "\n",
            encoding="utf-8")
        result = run_cli(home, "--only", "megatools", "--json")
        if result.returncode not in (0, 1):
            check("--only megatools accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        ga = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("megatools detects the plaintext login password",
              result.returncode == 1 and len(ga) == 1 and ga[0]["count"] == 1
              and all(Path(f["path"]).name == ".megarc" for f in findings))
        check("megatools values are masked",
              DUMMIES["megatools_password"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        rc.rename(home / ".megarc.broken")
        broken = run_cli(home, "--only", "megatools", "--json")
        after = {(Path(f["path"]).name, f["pattern"]) for f in json.loads(broken.stdout)["findings"]}
        check("breaking megatools paths removes the expected pairs",
              (".megarc", "generic_assignment") in (before - after))
        check("breaking megatools paths makes --only megatools empty",
              broken.returncode == 0 and not after)
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        (home / "mega.ini").write_text(
            "[Login]\n"
            "Username = user@example.com\n"
            "Password = " + DUMMIES["megatools_password"] + "\n",
            encoding="utf-8")
        win = run_cli(home, "--only", "megatools", "--json")
        check("megatools mega.ini (Windows profile) is scanned",
              win.returncode == 1
              and json.loads(win.stdout)["findings"] != [])
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        (home / ".megarc").write_text(
            "[Login]\n"
            "Username = user@example.com\n"
            "[Network]\n"
            "SpeedLimit = 1024\n",
            encoding="utf-8")
        clean = run_cli(home, "--only", "megatools", "--json")
        check("megatools config without a password does not fire",
              clean.returncode == 0
              and json.loads(clean.stdout)["findings"] == [])


def test_zrok() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        zrok_dir = home / ".zrok"
        zrok_dir.mkdir(parents=True)
        env = zrok_dir / "environment.json"
        env.write_text(
            "{\"zrok_token\": \"" + DUMMIES["zrok_token"] + "\", "
            "\"ziti_identity\": \"default\", "
            "\"api_endpoint\": \"https://api.zrok.io\"}\n",
            encoding="utf-8")
        result = run_cli(home, "--only", "zrok", "--json")
        if result.returncode not in (0, 1):
            check("--only zrok accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        ga = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("zrok detects the plaintext account token",
              result.returncode == 1 and len(ga) == 1 and ga[0]["count"] == 1
              and all(Path(f["path"]).name == "environment.json" for f in findings))
        check("zrok values are masked",
              DUMMIES["zrok_token"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        env.rename(zrok_dir / "environment.json.broken")
        broken = run_cli(home, "--only", "zrok", "--json")
        after = {(Path(f["path"]).name, f["pattern"]) for f in json.loads(broken.stdout)["findings"]}
        check("breaking zrok paths removes the expected pairs",
              ("environment.json", "generic_assignment") in (before - after))
        check("breaking zrok paths makes --only zrok empty",
              broken.returncode == 0 and not after)
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        zrok_dir = home / ".zrok"
        zrok_dir.mkdir(parents=True)
        (zrok_dir / "environment.json").write_text(
            "{\"ziti_identity\": \"default\", "
            "\"api_endpoint\": \"https://api.zrok.io\"}\n",
            encoding="utf-8")
        clean = run_cli(home, "--only", "zrok", "--json")
        check("zrok environment without a token does not fire",
              clean.returncode == 0
              and json.loads(clean.stdout)["findings"] == [])


def test_gotify() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        cfgdir = home / ".config" / "gotify"
        cfgdir.mkdir(parents=True)
        cfg = cfgdir / "cli.json"
        cfg.write_text(
            "{\"token\": \"" + DUMMIES["gotify_token"] + "\", "
            "\"url\": \"https://gotify.example.org\"}\n",
            encoding="utf-8")
        result = run_cli(home, "--only", "gotify", "--json")
        if result.returncode not in (0, 1):
            check("--only gotify accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        ga = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("gotify detects the plaintext application token",
              result.returncode == 1 and len(ga) == 1 and ga[0]["count"] == 1
              and all(Path(f["path"]).name == "cli.json" for f in findings))
        check("gotify values are masked",
              DUMMIES["gotify_token"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        cfg.rename(cfgdir / "cli.json.broken")
        broken = run_cli(home, "--only", "gotify", "--json")
        after = {(Path(f["path"]).name, f["pattern"]) for f in json.loads(broken.stdout)["findings"]}
        check("breaking gotify paths removes the expected pairs",
              ("cli.json", "generic_assignment") in (before - after))
        check("breaking gotify paths makes --only gotify empty",
              broken.returncode == 0 and not after)
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        cfgdir = home / ".gotify"
        cfgdir.mkdir(parents=True)
        (cfgdir / "cli.json").write_text(
            "{\"token\": \"" + DUMMIES["gotify_token"] + "\", "
            "\"url\": \"https://gotify.example.org\"}\n",
            encoding="utf-8")
        dotdir = run_cli(home, "--only", "gotify", "--json")
        check("gotify ~/.gotify/cli.json is scanned",
              dotdir.returncode == 1
              and json.loads(dotdir.stdout)["findings"] != [])
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        cfgdir = home / "Library" / "Application Support" / "gotify"
        cfgdir.mkdir(parents=True)
        (cfgdir / "cli.json").write_text(
            "{\"token\": \"" + DUMMIES["gotify_token"] + "\", "
            "\"url\": \"https://gotify.example.org\"}\n",
            encoding="utf-8")
        mac = run_cli(home, "--only", "gotify", "--json")
        check("gotify macOS cli.json is scanned",
              mac.returncode == 1
              and json.loads(mac.stdout)["findings"] != [])
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        cfgdir = home / ".config" / "gotify"
        cfgdir.mkdir(parents=True)
        (cfgdir / "cli.json").write_text(
            "{\"url\": \"https://gotify.example.org\"}\n",
            encoding="utf-8")
        clean = run_cli(home, "--only", "gotify", "--json")
        check("gotify cli config without a token does not fire",
              clean.returncode == 0
              and json.loads(clean.stdout)["findings"] == [])


def test_ntfy() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        cfgdir = home / ".config" / "ntfy"
        cfgdir.mkdir(parents=True)
        cfg = cfgdir / "client.yml"
        cfg.write_text(
            "default-host: https://ntfy.example.org\n"
            "default-token: " + DUMMIES["ntfy_token"] + "\n",
            encoding="utf-8")
        result = run_cli(home, "--only", "ntfy", "--json")
        if result.returncode not in (0, 1):
            check("--only ntfy accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        ga = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("ntfy detects the plaintext default token",
              result.returncode == 1 and len(ga) == 1 and ga[0]["count"] == 1
              and all(Path(f["path"]).name == "client.yml" for f in findings))
        check("ntfy values are masked",
              DUMMIES["ntfy_token"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        cfg.rename(cfgdir / "client.yml.broken")
        broken = run_cli(home, "--only", "ntfy", "--json")
        after = {(Path(f["path"]).name, f["pattern"]) for f in json.loads(broken.stdout)["findings"]}
        check("breaking ntfy paths removes the expected pairs",
              ("client.yml", "generic_assignment") in (before - after))
        check("breaking ntfy paths makes --only ntfy empty",
              broken.returncode == 0 and not after)
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        cfgdir = home / "Library" / "Application Support" / "ntfy"
        cfgdir.mkdir(parents=True)
        (cfgdir / "client.yml").write_text(
            "default-host: https://ntfy.example.org\n"
            "default-token: " + DUMMIES["ntfy_token"] + "\n",
            encoding="utf-8")
        mac = run_cli(home, "--only", "ntfy", "--json")
        check("ntfy macOS client.yml is scanned",
              mac.returncode == 1
              and json.loads(mac.stdout)["findings"] != [])
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        cfgdir = home / ".config" / "ntfy"
        cfgdir.mkdir(parents=True)
        (cfgdir / "client.yml").write_text(
            "default-host: https://ntfy.example.org\n",
            encoding="utf-8")
        clean = run_cli(home, "--only", "ntfy", "--json")
        check("ntfy client config without credentials does not fire",
              clean.returncode == 0
              and json.loads(clean.stdout)["findings"] == [])


def test_immich() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        cfgdir = home / ".config" / "immich"
        cfgdir.mkdir(parents=True)
        cfg = cfgdir / "auth.yml"
        cfg.write_text(
            "url: http://192.168.1.216:2283/api\n"
            "apiKey: " + DUMMIES["immich_api_key"] + "\n",
            encoding="utf-8")
        result = run_cli(home, "--only", "immich", "--json")
        if result.returncode not in (0, 1):
            check("--only immich accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        ga = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("immich detects the plaintext api key",
              result.returncode == 1 and len(ga) == 1 and ga[0]["count"] == 1
              and all(Path(f["path"]).name == "auth.yml" for f in findings))
        check("immich values are masked",
              DUMMIES["immich_api_key"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        cfg.rename(cfgdir / "auth.yml.broken")
        broken = run_cli(home, "--only", "immich", "--json")
        after = {(Path(f["path"]).name, f["pattern"]) for f in json.loads(broken.stdout)["findings"]}
        check("breaking immich paths removes the expected pairs",
              ("auth.yml", "generic_assignment") in (before - after))
        check("breaking immich paths makes --only immich empty",
              broken.returncode == 0 and not after)
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        cfgdir = home / ".config" / "immich"
        cfgdir.mkdir(parents=True)
        (cfgdir / "auth.yml").write_text(
            "url: http://192.168.1.216:2283/api\n",
            encoding="utf-8")
        clean = run_cli(home, "--only", "immich", "--json")
        check("immich auth file without credentials does not fire",
              clean.returncode == 0
              and json.loads(clean.stdout)["findings"] == [])


def test_karakeep() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        cfgdir = home / ".config" / "karakeep"
        cfgdir.mkdir(parents=True)
        cfg = cfgdir / "config.json"
        cfg.write_text(
            "{\n"
            "  \"address\": \"https://cloud.karakeep.com\",\n"
            "  \"apiKey\": \"" + DUMMIES["karakeep_api_key"] + "\"\n"
            "}\n",
            encoding="utf-8")
        result = run_cli(home, "--only", "karakeep", "--json")
        if result.returncode not in (0, 1):
            check("--only karakeep accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        ga = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("karakeep detects the plaintext api key",
              result.returncode == 1 and len(ga) == 1 and ga[0]["count"] == 1
              and all(Path(f["path"]).name == "config.json" for f in findings))
        check("karakeep values are masked",
              DUMMIES["karakeep_api_key"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        cfg.rename(cfgdir / "config.json.broken")
        broken = run_cli(home, "--only", "karakeep", "--json")
        after = {(Path(f["path"]).name, f["pattern"]) for f in json.loads(broken.stdout)["findings"]}
        check("breaking karakeep paths removes the expected pairs",
              ("config.json", "generic_assignment") in (before - after))
        check("breaking karakeep paths makes --only karakeep empty",
              broken.returncode == 0 and not after)
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        cfgdir = home / ".config" / "karakeep"
        cfgdir.mkdir(parents=True)
        (cfgdir / "config.json").write_text(
            "{\n"
            "  \"address\": \"https://cloud.karakeep.com\"\n"
            "}\n",
            encoding="utf-8")
        clean = run_cli(home, "--only", "karakeep", "--json")
        check("karakeep config without credentials does not fire",
              clean.returncode == 0
              and json.loads(clean.stdout)["findings"] == [])


def test_suwayomi() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        cfgdir = home / ".local" / "share" / "Tachidesk"
        cfgdir.mkdir(parents=True)
        cfg = cfgdir / "server.conf"
        cfg.write_text(
            "server.ip = \"0.0.0.0\"\n"
            "server.port = 4567\n"
            "server.authMode = \"basic_auth\"\n"
            "server.authUsername = \"suwayomi-user\"\n"
            "server.authPassword = \"" + DUMMIES["suwayomi_auth_password"] + "\"\n"
            "server.socksProxyEnabled = true\n"
            "server.socksProxyPassword = \"" + DUMMIES["suwayomi_socks_proxy_password"] + "\"\n",
            encoding="utf-8")
        result = run_cli(home, "--only", "suwayomi", "--json")
        if result.returncode not in (0, 1):
            check("--only suwayomi accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        ga = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("suwayomi detects both plaintext passwords",
              result.returncode == 1 and len(ga) == 1 and ga[0]["count"] == 2
              and all(Path(f["path"]).name == "server.conf" for f in findings))
        check("suwayomi values are masked",
              DUMMIES["suwayomi_auth_password"] not in result.stdout
              and DUMMIES["suwayomi_socks_proxy_password"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        cfg.rename(cfgdir / "server.conf.broken")
        broken = run_cli(home, "--only", "suwayomi", "--json")
        after = {(Path(f["path"]).name, f["pattern"]) for f in json.loads(broken.stdout)["findings"]}
        check("breaking suwayomi paths removes the expected pairs",
              (before - after) == {("server.conf", "generic_assignment")})
        check("breaking suwayomi paths makes --only suwayomi empty",
              broken.returncode == 0 and not after)
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        cfgdir = home / ".local" / "share" / "Tachidesk"
        cfgdir.mkdir(parents=True)
        (cfgdir / "server.conf").write_text(
            "server.ip = \"0.0.0.0\"\n"
            "server.port = 4567\n"
            "server.authMode = \"none\"\n"
            "server.authPassword = \"\"\n"
            "server.socksProxyPassword = \"\"\n",
            encoding="utf-8")
        clean = run_cli(home, "--only", "suwayomi", "--json")
        check("suwayomi config without credentials does not fire",
              clean.returncode == 0
              and json.loads(clean.stdout)["findings"] == [])


def test_jupyter() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        cfgdir = home / ".jupyter"
        cfgdir.mkdir(parents=True)
        pw = ("argon2:$argon2id$v=19$m=10240,t=10,p=8$"
              + DUMMIES["jupyter_password_salt"] + "$"
              + DUMMIES["jupyter_password_hash"])
        py = cfgdir / "jupyter_server_config.py"
        py.write_text(
            "c = get_config()\n"
            "c.ServerApp.token = '" + DUMMIES["jupyter_token"] + "'\n"
            "c.ServerApp.password = u'" + pw + "'\n"
            "c.ServerApp.port = 8888\n",
            encoding="utf-8")
        js = cfgdir / "jupyter_server_config.json"
        js.write_text(
            json.dumps({"ServerApp": {"token": DUMMIES["jupyter_token"],
                                      "password": pw}}, indent=2) + "\n",
            encoding="utf-8")
        nb = cfgdir / "jupyter_notebook_config.py"
        nb.write_text(
            "c = get_config()\n"
            "c.NotebookApp.token = '" + DUMMIES["jupyter_token"] + "'\n"
            "c.NotebookApp.password = u'" + pw + "'\n",
            encoding="utf-8")
        result = run_cli(home, "--only", "jupyter", "--json")
        if result.returncode not in (0, 1):
            check("--only jupyter accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        by_pair = {}
        for f in findings:
            by_pair.setdefault((Path(f["path"]).name, f["pattern"]), f["count"])
        expected_counts = {
            ("jupyter_server_config.py", "generic_assignment"): 1,
            ("jupyter_server_config.py", "jupyter_config_token"): 1,
            ("jupyter_server_config.py", "jupyter_config_password"): 1,
            ("jupyter_server_config.json", "generic_assignment"): 1,
            ("jupyter_server_config.json", "gallerydl_password"): 1,
            ("jupyter_server_config.json", "jupyter_config_token"): 1,
            ("jupyter_server_config.json", "jupyter_config_password"): 1,
            ("jupyter_notebook_config.py", "generic_assignment"): 1,
            ("jupyter_notebook_config.py", "jupyter_config_token"): 1,
            ("jupyter_notebook_config.py", "jupyter_config_password"): 1,
        }
        check("jupyter detects the token and password hash in py and json configs",
              result.returncode == 1 and by_pair == expected_counts)
        check("jupyter values are masked",
              DUMMIES["jupyter_token"] not in result.stdout
              and DUMMIES["jupyter_password_hash"] not in result.stdout)
        check("jupyter patterns are path guarded",
              "jupyter_config_token" not in trace_leftover.scan_bytes(
                  py.read_bytes(), ".codex/records.jsonl")
              and "jupyter_config_password" not in trace_leftover.scan_bytes(
                  py.read_bytes(), ".codex/records.jsonl"))
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        for cfg in (py, js, nb):
            cfg.rename(cfg.with_name(cfg.name + ".broken"))
        broken = run_cli(home, "--only", "jupyter", "--json")
        after = {(Path(f["path"]).name, f["pattern"]) for f in json.loads(broken.stdout)["findings"]}
        check("breaking jupyter paths removes the expected pairs",
              (before - after) == set(expected_counts))
        check("breaking jupyter paths makes --only jupyter empty",
              broken.returncode == 0 and not after)
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        cfgdir = home / ".jupyter"
        cfgdir.mkdir(parents=True)
        (cfgdir / "jupyter_server_config.py").write_text(
            "c = get_config()\n"
            "c.ServerApp.token = ''\n"
            "c.ServerApp.password = ''\n"
            "c.ServerApp.port = 8888\n",
            encoding="utf-8")
        clean = run_cli(home, "--only", "jupyter", "--json")
        check("jupyter config without credentials does not fire",
              clean.returncode == 0
              and json.loads(clean.stdout)["findings"] == [])


def test_duplicati() -> None:
    import sqlite3
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        cfgdir = home / ".config" / "Duplicati"
        cfgdir.mkdir(parents=True)
        db = cfgdir / "Duplicati-server.sqlite"
        conn = sqlite3.connect(db)
        conn.execute(
            "CREATE TABLE Option (BackupID INTEGER, FilterID INTEGER, Name TEXT, Value TEXT)")
        conn.executemany(
            "INSERT INTO Option VALUES (?, ?, ?, ?)",
            [
            (1, 0, "passphrase", DUMMIES["duplicati_passphrase"]),
            (1, 0, "aws-access-key-id", DUMMIES["duplicati_s3_access_key_id"]),
            (1, 0, "aws-secret-access-key", DUMMIES["duplicati_s3_secret_access_key"]),
            (1, 0, "ftp-password", DUMMIES["duplicati_ftp_password"]),
            (1, 0, "ssh-password", DUMMIES["duplicati_ssh_password"]),
            (1, 0, "authid", DUMMIES["duplicati_authid"]),
            ])
        conn.commit()
        conn.close()
        result = run_cli(home, "--only", "duplicati", "--json")
        if result.returncode not in (0, 1):
            check("--only duplicati accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        aws = [f for f in findings if f["pattern"] == "aws_access_key_id"]
        ds = [f for f in findings if f["pattern"] == "duplicati_option_secret"]
        check("duplicati detects the s3 access key and option secrets",
              result.returncode == 1 and len(aws) == 1 and aws[0]["count"] == 1
              and len(ds) == 1 and ds[0]["count"] == 5
              and all(Path(f["path"]).name == "Duplicati-server.sqlite" for f in findings))
        check("duplicati values are masked",
              DUMMIES["duplicati_passphrase"] not in result.stdout
              and DUMMIES["duplicati_s3_access_key_id"] not in result.stdout
              and DUMMIES["duplicati_s3_secret_access_key"] not in result.stdout
              and DUMMIES["duplicati_ftp_password"] not in result.stdout
              and DUMMIES["duplicati_ssh_password"] not in result.stdout
              and DUMMIES["duplicati_authid"] not in result.stdout)
        check("duplicati pattern is path guarded",
              "duplicati_option_secret" not in trace_leftover.scan_bytes(
                  db.read_bytes(), ".codex/records.jsonl"))
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        db.rename(cfgdir / "Duplicati-server.sqlite.broken")
        broken = run_cli(home, "--only", "duplicati", "--json")
        after = {(Path(f["path"]).name, f["pattern"]) for f in json.loads(broken.stdout)["findings"]}
        check("breaking duplicati paths removes the expected pairs",
              (before - after) == {("Duplicati-server.sqlite", "aws_access_key_id"),
                                   ("Duplicati-server.sqlite", "duplicati_option_secret")})
        check("breaking duplicati paths makes --only duplicati empty",
              broken.returncode == 0 and not after)


def test_rustic() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        cfgdir = home / ".config" / "rustic"
        cfgdir.mkdir(parents=True)
        cfg = cfgdir / "rustic.toml"
        cfg.write_text(
        '[global]\n'
        'prometheus-pass = "' + DUMMIES["rustic_prometheus_pass"] + '"\n'
        '\n'
        '[repository]\n'
        'repository = "opendal:s3"\n'
        'password = "' + DUMMIES["rustic_repository_password"] + '"\n'
        'key = \'{"mac":{"k":"' + DUMMIES["rustic_repository_key_mac"] + '","r":"' + DUMMIES["rustic_repository_key_random"] + '"},"encrypt":"' + DUMMIES["rustic_repository_key_encrypt"] + '"}\'\n'
        '\n'
        '[repository.options]\n'
        'bucket = "fixture-bucket"\n'
        'access_key_id = "' + DUMMIES["rustic_s3_access_key_id"] + '"\n'
        'secret_access_key = "' + DUMMIES["rustic_s3_secret_access_key"] + '"\n',
            encoding="utf-8")
        result = run_cli(home, "--only", "rustic", "--json")
        if result.returncode not in (0, 1):
            check("--only rustic accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        ga = [f for f in findings if f["pattern"] == "generic_assignment"]
        aws = [f for f in findings if f["pattern"] == "aws_access_key_id"]
        rs = [f for f in findings if f["pattern"] == "rustic_config_secret"]
        check("rustic detects the repository password, s3 credentials and config secrets",
              result.returncode == 1 and len(ga) == 1 and ga[0]["count"] == 2
              and len(aws) == 1 and aws[0]["count"] == 1
              and len(rs) == 1 and rs[0]["count"] == 2
              and all(Path(f["path"]).name == "rustic.toml" for f in findings))
        check("rustic values are masked",
              DUMMIES["rustic_prometheus_pass"] not in result.stdout
              and DUMMIES["rustic_repository_password"] not in result.stdout
              and DUMMIES["rustic_repository_key_mac"] not in result.stdout
              and DUMMIES["rustic_repository_key_encrypt"] not in result.stdout
              and DUMMIES["rustic_s3_access_key_id"] not in result.stdout
              and DUMMIES["rustic_s3_secret_access_key"] not in result.stdout)
        check("rustic pattern is path guarded",
              "rustic_config_secret" not in trace_leftover.scan_bytes(
                  cfg.read_bytes(), ".codex/records.jsonl"))
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        cfg.rename(cfgdir / "rustic.toml.broken")
        broken = run_cli(home, "--only", "rustic", "--json")
        after = {(Path(f["path"]).name, f["pattern"]) for f in json.loads(broken.stdout)["findings"]}
        check("breaking rustic paths removes the expected pairs",
              (before - after) == {("rustic.toml", "generic_assignment"),
                                   ("rustic.toml", "aws_access_key_id"),
                                   ("rustic.toml", "rustic_config_secret")})
        check("breaking rustic paths makes --only rustic empty",
              broken.returncode == 0 and not after)


def test_autorestic() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        cfg = home / ".autorestic.yml"
        cfg.write_text(
        'version: "2"\n'
        "\n"
        "locations:\n"
        "  documents:\n"
        '    from: "/home/fixture/Documents"\n'
        "    to: remote\n"
        "\n"
        "backends:\n"
        "  remote:\n"
        "    type: s3\n"
        '    path: "s3:s3.example.com/fixture-bucket"\n'
        '    key: "' + DUMMIES["autorestic_backend_key"] + '"\n'
        "    env:\n"
        "      AWS_ACCESS_KEY_ID: " + DUMMIES["autorestic_aws_access_key_id"] + "\n"
        "      AWS_SECRET_ACCESS_KEY: " + DUMMIES["autorestic_aws_secret_access_key"] + "\n",
            encoding="utf-8")
        result = run_cli(home, "--only", "autorestic", "--json")
        if result.returncode not in (0, 1):
            check("--only autorestic accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        ga = [f for f in findings if f["pattern"] == "generic_assignment"]
        bk = [f for f in findings if f["pattern"] == "autorestic_backend_key"]
        check("autorestic detects the backend key and env aws secret",
              result.returncode == 1 and len(ga) == 1 and ga[0]["count"] == 1
              and len(bk) == 1 and bk[0]["count"] == 1
              and all(Path(f["path"]).name == ".autorestic.yml" for f in findings))
        check("autorestic values are masked",
              DUMMIES["autorestic_backend_key"] not in result.stdout
              and DUMMIES["autorestic_aws_secret_access_key"] not in result.stdout
              and DUMMIES["autorestic_aws_access_key_id"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        cfg.rename(home / ".autorestic.yml.broken")
        broken = run_cli(home, "--only", "autorestic", "--json")
        after = {(Path(f["path"]).name, f["pattern"]) for f in json.loads(broken.stdout)["findings"]}
        check("breaking autorestic paths removes the expected pairs",
              (before - after) == {(".autorestic.yml", "generic_assignment"),
                                   (".autorestic.yml", "aws_access_key_id"),
                                   (".autorestic.yml", "autorestic_backend_key")})
        check("breaking autorestic paths makes --only autorestic empty",
              broken.returncode == 0 and not after)


def test_kopia() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        cfgdir = home / ".config" / "kopia"
        cfgdir.mkdir(parents=True)
        cfg = cfgdir / "repository.config"
        cfg.write_text(
            '{\n'
            '  "storage": {\n'
            '    "type": "s3",\n'
            '    "config": {\n'
            '      "bucket": "fixture-bucket",\n'
            '      "endpoint": "s3.example.com",\n'
            '      "accessKeyID": "' + DUMMIES["kopia_s3_access_key_id"] + '",\n'
            '      "secretAccessKey": "' + DUMMIES["kopia_s3_secret_access_key"] + '"\n'
            "    }\n"
            "  }\n"
            "}\n",
            encoding="utf-8")
        result = run_cli(home, "--only", "kopia", "--json")
        if result.returncode not in (0, 1):
            check("--only kopia accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        ks = [f for f in findings if f["pattern"] == "kopia_secret_access_key"]
        check("kopia detects the stored storage secret access key",
              result.returncode == 1 and len(ks) == 1 and ks[0]["count"] == 1
              and all(Path(f["path"]).name == "repository.config" for f in findings))
        check("kopia values are masked",
              DUMMIES["kopia_s3_secret_access_key"] not in result.stdout
              and DUMMIES["kopia_s3_access_key_id"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        cfg.rename(cfgdir / "repository.config.broken")
        broken = run_cli(home, "--only", "kopia", "--json")
        after = {(Path(f["path"]).name, f["pattern"]) for f in json.loads(broken.stdout)["findings"]}
        check("breaking kopia paths removes the expected pairs",
              (before - after) == {("repository.config", "aws_access_key_id"),
                                   ("repository.config", "kopia_secret_access_key")})
        check("breaking kopia paths makes --only kopia empty",
              broken.returncode == 0 and not after)


def test_resticprofile() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        cfgdir = home / ".config" / "resticprofile"
        cfgdir.mkdir(parents=True)
        cfg = cfgdir / "profiles.yaml"
        cfg.write_text(
            'version: "1"\n'
            "\n"
            "default:\n"
            '  repository: "s3:s3.example.com/fixture-bucket"\n'
            '  password: "' + DUMMIES["resticprofile_repository_password"] + '"\n'
            "  env:\n"
            "    AWS_ACCESS_KEY_ID: " + DUMMIES["resticprofile_aws_access_key_id"] + "\n"
            "    AWS_SECRET_ACCESS_KEY: " + DUMMIES["resticprofile_aws_secret_access_key"] + "\n"
            "  backup:\n"
            "    source:\n"
            '      - "/home/fixture"\n'
            "\n"
            "azure:\n"
            '  repository: "azure:restic:/"\n'
            '  password-file: "key"\n'
            "  env:\n"
            "    AZURE_ACCOUNT_NAME: my_storage_account\n"
            "    AZURE_ACCOUNT_KEY: " + DUMMIES["resticprofile_azure_account_key"] + "\n"
            "  backup:\n"
            "    source:\n"
            '      - "/home/fixture"\n',
            encoding="utf-8")
        result = run_cli(home, "--only", "resticprofile", "--json")
        if result.returncode not in (0, 1):
            check("--only resticprofile accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        ga = [f for f in findings if f["pattern"] == "generic_assignment"]
        az = [f for f in findings if f["pattern"] == "resticprofile_azure_account_key"]
        check("resticprofile detects the stored repository password, env secret and azure key",
              result.returncode == 1 and len(ga) == 1 and ga[0]["count"] == 2
              and len(az) == 1 and az[0]["count"] == 1
              and all(Path(f["path"]).name == "profiles.yaml" for f in findings))
        check("resticprofile values are masked",
              DUMMIES["resticprofile_repository_password"] not in result.stdout
              and DUMMIES["resticprofile_aws_secret_access_key"] not in result.stdout
              and DUMMIES["resticprofile_aws_access_key_id"] not in result.stdout
              and DUMMIES["resticprofile_azure_account_key"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        cfg.rename(cfgdir / "profiles.yaml.broken")
        broken = run_cli(home, "--only", "resticprofile", "--json")
        after = {(Path(f["path"]).name, f["pattern"]) for f in json.loads(broken.stdout)["findings"]}
        check("breaking resticprofile paths removes the expected pairs",
              (before - after) == {("profiles.yaml", "generic_assignment"),
                                   ("profiles.yaml", "aws_access_key_id"),
                                   ("profiles.yaml", "resticprofile_azure_account_key")})
        check("breaking resticprofile paths makes --only resticprofile empty",
              broken.returncode == 0 and not after)


def test_beets() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        cfgdir = home / ".config" / "beets"
        cfgdir.mkdir(parents=True)
        cfg = cfgdir / "config.yaml"
        cfg.write_text(
            "discogs:\n"
            "    user_token: " + DUMMIES["beets_discogs_user_token"] + "\n"
            "spotify:\n"
            "    client_secret: " + DUMMIES["beets_spotify_client_secret"] + "\n",
            encoding="utf-8")
        result = run_cli(home, "--only", "beets", "--json")
        if result.returncode not in (0, 1):
            check("--only beets accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        ga = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("beets detects both plugin credentials",
              result.returncode == 1 and len(ga) == 1 and ga[0]["count"] == 2
              and all(Path(f["path"]).name == "config.yaml" for f in findings))
        check("beets values are masked",
              DUMMIES["beets_discogs_user_token"] not in result.stdout
              and DUMMIES["beets_spotify_client_secret"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        cfg.rename(cfgdir / "config.yaml.broken")
        broken = run_cli(home, "--only", "beets", "--json")
        after = {(Path(f["path"]).name, f["pattern"]) for f in json.loads(broken.stdout)["findings"]}
        check("breaking beets paths removes the expected pairs",
              (before - after) == {("config.yaml", "generic_assignment")})
        check("breaking beets paths makes --only beets empty",
              broken.returncode == 0 and not after)


def test_pet() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        cfgdir = home / ".config" / "pet"
        cfgdir.mkdir(parents=True)
        cfg = cfgdir / "config.toml"
        cfg.write_text(
            "[Gist]\n"
            "access_token = \"" + DUMMIES["pet_gist_access_token"] + "\"\n"
            "[GitLab]\n"
            "access_token = \"" + DUMMIES["pet_gitlab_access_token"] + "\"\n",
            encoding="utf-8")
        result = run_cli(home, "--only", "pet", "--json")
        if result.returncode not in (0, 1):
            check("--only pet accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        ga = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("pet detects both sync access tokens",
              result.returncode == 1 and len(ga) == 1 and ga[0]["count"] == 2
              and all(Path(f["path"]).name == "config.toml" for f in findings))
        check("pet values are masked",
              DUMMIES["pet_gist_access_token"] not in result.stdout
              and DUMMIES["pet_gitlab_access_token"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        cfg.rename(cfgdir / "config.toml.broken")
        broken = run_cli(home, "--only", "pet", "--json")
        after = {(Path(f["path"]).name, f["pattern"]) for f in json.loads(broken.stdout)["findings"]}
        check("breaking pet paths removes the expected pairs",
              (before - after) == {("config.toml", "generic_assignment"),
                                    ("config.toml", "akamai_edgerc_secret")})
        check("breaking pet paths makes --only pet empty",
              broken.returncode == 0 and not after)


def test_mise() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        cfgdir = home / ".config" / "mise"
        cfgdir.mkdir(parents=True)
        cfg = cfgdir / "config.toml"
        cfg.write_text(
            "[env]\n"
            "EXAMPLE_API_TOKEN = \"" + DUMMIES["mise_env_api_token"] + "\"\n"
            "EXAMPLE_API_KEY = \"" + DUMMIES["mise_env_api_key"] + "\"\n",
            encoding="utf-8")
        result = run_cli(home, "--only", "mise", "--json")
        if result.returncode not in (0, 1):
            check("--only mise accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        ga = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("mise detects both env credentials",
              result.returncode == 1 and len(ga) == 1 and ga[0]["count"] == 2
              and all(Path(f["path"]).name == "config.toml" for f in findings))
        check("mise values are masked",
              DUMMIES["mise_env_api_token"] not in result.stdout
              and DUMMIES["mise_env_api_key"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        cfg.rename(cfgdir / "config.toml.broken")
        broken = run_cli(home, "--only", "mise", "--json")
        after = {(Path(f["path"]).name, f["pattern"]) for f in json.loads(broken.stdout)["findings"]}
        check("breaking mise paths removes the expected pairs",
              (before - after) == {("config.toml", "generic_assignment")})
        check("breaking mise paths makes --only mise empty",
              broken.returncode == 0 and not after)


def test_grype() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        cfg = home / ".grype.yaml"
        cfg.write_text(
            "registry:\n"
            "  auth:\n"
            "    - authority: registry.example.invalid\n"
            "      username: alice\n"
            "      password: " + DUMMIES["grype_registry_password"] + "\n"
            "    - authority: ghcr.example.invalid\n"
            "      token: " + DUMMIES["grype_registry_token"] + "\n",
            encoding="utf-8")
        result = run_cli(home, "--only", "grype", "--json")
        if result.returncode not in (0, 1):
            check("--only grype accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        ga = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("grype detects both registry credentials",
              result.returncode == 1 and len(ga) == 1 and ga[0]["count"] == 2
              and all(Path(f["path"]).name == ".grype.yaml" for f in findings))
        check("grype values are masked",
              DUMMIES["grype_registry_password"] not in result.stdout
              and DUMMIES["grype_registry_token"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        cfg.rename(home / ".grype.yaml.broken")
        broken = run_cli(home, "--only", "grype", "--json")
        after = {(Path(f["path"]).name, f["pattern"]) for f in json.loads(broken.stdout)["findings"]}
        check("breaking grype paths removes the expected pairs",
              (before - after) == {(".grype.yaml", "generic_assignment")})
        check("breaking grype paths makes --only grype empty",
              broken.returncode == 0 and not after)


def test_syft() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        cfg = home / ".syft.yaml"
        cfg.write_text(
            "registry:\n"
            "  auth:\n"
            "    - authority: registry.example.invalid\n"
            "      username: alice\n"
            "      password: " + DUMMIES["syft_registry_password"] + "\n"
            "    - authority: ghcr.example.invalid\n"
            "      token: " + DUMMIES["syft_registry_token"] + "\n",
            encoding="utf-8")
        result = run_cli(home, "--only", "syft", "--json")
        if result.returncode not in (0, 1):
            check("--only syft accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        ga = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("syft detects both registry credentials",
              result.returncode == 1 and len(ga) == 1 and ga[0]["count"] == 2
              and all(Path(f["path"]).name == ".syft.yaml" for f in findings))
        check("syft values are masked",
              DUMMIES["syft_registry_password"] not in result.stdout
              and DUMMIES["syft_registry_token"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        cfg.rename(home / ".syft.yaml.broken")
        broken = run_cli(home, "--only", "syft", "--json")
        after = {(Path(f["path"]).name, f["pattern"]) for f in json.loads(broken.stdout)["findings"]}
        check("breaking syft paths removes the expected pairs",
              (before - after) == {(".syft.yaml", "generic_assignment")})
        check("breaking syft paths makes --only syft empty",
              broken.returncode == 0 and not after)


def test_earthly() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        earthly_dir = home / ".earthly"
        earthly_dir.mkdir(parents=True)
        cfg = earthly_dir / "config.yml"
        cfg.write_text(
            "global:\n"
            "    cache_size_mb: 20000\n"
            "git:\n"
            "    github.com:\n"
            "        auth: https\n"
            "        user: alice\n"
            "        password: " + DUMMIES["earthly_github_password"] + "\n"
            "    gitlab.example.invalid:\n"
            "        auth: https\n"
            "        user: bob\n"
            "        password: " + DUMMIES["earthly_gitlab_password"] + "\n",
            encoding="utf-8")
        result = run_cli(home, "--only", "earthly", "--json")
        if result.returncode not in (0, 1):
            check("--only earthly accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        ga = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("earthly detects both git HTTPS passwords",
              result.returncode == 1 and len(ga) == 1 and ga[0]["count"] == 2
              and all(Path(f["path"]).name == "config.yml" for f in findings))
        check("earthly values are masked",
              DUMMIES["earthly_github_password"] not in result.stdout
              and DUMMIES["earthly_gitlab_password"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        cfg.rename(earthly_dir / "config.yml.broken")
        broken = run_cli(home, "--only", "earthly", "--json")
        after = {(Path(f["path"]).name, f["pattern"]) for f in json.loads(broken.stdout)["findings"]}
        check("breaking earthly paths removes the expected pairs",
              (before - after) == {("config.yml", "generic_assignment")})
        check("breaking earthly paths makes --only earthly empty",
              broken.returncode == 0 and not after)


def test_dvc() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        dvc_dir = home / ".config" / "dvc"
        dvc_dir.mkdir(parents=True)
        cfg = dvc_dir / "config"
        cfg.write_text(
            "[core]\n"
            "    remote = prod\n"
            "['remote \"prod\"']\n"
            "    url = s3://bucket.example.invalid/dvc\n"
            "    access_key_id = AKIAFIXTUREKEY00001\n"
            "    secret_access_key = " + DUMMIES["dvc_s3_secret_key"] + "\n"
            "['remote \"webdav\"']\n"
            "    url = https://dav.example.invalid/data\n"
            "    user = appuser\n"
            "    password = " + DUMMIES["dvc_webdav_password"] + "\n",
            encoding="utf-8")
        result = run_cli(home, "--only", "dvc", "--json")
        if result.returncode not in (0, 1):
            check("--only dvc accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        ga = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("dvc detects the S3 secret key and WebDAV password",
              result.returncode == 1 and len(ga) == 1 and ga[0]["count"] == 2
              and all(Path(f["path"]).name == "config" for f in findings))
        check("dvc values are masked",
              DUMMIES["dvc_s3_secret_key"] not in result.stdout
              and DUMMIES["dvc_webdav_password"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        cfg.rename(dvc_dir / "config.broken")
        broken = run_cli(home, "--only", "dvc", "--json")
        after = {(Path(f["path"]).name, f["pattern"]) for f in json.loads(broken.stdout)["findings"]}
        check("breaking dvc paths removes the expected pairs",
              (before - after) == {("config", "generic_assignment")})
        check("breaking dvc paths makes --only dvc empty",
              broken.returncode == 0 and not after)


def test_rpk() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        rpk_dir = home / ".config" / "rpk"
        rpk_dir.mkdir(parents=True)
        cfg = rpk_dir / "rpk.yaml"
        cfg.write_text(
            "version: 6\n"
            "current_profile: prod\n"
            "profiles:\n"
            "    - name: prod\n"
            "      kafka_api:\n"
            "        brokers:\n"
            "            - broker.example.invalid:9092\n"
            "        sasl:\n"
            "            user: appuser\n"
            "            password: " + DUMMIES["rpk_kafka_password"] + "\n"
            "            mechanism: SCRAM-SHA-256\n"
            "      schema_registry:\n"
            "        hosts:\n"
            "            - https://schema.example.invalid\n"
            "        user: sruser\n"
            "        password: " + DUMMIES["rpk_registry_password"] + "\n",
            encoding="utf-8")
        result = run_cli(home, "--only", "rpk", "--json")
        if result.returncode not in (0, 1):
            check("--only rpk accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        ga = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("rpk detects the Kafka SASL and schema registry passwords",
              result.returncode == 1 and len(ga) == 1 and ga[0]["count"] == 2
              and all(Path(f["path"]).name == "rpk.yaml" for f in findings))
        check("rpk values are masked",
              DUMMIES["rpk_kafka_password"] not in result.stdout
              and DUMMIES["rpk_registry_password"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        cfg.rename(rpk_dir / "rpk.yaml.broken")
        broken = run_cli(home, "--only", "rpk", "--json")
        after = {(Path(f["path"]).name, f["pattern"]) for f in json.loads(broken.stdout)["findings"]}
        check("breaking rpk paths removes the expected pairs",
              (before - after) == {("rpk.yaml", "generic_assignment")})
        check("breaking rpk paths makes --only rpk empty",
              broken.returncode == 0 and not after)


def test_talos_config() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        body = (
            "context: mycluster\n"
            "contexts:\n"
            "  mycluster:\n"
            "    endpoints:\n"
            "    - 192.0.2.10\n"
            "    ca: " + DUMMIES["talos_ca"] + "\n"
            "    crt: " + DUMMIES["talos_crt"] + "\n"
            "    key: " + DUMMIES["talos_key"] + "\n"
            "    auth:\n"
            "      basic:\n"
            "        username: talosuser\n"
            "        password: " + DUMMIES["talos_basic_password"] + "\n"
        )
        talos_dir = home / ".talos"
        talos_dir.mkdir(parents=True)
        cfg = talos_dir / "config"
        cfg.write_text(body, encoding="utf-8")
        result = run_cli(home, "--only", "talos", "--json")
        if result.returncode not in (0, 1):
            check("--only talos accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        tk = [f for f in findings if f["pattern"] == "talos_client_key"]
        ga = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("talos detects the client key and the basic password",
              result.returncode == 1 and len(tk) == 1 and tk[0]["count"] == 1
              and len(ga) == 1 and ga[0]["count"] == 1
              and all(Path(f["path"]).name == "config" for f in findings))
        check("talos values are masked",
              DUMMIES["talos_key"] not in result.stdout
              and DUMMIES["talos_basic_password"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        cfg.rename(talos_dir / "config.broken")
        broken = run_cli(home, "--only", "talos", "--json")
        after = {(Path(f["path"]).name, f["pattern"]) for f in json.loads(broken.stdout)["findings"]}
        check("breaking talos path removes the expected pairs",
              (before - after) == {("config", "talos_client_key"), ("config", "generic_assignment")})
        check("breaking talos path makes --only talos empty",
              broken.returncode == 0 and not after)


def test_regctl_config() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        lines = (
            '{\n'
            '  "version": 1,\n'
            '  "hosts": {\n'
            '    "registry.example.invalid": {\n'
            '      "name": "registry.example.invalid",\n'
            '      "user": "appuser",\n'
            '      "pass": "' + DUMMIES["regctl_pass"] + '",\n'
            '      "token": "' + DUMMIES["regctl_token"] + '",\n'
            '      "tls": "enabled"\n'
            '    }\n'
            '  }\n'
            '}\n'
        )
        regctl_dir = home / ".regctl"
        regctl_dir.mkdir(parents=True)
        cfg = regctl_dir / "config.json"
        cfg.write_text(lines, encoding="utf-8")
        result = run_cli(home, "--only", "regctl", "--json")
        if result.returncode not in (0, 1):
            check("--only regctl accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        rp = [f for f in findings if f["pattern"] == "regctl_registry_password"]
        ga = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("regctl detects the registry password and the token",
              result.returncode == 1 and len(rp) == 1 and rp[0]["count"] == 1
              and len(ga) == 1 and ga[0]["count"] == 1
              and all(Path(f["path"]).name == "config.json" for f in findings))
        check("regctl values are masked",
              DUMMIES["regctl_pass"] not in result.stdout
              and DUMMIES["regctl_token"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        cfg.rename(regctl_dir / "config.json.broken")
        broken = run_cli(home, "--only", "regctl", "--json")
        after = {(Path(f["path"]).name, f["pattern"]) for f in json.loads(broken.stdout)["findings"]}
        check("breaking regctl paths removes the expected pairs",
              (before - after) == {("config.json", "regctl_registry_password"), ("config.json", "generic_assignment")})
        check("breaking regctl paths makes --only regctl empty",
              broken.returncode == 0 and not after)


def test_spin_config() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        lines = (
            "gate:\n"
            "  endpoint: https://my-spinnaker-gate:8084\n"
            "auth:\n"
            "  enabled: true\n"
            "  oauth2:\n"
            '    clientSecret: "'
            + DUMMIES["spin_client_secret"]
            + '"\n'
            "    cachedToken:\n"
            "      access_token: "
            + DUMMIES["spin_access_token"]
            + "\n"
            "      refresh_token: "
            + DUMMIES["spin_refresh_token"]
            + "\n"
            "  iap:\n"
            '    oauthClientSecret: "'
            + DUMMIES["spin_iap_secret"]
            + '"\n'
        )
        spin_dir = home / ".spin"
        spin_dir.mkdir(parents=True)
        cfg = spin_dir / "config"
        cfg.write_text(lines, encoding="utf-8")
        result = run_cli(home, "--only", "spin", "--json")
        if result.returncode not in (0, 1):
            check("--only spin accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        ga = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("spin detects the client secret, the cached token pair and the IAP secret",
              result.returncode == 1 and len(ga) == 1 and ga[0]["count"] == 4
              and all(Path(f["path"]).name == "config" and ".spin" in Path(f["path"]).parts for f in findings))
        check("spin values are masked",
              DUMMIES["spin_client_secret"] not in result.stdout
              and DUMMIES["spin_access_token"] not in result.stdout
              and DUMMIES["spin_refresh_token"] not in result.stdout
              and DUMMIES["spin_iap_secret"] not in result.stdout)
        cfg.rename(spin_dir / "config.broken")
        broken = run_cli(home, "--only", "spin", "--json")
        after = json.loads(broken.stdout)["findings"]
        check("breaking spin paths makes --only spin empty",
              broken.returncode == 0 and not after)


def test_fennel_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        lines = (
            '(local dsn "postgres://appuser:'
            + DUMMIES["fennel_history_uri_password"]
            + '@db.example.invalid:5432/app")\n'
            '(local api-key "'
            + DUMMIES["fennel_history_openai_key"]
            + '")\n'
            "(fn double [x] (+ x x))\n"
        )
        hist = home / ".fennel_history"
        hist.write_text(lines, encoding="utf-8")
        result = run_cli(home, "--only", "fennel-history", "--json")
        if result.returncode not in (0, 1):
            check("--only fennel-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        du = [f for f in findings if f["pattern"] == "database_connection_url"]
        oa = [f for f in findings if f["pattern"] == "openai_api_key"]
        check("fennel-history detects the connection-string password and the API key token",
              result.returncode == 1 and len(du) == 1 and len(oa) == 1
              and all(Path(f["path"]).name == ".fennel_history" for f in findings))
        check("fennel-history values are masked",
              DUMMIES["fennel_history_uri_password"] not in result.stdout
              and DUMMIES["fennel_history_openai_key"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist.rename(home / ".fennel_history.broken")
        broken = run_cli(home, "--only", "fennel-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"]) for f in json.loads(broken.stdout)["findings"]}
        check("breaking fennel-history paths removes the expected pairs",
              (before - after) == {(".fennel_history", "database_connection_url"), (".fennel_history", "openai_api_key")})
        check("breaking fennel-history paths makes --only fennel-history empty",
              broken.returncode == 0 and not after)


def test_cri_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        lines = (
            'const dsn = "postgres://appuser:'
            + DUMMIES["cri_history_uri_password"]
            + '@db.example.invalid:5432/app";\n'
            'const api_key = "'
            + DUMMIES["cri_history_api_key"]
            + '";\n'
            "console.log('hello');\n"
        )
        hist = home / ".cri_history"
        hist.write_text(lines, encoding="utf-8")
        result = run_cli(home, "--only", "cri-history", "--json")
        if result.returncode not in (0, 1):
            check("--only cri-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        du = [f for f in findings if f["pattern"] == "database_connection_url"]
        ga = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("cri-history detects the connection-string password and the API key assignment",
              result.returncode == 1 and len(du) == 1 and len(ga) == 1
              and all(Path(f["path"]).name == ".cri_history" for f in findings))
        check("cri-history values are masked",
              DUMMIES["cri_history_uri_password"] not in result.stdout
              and DUMMIES["cri_history_api_key"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist.rename(home / ".cri_history.broken")
        broken = run_cli(home, "--only", "cri-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"]) for f in json.loads(broken.stdout)["findings"]}
        check("breaking cri-history paths removes the expected pairs",
              (before - after) == {(".cri_history", "database_connection_url"), (".cri_history", "generic_assignment")})
        check("breaking cri-history paths makes --only cri-history empty",
              broken.returncode == 0 and not after)


def test_radare2_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        cache_hist = home / ".cache" / "radare2" / "history"
        cache_hist.parent.mkdir(parents=True)
        cache_hist.write_text(
            '#!pipe curl -H "Authorization: Bearer '
            + DUMMIES["radare2_history_bearer"]
            + '" https://example.invalid\n'
            "e postgres://appuser:"
            + DUMMIES["radare2_history_uri_password"]
            + "@db.example.invalid:5432/app\n"
            "aaa\n",
            encoding="utf-8")
        config_hist = home / ".config" / "radare2" / "history"
        config_hist.parent.mkdir(parents=True)
        config_hist.write_text(
            'api_key = "'
            + DUMMIES["radare2_history_api_key"]
            + '"\n'
            "afl\n",
            encoding="utf-8")
        result = run_cli(home, "--only", "radare2-history", "--json")
        if result.returncode not in (0, 1):
            check("--only radare2-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        bt = [f for f in findings if f["pattern"] == "bearer_token"]
        du = [f for f in findings if f["pattern"] == "database_connection_url"]
        ga = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("radare2-history detects the bearer token, the connection-string password and the API key assignment",
              result.returncode == 1 and len(bt) == 1 and len(du) == 1 and len(ga) == 1
              and all(Path(f["path"]).name == "history" for f in findings))
        check("radare2-history values are masked",
              DUMMIES["radare2_history_bearer"] not in result.stdout
              and DUMMIES["radare2_history_uri_password"] not in result.stdout
              and DUMMIES["radare2_history_api_key"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        cache_hist.rename(home / ".cache" / "radare2" / "history.broken")
        config_hist.rename(home / ".config" / "radare2" / "history.broken")
        broken = run_cli(home, "--only", "radare2-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"]) for f in json.loads(broken.stdout)["findings"]}
        check("breaking radare2-history paths removes the expected pairs",
              (before - after) == {("history", "bearer_token"), ("history", "database_connection_url"), ("history", "generic_assignment")})
        check("breaking radare2-history paths makes --only radare2-history empty",
              broken.returncode == 0 and not after)


def test_http_prompt_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        body = (
            '+Authorization: Bearer '
            + DUMMIES["http_prompt_history_bearer"]
            + '\n'
            '+X-Api-Key:'
            + DUMMIES["http_prompt_history_api_key"]
            + '\n'
            '+GET /users\n')
        f = home / ".local" / "share" / "http-prompt" / "history"
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(body, encoding="utf-8")
        result = run_cli(home, "--only", "http-prompt-history", "--json")
        if result.returncode not in (0, 1):
            check("--only http-prompt-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        bt = [x for x in findings if x["pattern"] == "bearer_token"]
        ga = [x for x in findings if x["pattern"] == "generic_assignment"]
        check("http-prompt-history detects the Bearer token and the API key",
              result.returncode == 1 and len(bt) == 1 and len(ga) == 1
              and all(Path(x["path"]).name == "history" for x in findings))
        check("http-prompt-history values are masked",
              DUMMIES["http_prompt_history_bearer"] not in result.stdout
              and DUMMIES["http_prompt_history_api_key"] not in result.stdout)
        before = {(Path(x["path"]).name, x["pattern"]) for x in findings}
        f.rename(str(f) + ".broken")
        broken = run_cli(home, "--only", "http-prompt-history", "--json")
        after = {(Path(x["path"]).name, x["pattern"]) for x in json.loads(broken.stdout)["findings"]}
        check("breaking http-prompt-history path removes the expected pairs",
              (before - after) == {
                  ("history", "bearer_token"),
                  ("history", "generic_assignment")})
        check("breaking http-prompt-history path makes --only http-prompt-history empty",
              broken.returncode == 0 and not after)


def test_ncftp_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        body = (
            'open ftp://ftpuser:'
            + DUMMIES["ncftp_history_url_password"]
            + '@ftp.example.invalid/pub\n'
            'api_key = "'
            + DUMMIES["ncftp_history_api_key"]
            + '"\n'
            'ls -l\n')
        f = home / ".ncftp" / "history"
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(body, encoding="utf-8")
        result = run_cli(home, "--only", "ncftp-history", "--json")
        if result.returncode not in (0, 1):
            check("--only ncftp-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        lp = [x for x in findings if x["pattern"] == "lftp_password"]
        ga = [x for x in findings if x["pattern"] == "generic_assignment"]
        check("ncftp-history detects the FTP URL password and the API key",
              result.returncode == 1 and len(lp) == 1 and len(ga) == 1
              and all(Path(x["path"]).name == "history" for x in findings))
        check("ncftp-history values are masked",
              DUMMIES["ncftp_history_url_password"] not in result.stdout
              and DUMMIES["ncftp_history_api_key"] not in result.stdout)
        before = {(Path(x["path"]).name, x["pattern"]) for x in findings}
        f.rename(str(f) + ".broken")
        broken = run_cli(home, "--only", "ncftp-history", "--json")
        after = {(Path(x["path"]).name, x["pattern"]) for x in json.loads(broken.stdout)["findings"]}
        check("breaking ncftp-history path removes the expected pairs",
              (before - after) == {
                  ("history", "lftp_password"),
                  ("history", "generic_assignment")})
        check("breaking ncftp-history path makes --only ncftp-history empty",
              broken.returncode == 0 and not after)


def test_frida_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        body = (
            'const apiKey = "'
            + DUMMIES["frida_history_api_key"]
            + '";\n'
            'const conn = "postgres://appuser:'
            + DUMMIES["frida_history_uri_password"]
            + '@db.example.invalid:5432/app";\n'
            'Java.perform(function () { console.log("hi"); });\n')
        files = [home / ".local" / "state" / "frida" / "history",
                 home / ".frida" / "history"]
        for f in files:
            f.parent.mkdir(parents=True, exist_ok=True)
            f.write_text(body, encoding="utf-8")
        result = run_cli(home, "--only", "frida-history", "--json")
        if result.returncode not in (0, 1):
            check("--only frida-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        ga = [f for f in findings if f["pattern"] == "generic_assignment"]
        du = [f for f in findings if f["pattern"] == "database_connection_url"]
        check("frida-history detects the API key and the URL password in both files",
              result.returncode == 1 and len(ga) == 2 and len(du) == 2
              and all(Path(f["path"]).name == "history" for f in findings))
        check("frida-history values are masked",
              DUMMIES["frida_history_api_key"] not in result.stdout
              and DUMMIES["frida_history_uri_password"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        for f in files:
            f.rename(str(f) + ".broken")
        broken = run_cli(home, "--only", "frida-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"]) for f in json.loads(broken.stdout)["findings"]}
        check("breaking frida-history paths removes the expected pairs",
              (before - after) == {
                  ("history", "generic_assignment"),
                  ("history", "database_connection_url")})
        check("breaking frida-history paths makes --only frida-history empty",
              broken.returncode == 0 and not after)


def test_murex_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        body = (
            '{"Index":0,"DateTime":"2026-01-01T00:00:00Z","Block":"export EXAMPLE_API_KEY='
            + DUMMIES["murex_history_api_key"]
            + '"}\n'
            '{"Index":1,"DateTime":"2026-01-01T00:01:00Z","Block":"curl postgres://appuser:'
            + DUMMIES["murex_history_uri_password"]
            + '@db.example.invalid:5432/app"}\n'
            '{"Index":2,"DateTime":"2026-01-01T00:02:00Z","Block":"ls -la"}\n')
        files = [home / ".murex_history", home / ".murex.history"]
        for f in files:
            f.write_text(body, encoding="utf-8")
        result = run_cli(home, "--only", "murex-history", "--json")
        if result.returncode not in (0, 1):
            check("--only murex-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        ga = [f for f in findings if f["pattern"] == "generic_assignment"]
        du = [f for f in findings if f["pattern"] == "database_connection_url"]
        check("murex-history detects the export API key and the URL password in both files",
              result.returncode == 1 and len(ga) == 2 and len(du) == 2
              and all(Path(f["path"]).name in (".murex_history", ".murex.history") for f in findings))
        check("murex-history values are masked",
              DUMMIES["murex_history_api_key"] not in result.stdout
              and DUMMIES["murex_history_uri_password"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        for f in files:
            f.rename(str(f) + ".broken")
        broken = run_cli(home, "--only", "murex-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"]) for f in json.loads(broken.stdout)["findings"]}
        check("breaking murex-history paths removes the expected pairs",
              (before - after) == {
                  (".murex_history", "generic_assignment"),
                  (".murex_history", "database_connection_url"),
                  (".murex_history", "pgpass_password"),
                  (".murex.history", "generic_assignment"),
                  (".murex.history", "database_connection_url"),
                  (".murex.history", "pgpass_password")})
        check("breaking murex-history paths makes --only murex-history empty",
              broken.returncode == 0 and not after)


def test_ysqlsh_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        hist = home / ".ysqlsh_history"
        hist.write_text(
            "ALTER USER app WITH PASSWORD '"
            + DUMMIES["ysqlsh_history_password"]
            + "';\n"
            "\\connect postgresql://appuser:"
            + DUMMIES["ysqlsh_history_uri_password"]
            + "@db.example.invalid:5433/app\n"
            "SELECT 1;\n",
            encoding="utf-8")
        result = run_cli(home, "--only", "ysqlsh-history", "--json")
        if result.returncode not in (0, 1):
            check("--only ysqlsh-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        fp = [f for f in findings if f["pattern"] == "fetchmail_password"]
        du = [f for f in findings if f["pattern"] == "database_connection_url"]
        check("ysqlsh-history detects the ALTER USER password and the connect URL password",
              result.returncode == 1 and len(fp) == 1 and len(du) == 1
              and all(Path(f["path"]).name == ".ysqlsh_history" for f in findings))
        check("ysqlsh-history values are masked",
              DUMMIES["ysqlsh_history_password"] not in result.stdout
              and DUMMIES["ysqlsh_history_uri_password"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist.rename(home / ".ysqlsh_history.broken")
        broken = run_cli(home, "--only", "ysqlsh-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"]) for f in json.loads(broken.stdout)["findings"]}
        check("breaking ysqlsh-history path removes the expected pairs",
              (before - after) == {(".ysqlsh_history", "fetchmail_password"), (".ysqlsh_history", "database_connection_url")})
        check("breaking ysqlsh-history path makes --only ysqlsh-history empty",
              broken.returncode == 0 and not after)


def test_lua_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        lines = (
            'local dsn = "postgres://appuser:'
            + DUMMIES["lua_history_uri_password"]
            + '@db.example.invalid:5432/app"\n'
            'api_key = "'
            + DUMMIES["lua_history_api_key"]
            + '"\n'
            "print(1 + 2)\n"
        )
        hist = home / ".lua_history"
        hist.write_text(lines, encoding="utf-8")
        result = run_cli(home, "--only", "lua-history", "--json")
        if result.returncode not in (0, 1):
            check("--only lua-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        du = [f for f in findings if f["pattern"] == "database_connection_url"]
        ga = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("lua-history detects the connection-string password and the API key assignment",
              result.returncode == 1 and len(du) == 1 and len(ga) == 1
              and all(Path(f["path"]).name == ".lua_history" for f in findings))
        check("lua-history values are masked",
              DUMMIES["lua_history_uri_password"] not in result.stdout
              and DUMMIES["lua_history_api_key"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist.rename(home / ".lua_history.broken")
        broken = run_cli(home, "--only", "lua-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"]) for f in json.loads(broken.stdout)["findings"]}
        check("breaking lua-history paths removes the expected pairs",
              (before - after) == {(".lua_history", "database_connection_url"), (".lua_history", "generic_assignment")})
        check("breaking lua-history paths makes --only lua-history empty",
              broken.returncode == 0 and not after)


def test_bash_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        lines = (
            'export DATABASE_URL=postgres://user:'
            + DUMMIES["bash_history_uri_password"]
            + '@db.example.invalid:5432/app\n'
            'export API_KEY="'
            + DUMMIES["bash_history_api_key"]
            + '"\n'
            "ls\n"
        )
        (home / ".bash_history").write_text(lines, encoding="utf-8")
        result = run_cli(home, "--only", "bash-history", "--json")
        if result.returncode not in (0, 1):
            check("--only bash-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "database_connection_url"]
        check("bash-history detects the connection-string password",
              result.returncode == 1 and len(matches) == 1
              and all(m["count"] == 1 for m in matches))
        keys = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("bash-history detects the API key assignment",
              len(keys) == 1 and all(k["count"] == 1 for k in keys))
        check("bash-history values are masked",
              DUMMIES["bash_history_uri_password"] not in result.stdout
              and DUMMIES["bash_history_api_key"] not in result.stdout)
        before = {(f["path"], f["pattern"]) for f in findings}
        (home / ".bash_history").rename(home / ".bash_history.broken")
        broken = run_cli(home, "--only", "bash-history", "--json")
        after = {(f["path"], f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking bash-history path removes the expected pairs",
              len(before - after) == 2)
        check("breaking bash-history path makes --only bash-history empty",
              broken.returncode == 0 and not after)


def test_pnpm() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        pnpm_dir = home / ".config" / "pnpm"
        pnpm_dir.mkdir(parents=True)
        (pnpm_dir / "auth.ini").write_text(
            "//registry.npmjs.org/:_authToken=" + DUMMIES["pnpm_auth_token"] + "\n",
            encoding="utf-8")
        (pnpm_dir / "config.yaml").write_text(
            "_auth:\n  https://registry.npmjs.org:\n    authToken: "
            + DUMMIES["pnpm_auth_token"] + "\n",
            encoding="utf-8")
        result = run_cli(home, "--only", "pnpm", "--json")
        if result.returncode not in (0, 1):
            check("--only pnpm accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        toks = [f for f in findings if f["pattern"] == "npm_token"]
        check("pnpm detects the auth.ini and config.yaml tokens",
              result.returncode == 1 and len(toks) == 2
              and all(t["count"] == 1 for t in toks))
        check("pnpm values are masked",
              DUMMIES["pnpm_auth_token"] not in result.stdout)
        before = {(f["path"], f["pattern"]) for f in findings}
        (pnpm_dir / "auth.ini").rename(pnpm_dir / "auth.ini.broken")
        broken = run_cli(home, "--only", "pnpm", "--json")
        after = {(f["path"], f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking the auth.ini path removes its expected pair",
              ("auth.ini", "npm_token") not in
              {(Path(p).name, pat) for p, pat in after}
              and len(before) > len(after))
        (pnpm_dir / "config.yaml").rename(pnpm_dir / "config.yaml.broken")
        empty = run_cli(home, "--only", "pnpm", "--json")
        check("breaking both pnpm paths makes --only pnpm empty",
              empty.returncode == 0
              and not json.loads(empty.stdout)["findings"])


def test_leiningen() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        lein_dir = home / ".lein"
        lein_dir.mkdir(parents=True)
        (lein_dir / "profiles.clj").write_text(
            '{:auth {:repository-auth {#"https://repo.example.com/"\n'
            ' {:username "deploy-user" :password "'
            + DUMMIES["leiningen_password"] + '"}}}}\n',
            encoding="utf-8")
        (lein_dir / "credentials.clj").write_text(
            '{#"blueant" {:password "' + DUMMIES["leiningen_password"]
            + '"}}\n',
            encoding="utf-8")
        result = run_cli(home, "--only", "leiningen", "--json")
        if result.returncode not in (0, 1):
            check("--only leiningen accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        creds = [f for f in findings if f["pattern"] == "leiningen_credential"]
        check("leiningen detects the profiles.clj and credentials.clj passwords",
              result.returncode == 1 and len(creds) == 2
              and all(c["count"] == 1 for c in creds))
        check("leiningen values are masked",
              DUMMIES["leiningen_password"] not in result.stdout)
        before = {(f["path"], f["pattern"]) for f in findings}
        (lein_dir / "profiles.clj").rename(lein_dir / "profiles.clj.broken")
        broken = run_cli(home, "--only", "leiningen", "--json")
        after = {(f["path"], f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking the profiles.clj path removes its expected pair",
              ("profiles.clj", "leiningen_credential") not in
              {(Path(p).name, pat) for p, pat in after}
              and len(before) > len(after))
        (lein_dir / "credentials.clj").rename(lein_dir / "credentials.clj.broken")
        empty = run_cli(home, "--only", "leiningen", "--json")
        check("breaking both leiningen paths makes --only leiningen empty",
              empty.returncode == 0
              and not json.loads(empty.stdout)["findings"])


def test_ivy_credentials() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        ivy_dir = home / ".ivy2"
        ivy_dir.mkdir(parents=True)
        (ivy_dir / ".credentials").write_text(
            "realm=Sonatype Nexus Repository Manager\n"
            "host=nexus.acme.internal\n"
            "user=jane.doe\n"
            "password=" + DUMMIES["generic_assignment"] + "\n",
            encoding="utf-8")
        result = run_cli(home, "--only", "ivy-credentials", "--json")
        if result.returncode not in (0, 1):
            check("--only ivy-credentials accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        creds = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("ivy-credentials detects the password in ~/.ivy2/.credentials",
              result.returncode == 1 and len(creds) == 1
              and sum(c["count"] for c in creds) == 1)
        check("ivy-credentials values are masked",
              DUMMIES["generic_assignment"] not in result.stdout)
        (ivy_dir / ".credentials").rename(ivy_dir / ".credentials.broken")
        empty = run_cli(home, "--only", "ivy-credentials", "--json")
        check("breaking the .ivy2/.credentials path makes --only ivy-credentials empty",
              empty.returncode == 0
              and not json.loads(empty.stdout)["findings"])


def test_uv() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        uv_dir = home / ".local" / "share" / "uv" / "credentials"
        uv_dir.mkdir(parents=True)
        (uv_dir / "credentials.toml").write_text(
            "[pypi]\n"
            "username = \"__token__\"\n"
            "password = \"" + DUMMIES["generic_assignment"] + "\"\n",
            encoding="utf-8")
        result = run_cli(home, "--only", "uv", "--json")
        if result.returncode not in (0, 1):
            check("--only uv accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        creds = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("uv detects the password in ~/.local/share/uv/credentials/credentials.toml",
              result.returncode == 1 and len(creds) == 1
              and sum(c["count"] for c in creds) == 1)
        check("uv values are masked",
              DUMMIES["generic_assignment"] not in result.stdout)
        (uv_dir / "credentials.toml").rename(uv_dir / "credentials.toml.broken")
        empty = run_cli(home, "--only", "uv", "--json")
        check("breaking the uv credentials.toml path makes --only uv empty",
              empty.returncode == 0
              and not json.loads(empty.stdout)["findings"])


def test_dart_pub() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        dart_dir = home / ".config" / "dart"
        dart_dir.mkdir(parents=True)
        (dart_dir / "pub-credentials.json").write_text(
            "{\"accessToken\": \"" + DUMMIES["generic_assignment"] + "\", "
            "\"refreshToken\": \"" + DUMMIES["generic_assignment"] + "\", "
            "\"tokenEndpoint\": \"https://accounts.google.com/o/oauth2/token\", "
            "\"scopes\": [\"openid\"], \"expiration\": 1760000000000}\n",
            encoding="utf-8")
        (dart_dir / "pub-tokens.json").write_text(
            "{\"https://dart-packages.example.com/\": "
            "{\"token\": \"" + DUMMIES["generic_assignment"] + "\"}}\n",
            encoding="utf-8")
        result = run_cli(home, "--only", "dart-pub", "--json")
        if result.returncode not in (0, 1):
            check("--only dart-pub accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        creds = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("dart-pub detects the tokens in pub-credentials.json and pub-tokens.json",
              result.returncode == 1 and len(creds) == 2
              and sum(c["count"] for c in creds) == 3)
        check("dart-pub values are masked",
              DUMMIES["generic_assignment"] not in result.stdout)
        (dart_dir / "pub-credentials.json").rename(
            dart_dir / "pub-credentials.json.broken")
        (dart_dir / "pub-tokens.json").rename(dart_dir / "pub-tokens.json.broken")
        empty = run_cli(home, "--only", "dart-pub", "--json")
        check("breaking the dart pub credential paths makes --only dart-pub empty",
              empty.returncode == 0
              and not json.loads(empty.stdout)["findings"])


def test_coursier() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        cs_dir = home / ".config" / "coursier"
        (cs_dir / "credentials").mkdir(parents=True)
        (cs_dir / "credentials.properties").write_text(
            "simple.username=simple\n"
            "simple.password=" + DUMMIES["coursier_password"] + "\n"
            "simple.host=artifacts.simple.com\n"
            "otherone.password=" + DUMMIES["coursier_password"] + "\n"
            "otherone.host=nexus.other.com\n",
            encoding="utf-8")
        (cs_dir / "credentials" / "extra.properties").write_text(
            "myrepo.password=" + DUMMIES["coursier_password"] + "\n"
            "myrepo.host=repo.example.com\n",
            encoding="utf-8")
        cs_mac = home / "Library" / "Application Support" / "Coursier"
        cs_mac.mkdir(parents=True)
        (cs_mac / "credentials.properties").write_text(
            "simple.password=" + DUMMIES["coursier_password"] + "\n",
            encoding="utf-8")
        result = run_cli(home, "--only", "coursier", "--json")
        if result.returncode not in (0, 1):
            check("--only coursier accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        creds = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("coursier detects the passwords in all three documented files",
              result.returncode == 1 and len(creds) == 3
              and sum(c["count"] for c in creds) == 4)
        check("coursier values are masked",
              DUMMIES["coursier_password"] not in result.stdout)
        (cs_dir / "credentials.properties").rename(
            cs_dir / "credentials.properties.broken")
        broken = run_cli(home, "--only", "coursier", "--json")
        after = [f for f in json.loads(broken.stdout)["findings"]
                 if f["pattern"] == "generic_assignment"]
        check("breaking the main credentials.properties path removes its finding",
              len(after) == 2)
        (cs_dir / "credentials" / "extra.properties").rename(
            cs_dir / "credentials" / "extra.properties.broken")
        (cs_mac / "credentials.properties").rename(
            cs_mac / "credentials.properties.broken")
        empty = run_cli(home, "--only", "coursier", "--json")
        check("breaking all coursier paths makes --only coursier empty",
              empty.returncode == 0
              and not json.loads(empty.stdout)["findings"])


def test_hexpm() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        hex_dir = home / ".hex"
        hex_dir.mkdir(parents=True)
        (hex_dir / "hex.config").write_text(
            '#{api_key => <<"' + DUMMIES["hexpm_api_key"] + '">>}\n',
            encoding="utf-8")
        cfg_dir = home / ".config" / "hex"
        cfg_dir.mkdir(parents=True)
        (cfg_dir / "hex.config").write_text(
            '#{oauth_token => <<"' + DUMMIES["hexpm_api_key"] + '">>}\n',
            encoding="utf-8")
        result = run_cli(home, "--only", "hexpm", "--json")
        if result.returncode not in (0, 1):
            check("--only hexpm accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        creds = [f for f in findings if f["pattern"] == "hexpm_credential"]
        check("hexpm detects the .hex and .config/hex credentials",
              result.returncode == 1 and len(creds) == 2
              and all(c["count"] == 1 for c in creds))
        check("hexpm values are masked",
              DUMMIES["hexpm_api_key"] not in result.stdout)
        before = {(f["path"], f["pattern"]) for f in findings}
        (hex_dir / "hex.config").rename(hex_dir / "hex.config.broken")
        broken = run_cli(home, "--only", "hexpm", "--json")
        after = {(f["path"], f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking the .hex path removes its expected pair",
              len(after) == 1
              and all(pth.replace("\\", "/").endswith(".config/hex/hex.config")
                      for pth, pat in after if pat == "hexpm_credential")
              and len(before) > len(after))
        (cfg_dir / "hex.config").rename(cfg_dir / "hex.config.broken")
        empty = run_cli(home, "--only", "hexpm", "--json")
        check("breaking both hexpm paths makes --only hexpm empty",
              empty.returncode == 0
              and not json.loads(empty.stdout)["findings"])


def test_yarn() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        (home / ".yarnrc").write_text(
            'npmAuthToken "' + DUMMIES["yarn_auth_token"] + '"\n',
            encoding="utf-8")
        (home / ".yarnrc.yml").write_text(
            'npmRegistries:\n  "https://registry.npmjs.org":\n'
            '    npmAuthToken: "' + DUMMIES["yarn_auth_token"] + '"\n',
            encoding="utf-8")
        result = run_cli(home, "--only", "yarn", "--json")
        if result.returncode not in (0, 1):
            check("--only yarn accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        toks = [f for f in findings if f["pattern"] == "npm_token"]
        check("yarn detects the .yarnrc and .yarnrc.yml tokens",
              result.returncode == 1 and len(toks) == 2
              and all(t["count"] == 1 for t in toks))
        check("yarn values are masked",
              DUMMIES["yarn_auth_token"] not in result.stdout)
        before = {(f["path"], f["pattern"]) for f in findings}
        (home / ".yarnrc").rename(home / ".yarnrc.broken")
        broken = run_cli(home, "--only", "yarn", "--json")
        after = {(f["path"], f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking the .yarnrc path removes its expected pair",
              (".yarnrc", "npm_token") not in
              {(Path(p).name, pat) for p, pat in after}
              and len(before) > len(after))
        (home / ".yarnrc.yml").rename(home / ".yarnrc.yml.broken")
        empty = run_cli(home, "--only", "yarn", "--json")
        check("breaking both yarn paths makes --only yarn empty",
              empty.returncode == 0
              and not json.loads(empty.stdout)["findings"])


def test_ansible() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        ansible_dir = home / ".ansible"
        ansible_dir.mkdir(parents=True)
        (ansible_dir / "galaxy_token").write_text(
            DUMMIES["ansible_galaxy_token"] + "\n", encoding="utf-8")
        (home / ".ansible.cfg").write_text(
            "[galaxy]\ntoken = " + DUMMIES["ansible_cfg_token"] + "\n",
            encoding="utf-8")
        result = run_cli(home, "--only", "ansible", "--json")
        if result.returncode not in (0, 1):
            check("--only ansible accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        toks = [f for f in findings if f["pattern"] == "ansible_galaxy_token"]
        check("ansible detects the bare galaxy_token file token",
              result.returncode == 1 and len(toks) == 1
              and all(t["count"] == 1 for t in toks))
        cfgs = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("ansible detects the ansible.cfg token line",
              len(cfgs) == 1 and all(c["count"] == 1 for c in cfgs))
        check("ansible values are masked",
              DUMMIES["ansible_galaxy_token"] not in result.stdout
              and DUMMIES["ansible_cfg_token"] not in result.stdout)
        before = {(f["path"], f["pattern"]) for f in findings}
        (ansible_dir / "galaxy_token").rename(ansible_dir / "galaxy_token.broken")
        broken = run_cli(home, "--only", "ansible", "--json")
        after = {(f["path"], f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking the galaxy_token path removes its expected pair",
              len(before - after) == 1)
        (home / ".ansible.cfg").rename(home / ".ansible.cfg.broken")
        empty = run_cli(home, "--only", "ansible", "--json")
        check("breaking both ansible paths makes --only ansible empty",
              empty.returncode == 0
              and not json.loads(empty.stdout)["findings"])


def test_zsh_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        lines = (
            'export DATABASE_URL=postgres://user:'
            + DUMMIES["zsh_history_uri_password"]
            + '@db.example.invalid:5432/app\n'
            ': 1734000001:0;export API_KEY="'
            + DUMMIES["zsh_history_api_key"]
            + '"\n'
            "ls\n"
        )
        (home / ".zsh_history").write_text(lines, encoding="utf-8")
        result = run_cli(home, "--only", "zsh-history", "--json")
        if result.returncode not in (0, 1):
            check("--only zsh-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "database_connection_url"]
        check("zsh-history detects the connection-string password",
              result.returncode == 1 and len(matches) == 1
              and all(m["count"] == 1 for m in matches))
        keys = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("zsh-history detects the API key assignment",
              len(keys) == 1 and all(k["count"] == 1 for k in keys))
        check("zsh-history values are masked",
              DUMMIES["zsh_history_uri_password"] not in result.stdout
              and DUMMIES["zsh_history_api_key"] not in result.stdout)
        before = {(f["path"], f["pattern"]) for f in findings}
        (home / ".zsh_history").rename(home / ".zsh_history.broken")
        broken = run_cli(home, "--only", "zsh-history", "--json")
        after = {(f["path"], f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking zsh-history path removes the expected pairs",
              len(before - after) == 2)
        check("breaking zsh-history path makes --only zsh-history empty",
              broken.returncode == 0 and not after)


def test_xonsh_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        xodir = home / ".local" / "share" / "xonsh"
        xojdir = xodir / "history_json"
        xojdir.mkdir(parents=True)
        lines = (
            'DATABASE_URL = "postgres://user:'
            + DUMMIES["xonsh_history_uri_password"]
            + '@db.example.invalid:5432/app"\n'
            'API_KEY = "'
            + DUMMIES["xonsh_history_api_key"]
            + '"\n'
            "ls\n"
        )
        (xojdir / "xonsh-fixture0000.json").write_text(lines, encoding="utf-8")
        (xodir / "xonsh-history.sqlite").write_text(lines, encoding="utf-8")
        result = run_cli(home, "--only", "xonsh-history", "--json")
        if result.returncode not in (0, 1):
            check("--only xonsh-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "database_connection_url"]
        check("xonsh-history detects the connection-string password",
              result.returncode == 1 and len(matches) == 2
              and all(m["count"] == 1 for m in matches))
        keys = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("xonsh-history detects the API key assignment",
              len(keys) == 2 and all(k["count"] == 1 for k in keys))
        check("xonsh-history values are masked",
              DUMMIES["xonsh_history_uri_password"] not in result.stdout
              and DUMMIES["xonsh_history_api_key"] not in result.stdout)
        before = {(f["path"], f["pattern"]) for f in findings}
        xodir.rename(home / ".local" / "share" / "xonsh.broken")
        broken = run_cli(home, "--only", "xonsh-history", "--json")
        after = {(f["path"], f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking xonsh-history path removes the expected pairs",
              len(before - after) == 4)
        check("breaking xonsh-history path makes --only xonsh-history empty",
              broken.returncode == 0 and not after)


def test_powershell_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        psdir = (home / ".local" / "share" / "powershell"
                 / "PSReadLine")
        psdir.mkdir(parents=True)
        lines = (
            '$env:DATABASE_URL = "postgres://user:'
            + DUMMIES["powershell_history_uri_password"]
            + '@db.example.invalid:5432/app"\n'
            '$ApiKey = "'
            + DUMMIES["powershell_history_api_key"]
            + '"\n'
            "Get-ChildItem\n"
        )
        (psdir / "ConsoleHost_history.txt").write_text(lines, encoding="utf-8")
        result = run_cli(home, "--only", "powershell-history", "--json")
        if result.returncode not in (0, 1):
            check("--only powershell-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "database_connection_url"]
        check("powershell-history detects the connection-string password",
              result.returncode == 1 and len(matches) == 1
              and all(m["count"] == 1 for m in matches))
        keys = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("powershell-history detects the API key assignment",
              len(keys) == 1 and all(k["count"] == 1 for k in keys))
        check("powershell-history values are masked",
              DUMMIES["powershell_history_uri_password"] not in result.stdout
              and DUMMIES["powershell_history_api_key"] not in result.stdout)
        before = {(f["path"], f["pattern"]) for f in findings}
        psdir.rename(home / ".local" / "share" / "powershell"
                     / "PSReadLine.broken")
        broken = run_cli(home, "--only", "powershell-history", "--json")
        after = {(f["path"], f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking powershell-history path removes the expected pairs",
              len(before - after) == 2)
        check("breaking powershell-history path makes --only powershell-history empty",
              broken.returncode == 0 and not after)


def test_ipython_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        ipydir = home / ".ipython" / "profile_default"
        ipydir.mkdir(parents=True)
        lines = (
            'psycopg2.connect("postgres://user:'
            + DUMMIES["ipython_history_uri_password"]
            + '@db.example.invalid:5432/app")\n'
            'API_KEY = "'
            + DUMMIES["ipython_history_api_key"]
            + '"\n'
            "ls\n"
        )
        (ipydir / "history.sqlite").write_text(lines, encoding="utf-8")
        result = run_cli(home, "--only", "ipython-history", "--json")
        if result.returncode not in (0, 1):
            check("--only ipython-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "database_connection_url"]
        check("ipython-history detects the connection-string password",
              result.returncode == 1 and len(matches) == 1
              and all(m["count"] == 1 for m in matches))
        keys = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("ipython-history detects the API key assignment",
              len(keys) == 1 and all(k["count"] == 1 for k in keys))
        check("ipython-history values are masked",
              DUMMIES["ipython_history_uri_password"] not in result.stdout
              and DUMMIES["ipython_history_api_key"] not in result.stdout)
        before = {(f["path"], f["pattern"]) for f in findings}
        ipydir.rename(home / ".ipython" / "profile_default.broken")
        broken = run_cli(home, "--only", "ipython-history", "--json")
        after = {(f["path"], f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking ipython-history path removes the expected pairs",
              len(before - after) == 2)
        check("breaking ipython-history path makes --only ipython-history empty",
              broken.returncode == 0 and not after)


def test_gdb_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        hist = home / ".gdb_history"
        hist.write_text(
            'conn = "mysql://tracefixture:'
            + DUMMIES["gdb_history_uri_password"]
            + '@db.example.invalid:3306/app"\n'
            'API_KEY = "'
            + DUMMIES["gdb_history_api_key"]
            + '"\n'
            "print(1 + 1)\n",
            encoding="utf-8",
        )
        result = run_cli(home, "--only", "gdb-history", "--json")
        if result.returncode not in (0, 1):
            check("--only gdb-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "database_connection_url"]
        check("gdb-history detects the connection-string password",
              result.returncode == 1 and len(matches) == 1
              and matches[0]["count"] == 1)
        keys = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("gdb-history detects the API key assignment",
              len(keys) == 1 and keys[0]["count"] == 1)
        check("gdb-history values are masked",
              DUMMIES["gdb_history_uri_password"] not in result.stdout
              and DUMMIES["gdb_history_api_key"] not in result.stdout)
        before = {(f["path"], f["pattern"]) for f in findings}
        hist.rename(hist.with_name(hist.name + ".broken"))
        broken = run_cli(home, "--only", "gdb-history", "--json")
        after = {(f["path"], f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking gdb-history path removes the expected pairs",
              len(before - after) == 2)
        check("breaking gdb-history path makes --only gdb-history empty",
              broken.returncode == 0 and not after)


def test_octave_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        hist = home / ".octave_hist"
        hist.write_text(
            'conn = "mysql://tracefixture:'
            + DUMMIES["octave_history_uri_password"]
            + '@db.example.invalid:3306/app";\n'
            'API_KEY = "'
            + DUMMIES["octave_history_api_key"]
            + '";\n'
            "x = 1 + 1;\n",
            encoding="utf-8",
        )
        result = run_cli(home, "--only", "octave-history", "--json")
        if result.returncode not in (0, 1):
            check("--only octave-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "database_connection_url"]
        check("octave-history detects the connection-string password",
              result.returncode == 1 and len(matches) == 1
              and matches[0]["count"] == 1)
        keys = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("octave-history detects the API key assignment",
              len(keys) == 1 and keys[0]["count"] == 1)
        check("octave-history values are masked",
              DUMMIES["octave_history_uri_password"] not in result.stdout
              and DUMMIES["octave_history_api_key"] not in result.stdout)
        before = {(f["path"], f["pattern"]) for f in findings}
        hist.rename(hist.with_name(hist.name + ".broken"))
        broken = run_cli(home, "--only", "octave-history", "--json")
        after = {(f["path"], f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking octave-history path removes the expected pairs",
              len(before - after) == 2)
        check("breaking octave-history path makes --only octave-history empty",
              broken.returncode == 0 and not after)


def test_ghci_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        files = []
        for hist in (home / ".ghc" / "ghci_history",
                     home / ".local" / "share" / "ghc" / "ghci_history"):
            hist.parent.mkdir(parents=True, exist_ok=True)
            hist.write_text(
                'dsn = "mysql://tracefixture:'
                + DUMMIES["ghci_history_uri_password"]
                + '@db.example.invalid:3306/app"\n'
                'api_key = "'
                + DUMMIES["ghci_history_api_key"]
                + '"\n'
                "1 + 1\n",
                encoding="utf-8",
            )
            files.append(hist)
        result = run_cli(home, "--only", "ghci-history", "--json")
        if result.returncode not in (0, 1):
            check("--only ghci-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "database_connection_url"]
        check("ghci-history detects the connection-string password in both files",
              result.returncode == 1 and len(matches) == 2
              and all(m["count"] == 1 for m in matches)
              and {Path(m["path"]).parent.name for m in matches} == {".ghc", "ghc"})
        keys = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("ghci-history detects the API key assignment in both files",
              len(keys) == 2 and all(k["count"] == 1 for k in keys))
        check("ghci-history values are masked",
              DUMMIES["ghci_history_uri_password"] not in result.stdout
              and DUMMIES["ghci_history_api_key"] not in result.stdout)
        before = {(f["path"], f["pattern"]) for f in findings}
        for hist in files:
            hist.rename(hist.with_name(hist.name + ".broken"))
        broken = run_cli(home, "--only", "ghci-history", "--json")
        after = {(f["path"], f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking ghci-history paths removes the expected pairs",
              len(before - after) == 4)
        check("breaking ghci-history paths makes --only ghci-history empty",
              broken.returncode == 0 and not after)


def test_groovysh_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        files = []
        for hist in (home / ".groovy" / "groovysh.history",
                     home / ".groovy" / "groovysh_history"):
            hist.parent.mkdir(parents=True, exist_ok=True)
            hist.write_text(
                'dsn = "mysql://tracefixture:'
                + DUMMIES["groovysh_history_uri_password"]
                + '@db.example.invalid:3306/app"\n'
                'api_key = "'
                + DUMMIES["groovysh_history_api_key"]
                + '"\n'
                "1 + 1\n",
                encoding="utf-8",
            )
            files.append(hist)
        result = run_cli(home, "--only", "groovysh-history", "--json")
        if result.returncode not in (0, 1):
            check("--only groovysh-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "database_connection_url"]
        check("groovysh-history detects the connection-string password in both files",
              result.returncode == 1 and len(matches) == 2
              and all(m["count"] == 1 for m in matches)
              and {Path(m["path"]).name for m in matches} == {"groovysh.history", "groovysh_history"})
        keys = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("groovysh-history detects the API key assignment in both files",
              len(keys) == 2 and all(k["count"] == 1 for k in keys))
        check("groovysh-history values are masked",
              DUMMIES["groovysh_history_uri_password"] not in result.stdout
              and DUMMIES["groovysh_history_api_key"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        for hist in files:
            hist.rename(hist.with_name(hist.name + ".broken"))
        broken = run_cli(home, "--only", "groovysh-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking groovysh-history paths removes the expected pairs",
              (before - after) == {("groovysh.history", "database_connection_url"),
                                   ("groovysh.history", "generic_assignment"),
                                   ("groovysh_history", "database_connection_url"),
                                   ("groovysh_history", "generic_assignment")})
        check("breaking groovysh-history paths makes --only groovysh-history empty",
              broken.returncode == 0 and not after)


def test_php_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        hist = home / ".php_history"
        hist.write_text(
            '$dsn = "mysql://tracefixture:'
            + DUMMIES["php_history_uri_password"]
            + '@db.example.invalid:3306/app";\n'
            '$api_key = "'
            + DUMMIES["php_history_api_key"]
            + '";\n'
            "echo 1 + 1;\n",
            encoding="utf-8",
        )
        result = run_cli(home, "--only", "php-history", "--json")
        if result.returncode not in (0, 1):
            check("--only php-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "database_connection_url"]
        check("php-history detects the connection-string password", result.returncode == 1
              and len(matches) == 1 and matches[0]["count"] == 1
              and all(Path(f["path"]).name == ".php_history" for f in matches))
        keys = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("php-history detects the API key assignment",
              len(keys) == 1 and keys[0]["count"] == 1)
        check("php-history values are masked",
              DUMMIES["php_history_uri_password"] not in result.stdout
              and DUMMIES["php_history_api_key"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist.rename(home / ".php_history.broken")
        broken = run_cli(home, "--only", "php-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking php-history path removes the expected pairs",
              (before - after) == {(".php_history", "database_connection_url"),
                                   (".php_history", "generic_assignment")})
        check("breaking php-history path makes --only php-history empty",
              broken.returncode == 0 and not after)


def test_r_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        hist = home / ".Rhistory"
        hist.write_text(
            'conn <- "postgres://tracefixture:'
            + DUMMIES["r_history_uri_password"]
            + '@db.example.invalid:5432/app"\n'
            'API_KEY = "'
            + DUMMIES["r_history_api_key"]
            + '"\n'
            "1 + 1\n",
            encoding="utf-8",
        )
        result = run_cli(home, "--only", "r-history", "--json")
        if result.returncode not in (0, 1):
            check("--only r-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "database_connection_url"]
        check("r-history detects the connection-string password", result.returncode == 1
              and len(matches) == 1 and matches[0]["count"] == 1
              and all(Path(f["path"]).name == ".Rhistory" for f in matches))
        keys = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("r-history detects the API key assignment",
              len(keys) == 1 and keys[0]["count"] == 1)
        check("r-history values are masked",
              DUMMIES["r_history_uri_password"] not in result.stdout
              and DUMMIES["r_history_api_key"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist.rename(home / ".Rhistory.broken")
        broken = run_cli(home, "--only", "r-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking r-history path removes the expected pairs",
              (before - after) == {(".Rhistory", "database_connection_url"),
                                   (".Rhistory", "generic_assignment")})
        check("breaking r-history path makes --only r-history empty",
              broken.returncode == 0 and not after)


def test_julia_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        logs = home / ".julia" / "logs"
        logs.mkdir(parents=True)
        hist = logs / "repl_history.jl"
        hist.write_text(
            "# time: 2026-01-01T00:00:00.000\n"
            "# mode: julia\n"
            "\tconn = \"postgres://tracefixture:"
            + DUMMIES["julia_history_uri_password"]
            + "@db.example.invalid:5432/app\"\n"
            "\tAPI_KEY = \""
            + DUMMIES["julia_history_api_key"]
            + "\"\n"
            "\t1 + 1\n",
            encoding="utf-8",
        )
        result = run_cli(home, "--only", "julia-history", "--json")
        if result.returncode not in (0, 1):
            check("--only julia-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "database_connection_url"]
        check("julia-history detects the connection-string password", result.returncode == 1
              and len(matches) == 1 and matches[0]["count"] == 1
              and all(Path(f["path"]).name == "repl_history.jl" for f in matches))
        keys = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("julia-history detects the API key assignment",
              len(keys) == 1 and keys[0]["count"] == 1)
        check("julia-history values are masked",
              DUMMIES["julia_history_uri_password"] not in result.stdout
              and DUMMIES["julia_history_api_key"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist.rename(logs / "repl_history.jl.broken")
        broken = run_cli(home, "--only", "julia-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking julia-history path removes the expected pairs",
              (before - after) == {("repl_history.jl", "database_connection_url"),
                                   ("repl_history.jl", "generic_assignment")})
        check("breaking julia-history path makes --only julia-history empty",
              broken.returncode == 0 and not after)


def test_irb_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        hist = home / ".irb_history"
        hist.write_text(
            "conn = 'postgres://tracefixture:"
            + DUMMIES["irb_history_uri_password"]
            + "@db.example.invalid:5432/app'\n"
            "API_KEY = '"
            + DUMMIES["irb_history_api_key"]
            + "'\n"
            "1 + 1\n",
            encoding="utf-8",
        )
        result = run_cli(home, "--only", "irb-history", "--json")
        if result.returncode not in (0, 1):
            check("--only irb-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "database_connection_url"]
        check("irb-history detects the connection-string password", result.returncode == 1
              and len(matches) == 1 and matches[0]["count"] == 1
              and all(Path(f["path"]).name == ".irb_history" for f in matches))
        keys = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("irb-history detects the API key assignment",
              len(keys) == 1 and keys[0]["count"] == 1)
        check("irb-history values are masked",
              DUMMIES["irb_history_uri_password"] not in result.stdout
              and DUMMIES["irb_history_api_key"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist.rename(home / ".irb_history.broken")
        broken = run_cli(home, "--only", "irb-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking irb-history path removes the expected pairs",
              (before - after) == {(".irb_history", "database_connection_url"),
                                   (".irb_history", "generic_assignment")})
        check("breaking irb-history path makes --only irb-history empty",
              broken.returncode == 0 and not after)


def test_psql() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        hist = home / ".psql_history"
        hist.write_text(
            '\\connect postgresql://tracefixture:'
            + DUMMIES["psql_uri_password"]
            + '@db.example.invalid:5432/app\n'
            "select 1;\n",
            encoding="utf-8",
        )
        result = run_cli(home, "--only", "psql", "--json")
        if result.returncode not in (0, 1):
            check("--only psql accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "database_connection_url"]
        check("psql detects the connection-string password", result.returncode == 1
              and len(matches) == 1 and matches[0]["count"] == 1
              and all(Path(f["path"]).name == ".psql_history" for f in matches))
        check("psql values are masked", DUMMIES["psql_uri_password"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist.rename(home / ".psql_history.broken")
        broken = run_cli(home, "--only", "psql", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking psql path removes the expected pairs",
              (before - after) == {(".psql_history", "database_connection_url")})
        check("breaking psql path makes --only psql empty",
              broken.returncode == 0 and not after)


def test_rediscli() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        hist = home / ".rediscli_history"
        hist.write_text(
            'AUTH default '
            + DUMMIES["rediscli_auth_password"]
            + '\n'
            "PING\n",
            encoding="utf-8",
        )
        result = run_cli(home, "--only", "redis-cli", "--json")
        if result.returncode not in (0, 1):
            check("--only redis-cli accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "rediscli_auth_password"]
        check("redis-cli detects the AUTH password", result.returncode == 1
              and len(matches) == 1 and matches[0]["count"] == 1
              and all(Path(f["path"]).name == ".rediscli_history" for f in matches))
        check("redis-cli values are masked", DUMMIES["rediscli_auth_password"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist.rename(home / ".rediscli_history.broken")
        broken = run_cli(home, "--only", "redis-cli", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking redis-cli path removes the expected pairs",
              (before - after) == {(".rediscli_history", "rediscli_auth_password")})
        check("breaking redis-cli path makes --only redis-cli empty",
              broken.returncode == 0 and not after)


def test_gnuplot_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        hist1 = home / ".local" / "state" / "gnuplot_history"
        hist1.parent.mkdir(parents=True)
        hist1.write_text(
            "password = \"" + DUMMIES["gnuplot_history_password"] + "\"\n"
            "plot sin(x)\n",
            encoding="utf-8",
        )
        hist2 = home / ".gnuplot_history"
        hist2.write_text(
            "password = \"" + DUMMIES["gnuplot_history_password"] + "\"\n"
            "plot sin(x)\n",
            encoding="utf-8",
        )
        result = run_cli(home, "--only", "gnuplot-history", "--json")
        if result.returncode not in (0, 1):
            check("--only gnuplot-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("gnuplot-history detects the password assignment values", result.returncode == 1
              and len(matches) == 2 and all(m["count"] == 1 for m in matches)
              and {Path(f["path"]).name for f in matches} == {"gnuplot_history", ".gnuplot_history"})
        check("gnuplot-history values are masked", DUMMIES["gnuplot_history_password"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist1.rename(home / ".local" / "state" / "gnuplot_history.broken")
        hist2.rename(home / ".gnuplot_history.broken")
        broken = run_cli(home, "--only", "gnuplot-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking gnuplot-history paths removes the expected pairs",
              (before - after) == {("gnuplot_history", "generic_assignment"),
                                   (".gnuplot_history", "generic_assignment")})
        check("breaking gnuplot-history paths makes --only gnuplot-history empty",
              broken.returncode == 0 and not after)


def test_xmaxima_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        hist1 = home / ".config" / "maxima" / "xmaxima_history"
        hist1.parent.mkdir(parents=True)
        hist1.write_text(
            "password: \"" + DUMMIES["xmaxima_history_password"] + "\";\n"
            "print(\"hello\");\n",
            encoding="utf-8",
        )
        hist2 = home / ".xmaxima_history"
        hist2.write_text(
            "password: \"" + DUMMIES["xmaxima_history_password"] + "\";\n"
            "print(\"hello\");\n",
            encoding="utf-8",
        )
        result = run_cli(home, "--only", "xmaxima-history", "--json")
        if result.returncode not in (0, 1):
            check("--only xmaxima-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("xmaxima-history detects the password assignment values", result.returncode == 1
              and len(matches) == 2 and all(m["count"] == 1 for m in matches)
              and {Path(f["path"]).name for f in matches} == {"xmaxima_history", ".xmaxima_history"})
        check("xmaxima-history values are masked", DUMMIES["xmaxima_history_password"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist1.rename(home / ".config" / "maxima" / "xmaxima_history.broken")
        hist2.rename(home / ".xmaxima_history.broken")
        broken = run_cli(home, "--only", "xmaxima-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking xmaxima-history paths removes the expected pairs",
              (before - after) == {("xmaxima_history", "generic_assignment"),
                                   (".xmaxima_history", "generic_assignment")})
        check("breaking xmaxima-history paths makes --only xmaxima-history empty",
              broken.returncode == 0 and not after)


def test_tclsh_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        hist = home / ".tclsh-history"
        hist.write_text(
            "set db-password \"" + DUMMIES["tclsh_history_password"] + "\"\n"
            "puts \"hello\"\n",
            encoding="utf-8",
        )
        result = run_cli(home, "--only", "tclsh-history", "--json")
        if result.returncode not in (0, 1):
            check("--only tclsh-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "fetchmail_password"]
        check("tclsh-history detects the set db-password value", result.returncode == 1
              and len(matches) == 1 and matches[0]["count"] == 1
              and all(Path(f["path"]).name == ".tclsh-history" for f in matches))
        check("tclsh-history values are masked", DUMMIES["tclsh_history_password"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist.rename(home / ".tclsh-history.broken")
        broken = run_cli(home, "--only", "tclsh-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking tclsh-history path removes the expected pairs",
              (before - after) == {(".tclsh-history", "fetchmail_password")})
        check("breaking tclsh-history path makes --only tclsh-history empty",
              broken.returncode == 0 and not after)


def test_sybase_isql_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        histdir = home / ".sybase" / "isql"
        histdir.mkdir(parents=True)
        hist = histdir / "isqlCmdHistory.log"
        hist.write_text(
            "create login app with password = '"
            + DUMMIES["sybase_isql_history_password"]
            + "'\n"
            "select 1\n",
            encoding="utf-8",
        )
        windir = home / "AppData" / "Roaming" / "Sybase" / "isql"
        windir.mkdir(parents=True)
        winhist = windir / "isqlCmdHistory.log"
        winhist.write_text(
            "create login app with password = '"
            + DUMMIES["sybase_isql_history_password"]
            + "'\n"
            "select 1\n",
            encoding="utf-8",
        )
        result = run_cli(home, "--only", "sybase-isql-history", "--json")
        if result.returncode not in (0, 1):
            check("--only sybase-isql-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("sybase-isql-history detects the CREATE LOGIN password", result.returncode == 1
              and len(matches) == 2 and all(m["count"] == 1 for m in matches)
              and all(Path(f["path"]).name == "isqlCmdHistory.log" for f in matches))
        check("sybase-isql-history values are masked", DUMMIES["sybase_isql_history_password"] not in result.stdout)
        before_paths = {f["path"] for f in findings}
        winhist.rename(windir / "isqlCmdHistory.log.broken")
        broken = run_cli(home, "--only", "sybase-isql-history", "--json")
        broken_findings = json.loads(broken.stdout)["findings"]
        after_paths = {f["path"] for f in broken_findings}
        check("breaking the sybase-isql-history Windows path removes only that file",
              before_paths - after_paths == {str(winhist)}
              and len(broken_findings) == 1)
        hist.rename(histdir / "isqlCmdHistory.log.broken")
        empty = run_cli(home, "--only", "sybase-isql-history", "--json")
        check("breaking sybase-isql-history paths makes --only sybase-isql-history empty",
              empty.returncode == 0
              and not json.loads(empty.stdout)["findings"])


def test_henplus_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        histdir = home / ".henplus"
        histdir.mkdir(parents=True)
        hist = histdir / "history"
        hist.write_text(
            "ALTER LOGIN app WITH PASSWORD = '"
            + DUMMIES["henplus_history_password"]
            + "';\n"
            "SELECT 1;\n",
            encoding="utf-8",
        )
        result = run_cli(home, "--only", "henplus-history", "--json")
        if result.returncode not in (0, 1):
            check("--only henplus-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("henplus-history detects the ALTER LOGIN password", result.returncode == 1
              and len(matches) == 1 and matches[0]["count"] == 1
              and all(Path(f["path"]).name == "history" for f in matches))
        check("henplus-history values are masked", DUMMIES["henplus_history_password"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist.rename(histdir / "history.broken")
        broken = run_cli(home, "--only", "henplus-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking henplus-history path removes the expected pairs",
              (before - after) == {("history", "generic_assignment")})
        check("breaking henplus-history path makes --only henplus-history empty",
              broken.returncode == 0 and not after)


def test_valkey_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        hist = home / ".valkeycli_history"
        hist.write_text(
            'AUTH default '
            + DUMMIES["valkey_history_password"]
            + '\n'
            "PING\n",
            encoding="utf-8",
        )
        result = run_cli(home, "--only", "valkey-history", "--json")
        if result.returncode not in (0, 1):
            check("--only valkey-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "rediscli_auth_password"]
        check("valkey-history detects the AUTH password", result.returncode == 1
              and len(matches) == 1 and matches[0]["count"] == 1
              and all(Path(f["path"]).name == ".valkeycli_history" for f in matches))
        check("valkey-history values are masked", DUMMIES["valkey_history_password"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist.rename(home / ".valkeycli_history.broken")
        broken = run_cli(home, "--only", "valkey-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking valkey-history path removes the expected pairs",
              (before - after) == {(".valkeycli_history", "rediscli_auth_password")})
        check("breaking valkey-history path makes --only valkey-history empty",
              broken.returncode == 0 and not after)


def test_iredis_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        hist = home / ".iredis_history"
        hist.write_text(
            'AUTH default '
            + DUMMIES["iredis_history_password"]
            + '\n'
            "PING\n",
            encoding="utf-8",
        )
        result = run_cli(home, "--only", "iredis-history", "--json")
        if result.returncode not in (0, 1):
            check("--only iredis-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "rediscli_auth_password"]
        check("iredis-history detects the AUTH password", result.returncode == 1
              and len(matches) == 1 and matches[0]["count"] == 1
              and all(Path(f["path"]).name == ".iredis_history" for f in matches))
        check("iredis-history values are masked", DUMMIES["iredis_history_password"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist.rename(home / ".iredis_history.broken")
        broken = run_cli(home, "--only", "iredis-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking iredis-history path removes the expected pairs",
              (before - after) == {(".iredis_history", "rediscli_auth_password")})
        check("breaking iredis-history path makes --only iredis-history empty",
              broken.returncode == 0 and not after)


def test_arangosh_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        hist = home / ".arangosh.history"
        hist.write_text(
            "users.save('fixtureuser', '"
            + DUMMIES["arangosh_history_password"]
            + "');\n"
            "db._create('testcoll');\n",
            encoding="utf-8",
        )
        result = run_cli(home, "--only", "arangosh-history", "--json")
        if result.returncode not in (0, 1):
            check("--only arangosh-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "arangosh_users_password"]
        check("arangosh-history detects the users.save password", result.returncode == 1
              and len(matches) == 1 and matches[0]["count"] == 1
              and all(Path(f["path"]).name == ".arangosh.history" for f in matches))
        check("arangosh-history values are masked", DUMMIES["arangosh_history_password"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist.rename(home / ".arangosh.history.broken")
        broken = run_cli(home, "--only", "arangosh-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking arangosh-history path removes the expected pairs",
              (before - after) == {(".arangosh.history", "arangosh_users_password")})
        check("breaking arangosh-history path makes --only arangosh-history empty",
              broken.returncode == 0 and not after)


def test_code_server() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        cfg_dir = home / ".config" / "code-server"
        cfg_dir.mkdir(parents=True)
        cfg = cfg_dir / "config.yaml"
        cfg.write_text(
            "bind-addr: 127.0.0.1:8080\n"
            "auth: password\n"
            "password: "
            + DUMMIES["code_server_password"]
            + "\n"
            "cert: false\n",
            encoding="utf-8",
        )
        result = run_cli(home, "--only", "code-server", "--json")
        if result.returncode not in (0, 1):
            check("--only code-server accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("code-server detects the plaintext password", result.returncode == 1
              and len(matches) == 1 and matches[0]["count"] == 1
              and all(Path(f["path"]).name == "config.yaml" for f in matches))
        check("code-server values are masked", DUMMIES["code_server_password"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        cfg.rename(cfg_dir / "config.yaml.broken")
        broken = run_cli(home, "--only", "code-server", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking code-server path removes the expected pairs",
              (before - after) == {("config.yaml", "generic_assignment")})
        check("breaking code-server path makes --only code-server empty",
              broken.returncode == 0 and not after)


def test_bazaar() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        cfgdir = home / ".bazaar"
        cfgdir.mkdir(parents=True)
        authfile = cfgdir / "authentication.conf"
        body = (
            "[myprojects]\n"
            "scheme=ftp\n"
            "host=host.example.org\n"
            "user=fixtureuser\n"
            "password=" + DUMMIES["bazaar_password"] + "\n"
        )
        authfile.write_text(body, encoding="utf-8")
        result = run_cli(home, "--only", "bazaar", "--json")
        if result.returncode not in (0, 1):
            check("--only bazaar accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "bazaar_password"]
        check("bazaar detects the plaintext password",
              result.returncode == 1 and len(matches) == 1
              and matches[0]["count"] == 1
              and Path(matches[0]["path"]).name == "authentication.conf")
        check("bazaar values are masked", DUMMIES["bazaar_password"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        authfile.rename(cfgdir / "authentication.conf.broken")
        broken = run_cli(home, "--only", "bazaar", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking bazaar path removes the expected pairs",
              (before - after) == {("authentication.conf", "bazaar_password"),
                                   ("authentication.conf", "generic_assignment"),
                                   ("authentication.conf", "gftp_password"),
                                   ("authentication.conf", "profanity_password")})
        check("breaking bazaar path makes --only bazaar empty",
              broken.returncode == 0 and not after)


def test_cvs() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        passfile = home / ".cvspass"
        body = (
            "/1 :pserver:fixtureuser@cvs.example.org:/usr/local/cvsroot A"
            + DUMMIES["cvs_password"] + "\n"
            ":pserver:fixtureuser@cvs.example.org:/usr/local/cvsroot A"
            + DUMMIES["cvs_password"] + "\n"
        )
        passfile.write_text(body, encoding="utf-8")
        result = run_cli(home, "--only", "cvs", "--json")
        if result.returncode not in (0, 1):
            check("--only cvs accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "cvs_password"]
        check("cvs detects the scrambled passwords in both line formats",
              result.returncode == 1 and len(matches) == 1
              and matches[0]["count"] == 2
              and Path(matches[0]["path"]).name == ".cvspass")
        check("cvs values are masked", DUMMIES["cvs_password"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        passfile.rename(home / ".cvspass.broken")
        broken = run_cli(home, "--only", "cvs", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking cvs path removes the expected pairs",
              (before - after) == {(".cvspass", "cvs_password")})
        check("breaking cvs path makes --only cvs empty",
              broken.returncode == 0 and not after)


def test_flexget() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        cfgdir = home / ".flexget"
        cfgdir.mkdir(parents=True)
        cfg = cfgdir / "config.yml"
        body = (
            "tasks:\n"
            "  tv_task:\n"
            "    transmission:\n"
            "      username: fixtureuser\n"
            "      password: " + DUMMIES["flexget_password"] + "\n"
        )
        cfg.write_text(body, encoding="utf-8")
        result = run_cli(home, "--only", "flexget", "--json")
        if result.returncode not in (0, 1):
            check("--only flexget accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("flexget detects the plugin password", result.returncode == 1
              and len(matches) == 1 and matches[0]["count"] == 1
              and all(Path(f["path"]).name == "config.yml" for f in matches))
        check("flexget values are masked", DUMMIES["flexget_password"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        cfg.rename(cfgdir / "config.yml.broken")
        broken = run_cli(home, "--only", "flexget", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking flexget path removes the expected pairs",
              (before - after) == {("config.yml", "generic_assignment")})
        check("breaking flexget path makes --only flexget empty",
              broken.returncode == 0 and not after)
        xdgdir = home / ".config" / "flexget"
        xdgdir.mkdir(parents=True)
        (xdgdir / "config.yml").write_text(body, encoding="utf-8")
        xdg = run_cli(home, "--only", "flexget", "--json")
        xdg_findings = json.loads(xdg.stdout)["findings"]
        check("flexget detects the password in the XDG config path",
              xdg.returncode == 1
              and any(f["pattern"] == "generic_assignment" for f in xdg_findings))


def test_duckdb() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        hist = home / ".duckdb_history"
        hist.write_text(
            "ATTACH 'postgres://fixtureuser:"
            + DUMMIES["duckdb_uri_password"]
            + "@host.example.org:5432/db' AS pg (TYPE postgres);\n"
            "SELECT 42;\n",
            encoding="utf-8",
        )
        result = run_cli(home, "--only", "duckdb", "--json")
        if result.returncode not in (0, 1):
            check("--only duckdb accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "database_connection_url"]
        check("duckdb detects the connection-string password", result.returncode == 1
              and len(matches) == 1 and matches[0]["count"] == 1
              and all(Path(f["path"]).name == ".duckdb_history" for f in matches))
        check("duckdb values are masked", DUMMIES["duckdb_uri_password"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist.rename(home / ".duckdb_history.broken")
        broken = run_cli(home, "--only", "duckdb", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking duckdb path removes the expected pairs",
              (before - after) == {(".duckdb_history", "database_connection_url")})
        check("breaking duckdb path makes --only duckdb empty",
              broken.returncode == 0 and not after)


def test_mysql_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        hist = home / ".mysql_history"
        hist.write_text(
            "CREATE USER 'fixture'@'localhost' IDENTIFIED BY '"
            + DUMMIES["mysql_history_password"]
            + "';\n"
            "SELECT 42;\n",
            encoding="utf-8",
        )
        result = run_cli(home, "--only", "mysql-history", "--json")
        if result.returncode not in (0, 1):
            check("--only mysql-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "mysql_identified_by"]
        check("mysql-history detects the IDENTIFIED BY password", result.returncode == 1
              and len(matches) == 1 and matches[0]["count"] == 1
              and all(Path(f["path"]).name == ".mysql_history" for f in matches))
        check("mysql-history values are masked", DUMMIES["mysql_history_password"] not in result.stdout)
        check("mysql-history pattern does not affect other targets",
              "mysql_identified_by" not in trace_leftover.scan_bytes(
                  b"CREATE USER 'x'@'localhost' IDENTIFIED BY '"
                  + DUMMIES["mysql_history_password"].encode() + b"';\n", ".codex/records.jsonl"))
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist.rename(home / ".mysql_history.broken")
        broken = run_cli(home, "--only", "mysql-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking mysql-history path removes the expected pairs",
              (before - after) == {(".mysql_history", "mysql_identified_by")})
        check("breaking mysql-history path makes --only mysql-history empty",
              broken.returncode == 0 and not after)


def test_pgservice() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        cfg = home / ".pg_service.conf"
        cfg.write_text(
            "[mydb]\n"
            "host=db.example.com\n"
            "dbname=appdb\n"
            "user=dbuser\n"
            "password=" + DUMMIES["pgservice_password"] + "\n",
            encoding="utf-8",
        )
        result = run_cli(home, "--only", "pgservice", "--json")
        if result.returncode not in (0, 1):
            check("--only pgservice accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "pgservice_password"]
        check("pgservice detects the service password", result.returncode == 1
              and len(matches) == 1 and matches[0]["count"] == 1
              and all(Path(f["path"]).name == ".pg_service.conf" for f in matches))
        check("pgservice values are masked", DUMMIES["pgservice_password"] not in result.stdout)
        check("pgservice pattern does not affect other targets",
              "pgservice_password" not in trace_leftover.scan_bytes(
                  b"password=" + DUMMIES["pgservice_password"].encode() + b"\n", ".codex/records.jsonl"))
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        cfg.rename(home / ".pg_service.conf.broken")
        broken = run_cli(home, "--only", "pgservice", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking pgservice path removes the expected pairs",
              (before - after) == {(".pg_service.conf", "pgservice_password"), (".pg_service.conf", "generic_assignment"), (".pg_service.conf", "gftp_password"), (".pg_service.conf", "profanity_password")})
        check("breaking pgservice path makes --only pgservice empty",
              broken.returncode == 0 and not after)


def test_snowsql() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        cfgdir = home / ".snowsql"
        cfgdir.mkdir(parents=True)
        cfg = cfgdir / "config"
        cfg.write_text(
            "[connections]\n"
            "accountname = fixture\n"
            "username = fixture\n"
            "password = "
            + DUMMIES["snowsql_password"]
            + "\n",
            encoding="utf-8",
        )
        result = run_cli(home, "--only", "snowsql", "--json")
        if result.returncode not in (0, 1):
            check("--only snowsql accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "snowsql_password"]
        check("snowsql detects the config password", result.returncode == 1
              and len(matches) == 1 and matches[0]["count"] == 1
              and all(Path(f["path"]).name == "config" for f in matches))
        check("snowsql values are masked", DUMMIES["snowsql_password"] not in result.stdout)
        check("snowsql pattern does not affect other targets",
              "snowsql_password" not in trace_leftover.scan_bytes(
                  b"password = " + DUMMIES["snowsql_password"].encode() + b"\n", ".codex/records.jsonl"))
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        cfg.rename(cfgdir / "config.broken")
        broken = run_cli(home, "--only", "snowsql", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking snowsql path removes the expected pairs",
              (before - after) == {("config", "snowsql_password"), ("config", "generic_assignment")})
        check("breaking snowsql path makes --only snowsql empty",
              broken.returncode == 0 and not after)


def test_mariadb_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        hist = home / ".mariadb_history"
        hist.write_text(
            "CREATE USER 'fixture'@'localhost' IDENTIFIED BY '"
            + DUMMIES["mariadb_history_password"]
            + "';\n"
            "SELECT 42;\n",
            encoding="utf-8",
        )
        result = run_cli(home, "--only", "mariadb-history", "--json")
        if result.returncode not in (0, 1):
            check("--only mariadb-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "mysql_identified_by"]
        check("mariadb-history detects the IDENTIFIED BY password", result.returncode == 1
              and len(matches) == 1 and matches[0]["count"] == 1
              and all(Path(f["path"]).name == ".mariadb_history" for f in matches))
        check("mariadb-history values are masked", DUMMIES["mariadb_history_password"] not in result.stdout)
        check("mariadb-history pattern does not affect other targets",
              "mysql_identified_by" not in trace_leftover.scan_bytes(
                  b"CREATE USER 'x'@'localhost' IDENTIFIED BY '"
                  + DUMMIES["mariadb_history_password"].encode() + b"';\n", ".codex/records.jsonl"))
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist.rename(home / ".mariadb_history.broken")
        broken = run_cli(home, "--only", "mariadb-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking mariadb-history path removes the expected pairs",
              (before - after) == {(".mariadb_history", "mysql_identified_by")})
        check("breaking mariadb-history path makes --only mariadb-history empty",
              broken.returncode == 0 and not after)


def test_clickhouse_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        hist = home / ".clickhouse-client-history"
        hist.write_text(
            "CREATE USER fixture IDENTIFIED WITH sha256_password BY '"
            + DUMMIES["clickhouse_history_password"]
            + "';\n"
            "SELECT 42;\n",
            encoding="utf-8",
        )
        result = run_cli(home, "--only", "clickhouse-history", "--json")
        if result.returncode not in (0, 1):
            check("--only clickhouse-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "mysql_identified_by"]
        check("clickhouse-history detects the IDENTIFIED BY password", result.returncode == 1
              and len(matches) == 1 and matches[0]["count"] == 1
              and all(Path(f["path"]).name == ".clickhouse-client-history" for f in matches))
        check("clickhouse-history values are masked", DUMMIES["clickhouse_history_password"] not in result.stdout)
        check("clickhouse-history pattern does not affect other targets",
              "mysql_identified_by" not in trace_leftover.scan_bytes(
                  b"CREATE USER fixture IDENTIFIED WITH sha256_password BY '"
                  + DUMMIES["clickhouse_history_password"].encode() + b"';\n", ".codex/records.jsonl"))
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist.rename(home / ".clickhouse-client-history.broken")
        broken = run_cli(home, "--only", "clickhouse-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking clickhouse-history path removes the expected pairs",
              (before - after) == {(".clickhouse-client-history", "mysql_identified_by")})
        check("breaking clickhouse-history path makes --only clickhouse-history empty",
              broken.returncode == 0 and not after)


def test_cqlsh_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        histdir = home / ".cassandra"
        histdir.mkdir(parents=True)
        hist = histdir / "cqlsh_history"
        hist.write_text(
            "CREATE ROLE fixture WITH PASSWORD = '"
            + DUMMIES["cqlsh_history_password"]
            + "' AND LOGIN = true;\n"
            "SELECT * FROM system.local;\n",
            encoding="utf-8",
        )
        result = run_cli(home, "--only", "cqlsh-history", "--json")
        if result.returncode not in (0, 1):
            check("--only cqlsh-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "cqlsh_with_password"]
        check("cqlsh-history detects the WITH PASSWORD password", result.returncode == 1
              and len(matches) == 1 and matches[0]["count"] == 1
              and all(Path(f["path"]).name == "cqlsh_history" for f in matches))
        check("cqlsh-history values are masked", DUMMIES["cqlsh_history_password"] not in result.stdout)
        check("cqlsh-history pattern does not affect other targets",
              "cqlsh_with_password" not in trace_leftover.scan_bytes(
                  b"CREATE ROLE fixture WITH PASSWORD = '"
                  + DUMMIES["cqlsh_history_password"].encode() + b"' AND LOGIN = true;\n", ".codex/records.jsonl"))
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist.rename(histdir / "cqlsh_history.broken")
        broken = run_cli(home, "--only", "cqlsh-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking cqlsh-history path removes the expected pairs",
              (before - after) == {("cqlsh_history", "cqlsh_with_password"), ("cqlsh_history", "generic_assignment")})
        check("breaking cqlsh-history path makes --only cqlsh-history empty",
              broken.returncode == 0 and not after)


def test_cypher_shell_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        histdir = home / ".neo4j"
        histdir.mkdir(parents=True)
        hist = histdir / ".cypher_shell_history"
        hist.write_text(
            "CREATE USER fixture SET PASSWORD '"
            + DUMMIES["cypher_shell_history_password"]
            + "' CHANGE NOT REQUIRED;\n"
            "MATCH (n) RETURN n;\n",
            encoding="utf-8",
        )
        result = run_cli(home, "--only", "cypher-shell-history", "--json")
        if result.returncode not in (0, 1):
            check("--only cypher-shell-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "cypher_shell_set_password"]
        check("cypher-shell-history detects the SET PASSWORD literal", result.returncode == 1
              and len(matches) == 1 and matches[0]["count"] == 1
              and all(Path(f["path"]).name == ".cypher_shell_history" for f in matches))
        check("cypher-shell-history values are masked", DUMMIES["cypher_shell_history_password"] not in result.stdout)
        check("cypher-shell-history pattern does not affect other targets",
              "cypher_shell_set_password" not in trace_leftover.scan_bytes(
                  b"CREATE USER fixture SET PASSWORD '"
                  + DUMMIES["cypher_shell_history_password"].encode() + b"' CHANGE NOT REQUIRED;\n", ".codex/records.jsonl"))
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist.rename(histdir / ".cypher_shell_history.broken")
        broken = run_cli(home, "--only", "cypher-shell-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking cypher-shell-history path removes the expected pairs",
              (before - after) == {(".cypher_shell_history", "cypher_shell_set_password"),
                                   (".cypher_shell_history", "fetchmail_password")})
        check("breaking cypher-shell-history path makes --only cypher-shell-history empty",
              broken.returncode == 0 and not after)


def test_sqlline_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        histdir = home / ".sqlline"
        histdir.mkdir(parents=True)
        hist = histdir / "history"
        hist.write_text(
            "!connect jdbc:oracle:thin:@localhost:1521:mydb fixture "
            + DUMMIES["sqlline_history_password"]
            + "\n"
            "select * from dual;\n",
            encoding="utf-8",
        )
        result = run_cli(home, "--only", "sqlline-history", "--json")
        if result.returncode not in (0, 1):
            check("--only sqlline-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "sqlline_connect_password"]
        check("sqlline-history detects the !connect password", result.returncode == 1
              and len(matches) == 1 and matches[0]["count"] == 1
              and all(Path(f["path"]).name == "history" for f in matches))
        check("sqlline-history values are masked", DUMMIES["sqlline_history_password"] not in result.stdout)
        check("sqlline-history pattern does not affect other targets",
              "sqlline_connect_password" not in trace_leftover.scan_bytes(
                  b"!connect jdbc:oracle:thin:@localhost:1521:mydb fixture "
                  + DUMMIES["sqlline_history_password"].encode() + b"\n", ".codex/records.jsonl"))
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist.rename(histdir / "history.broken")
        broken = run_cli(home, "--only", "sqlline-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking sqlline-history path removes the expected pairs",
              (before - after) == {("history", "sqlline_connect_password")})
        check("breaking sqlline-history path makes --only sqlline-history empty",
              broken.returncode == 0 and not after)


def test_beeline_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        histdir = home / ".beeline"
        histdir.mkdir(parents=True)
        hist = histdir / "history"
        hist.write_text(
            "!connect jdbc:hive2://localhost:10000 fixture "
            + DUMMIES["beeline_history_password"]
            + "\n"
            "show tables;\n",
            encoding="utf-8",
        )
        result = run_cli(home, "--only", "beeline-history", "--json")
        if result.returncode not in (0, 1):
            check("--only beeline-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "beeline_connect_password"]
        check("beeline-history detects the !connect password", result.returncode == 1
              and len(matches) == 1 and matches[0]["count"] == 1
              and all(Path(f["path"]).name == "history" for f in matches))
        check("beeline-history values are masked", DUMMIES["beeline_history_password"] not in result.stdout)
        check("beeline-history pattern does not affect other targets",
              "beeline_connect_password" not in trace_leftover.scan_bytes(
                  b"!connect jdbc:hive2://localhost:10000 fixture "
                  + DUMMIES["beeline_history_password"].encode() + b"\n", ".codex/records.jsonl"))
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist.rename(histdir / "history.broken")
        broken = run_cli(home, "--only", "beeline-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking beeline-history path removes the expected pairs",
              (before - after) == {("history", "beeline_connect_password")})
        check("breaking beeline-history path makes --only beeline-history empty",
              broken.returncode == 0 and not after)


def test_impala_shell() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        build_fixture_home(home)
        config = home / ".impalarc"
        config_text = config.read_text(encoding="utf-8")
        result = run_cli(home, "--only", "impala-shell", "--json")
        if result.returncode not in (0, 1):
            check("--only impala-shell accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "impala_ldap_password_cmd"]
        check("impala-shell detects the echo-embedded LDAP password",
              result.returncode == 1 and len(matches) == 1
              and matches[0]["count"] == 1
              and all(Path(f["path"]).name == ".impalarc" for f in matches))
        check("impala-shell values are masked",
              DUMMIES["impala_ldap_password"] not in result.stdout)
        control = (home / "impala-cat-control" / ".impalarc").read_bytes()
        check("impala-shell ignores external password commands",
              "impala_ldap_password_cmd" not in trace_leftover.scan_bytes(control, ".impalarc"))
        quoted = (
            "[impala]\n"
            "ldap_password_cmd=echo '"
            + DUMMIES["impala_ldap_password"]
            + "'\n"
        ).encode()
        quoted_findings = trace_leftover.scan_bytes(quoted, ".impalarc")
        check("impala-shell detects quoted echo passwords",
              "impala_ldap_password_cmd" in quoted_findings
              and DUMMIES["impala_ldap_password"] not in str(quoted_findings))
        check("impala-shell pattern does not affect other files",
              "impala_ldap_password_cmd" not in trace_leftover.scan_bytes(
                  config_text.encode(), ".codex/records.jsonl"))
        check("impala-shell pattern only matches the [impala] section",
              "impala_ldap_password_cmd" not in trace_leftover.scan_bytes(
                  ("[other]\nldap_password_cmd=echo -n "
                   + DUMMIES["impala_ldap_password"] + "\n").encode(), ".impalarc"))


def test_vsql_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        hist = home / ".vsql_history"
        hist.write_text(
            "CREATE USER fixture IDENTIFIED BY '"
            + DUMMIES["vsql_history_password"]
            + "';\n"
            "SELECT 42;\n",
            encoding="utf-8",
        )
        result = run_cli(home, "--only", "vsql-history", "--json")
        if result.returncode not in (0, 1):
            check("--only vsql-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "mysql_identified_by"]
        check("vsql-history detects the IDENTIFIED BY password", result.returncode == 1
              and len(matches) == 1 and matches[0]["count"] == 1
              and all(Path(f["path"]).name == ".vsql_history" for f in matches))
        check("vsql-history values are masked", DUMMIES["vsql_history_password"] not in result.stdout)
        check("vsql-history pattern does not affect other targets",
              "mysql_identified_by" not in trace_leftover.scan_bytes(
                  b"CREATE USER fixture IDENTIFIED BY '"
                  + DUMMIES["vsql_history_password"].encode() + b"';\n", ".codex/records.jsonl"))
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist.rename(home / ".vsql_history.broken")
        broken = run_cli(home, "--only", "vsql-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking vsql-history path removes the expected pairs",
              (before - after) == {(".vsql_history", "mysql_identified_by")})
        check("breaking vsql-history path makes --only vsql-history empty",
              broken.returncode == 0 and not after)


def test_cockroach_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        hist = home / ".cockroachsql_history"
        hist.write_text(
            "CREATE USER fixture WITH PASSWORD '"
            + DUMMIES["cockroach_history_password"]
            + "';\n"
            "SELECT 42;\n",
            encoding="utf-8",
        )
        result = run_cli(home, "--only", "cockroach-history", "--json")
        if result.returncode not in (0, 1):
            check("--only cockroach-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "cqlsh_with_password"]
        check("cockroach-history detects the WITH PASSWORD password", result.returncode == 1
              and len(matches) == 1 and matches[0]["count"] == 1
              and all(Path(f["path"]).name == ".cockroachsql_history" for f in matches))
        check("cockroach-history values are masked", DUMMIES["cockroach_history_password"] not in result.stdout)
        check("cockroach-history pattern does not affect other targets",
              "cqlsh_with_password" not in trace_leftover.scan_bytes(
                  b"CREATE USER fixture WITH PASSWORD '"
                  + DUMMIES["cockroach_history_password"].encode() + b"';\n", ".codex/records.jsonl"))
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist.rename(home / ".cockroachsql_history.broken")
        broken = run_cli(home, "--only", "cockroach-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking cockroach-history path removes the expected pairs",
              (before - after) == {(".cockroachsql_history", "cqlsh_with_password"),
                                   (".cockroachsql_history", "fetchmail_password")})
        check("breaking cockroach-history path makes --only cockroach-history empty",
              broken.returncode == 0 and not after)


def test_trino_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        hist = home / ".trino_history"
        hist.write_text(
            "CREATE CATALOG fixture USING postgresql WITH "
            "(\"connection-url\" = 'jdbc:postgresql://db.example.invalid:5432/app', "
            "\"connection-password\" = '"
            + DUMMIES["trino_history_password"]
            + "');\n"
            "SELECT 42;\n",
            encoding="utf-8",
        )
        result = run_cli(home, "--only", "trino-history", "--json")
        if result.returncode not in (0, 1):
            check("--only trino-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("trino-history detects the connection-password value", result.returncode == 1
              and len(matches) == 1 and matches[0]["count"] == 1
              and all(Path(f["path"]).name == ".trino_history" for f in matches))
        check("trino-history values are masked", DUMMIES["trino_history_password"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist.rename(home / ".trino_history.broken")
        broken = run_cli(home, "--only", "trino-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking trino-history path removes the expected pairs",
              (before - after) == {(".trino_history", "generic_assignment")})
        check("breaking trino-history path makes --only trino-history empty",
              broken.returncode == 0 and not after)


def test_presto_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        hist = home / ".presto_history"
        hist.write_text(
            "CREATE CATALOG fixture USING postgresql WITH "
            "(\"connection-url\" = 'jdbc:postgresql://db.example.invalid:5432/app', "
            "\"connection-password\" = '"
            + DUMMIES["presto_history_password"]
            + "');\n"
            "SELECT 42;\n",
            encoding="utf-8",
        )
        result = run_cli(home, "--only", "presto-history", "--json")
        if result.returncode not in (0, 1):
            check("--only presto-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("presto-history detects the connection-password value", result.returncode == 1
              and len(matches) == 1 and matches[0]["count"] == 1
              and all(Path(f["path"]).name == ".presto_history" for f in matches))
        check("presto-history values are masked", DUMMIES["presto_history_password"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist.rename(home / ".presto_history.broken")
        broken = run_cli(home, "--only", "presto-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking presto-history path removes the expected pairs",
              (before - after) == {(".presto_history", "generic_assignment")})
        check("breaking presto-history path makes --only presto-history empty",
              broken.returncode == 0 and not after)


def test_kotlin_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        lines = (
            "val dbPassword = \""
            + DUMMIES["kotlin_history_password"]
            + "\"\n"
            "val url = \"jdbc:postgresql://appuser:"
            + DUMMIES["kotlin_history_jdbc_password"]
            + "@db.example.com:5432/app\"\n"
            "val x = 5\n"
        )
        hist = home / ".kotlin_history"
        hist.write_text(lines, encoding="utf-8")
        result = run_cli(home, "--only", "kotlin-history", "--json")
        if result.returncode not in (0, 1):
            check("--only kotlin-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        ga = [f for f in findings if f["pattern"] == "generic_assignment" and Path(f["path"]).name == ".kotlin_history"]
        du = [f for f in findings if f["pattern"] == "database_connection_url" and Path(f["path"]).name == ".kotlin_history"]
        check("kotlin-history detects the password assignment and the JDBC URL",
              result.returncode == 1 and len(ga) == 1 and len(du) == 1)
        check("kotlin-history values are masked",
              DUMMIES["kotlin_history_password"] not in result.stdout
              and DUMMIES["kotlin_history_jdbc_password"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist.rename(home / ".kotlin_history.broken")
        broken = run_cli(home, "--only", "kotlin-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"]) for f in json.loads(broken.stdout)["findings"]}
        check("breaking kotlin-history path removes the expected pairs",
              (before - after) == {(".kotlin_history", "generic_assignment"), (".kotlin_history", "database_connection_url")})
        check("breaking kotlin-history path makes --only kotlin-history empty",
              broken.returncode == 0 and not after)


def test_scala_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        names = (".scala_history", ".dotty_history", ".scala_history_jline3")
        for name in names:
            (home / name).write_text(
                "val dbPassword = \"" + DUMMIES["scala_history_password"] + "\"\n"
                "val greeting = \"hello\"\n",
                encoding="utf-8",
            )
        result = run_cli(home, "--only", "scala-history", "--json")
        if result.returncode not in (0, 1):
            check("--only scala-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("scala-history detects the password value in all history files",
              result.returncode == 1 and len(matches) == 3
              and all(m["count"] == 1 for m in matches)
              and {Path(f["path"]).name for f in matches} == set(names))
        check("scala-history values are masked", DUMMIES["scala_history_password"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        for name in names:
            (home / name).rename(home / (name + ".broken"))
        broken = run_cli(home, "--only", "scala-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking scala-history paths removes the expected pairs",
              (before - after) == {(".scala_history", "generic_assignment"),
                                   (".dotty_history", "generic_assignment"),
                                   (".scala_history_jline3", "generic_assignment")})
        check("breaking scala-history paths makes --only scala-history empty",
              broken.returncode == 0 and not after)


def test_clj_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        (home / ".clj_history").write_text(
            "(def db-password \"" + DUMMIES["clj_history_password"] + "\")\n"
            "(def greeting \"hello\")\n",
            encoding="utf-8",
        )
        result = run_cli(home, "--only", "clj-history", "--json")
        if result.returncode not in (0, 1):
            check("--only clj-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "fetchmail_password"]
        check("clj-history detects the password value in the history file",
              result.returncode == 1 and len(matches) == 1
              and matches[0]["count"] == 1
              and Path(matches[0]["path"]).name == ".clj_history")
        check("clj-history values are masked", DUMMIES["clj_history_password"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        (home / ".clj_history").rename(home / ".clj_history.broken")
        broken = run_cli(home, "--only", "clj-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking clj-history path removes the expected pair",
              (before - after) == {(".clj_history", "fetchmail_password")})
        check("breaking clj-history path makes --only clj-history empty",
              broken.returncode == 0 and not after)


def test_utop_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        (home / ".utop-history").write_text(
            "let db_password = \"" + DUMMIES["utop_history_password"] + "\";;\n"
            "let greeting = \"hello\";;\n",
            encoding="utf-8",
        )
        utop_state = home / ".local" / "state" / "utop"
        utop_state.mkdir(parents=True)
        (utop_state / "utop-history").write_text(
            "let db_password = \"" + DUMMIES["utop_history_password"] + "\";;\n"
            "let greeting = \"hello\";;\n",
            encoding="utf-8",
        )
        result = run_cli(home, "--only", "utop-history", "--json")
        if result.returncode not in (0, 1):
            check("--only utop-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("utop-history detects the password value in both history files",
              result.returncode == 1 and len(matches) == 2
              and all(m["count"] == 1 for m in matches)
              and {Path(m["path"]).name for m in matches} == {".utop-history", "utop-history"})
        check("utop-history values are masked", DUMMIES["utop_history_password"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        (home / ".utop-history").rename(home / ".utop-history.broken")
        (utop_state / "utop-history").rename(utop_state / "utop-history.broken")
        broken = run_cli(home, "--only", "utop-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking utop-history paths removes the expected pairs",
              (before - after) == {(".utop-history", "generic_assignment"),
                                   ("utop-history", "generic_assignment")})
        check("breaking utop-history paths makes --only utop-history empty",
              broken.returncode == 0 and not after)


def test_guile_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        (home / ".guile_history").write_text(
            "(define db-password \"" + DUMMIES["guile_history_password"] + "\")\n"
            "(define greeting \"hello\")\n",
            encoding="utf-8",
        )
        result = run_cli(home, "--only", "guile-history", "--json")
        if result.returncode not in (0, 1):
            check("--only guile-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "fetchmail_password"]
        check("guile-history detects the password value in the history file",
              result.returncode == 1 and len(matches) == 1
              and matches[0]["count"] == 1
              and Path(matches[0]["path"]).name == ".guile_history")
        check("guile-history values are masked", DUMMIES["guile_history_password"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        (home / ".guile_history").rename(home / ".guile_history.broken")
        broken = run_cli(home, "--only", "guile-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking guile-history path removes the expected pair",
              (before - after) == {(".guile_history", "fetchmail_password")})
        check("breaking guile-history path makes --only guile-history empty",
              broken.returncode == 0 and not after)


def test_pgcli_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        histdir = home / ".config" / "pgcli"
        histdir.mkdir(parents=True)
        hist = histdir / "history"
        hist.write_text(
            "ALTER USER app WITH PASSWORD '" + DUMMIES["pgcli_history_password"] + "';\n"
            "SELECT 1;\n",
            encoding="utf-8",
        )
        result = run_cli(home, "--only", "pgcli-history", "--json")
        if result.returncode not in (0, 1):
            check("--only pgcli-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "fetchmail_password"]
        check("pgcli-history detects the password value in the history file",
              result.returncode == 1 and len(matches) == 1
              and matches[0]["count"] == 1
              and Path(matches[0]["path"]).name == "history"
              and Path(matches[0]["path"]).parent.name == "pgcli")
        check("pgcli-history values are masked", DUMMIES["pgcli_history_password"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist.rename(histdir / "history.broken")
        broken = run_cli(home, "--only", "pgcli-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking pgcli-history path removes the expected pair",
              (before - after) == {("history", "fetchmail_password")})
        check("breaking pgcli-history path makes --only pgcli-history empty",
              broken.returncode == 0 and not after)


def test_usql_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        hist = home / ".usql_history"
        hist.write_text(
            "\\c postgres://fixture:" + DUMMIES["usql_history_password"] + "@db.example.invalid:5432/fixturedb\n"
            "ALTER USER fixture WITH PASSWORD '" + DUMMIES["usql_history_password"] + "';\n"
            "SELECT 1;\n",
            encoding="utf-8",
        )
        result = run_cli(home, "--only", "usql-history", "--json")
        if result.returncode not in (0, 1):
            check("--only usql-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        url_matches = [f for f in findings if f["pattern"] == "database_connection_url"]
        pw_matches = [f for f in findings if f["pattern"] == "fetchmail_password"]
        check("usql-history detects the DSN password in the connect line",
              result.returncode == 1 and len(url_matches) == 1
              and url_matches[0]["count"] == 1
              and Path(url_matches[0]["path"]).name == ".usql_history")
        check("usql-history detects the ALTER USER password in the history file",
              len(pw_matches) == 1 and pw_matches[0]["count"] == 1
              and Path(pw_matches[0]["path"]).name == ".usql_history")
        check("usql-history values are masked", DUMMIES["usql_history_password"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist.rename(home / ".usql_history.broken")
        broken = run_cli(home, "--only", "usql-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking usql-history path removes the expected pairs",
              (before - after) == {(".usql_history", "database_connection_url"),
                                   (".usql_history", "fetchmail_password")})
        check("breaking usql-history path makes --only usql-history empty",
              broken.returncode == 0 and not after)


def test_mycli_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        hist = home / ".mycli-history"
        hist.write_text(
            "CREATE USER fixture IDENTIFIED BY '" + DUMMIES["mycli_history_password"] + "';\n"
            "SELECT 1;\n",
            encoding="utf-8",
        )
        result = run_cli(home, "--only", "mycli-history", "--json")
        if result.returncode not in (0, 1):
            check("--only mycli-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "mysql_identified_by"]
        check("mycli-history detects the IDENTIFIED BY password in the history file",
              result.returncode == 1 and len(matches) == 1
              and matches[0]["count"] == 1
              and Path(matches[0]["path"]).name == ".mycli-history")
        check("mycli-history values are masked", DUMMIES["mycli_history_password"] not in result.stdout)
        check("mycli-history pattern does not affect other targets",
              "mysql_identified_by" not in trace_leftover.scan_bytes(
                  b"CREATE USER fixture IDENTIFIED BY '"
                  + DUMMIES["mycli_history_password"].encode() + b"';\n", ".codex/records.jsonl"))
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist.rename(home / ".mycli-history.broken")
        broken = run_cli(home, "--only", "mycli-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking mycli-history path removes the expected pair",
              (before - after) == {(".mycli-history", "mysql_identified_by")})
        check("breaking mycli-history path makes --only mycli-history empty",
              broken.returncode == 0 and not after)


def test_mssqlcli_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        histdir = home / ".config" / "mssqlcli"
        histdir.mkdir(parents=True)
        hist = histdir / "history"
        hist.write_text(
            "ALTER LOGIN app WITH PASSWORD = '" + DUMMIES["mssqlcli_history_password"] + "';\n"
            "SELECT 1;\n",
            encoding="utf-8",
        )
        result = run_cli(home, "--only", "mssqlcli-history", "--json")
        if result.returncode not in (0, 1):
            check("--only mssqlcli-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("mssqlcli-history detects the password value in the history file",
              result.returncode == 1 and len(matches) == 1
              and matches[0]["count"] == 1
              and Path(matches[0]["path"]).name == "history"
              and Path(matches[0]["path"]).parent.name == "mssqlcli")
        check("mssqlcli-history values are masked", DUMMIES["mssqlcli_history_password"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist.rename(histdir / "history.broken")
        broken = run_cli(home, "--only", "mssqlcli-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking mssqlcli-history path removes the expected pair",
              (before - after) == {("history", "generic_assignment")})
        check("breaking mssqlcli-history path makes --only mssqlcli-history empty",
              broken.returncode == 0 and not after)


def test_hive_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        hist = home / ".hivehistory"
        hist.write_text(
            "set hive.jdbc.password=" + DUMMIES["hive_history_password"] + ";\n"
            "SELECT 1;\n",
            encoding="utf-8",
        )
        result = run_cli(home, "--only", "hive-history", "--json")
        if result.returncode not in (0, 1):
            check("--only hive-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("hive-history detects the password value in the history file",
              result.returncode == 1 and len(matches) == 1
              and matches[0]["count"] == 1
              and Path(matches[0]["path"]).name == ".hivehistory")
        check("hive-history values are masked", DUMMIES["hive_history_password"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist.rename(home / ".hivehistory.broken")
        broken = run_cli(home, "--only", "hive-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking hive-history path removes the expected pair",
              (before - after) == {(".hivehistory", "generic_assignment")})
        check("breaking hive-history path makes --only hive-history empty",
              broken.returncode == 0 and not after)


def test_iotdb_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        hist = home / ".iotdb_history-123456789-6667-987654321"
        hist.write_text(
            "CREATE PIPE p1 WITH SINK ('node-urls' = '127.0.0.1:6667', 'password' = '" + DUMMIES["iotdb_history_password"] + "');\n"
            "SHOW TIMESERIES root.**;\n",
            encoding="utf-8",
        )
        result = run_cli(home, "--only", "iotdb-history", "--json")
        if result.returncode not in (0, 1):
            check("--only iotdb-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("iotdb-history detects the password value in the history file",
              result.returncode == 1 and len(matches) == 1
              and matches[0]["count"] == 1
              and Path(matches[0]["path"]).name == ".iotdb_history-123456789-6667-987654321")
        check("iotdb-history values are masked", DUMMIES["iotdb_history_password"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist.rename(home / "iotdb_history_moved")
        broken = run_cli(home, "--only", "iotdb-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking iotdb-history path removes the expected pair",
              (before - after) == {(".iotdb_history-123456789-6667-987654321", "generic_assignment")})
        check("breaking iotdb-history path makes --only iotdb-history empty",
              broken.returncode == 0 and not after)


def test_mclient_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        hist = home / ".mapiclient_history_sql"
        hist.write_text(
            "CREATE USER app WITH PASSWORD '" + DUMMIES["mclient_history_password"] + "';\n"
            "SELECT 1;\n",
            encoding="utf-8",
        )
        result = run_cli(home, "--only", "mclient-history", "--json")
        if result.returncode not in (0, 1):
            check("--only mclient-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "fetchmail_password"]
        check("mclient-history detects the password value in the history file",
              result.returncode == 1 and len(matches) == 1
              and matches[0]["count"] == 1
              and Path(matches[0]["path"]).name == ".mapiclient_history_sql")
        check("mclient-history values are masked", DUMMIES["mclient_history_password"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist.rename(home / "mapiclient_history_moved")
        broken = run_cli(home, "--only", "mclient-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking mclient-history path removes the expected pair",
              (before - after) == {(".mapiclient_history_sql", "fetchmail_password")})
        check("breaking mclient-history path makes --only mclient-history empty",
              broken.returncode == 0 and not after)


def test_mysqlsh_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        histdir = home / ".mysqlsh"
        histdir.mkdir()
        hist = histdir / "history.sql"
        hist.write_text(
            "CREATE USER fixture IDENTIFIED BY '"
            + DUMMIES["mysqlsh_history_password"]
            + "';\n"
            "SELECT 42;\n",
            encoding="utf-8",
        )
        result = run_cli(home, "--only", "mysqlsh-history", "--json")
        if result.returncode not in (0, 1):
            check("--only mysqlsh-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "mysql_identified_by"]
        check("mysqlsh-history detects the IDENTIFIED BY password", result.returncode == 1
              and len(matches) == 1 and matches[0]["count"] == 1
              and all(Path(f["path"]).name == "history.sql" for f in matches))
        check("mysqlsh-history values are masked", DUMMIES["mysqlsh_history_password"] not in result.stdout)
        check("mysqlsh-history pattern does not affect other targets",
              "mysql_identified_by" not in trace_leftover.scan_bytes(
                  b"CREATE USER fixture IDENTIFIED BY '"
                  + DUMMIES["mysqlsh_history_password"].encode() + b"';\n", ".codex/records.jsonl"))
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist.rename(histdir / "history.sql.broken")
        broken = run_cli(home, "--only", "mysqlsh-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking mysqlsh-history path removes the expected pairs",
              (before - after) == {("history.sql", "mysql_identified_by")})
        check("breaking mysqlsh-history path makes --only mysqlsh-history empty",
              broken.returncode == 0 and not after)


def test_snowsql_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        histdir = home / ".snowsql"
        histdir.mkdir()
        hist = histdir / "history"
        hist.write_text(
            "CREATE USER fixture PASSWORD = '"
            + DUMMIES["snowsql_history_password"]
            + "';\n"
            "SELECT 42;\n",
            encoding="utf-8",
        )
        result = run_cli(home, "--only", "snowsql-history", "--json")
        if result.returncode not in (0, 1):
            check("--only snowsql-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "snowsql_user_password"]
        check("snowsql-history detects the CREATE USER password", result.returncode == 1
              and len(matches) == 1 and matches[0]["count"] == 1
              and all(Path(f["path"]).name == "history" for f in matches))
        check("snowsql-history values are masked", DUMMIES["snowsql_history_password"] not in result.stdout)
        check("snowsql-history pattern does not affect other targets",
              "snowsql_user_password" not in trace_leftover.scan_bytes(
                  b"CREATE USER fixture PASSWORD = '"
                  + DUMMIES["snowsql_history_password"].encode() + b"';\n", ".codex/records.jsonl"))
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist.rename(histdir / "history.broken")
        broken = run_cli(home, "--only", "snowsql-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking snowsql-history path removes the expected pairs",
              (before - after) == {("history", "snowsql_user_password"), ("history", "generic_assignment")})
        check("breaking snowsql-history path makes --only snowsql-history empty",
              broken.returncode == 0 and not after)


def test_influx_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        hist = home / ".influx_history"
        hist.write_text(
            "CREATE USER fixture WITH PASSWORD '"
            + DUMMIES["influx_history_password"]
            + "' WITH ALL PRIVILEGES\n"
            "SELECT 42;\n",
            encoding="utf-8",
        )
        result = run_cli(home, "--only", "influx-history", "--json")
        if result.returncode not in (0, 1):
            check("--only influx-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "cqlsh_with_password"]
        check("influx-history detects the WITH PASSWORD password", result.returncode == 1
              and len(matches) == 1 and matches[0]["count"] == 1
              and all(Path(f["path"]).name == ".influx_history" for f in matches))
        check("influx-history values are masked", DUMMIES["influx_history_password"] not in result.stdout)
        check("influx-history pattern does not affect other targets",
              "cqlsh_with_password" not in trace_leftover.scan_bytes(
                  b"CREATE USER fixture WITH PASSWORD '"
                  + DUMMIES["influx_history_password"].encode() + b"' WITH ALL PRIVILEGES\n", ".codex/records.jsonl"))
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist.rename(home / ".influx_history.broken")
        broken = run_cli(home, "--only", "influx-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking influx-history path removes the expected pairs",
              (before - after) == {(".influx_history", "cqlsh_with_password"),
                                   (".influx_history", "fetchmail_password")})
        check("breaking influx-history path makes --only influx-history empty",
              broken.returncode == 0 and not after)


def test_spotifyd() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        cfgdir = home / ".config" / "spotifyd"
        cfgdir.mkdir(parents=True)
        cfg = cfgdir / "spotifyd.conf"
        cfg.write_text(
            "[global]\n"
            'username = "fixtureuser"\n'
            'password = "' + DUMMIES["spotifyd_password"] + '"\n'
            'password_cmd = "echo not-a-literal-password"\n'
            'backend = "alsa"\n',
            encoding="utf-8",
        )
        result = run_cli(home, "--only", "spotifyd", "--json")
        if result.returncode not in (0, 1):
            check("--only spotifyd accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "spotifyd_password"]
        check("spotifyd detects the password value", result.returncode == 1
              and len(matches) == 1 and matches[0]["count"] == 1
              and all(Path(f["path"]).name == "spotifyd.conf" for f in matches))
        check("spotifyd values are masked", DUMMIES["spotifyd_password"] not in result.stdout)
        check("spotifyd pattern does not affect other targets",
              "spotifyd_password" not in trace_leftover.scan_bytes(
                  b'password = "' + DUMMIES["spotifyd_password"].encode() + b'"\n', ".codex/records.jsonl"))
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        cfg.rename(cfgdir / "spotifyd.conf.broken")
        broken = run_cli(home, "--only", "spotifyd", "--json")
        after = {(Path(f["path"]).name, f["pattern"])
                 for f in json.loads(broken.stdout)["findings"]}
        check("breaking spotifyd path removes the expected pairs",
              (before - after) == {("spotifyd.conf", "spotifyd_password"),
                                   ("spotifyd.conf", "generic_assignment")})
        check("breaking spotifyd path makes --only spotifyd empty",
              broken.returncode == 0 and not after)

def test_legendary() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        candidate = home / ".config" / "legendary" / "user.json"
        candidate.parent.mkdir(parents=True)
        access = DUMMIES["legendary_access_token"]
        refresh = DUMMIES["legendary_refresh_token"]
        candidate.write_text(json.dumps({
            "access_token": access, "refresh_token": refresh,
            "not_access_token": "unrelated",
        }, indent=2), encoding="utf-8")
        before = candidate.read_bytes()

        def probes() -> dict[str, bool]:
            default = run_cli(home, "--json")
            selected = run_cli(home, "--only", "legendary", "--json")
            findings = json.loads(default.stdout)["findings"]
            selected_findings = json.loads(selected.stdout).get("findings", []) if selected.stdout else []
            return {
                "default": any(f["pattern"] == "legendary_token" for f in findings),
                "selector": any(f["pattern"] == "legendary_token" for f in selected_findings),
            }

        check("legendary found by default and selector", all(probes().values()))
        selected = run_cli(home, "--only", "legendary", "--json")
        if selected.stdout:
            findings = json.loads(selected.stdout)["findings"]
            tokens = [f for f in findings if f["pattern"] == "legendary_token"]
        else:
            findings, tokens = [], []
        check("legendary reports both masked tokens from only its user file",
              selected.returncode == 1 and len(tokens) == 1 and tokens[0]["count"] == 2
              and set(tokens[0]["samples"]) == {trace_leftover.mask(access.encode()),
                                               trace_leftover.mask(refresh.encode())}
              and all(Path(f["path"]) == candidate for f in findings)
              and access not in selected.stdout and refresh not in selected.stdout)
        human = run_cli(home, "--only", "legendary")
        check("legendary human output is masked and scan is read-only",
              access not in human.stdout and refresh not in human.stdout
              and candidate.read_bytes() == before)

        path = ".config/legendary/user.json"
        invalid = (b'{"not_access_token": "value", "access_token": null, '
                   b'"refresh_token": "", "access_token_hint": "value"}')
        compact = json.dumps({"access_token": access, "refresh_token": refresh}).encode()
        check("legendary pattern rejects unrelated fields and empty values",
              "legendary_token" not in trace_leftover.scan_bytes(invalid, path))
        check("legendary pattern supports compact JSON without affecting other targets",
              trace_leftover.scan_bytes(compact, path).get("legendary_token", {}).get("count") == 2
              and "legendary_token" not in trace_leftover.scan_bytes(compact, ".codex/user.json"))

        candidate.rename(candidate.with_name("user.json.disabled"))
        failed = {name for name, passed in probes().items() if not passed}
        check("breaking legendary candidate path fails exactly both discovery checks",
              failed == {"default", "selector"}, f"failed={failed}")


def test_bitcoin() -> None:
    regex = next(regex for name, regex, _ in trace_leftover.PATTERNS
                 if name == "bitcoin_rpcpassword")
    data = (
        b"#rpcpassword=ignored\n"
        b"rpcauth=user:salt$hash\n"
        b"other_rpcpassword=ignored\n"
        b"rpcpassword= \t\n"
        b"  rpcpassword = first=secret  \r\n"
        b"rpcpassword=x\n"
        b"rpcpassword=last-secret"
    )
    check("bitcoin pattern captures only nonempty RPC password values",
          [m.group(1) for m in regex.finditer(data)] == [b"first=secret", b"x", b"last-secret"])

    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        config = home / ".bitcoin" / "bitcoin.conf"
        config.parent.mkdir()
        secret = DUMMIES["bitcoin_rpcpassword"]
        config.write_text("rpcpassword=" + secret + "\n", encoding="utf-8")
        for options in (("--json",), ("--json", "--only", "bitcoin")):
            proc = run_cli(home, *options)
            findings = json.loads(proc.stdout)["findings"]
            bitcoin_findings = [f for f in findings if f["pattern"] == "bitcoin_rpcpassword"]
            check("bitcoin scan finds and masks the RPC password " + str(options),
                  proc.returncode == 1 and len(bitcoin_findings) == 1
                  and all(Path(f["path"]).parts[-2:] == (".bitcoin", "bitcoin.conf")
                          for f in findings)
                  and bitcoin_findings[0]["samples"] == [trace_leftover.mask(secret.encode())]
                  and secret not in proc.stdout)
        config.rename(config.with_name("bitcoin.conf.bak"))
        for options in (("--json",), ("--json", "--only", "bitcoin")):
            proc = run_cli(home, *options)
            check("bitcoin scan ignores a mutated candidate path " + str(options),
                  proc.returncode == 0 and json.loads(proc.stdout)["findings"] == [])


def test_zcash() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        secret = "zcash" + "-rpcpassword-fixture"
        config = home / ".zcash" / "zcash.conf"
        config.parent.mkdir(parents=True, exist_ok=True)
        config.write_text(
            "rpcuser=example\nrpcpassword=" + secret + "\n"
            "rpcauth=example:salt$hash\n",
            encoding="utf-8")
        for options in (("--json",), ("--json", "--only", "zcash")):
            proc = run_cli(home, *options)
            findings = json.loads(proc.stdout)["findings"]
            hits = [f for f in findings if f["pattern"] == "bitcoin_rpcpassword"]
            check("zcash scan finds and masks the RPC password " + str(options),
                  proc.returncode == 1 and len(hits) == 1
                  and hits[0]["samples"] == [trace_leftover.mask(secret.encode())]
                  and secret not in proc.stdout)
        config.rename(config.with_name("zcash.conf.bak"))
        proc = run_cli(home, "--json", "--only", "zcash")
        check("zcash scan ignores a mutated candidate path",
              proc.returncode == 0 and json.loads(proc.stdout)["findings"] == [])


def test_ravencoin() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        secret = "ravencoin" + "-rpcpassword-fixture"
        config = home / ".raven" / "raven.conf"
        config.parent.mkdir(parents=True, exist_ok=True)
        config.write_text(
            "rpcuser=example\nrpcpassword=" + secret + "\n"
            "rpcauth=example:salt$hash\n",
            encoding="utf-8")
        for options in (("--json",), ("--json", "--only", "ravencoin")):
            proc = run_cli(home, *options)
            findings = json.loads(proc.stdout)["findings"]
            hits = [f for f in findings if f["pattern"] == "bitcoin_rpcpassword"]
            check("ravencoin scan finds and masks the RPC password " + str(options),
                  proc.returncode == 1 and len(hits) == 1
                  and hits[0]["samples"] == [trace_leftover.mask(secret.encode())]
                  and secret not in proc.stdout)
        config.rename(config.with_name("raven.conf.bak"))
        proc = run_cli(home, "--json", "--only", "ravencoin")
        check("ravencoin scan ignores a mutated candidate path",
              proc.returncode == 0 and json.loads(proc.stdout)["findings"] == [])


def test_digibyte() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        secret = "digibyte" + "-rpcpassword-fixture"
        config = home / ".digibyte" / "digibyte.conf"
        config.parent.mkdir(parents=True, exist_ok=True)
        config.write_text(
            "rpcuser=example\nrpcpassword=" + secret + "\n"
            "rpcauth=example:salt$hash\n",
            encoding="utf-8")
        for options in (("--json",), ("--json", "--only", "digibyte")):
            proc = run_cli(home, *options)
            findings = json.loads(proc.stdout)["findings"]
            hits = [f for f in findings if f["pattern"] == "bitcoin_rpcpassword"]
            check("digibyte scan finds and masks the RPC password " + str(options),
                  proc.returncode == 1 and len(hits) == 1
                  and hits[0]["samples"] == [trace_leftover.mask(secret.encode())]
                  and secret not in proc.stdout)
        config.rename(config.with_name("digibyte.conf.bak"))
        proc = run_cli(home, "--json", "--only", "digibyte")
        check("digibyte scan ignores a mutated candidate path",
              proc.returncode == 0 and json.loads(proc.stdout)["findings"] == [])


def test_feathercoin() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        secret = "feathercoin" + "-rpcpassword-fixture"
        config = home / ".feathercoin" / "feathercoin.conf"
        config.parent.mkdir(parents=True, exist_ok=True)
        config.write_text(
            "rpcuser=example\nrpcpassword=" + secret + "\n"
            "rpcauth=example:salt$hash\n",
            encoding="utf-8")
        for options in (("--json",), ("--json", "--only", "feathercoin")):
            proc = run_cli(home, *options)
            findings = json.loads(proc.stdout)["findings"]
            hits = [f for f in findings if f["pattern"] == "bitcoin_rpcpassword"]
            check("feathercoin scan finds and masks the RPC password " + str(options),
                  proc.returncode == 1 and len(hits) == 1
                  and hits[0]["samples"] == [trace_leftover.mask(secret.encode())]
                  and secret not in proc.stdout)
        config.rename(config.with_name("feathercoin.conf.bak"))
        proc = run_cli(home, "--json", "--only", "feathercoin")
        check("feathercoin scan ignores a mutated candidate path",
              proc.returncode == 0 and json.loads(proc.stdout)["findings"] == [])


def test_vertcoin() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        secret = "vertcoin" + "-rpcpassword-fixture"
        config = home / ".vertcoin" / "vertcoin.conf"
        config.parent.mkdir(parents=True, exist_ok=True)
        config.write_text(
            "rpcuser=example\nrpcpassword=" + secret + "\n"
            "rpcauth=example:salt$hash\n",
            encoding="utf-8")
        for options in (("--json",), ("--json", "--only", "vertcoin")):
            proc = run_cli(home, *options)
            findings = json.loads(proc.stdout)["findings"]
            hits = [f for f in findings if f["pattern"] == "bitcoin_rpcpassword"]
            check("vertcoin scan finds and masks the RPC password " + str(options),
                  proc.returncode == 1 and len(hits) == 1
                  and hits[0]["samples"] == [trace_leftover.mask(secret.encode())]
                  and secret not in proc.stdout)
        config.rename(config.with_name("vertcoin.conf.bak"))
        proc = run_cli(home, "--json", "--only", "vertcoin")
        check("vertcoin scan ignores a mutated candidate path",
              proc.returncode == 0 and json.loads(proc.stdout)["findings"] == [])


def test_peercoin() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        secret = "peercoin" + "-rpcpassword-fixture"
        config = home / ".peercoin" / "peercoin.conf"
        config.parent.mkdir(parents=True, exist_ok=True)
        config.write_text(
            "rpcuser=example\nrpcpassword=" + secret + "\n"
            "rpcauth=example:salt$hash\n",
            encoding="utf-8")
        for options in (("--json",), ("--json", "--only", "peercoin")):
            proc = run_cli(home, *options)
            findings = json.loads(proc.stdout)["findings"]
            hits = [f for f in findings if f["pattern"] == "bitcoin_rpcpassword"]
            check("peercoin scan finds and masks the RPC password " + str(options),
                  proc.returncode == 1 and len(hits) == 1
                  and hits[0]["samples"] == [trace_leftover.mask(secret.encode())]
                  and secret not in proc.stdout)
        config.rename(config.with_name("peercoin.conf.bak"))
        proc = run_cli(home, "--json", "--only", "peercoin")
        check("peercoin scan ignores a mutated candidate path",
              proc.returncode == 0 and json.loads(proc.stdout)["findings"] == [])


def test_dash() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        secret = "dash" + "-rpcpassword-fixture"
        config = home / ".dashcore" / "dash.conf"
        config.parent.mkdir(parents=True, exist_ok=True)
        config.write_text(
            "rpcuser=example\nrpcpassword=" + secret + "\n"
            "rpcauth=example:salt$hash\n",
            encoding="utf-8")
        for options in (("--json",), ("--json", "--only", "dash")):
            proc = run_cli(home, *options)
            findings = json.loads(proc.stdout)["findings"]
            hits = [f for f in findings if f["pattern"] == "bitcoin_rpcpassword"]
            check("dash scan finds and masks the RPC password " + str(options),
                  proc.returncode == 1 and len(hits) == 1
                  and hits[0]["samples"] == [trace_leftover.mask(secret.encode())]
                  and secret not in proc.stdout)
        config.rename(config.with_name("dash.conf.bak"))
        proc = run_cli(home, "--json", "--only", "dash")
        check("dash scan ignores a mutated candidate path",
              proc.returncode == 0 and json.loads(proc.stdout)["findings"] == [])


def test_namecoin() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        secret = "namecoin" + "-rpcpassword-fixture"
        config = home / ".namecoin" / "namecoin.conf"
        config.parent.mkdir(parents=True, exist_ok=True)
        config.write_text(
            "rpcuser=example\nrpcpassword=" + secret + "\n"
            "rpcauth=example:salt$hash\n",
            encoding="utf-8")
        for options in (("--json",), ("--json", "--only", "namecoin")):
            proc = run_cli(home, *options)
            findings = json.loads(proc.stdout)["findings"]
            hits = [f for f in findings if f["pattern"] == "bitcoin_rpcpassword"]
            check("namecoin scan finds and masks the RPC password " + str(options),
                  proc.returncode == 1 and len(hits) == 1
                  and hits[0]["samples"] == [trace_leftover.mask(secret.encode())]
                  and secret not in proc.stdout)
        config.rename(config.with_name("namecoin.conf.bak"))
        proc = run_cli(home, "--json", "--only", "namecoin")
        check("namecoin scan ignores a mutated candidate path",
              proc.returncode == 0 and json.loads(proc.stdout)["findings"] == [])


def test_litecoin_dogecoin() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        secret = DUMMIES["bitcoin_rpcpassword"]
        for coin, dirname, confname in (
            ("litecoin", ".litecoin", "litecoin.conf"),
            ("dogecoin", ".dogecoin", "dogecoin.conf"),
        ):
            config = home / dirname / confname
            config.parent.mkdir(parents=True, exist_ok=True)
            config.write_text(
                "rpcuser=example\nrpcpassword=" + secret + "\n"
                "rpcauth=example:salt$hash\n",
                encoding="utf-8")
            for options in (("--json",), ("--json", "--only", coin)):
                proc = run_cli(home, *options)
                findings = json.loads(proc.stdout)["findings"]
                hits = [f for f in findings if f["pattern"] == "bitcoin_rpcpassword"]
                check(coin + " scan finds and masks the RPC password " + str(options),
                      proc.returncode == 1 and len(hits) == 1
                      and all(Path(f["path"]).parts[-2:] == (dirname, confname)
                              for f in findings)
                      and hits[0]["samples"] == [trace_leftover.mask(secret.encode())]
                      and secret not in proc.stdout)
            config.rename(config.with_name(confname + ".bak"))
            proc = run_cli(home, "--json", "--only", coin)
            check(coin + " scan ignores a mutated candidate path",
                  proc.returncode == 0 and json.loads(proc.stdout)["findings"] == [])


def test_borgmatic() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp) / "home"
        paths = {home / ".config" / dirname / "config.yaml"
                 for dirname in ("borgmatic", "borgmatic.d")}
        secret = DUMMIES["borgmatic_passphrase"]
        for path in paths:
            path.parent.mkdir(parents=True)
            path.write_text(f"storage:\n  encryption_passphrase: {secret}\n", encoding="utf-8")
        unrelated = home / ".config" / "borgmatic" / "other.yaml"
        unrelated.write_text(f"encryption_passphrase: {secret}\n", encoding="utf-8")

        def found_paths(*args: str) -> set[Path]:
            proc = run_cli(home, "--json", *args)
            return {home / f["path"] for f in json.loads(proc.stdout)["findings"]
                    if f["pattern"] == "borgmatic_passphrase"}

        check("borgmatic default scan finds both config paths", found_paths() == paths)
        check("--only borgmatic finds both config paths", found_paths("--only", "borgmatic") == paths)
        selected = run_cli(home, "--json", "--only", "borgmatic")
        selected_findings = json.loads(selected.stdout)["findings"]
        check("--only borgmatic scans no unrelated files",
              selected.returncode == 1
              and {home / f["path"] for f in selected_findings} == paths
              and secret not in selected.stdout)
        for path in paths:
            renamed = path.with_suffix(".missing")
            path.rename(renamed)
            check(f"borgmatic path mutation removes only {path.parent.name}",
                  found_paths() == paths - {path}
                  and found_paths("--only", "borgmatic") == paths - {path})
            renamed.rename(path)

        for index, value in enumerate((secret, f"'{secret}'", f'"{secret}"', f"{secret} # comment")):
            result = trace_leftover.scan_bytes(f"  encryption_passphrase: {value}\n".encode())
            check(f"borgmatic passphrase value shape {index}",
                  result.get("borgmatic_passphrase", {}).get("samples")
                  == [trace_leftover.mask(secret.encode())])
        for line in ("# encryption_passphrase: ignored", "other_encryption_passphrase: ignored",
                     "text encryption_passphrase: ignored", "encryption_passphrase: # comment",
                     "encryption_passphrase:"):
            check(f"borgmatic ignores non-values {line!r}",
                  "borgmatic_passphrase" not in trace_leftover.scan_bytes((line + "\n").encode()))
        for value in ("with spaces", "hash#inside", 'escaped\\"quote'):
            line = f'  encryption_passphrase: "{value}" # comment\r\n'
            result = trace_leftover.scan_bytes(line.encode())
            check(f"borgmatic preserves quoted value {value!r}",
                  result.get("borgmatic_passphrase", {}).get("samples")
                  == [trace_leftover.mask(value.encode())])


def test_obsstudio() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        build_fixture_home(home)
        linux = home / ".config" / "obs-studio" / "basic" / "profiles"
        mac = home / "Library" / "Application Support" / "obs-studio" / "basic" / "profiles"
        expected = {linux / "First" / "service.json", linux / "Second" / "service.json",
                    mac / "Mac Profile" / "service.json"}
        unrelated = linux / "First" / "other.json"
        unrelated.write_text('  "key": "' + DUMMIES["obs_stream_key"] + '"\n', encoding="utf-8")

        def checks() -> dict[str, bool]:
            all_scan = run_cli(home, "--json")
            only_scan = run_cli(home, "--json", "--only", "obsstudio")
            if only_scan.returncode not in (0, 1):
                return {"default": False, "selector": False}
            all_findings = json.loads(all_scan.stdout)["findings"]
            payload = json.loads(only_scan.stdout)
            obs = [f for f in payload["findings"] if f["pattern"] == "obs_stream_key"]
            return {
                "default": {Path(f["path"]) for f in all_findings
                            if f["pattern"] == "obs_stream_key"} == expected,
                "selector": only_scan.returncode == 1 and payload["files_scanned"] == 3
                            and {Path(f["path"]) for f in obs} == expected
                            and len(payload["findings"]) == 3,
            }

        check("OBS default scan and selector discover every profile", all(checks().values()))
        moved = linux / "First" / "service.json"
        moved.rename(moved.with_name("service.json.disabled"))
        failed = {name for name, ok in checks().items() if not ok}
        check("OBS broken candidate path fails exactly the discovery checks",
              failed == {"default", "selector"}, f"failed={failed}")
        moved.with_name("service.json.disabled").rename(moved)

        key_line = ('  "key": "' + DUMMIES["obs_stream_key"] + '"\n').encode()
        obs_path = ".config/obs-studio/basic/profiles/First/service.json"
        check("OBS key pattern ignores unrelated target paths",
              "obs_stream_key" not in trace_leftover.scan_bytes(key_line, ".codex/service.json"))
        check("OBS key pattern ignores unrelated or empty values",
              all("obs_stream_key" not in trace_leftover.scan_bytes(data, obs_path)
                  for data in (b'  "monkey": "long-value"\n', b'  "key": ""\n',
                               b'prefix "key": "long-value"\n')))


def test_authinfo_pattern() -> None:
    secret = DUMMIES["authinfo_password"]
    lines = (
        f"machine imap.example.com login alice password {secret} port 993\n"
        f'  machine smtp.example.com port 587 login "alice smith" password "{secret} !"\r\n'
        f"machine password login alice password {secret}\n"
        f"# machine imap.example.com login alice password {secret}\n"
        f"notmachine imap.example.com login alice password {secret}\n"
        f"machine imap.example.com login password {secret}\n"
        f"machine imap.example.com login alice passwordeval {secret}\n"
        "machine imap.example.com login alice password\n"
    )
    findings = trace_leftover.scan_bytes(lines.encode(), ".authinfo").get("authinfo_password", {})
    check("authinfo pattern matches only complete machine password fields",
          findings.get("count") == 3
          and findings.get("samples") == [
              trace_leftover.mask(secret.encode()),
              trace_leftover.mask((secret + " !").encode()),
          ])
def test_netrc() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        path = home / ".netrc"
        secret = DUMMIES["netrc_password"]
        fallback = DUMMIES["netrc_default_password"] + "#suffix"
        path.write_text(
            "# machine ignored password " + secret + "\n"
            "password unrelated\n"
            "machine ftp.example.com login password password \"" + secret + "\"\n"
            "machine other.example\n login alice\n password\n " + fallback + "\n"
            "default account example password short\n"
            "macdef init\nmachine ignored password ignoredsecret\n\n"
            "machine last.example login bob password " + secret + "\n",
            encoding="utf-8",
        )
        before = path.read_bytes()
        proc = run_cli(home, "--only", "netrc", "--json")
        payload = json.loads(proc.stdout)
        matches = [f for f in payload["findings"] if f["pattern"] == "netrc_password"]
        check("netrc detects only entry passwords, including wrapped and quoted values",
              proc.returncode == 1 and len(matches) == 1 and matches[0]["count"] == 4
              and matches[0]["samples"] == [
                  trace_leftover.mask(secret.encode()), trace_leftover.mask(fallback.encode()), "****"])
        check("netrc selector scans only the candidate file",
              all(Path(f["path"]) == path for f in payload["findings"]))
        human = run_cli(home, "--only", "netrc")
        check("netrc outputs mask passwords and leaves the file unchanged",
              secret not in proc.stdout and fallback not in proc.stdout
              and secret not in human.stdout and fallback not in human.stdout
              and path.read_bytes() == before)
        wandb = run_cli(home, "--only", "wandb", "--json")
        check("wandb selector does not enable netrc password detection",
              all(f["pattern"] != "netrc_password" for f in json.loads(wandb.stdout)["findings"]))

        baseline = home / "baseline.json"
        run_cli(home, "--only", "netrc", "--write-baseline", str(baseline))
        filtered = run_cli(home, "--only", "netrc", "--json", "--baseline", str(baseline))
        check("netrc passwords support baseline suppression",
              filtered.returncode == 0 and not json.loads(filtered.stdout)["findings"])

        original = trace_leftover.iter_netrc_targets
        try:
            trace_leftover.iter_netrc_targets = lambda root: original(root / "broken")
            expected = {"netrc_password"}
            findings, _, _ = trace_leftover.run(home, "netrc")
            missing = expected - {f["pattern"] for f in findings}
            check("breaking netrc candidate path misses exactly the netrc check",
                  missing == expected)
        finally:
            trace_leftover.iter_netrc_targets = original


def test_cloudmonkey() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        build_fixture_home(home)
        config = home / ".cloudmonkey" / "config"
        legacy = home / ".cloudmonkey_config"
        legacy.write_text(config.read_text(encoding="utf-8"), encoding="utf-8")
        result = run_cli(home, "--only", "cloudmonkey", "--json")
        if result.returncode not in (0, 1):
            check("--only cloudmonkey accepts the selector", False, result.stderr)
            return
        patterns = {f"cloudmonkey_{key}" for key in ("apikey", "secretkey", "password")}
        findings = [f for f in json.loads(result.stdout)["findings"] if f["pattern"] in patterns]
        check("cloudmonkey detects each credential once in both config files",
              result.returncode == 1 and len(findings) == 6
              and {(Path(f["path"]), f["pattern"]) for f in findings}
              == {(path, pattern) for path in (config, legacy) for pattern in patterns}
              and all(f["count"] == 1 for f in findings))
        human = run_cli(home, "--only", "cloudmonkey")
        check("cloudmonkey values are masked in JSON and human output",
              all(DUMMIES[pattern] not in result.stdout + human.stdout for pattern in patterns)
              and all(f["samples"] == [trace_leftover.mask(DUMMIES[f["pattern"]].encode())]
                      for f in findings))
        data = config.read_bytes()
        check("cloudmonkey patterns are restricted to exact config paths",
              all(not (patterns & trace_leftover.scan_bytes(data, path).keys())
                  for path in (".config/other/config.ini", ".cloudmonkey/config.ini",
                               "other/.cloudmonkey/config", ".cloudmonkey_config.bak")))
        config.write_text("[empty]\napikey = \nsecretkey =\t\npassword =\n", encoding="utf-8")
        legacy.unlink()
        empty = run_cli(home, "--only", "cloudmonkey", "--json")
        check("cloudmonkey empty defaults do not fire",
              empty.returncode == 0 and not json.loads(empty.stdout)["findings"])


def test_opennebula() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        auth_file = home / ".one" / "one_auth"
        auth_file.parent.mkdir()
        secret = DUMMIES["opennebula_auth_secret"]
        auth_file.write_text("fixtureuser:" + secret + "\n", encoding="utf-8")

        result = run_cli(home, "--only", "opennebula", "--json")
        payload = json.loads(result.stdout)
        matches = [f for f in payload["findings"]
                   if f["pattern"] == "opennebula_auth_secret"]
        check("OpenNebula selector detects the one_auth secret",
              result.returncode == 1 and len(matches) == 1
              and matches[0]["count"] == 1 and Path(matches[0]["path"]) == auth_file)
        check("OpenNebula auth values are masked",
              secret not in result.stdout
              and matches[0]["samples"] == [trace_leftover.mask(secret.encode())])
        check("OpenNebula pattern ignores identical entries in other files",
              all("opennebula_auth_secret" not in trace_leftover.scan_bytes(
                  ("fixtureuser:" + secret + "\n").encode(), path)
                  for path in (".config/one_auth", ".one/credentials")))


def test_dockercfg() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        (home / ".dockercfg").write_text(
            "{\n"
            + '  "auths": {\n'
            + '    "https://index.docker.io/v1/": {\n'
            + '      "auth": "' + DUMMIES["docker_registry_auth"] + '"\n'
            + "    }\n"
            + "  }\n"
            + "}\n",
            encoding="utf-8")
        result = run_cli(home, "--only", "dockercfg", "--json")
        if result.returncode not in (0, 1):
            check("--only dockercfg accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        creds = [f for f in findings if f["pattern"] == "docker_registry_auth"]
        check("dockercfg detects the registry auth in ~/.dockercfg",
              result.returncode == 1 and len(creds) == 1
              and sum(c["count"] for c in creds) == 1)
        check("dockercfg values are masked",
              DUMMIES["docker_registry_auth"] not in result.stdout)
        (home / ".dockercfg").rename(home / ".dockercfg.broken")
        empty = run_cli(home, "--only", "dockercfg", "--json")
        check("breaking the dockercfg path makes --only dockercfg empty",
              empty.returncode == 0
              and not json.loads(empty.stdout)["findings"])


def test_bunfig() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        (home / ".bunfig.toml").write_text(
            "[install.scopes]\n"
            + '  "@myorg" = { token = "' + DUMMIES["generic_assignment"] + '", url = "https://registry.example.com/" }\n'
            + '  "@other" = { username = "fixtureuser", password = "' + DUMMIES["generic_assignment"] + '", url = "https://registry.example.com/" }\n',
            encoding="utf-8")
        result = run_cli(home, "--only", "bunfig", "--json")
        if result.returncode not in (0, 1):
            check("--only bunfig accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        creds = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("bunfig detects the token and password in ~/.bunfig.toml",
              result.returncode == 1 and len(creds) == 1
              and sum(c["count"] for c in creds) == 2)
        check("bunfig values are masked",
              DUMMIES["generic_assignment"] not in result.stdout)
        (home / ".bunfig.toml").rename(home / ".bunfig.toml.broken")
        empty = run_cli(home, "--only", "bunfig", "--json")
        check("breaking the bunfig path makes --only bunfig empty",
              empty.returncode == 0
              and not json.loads(empty.stdout)["findings"])


def test_hasura() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        hasura_dir = home / ".hasura"
        hasura_dir.mkdir(parents=True)
        (hasura_dir / "config.json").write_text(
            "{\n"
            + '  "uuid": "00000000-0000-0000-0000-000000000000",\n'
            + '  "access_token": "' + DUMMIES["generic_assignment"] + '"\n'
            + "}\n",
            encoding="utf-8")
        result = run_cli(home, "--only", "hasura", "--json")
        if result.returncode not in (0, 1):
            check("--only hasura accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        creds = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("hasura detects the access token in ~/.hasura/config.json",
              result.returncode == 1 and len(creds) == 1
              and sum(c["count"] for c in creds) == 1)
        check("hasura values are masked",
              DUMMIES["generic_assignment"] not in result.stdout)
        (hasura_dir / "config.json").rename(hasura_dir / "config.json.broken")
        empty = run_cli(home, "--only", "hasura", "--json")
        check("breaking the hasura path makes --only hasura empty",
              empty.returncode == 0
              and not json.loads(empty.stdout)["findings"])


def test_okteto() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        okteto_dir = home / ".okteto" / "context"
        okteto_dir.mkdir(parents=True)
        (okteto_dir / "config.json").write_text(
            "{\n"
            + '  "contexts": [\n'
            + '    {\n'
            + '      "name": "https://okteto.example.com",\n'
            + '      "namespace": "user",\n'
            + '      "token": "' + DUMMIES["generic_assignment"] + '",\n'
            + '      "isOkteto": true\n'
            + '    }\n'
            + '  ],\n'
            + '  "current-context": "https://okteto.example.com"\n'
            + "}\n",
            encoding="utf-8")
        result = run_cli(home, "--only", "okteto", "--json")
        if result.returncode not in (0, 1):
            check("--only okteto accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        creds = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("okteto detects the token in ~/.okteto/context/config.json",
              result.returncode == 1 and len(creds) == 1
              and sum(c["count"] for c in creds) == 1)
        check("okteto values are masked",
              DUMMIES["generic_assignment"] not in result.stdout)
        (okteto_dir / "config.json").rename(okteto_dir / "config.json.broken")
        empty = run_cli(home, "--only", "okteto", "--json")
        check("breaking the okteto path makes --only okteto empty",
              empty.returncode == 0
              and not json.loads(empty.stdout)["findings"])


def test_cbsh() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        cbsh_dir = home / ".cbsh"
        cbsh_dir.mkdir(parents=True)
        cbsh_body = (
            "version = 1\n"
            + "\n"
            + "[[cluster]]\n"
            + 'identifier = "local"\n'
            + 'connstr = "couchbase://localhost"\n'
            + 'username = "Administrator"\n'
            + 'password = "' + DUMMIES["generic_assignment"] + '"\n'
        )
        (cbsh_dir / "config").write_text(cbsh_body, encoding="utf-8")
        (cbsh_dir / "credentials").write_text(cbsh_body, encoding="utf-8")
        result = run_cli(home, "--only", "cbsh", "--json")
        if result.returncode not in (0, 1):
            check("--only cbsh accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        creds = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("cbsh detects the passwords in ~/.cbsh/config and ~/.cbsh/credentials",
              result.returncode == 1 and len(creds) == 2
              and sum(c["count"] for c in creds) == 2)
        check("cbsh values are masked",
              DUMMIES["generic_assignment"] not in result.stdout)
        (cbsh_dir / "config").rename(cbsh_dir / "config.broken")
        (cbsh_dir / "credentials").rename(cbsh_dir / "credentials.broken")
        empty = run_cli(home, "--only", "cbsh", "--json")
        check("breaking the cbsh paths makes --only cbsh empty",
              empty.returncode == 0
              and not json.loads(empty.stdout)["findings"])



def test_croissant_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        lines = (
            'url = "postgres://tracefixture:'
            + DUMMIES["croissant_history_uri_password"]
            + '@db.example.invalid:5432/app"\n'
            'api_key = "'
            + DUMMIES["croissant_history_api_key"]
            + '"\n'
            "for i=1,10 do print(i) end\n"
        )
        hist = home / ".croissant_history"
        hist.write_text(lines, encoding="utf-8")
        dbg = home / ".croissant_debugger_history"
        dbg.write_text(
            'url = "postgres://tracefixture:'
            + DUMMIES["croissant_debugger_uri_password"]
            + '@db.example.invalid:5432/app"\n',
            encoding="utf-8")
        result = run_cli(home, "--only", "croissant-history", "--json")
        if result.returncode not in (0, 1):
            check("--only croissant-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "database_connection_url" and Path(f["path"]).name == ".croissant_history"]
        check("croissant-history detects the connection-string password",
              result.returncode == 1 and len(matches) == 1 and all(m["count"] == 1 for m in matches))
        keys = [f for f in findings if f["pattern"] == "generic_assignment"]
        check("croissant-history detects the API key assignment",
              len(keys) == 1 and all(k["count"] == 1 for k in keys))
        dbg_matches = [f for f in findings if f["pattern"] == "database_connection_url" and Path(f["path"]).name == ".croissant_debugger_history"]
        check("croissant-history detects the debugger history password",
              len(dbg_matches) == 1 and all(m["count"] == 1 for m in dbg_matches))
        check("croissant-history values are masked",
              DUMMIES["croissant_history_uri_password"] not in result.stdout
              and DUMMIES["croissant_history_api_key"] not in result.stdout
              and DUMMIES["croissant_debugger_uri_password"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist.rename(home / ".croissant_history.broken")
        dbg.rename(home / ".croissant_debugger_history.broken")
        broken = run_cli(home, "--only", "croissant-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"]) for f in json.loads(broken.stdout)["findings"]}
        check("breaking croissant-history path removes the expected pairs",
              (before - after) == {(".croissant_history", "database_connection_url"),
                                   (".croissant_history", "generic_assignment"),
                                   (".croissant_debugger_history", "database_connection_url")})
        check("breaking croissant-history path makes --only croissant-history empty",
              broken.returncode == 0 and not after)


def test_quagga_vtysh_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        lines = (
            "neighbor 192.0.2.1 password "
            + DUMMIES["quagga_vtysh_history_neighbor_password"]
            + "\n"
            "enable password "
            + DUMMIES["quagga_vtysh_history_enable_password"]
            + "\n"
            "show ip bgp summary\n"
        )
        hist = home / ".history_quagga"
        hist.write_text(lines, encoding="utf-8")
        result = run_cli(home, "--only", "quagga-vtysh-history", "--json")
        if result.returncode not in (0, 1):
            check("--only quagga-vtysh-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "fetchmail_password" and Path(f["path"]).name == ".history_quagga"]
        check("quagga-vtysh-history detects the vtysh password commands",
              result.returncode == 1 and len(matches) == 1 and all(m["count"] == 2 for m in matches))
        check("quagga-vtysh-history values are masked",
              DUMMIES["quagga_vtysh_history_neighbor_password"] not in result.stdout
              and DUMMIES["quagga_vtysh_history_enable_password"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist.rename(home / ".history_quagga.broken")
        broken = run_cli(home, "--only", "quagga-vtysh-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"]) for f in json.loads(broken.stdout)["findings"]}
        check("breaking quagga-vtysh-history path removes the expected pairs",
              (before - after) == {(".history_quagga", "fetchmail_password")})
        check("breaking quagga-vtysh-history path makes --only quagga-vtysh-history empty",
              broken.returncode == 0 and not after)


def test_vtysh_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        lines = (
            "neighbor 192.0.2.1 password "
            + DUMMIES["vtysh_history_neighbor_password"]
            + "\n"
            "enable password "
            + DUMMIES["vtysh_history_enable_password"]
            + "\n"
            "show ip bgp summary\n"
        )
        hist = home / ".history_frr"
        hist.write_text(lines, encoding="utf-8")
        result = run_cli(home, "--only", "vtysh-history", "--json")
        if result.returncode not in (0, 1):
            check("--only vtysh-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if f["pattern"] == "fetchmail_password" and Path(f["path"]).name == ".history_frr"]
        check("vtysh-history detects the vtysh password commands",
              result.returncode == 1 and len(matches) == 1 and all(m["count"] == 2 for m in matches))
        check("vtysh-history values are masked",
              DUMMIES["vtysh_history_neighbor_password"] not in result.stdout
              and DUMMIES["vtysh_history_enable_password"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist.rename(home / ".history_frr.broken")
        broken = run_cli(home, "--only", "vtysh-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"]) for f in json.loads(broken.stdout)["findings"]}
        check("breaking vtysh-history path removes the expected pairs",
              (before - after) == {(".history_frr", "fetchmail_password")})
        check("breaking vtysh-history path makes --only vtysh-history empty",
              broken.returncode == 0 and not after)


def test_j_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        lines = (
            "dbconn =: 'postgres://tracefixture:"
            + DUMMIES["j_history_conn_password"]
            + "@db.example.invalid:5432/app'\n"
            'api_key = "'
            + DUMMIES["j_history_api_key"]
            + '"\n'
            "+/ 1 2 3\n"
        )
        hist = home / ".jhistory"
        hist.write_text(lines, encoding="utf-8")
        result = run_cli(home, "--only", "j-history", "--json")
        if result.returncode not in (0, 1):
            check("--only j-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if Path(f["path"]).name == ".jhistory"]
        pairs = {(f["pattern"], f["count"]) for f in matches}
        check("j-history detects the connection URL and assignment lines",
              result.returncode == 1 and pairs == {("database_connection_url", 1), ("generic_assignment", 1)})
        check("j-history values are masked",
              DUMMIES["j_history_conn_password"] not in result.stdout
              and DUMMIES["j_history_api_key"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist.rename(home / ".jhistory.broken")
        broken = run_cli(home, "--only", "j-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"]) for f in json.loads(broken.stdout)["findings"]}
        check("breaking j-history path removes the expected pairs",
              (before - after) == {(".jhistory", "database_connection_url"), (".jhistory", "generic_assignment")})
        check("breaking j-history path makes --only j-history empty",
              broken.returncode == 0 and not after)


def test_ansible_console_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        lines = (
            'all -m shell -a "psql postgres://tracefixture:'
            + DUMMIES["ansible_console_history_conn_password"]
            + '@db.example.invalid:5432/app"\n'
            'api_key = "'
            + DUMMIES["ansible_console_history_api_key"]
            + '"\n'
            "all -m ping\n"
        )
        hist = home / ".ansible-console_history"
        hist.write_text(lines, encoding="utf-8")
        result = run_cli(home, "--only", "ansible-console-history", "--json")
        if result.returncode not in (0, 1):
            check("--only ansible-console-history accepts the selector", False, result.stderr)
            return
        findings = json.loads(result.stdout)["findings"]
        matches = [f for f in findings if Path(f["path"]).name == ".ansible-console_history"]
        pairs = {(f["pattern"], f["count"]) for f in matches}
        check("ansible-console-history detects the connection URL and assignment lines",
              result.returncode == 1 and pairs == {("database_connection_url", 1), ("generic_assignment", 1)})
        check("ansible-console-history values are masked",
              DUMMIES["ansible_console_history_conn_password"] not in result.stdout
              and DUMMIES["ansible_console_history_api_key"] not in result.stdout)
        before = {(Path(f["path"]).name, f["pattern"]) for f in findings}
        hist.rename(home / ".ansible-console_history.broken")
        broken = run_cli(home, "--only", "ansible-console-history", "--json")
        after = {(Path(f["path"]).name, f["pattern"]) for f in json.loads(broken.stdout)["findings"]}
        check("breaking ansible-console-history path removes the expected pairs",
              (before - after) == {(".ansible-console_history", "database_connection_url"), (".ansible-console_history", "generic_assignment")})
        check("breaking ansible-console-history path makes --only ansible-console-history empty",
              broken.returncode == 0 and not after)

def main() -> int:
    test_kafkactl()
    test_nix()
    test_semgrep()
    test_conda()
    test_baseline()
    test_pattern_summary()
    test_pip()
    test_mailrc()
    test_clash()
    test_kodi()
    test_cdsapi()
    test_openfaas()
    test_jenkins_cli()
    test_minikube()
    test_semaphore()
    test_kubelogin()
    test_twarc()
    test_matrix_commander()
    test_ecmwfapi()
    test_twurl()
    test_cmus()
    test_ytdlp()
    test_mycli()
    test_pgcli()
    test_harlequin()
    test_sq()
    test_usql()
    test_meli()
    test_homeassistant()
    test_prism_launcher()
    test_shopify_cli()
    test_chainstack()
    test_datocms()
    test_ocm()
    test_cachix()
    test_openbao()
    test_onedrive()
    test_qinglong()
    test_odbc()
    test_s3fs()
    test_pipecatcloud()
    test_e2b()
    test_exercism()
    test_webex_cli()
    test_mqttx_cli()
    test_electrum()
    test_twitch_cli()
    test_davmail()
    test_calcurse()
    test_gandi()
    test_pimsync()
    test_ncspot()
    test_nicotine()
    test_catgirl()
    test_senpai()
    test_sylpheed()
    test_slrn()
    test_tin()
    test_pan()
    test_bip()
    test_remmina()
    test_dbeaver()
    test_dbeaver_data_sources()
    test_httpie()
    test_xh()
    test_tut()
    test_toot()
    test_cloudflared()
    test_sentinelhub()
    test_ncmpc()
    test_ncmpcpp()
    test_pianobar()
    test_vdirsyncer()
    test_curlrc()
    test_taskwarrior()
    test_poezio()
    test_fdm()
    test_sublime_music()
    test_mpd()
    test_mopidy()
    test_mongosh()
    test_dbshell_history()
    test_flink_sql_history()
    test_impala_history()
    test_jboss_cli_history()
    test_ksh_history()
    test_cbq_history()
    test_rabbitmqadmin()
    test_bpython_history()
    test_ptpython_history()
    test_python_history()
    test_node_history()
    test_bun_repl_history()
    test_deno_repl_history()
    test_pry_xdg_history()
    test_pry_history()
    test_yacas_history()
    test_qalc_history()
    test_csi_history()
    test_gosh_history()
    test_hy_history()
    test_macaulay2_history()
    test_ksql_history()
    test_pig_history()
    test_singular_history()
    test_numbat_history()
    test_idris_history()
    test_gore_history()
    test_gambit_history()
    test_hilbish_history()
    test_osh_history()
    test_ion_history()
    test_basex_history()
    test_rakudo_history()
    test_vcli_history()
    test_babashka_history()
    test_lftp_history()
    test_sqsh_history()
    test_aws_shell_history()
    test_osquery_history()
    test_bendsql_history()
    test_nebula_history()
    test_edgedb_history()
    test_dbsqlcli_history()
    test_yash_history()
    test_gfsh_history()
    test_fauna_history()
    test_typedb_admin_history()
    test_csvq_history()
    test_limbo_history()
    test_gdasql_history()
    test_fdbcli_history()
    test_rqlite_history()
    test_mgconsole_history()
    test_orientdb_history()
    test_isql_history()
    test_taos_history()
    test_ladybug_history()
    test_accumulo_history()
    test_less_history()
    test_msf_history()
    test_viminfo()
    test_kuzu_history()
    test_athenacli_history()
    test_litecli_history()
    test_sqlite_history()
    test_fish_history()
    test_nushell_history()
    test_elvish_history()
    test_tcsh_history()
    test_ash_history()
    test_planck_history()
    test_evcxr_history()
    test_abs_history()
    test_coffee_history()
    test_csharp_history()
    test_libsql_history()
    test_micropython_history()
    test_gforth_history()
    test_root_history()
    test_kalker_history()
    test_inim_history()
    test_jjs_history()
    test_lumo_history()
    test_viro_history()
    test_qjs_history()
    test_gsql_history()
    test_ts_node_history()
    test_ybsql_history()
    test_radare2_history()
    test_http_prompt_history()
    test_ncftp_history()
    test_frida_history()
    test_murex_history()
    test_ysqlsh_history()
    test_lua_history()
    test_cryptol_history()
    test_psci_history()
    test_nickel_history()
    test_fennel_history()
    test_cri_history()
    test_spin_config()
    test_regctl_config()
    test_talos_config()
    test_tugboat_config()
    test_yafc()
    test_weex()
    test_w3m()
    test_visidata_history()
    test_winscp()
    test_mremoteng()
    test_duplicacy()
    test_spotdl()
    test_megatools()
    test_openvpn()
    test_lakefs()
    test_clevercloud()
    test_serverless()
    test_ionic()
    test_astra()
    test_replicate()
    test_teleport()
    test_xurl()
    test_coder()
    test_anyscale()
    test_depot()
    test_truss()
    test_mmctl()
    test_madonctl()
    test_bugwarrior()
    test_vastai()
    test_perforce()
    test_apptainer()
    test_chainctl()
    test_ossutil()
    test_cloudsmith()
    test_ggshield()
    test_chunk_cli()
    test_airflow()
    test_convox()
    test_auth0()
    test_src_cli()
    test_bitwarden_cli()
    test_goat()
    test_sui()
    test_aptos()
    test_near_cli()
    test_flow_cli()
    test_avalanche_cli()
    test_tezos_client()
    test_lotus()
    test_metaflow()
    test_opentofu()
    test_windmill()
    test_paperspace()
    test_turborepo()
    test_kcadm()
    test_zapier_cli()
    test_argo_workflows()
    test_vcluster()
    test_posthog_cli()
    test_momento()
    test_dagster_cloud()
    test_dstack()
    test_upbound()
    test_codefresh()
    test_infisical()
    test_clerk_cli()
    test_akeyless()
    test_solana()
    test_onepassword_cli()
    test_zulip()
    test_terminus()
    test_storj()
    test_acquia()
    test_mkcert()
    test_insomnia()
    test_qovery()
    test_northflank()
    test_koyeb()
    test_daytona()
    test_runpod()
    test_spacectl()
    test_conan()
    test_k6()
    test_bundler()
    test_zrok()
    test_gotify()
    test_ntfy()
    test_immich()
    test_karakeep()
    test_suwayomi()
    test_jupyter()
    test_duplicati()
    test_rustic()
    test_autorestic()
    test_kopia()
    test_resticprofile()
    test_beets()
    test_pet()
    test_mise()
    test_grype()
    test_syft()
    test_earthly()
    test_dvc()
    test_rpk()
    test_helm_repositories()
    test_bash_history()
    test_pnpm()
    test_yarn()
    test_hexpm()
    test_coursier()
    test_uv()
    test_dart_pub()
    test_dockercfg()
    test_bunfig()
    test_hasura()
    test_okteto()
    test_cbsh()
    test_ivy_credentials()
    test_leiningen()
    test_lein_repl_history()
    test_scilab_history()
    test_gremlin_history()
    test_gap_history()
    test_gp_history()
    test_crash_history()
    test_ionosctl()
    test_stackit()
    test_ansible()
    test_zsh_history()
    test_xonsh_history()
    test_powershell_history()
    test_ipython_history()
    test_gdb_history()
    test_lldb_history()
    test_ammonite_history()
    test_psysh_history()
    test_atuin_history()
    test_mcfly_history()
    test_swipl_history()
    test_erlang_history()
    test_racket_history()
    test_chez_history()
    test_octave_history()
    test_ghci_history()
    test_groovysh_history()
    test_php_history()
    test_r_history()
    test_radian_history()
    test_croissant_history()
    test_quagga_vtysh_history()
    test_vtysh_history()
    test_j_history()
    test_ansible_console_history()
    test_julia_history()
    test_irb_history()
    test_psql()
    test_rediscli()
    test_gnuplot_history()
    test_xmaxima_history()
    test_tclsh_history()
    test_sybase_isql_history()
    test_henplus_history()
    test_valkey_history()
    test_iredis_history()
    test_arangosh_history()
    test_code_server()
    test_bazaar()
    test_cvs()
    test_flexget()
    test_duckdb()
    test_mysql_history()
    test_pgservice()
    test_snowsql()
    test_snowsql_history()
    test_mariadb_history()
    test_clickhouse_history()
    test_cqlsh_history()
    test_beeline_history()
    test_sqlline_history()
    test_impala_shell()
    test_cypher_shell_history()
    test_vsql_history()
    test_cockroach_history()
    test_trino_history()
    test_presto_history()
    test_kotlin_history()
    test_scala_history()
    test_clj_history()
    test_utop_history()
    test_guile_history()
    test_pgcli_history()
    test_hive_history()
    test_iotdb_history()
    test_mclient_history()
    test_mssqlcli_history()
    test_mycli_history()
    test_usql_history()
    test_mysqlsh_history()
    test_influx_history()
    test_spotifyd()
    test_legendary()
    test_bitcoin()
    test_litecoin_dogecoin()
    test_namecoin()
    test_dash()
    test_peercoin()
    test_vertcoin()
    test_feathercoin()
    test_digibyte()
    test_ravencoin()
    test_zcash()
    test_borgmatic()
    test_obsstudio()
    test_authinfo_pattern()
    test_netrc()
    test_opennebula()
    test_cloudmonkey()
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
        candidate = home / ".cloudflared" / "fixture-tunnel.json"
        moved = home / ".cloudflared" / "fixture-tunnel.json.broken"
        try:
            candidate.rename(moved)
            mutated_only = run_cli(home, "--json", "--only", "cloudflared")
            mutated_scan = run_cli(home, "--json")
            mutated_got = {(Path(f["path"]).name, f["pattern"])
                           for f in json.loads(mutated_scan.stdout)["findings"]}
        finally:
            moved.rename(candidate)
        cloudflared_pair = ("fixture-tunnel.json", "cloudflared_tunnel_secret")
        check("breaking cloudflared candidate path fails only its pair and selector checks",
              EXPECTED - mutated_got == {cloudflared_pair}
              and cloudflared_pair in got
              and mutated_only.returncode == 0
              and json.loads(mutated_only.stdout)["findings"] == [])
        candidate = home / ".local" / "share" / "remmina" / "fixture.remmina"
        moved = candidate.with_name("fixture.remmina.broken")
        try:
            candidate.rename(moved)
            mutated_only = run_cli(home, "--json", "--only", "remmina")
            mutated_scan = run_cli(home, "--json")
            mutated_got = {(Path(f["path"]).name, f["pattern"])
                           for f in json.loads(mutated_scan.stdout)["findings"]}
        finally:
            moved.rename(candidate)
        remmina_pair = ("fixture.remmina", "remmina_password")
        check("breaking remmina candidate path fails only its pair and selector checks",
              EXPECTED - mutated_got == {remmina_pair}
              and remmina_pair in got
              and mutated_only.returncode == 0
              and json.loads(mutated_only.stdout)["findings"] == [])
        candidate = home / ".config" / "clash" / "config.yaml"
        moved = candidate.with_name("config.yaml.broken")
        try:
            candidate.rename(moved)
            mutated_only = run_cli(home, "--json", "--only", "clash")
            mutated_scan = run_cli(home, "--json")
            mutated_got = {(Path(f["path"]).name, f["pattern"])
                           for f in json.loads(mutated_scan.stdout)["findings"]}
        finally:
            moved.rename(candidate)
        clash_pair = ("config.yaml", "clash_proxy_password")
        check("breaking clash candidate path fails only its pair and selector checks",
              EXPECTED - mutated_got == {clash_pair}
              and clash_pair in got
              and mutated_only.returncode == 0
              and json.loads(mutated_only.stdout)["findings"] == [])
        candidate = home / ".kodi" / "userdata" / "passwords.xml"
        moved = candidate.with_name("passwords.xml.broken")
        try:
            candidate.rename(moved)
            mutated_only = run_cli(home, "--json", "--only", "kodi")
            mutated_scan = run_cli(home, "--json")
            mutated_got = {(Path(f["path"]).name, f["pattern"])
                           for f in json.loads(mutated_scan.stdout)["findings"]}
        finally:
            moved.rename(candidate)
        kodi_pair = ("passwords.xml", "kodi_source_password")
        check("breaking kodi candidate path fails only its pair and selector checks",
              EXPECTED - mutated_got == {kodi_pair}
              and kodi_pair in got
              and mutated_only.returncode == 0
              and json.loads(mutated_only.stdout)["findings"] == [])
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
            "--only cursor scans only cursor stores (.cursor + .config/cursor + Cursor IDE app data)",
            all(
                ".cursor" in Path(f["path"]).parts
                or "cursor" in Path(f["path"]).parts
                or "Cursor" in Path(f["path"]).parts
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

        proc_o = run_cli(home, "--json", "--only", "opencode")
        payload_o = json.loads(proc_o.stdout)
        check(
            "--only opencode scans only opencode stores (.local/share/opencode + .config/opencode)",
            all(
                "opencode" in Path(f["path"]).parts
                for f in payload_o["findings"]
            )
            and len(payload_o["findings"]) > 0,
        )

        proc_c = run_cli(home, "--json", "--only", "continue")
        payload_c = json.loads(proc_c.stdout)
        check(
            "--only continue scans only .continue",
            all(".continue" in Path(f["path"]).parts for f in payload_c["findings"])
            and len(payload_c["findings"]) > 0,
        )

        proc_p = run_cli(home, "--json", "--only", "copilot")
        payload_p = json.loads(proc_p.stdout)
        check(
            "--only copilot scans only .copilot",
            all(".copilot" in Path(f["path"]).parts for f in payload_p["findings"])
            and len(payload_p["findings"]) > 0,
        )

        proc_k = run_cli(home, "--json", "--only", "kiro")
        payload_k = json.loads(proc_k.stdout)
        check(
            "--only kiro scans only .kiro",
            all(".kiro" in Path(f["path"]).parts for f in payload_k["findings"])
            and len(payload_k["findings"]) > 0,
        )

        proc_amp = run_cli(home, "--json", "--only", "amp")
        payload_amp = json.loads(proc_amp.stdout)
        check(
            "--only amp scans only amp stores (.local/share/amp + .config/amp)",
            all(".amp" in Path(f["path"]).parts or "amp" in Path(f["path"]).parts for f in payload_amp["findings"])
            and len(payload_amp["findings"]) > 0,
        )

        proc_q = run_cli(home, "--json", "--only", "qwen")
        payload_q = json.loads(proc_q.stdout)
        check(
            "--only qwen scans only .qwen",
            all(".qwen" in Path(f["path"]).parts for f in payload_q["findings"])
            and len(payload_q["findings"]) > 0,
        )

        proc_crush = run_cli(home, "--json", "--only", "crush")
        payload_crush = json.loads(proc_crush.stdout)
        check(
            "--only crush scans only crush stores (.local/share/crush + .config/crush)",
            all("crush" in Path(f["path"]).parts for f in payload_crush["findings"])
            and len(payload_crush["findings"]) > 0,
        )

        proc_llm = run_cli(home, "--json", "--only", "llm")
        payload_llm = json.loads(proc_llm.stdout)
        check(
            "--only llm scans only .config/io.datasette.llm",
            all("io.datasette.llm" in Path(f["path"]).parts for f in payload_llm["findings"])
            and len(payload_llm["findings"]) > 0,
        )

        proc_factory = run_cli(home, "--json", "--only", "factory")
        payload_factory = json.loads(proc_factory.stdout)
        check(
            "--only factory scans only .factory",
            all(".factory" in Path(f["path"]).parts for f in payload_factory["findings"])
            and len(payload_factory["findings"]) > 0,
        )

        proc_aichat = run_cli(home, "--json", "--only", "aichat")
        payload_aichat = json.loads(proc_aichat.stdout)
        check(
            "--only aichat scans only .config/aichat",
            all("aichat" in Path(f["path"]).parts for f in payload_aichat["findings"])
            and len(payload_aichat["findings"]) > 0,
        )

        proc_vibe = run_cli(home, "--json", "--only", "vibe")
        payload_vibe = json.loads(proc_vibe.stdout)
        check(
            "--only vibe scans only .vibe",
            all(".vibe" in Path(f["path"]).parts for f in payload_vibe["findings"])
            and len(payload_vibe["findings"]) > 0,
        )

        proc_pi = run_cli(home, "--json", "--only", "pi")
        payload_pi = json.loads(proc_pi.stdout)
        check(
            "--only pi scans only .pi/agent",
            all(".pi" in Path(f["path"]).parts for f in payload_pi["findings"])
            and len(payload_pi["findings"]) > 0,
        )

        proc_kimi = run_cli(home, "--json", "--only", "kimi")
        payload_kimi = json.loads(proc_kimi.stdout)
        check(
            "--only kimi scans only .kimi-code",
            all(".kimi-code" in Path(f["path"]).parts for f in payload_kimi["findings"])
            and len(payload_kimi["findings"]) > 0,
        )

        proc_openhands = run_cli(home, "--json", "--only", "openhands")
        payload_openhands = json.loads(proc_openhands.stdout)
        check(
            "--only openhands scans only .openhands",
            all(".openhands" in Path(f["path"]).parts for f in payload_openhands["findings"])
            and len(payload_openhands["findings"]) > 0,
        )

        proc_zed = run_cli(home, "--json", "--only", "zed")
        payload_zed = json.loads(proc_zed.stdout)
        check(
            "--only zed scans only zed stores",
            all("zed" in Path(f["path"]).parts for f in payload_zed["findings"])
            and len(payload_zed["findings"]) > 0,
        )

        proc_tabby = run_cli(home, "--json", "--only", "tabby")
        payload_tabby = json.loads(proc_tabby.stdout)
        check(
            "--only tabby scans only .tabby",
            all(".tabby" in Path(f["path"]).parts for f in payload_tabby["findings"])
            and len(payload_tabby["findings"]) > 0,
        )

        proc_lmstudio = run_cli(home, "--json", "--only", "lmstudio")
        payload_lmstudio = json.loads(proc_lmstudio.stdout)
        check(
            "--only lmstudio scans only .lmstudio",
            all(".lmstudio" in Path(f["path"]).parts for f in payload_lmstudio["findings"])
            and len(payload_lmstudio["findings"]) > 0,
        )

        proc_jan = run_cli(home, "--json", "--only", "jan")
        payload_jan = json.loads(proc_jan.stdout)
        check(
            "--only jan scans only the Jan data folder",
            all("Jan" in Path(f["path"]).parts for f in payload_jan["findings"])
            and len(payload_jan["findings"]) > 0,
        )

        proc_roo = run_cli(home, "--json", "--only", "roo")
        payload_roo = json.loads(proc_roo.stdout)
        check(
            "--only roo scans only the Roo Code globalStorage",
            all(
                "rooveterinaryinc.roo-cline" in Path(f["path"]).parts
                for f in payload_roo["findings"]
            )
            and len(payload_roo["findings"]) > 0,
        )

        proc_clineext = run_cli(home, "--json", "--only", "clineext")
        payload_clineext = json.loads(proc_clineext.stdout)
        check(
            "--only clineext scans only the Cline extension globalStorage",
            all(
                "saoudrizwan.claude-dev" in Path(f["path"]).parts
                for f in payload_clineext["findings"]
            )
            and len(payload_clineext["findings"]) > 0,
        )

        proc_kiloext = run_cli(home, "--json", "--only", "kiloext")
        payload_kiloext = json.loads(proc_kiloext.stdout)
        check(
            "--only kiloext scans only the Kilo Code extension globalStorage",
            all(
                "kilocode.kilo-code" in Path(f["path"]).parts
                for f in payload_kiloext["findings"]
            )
            and len(payload_kiloext["findings"]) > 0,
        )

        proc_cherry = run_cli(home, "--json", "--only", "cherry")
        payload_cherry = json.loads(proc_cherry.stdout)
        check(
            "--only cherry scans only the Cherry Studio app data folder",
            all(
                "CherryStudio" in Path(f["path"]).parts
                for f in payload_cherry["findings"]
            )
            and len(payload_cherry["findings"]) > 0,
        )

        proc_claudedesktop = run_cli(home, "--json", "--only", "claudedesktop")
        payload_claudedesktop = json.loads(proc_claudedesktop.stdout)
        check(
            "--only claudedesktop scans only the Claude Desktop app data folder",
            all(
                "Claude" in Path(f["path"]).parts
                for f in payload_claudedesktop["findings"]
            )
            and len(payload_claudedesktop["findings"]) > 0,
        )

        proc_openwebui = run_cli(home, "--json", "--only", "openwebui")
        payload_openwebui = json.loads(proc_openwebui.stdout)
        check(
            "--only openwebui scans only the Open WebUI data folder",
            all(
                ".open-webui" in Path(f["path"]).parts
                for f in payload_openwebui["findings"]
            )
            and len(payload_openwebui["findings"]) > 0,
        )

        proc_gpt4all = run_cli(home, "--json", "--only", "gpt4all")
        payload_gpt4all = json.loads(proc_gpt4all.stdout)
        check(
            "--only gpt4all scans only the GPT4All data folder",
            all(
                "GPT4All" in Path(f["path"]).parts
                for f in payload_gpt4all["findings"]
            )
            and len(payload_gpt4all["findings"]) > 0,
        )

        proc_ollama = run_cli(home, "--json", "--only", "ollama")
        payload_ollama = json.loads(proc_ollama.stdout)
        check(
            "--only ollama scans only the Ollama home folder",
            all(
                ".ollama" in Path(f["path"]).parts
                for f in payload_ollama["findings"]
            )
            and len(payload_ollama["findings"]) > 0,
        )

        proc_oterm = run_cli(home, "--json", "--only", "oterm")
        payload_oterm = json.loads(proc_oterm.stdout)
        check(
            "--only oterm scans only the oterm data folder",
            all(
                "oterm" in Path(f["path"]).parts
                for f in payload_oterm["findings"]
            )
            and len(payload_oterm["findings"]) > 0,
        )

        proc_chatbox = run_cli(home, "--json", "--only", "chatbox")
        payload_chatbox = json.loads(proc_chatbox.stdout)
        check(
            "--only chatbox scans only the Chatbox app data folder",
            all(
                "Chatbox" in Path(f["path"]).parts
                for f in payload_chatbox["findings"]
            )
            and len(payload_chatbox["findings"]) > 0,
        )


        proc_deepchat = run_cli(home, "--json", "--only", "deepchat")
        payload_deepchat = json.loads(proc_deepchat.stdout)
        check(
            "--only deepchat scans only the DeepChat app data folder",
            all(
                "DeepChat" in Path(f["path"]).parts
                for f in payload_deepchat["findings"]
            )
            and len(payload_deepchat["findings"]) > 0,
        )

        proc_sillytavern = run_cli(home, "--json", "--only", "sillytavern")
        payload_sillytavern = json.loads(proc_sillytavern.stdout)
        check(
            "--only sillytavern scans only the SillyTavern data folder",
            all(
                any(part.casefold() == "sillytavern" for part in Path(f["path"]).parts)
                for f in payload_sillytavern["findings"]
            )
            and len(payload_sillytavern["findings"]) > 0,
        )

        proc_textgen = run_cli(home, "--json", "--only", "textgen")
        payload_textgen = json.loads(proc_textgen.stdout)
        check(
            "--only textgen scans only the text-generation-webui user_data folder",
            all(
                any(part.casefold() in ("text-generation-webui", "textgen") for part in Path(f["path"]).parts)
                for f in payload_textgen["findings"]
            )
            and len(payload_textgen["findings"]) > 0,
        )

        proc_letta = run_cli(home, "--json", "--only", "letta")
        payload_letta = json.loads(proc_letta.stdout)
        check(
            "--only letta scans only the ~/.letta folder",
            all(
                ".letta" in Path(f["path"]).parts
                for f in payload_letta["findings"]
            )
            and len(payload_letta["findings"]) > 0,
        )

        proc_tenere = run_cli(home, "--json", "--only", "tenere")
        payload_tenere = json.loads(proc_tenere.stdout)
        check(
            "--only tenere scans only the Tenere config and data folders",
            all(
                "tenere" in Path(f["path"]).parts
                for f in payload_tenere["findings"]
            )
            and len(payload_tenere["findings"]) > 0,
        )

        proc_smartcat = run_cli(home, "--json", "--only", "smartcat")
        payload_smartcat = json.loads(proc_smartcat.stdout)
        check(
            "--only smartcat scans only the smartcat config folder",
            all(
                "smartcat" in Path(f["path"]).parts
                for f in payload_smartcat["findings"]
            )
            and len(payload_smartcat["findings"]) > 0,
        )

        proc_konsolai = run_cli(home, "--json", "--only", "konsolai")
        payload_konsolai = json.loads(proc_konsolai.stdout)
        check(
            "--only konsolai scans only the Konsolai config folder",
            all(
                "konsolai" in Path(f["path"]).parts
                for f in payload_konsolai["findings"]
            )
            and len(payload_konsolai["findings"]) > 0,
        )

        proc_lemonpie = run_cli(home, "--json", "--only", "lemonpie")
        payload_lemonpie = json.loads(proc_lemonpie.stdout)
        check(
            "--only lemonpie scans only the LemonPie config and sessions folders",
            all(
                "lemonpie" in Path(f["path"]).parts
                for f in payload_lemonpie["findings"]
            )
            and len(payload_lemonpie["findings"]) > 0,
        )

        proc_yaicli = run_cli(home, "--json", "--only", "yaicli")
        payload_yaicli = json.loads(proc_yaicli.stdout)
        check(
            "--only yaicli scans only the YAICLI config and history files",
            all(
                "yaicli" in Path(f["path"]).parts
                or ".yaicli_history" in Path(f["path"]).parts
                for f in payload_yaicli["findings"]
            )
            and len(payload_yaicli["findings"]) > 0,
        )

        proc_parllama = run_cli(home, "--json", "--only", "parllama")
        payload_parllama = json.loads(proc_parllama.stdout)
        check(
            "--only parllama scans only the PAR LLAMA data directory",
            all(
                ".parllama" in Path(f["path"]).parts
                for f in payload_parllama["findings"]
            )
            and len(payload_parllama["findings"]) > 0,
        )

        proc_langflow = run_cli(home, "--json", "--only", "langflow")
        payload_langflow = json.loads(proc_langflow.stdout)
        check(
            "--only langflow scans only the Langflow config folder",
            all(
                ".langflow" in Path(f["path"]).parts
                for f in payload_langflow["findings"]
            )
            and len(payload_langflow["findings"]) > 0,
        )

        proc_n8n = run_cli(home, "--json", "--only", "n8n")
        payload_n8n = json.loads(proc_n8n.stdout)
        check(
            "--only n8n scans only the n8n user folder",
            all(
                ".n8n" in Path(f["path"]).parts
                for f in payload_n8n["findings"]
            )
            and len(payload_n8n["findings"]) > 0,
        )

        proc_atomic = run_cli(home, "--json", "--only", "atomic-agent")
        payload_atomic = json.loads(proc_atomic.stdout)
        check(
            "--only atomic-agent scans only the Atomic Agent state directory",
            all(
                ".atomic-agent" in Path(f["path"]).parts
                for f in payload_atomic["findings"]
            )
            and len(payload_atomic["findings"]) > 0,
        )

        proc_wandb = run_cli(home, "--json", "--only", "wandb")
        payload_wandb = json.loads(proc_wandb.stdout)
        check(
            "--only wandb scans only the .netrc file",
            all(
                Path(f["path"]).name == ".netrc"
                for f in payload_wandb["findings"]
            )
            and len(payload_wandb["findings"]) > 0,
        )

        proc_supabase = run_cli(home, "--json", "--only", "supabase")
        payload_supabase = json.loads(proc_supabase.stdout)
        check(
            "--only supabase scans only the .supabase/access-token file",
            all(
                Path(f["path"]).name == "access-token"
                for f in payload_supabase["findings"]
            )
            and len(payload_supabase["findings"]) > 0,
        )

        proc_netlify = run_cli(home, "--json", "--only", "netlify")
        payload_netlify = json.loads(proc_netlify.stdout)
        check(
            "--only netlify scans only the netlify config.json files",
            all(
                Path(f["path"]).name == "config.json"
                for f in payload_netlify["findings"]
            )
            and len(payload_netlify["findings"]) > 0,
        )

        proc_wrangler = run_cli(home, "--json", "--only", "wrangler")
        payload_wrangler = json.loads(proc_wrangler.stdout)
        check(
            "--only wrangler scans only the wrangler default.toml files",
            all(
                Path(f["path"]).name == "default.toml"
                for f in payload_wrangler["findings"]
            )
            and len(payload_wrangler["findings"]) > 0,
        )

        proc_vercel = run_cli(home, "--json", "--only", "vercel")
        payload_vercel = json.loads(proc_vercel.stdout)
        check(
            "--only vercel scans only the vercel auth.json files",
            all(
                Path(f["path"]).name == "auth.json"
                for f in payload_vercel["findings"]
            )
            and len(payload_vercel["findings"]) > 0,
        )

        proc_railway = run_cli(home, "--json", "--only", "railway")
        payload_railway = json.loads(proc_railway.stdout)
        check(
            "--only railway scans only the railway config.json files",
            all(
                Path(f["path"]).name == "config.json"
                for f in payload_railway["findings"]
            )
            and len(payload_railway["findings"]) > 0,
        )

        proc_flyctl = run_cli(home, "--json", "--only", "flyctl")
        payload_flyctl = json.loads(proc_flyctl.stdout)
        check(
            "--only flyctl scans only the flyctl config.yml files",
            all(
                Path(f["path"]).name == "config.yml"
                for f in payload_flyctl["findings"]
            )
            and len(payload_flyctl["findings"]) > 0,
        )

        proc_linode = run_cli(home, "--json", "--only", "linode")
        payload_linode = json.loads(proc_linode.stdout)
        check(
            "--only linode scans only the linode-cli config file",
            all(
                Path(f["path"]).name == "linode-cli"
                for f in payload_linode["findings"]
            )
            and len(payload_linode["findings"]) > 0,
        )

        proc_vultr = run_cli(home, "--json", "--only", "vultr")
        payload_vultr = json.loads(proc_vultr.stdout)
        check(
            "--only vultr scans only the vultr-cli config file",
            all(
                Path(f["path"]).name == ".vultr-cli.yaml"
                for f in payload_vultr["findings"]
            )
            and len(payload_vultr["findings"]) > 0,
        )

        proc_aliyun = run_cli(home, "--json", "--only", "aliyun")
        payload_aliyun = json.loads(proc_aliyun.stdout)
        check(
            "--only aliyun scans only the aliyun config file",
            all(
                Path(f["path"]).name == "config.json"
                and ".aliyun" in Path(f["path"]).parts
                for f in payload_aliyun["findings"]
            )
            and len(payload_aliyun["findings"]) > 0,
        )

        proc_scaleway = run_cli(home, "--json", "--only", "scaleway")
        payload_scaleway = json.loads(proc_scaleway.stdout)
        check(
            "--only scaleway scans only the .config/scw/config.yaml file",
            all(
                Path(f["path"]).name == "config.yaml"
                and "scw" in Path(f["path"]).parts
                for f in payload_scaleway["findings"]
            )
            and len(payload_scaleway["findings"]) > 0,
        )

        proc_aws = run_cli(home, "--json", "--only", "aws")
        payload_aws = json.loads(proc_aws.stdout)
        check(
            "--only aws scans only the .aws credential stores",
            all(
                ".aws" in Path(f["path"]).parts
                and "amazonq" not in Path(f["path"]).parts
                for f in payload_aws["findings"]
            )
            and len(payload_aws["findings"]) > 0,
        )

        proc_exoscale = run_cli(home, "--json", "--only", "exoscale")
        payload_exoscale = json.loads(proc_exoscale.stdout)
        check(
            "--only exoscale scans only the .config/exoscale/exoscale.toml file",
            all(
                Path(f["path"]).name == "exoscale.toml"
                and "exoscale" in Path(f["path"]).parts
                for f in payload_exoscale["findings"]
            )
            and len(payload_exoscale["findings"]) > 0,
        )

        proc_upctl = run_cli(home, "--json", "--only", "upctl")
        payload_upctl = json.loads(proc_upctl.stdout)
        check(
            "--only upctl scans only the .config/upctl.yaml file",
            all(
                Path(f["path"]).name == "upctl.yaml"
                and ".config" in Path(f["path"]).parts
                for f in payload_upctl["findings"]
            )
            and len(payload_upctl["findings"]) > 0,
        )

        proc_tccli = run_cli(home, "--json", "--only", "tccli")
        payload_tccli = json.loads(proc_tccli.stdout)
        check(
            "--only tccli scans only the .tccli/*.credential files",
            all(
                Path(f["path"]).name == "default.credential"
                and ".tccli" in Path(f["path"]).parts
                for f in payload_tccli["findings"]
            )
            and len(payload_tccli["findings"]) > 0,
        )

        proc_azure = run_cli(home, "--json", "--only", "azure")
        payload_azure = json.loads(proc_azure.stdout)
        check(
            "--only azure scans only the .azure token-cache files",
            all(
                Path(f["path"]).name == "msal_token_cache.json"
                and ".azure" in Path(f["path"]).parts
                for f in payload_azure["findings"]
            )
            and len(payload_azure["findings"]) > 0,
        )

        proc_gcloud = run_cli(home, "--json", "--only", "gcloud")
        payload_gcloud = json.loads(proc_gcloud.stdout)
        check(
            "--only gcloud scans only the .config/gcloud credential files",
            all(
                Path(f["path"]).name == "application_default_credentials.json"
                and "gcloud" in Path(f["path"]).parts
                for f in payload_gcloud["findings"]
            )
            and len(payload_gcloud["findings"]) > 0,
        )

        proc_oci = run_cli(home, "--json", "--only", "oci")
        payload_oci = json.loads(proc_oci.stdout)
        check(
            "--only oci scans only the .oci credential files",
            all(
                Path(f["path"]).name == "oci_api_key.pem"
                and ".oci" in Path(f["path"]).parts
                for f in payload_oci["findings"]
            )
            and len(payload_oci["findings"]) > 0,
        )

        proc_vault = run_cli(home, "--json", "--only", "vault")
        payload_vault = json.loads(proc_vault.stdout)
        check(
            "--only vault scans only the .vault-token file",
            all(
                Path(f["path"]).name == ".vault-token"
                for f in payload_vault["findings"]
            )
            and len(payload_vault["findings"]) > 0,
        )

        proc_openstack = run_cli(home, "--json", "--only", "openstack")
        payload_openstack = json.loads(proc_openstack.stdout)
        check(
            "--only openstack scans only the clouds.yaml file",
            all(
                Path(f["path"]).name == "clouds.yaml"
                for f in payload_openstack["findings"]
            )
            and len(payload_openstack["findings"]) > 0,
        )

        proc_npm = run_cli(home, "--json", "--only", "npm")
        payload_npm = json.loads(proc_npm.stdout)
        check(
            "--only npm scans only the .npmrc file",
            all(
                Path(f["path"]).name == ".npmrc"
                for f in payload_npm["findings"]
            )
            and len(payload_npm["findings"]) > 0,
        )

        proc_pypirc = run_cli(home, "--json", "--only", "pypirc")
        payload_pypirc = json.loads(proc_pypirc.stdout)
        check(
            "--only pypirc scans only the .pypirc file",
            all(
                Path(f["path"]).name == ".pypirc"
                for f in payload_pypirc["findings"]
            )
            and len(payload_pypirc["findings"]) > 0,
        )

        proc_rubygems = run_cli(home, "--json", "--only", "rubygems")
        payload_rubygems = json.loads(proc_rubygems.stdout)
        check(
            "--only rubygems scans only the gem credentials files",
            all(
                Path(f["path"]).name == "credentials"
                for f in payload_rubygems["findings"]
            )
            and len(payload_rubygems["findings"]) > 0,
        )

        proc_nuget = run_cli(home, "--json", "--only", "nuget")
        payload_nuget = json.loads(proc_nuget.stdout)
        check(
            "--only nuget scans only the NuGet config files",
            all(
                Path(f["path"]).name == "NuGet.Config"
                for f in payload_nuget["findings"]
            )
            and len(payload_nuget["findings"]) > 0,
        )

        proc_cargo = run_cli(home, "--json", "--only", "cargo")
        payload_cargo = json.loads(proc_cargo.stdout)
        check(
            "--only cargo scans only the cargo credentials files",
            all(
                Path(f["path"]).name in ("credentials.toml", "credentials")
                and ".cargo" in Path(f["path"]).parts
                for f in payload_cargo["findings"]
            )
            and len(payload_cargo["findings"]) > 0,
        )

        proc_glab = run_cli(home, "--json", "--only", "glab")
        payload_glab = json.loads(proc_glab.stdout)
        check(
            "--only glab scans only the glab config file",
            all(
                Path(f["path"]).name == "config.yml"
                and "glab-cli" in Path(f["path"]).parts
                for f in payload_glab["findings"]
            )
            and len(payload_glab["findings"]) > 0,
        )

        proc_stripe = run_cli(home, "--json", "--only", "stripe-cli")
        payload_stripe = json.loads(proc_stripe.stdout)
        check(
            "--only stripe-cli scans only the Stripe CLI config file",
            all(
                Path(f["path"]).name == "config.toml"
                and "stripe" in Path(f["path"]).parts
                for f in payload_stripe["findings"]
            )
            and len(payload_stripe["findings"]) > 0,
        )

        proc_sentry = run_cli(home, "--json", "--only", "sentry-cli")
        payload_sentry = json.loads(proc_sentry.stdout)
        check(
            "--only sentry-cli scans only the Sentry CLI config file",
            all(
                Path(f["path"]).name == ".sentryclirc"
                for f in payload_sentry["findings"]
            )
            and len(payload_sentry["findings"]) > 0,
        )

        proc_composer = run_cli(home, "--json", "--only", "composer")
        payload_composer = json.loads(proc_composer.stdout)
        check(
            "--only composer scans only the Composer auth file",
            all(
                Path(f["path"]).name == "auth.json"
                and "composer" in Path(f["path"]).parts
                for f in payload_composer["findings"]
            )
            and len(payload_composer["findings"]) > 0,
        )

        proc_gh = run_cli(home, "--json", "--only", "gh-cli")
        payload_gh = json.loads(proc_gh.stdout)
        check(
            "--only gh-cli scans only the gh hosts file",
            all(
                Path(f["path"]).name == "hosts.yml"
                and "gh" in Path(f["path"]).parts
                for f in payload_gh["findings"]
            )
            and len(payload_gh["findings"]) > 0,
        )

        proc_hub = run_cli(home, "--json", "--only", "hub-cli")
        payload_hub = json.loads(proc_hub.stdout)
        check(
            "--only hub-cli scans only the hub config file",
            all(
                Path(f["path"]).name == "hub"
                and ".config" in Path(f["path"]).parts
                for f in payload_hub["findings"]
            )
            and len(payload_hub["findings"]) > 0,
        )

        proc_snyk = run_cli(home, "--json", "--only", "snyk")
        payload_snyk = json.loads(proc_snyk.stdout)
        check(
            "--only snyk scans only the snyk configstore file",
            all(
                Path(f["path"]).name == "snyk.json"
                and "configstore" in Path(f["path"]).parts
                for f in payload_snyk["findings"]
            )
            and len(payload_snyk["findings"]) > 0,
        )

        proc_circleci = run_cli(home, "--json", "--only", "circleci")
        payload_circleci = json.loads(proc_circleci.stdout)
        check(
            "--only circleci scans only the circleci cli.yml file",
            all(
                Path(f["path"]).name == "cli.yml"
                and ".circleci" in Path(f["path"]).parts
                for f in payload_circleci["findings"]
            )
            and len(payload_circleci["findings"]) > 0,
        )

        proc_wakatime = run_cli(home, "--json", "--only", "wakatime")
        payload_wakatime = json.loads(proc_wakatime.stdout)
        check(
            "--only wakatime scans only the .wakatime.cfg file",
            all(
                Path(f["path"]).name == ".wakatime.cfg"
                for f in payload_wakatime["findings"]
            )
            and len(payload_wakatime["findings"]) > 0,
        )

        proc_jfrog = run_cli(home, "--json", "--only", "jfrog")
        payload_jfrog = json.loads(proc_jfrog.stdout)
        check(
            "--only jfrog scans only the jfrog-cli.conf.v6 file",
            all(
                Path(f["path"]).name == "jfrog-cli.conf.v6"
                for f in payload_jfrog["findings"]
            )
            and len(payload_jfrog["findings"]) > 0,
        )

        proc_fastly = run_cli(home, "--json", "--only", "fastly")
        payload_fastly = json.loads(proc_fastly.stdout)
        check(
            "--only fastly scans only the fastly config.toml file",
            all(
                Path(f["path"]).name == "config.toml"
                and "fastly" in Path(f["path"]).parts
                for f in payload_fastly["findings"]
            )
            and len(payload_fastly["findings"]) > 0,
        )

        proc_civo = run_cli(home, "--json", "--only", "civo")
        payload_civo = json.loads(proc_civo.stdout)
        check(
            "--only civo scans only the .civo.json file",
            all(
                Path(f["path"]).name == ".civo.json"
                for f in payload_civo["findings"]
            )
            and len(payload_civo["findings"]) > 0,
        )

        proc_dbt = run_cli(home, "--json", "--only", "dbt")
        payload_dbt = json.loads(proc_dbt.stdout)
        check(
            "--only dbt scans only the .dbt/profiles.yml file",
            all(
                Path(f["path"]).name == "profiles.yml"
                for f in payload_dbt["findings"]
            )
            and len(payload_dbt["findings"]) > 0,
        )

        proc_appwrite = run_cli(home, "--json", "--only", "appwrite")
        payload_appwrite = json.loads(proc_appwrite.stdout)
        check(
            "--only appwrite scans only the .appwrite/prefs.json file",
            all(
                Path(f["path"]).name == "prefs.json"
                for f in payload_appwrite["findings"]
            )
            and len(payload_appwrite["findings"]) > 0,
        )

        proc_convex = run_cli(home, "--json", "--only", "convex")
        payload_convex = json.loads(proc_convex.stdout)
        check(
            "--only convex scans only the .convex/config.json file",
            all(
                Path(f["path"]).name == "config.json"
                for f in payload_convex["findings"]
            )
            and len(payload_convex["findings"]) > 0,
        )

        proc_datadog = run_cli(home, "--json", "--only", "datadog")
        payload_datadog = json.loads(proc_datadog.stdout)
        check(
            "--only datadog scans only the .dogrc file",
            all(
                Path(f["path"]).name == ".dogrc"
                for f in payload_datadog["findings"]
            )
            and len(payload_datadog["findings"]) > 0,
        )

        proc_tea = run_cli(home, "--json", "--only", "tea")
        payload_tea = json.loads(proc_tea.stdout)
        check(
            "--only tea scans only the tea config.yml file",
            all(
                Path(f["path"]).name == "config.yml"
                for f in payload_tea["findings"]
            )
            and len(payload_tea["findings"]) > 0,
        )

        proc_buildkite = run_cli(home, "--json", "--only", "buildkite")
        payload_buildkite = json.loads(proc_buildkite.stdout)
        check(
            "--only buildkite scans only the bk.yaml file",
            all(
                Path(f["path"]).name == "bk.yaml"
                for f in payload_buildkite["findings"]
            )
            and len(payload_buildkite["findings"]) > 0,
        )

        proc_travis = run_cli(home, "--json", "--only", "travis-ci")
        payload_travis = json.loads(proc_travis.stdout)
        check(
            "--only travis-ci scans only the .travis/config.yml file",
            all(
                Path(f["path"]).name == "config.yml"
                for f in payload_travis["findings"]
            )
            and len(payload_travis["findings"]) > 0,
        )

        proc_concourse = run_cli(home, "--json", "--only", "concourse")
        payload_concourse = json.loads(proc_concourse.stdout)
        check(
            "--only concourse scans only the .flyrc file",
            all(
                Path(f["path"]).name == ".flyrc"
                for f in payload_concourse["findings"]
            )
            and len(payload_concourse["findings"]) > 0,
        )

        proc_rancher = run_cli(home, "--json", "--only", "rancher")
        payload_rancher = json.loads(proc_rancher.stdout)
        check(
            "--only rancher scans only the cli2.json file",
            all(
                Path(f["path"]).name == "cli2.json"
                for f in payload_rancher["findings"]
            )
            and len(payload_rancher["findings"]) > 0,
        )

        proc_render = run_cli(home, "--json", "--only", "render")
        payload_render = json.loads(proc_render.stdout)
        check(
            "--only render scans only the cli.yaml file",
            all(
                Path(f["path"]).name == "cli.yaml"
                for f in payload_render["findings"]
            )
            and len(payload_render["findings"]) > 0,
        )

        proc_stellar = run_cli(home, "--json", "--only", "stellar")
        payload_stellar = json.loads(proc_stellar.stdout)
        check(
            "--only stellar scans only the alice.toml file",
            all(
                Path(f["path"]).name == "alice.toml"
                for f in payload_stellar["findings"]
            )
            and len(payload_stellar["findings"]) > 0,
        )

        proc_ipfs = run_cli(home, "--json", "--only", "ipfs")
        payload_ipfs = json.loads(proc_ipfs.stdout)
        check(
            "--only ipfs scans only the .ipfs/config file",
            all(
                Path(f["path"]).name == "config"
                and ".ipfs" in Path(f["path"]).parts
                for f in payload_ipfs["findings"]
            )
            and len(payload_ipfs["findings"]) > 0,
        )

        proc_grafanactl = run_cli(home, "--json", "--only", "grafanactl")
        payload_grafanactl = json.loads(proc_grafanactl.stdout)
        check(
            "--only grafanactl scans only the grafanactl config.yaml file",
            all(
                Path(f["path"]).name == "config.yaml"
                and "grafanactl" in Path(f["path"]).parts
                for f in payload_grafanactl["findings"]
            )
            and len(payload_grafanactl["findings"]) > 0,
        )

        proc_hut = run_cli(home, "--json", "--only", "hut")
        payload_hut = json.loads(proc_hut.stdout)
        check(
            "--only hut scans only the hut config file",
            all(
                Path(f["path"]).name == "config"
                and "hut" in Path(f["path"]).parts
                for f in payload_hut["findings"]
            )
            and len(payload_hut["findings"]) > 0,
        )

        proc_ecctl = run_cli(home, "--json", "--only", "ecctl")
        payload_ecctl = json.loads(proc_ecctl.stdout)
        check(
            "--only ecctl scans only the ecctl config.json file",
            all(
                Path(f["path"]).name == "config.json"
                and ".ecctl" in Path(f["path"]).parts
                for f in payload_ecctl["findings"]
            )
            and len(payload_ecctl["findings"]) > 0,
        )

        proc_infracost = run_cli(home, "--json", "--only", "infracost")
        payload_infracost = json.loads(proc_infracost.stdout)
        check(
            "--only infracost scans only the infracost credentials.yml file",
            all(
                Path(f["path"]).name == "credentials.yml"
                and "infracost" in Path(f["path"]).parts
                for f in payload_infracost["findings"]
            )
            and len(payload_infracost["findings"]) > 0,
        )

        proc_lacework = run_cli(home, "--json", "--only", "lacework")
        payload_lacework = json.loads(proc_lacework.stdout)
        check(
            "--only lacework scans only the .lacework.toml file",
            all(
                Path(f["path"]).name == ".lacework.toml"
                for f in payload_lacework["findings"]
            )
            and len(payload_lacework["findings"]) > 0,
        )

        proc_ovh = run_cli(home, "--json", "--only", "ovh")
        payload_ovh = json.loads(proc_ovh.stdout)
        check(
            "--only ovh scans only the .ovh.conf file",
            all(
                Path(f["path"]).name == ".ovh.conf"
                for f in payload_ovh["findings"]
            )
            and len(payload_ovh["findings"]) > 0,
        )

        proc_temporal = run_cli(home, "--json", "--only", "temporal")
        payload_temporal = json.loads(proc_temporal.stdout)
        check(
            "--only temporal scans only the temporal.yaml file",
            all(
                Path(f["path"]).name == "temporal.yaml"
                for f in payload_temporal["findings"]
            )
            and len(payload_temporal["findings"]) > 0,
        )

        proc_pinecone = run_cli(home, "--json", "--only", "pinecone")
        payload_pinecone = json.loads(proc_pinecone.stdout)
        check(
            "--only pinecone scans only the secrets.yaml file",
            all(
                Path(f["path"]).name == "secrets.yaml"
                for f in payload_pinecone["findings"]
            )
            and len(payload_pinecone["findings"]) > 0,
        )

        proc_ibmcloud = run_cli(home, "--json", "--only", "ibmcloud")
        payload_ibmcloud = json.loads(proc_ibmcloud.stdout)
        check(
            "--only ibmcloud scans only the .bluemix/config.json file",
            all(
                Path(f["path"]).name == "config.json"
                for f in payload_ibmcloud["findings"]
            )
            and len(payload_ibmcloud["findings"]) > 0,
        )

        proc_b2 = run_cli(home, "--json", "--only", "b2")
        payload_b2 = json.loads(proc_b2.stdout)
        check(
            "--only b2 scans only the .b2_account_info file",
            all(
                Path(f["path"]).name == ".b2_account_info"
                for f in payload_b2["findings"]
            )
            and len(payload_b2["findings"]) > 0,
        )

        proc_transifex = run_cli(home, "--json", "--only", "transifex")
        payload_transifex = json.loads(proc_transifex.stdout)
        check(
            "--only transifex scans only the .transifexrc file",
            all(
                Path(f["path"]).name == ".transifexrc"
                for f in payload_transifex["findings"]
            )
            and len(payload_transifex["findings"]) > 0,
        )

        proc_sbt = run_cli(home, "--json", "--only", "sbt")
        payload_sbt = json.loads(proc_sbt.stdout)
        check(
            "--only sbt scans only the .sbt/.credentials file",
            all(
                Path(f["path"]).name == ".credentials"
                for f in payload_sbt["findings"]
            )
            and len(payload_sbt["findings"]) > 0,
        )

        proc_cloudfoundry = run_cli(home, "--json", "--only", "cloudfoundry")
        payload_cloudfoundry = json.loads(proc_cloudfoundry.stdout)
        check(
            "--only cloudfoundry scans only the .cf/config.json file",
            all(
                Path(f["path"]).name == "config.json"
                for f in payload_cloudfoundry["findings"]
            )
            and len(payload_cloudfoundry["findings"]) > 0,
        )

        proc_pachyderm = run_cli(home, "--json", "--only", "pachyderm")
        payload_pachyderm = json.loads(proc_pachyderm.stdout)
        check(
            "--only pachyderm scans only the .pachyderm/config.json file",
            all(
                Path(f["path"]).name == "config.json"
                for f in payload_pachyderm["findings"]
            )
            and len(payload_pachyderm["findings"]) > 0,
        )

        proc_newrelic = run_cli(home, "--json", "--only", "newrelic")
        payload_newrelic = json.loads(proc_newrelic.stdout)
        check(
            "--only newrelic scans only the .newrelic/newrelic-cli.json file",
            all(
                Path(f["path"]).name == "newrelic-cli.json"
                for f in payload_newrelic["findings"]
            )
            and len(payload_newrelic["findings"]) > 0,
        )

        proc_gitlab_runner = run_cli(home, "--json", "--only", "gitlab-runner")
        payload_gitlab_runner = json.loads(proc_gitlab_runner.stdout)
        check(
            "--only gitlab-runner scans only the .gitlab-runner/config.toml file",
            all(
                Path(f["path"]).name == "config.toml"
                for f in payload_gitlab_runner["findings"]
            )
            and len(payload_gitlab_runner["findings"]) > 0,
        )

        proc_slack_cli = run_cli(home, "--json", "--only", "slack-cli")
        payload_slack_cli = json.loads(proc_slack_cli.stdout)
        check(
            "--only slack-cli scans only the .slack/credentials.json file",
            all(
                Path(f["path"]).name == "credentials.json"
                for f in payload_slack_cli["findings"]
            )
            and len(payload_slack_cli["findings"]) > 0,
        )

        proc_ldcli = run_cli(home, "--json", "--only", "ldcli")
        payload_ldcli = json.loads(proc_ldcli.stdout)
        check(
            "--only ldcli scans only the ldcli/config.yml file",
            all(
                Path(f["path"]).name == "config.yml"
                for f in payload_ldcli["findings"]
            )
            and len(payload_ldcli["findings"]) > 0,
        )

        proc_xata = run_cli(home, "--json", "--only", "xata")
        payload_xata = json.loads(proc_xata.stdout)
        check(
            "--only xata scans only the xata/credentials file",
            all(
                Path(f["path"]).name == "credentials"
                for f in payload_xata["findings"]
            )
            and len(payload_xata["findings"]) > 0,
        )

        proc_hubspot = run_cli(home, "--json", "--only", "hubspot")
        payload_hubspot = json.loads(proc_hubspot.stdout)
        check(
            "--only hubspot scans only the .hscli/config.yml file",
            all(
                Path(f["path"]).name == "config.yml"
                for f in payload_hubspot["findings"]
            )
            and len(payload_hubspot["findings"]) > 0,
        )

        proc_cassandra = run_cli(home, "--json", "--only", "cassandra")
        payload_cassandra = json.loads(proc_cassandra.stdout)
        check(
            "--only cassandra scans only the .cassandra/cqlshrc file",
            all(
                Path(f["path"]).name == "cqlshrc"
                for f in payload_cassandra["findings"]
            )
            and len(payload_cassandra["findings"]) > 0,
        )

        proc_clickhouse = run_cli(home, "--json", "--only", "clickhouse")
        payload_clickhouse = json.loads(proc_clickhouse.stdout)
        check(
            "--only clickhouse scans only the clickhouse-client config.xml file",
            all(
                Path(f["path"]).name == "config.xml"
                for f in payload_clickhouse["findings"]
            )
            and len(payload_clickhouse["findings"]) > 0,
        )

        proc_sops = run_cli(home, "--json", "--only", "sops")
        payload_sops = json.loads(proc_sops.stdout)
        check(
            "--only sops scans only the sops age keys.txt file",
            all(
                Path(f["path"]).name == "keys.txt"
                for f in payload_sops["findings"]
            )
            and len(payload_sops["findings"]) > 0,
        )

        proc_wgetrc = run_cli(home, "--json", "--only", "wgetrc")
        payload_wgetrc = json.loads(proc_wgetrc.stdout)
        check(
            "--only wgetrc scans only the .wgetrc file",
            all(
                Path(f["path"]).name == ".wgetrc"
                for f in payload_wgetrc["findings"]
            )
            and len(payload_wgetrc["findings"]) > 0,
        )

        proc_msmtp = run_cli(home, "--json", "--only", "msmtp")
        payload_msmtp = json.loads(proc_msmtp.stdout)
        check(
            "--only msmtp scans only the .msmtprc file",
            all(
                Path(f["path"]).name == ".msmtprc"
                for f in payload_msmtp["findings"]
            )
            and len(payload_msmtp["findings"]) > 0,
        )

        proc_fetchmail = run_cli(home, "--json", "--only", "fetchmail")
        payload_fetchmail = json.loads(proc_fetchmail.stdout)
        check(
            "--only fetchmail scans only the .fetchmailrc file",
            all(
                Path(f["path"]).name == ".fetchmailrc"
                for f in payload_fetchmail["findings"]
            )
            and len(payload_fetchmail["findings"]) > 0,
        )

        proc_authinfo = run_cli(home, "--json", "--only", "authinfo")
        payload_authinfo = json.loads(proc_authinfo.stdout)
        check(
            "--only authinfo scans only the .authinfo file",
            proc_authinfo.returncode == 1
            and {(Path(f["path"]).name, f["pattern"]) for f in payload_authinfo["findings"]}
            == {(".authinfo", "authinfo_password")},
        )

        (home / ".authinfo").rename(home / ".authinfo.gpg")
        mutated = run_cli(home, "--json")
        mutated_got = {(Path(f["path"]).name, f["pattern"])
                       for f in json.loads(mutated.stdout)["findings"]}
        mutated_only = run_cli(home, "--json", "--only", "authinfo")
        check("broken authinfo path loses exactly its expected pair",
              EXPECTED - mutated_got == {(".authinfo", "authinfo_password")})
        check("broken authinfo path makes --only authinfo find nothing",
              mutated_only.returncode == 0 and json.loads(mutated_only.stdout)["findings"] == [])
        (home / ".authinfo.gpg").rename(home / ".authinfo")

        proc_mutt = run_cli(home, "--json", "--only", "mutt")
        payload_mutt = json.loads(proc_mutt.stdout)
        check(
            "--only mutt scans only the muttrc files",
            all(
                Path(f["path"]).name == ".muttrc"
                for f in payload_mutt["findings"]
            )
            and len(payload_mutt["findings"]) > 0,
        )

        proc_neomutt = run_cli(home, "--json", "--only", "neomutt")
        payload_neomutt = json.loads(proc_neomutt.stdout)
        check(
            "--only neomutt scans only NeoMutt config files and finds literal passwords",
            {Path(f["path"]).name for f in payload_neomutt["findings"]}
            == {"neomuttrc", ".neomuttrc"}
            and all(f["pattern"] in {"neomutt_pass", "mutt_password"}
                    for f in payload_neomutt["findings"])
            and sum(f["count"] for f in payload_neomutt["findings"]
                    if f["pattern"] == "neomutt_pass") == 3,
        )

        proc_offlineimap = run_cli(home, "--json", "--only", "offlineimap")
        payload_offlineimap = json.loads(proc_offlineimap.stdout)
        check(
            "--only offlineimap scans only the .offlineimaprc file",
            all(
                Path(f["path"]).name == ".offlineimaprc"
                for f in payload_offlineimap["findings"]
            )
            and len(payload_offlineimap["findings"]) > 0,
        )

        proc_mbsync = run_cli(home, "--json", "--only", "mbsync")
        payload_mbsync = json.loads(proc_mbsync.stdout)
        check(
            "--only mbsync scans only the .mbsyncrc file",
            all(
                Path(f["path"]).name == ".mbsyncrc"
                for f in payload_mbsync["findings"]
            )
            and len(payload_mbsync["findings"]) > 0,
        )

        proc_mpop = run_cli(home, "--json", "--only", "mpop")
        payload_mpop = json.loads(proc_mpop.stdout)
        check(
            "--only mpop scans only the .mpoprc file",
            all(
                Path(f["path"]).name == ".mpoprc"
                for f in payload_mpop["findings"]
            )
            and len(payload_mpop["findings"]) > 0,
        )

        proc_getmail = run_cli(home, "--json", "--only", "getmail")
        payload_getmail = json.loads(proc_getmail.stdout)
        check(
            "--only getmail scans only the getmailrc file",
            all(
                Path(f["path"]).name == "getmailrc"
                for f in payload_getmail["findings"]
            )
            and len(payload_getmail["findings"]) > 0,
        )

        proc_pidgin = run_cli(home, "--json", "--only", "pidgin")
        payload_pidgin = json.loads(proc_pidgin.stdout)
        check(
            "--only pidgin scans only the accounts.xml file",
            all(
                Path(f["path"]).name == "accounts.xml"
                for f in payload_pidgin["findings"]
            )
            and len(payload_pidgin["findings"]) > 0,
        )

        proc_weechat = run_cli(home, "--json", "--only", "weechat")
        payload_weechat = json.loads(proc_weechat.stdout)
        check(
            "--only weechat scans only the irc.conf file",
            all(
                Path(f["path"]).name == "irc.conf"
                for f in payload_weechat["findings"]
            )
            and len(payload_weechat["findings"]) > 0,
        )

        proc_irssi = run_cli(home, "--json", "--only", "irssi")
        payload_irssi = json.loads(proc_irssi.stdout)
        check(
            "--only irssi scans only the .irssi/config file",
            all(
                Path(f["path"]).name == "config"
                and ".irssi" in Path(f["path"]).parts
                for f in payload_irssi["findings"]
            )
            and len(payload_irssi["findings"]) > 0,
        )

        proc_hexchat = run_cli(home, "--json", "--only", "hexchat")
        payload_hexchat = json.loads(proc_hexchat.stdout)
        check(
            "--only hexchat scans only the hexchat servlist.conf file",
            all(
                Path(f["path"]).name == "servlist.conf"
                and "hexchat" in Path(f["path"]).parts
                for f in payload_hexchat["findings"]
            )
            and len(payload_hexchat["findings"]) > 0,
        )

        proc_filezilla = run_cli(home, "--json", "--only", "filezilla")
        payload_filezilla = json.loads(proc_filezilla.stdout)
        check(
            "--only filezilla scans only the filezilla site files",
            all(
                Path(f["path"]).name
                in ("sitemanager.xml", "recentservers.xml")
                and "filezilla" in Path(f["path"]).parts
                for f in payload_filezilla["findings"]
            )
            and len(payload_filezilla["findings"]) > 0,
        )

        proc_lftp = run_cli(home, "--json", "--only", "lftp")
        payload_lftp = json.loads(proc_lftp.stdout)
        check(
            "--only lftp scans only the lftp bookmarks files",
            all(
                Path(f["path"]).name == "bookmarks"
                and "lftp" in Path(f["path"]).parts
                for f in payload_lftp["findings"]
            )
            and len(payload_lftp["findings"]) > 0,
        )

        proc_quassel = run_cli(home, "--json", "--only", "quassel")
        payload_quassel = json.loads(proc_quassel.stdout)
        check(
            "--only quassel scans only the quassel client config files",
            all(
                Path(f["path"]).name == "quasselclient.conf"
                and "quassel-irc.org" in Path(f["path"]).parts
                for f in payload_quassel["findings"]
            )
            and len(payload_quassel["findings"]) > 0,
        )

        proc_ncftp = run_cli(home, "--json", "--only", "ncftp")
        payload_ncftp = json.loads(proc_ncftp.stdout)
        check(
            "--only ncftp scans only the ncftp bookmarks files",
            all(
                Path(f["path"]).name == "bookmarks"
                and ".ncftp" in Path(f["path"]).parts
                for f in payload_ncftp["findings"]
            )
            and len(payload_ncftp["findings"]) > 0,
        )

        proc_gftp = run_cli(home, "--json", "--only", "gftp")
        payload_gftp = json.loads(proc_gftp.stdout)
        check(
            "--only gftp scans only the gftp bookmarks files",
            all(
                Path(f["path"]).name == "bookmarks"
                and ".gftp" in Path(f["path"]).parts
                for f in payload_gftp["findings"]
            )
            and len(payload_gftp["findings"]) > 0,
        )

        proc_aria2 = run_cli(home, "--json", "--only", "aria2")
        payload_aria2 = json.loads(proc_aria2.stdout)
        check(
            "--only aria2 scans only the aria2 config files",
            all(
                Path(f["path"]).name == "aria2.conf"
                for f in payload_aria2["findings"]
            )
            and len(payload_aria2["findings"]) > 0,
        )

        proc_qbittorrent = run_cli(home, "--json", "--only", "qbittorrent")
        payload_qbittorrent = json.loads(proc_qbittorrent.stdout)
        check(
            "--only qbittorrent scans only the qbittorrent config file",
            all(
                Path(f["path"]).name == "qBittorrent.conf"
                for f in payload_qbittorrent["findings"]
            )
            and len(payload_qbittorrent["findings"]) > 0,
        )

        proc_transmission = run_cli(home, "--json", "--only", "transmission")
        payload_transmission = json.loads(proc_transmission.stdout)
        check(
            "--only transmission scans only the transmission config file",
            all(
                Path(f["path"]).name == "settings.json"
                for f in payload_transmission["findings"]
            )
            and len(payload_transmission["findings"]) > 0,
        )

        proc_jackett = run_cli(home, "--json", "--only", "jackett")
        payload_jackett = json.loads(proc_jackett.stdout)
        check(
            "--only jackett scans only the jackett config file",
            all(
                Path(f["path"]).name == "ServerConfig.json"
                for f in payload_jackett["findings"]
            )
            and len(payload_jackett["findings"]) > 0,
        )

        proc_syncthing = run_cli(home, "--json", "--only", "syncthing")
        payload_syncthing = json.loads(proc_syncthing.stdout)
        check(
            "--only syncthing scans only the syncthing config file",
            all(
                Path(f["path"]).name == "config.xml"
                for f in payload_syncthing["findings"]
            )
            and len(payload_syncthing["findings"]) > 0,
        )

        proc_bazarr = run_cli(home, "--json", "--only", "bazarr")
        payload_bazarr = json.loads(proc_bazarr.stdout)
        check(
            "--only bazarr scans only the bazarr config file",
            all(
                Path(f["path"]).name == "config.yaml"
                for f in payload_bazarr["findings"]
            )
            and len(payload_bazarr["findings"]) > 0,
        )

        proc_tautulli = run_cli(home, "--json", "--only", "tautulli")
        payload_tautulli = json.loads(proc_tautulli.stdout)
        check(
            "--only tautulli scans only the tautulli config file",
            all(
                Path(f["path"]).name == "config.ini"
                for f in payload_tautulli["findings"]
            )
            and len(payload_tautulli["findings"]) > 0,
        )

        proc_readarr = run_cli(home, "--json", "--only", "readarr")
        payload_readarr = json.loads(proc_readarr.stdout)
        check(
            "--only readarr scans only the readarr config file",
            all(
                Path(f["path"]).name == "config.xml"
                for f in payload_readarr["findings"]
            )
            and len(payload_readarr["findings"]) > 0,
        )

        proc_mylar3 = run_cli(home, "--json", "--only", "mylar3")
        payload_mylar3 = json.loads(proc_mylar3.stdout)
        check(
            "--only mylar3 scans only the mylar3 config file",
            all(
                Path(f["path"]).name == "config.ini"
                for f in payload_mylar3["findings"]
            )
            and len(payload_mylar3["findings"]) > 0,
        )

        proc_whisparr = run_cli(home, "--json", "--only", "whisparr")
        payload_whisparr = json.loads(proc_whisparr.stdout)
        check(
            "--only whisparr scans only the whisparr config file",
            all(
                Path(f["path"]).name == "config.xml"
                for f in payload_whisparr["findings"]
            )
            and len(payload_whisparr["findings"]) > 0,
        )

        proc_couchpotato = run_cli(home, "--json", "--only", "couchpotato")
        payload_couchpotato = json.loads(proc_couchpotato.stdout)
        check(
            "--only couchpotato scans only the couchpotato settings file",
            all(
                Path(f["path"]).name == "settings.conf"
                for f in payload_couchpotato["findings"]
            )
            and len(payload_couchpotato["findings"]) > 0,
        )

        proc_listenarr = run_cli(home, "--json", "--only", "listenarr")
        payload_listenarr = json.loads(proc_listenarr.stdout)
        check(
            "--only listenarr scans only the listenarr config file",
            all(
                Path(f["path"]).name == "config.json"
                for f in payload_listenarr["findings"]
            )
            and len(payload_listenarr["findings"]) > 0,
        )

        proc_jellyseerr = run_cli(home, "--json", "--only", "jellyseerr")
        payload_jellyseerr = json.loads(proc_jellyseerr.stdout)
        check(
            "--only jellyseerr scans only the jellyseerr config file",
            all(
                Path(f["path"]).name == "settings.json"
                for f in payload_jellyseerr["findings"]
            )
            and len(payload_jellyseerr["findings"]) > 0,
        )

        proc_gallerydl = run_cli(home, "--json", "--only", "gallerydl")
        payload_gallerydl = json.loads(proc_gallerydl.stdout)
        check(
            "--only gallerydl scans only the gallery-dl config file",
            all(
                Path(f["path"]).name == "config.json"
                for f in payload_gallerydl["findings"]
            )
            and len(payload_gallerydl["findings"]) > 0,
        )

        proc_newsboat = run_cli(home, "--json", "--only", "newsboat")
        payload_newsboat = json.loads(proc_newsboat.stdout)
        check(
            "--only newsboat scans only the newsboat config file",
            all(
                Path(f["path"]).name == "config"
                for f in payload_newsboat["findings"]
            )
            and len(payload_newsboat["findings"]) > 0,
        )

        proc_overseerr = run_cli(home, "--json", "--only", "overseerr")
        payload_overseerr = json.loads(proc_overseerr.stdout)
        check(
            "--only overseerr scans only the overseerr config file",
            all(
                Path(f["path"]).name == "settings.json"
                for f in payload_overseerr["findings"]
            )
            and len(payload_overseerr["findings"]) > 0,
        )

        proc_kavita = run_cli(home, "--json", "--only", "kavita")
        payload_kavita = json.loads(proc_kavita.stdout)
        check(
            "--only kavita scans only the kavita config file",
            all(
                Path(f["path"]).name == "appsettings.json"
                for f in payload_kavita["findings"]
            )
            and len(payload_kavita["findings"]) > 0,
        )

        proc_akamai = run_cli(home, "--json", "--only", "akamai")
        payload_akamai = json.loads(proc_akamai.stdout)
        akamai_secret = next(
            (
                f for f in payload_akamai["findings"]
                if f["pattern"] == "akamai_edgerc_secret"
            ),
            None,
        )
        check(
            "--only akamai scans .edgerc and matches only credential lines",
            all(
                Path(f["path"]).name == ".edgerc"
                for f in payload_akamai["findings"]
            )
            and akamai_secret is not None
            and akamai_secret["count"] == 3,
        )

        proc_bitcoin = run_cli(home, "--json", "--only", "bitcoin")
        payload_bitcoin = json.loads(proc_bitcoin.stdout)
        check(
            "--only bitcoin scans only the bitcoin config file",
            proc_bitcoin.returncode == 1
            and len(payload_bitcoin["findings"]) > 0
            and all(
                Path(f["path"]).parts[-2:] == (".bitcoin", "bitcoin.conf")
                for f in payload_bitcoin["findings"]
            )
            and any(f["pattern"] == "bitcoin_rpcpassword" for f in payload_bitcoin["findings"]),
        )

        proc_signal = run_cli(home, "--json", "--only", "signal")
        payload_signal = json.loads(proc_signal.stdout)
        signal_paths = {
            Path(f["path"]).relative_to(home).as_posix()
            for f in payload_signal["findings"]
        }
        check(
            "--only signal scans Linux and macOS config.json files with only the key pattern",
            proc_signal.returncode == 1
            and signal_paths
            == {
                ".config/Signal/config.json",
                "Library/Application Support/Signal/config.json",
            }
            and all(f["pattern"] == "signal_db_key" for f in payload_signal["findings"]),
        )

        signal_candidates = (
            home / ".config" / "Signal" / "config.json",
            home / "Library" / "Application Support" / "Signal" / "config.json",
        )
        mutation_dir = Path(tmp) / "signal-path-mutation"
        mutation_dir.mkdir()
        moved_signal_candidates = []
        try:
            for index, candidate in enumerate(signal_candidates):
                moved = mutation_dir / f"config-{index}.json"
                candidate.rename(moved)
                moved_signal_candidates.append((candidate, moved))

            mutated_only_signal = run_cli(home, "--json", "--only", "signal")
            mutated_signal_findings = json.loads(mutated_only_signal.stdout)["findings"]
            mutated_scan = run_cli(home, "--json")
            mutated_got = {
                (Path(f["path"]).name, f["pattern"])
                for f in json.loads(mutated_scan.stdout)["findings"]
            }
        finally:
            for candidate, moved in moved_signal_candidates:
                moved.rename(candidate)

        signal_pair = ("config.json", "signal_db_key")
        check(
            "breaking both Signal candidate paths fails only the Signal pair and selector checks",
            EXPECTED - mutated_got == {signal_pair}
            and signal_pair in got
            and mutated_only_signal.returncode == 0
            and mutated_signal_findings == []
            and (EXPECTED - {signal_pair}) <= mutated_got,
        )

        proc_himalaya = run_cli(home, "--json", "--only", "himalaya")
        payload_himalaya = json.loads(proc_himalaya.stdout)
        check(
            "--only himalaya reports only the raw password in config.toml",
            len(payload_himalaya["findings"]) == 1
            and Path(payload_himalaya["findings"][0]["path"]).name == "config.toml"
            and payload_himalaya["findings"][0]["pattern"] == "himalaya_passwd",
        )

        proc_aerc = run_cli(home, "--json", "--only", "aerc")
        payload_aerc = json.loads(proc_aerc.stdout)
        check(
            "--only aerc detects only credential URLs in accounts.conf",
            len(payload_aerc["findings"]) == 1
            and Path(payload_aerc["findings"][0]["path"]).name == "accounts.conf"
            and payload_aerc["findings"][0]["pattern"] == "aerc_url_password"
            and payload_aerc["findings"][0]["count"] == 3,
        )

        proc_komga = run_cli(home, "--json", "--only", "komga")
        payload_komga = json.loads(proc_komga.stdout)
        check(
            "--only komga scans only the komga config file",
            all(
                Path(f["path"]).name == "application.yml"
                for f in payload_komga["findings"]
            )
            and len(payload_komga["findings"]) > 0,
        )

        proc_glances = run_cli(home, "--json", "--only", "glances")
        payload_glances = json.loads(proc_glances.stdout)
        check(
            "--only glances scans only the glances config file",
            all(
                Path(f["path"]).name == "glances.conf"
                for f in payload_glances["findings"]
            )
            and len(payload_glances["findings"]) > 0,
        )

        proc_notifiarr = run_cli(home, "--json", "--only", "notifiarr")
        payload_notifiarr = json.loads(proc_notifiarr.stdout)
        check(
            "--only notifiarr scans only the notifiarr config file",
            all(
                Path(f["path"]).name == "notifiarr.conf"
                for f in payload_notifiarr["findings"]
            )
            and len(payload_notifiarr["findings"]) > 0,
        )

        proc_autobrr = run_cli(home, "--json", "--only", "autobrr")
        payload_autobrr = json.loads(proc_autobrr.stdout)
        check(
            "--only autobrr scans only the autobrr config file",
            all(
                Path(f["path"]).name == "config.toml"
                for f in payload_autobrr["findings"]
            )
            and len(payload_autobrr["findings"]) > 0,
        )

        proc_nzbhydra = run_cli(home, "--json", "--only", "nzbhydra")
        payload_nzbhydra = json.loads(proc_nzbhydra.stdout)
        check(
            "--only nzbhydra scans only the nzbhydra config file",
            all(
                Path(f["path"]).name == "nzbhydra.yml"
                for f in payload_nzbhydra["findings"]
            )
            and len(payload_nzbhydra["findings"]) > 0,
        )

        proc_navidrome = run_cli(home, "--json", "--only", "navidrome")
        payload_navidrome = json.loads(proc_navidrome.stdout)
        check(
            "--only navidrome scans only the navidrome config file",
            all(
                Path(f["path"]).name == "navidrome.toml"
                for f in payload_navidrome["findings"]
            )
            and len(payload_navidrome["findings"]) > 0,
        )

        proc_plex = run_cli(home, "--json", "--only", "plex")
        payload_plex = json.loads(proc_plex.stdout)
        check(
            "--only plex scans only the plex preferences file",
            all(
                Path(f["path"]).name == "Preferences.xml"
                for f in payload_plex["findings"]
            )
            and len(payload_plex["findings"]) > 0,
        )

        proc_medusa = run_cli(home, "--json", "--only", "medusa")
        payload_medusa = json.loads(proc_medusa.stdout)
        check(
            "--only medusa scans only the medusa config file",
            all(
                Path(f["path"]).name == "config.ini"
                for f in payload_medusa["findings"]
            )
            and len(payload_medusa["findings"]) > 0,
        )

        proc_sickchill = run_cli(home, "--json", "--only", "sickchill")
        payload_sickchill = json.loads(proc_sickchill.stdout)
        check(
            "--only sickchill scans only the sickchill config file",
            all(
                Path(f["path"]).name == "config.ini"
                for f in payload_sickchill["findings"]
            )
            and len(payload_sickchill["findings"]) > 0,
        )

        proc_headphones = run_cli(home, "--json", "--only", "headphones")
        payload_headphones = json.loads(proc_headphones.stdout)
        check(
            "--only headphones scans only the headphones config file",
            all(
                Path(f["path"]).name == "config.ini"
                for f in payload_headphones["findings"]
            )
            and len(payload_headphones["findings"]) > 0,
        )

        proc_lazylibrarian = run_cli(home, "--json", "--only", "lazylibrarian")
        payload_lazylibrarian = json.loads(proc_lazylibrarian.stdout)
        check(
            "--only lazylibrarian scans only the lazylibrarian config file",
            all(
                Path(f["path"]).name == "config.ini"
                for f in payload_lazylibrarian["findings"]
            )
            and len(payload_lazylibrarian["findings"]) > 0,
        )

        proc_prowlarr = run_cli(home, "--json", "--only", "prowlarr")
        payload_prowlarr = json.loads(proc_prowlarr.stdout)
        check(
            "--only prowlarr scans only the prowlarr config file",
            all(
                Path(f["path"]).name == "config.xml"
                for f in payload_prowlarr["findings"]
            )
            and len(payload_prowlarr["findings"]) > 0,
        )

        proc_lidarr = run_cli(home, "--json", "--only", "lidarr")
        payload_lidarr = json.loads(proc_lidarr.stdout)
        check(
            "--only lidarr scans only the lidarr config file",
            all(
                Path(f["path"]).name == "config.xml"
                for f in payload_lidarr["findings"]
            )
            and len(payload_lidarr["findings"]) > 0,
        )

        proc_radarr = run_cli(home, "--json", "--only", "radarr")
        payload_radarr = json.loads(proc_radarr.stdout)
        check(
            "--only radarr scans only the radarr config file",
            all(
                Path(f["path"]).name == "config.xml"
                for f in payload_radarr["findings"]
            )
            and len(payload_radarr["findings"]) > 0,
        )

        proc_sonarr = run_cli(home, "--json", "--only", "sonarr")
        payload_sonarr = json.loads(proc_sonarr.stdout)
        check(
            "--only sonarr scans only the sonarr config file",
            all(
                Path(f["path"]).name == "config.xml"
                for f in payload_sonarr["findings"]
            )
            and len(payload_sonarr["findings"]) > 0,
        )

        proc_nzbget = run_cli(home, "--json", "--only", "nzbget")
        payload_nzbget = json.loads(proc_nzbget.stdout)
        check(
            "--only nzbget scans only the nzbget config file",
            all(
                Path(f["path"]).name == ".nzbget"
                for f in payload_nzbget["findings"]
            )
            and len(payload_nzbget["findings"]) > 0,
        )

        proc_sabnzbd = run_cli(home, "--json", "--only", "sabnzbd")
        payload_sabnzbd = json.loads(proc_sabnzbd.stdout)
        check(
            "--only sabnzbd scans only the sabnzbd config file",
            all(
                Path(f["path"]).name == "sabnzbd.ini"
                for f in payload_sabnzbd["findings"]
            )
            and len(payload_sabnzbd["findings"]) > 0,
        )

        proc_deluge = run_cli(home, "--json", "--only", "deluge")
        payload_deluge = json.loads(proc_deluge.stdout)
        check(
            "--only deluge scans only the deluge auth file",
            all(
                Path(f["path"]).name == "auth"
                for f in payload_deluge["findings"]
            )
            and len(payload_deluge["findings"]) > 0,
        )

        proc_davfs2 = run_cli(home, "--json", "--only", "davfs2")
        payload_davfs2 = json.loads(proc_davfs2.stdout)
        check(
            "--only davfs2 scans only the davfs2 secrets file",
            all(
                Path(f["path"]).name == "secrets"
                for f in payload_davfs2["findings"]
            )
            and len(payload_davfs2["findings"]) > 0,
        )

        proc_sitecopy = run_cli(home, "--json", "--only", "sitecopy")
        payload_sitecopy = json.loads(proc_sitecopy.stdout)
        check(
            "--only sitecopy scans only the sitecopy rcfile",
            all(
                Path(f["path"]).name == ".sitecopyrc"
                for f in payload_sitecopy["findings"]
            )
            and len(payload_sitecopy["findings"]) > 0,
        )

        proc_znc = run_cli(home, "--json", "--only", "znc")
        payload_znc = json.loads(proc_znc.stdout)
        check(
            "--only znc scans only the znc config file",
            all(
                Path(f["path"]).name == "znc.conf"
                and ".znc" in Path(f["path"]).parts
                for f in payload_znc["findings"]
            )
            and len(payload_znc["findings"]) > 0,
        )

        proc_psi = run_cli(home, "--json", "--only", "psi")
        payload_psi = json.loads(proc_psi.stdout)
        check(
            "--only psi scans only the psi accounts files",
            all(
                Path(f["path"]).name == "accounts.xml"
                and "psi" in Path(f["path"]).parts
                for f in payload_psi["findings"]
            )
            and len(payload_psi["findings"]) > 0,
        )

        proc_profanity = run_cli(home, "--json", "--only", "profanity")
        payload_profanity = json.loads(proc_profanity.stdout)
        check(
            "--only profanity scans only the profanity accounts files",
            all(
                Path(f["path"]).name == "accounts"
                and "profanity" in Path(f["path"]).parts
                for f in payload_profanity["findings"]
            )
            and len(payload_profanity["findings"]) > 0,
        )

        proc_mcabber = run_cli(home, "--json", "--only", "mcabber")
        payload_mcabber = json.loads(proc_mcabber.stdout)
        check(
            "--only mcabber scans only the mcabber config files",
            all(
                Path(f["path"]).name == "mcabberrc"
                and ".mcabber" in Path(f["path"]).parts
                for f in payload_mcabber["findings"]
            )
            and len(payload_mcabber["findings"]) > 0,
        )

        proc_sanity = run_cli(home, "--json", "--only", "sanity")
        payload_sanity = json.loads(proc_sanity.stdout)
        check(
            "--only sanity scans only the .config/sanity/config.json file",
            all(
                Path(f["path"]).name == "config.json"
                for f in payload_sanity["findings"]
            )
            and len(payload_sanity["findings"]) > 0,
        )

        proc_contentful = run_cli(home, "--json", "--only", "contentful")
        payload_contentful = json.loads(proc_contentful.stdout)
        check(
            "--only contentful scans only the .contentfulrc.json file",
            all(
                Path(f["path"]).name == ".contentfulrc.json"
                for f in payload_contentful["findings"]
            )
            and len(payload_contentful["findings"]) > 0,
        )

        proc_salesforce = run_cli(home, "--json", "--only", "salesforce")
        payload_salesforce = json.loads(proc_salesforce.stdout)
        check(
            "--only salesforce scans only the salesforce.json file",
            all(
                Path(f["path"]).name == "salesforce.json"
                for f in payload_salesforce["findings"]
            )
            and len(payload_salesforce["findings"]) > 0,
        )

        proc_okta = run_cli(home, "--json", "--only", "okta")
        payload_okta = json.loads(proc_okta.stdout)
        check(
            "--only okta scans only the okta.yaml file",
            all(
                Path(f["path"]).name == "okta.yaml"
                for f in payload_okta["findings"]
            )
            and len(payload_okta["findings"]) > 0,
        )

        proc_twilio = run_cli(home, "--json", "--only", "twilio")
        payload_twilio = json.loads(proc_twilio.stdout)
        check(
            "--only twilio scans only the twilio-cli config.json file",
            all(
                Path(f["path"]).name == "config.json"
                and ".twilio-cli" in Path(f["path"]).parts
                for f in payload_twilio["findings"]
            )
            and len(payload_twilio["findings"]) > 0,
        )

        proc_confluent = run_cli(home, "--json", "--only", "confluent")
        payload_confluent = json.loads(proc_confluent.stdout)
        check(
            "--only confluent scans only the confluent config.json file",
            all(
                Path(f["path"]).name == "config.json"
                and ".confluent" in Path(f["path"]).parts
                for f in payload_confluent["findings"]
            )
            and len(payload_confluent["findings"]) > 0,
        )

        proc_balena = run_cli(home, "--json", "--only", "balena")
        payload_balena = json.loads(proc_balena.stdout)
        check(
            "--only balena scans only the balena token file",
            all(
                Path(f["path"]).name == "token"
                for f in payload_balena["findings"]
            )
            and len(payload_balena["findings"]) > 0,
        )

        proc_aiven = run_cli(home, "--json", "--only", "aiven")
        payload_aiven = json.loads(proc_aiven.stdout)
        check(
            "--only aiven scans only the aiven-credentials.json file",
            all(
                Path(f["path"]).name == "aiven-credentials.json"
                for f in payload_aiven["findings"]
            )
            and len(payload_aiven["findings"]) > 0,
        )

        proc_expo = run_cli(home, "--json", "--only", "expo")
        payload_expo = json.loads(proc_expo.stdout)
        check(
            "--only expo scans only the state.json file",
            all(
                Path(f["path"]).name == "state.json"
                for f in payload_expo["findings"]
            )
            and len(payload_expo["findings"]) > 0,
        )

        proc_firebase = run_cli(home, "--json", "--only", "firebase")
        payload_firebase = json.loads(proc_firebase.stdout)
        check(
            "--only firebase scans only the firebase-tools.json configstore file",
            all(
                Path(f["path"]).name == "firebase-tools.json"
                and "configstore" in Path(f["path"]).parts
                for f in payload_firebase["findings"]
            )
            and len(payload_firebase["findings"]) > 0,
        )

        proc_databricks = run_cli(home, "--json", "--only", "databricks")
        payload_databricks = json.loads(proc_databricks.stdout)
        check(
            "--only databricks scans only the .databrickscfg file",
            all(
                Path(f["path"]).name == ".databrickscfg"
                for f in payload_databricks["findings"]
            )
            and len(payload_databricks["findings"]) > 0,
        )

        proc_influxdb = run_cli(home, "--json", "--only", "influxdb")
        payload_influxdb = json.loads(proc_influxdb.stdout)
        check(
            "--only influxdb scans only the .influxdbv2/configs file",
            all(
                Path(f["path"]).name == "configs"
                for f in payload_influxdb["findings"]
            )
            and len(payload_influxdb["findings"]) > 0,
        )

        proc_rclone = run_cli(home, "--json", "--only", "rclone")
        payload_rclone = json.loads(proc_rclone.stdout)
        check(
            "--only rclone scans only the rclone config file",
            all(
                Path(f["path"]).name == "rclone.conf"
                for f in payload_rclone["findings"]
            )
            and len(payload_rclone["findings"]) > 0,
        )

        proc_s3cmd = run_cli(home, "--json", "--only", "s3cmd")
        payload_s3cmd = json.loads(proc_s3cmd.stdout)
        check(
            "--only s3cmd scans only the s3cmd config file",
            all(
                Path(f["path"]).name == ".s3cfg"
                for f in payload_s3cmd["findings"]
            )
            and len(payload_s3cmd["findings"]) > 0,
        )

        proc_mysql = run_cli(home, "--json", "--only", "mysql")
        payload_mysql = json.loads(proc_mysql.stdout)
        check(
            "--only mysql scans only the .my.cnf file",
            all(
                Path(f["path"]).name == ".my.cnf"
                for f in payload_mysql["findings"]
            )
            and len(payload_mysql["findings"]) > 0,
        )

        proc_atlascli = run_cli(home, "--json", "--only", "atlascli")
        payload_atlascli = json.loads(proc_atlascli.stdout)
        check(
            "--only atlascli scans only the atlas cli config file",
            all(
                Path(f["path"]).name == "config.toml"
                for f in payload_atlascli["findings"]
            )
            and len(payload_atlascli["findings"]) > 0,
        )

        proc_minio_mc = run_cli(home, "--json", "--only", "minio-mc")
        payload_minio_mc = json.loads(proc_minio_mc.stdout)
        check(
            "--only minio-mc scans only the mc config file",
            all(
                Path(f["path"]).name == "config.json"
                for f in payload_minio_mc["findings"]
            )
            and len(payload_minio_mc["findings"]) > 0,
        )

        proc_prefect = run_cli(home, "--json", "--only", "prefect")
        payload_prefect = json.loads(proc_prefect.stdout)
        check(
            "--only prefect scans only the prefect profiles file",
            all(
                Path(f["path"]).name == "profiles.toml"
                for f in payload_prefect["findings"]
            )
            and len(payload_prefect["findings"]) > 0,
        )

        proc_git_credentials = run_cli(home, "--json", "--only", "git-credentials")
        payload_git_credentials = json.loads(proc_git_credentials.stdout)
        check(
            "--only git-credentials scans only the git credential-store files",
            all(
                Path(f["path"]).name in (".git-credentials", "credentials")
                for f in payload_git_credentials["findings"]
            )
            and len(payload_git_credentials["findings"]) > 0,
        )

        proc_maven = run_cli(home, "--json", "--only", "maven")
        payload_maven = json.loads(proc_maven.stdout)
        check(
            "--only maven scans only the Maven settings file",
            all(
                Path(f["path"]).name == "settings.xml"
                for f in payload_maven["findings"]
            )
            and len(payload_maven["findings"]) > 0,
        )

        proc_gradle = run_cli(home, "--json", "--only", "gradle")
        payload_gradle = json.loads(proc_gradle.stdout)
        check(
            "--only gradle scans only the Gradle properties file",
            all(
                Path(f["path"]).name == "gradle.properties"
                for f in payload_gradle["findings"]
            )
            and len(payload_gradle["findings"]) > 0,
        )

        proc_poetry = run_cli(home, "--json", "--only", "poetry")
        payload_poetry = json.loads(proc_poetry.stdout)
        check(
            "--only poetry scans only the Poetry auth file",
            all(
                Path(f["path"]).name == "auth.toml"
                for f in payload_poetry["findings"]
            )
            and len(payload_poetry["findings"]) > 0,
        )

        proc_boto = run_cli(home, "--json", "--only", "boto")
        payload_boto = json.loads(proc_boto.stdout)
        check(
            "--only boto scans only the boto config file",
            all(
                Path(f["path"]).name == ".boto"
                for f in payload_boto["findings"]
            )
            and len(payload_boto["findings"]) > 0,
        )

        proc_mercurial = run_cli(home, "--json", "--only", "mercurial")
        payload_mercurial = json.loads(proc_mercurial.stdout)
        check(
            "--only mercurial scans only the mercurial config files",
            all(
                Path(f["path"]).name in ("hgrc", ".hgrc")
                for f in payload_mercurial["findings"]
            )
            and len(payload_mercurial["findings"]) > 0,
        )

        proc_subversion = run_cli(home, "--json", "--only", "subversion")
        payload_subversion = json.loads(proc_subversion.stdout)
        check(
            "--only subversion scans only the subversion auth cache files",
            all(
                Path(f["path"]).name == "deadbeefcafebabe0123456789abcdef"
                for f in payload_subversion["findings"]
            )
            and len(payload_subversion["findings"]) > 0,
        )

        proc_pgpass = run_cli(home, "--json", "--only", "pgpass")
        payload_pgpass = json.loads(proc_pgpass.stdout)
        check(
            "--only pgpass scans only the .pgpass file",
            all(
                Path(f["path"]).name == ".pgpass"
                for f in payload_pgpass["findings"]
            )
            and len(payload_pgpass["findings"]) > 0,
        )

        proc_argocd = run_cli(home, "--json", "--only", "argocd")
        payload_argocd = json.loads(proc_argocd.stdout)
        check(
            "--only argocd scans only the argocd config file",
            all(
                Path(f["path"]).name == "config"
                and "argocd" in Path(f["path"]).parts
                for f in payload_argocd["findings"]
            )
            and len(payload_argocd["findings"]) > 0,
        )

        proc_helm = run_cli(home, "--json", "--only", "helm")
        payload_helm = json.loads(proc_helm.stdout)
        check(
            "--only helm scans only the helm registry config.json and repositories.yaml files",
            all(
                Path(f["path"]).name in ("config.json", "repositories.yaml")
                and "helm" in Path(f["path"]).parts
                for f in payload_helm["findings"]
            )
            and len(payload_helm["findings"]) > 0,
        )

        proc_podman = run_cli(home, "--json", "--only", "podman")
        payload_podman = json.loads(proc_podman.stdout)
        check(
            "--only podman scans only the containers auth.json file",
            all(
                Path(f["path"]).name == "auth.json"
                and "containers" in Path(f["path"]).parts
                for f in payload_podman["findings"]
            )
            and len(payload_podman["findings"]) > 0,
        )

        proc_docker = run_cli(home, "--json", "--only", "docker")
        payload_docker = json.loads(proc_docker.stdout)
        check(
            "--only docker scans only the docker config file",
            all(
                Path(f["path"]).name == "config.json"
                and ".docker" in Path(f["path"]).parts
                for f in payload_docker["findings"]
            )
            and len(payload_docker["findings"]) > 0,
        )

        proc_snowflake = run_cli(home, "--json", "--only", "snowflake")
        payload_snowflake = json.loads(proc_snowflake.stdout)
        check(
            "--only snowflake scans only the .snowflake config files",
            all(
                Path(f["path"]).name in ("connections.toml", "config.toml")
                for f in payload_snowflake["findings"]
            )
            and len(payload_snowflake["findings"]) > 0,
        )

        proc_turso = run_cli(home, "--json", "--only", "turso")
        payload_turso = json.loads(proc_turso.stdout)
        check(
            "--only turso scans only the turso settings.json files",
            all(
                Path(f["path"]).name == "settings.json"
                and "turso" in Path(f["path"]).parts
                for f in payload_turso["findings"]
            )
            and len(payload_turso["findings"]) > 0,
        )

        proc_pscale = run_cli(home, "--json", "--only", "pscale")
        payload_pscale = json.loads(proc_pscale.stdout)
        check(
            "--only pscale scans only the pscale access-token file",
            all(
                Path(f["path"]).name == "access-token"
                and "planetscale" in Path(f["path"]).parts
                for f in payload_pscale["findings"]
            )
            and len(payload_pscale["findings"]) > 0,
        )

        proc_doppler = run_cli(home, "--json", "--only", "doppler")
        payload_doppler = json.loads(proc_doppler.stdout)
        check(
            "--only doppler scans only the doppler config file",
            all(
                Path(f["path"]).name == ".doppler.yaml"
                and ".doppler" in Path(f["path"]).parts
                for f in payload_doppler["findings"]
            )
            and len(payload_doppler["findings"]) > 0,
        )

        proc_ngrok = run_cli(home, "--json", "--only", "ngrok")
        payload_ngrok = json.loads(proc_ngrok.stdout)
        check(
            "--only ngrok scans only the ngrok config file",
            all(
                Path(f["path"]).name == "ngrok.yml"
                and "ngrok" in Path(f["path"]).parts
                for f in payload_ngrok["findings"]
            )
            and len(payload_ngrok["findings"]) > 0,
        )

        proc_kubeconfig = run_cli(home, "--json", "--only", "kubeconfig")
        payload_kubeconfig = json.loads(proc_kubeconfig.stdout)
        check(
            "--only kubeconfig scans only the .kube/config file",
            all(
                Path(f["path"]).name == "config"
                and ".kube" in Path(f["path"]).parts
                for f in payload_kubeconfig["findings"]
            )
            and len(payload_kubeconfig["findings"]) > 0,
        )

        proc_yc = run_cli(home, "--json", "--only", "yc")
        payload_yc = json.loads(proc_yc.stdout)
        check(
            "--only yc scans only the yandex-cloud config file",
            all(
                Path(f["path"]).name == "config.yaml"
                and "yandex-cloud" in Path(f["path"]).parts
                for f in payload_yc["findings"]
            )
            and len(payload_yc["findings"]) > 0,
        )

        proc_hcloud = run_cli(home, "--json", "--only", "hcloud")
        payload_hcloud = json.loads(proc_hcloud.stdout)
        check(
            "--only hcloud scans only the hcloud cli.toml file",
            all(
                Path(f["path"]).name == "cli.toml"
                for f in payload_hcloud["findings"]
            )
            and len(payload_hcloud["findings"]) > 0,
        )

        proc_neon = run_cli(home, "--json", "--only", "neon")
        payload_neon = json.loads(proc_neon.stdout)
        check(
            "--only neon scans only the neon credentials.json files",
            all(
                Path(f["path"]).name == "credentials.json"
                for f in payload_neon["findings"]
            )
            and len(payload_neon["findings"]) > 0,
        )

        proc_pulumi = run_cli(home, "--json", "--only", "pulumi")
        payload_pulumi = json.loads(proc_pulumi.stdout)
        check(
            "--only pulumi scans only the .pulumi/credentials.json file",
            all(
                Path(f["path"]).name == "credentials.json"
                for f in payload_pulumi["findings"]
            )
            and len(payload_pulumi["findings"]) > 0,
        )

        proc_doctl = run_cli(home, "--json", "--only", "doctl")
        payload_doctl = json.loads(proc_doctl.stdout)
        check(
            "--only doctl scans only the .config/doctl/config.yaml file",
            all(
                Path(f["path"]).name == "config.yaml"
                for f in payload_doctl["findings"]
            )
            and len(payload_doctl["findings"]) > 0,
        )

        proc_terraform = run_cli(home, "--json", "--only", "terraform")
        payload_terraform = json.loads(proc_terraform.stdout)
        check(
            "--only terraform scans only the credentials.tfrc.json and .terraformrc files",
            all(
                Path(f["path"]).name
                in ("credentials.tfrc.json", ".terraformrc")
                for f in payload_terraform["findings"]
            )
            and len(payload_terraform["findings"]) > 0,
        )

        proc_mlflow = run_cli(home, "--json", "--only", "mlflow")
        payload_mlflow = json.loads(proc_mlflow.stdout)
        check(
            "--only mlflow scans only the .mlflow/credentials file",
            all(
                Path(f["path"]).name == "credentials"
                for f in payload_mlflow["findings"]
            )
            and len(payload_mlflow["findings"]) > 0,
        )

        proc_comet = run_cli(home, "--json", "--only", "comet")
        payload_comet = json.loads(proc_comet.stdout)
        check(
            "--only comet scans only the .comet.config file",
            all(
                Path(f["path"]).name == ".comet.config"
                for f in payload_comet["findings"]
            )
            and len(payload_comet["findings"]) > 0,
        )

        proc_clearml = run_cli(home, "--json", "--only", "clearml")
        payload_clearml = json.loads(proc_clearml.stdout)
        check(
            "--only clearml scans only the clearml.conf file",
            all(
                Path(f["path"]).name == "clearml.conf"
                for f in payload_clearml["findings"]
            )
            and len(payload_clearml["findings"]) > 0,
        )

        proc_kaggle = run_cli(home, "--json", "--only", "kaggle")
        payload_kaggle = json.loads(proc_kaggle.stdout)
        check(
            "--only kaggle scans only the Kaggle config directory",
            all(
                ".kaggle" in Path(f["path"]).parts
                for f in payload_kaggle["findings"]
            )
            and len(payload_kaggle["findings"]) > 0,
        )

        proc_tabnine = run_cli(home, "--json", "--only", "tabnine")
        payload_tabnine = json.loads(proc_tabnine.stdout)
        check(
            "--only tabnine scans only the Tabnine home directory",
            all(
                ".tabnine" in Path(f["path"]).parts
                for f in payload_tabnine["findings"]
            )
            and len(payload_tabnine["findings"]) > 0,
        )

        proc_nodered = run_cli(home, "--json", "--only", "nodered")
        payload_nodered = json.loads(proc_nodered.stdout)
        check(
            "--only nodered scans only the Node-RED user directory",
            all(
                ".node-red" in Path(f["path"]).parts
                for f in payload_nodered["findings"]
            )
            and len(payload_nodered["findings"]) > 0,
        )

        proc_flowise = run_cli(home, "--json", "--only", "flowise")
        payload_flowise = json.loads(proc_flowise.stdout)
        check(
            "--only flowise scans only the Flowise data folder",
            all(
                ".flowise" in Path(f["path"]).parts
                for f in payload_flowise["findings"]
            )
            and len(payload_flowise["findings"]) > 0,
        )

        proc_witsy = run_cli(home, "--json", "--only", "witsy")
        payload_witsy = json.loads(proc_witsy.stdout)
        check(
            "--only witsy scans only the Witsy user data folder",
            all(
                "Witsy" in Path(f["path"]).parts
                for f in payload_witsy["findings"]
            )
            and len(payload_witsy["findings"]) > 0,
        )

        proc_msty = run_cli(home, "--json", "--only", "msty")
        payload_msty = json.loads(proc_msty.stdout)
        check(
            "--only msty scans only the Msty app data folder",
            all(
                "Msty" in Path(f["path"]).parts
                for f in payload_msty["findings"]
            )
            and len(payload_msty["findings"]) > 0,
        )

        proc_devin = run_cli(home, "--json", "--only", "devin")
        payload_devin = json.loads(proc_devin.stdout)
        check(
            "--only devin scans only the Devin config and data folders",
            all(
                "devin" in Path(f["path"]).parts
                for f in payload_devin["findings"]
            )
            and len(payload_devin["findings"]) > 0,
        )

        proc_nanocoder = run_cli(home, "--json", "--only", "nanocoder")
        payload_nanocoder = json.loads(proc_nanocoder.stdout)
        check(
            "--only nanocoder scans only the Nanocoder config and data folders",
            all(
                "nanocoder" in Path(f["path"]).parts
                for f in payload_nanocoder["findings"]
            )
            and len(payload_nanocoder["findings"]) > 0,
        )

        proc_khoj = run_cli(home, "--json", "--only", "khoj")
        payload_khoj = json.loads(proc_khoj.stdout)
        check(
            "--only khoj scans only the Khoj home directory",
            all(
                ".khoj" in Path(f["path"]).parts
                for f in payload_khoj["findings"]
            )
            and len(payload_khoj["findings"]) > 0,
        )

        proc_elia = run_cli(home, "--json", "--only", "elia")
        payload_elia = json.loads(proc_elia.stdout)
        check(
            "--only elia scans only the Elia config and data folders",
            all(
                "elia" in Path(f["path"]).parts
                for f in payload_elia["findings"]
            )
            and len(payload_elia["findings"]) > 0,
        )


        proc_chatgptcli = run_cli(home, "--json", "--only", "chatgptcli")
        payload_chatgptcli = json.loads(proc_chatgptcli.stdout)
        check(
            "--only chatgptcli scans only the chatgpt-cli folder",
            all(
                ".chatgpt-cli" in Path(f["path"]).parts
                for f in payload_chatgptcli["findings"]
            )
            and len(payload_chatgptcli["findings"]) > 0,
        )

        proc_mel = run_cli(home, "--json", "--only", "mel")
        payload_mel = json.loads(proc_mel.stdout)
        check(
            "--only mel scans only the Mel folders",
            all(
                "mel" in Path(f["path"]).parts or ".mel" in Path(f["path"]).parts
                for f in payload_mel["findings"]
            )
            and len(payload_mel["findings"]) > 0,
        )

        proc_yottacode = run_cli(home, "--json", "--only", "yottacode")
        payload_yottacode = json.loads(proc_yottacode.stdout)
        check(
            "--only yottacode scans only the YottaCode folder",
            all(
                ".yottacode" in Path(f["path"]).parts
                for f in payload_yottacode["findings"]
            )
            and len(payload_yottacode["findings"]) > 0,
        )

        proc_iflow = run_cli(home, "--json", "--only", "iflow")
        payload_iflow = json.loads(proc_iflow.stdout)
        check(
            "--only iflow scans only the iFlow folder",
            all(
                ".iflow" in Path(f["path"]).parts
                for f in payload_iflow["findings"]
            )
            and len(payload_iflow["findings"]) > 0,
        )

        proc_codebuddy = run_cli(home, "--json", "--only", "codebuddy")
        payload_codebuddy = json.loads(proc_codebuddy.stdout)
        check(
            "--only codebuddy scans only the CodeBuddy folders",
            all(
                ".codebuddy" in Path(f["path"]).parts or Path(f["path"]).name == ".codebuddy.json"
                for f in payload_codebuddy["findings"]
            )
            and len(payload_codebuddy["findings"]) > 0,
        )

        proc_anixcode = run_cli(home, "--json", "--only", "anixcode")
        payload_anixcode = json.loads(proc_anixcode.stdout)
        check(
            "--only anixcode scans only the anixcode folder",
            all(
                "anixcode" in Path(f["path"]).parts
                for f in payload_anixcode["findings"]
            )
            and len(payload_anixcode["findings"]) > 0,
        )

        proc_shellix = run_cli(home, "--json", "--only", "shellix")
        payload_shellix = json.loads(proc_shellix.stdout)
        check(
            "--only shellix scans only the shellix folder",
            all(
                "shellix" in Path(f["path"]).parts
                for f in payload_shellix["findings"]
            )
            and len(payload_shellix["findings"]) > 0,
        )

        proc_k8sgpt = run_cli(home, "--json", "--only", "k8sgpt")
        payload_k8sgpt = json.loads(proc_k8sgpt.stdout)
        check(
            "--only k8sgpt scans only the k8sgpt stores",
            all(
                "k8sgpt" in Path(f["path"]).name
                for f in payload_k8sgpt["findings"]
            )
            and len(payload_k8sgpt["findings"]) > 0,
        )

        proc_cody = run_cli(home, "--json", "--only", "cody")
        payload_cody = json.loads(proc_cody.stdout)
        check(
            "--only cody scans only the editor global state database",
            all(
                Path(f["path"]).name.startswith("state.vscdb")
                for f in payload_cody["findings"]
            )
            and len(payload_cody["findings"]) > 0,
        )

        proc_void = run_cli(home, "--json", "--only", "void")
        payload_void = json.loads(proc_void.stdout)
        check(
            "--only void scans only the Void editor global state database",
            all(
                Path(f["path"]).name.startswith("state.vscdb")
                and "Void" in Path(f["path"]).parts
                for f in payload_void["findings"]
            )
            and len(payload_void["findings"]) > 0,
        )

        proc_qoder = run_cli(home, "--json", "--only", "qoder")
        payload_qoder = json.loads(proc_qoder.stdout)
        check(
            "--only qoder scans only the Qoder stores",
            all(
                ".qoder" in Path(f["path"]).parts or "Qoder" in Path(f["path"]).parts
                for f in payload_qoder["findings"]
            )
            and len(payload_qoder["findings"]) > 0,
        )

        proc_trae = run_cli(home, "--json", "--only", "trae")
        payload_trae = json.loads(proc_trae.stdout)
        check(
            "--only trae scans only the Trae user-data stores",
            all(
                "Trae" in Path(f["path"]).parts
                for f in payload_trae["findings"]
            )
            and len(payload_trae["findings"]) > 0,
        )

        proc_kiro_ide = run_cli(home, "--json", "--only", "kiro-ide")
        payload_kiro_ide = json.loads(proc_kiro_ide.stdout)
        check(
            "--only kiro-ide scans only the Kiro IDE user-data stores",
            all(
                "Kiro" in Path(f["path"]).parts
                for f in payload_kiro_ide["findings"]
            )
            and len(payload_kiro_ide["findings"]) > 0,
        )

        proc_plandex = run_cli(home, "--json", "--only", "plandex")
        payload_plandex = json.loads(proc_plandex.stdout)
        check(
            "--only plandex scans only the Plandex home stores",
            all(
                ".plandex-home-v2" in Path(f["path"]).parts
                for f in payload_plandex["findings"]
            )
            and len(payload_plandex["findings"]) > 0,
        )

        proc_chatblade = run_cli(home, "--json", "--only", "chatblade")
        payload_chatblade = json.loads(proc_chatblade.stdout)
        check(
            "--only chatblade scans only the Chatblade folders",
            all(
                "chatblade" in Path(f["path"]).parts
                for f in payload_chatblade["findings"]
            )
            and len(payload_chatblade["findings"]) > 0,
        )

        proc_opencommit = run_cli(home, "--json", "--only", "opencommit")
        payload_opencommit = json.loads(proc_opencommit.stdout)
        check(
            "--only opencommit scans only the OpenCommit config file",
            all(
                Path(f["path"]).name == ".opencommit"
                for f in payload_opencommit["findings"]
            )
            and len(payload_opencommit["findings"]) > 0,
        )

        proc_aicommits = run_cli(home, "--json", "--only", "aicommits")
        payload_aicommits = json.loads(proc_aicommits.stdout)
        check(
            "--only aicommits scans only the aicommits config file",
            all(
                Path(f["path"]).name == ".aicommits"
                for f in payload_aicommits["findings"]
            )
            and len(payload_aicommits["findings"]) > 0,
        )

        proc_aicommit2 = run_cli(home, "--json", "--only", "aicommit2")
        payload_aicommit2 = json.loads(proc_aicommit2.stdout)
        check(
            "--only aicommit2 scans only the aicommit2 config and log stores",
            all(
                Path(f["path"]).name in {".aicommit2", "config.ini"}
                or ".aicommit2_log" in Path(f["path"]).parts
                for f in payload_aicommit2["findings"]
            )
            and len(payload_aicommit2["findings"]) >= 3,
        )

        proc_howtfdoi = run_cli(home, "--json", "--only", "howtfdoi")
        payload_howtfdoi = json.loads(proc_howtfdoi.stdout)
        check(
            "--only howtfdoi scans only the howtfdoi config and state stores",
            all(
                "howtfdoi" in Path(f["path"]).parts
                for f in payload_howtfdoi["findings"]
            )
            and len(payload_howtfdoi["findings"]) >= 3,
        )

        proc_ccrouter = run_cli(home, "--json", "--only", "claude-code-router")
        payload_ccrouter = json.loads(proc_ccrouter.stdout)
        check(
            "--only claude-code-router scans only the Claude Code Router stores",
            all(
                ".claude-code-router" in Path(f["path"]).parts
                for f in payload_ccrouter["findings"]
            )
            and len(payload_ccrouter["findings"]) >= 3,
        )

        proc_shellai = run_cli(home, "--json", "--only", "shell-ai")
        payload_shellai = json.loads(proc_shellai.stdout)
        check(
            "--only shell-ai scans only the Shell-AI config stores",
            all(
                "shell-ai" in Path(f["path"]).parts
                for f in payload_shellai["findings"]
            )
            and len(payload_shellai["findings"]) >= 3,
        )

        proc_aishell = run_cli(home, "--json", "--only", "ai-shell")
        payload_aishell = json.loads(proc_aishell.stdout)
        check(
            "--only ai-shell scans only the AI Shell config file",
            all(
                Path(f["path"]).name == ".ai-shell"
                for f in payload_aishell["findings"]
            )
            and len(payload_aishell["findings"]) > 0,
        )

        proc_mentat = run_cli(home, "--json", "--only", "mentat")
        payload_mentat = json.loads(proc_mentat.stdout)
        check(
            "--only mentat scans only the Mentat folder",
            all(
                ".mentat" in Path(f["path"]).parts
                for f in payload_mentat["findings"]
            )
            and len(payload_mentat["findings"]) > 0,
        )

        proc_tgpt = run_cli(home, "--json", "--only", "tgpt")
        payload_tgpt = json.loads(proc_tgpt.stdout)
        check(
            "--only tgpt scans only the tgpt config folder",
            all(
                "tgpt" in Path(f["path"]).parts
                for f in payload_tgpt["findings"]
            )
            and len(payload_tgpt["findings"]) > 0,
        )

        proc_hermes = run_cli(home, "--json", "--only", "hermes")
        payload_hermes = json.loads(proc_hermes.stdout)
        check(
            "--only hermes scans only the Hermes Agent folder",
            all(
                ".hermes" in Path(f["path"]).parts
                for f in payload_hermes["findings"]
            )
            and len(payload_hermes["findings"]) > 0,
        )

        proc_anythingllm = run_cli(home, "--json", "--only", "anythingllm")
        payload_anythingllm = json.loads(proc_anythingllm.stdout)
        check(
            "--only anythingllm scans only the AnythingLLM storage folder",
            all(
                "anythingllm-desktop" in Path(f["path"]).parts
                for f in payload_anythingllm["findings"]
            )
            and len(payload_anythingllm["findings"]) > 0,
        )

        proc_amazonq = run_cli(home, "--json", "--only", "amazonq")
        payload_amazonq = json.loads(proc_amazonq.stdout)
        check(
            "--only amazonq scans only .aws/amazonq",
            all("amazonq" in Path(f["path"]).parts for f in payload_amazonq["findings"])
            and len(payload_amazonq["findings"]) > 0,
        )

        proc_shellgpt = run_cli(home, "--json", "--only", "shellgpt")
        payload_shellgpt = json.loads(proc_shellgpt.stdout)
        check(
            "--only shellgpt scans only .config/shell_gpt",
            all("shell_gpt" in Path(f["path"]).parts for f in payload_shellgpt["findings"])
            and len(payload_shellgpt["findings"]) > 0,
        )

        proc_gptme = run_cli(home, "--json", "--only", "gptme")
        payload_gptme = json.loads(proc_gptme.stdout)
        check(
            "--only gptme scans only gptme stores",
            all("gptme" in Path(f["path"]).parts for f in payload_gptme["findings"])
            and len(payload_gptme["findings"]) > 0,
        )

        proc_mods = run_cli(home, "--json", "--only", "mods")
        payload_mods = json.loads(proc_mods.stdout)
        check(
            "--only mods scans only mods stores",
            all("mods" in Path(f["path"]).parts for f in payload_mods["findings"])
            and len(payload_mods["findings"]) > 0,
        )

        proc_fabric = run_cli(home, "--json", "--only", "fabric")
        payload_fabric = json.loads(proc_fabric.stdout)
        check(
            "--only fabric scans only fabric stores",
            all("fabric" in Path(f["path"]).parts for f in payload_fabric["findings"])
            and len(payload_fabric["findings"]) > 0,
        )

        proc_kilo = run_cli(home, "--json", "--only", "kilo")
        payload_kilo = json.loads(proc_kilo.stdout)
        check(
            "--only kilo scans only kilo stores",
            all("kilo" in Path(f["path"]).parts for f in payload_kilo["findings"])
            and len(payload_kilo["findings"]) > 0,
        )

        proc_augment = run_cli(home, "--json", "--only", "augment")
        payload_augment = json.loads(proc_augment.stdout)
        check(
            "--only augment scans only .augment",
            all(".augment" in Path(f["path"]).parts for f in payload_augment["findings"])
            and len(payload_augment["findings"]) > 0,
        )

        proc_oi = run_cli(home, "--json", "--only", "openinterpreter")
        payload_oi = json.loads(proc_oi.stdout)
        check(
            "--only openinterpreter scans only openinterpreter stores",
            all(
                ".openinterpreter" in Path(f["path"]).parts
                or "open-interpreter" in Path(f["path"]).parts
                for f in payload_oi["findings"]
            )
            and len(payload_oi["findings"]) > 0,
        )

        proc_cline = run_cli(home, "--json", "--only", "cline")
        payload_cline = json.loads(proc_cline.stdout)
        check(
            "--only cline scans only .cline",
            all(".cline" in Path(f["path"]).parts for f in payload_cline["findings"])
            and len(payload_cline["findings"]) > 0,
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
