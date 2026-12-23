"""Part C: tracked .env / key files, and the gitleaks wrapper (which must never print a value)."""

import json
import os
import random
import shutil
import string
import subprocess
import sys
from pathlib import Path

import pytest

import common
import run
import secret_checks
from common import Scope, build_scope, parse_config
from secret_checks import is_env_file, parse_gitleaks_report, run_gitleaks

posix_only = pytest.mark.skipif(sys.platform == "win32", reason="uses a shell-script stand-in for gitleaks")
needs_gitleaks = pytest.mark.skipif(shutil.which("gitleaks") is None, reason="gitleaks is not installed")

# The header line of a PEM private key, with no key material after it.
PEM_HEADER = "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA-not-a-real-key\n-----END OPENSSH PRIVATE KEY-----\n"


def git(cwd, *args):
    subprocess.run(["git", "-c", "user.email=t@t", "-c", "user.name=t", *args], cwd=cwd, check=True, capture_output=True)


def head(cwd):
    return common.git(cwd, "rev-parse", "HEAD").strip()


def fake_token():
    """A random GitHub-PAT-shaped string. Not a credential: generated here, valid nowhere."""
    return "ghp_" + "".join(random.SystemRandom().choices(string.ascii_letters + string.digits, k=36))


# -- tracked files -----------------------------------------------------------------------------


@pytest.mark.parametrize(
    "name,expected",
    [
        (".env", True),
        (".env.local", True),
        (".env.production", True),
        (".envrc", True),
        (".env.example", False),
        (".env.production.sample", False),
        (".env.template", False),
        ("env.ts", False),
        ("config.env", False),
    ],
)
def test_env_file_names(name, expected):
    assert is_env_file(name) is expected


@pytest.fixture
def repo(tmp_path):
    git(tmp_path, "init", "-q", "-b", "main")
    (tmp_path / "README.md").write_text("hi\n")
    git(tmp_path, "add", ".")
    git(tmp_path, "commit", "-qm", "base")
    return tmp_path


def test_tracked_env_and_key_files_are_found_full_scan(repo):
    (repo / ".env").write_text("A=1\n")
    (repo / "app").mkdir()
    (repo / "app" / ".env.local").write_text("A=1\n")
    (repo / ".env.example").write_text("A=\n")
    (repo / "id_rsa").write_text(PEM_HEADER)
    (repo / "id_rsa.pub").write_text("ssh-rsa AAAA user\n")
    (repo / "server.pem").write_text(PEM_HEADER.replace("OPENSSH PRIVATE", "RSA PRIVATE"))
    (repo / "cert.pem").write_text("-----BEGIN CERTIFICATE-----\nMII\n-----END CERTIFICATE-----\n")
    (repo / "release.keystore").write_bytes(b"\xfe\xed\xfe\xed")
    (repo / "notes.key").write_text("just a note\n")
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "add")
    found = secret_checks.check_tracked_files(repo, Scope(full=True), parse_config(""))
    assert {(f.rule, f.path) for f in found} == {
        ("tracked-env-file", ".env"),
        ("tracked-env-file", "app/.env.local"),
        ("tracked-private-key", "id_rsa"),
        ("tracked-private-key", "server.pem"),
        ("tracked-private-key", "release.keystore"),
    }
    assert all(f.line == 0 and f.severity == "error" for f in found)


def test_pull_request_scope_reports_only_touched_files(repo):
    (repo / ".env").write_text("OLD=1\n")
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "legacy env")
    base = head(repo)
    (repo / "x.txt").write_text("x\n")
    (repo / ".env.staging").write_text("B=2\n")
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "pr")
    scope = build_scope(repo, base, head(repo), full_scan=False)
    found = secret_checks.check_tracked_files(repo, scope, parse_config(""))
    assert [f.path for f in found] == [".env.staging"]  # the old .env is the backlog, not this change


def test_allow_list_and_excludes_apply(repo):
    (repo / "test" / "fixtures").mkdir(parents=True)
    (repo / "test" / "fixtures" / "id_rsa").write_text(PEM_HEADER)
    (repo / ".env").write_text("A=1\n")
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "add")
    cfg = parse_config(
        "allow:\n  - {rule: tracked-private-key, paths: ['test/fixtures/'], reason: a throwaway test key}\n"
        "exclude-paths: ['.env']\n"
    )
    assert secret_checks.check_tracked_files(repo, Scope(full=True), cfg) == []


def test_key_file_check_never_reads_content_into_a_finding(repo):
    (repo / "id_ed25519").write_text(PEM_HEADER)
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "k")
    f = secret_checks.check_tracked_files(repo, Scope(full=True), parse_config(""))[0]
    assert "AAAA-not-a-real-key" not in f.advice + f.detail


# -- the gitleaks report ----------------------------------------------------------------------


def test_report_parsing_ignores_every_field_that_could_hold_a_value():
    marker = "VALUE-THAT-MUST-NOT-APPEAR"
    report = [
        {
            "RuleID": "github-pat", "File": "src/a.ts", "StartLine": 3, "Commit": "0123456789abcdef0123456789abcdef01234567",
            "Secret": marker, "Match": marker, "Line": marker, "Author": marker, "Email": marker, "Message": marker,
            "Description": marker,
        }
    ]  # fmt: skip
    import tempfile

    with tempfile.TemporaryDirectory() as tmp:
        p = Path(tmp) / "r.json"
        p.write_text(json.dumps(report))
        found = parse_gitleaks_report(p, parse_config(""))
    assert len(found) == 1
    f = found[0]
    assert (f.rule, f.path, f.line) == ("gitleaks:github-pat", "src/a.ts", 3)
    assert "01234567" in f.advice
    assert marker not in repr(f)


def test_a_hostile_rule_id_or_commit_is_not_passed_through(tmp_path):
    p = tmp_path / "r.json"
    p.write_text(json.dumps([{"RuleID": "x\n::error::injected", "File": "a.ts", "StartLine": 1, "Commit": "zz; rm -rf"}]))
    f = parse_gitleaks_report(p, parse_config(""))[0]
    assert f.rule == "gitleaks:unknown"
    assert "rm -rf" not in f.advice


def test_report_findings_respect_exclude_and_allow(tmp_path):
    p = tmp_path / "r.json"
    p.write_text(json.dumps([{"RuleID": "r", "File": "fixtures/a.ts", "StartLine": 1, "Commit": "abc"}, {"RuleID": "r", "File": "src/b.ts", "StartLine": 1, "Commit": "abc"}]))
    cfg = parse_config("exclude-paths: ['fixtures/']\n")
    assert [f.path for f in parse_gitleaks_report(p, cfg)] == ["src/b.ts"]


# -- running gitleaks: a stand-in binary proves what the wrapper does and never echoes ---------


def _fake(tmp_path, body):
    script = tmp_path / "gitleaks"
    script.write_text("#!/bin/sh\n" + body)
    script.chmod(0o755)
    return str(script)


@posix_only
def test_wrapper_passes_redact_and_the_commit_range_and_discards_output(repo, tmp_path, capsys):
    base = head(repo)
    (repo / "a.txt").write_text("a\n")
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "pr")
    scope = build_scope(repo, base, head(repo), full_scan=False)
    argfile = tmp_path / "args.txt"
    marker = "SECRET-LOOKING-OUTPUT"
    binary = _fake(
        tmp_path,
        f'''
if [ "$1" = "version" ]; then echo 8.30.1; exit 0; fi
printf '%s\\n' "$@" > "{argfile}"
echo "Finding: {marker}"; echo "Secret: {marker}" >&2
# find --report-path
while [ $# -gt 0 ]; do if [ "$1" = "--report-path" ]; then out="$2"; fi; shift; done
echo '[{{"RuleID":"github-pat","File":"a.txt","StartLine":1,"Commit":"abcdef012345","Secret":"{marker}"}}]' > "$out"
exit 0
''',
    )
    res = run_gitleaks(repo, scope, parse_config(""), binary)
    args = argfile.read_text().split("\n")
    assert "--redact" in args
    assert f"{base}..{head(repo)}" in args
    assert "--exit-code" in args and args[args.index("--exit-code") + 1] == "0"
    assert len(res.findings) == 1 and res.errors == []
    out = capsys.readouterr()
    assert marker not in out.out + out.err
    assert marker not in repr(res)


@posix_only
def test_a_failing_gitleaks_is_a_tool_error_that_quotes_nothing(repo, tmp_path):
    marker = "SECRET-LOOKING-STDERR"
    binary = _fake(tmp_path, f'if [ "$1" = "version" ]; then echo 8.30.1; exit 0; fi\necho "{marker}" >&2\necho "{marker}"\nexit 2\n')
    base = head(repo)
    (repo / "a.txt").write_text("a\n")
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "pr")
    res = run_gitleaks(repo, build_scope(repo, base, head(repo), False), parse_config(""), binary)
    assert res.findings == []
    assert len(res.errors) == 1 and "status 2" in res.errors[0]
    assert marker not in repr(res)


def test_a_missing_binary_is_a_tool_error(repo):
    res = run_gitleaks(repo, Scope(full=True), parse_config(""), "/nonexistent/gitleaks")
    assert res.errors and not res.findings


@posix_only
def test_a_pull_request_head_that_is_not_in_the_checkout_is_reported(repo, tmp_path):
    binary = _fake(tmp_path, 'if [ "$1" = "version" ]; then echo 8.30.1; exit 0; fi\nexit 0\n')
    scope = Scope(full=False, base=head(repo), head="HEAD", pr_head="1" * 40)
    res = run_gitleaks(repo, scope, parse_config(""), binary)
    assert res.errors and "fetch-depth" in res.errors[0]


# -- the real binary ---------------------------------------------------------------------------


@needs_gitleaks
def test_real_gitleaks_scans_only_the_pull_requests_commits_and_prints_no_value(repo, tmp_path, capsys):
    old_secret, new_secret = fake_token(), fake_token()
    (repo / "old.ts").write_text(f'export const t = "{old_secret}";\n')  # in the base: not this PR's
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "legacy")
    base = head(repo)
    (repo / "src").mkdir()
    (repo / "src" / "new.ts").write_text(f'export const token = "{new_secret}";\n')
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "pr")
    scope = build_scope(repo, base, head(repo), full_scan=False)

    res = run_gitleaks(repo, scope, parse_config(""), shutil.which("gitleaks"))
    assert res.errors == []
    assert [(f.rule, f.path, f.line) for f in res.findings] == [("gitleaks:github-pat", "src/new.ts", 1)]

    # Everything the user could see: the wrapper's result, the summary and the annotation.
    summary = tmp_path / "summary.md"
    run.emit(res, "warn", str(summary), scope, heading=True)
    seen = repr(res) + summary.read_text() + capsys.readouterr().out
    assert new_secret not in seen and old_secret not in seen
    assert new_secret[4:] not in seen


@needs_gitleaks
def test_real_gitleaks_full_scan_covers_history(repo):
    secret = fake_token()
    (repo / "old.ts").write_text(f'export const t = "{secret}";\n')
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "legacy")
    res = run_gitleaks(repo, Scope(full=True), parse_config(""), shutil.which("gitleaks"))
    assert [f.path for f in res.findings] == ["old.ts"]
    assert secret not in repr(res)
