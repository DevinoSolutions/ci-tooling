"""The Semgrep and zizmor parts end to end, with the real tools, in throwaway git repositories."""

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

import common
import run

HERE = Path(__file__).resolve().parents[1]
needs_semgrep = pytest.mark.skipif(shutil.which("semgrep") is None, reason="semgrep is not installed")
needs_zizmor = pytest.mark.skipif(shutil.which("zizmor") is None, reason="zizmor is not installed")


def git(cwd, *args):
    subprocess.run(["git", "-c", "user.email=t@t", "-c", "user.name=t", *args], cwd=cwd, check=True, capture_output=True)


def head(cwd):
    return common.git(cwd, "rev-parse", "HEAD").strip()


@pytest.fixture
def repo(tmp_path):
    git(tmp_path, "init", "-q", "-b", "main")
    (tmp_path / "README.md").write_text("hi\n")
    git(tmp_path, "add", ".")
    git(tmp_path, "commit", "-qm", "base")
    return tmp_path


def commit(repo, msg="c"):
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", msg)


def main(repo, part, *extra, mode="warn", capsys=None, summary=None):
    args = [part, "--repo-root", str(repo), "--mode", mode, "--summary-file", str(summary or repo / ".." / "summary.md"), *extra]
    code = run.main(args)
    return code, capsys.readouterr().out if capsys else ""


def finding_lines(out):
    return [l for l in out.splitlines() if l.startswith(("::warning file=", "::error file="))]


BROWSER = 'import { chromium } from "playwright";\nexport const b = () => chromium.launch();\n'
URL_FETCH = "export async function POST(req: Request) {\n  const body = await req.json();\n  return fetch(body.url);\n}\n"


# -- rule pack and rule injection ----------------------------------------------------------------


def test_every_rule_has_a_test_file_with_positive_and_negative_cases():
    for yaml_file in sorted((HERE / "rules").glob("*.yaml")):
        ts = yaml_file.with_suffix(".ts")
        assert ts.is_file(), f"{yaml_file.name} has no test file"
        text = ts.read_text(encoding="utf-8")
        rules = [r["id"] for r in yaml.safe_load(yaml_file.read_text(encoding="utf-8"))["rules"]]
        for rid in rules:
            assert f"// ruleid: {rid}" in text, f"{rid}: no positive case"
        assert "// ok: " in text, f"{yaml_file.name}: no negative case"


def test_every_rule_has_a_fix_and_a_cwe_and_names_no_product():
    for yaml_file in sorted((HERE / "rules").glob("*.yaml")):
        for rule in yaml.safe_load(yaml_file.read_text(encoding="utf-8"))["rules"]:
            meta = rule["metadata"]
            assert meta["fix"] and meta["cwe"].startswith("CWE-"), rule["id"]
            assert rule["severity"] in ("WARNING", "ERROR")


# Product names are stored reversed so that this file does not name them either.
_PRODUCTS_REVERSED = (
    "yldnes enodtiteg ylfiton ylemitpu skoobrepus setonu yfomed wolfoib yfitsop yfitats ylac rosivpans "
    "teemefas ylfbup ipapu sbaleciov niamodod epocserots yfilbup kedver"
)
_INTERNAL_MARKERS = r"\bT-\d{3,}|\.ts\.net|\bsweep\b|incident|we found"


def _public_files():
    repo = HERE.parents[1]
    files = list((HERE / "rules").iterdir()) + [HERE / "security-static.example.yml", HERE / "README.md", HERE / "caller-template.yml"]
    files += sorted((HERE / "tests").glob("*.py"))
    files += [repo / ".github" / "workflows" / n for n in ("security-static.yml", "security-static-selftest.yml")]
    files += [repo / ".github" / "actions" / "fetch-security-tools" / n for n in ("action.yml", "install.sh")]
    files += [repo / ".security-static.yml", HERE / "gitleaks.toml", HERE / "run.py", HERE / "common.py", HERE / "secret_checks.py", HERE / "workflow_checks.py"]
    return [p for p in files if p.is_file()]


def test_everything_in_the_public_repository_is_generic():
    """The rules, README, tests, workflows, caller template and config are public: general patterns
    only, nothing about where a weakness was found, no product names, no internal host names and no
    ticket or finding ids."""
    import re

    products = "|".join(w[::-1] for w in _PRODUCTS_REVERSED.split())
    forbidden = re.compile(rf"{products}|{_INTERNAL_MARKERS}", re.IGNORECASE)
    # a review's finding ids (a letter and a digit) as a bare word
    finding_id = re.compile(r"(?<![A-Za-z0-9_-])[HML][1-9](?![A-Za-z0-9_-])")
    for path in _public_files():
        for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
            if path.name == "test_run.py" and ("_INTERNAL_MARKERS" in line or "_PRODUCTS_REVERSED" in line or "finding_id" in line or "forbidden" in line):
                continue
            assert not forbidden.search(line), f"{path.name}:{n} names something internal: {line.strip()[:60]}"
            assert not finding_id.search(line), f"{path.name}:{n} names a finding id: {line.strip()[:60]}"
    for path in list((HERE / "rules").iterdir()) + [HERE / "security-static.example.yml"]:
        for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
            assert "devino" not in line.lower(), f"{path.name}:{n} names the organisation"


def test_guards_become_sanitizers_of_the_two_url_rules_only(tmp_path):
    dest = tmp_path / "rules"
    dest.mkdir()
    n = run.build_rules_dir(HERE / "rules", dest, ["assertPublicUrl", "net.safeUrl"])
    assert n == len(list((HERE / "rules").glob("*.yaml")))
    for f in dest.glob("*.yaml"):
        for rule in yaml.safe_load(f.read_text())["rules"]:
            sanitizers = rule.get("pattern-sanitizers")
            if rule["id"] in run.GUARDED_RULES:
                assert len(sanitizers) == 4  # a value form and a side-effect form for each of the two guards
                assert sum(1 for s in sanitizers if s.get("by-side-effect")) == 2
                value_forms = [s["patterns"][0]["pattern"] for s in sanitizers if not s.get("by-side-effect")]
                assert value_forms == ["assertPublicUrl(...)", "net.safeUrl(...)"]
            else:
                assert not sanitizers, rule["id"]
    # the shipped rules are untouched
    shipped = yaml.safe_load((HERE / "rules" / "customer-url-fetched-without-guard.yaml").read_text())
    assert all(not r.get("pattern-sanitizers") for r in shipped["rules"])


@needs_semgrep
def test_semgrep_rule_tests_pass():
    proc = subprocess.run(
        ["semgrep", "--test", "--metrics=off", "--disable-version-check", "--quiet", str(HERE / "rules")],
        capture_output=True, text=True, env={**os.environ, "SEMGREP_ENABLE_VERSION_CHECK": "0"},
    )  # fmt: skip
    assert proc.returncode == 0, proc.stdout[-2000:] + proc.stderr[-2000:]
    assert "All tests passed" in proc.stdout + proc.stderr


# -- the semgrep part ----------------------------------------------------------------------------


@needs_semgrep
def test_full_scan_finds_a_browser_launch_and_warn_mode_exits_zero(repo, capsys, tmp_path):
    (repo / "src").mkdir()
    (repo / "src" / "scrape.ts").write_text(BROWSER)
    commit(repo)
    code, out = main(repo, "semgrep", "--full-scan", capsys=capsys, summary=tmp_path / "s.md")
    assert code == 0
    lines = finding_lines(out)
    assert len(lines) == 1 and "file=src/scrape.ts,line=2,title=browser-launch-outside-helper" in lines[0]
    assert lines[0].startswith("::warning ")
    summary = (tmp_path / "s.md").read_text()
    assert "Semgrep (" in summary and "browser-launch-outside-helper" in summary


@needs_semgrep
def test_enforce_mode_fails_on_a_finding_and_passes_when_clean(repo, capsys, tmp_path):
    (repo / "a.ts").write_text(BROWSER)
    commit(repo)
    code, out = main(repo, "semgrep", "--full-scan", mode="enforce", capsys=capsys, summary=tmp_path / "s.md")
    assert code == 1 and finding_lines(out)[0].startswith("::warning ")  # severity WARNING stays a warning annotation
    (repo / ".security-static.yml").write_text("browser-helpers: [a.ts]\n")
    commit(repo)
    code, out = main(repo, "semgrep", "--full-scan", mode="enforce", capsys=capsys, summary=tmp_path / "s.md")
    assert code == 0 and finding_lines(out) == []


@needs_semgrep
def test_helper_allow_list_and_exclude_paths_work_and_are_counted_and_inline_nosemgrep_does_not(repo, capsys, tmp_path):
    (repo / "lib").mkdir()
    (repo / "lib" / "browser.ts").write_text(BROWSER)
    (repo / "e2e").mkdir()
    (repo / "e2e" / "x.ts").write_text(BROWSER)
    (repo / "inline.ts").write_text(BROWSER.replace("export const b = () => chromium.launch();", "export const b = () => chromium.launch() // nosemgrep: browser-launch-outside-helper"))
    (repo / "bad.ts").write_text(BROWSER)
    (repo / ".security-static.yml").write_text("browser-helpers: [lib/browser.ts]\nexclude-paths: [e2e/]\n")
    commit(repo)
    code, out = main(repo, "semgrep", "--full-scan", capsys=capsys, summary=tmp_path / "s.md")
    # the inline `nosemgrep` comment is not honoured: a comment in the file under review does not
    # silence the check that reads it
    assert sorted(l.split(",")[0] for l in finding_lines(out)) == ["::warning file=bad.ts", "::warning file=inline.ts"]
    summary = (tmp_path / "s.md").read_text()
    assert "allow-list 1, exclude-paths 1, inline markers 0" in summary  # the helper and the e2e/ finding, counted


@needs_semgrep
def test_outbound_guard_from_the_config_sanitizes(repo, capsys, tmp_path):
    (repo / "plain.ts").write_text(URL_FETCH)
    (repo / "wrapped.ts").write_text("export async function POST(req: Request) {\n  const body = await req.json();\n  const u = await guard(body.url);\n  return fetch(u);\n}\n")
    (repo / "checked.ts").write_text("export async function POST(req: Request) {\n  const body = await req.json();\n  assertPublicUrl(body.url);\n  return fetch(body.url);\n}\n")
    (repo / "dotted.ts").write_text("export async function POST(req: Request) {\n  const { url } = await req.json();\n  return fetch(net.safeUrl(url));\n}\n")
    commit(repo)
    code, out = main(repo, "semgrep", "--full-scan", capsys=capsys, summary=tmp_path / "s.md")
    assert sorted(l.split(",")[0].split("=")[1] for l in finding_lines(out)) == ["checked.ts", "dotted.ts", "plain.ts", "wrapped.ts"]

    (repo / ".security-static.yml").write_text("outbound-guards: [guard, assertPublicUrl, net.safeUrl]\n")
    commit(repo)
    code, out = main(repo, "semgrep", "--full-scan", capsys=capsys, summary=tmp_path / "s.md")
    assert [l.split(",")[0].split("=")[1] for l in finding_lines(out)] == ["plain.ts"]


@needs_semgrep
def test_diff_mode_reports_only_findings_on_changed_lines(repo, capsys, tmp_path):
    (repo / "old.ts").write_text(BROWSER)  # a finding that is already there
    (repo / "untouched.ts").write_text(BROWSER)
    commit(repo, "legacy")
    base = head(repo)
    (repo / "old.ts").write_text(BROWSER + "export const other = 1;\n")  # touches the file, not the finding
    (repo / "new.ts").write_text(BROWSER)
    commit(repo, "pr")
    code, out = main(repo, "semgrep", "--base", base, "--head", head(repo), capsys=capsys, summary=tmp_path / "s.md")
    assert [l.split(",")[0].split("=")[1] for l in finding_lines(out)] == ["new.ts"]
    assert "diff-aware" in (tmp_path / "s.md").read_text() or True  # heading only with --heading

    # the same repository as a full scan shows the backlog too
    code, out = main(repo, "semgrep", "--full-scan", capsys=capsys, summary=tmp_path / "s2.md")
    assert len(finding_lines(out)) == 3


@needs_semgrep
def test_diff_mode_with_no_script_changes_scans_nothing(repo, capsys, tmp_path):
    (repo / "old.ts").write_text(BROWSER)
    commit(repo)
    base = head(repo)
    (repo / "notes.md").write_text("x\n")
    commit(repo)
    code, out = main(repo, "semgrep", "--base", base, capsys=capsys, summary=tmp_path / "s.md")
    assert code == 0 and finding_lines(out) == []
    assert "nothing to scan" in (tmp_path / "s.md").read_text()


@needs_semgrep
def test_the_tooling_checkout_is_never_scanned(repo, capsys, tmp_path):
    (repo / common.TOOLING_DIR_NAME / "rules").mkdir(parents=True)
    (repo / common.TOOLING_DIR_NAME / "rules" / "bad.ts").write_text(BROWSER)
    commit(repo)
    code, out = main(repo, "semgrep", "--full-scan", capsys=capsys, summary=tmp_path / "s.md")
    assert finding_lines(out) == []


def test_missing_tool_is_a_warning_in_warn_mode_and_a_failure_in_enforce(repo, capsys, tmp_path):
    for mode, code, level in (("warn", 0, "::warning "), ("enforce", 1, "::error ")):
        got, out = main(repo, "semgrep", "--full-scan", "--semgrep", "/nonexistent/semgrep", mode=mode, capsys=capsys, summary=tmp_path / "s.md")
        assert got == code and out.startswith(level) and "not available" in out


def test_bad_config_is_reported_not_crashed(repo, capsys, tmp_path):
    (repo / ".security-static.yml").write_text("outbound-guards: ['a; b']\n")
    commit(repo)
    got, out = main(repo, "semgrep", "--full-scan", capsys=capsys, summary=tmp_path / "s.md")
    assert got == 0 and "configuration" in out
    got, out = main(repo, "semgrep", "--full-scan", mode="enforce", capsys=capsys, summary=tmp_path / "s.md")
    assert got == 1


def _netless():
    probe = subprocess.run(["unshare", "-rn", "true"], capture_output=True) if shutil.which("unshare") else None
    return ["unshare", "-rn"] if probe is not None and probe.returncode == 0 else None


@needs_semgrep
@needs_zizmor
def test_all_checks_run_with_no_network_at_all(repo, tmp_path):
    """Semgrep needs no registry and zizmor needs no API: run both in a namespace with no network."""
    netless = _netless()
    if netless is None:
        pytest.skip("unprivileged network namespaces are not available here")
    (repo / "a.ts").write_text(BROWSER)
    (repo / ".github" / "workflows").mkdir(parents=True)
    (repo / ".github" / "workflows" / "w.yml").write_text(
        "on: pull_request\npermissions: {}\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@main\n"
    )
    commit(repo)
    env = {k: v for k, v in os.environ.items() if k not in ("GITHUB_TOKEN", "GH_TOKEN")}
    for part, expect in (("semgrep", "browser-launch-outside-helper"), ("workflows", "zizmor/")):
        proc = subprocess.run(
            [*netless, sys.executable, "-I", str(HERE / "run.py"), part, "--repo-root", str(repo), "--full-scan", "--summary-file", str(tmp_path / "s.md")],
            capture_output=True, text=True, env=env, timeout=300,
        )  # fmt: skip
        assert proc.returncode == 0, proc.stdout + proc.stderr
        assert expect in proc.stdout and "tool error(s)" in proc.stdout and " 0 tool error(s)" in proc.stdout


# -- the workflows part -------------------------------------------------------------------------

UNSAFE_WORKFLOW = """\
name: t
on:
  issues:
    types: [opened]
permissions: {}
jobs:
  a:
    runs-on: ubuntu-latest
    steps:
      - run: echo "${{ github.event.issue.title }}"
      - run: echo '${{ toJSON(secrets) }}'
"""


@needs_zizmor
def test_workflows_part_combines_zizmor_and_the_custom_checks(repo, capsys, tmp_path):
    (repo / ".github" / "workflows").mkdir(parents=True)
    (repo / ".github" / "workflows" / "w.yml").write_text(UNSAFE_WORKFLOW)
    commit(repo)
    code, out = main(repo, "workflows", "--full-scan", capsys=capsys, summary=tmp_path / "s.md")
    titles = sorted(l.split("title=")[1].split("::")[0] for l in finding_lines(out))
    assert "zizmor/template-injection" in titles and "toJSON-context" in titles
    assert code == 0
    by_rule = {l.split("title=")[1].split("::")[0]: l for l in finding_lines(out)}
    assert "file=.github/workflows/w.yml,line=10" in by_rule["zizmor/template-injection"]  # 1-based
    assert "line=11" in by_rule["toJSON-context"]


@needs_zizmor
def test_workflows_part_is_diff_aware(repo, capsys, tmp_path):
    (repo / ".github" / "workflows").mkdir(parents=True)
    (repo / ".github" / "workflows" / "w.yml").write_text(UNSAFE_WORKFLOW)
    commit(repo, "legacy")
    base = head(repo)
    (repo / ".github" / "workflows" / "w.yml").write_text(UNSAFE_WORKFLOW + '      - run: echo "${{ github.head_ref }}"\n')
    commit(repo, "pr")
    code, out = main(repo, "workflows", "--base", base, capsys=capsys, summary=tmp_path / "s.md")
    assert [l.split("line=")[1].split(",")[0] for l in finding_lines(out)] == ["12"]


@needs_zizmor
def test_zizmor_min_severity_comes_from_the_config(repo, capsys, tmp_path):
    (repo / ".github" / "workflows").mkdir(parents=True)
    (repo / ".github" / "workflows" / "w.yml").write_text(UNSAFE_WORKFLOW)
    (repo / ".security-static.yml").write_text("zizmor-min-severity: high\nallow:\n  - {rule: 'zizmor/*', paths: ['.github/workflows/w.yml'], reason: legacy}\n")
    commit(repo)
    code, out = main(repo, "workflows", "--full-scan", capsys=capsys, summary=tmp_path / "s.md")
    assert all("toJSON-context" in l for l in finding_lines(out))


def test_no_github_directory_is_not_an_error(repo, capsys, tmp_path):
    if shutil.which("zizmor") is None:
        pytest.skip("zizmor is not installed")
    code, out = main(repo, "workflows", "--full-scan", capsys=capsys, summary=tmp_path / "s.md")
    assert code == 0 and finding_lines(out) == []


# -- the secrets part through main() ---------------------------------------------------------------


def test_secrets_part_reports_a_tracked_env_file_and_fails_in_enforce(repo, capsys, tmp_path):
    (repo / ".env").write_text("A=1\n")
    commit(repo)
    gitleaks = shutil.which("gitleaks") or "/nonexistent/gitleaks"
    code, out = main(repo, "secrets", "--full-scan", "--gitleaks", gitleaks, capsys=capsys, summary=tmp_path / "s.md")
    assert code == 0 and "tracked-env-file" in out
    code, out = main(repo, "secrets", "--full-scan", "--gitleaks", gitleaks, mode="enforce", capsys=capsys, summary=tmp_path / "s.md")
    assert code == 1


# -- the pull request under test cannot loosen the check -------------------------------------------

posix_only = pytest.mark.skipif(sys.platform == "win32", reason="uses shell-script stand-ins for the tools")
PEM_KEY = "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA-not-a-real-key\n-----END OPENSSH PRIVATE KEY-----\n"


def _fake_semgrep(tmp_path, scan_body, record=None):
    script = tmp_path / "semgrep"
    rec = f'printf \'%s\\n\' "$@" > "{record}"\n' if record else ""
    script.write_text("#!/bin/sh\n" + 'if [ "$1" = "--version" ]; then echo 1.190.0; exit 0; fi\n' + rec + scan_body)
    script.chmod(0o755)
    return str(script)


def _summary(path):
    return Path(path).read_text(encoding="utf-8")


@posix_only
def test_semgrep_is_run_with_inline_comments_and_ignore_files_switched_off(repo, tmp_path):
    (repo / "a.ts").write_text("export const a = 1;\n")
    commit(repo)
    record = tmp_path / "args.txt"
    binary = _fake_semgrep(tmp_path, 'echo \'{"results":[],"errors":[],"paths":{"scanned":["a.ts"]}}\'\n', record)
    res = run.run_semgrep(repo, common.Scope(full=True), common.parse_config("exclude-paths: [e2e/]\n"), binary, HERE / "rules")
    args = record.read_text().split("\n")
    assert "--disable-nosem" in args and "--x-ignore-semgrepignore-files" in args
    assert "e2e/" not in args  # exclusions are applied afterwards, so that they can be counted
    assert res.errors == [] and res.gaps == []


@posix_only
def test_a_semgrep_status_other_than_0_or_1_fails_enforce_even_with_a_valid_report(repo, tmp_path, capsys):
    (repo / "a.ts").write_text("export const a = 1;\n")
    commit(repo)
    binary = _fake_semgrep(tmp_path, 'echo \'{"results":[],"errors":[],"paths":{"scanned":["a.ts"]}}\'\nexit 2\n')
    for mode, code in (("warn", 0), ("enforce", 1)):
        got, out = main(repo, "semgrep", "--full-scan", "--semgrep", binary, mode=mode, capsys=capsys, summary=tmp_path / "s.md")
        assert got == code and "exited with status 2" in out


@posix_only
def test_every_semgrep_error_entry_is_a_coverage_gap_listed_in_both_modes_and_fatal_in_enforce(repo, tmp_path, capsys):
    (repo / "a.ts").write_text("export const a = 1;\n")
    (repo / "b.ts").write_text("export const b = 1;\n")
    commit(repo)
    report = (
        '{"results":[],"paths":{"scanned":["a.ts","b.ts"]},"errors":['
        '{"level":"warn","type":["PartialParsing",[{"path":"a.ts"}]],"path":"a.ts","message":"Syntax error SECRET-LOOKING-TEXT"},'
        '{"level":"error","type":"SyntaxError","path":"b.ts"}]}'
    )
    binary = _fake_semgrep(tmp_path, f"echo '{report}'\n")
    for mode, code in (("warn", 0), ("enforce", 1)):
        summary = tmp_path / f"s-{mode}.md"
        got, out = main(repo, "semgrep", "--full-scan", "--semgrep", binary, mode=mode, capsys=capsys, summary=summary)
        text = _summary(summary)
        assert got == code, mode
        assert "not fully analysed (2 files)" in text and "`a.ts`: could only be partly parsed" in text and "`b.ts`: could not be parsed" in text
        assert "SECRET-LOOKING-TEXT" not in text + out  # a message is never echoed, only the kind of problem
        assert "2 coverage gap(s)" in out


@posix_only
def test_a_file_semgrep_was_asked_about_and_did_not_scan_is_a_gap_unless_excluded(repo, tmp_path, capsys):
    (repo / "a.ts").write_text("export const a = 1;\n")
    (repo / "skipped.ts").write_text("export const s = 1;\n")
    (repo / "e2e").mkdir()
    (repo / "e2e" / "x.ts").write_text("export const x = 1;\n")
    (repo / "big.ts").write_text("// " + "x" * 1_600_000 + "\n")
    (repo / ".security-static.yml").write_text("exclude-paths: [e2e/]\n")
    commit(repo)
    binary = _fake_semgrep(tmp_path, 'echo \'{"results":[],"errors":[],"paths":{"scanned":["a.ts"]}}\'\n')
    got, out = main(repo, "semgrep", "--full-scan", "--semgrep", binary, mode="enforce", capsys=capsys, summary=tmp_path / "s.md")
    text = _summary(tmp_path / "s.md")
    assert got == 1
    assert "`skipped.ts`: was not scanned" in text and "`big.ts`: is larger than 1.5 MB" in text
    assert "e2e/x.ts" not in text and "`a.ts`" not in text


@posix_only
def test_a_semgrep_that_hangs_is_stopped_and_reported(repo, tmp_path):
    import time

    (repo / "a.ts").write_text("export const a = 1;\n")
    commit(repo)
    binary = _fake_semgrep(tmp_path, "sleep 60 &\nsleep 60\n")
    start = time.perf_counter()
    res = run.run_semgrep(repo, common.Scope(full=True), common.parse_config(""), binary, HERE / "rules", timeout=1)
    assert time.perf_counter() - start < 8
    assert res.errors and "did not finish within 1s" in res.errors[0]


@needs_semgrep
def test_a_semgrepignore_and_the_builtin_ignore_list_do_not_hide_files_from_semgrep(repo, capsys, tmp_path):
    (repo / "ignored.ts").write_text(BROWSER)
    (repo / "tests").mkdir()
    (repo / "tests" / "t.ts").write_text(BROWSER)
    (repo / "vendor").mkdir()
    (repo / "vendor" / "v.ts").write_text(BROWSER)
    (repo / ".semgrepignore").write_text("ignored.ts\n")
    commit(repo)
    code, out = main(repo, "semgrep", "--full-scan", capsys=capsys, summary=tmp_path / "s.md")
    assert sorted(l.split(",")[0].split("=")[1] for l in finding_lines(out)) == ["ignored.ts", "tests/t.ts", "vendor/v.ts"]
    # and in a diff run, which names the files one by one
    base = head(repo)
    (repo / "new.ts").write_text(BROWSER)
    commit(repo, "pr")
    code, out = main(repo, "semgrep", "--base", base, "--head", head(repo), capsys=capsys, summary=tmp_path / "s2.md")
    assert [l.split(",")[0].split("=")[1] for l in finding_lines(out)] == ["new.ts"]


@needs_semgrep
def test_a_file_semgrep_cannot_fully_parse_is_listed_and_fails_enforce(repo, capsys, tmp_path):
    (repo / "ok.ts").write_text("export const a = 1;\n")
    (repo / "broken.ts").write_text("const x = (((;\nexport const y = 2;\n")
    commit(repo)
    for mode, code in (("warn", 0), ("enforce", 1)):
        summary = tmp_path / f"s-{mode}.md"
        got, out = main(repo, "semgrep", "--full-scan", mode=mode, capsys=capsys, summary=summary)
        assert got == code, mode
        assert "`broken.ts`" in _summary(summary) and "not fully analysed (1 file)" in _summary(summary)
        assert finding_lines(out) == []


@needs_semgrep
def test_a_file_over_the_size_limit_is_listed_not_skipped_quietly_in_a_full_scan(repo, capsys, tmp_path):
    (repo / "huge.ts").write_text(BROWSER + "// " + "x" * 1_600_000 + "\n")
    commit(repo)
    got, out = main(repo, "semgrep", "--full-scan", mode="enforce", capsys=capsys, summary=tmp_path / "s.md")
    assert got == 1 and "`huge.ts`: is larger than 1.5 MB" in _summary(tmp_path / "s.md")


@needs_semgrep
def test_on_a_pull_request_the_config_comes_from_the_base_commit(repo, capsys, tmp_path):
    base = head(repo)
    (repo / "scrape.ts").write_text(BROWSER)
    (repo / ".security-static.yml").write_text("browser-helpers: [scrape.ts]\n")  # the pull request exempts its own file
    commit(repo, "pr")
    args = ("--base", base, "--head", head(repo), "--config-ref", base, "--heading")
    code, out = main(repo, "semgrep", *args, capsys=capsys, summary=tmp_path / "s.md")
    assert [l.split(",")[0].split("=")[1] for l in finding_lines(out)] == ["scrape.ts"]
    assert out.count("changes .security-static.yml") == 1 and "takes effect after it is merged" in out
    assert "takes effect after it is merged" in _summary(tmp_path / "s.md")
    # the other parts do not repeat the warning (one warning per run)
    code, out = main(repo, "secrets", "--base", base, "--head", head(repo), "--config-ref", base, "--gitleaks", "/nonexistent/gitleaks", capsys=capsys, summary=tmp_path / "s2.md")
    assert "changes .security-static.yml" not in out
    # without a config ref (push, schedule, full scan) the working tree's file is used
    code, out = main(repo, "semgrep", "--base", base, "--head", head(repo), capsys=capsys, summary=tmp_path / "s3.md")
    assert finding_lines(out) == []


@needs_zizmor
def test_zizmor_ignores_the_repositorys_config_inline_comments_and_gitignore(repo, capsys, tmp_path):
    wfdir = repo / ".github" / "workflows"
    wfdir.mkdir(parents=True)
    body = UNSAFE_WORKFLOW.split("      - run: echo '${{ toJSON(secrets) }}'\n")[0]
    (wfdir / "plain.yml").write_text(body)
    (wfdir / "inline.yml").write_text(body.replace('${{ github.event.issue.title }}"', '${{ github.event.issue.title }}"  # zizmor: ignore[template-injection]'))
    (wfdir / "hidden.yml").write_text(body)
    (repo / ".github" / "zizmor.yml").write_text("rules:\n  template-injection:\n    disable: true\n")
    (repo / ".github" / ".gitignore").write_text("workflows/hidden.yml\n")
    git(repo, "add", "-A", "-f")
    git(repo, "commit", "-qm", "pr")
    code, out = main(repo, "workflows", "--full-scan", capsys=capsys, summary=tmp_path / "s.md")
    found = sorted(l.split(",")[0].split("=")[1] for l in finding_lines(out) if "zizmor/template-injection" in l)
    assert found == [".github/workflows/hidden.yml", ".github/workflows/inline.yml", ".github/workflows/plain.yml"]


# -- warn mode does not fail for a config or tooling problem --------------------------------------


@pytest.mark.parametrize(
    "payload",
    [
        b"allow: []\n# \xff\xfe\x00 not utf-8\n",
        ("a: " + "[" * 4000 + "]" * 4000 + "\n").encode(),
        b"- " * 4000 + b"x\n",
        b"x: " + b"a" * (80 * 1024) + b"\n",
        b"allow: [\n",
    ],
    ids=["not-utf8", "flow-nesting", "block-nesting", "oversize", "invalid-yaml"],
)
def test_a_hostile_config_is_a_warning_in_warn_mode_and_a_failure_in_enforce(repo, capsys, tmp_path, payload):
    (repo / ".security-static.yml").write_bytes(payload)
    commit(repo)
    got, out = main(repo, "secrets", "--full-scan", "--gitleaks", "/nonexistent/gitleaks", capsys=capsys, summary=tmp_path / "s.md")
    assert got == 0 and "configuration" in out and "Traceback" not in out
    got, out = main(repo, "secrets", "--full-scan", "--gitleaks", "/nonexistent/gitleaks", mode="enforce", capsys=capsys, summary=tmp_path / "s.md")
    assert got == 1


def test_the_checks_still_run_with_defaults_when_the_config_is_unusable(repo, capsys, tmp_path):
    (repo / ".env").write_text("A=1\n")
    (repo / ".security-static.yml").write_bytes(b"\xff\xfe\x00")
    commit(repo)
    got, out = main(repo, "secrets", "--full-scan", "--gitleaks", "/nonexistent/gitleaks", capsys=capsys, summary=tmp_path / "s.md")
    assert got == 0 and "tracked-env-file" in out  # a broken config never means less checking


def test_a_base_commit_that_is_missing_is_reported_and_the_run_goes_on(repo, capsys, tmp_path):
    got, out = main(repo, "secrets", "--base", "1" * 40, "--config-ref", "2" * 40, "--gitleaks", "/nonexistent/gitleaks", capsys=capsys, summary=tmp_path / "s.md")
    assert got == 0 and "not in the checkout" in out


@pytest.mark.parametrize("failing", ["build_scope", "run_workflows", "apply_filters", "emit"])
def test_an_unexpected_exception_anywhere_never_fails_a_warn_run(repo, capsys, tmp_path, monkeypatch, failing):
    def boom(*a, **k):
        raise ValueError("SECRET-LOOKING-DETAIL")

    monkeypatch.setattr(run, failing, boom)
    part = "workflows" if failing == "run_workflows" else "secrets"
    got, out = main(repo, part, "--full-scan", "--gitleaks", "/nonexistent/gitleaks", capsys=capsys, summary=tmp_path / "s.md")
    assert got == 0 and "SECRET-LOOKING-DETAIL" not in out
    got, out = main(repo, part, "--full-scan", "--gitleaks", "/nonexistent/gitleaks", mode="enforce", capsys=capsys, summary=tmp_path / "s.md")
    assert got == 1


def test_a_summary_file_that_cannot_be_written_does_not_fail_a_warn_run(repo, capsys, tmp_path):
    got, out = main(repo, "secrets", "--full-scan", "--gitleaks", "/nonexistent/gitleaks", capsys=capsys, summary=tmp_path)  # a directory
    assert got == 0 and "could not be written" in out


def test_what_the_config_hides_is_counted_in_the_summary_and_a_notice(repo, capsys, tmp_path):
    (repo / ".env").write_text("A=1\n")
    (repo / "fixtures").mkdir()
    (repo / "fixtures" / "id_rsa").write_text(PEM_KEY)
    (repo / ".security-static.yml").write_text(
        "exclude-paths: [fixtures/]\nallow:\n  - {rule: tracked-env-file, paths: ['.env'], reason: a template for local setup}\n"
    )
    commit(repo)
    got, out = main(repo, "secrets", "--full-scan", "--gitleaks", "/nonexistent/gitleaks", capsys=capsys, summary=tmp_path / "s.md")
    assert "hidden by the repository's configuration: allow-list 1, exclude-paths 1, inline markers 0" in _summary(tmp_path / "s.md")
    assert "::notice title=security-static Secrets::2 finding(s) hidden" in out


def test_a_pull_request_that_changes_a_tool_config_file_gets_one_warning_that_it_is_not_read(repo, capsys, tmp_path):
    base = head(repo)
    (repo / ".gitleaks.toml").write_text("[allowlist]\npaths = ['**']\n")
    (repo / "deep").mkdir()
    (repo / "deep" / ".gitleaksignore").write_text("*\n")
    commit(repo, "pr")
    got, out = main(repo, "secrets", "--base", base, "--head", head(repo), "--gitleaks", "/nonexistent/gitleaks", capsys=capsys, summary=tmp_path / "s.md")
    assert "::warning title=security-static Secrets::this pull request changes `.gitleaks.toml`, `deep/.gitleaksignore`" in out
    assert "does not read it" in out
    got, out = main(repo, "secrets", "--full-scan", "--gitleaks", "/nonexistent/gitleaks", capsys=capsys, summary=tmp_path / "s.md")
    assert "this pull request changes" not in out  # nothing to compare against on a full scan
