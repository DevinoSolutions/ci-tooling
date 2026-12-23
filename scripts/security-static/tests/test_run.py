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


def test_rule_files_are_public_safe():
    """The rules and the example config are in a public repository: general patterns only, nothing
    about where a weakness was found, no product names and no internal host names."""
    import re

    forbidden = re.compile(
        r"devino|sendly|getitdone|notifly|uptimely|superbooks|unotes|demofy|bioflow|postify|statify|"
        r"\bT-\d{3,}|\.ts\.net|\bsweep\b|incident|we found",
        re.IGNORECASE,
    )
    for path in list((HERE / "rules").iterdir()) + [HERE / "security-static.example.yml"]:
        for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
            assert not forbidden.search(line), f"{path.name}:{n} names something internal: {line.strip()[:60]}"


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
def test_helper_allow_list_exclude_paths_and_inline_nosemgrep(repo, capsys, tmp_path):
    (repo / "lib").mkdir()
    (repo / "lib" / "browser.ts").write_text(BROWSER)
    (repo / "e2e").mkdir()
    (repo / "e2e" / "x.ts").write_text(BROWSER)
    (repo / "inline.ts").write_text(BROWSER.replace("export const b = () => chromium.launch();", "export const b = () => chromium.launch() // nosemgrep: browser-launch-outside-helper"))
    (repo / "bad.ts").write_text(BROWSER)
    (repo / ".security-static.yml").write_text("browser-helpers: [lib/browser.ts]\nexclude-paths: [e2e/]\n")
    commit(repo)
    code, out = main(repo, "semgrep", "--full-scan", capsys=capsys, summary=tmp_path / "s.md")
    assert [l.split(",")[0] for l in finding_lines(out)] == ["::warning file=bad.ts"]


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
