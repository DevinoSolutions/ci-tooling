"""The workflow, the actions and the caller template, checked as files: pins, permissions, groups.

These are the conventions the rest of the repository relies on (see ci-lint.yml and fetch-uv). They
are plain text checks so they run anywhere, with no tools installed.
"""

import re
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

HERE = Path(__file__).resolve().parents[1]
REPO = HERE.parents[1]
WORKFLOW = REPO / ".github" / "workflows" / "security-static.yml"
SELFTEST = REPO / ".github" / "workflows" / "security-static-selftest.yml"
ACTION = REPO / ".github" / "actions" / "fetch-security-tools" / "action.yml"
INSTALL = REPO / ".github" / "actions" / "fetch-security-tools" / "install.sh"
TEMPLATE = HERE / "caller-template.yml"
ALL = [WORKFLOW, SELFTEST, ACTION, TEMPLATE]


def load(path):
    return yaml.safe_load(path.read_text(encoding="utf-8"))


def code_only(path):
    """The file's text without comment lines (prose may name what the file does not do)."""
    return "\n".join(l for l in path.read_text(encoding="utf-8").splitlines() if not l.lstrip().startswith("#"))


def uses_lines(path):
    return re.findall(r"^\s*(?:-\s*)?uses:\s*(\S+)(?:\s*#\s*(.*))?$", path.read_text(encoding="utf-8"), re.MULTILINE)


@pytest.mark.parametrize("path", ALL, ids=lambda p: p.name)
def test_files_are_lf_and_parse(path):
    assert "\r" not in path.read_text(encoding="utf-8")
    assert load(path)


@pytest.mark.parametrize("path", [WORKFLOW, SELFTEST, ACTION], ids=lambda p: p.name)
def test_third_party_actions_are_pinned_by_full_sha_with_a_version_comment(path):
    for ref, comment in uses_lines(path):
        if ref.startswith("./") or ref.startswith("DevinoSolutions/ci-tooling/"):
            continue
        assert re.search(r"@[0-9a-f]{40}$", ref), f"{path.name}: {ref} is not pinned by sha"
        assert comment and re.match(r"v\d", comment.strip()), f"{path.name}: {ref} lacks a version comment"


def test_reusable_workflow_is_read_only_and_never_uses_pull_request_target():
    text = code_only(WORKFLOW)
    doc = load(WORKFLOW)
    assert doc["permissions"] == {"contents": "read"}
    assert not any("permissions" in job for job in doc["jobs"].values())
    assert "pull_request_target" not in text
    assert "secrets:" not in text and "secrets." not in text and "GITHUB_TOKEN" not in text
    assert set(doc[True]) == {"workflow_call"}  # only callable; the caller picks the event


def test_every_workflow_that_runs_on_pull_requests_is_read_only_too():
    for path in (WORKFLOW, SELFTEST, TEMPLATE):
        doc = load(path)
        assert doc["permissions"] == {"contents": "read"}, path.name
        assert "pull_request_target" not in code_only(path), path.name


def test_runner_follows_the_callers_visibility():
    job = load(WORKFLOW)["jobs"]["security-static"]
    assert "github.event.repository.private && 'ubuntu-devino' || 'ubuntu-latest'" in job["runs-on"]
    assert "inputs.runner" in job["runs-on"]
    inputs = load(WORKFLOW)[True]["workflow_call"]["inputs"]
    assert inputs["mode"]["default"] == "warn"
    assert inputs["full-scan"]["default"] is False
    assert inputs["tooling-ref"]["default"] == "main"


def _group(path):
    return load(path)["concurrency"]["group"]


def test_caller_and_reusable_cannot_share_a_concurrency_group():
    caller, reusable = _group(TEMPLATE), _group(WORKFLOW)
    assert "github.workflow" not in caller and "github.workflow" not in reusable
    assert caller != reusable
    # evaluated with the same repository and ref on both sides, the strings must still differ
    fill = lambda g: g.replace("${{ github.repository }}", "o/r").replace("${{ github.ref }}", "refs/heads/x")
    assert fill(caller) != fill(reusable)


def test_cancel_in_progress_keeps_main_and_dev_runs():
    for path in (WORKFLOW, TEMPLATE):
        expr = load(path)["concurrency"]["cancel-in-progress"]
        assert 'refs/heads/main' in expr and 'refs/heads/dev' in expr


def test_template_is_warn_mode_with_no_secrets_and_calls_the_public_workflow():
    doc = load(TEMPLATE)
    job = doc["jobs"]["security-static"]
    assert job["uses"] == "DevinoSolutions/ci-tooling/.github/workflows/security-static.yml@main"
    assert job["with"]["mode"] == "warn"
    assert "secrets" not in job
    assert doc[True] == {"pull_request": None}  # the optional schedule is commented out


def test_template_is_clean_under_the_org_ci_lint():
    import importlib.util

    spec = importlib.util.spec_from_file_location("ci_lint_lint", REPO / "scripts" / "ci-lint" / "lint.py")
    lint = importlib.util.module_from_spec(spec)
    sys.modules["ci_lint_lint"] = lint  # dataclasses look the module up by name
    spec.loader.exec_module(lint)
    for path in (TEMPLATE, WORKFLOW, SELFTEST):
        found = lint.lint_text(str(path), path.read_text(encoding="utf-8"))
        errors = [f for f in found if f.severity == "error"]
        assert errors == [], f"{path.name}: {errors}"


def test_the_run_steps_use_only_inputs_through_env_not_inline_expressions():
    """No `${{ ... }}` of attacker-influenced data inside a run script (template injection)."""
    for path in (WORKFLOW, SELFTEST):
        doc = load(path)
        for job in doc["jobs"].values():
            for step in job.get("steps", []):
                run = step.get("run", "")
                for expr in re.findall(r"\$\{\{(.*?)\}\}", run):
                    assert False, f"{path.name}: expression in a run script: {expr.strip()}"


def test_the_no_token_promise():
    """zizmor and Semgrep never see a token: nothing in the action or workflow passes one."""
    for path in (WORKFLOW, ACTION, INSTALL):
        text = path.read_text(encoding="utf-8")
        assert "github.token" not in text and "secrets." not in text, path.name


def test_install_script_refuses_a_tarball_that_does_not_match_the_pinned_digest(tmp_path):
    fake = tmp_path / "gitleaks_9.9.9_linux_x64.tar.gz"
    fake.write_bytes(b"not a tarball")
    proc = subprocess.run(
        ["bash", str(INSTALL)],
        env={
            "PATH": "/usr/bin:/bin",
            "SECTOOLS_LOCK": str(HERE / "requirements.lock"),
            "SECTOOLS_GITLEAKS_VERSION": "9.9.9",
            "SECTOOLS_GITLEAKS_SHA256": "0" * 64,
            "SECTOOLS_GITLEAKS_URL": fake.as_uri(),
            "SECTOOLS_CACHE_DIR": str(tmp_path / "cache"),
            "SECTOOLS_DIR": str(tmp_path / "tools"),
        },
        capture_output=True,
        text=True,
    )
    assert proc.returncode != 0
    assert "does not match the pinned sha256" in proc.stdout + proc.stderr
    assert not (tmp_path / "tools" / "bin" / "gitleaks").exists()  # never extracted
    assert not list((tmp_path / "cache").glob("*.tar.gz"))  # never cached


def test_the_pinned_gitleaks_digest_is_in_the_action_and_a_sha256():
    inputs = load(ACTION)["inputs"]
    assert re.fullmatch(r"[0-9a-f]{64}", inputs["gitleaks-sha256"]["default"])
    assert re.fullmatch(r"\d+\.\d+\.\d+", inputs["gitleaks-version"]["default"])


def test_requirements_lock_is_hash_locked_and_pins_the_three_tools():
    lock = (HERE / "requirements.lock").read_text(encoding="utf-8")
    wanted = dict(l.strip().split("==") for l in (HERE / "requirements.in").read_text().split() if "==" in l)
    for name, version in wanted.items():
        assert re.search(rf"^{name}=={re.escape(version)} \\$", lock, re.MULTILINE | re.IGNORECASE), name
    # every requirement line carries at least one hash
    blocks = re.split(r"\n(?=[A-Za-z0-9_.-]+==)", lock.strip())
    assert all("--hash=sha256:" in b for b in blocks if "==" in b.split("\n")[0])


def test_the_config_example_is_not_a_secret_and_is_public_safe():
    text = (HERE / "security-static.example.yml").read_text(encoding="utf-8")
    assert "token" not in text.lower()
