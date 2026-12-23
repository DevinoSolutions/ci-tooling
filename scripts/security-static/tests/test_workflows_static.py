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
    # a called workflow cannot read the ref its caller pinned, so the caller must say it
    assert inputs["tooling-ref"]["required"] is True and "default" not in inputs["tooling-ref"]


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
    assert job["with"]["tooling-ref"] == "main"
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


# -- tooling-ref: the pin and the tooling it fetches must be the same commit -------------------------


def tooling_ref_problem(caller_job):
    """Why a caller job's `uses:` pin and `tooling-ref` disagree, or None. A pinned caller (`@<40-hex
    sha>`) must pass that very sha: the called workflow cannot read its own ref, so without it a pinned
    workflow would run another commit's scripts."""
    ref = caller_job["uses"].rsplit("@", 1)[-1]
    given = (caller_job.get("with") or {}).get("tooling-ref")
    if given is None:
        return "tooling-ref is missing"
    if given != ref:
        return f"tooling-ref {given!r} is not the pinned ref {ref!r}"
    return None


def test_the_caller_template_passes_the_same_ref_it_uses():
    job = load(TEMPLATE)["jobs"]["security-static"]
    assert tooling_ref_problem(job) is None


def test_a_pinned_caller_must_pass_the_same_sha():
    sha = "0123456789abcdef0123456789abcdef01234567"
    base = "DevinoSolutions/ci-tooling/.github/workflows/security-static.yml@"
    assert tooling_ref_problem({"uses": base + sha, "with": {"mode": "warn", "tooling-ref": sha}}) is None
    assert "missing" in tooling_ref_problem({"uses": base + sha, "with": {"mode": "warn"}})
    assert "not the pinned ref" in tooling_ref_problem({"uses": base + sha, "with": {"tooling-ref": "main"}})
    assert "not the pinned ref" in tooling_ref_problem({"uses": base + "main", "with": {"tooling-ref": sha}})


def test_the_template_and_header_tell_a_pinned_caller_to_pass_its_sha():
    for path in (TEMPLATE, WORKFLOW):
        text = path.read_text(encoding="utf-8")
        assert "same sha" in text and "tooling-ref" in text, path.name
    assert "startup failure" in TEMPLATE.read_text(encoding="utf-8")
    # nothing says an unresolvable `uses:` only warns
    for path in (TEMPLATE, WORKFLOW, HERE / "README.md"):
        low = path.read_text(encoding="utf-8").lower()
        assert "unreachable the job reports a warning" not in low and "reports a warning instead of failing" not in low


def _steps(doc=None):
    return (doc or load(WORKFLOW))["jobs"]["security-static"]["steps"]


def test_tooling_ref_main_is_reported_as_a_warning_in_the_summary():
    step = next(s for s in _steps() if s["name"] == "Check the inputs")
    assert step["env"]["TOOLING_REF"] == "${{ inputs.tooling-ref }}"
    assert '"$TOOLING_REF" = "main"' in step["run"] and "::warning" in step["run"] and "GITHUB_STEP_SUMMARY" in step["run"]


# -- a public repository never runs on the self-hosted pool ------------------------------------------


def test_the_first_step_refuses_a_non_hosted_runner_for_a_public_repository_in_both_modes():
    first = _steps()[0]
    assert first["name"].startswith("Refuse a self-hosted runner")
    assert "if" not in first and "continue-on-error" not in first  # a safety rule, not a finding: no mode switch
    env = first["env"]
    assert env["REPO_PRIVATE"] == "${{ github.event.repository.private }}"
    assert env["RUNNER_ENV"] == "${{ runner.environment }}" and env["RUNNER_INPUT"] == "${{ inputs.runner }}"
    assert "${{" not in first["run"]  # read through env, never inline
    assert '"$REPO_PRIVATE" = "false"' in first["run"] and "github-hosted" in first["run"] and "exit 1" in first["run"]


def _run_first_step(env_overrides):
    first = _steps()[0]
    env = {"PATH": "/usr/bin:/bin", "REPO_PRIVATE": "false", "RUNNER_INPUT": "", "RUNNER_ENV": "github-hosted", **env_overrides}
    return subprocess.run(["bash", "-c", first["run"]], env=env, capture_output=True, text=True)


@pytest.mark.skipif(sys.platform == "win32", reason="runs the step's shell script")
@pytest.mark.parametrize(
    "overrides,ok",
    [
        ({}, True),  # public, default runner, hosted
        ({"RUNNER_INPUT": "ubuntu-24.04"}, True),
        ({"RUNNER_INPUT": "ubuntu-devino"}, False),  # a self-hosted label named by a public repository's caller
        ({"RUNNER_INPUT": "ubuntu-devino-nightly"}, False),
        ({"RUNNER_ENV": "self-hosted"}, False),  # a hosted-looking label that landed on a self-hosted runner
        ({"REPO_PRIVATE": "true", "RUNNER_INPUT": "ubuntu-devino", "RUNNER_ENV": "self-hosted"}, True),  # private: the pool is for it
        ({"REPO_PRIVATE": ""}, True),  # a schedule has no repository payload; the next step requires `runner:`
    ],
)
def test_public_repository_runner_rule(overrides, ok):
    proc = _run_first_step(overrides)
    assert (proc.returncode == 0) is ok, proc.stdout + proc.stderr


# -- warn mode survives a tooling problem; every part is bounded --------------------------------------


def test_the_tooling_checkout_failure_is_a_warning_in_warn_mode():
    step = next(s for s in _steps() if s["name"].startswith("Check out the rules and scripts"))
    assert step["continue-on-error"] == "${{ inputs.mode != 'enforce' }}"
    locate = next(s for s in _steps() if s["name"] == "Locate the tooling")
    assert "ready=false" in locate["run"] and "::warning" in locate["run"] and "::error" in locate["run"] and "exit 1" in locate["run"]


def test_the_three_checks_do_not_fail_the_job_in_warn_mode_and_are_bounded():
    doc = load(WORKFLOW)
    job_minutes = doc["jobs"]["security-static"]["timeout-minutes"]
    parts = [s for s in _steps(doc) if s["name"].split()[0] in ("Semgrep", "Workflows", "Secrets")]
    assert len(parts) == 3
    for s in parts:
        assert s["continue-on-error"] == "${{ inputs.mode != 'enforce' }}", s["name"]
        assert "steps.tooling.outputs.ready == 'true'" in s["if"], s["name"]
        assert "--config-ref" in s["run"], s["name"]
    assert sum(s["timeout-minutes"] for s in parts) < job_minutes


def test_the_tools_own_timeouts_sit_inside_their_steps_and_well_under_the_job():
    sys.path.insert(0, str(HERE))
    import run

    doc = load(WORKFLOW)
    minutes = {s["name"].split()[0]: s["timeout-minutes"] for s in _steps(doc) if "timeout-minutes" in s}
    assert run.TIMEOUT_SEMGREP < minutes["Semgrep"] * 60
    assert run.TIMEOUT_ZIZMOR < minutes["Workflows"] * 60
    assert run.TIMEOUT_GITLEAKS < minutes["Secrets"] * 60
    assert run.TIMEOUT_SEMGREP + run.TIMEOUT_ZIZMOR + run.TIMEOUT_GITLEAKS < doc["jobs"]["security-static"]["timeout-minutes"] * 60 * 0.75


def test_on_a_pull_request_the_config_ref_is_the_base_and_never_for_a_full_scan():
    step = next(s for s in _steps() if s.get("id") == "base")
    run_text = step["run"]
    assert 'pull_request) base="$PR_BASE_SHA"; head="$PR_HEAD_SHA"; config_ref="$PR_BASE_SHA"' in run_text
    assert 'config_ref=""' in run_text and "config_ref=${config_ref}" in run_text


# -- uv and python never read configuration from the repository under review ----------------------------


def test_uv_runs_with_no_config_from_outside_the_workspace():
    text = INSTALL.read_text(encoding="utf-8")
    uv_calls = [l.strip() for l in text.splitlines() if re.match(r"\s*uv\b", l)]
    assert uv_calls and all(l.startswith("uv --no-config ") for l in uv_calls), uv_calls
    assert re.search(r'^cd "\$tools_dir"$', text, re.MULTILINE)
    assert text.index('cd "$tools_dir"') < text.index("uv --no-config venv")
    assert 'lock="$(realpath "$lock")"' in text  # the lock path is made absolute before the cd


def test_the_scripts_run_in_isolated_mode_so_the_checkout_is_not_on_sys_path():
    run_sh = (HERE / "run.sh").read_text(encoding="utf-8")
    assert 'exec "$py" -I "$here/run.py"' in run_sh


@pytest.mark.skipif(sys.platform == "win32", reason="runs the installer with stand-in tools")
def test_the_installer_leaves_the_workspace_before_calling_uv_and_passes_no_config(tmp_path):
    import hashlib
    import tarfile

    workspace = tmp_path / "workspace"  # stands for the repository under review
    workspace.mkdir()
    (workspace / "uv.toml").write_text('index-url = "https://example.invalid/simple"\n')
    (workspace / "lock.txt").write_text("# a lock\n")
    tarball = tmp_path / "gitleaks_9.9.9_linux_x64.tar.gz"
    payload = tmp_path / "gitleaks"
    payload.write_text("#!/bin/sh\necho 9.9.9\n")
    payload.chmod(0o755)
    with tarfile.open(tarball, "w:gz") as tf:
        tf.add(payload, arcname="gitleaks")
    digest = hashlib.sha256(tarball.read_bytes()).hexdigest()
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    log = tmp_path / "uv.log"
    fake_uv = bin_dir / "uv"
    fake_uv.write_text(
        "#!/usr/bin/env bash\n"
        f'echo "$PWD|$*" >> "{log}"\n'
        'case "$*" in *" venv "*) for d in "${@: -1}"; do mkdir -p "$d/bin"; for t in python semgrep zizmor; do printf \'#!/bin/sh\\necho 1\\n\' > "$d/bin/$t"; chmod +x "$d/bin/$t"; done; done ;; esac\n'
    )
    fake_uv.chmod(0o755)
    proc = subprocess.run(
        ["bash", str(INSTALL)],
        cwd=workspace,
        env={
            "PATH": f"{bin_dir}:/usr/bin:/bin",
            "SECTOOLS_LOCK": "lock.txt",  # workspace-relative, as the action passes it
            "SECTOOLS_GITLEAKS_VERSION": "9.9.9",
            "SECTOOLS_GITLEAKS_SHA256": digest,
            "SECTOOLS_GITLEAKS_URL": tarball.as_uri(),
            "SECTOOLS_CACHE_DIR": str(tmp_path / "cache"),
            "SECTOOLS_DIR": str(tmp_path / "tools"),
        },
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    calls = log.read_text().splitlines()
    assert len(calls) >= 3
    for call in calls:
        cwd, args = call.split("|", 1)
        assert args.startswith("--no-config "), call
        assert cwd == str(tmp_path / "tools") and cwd != str(workspace), call
    pip = next(c for c in calls if " pip install " in c)
    assert str(workspace / "lock.txt") in pip  # the lock is still found: its path was made absolute first


# -- the self-test installs pytest from a hash-locked file --------------------------------------------


def test_pytest_is_installed_from_a_hash_locked_file():
    text = SELFTEST.read_text(encoding="utf-8")
    assert "pytest==" not in text  # no bare pin: the transitive packages would float
    step = next(s for s in load(SELFTEST)["jobs"]["pytest"]["steps"] if s.get("name", "").startswith("Install pytest"))
    assert "--require-hashes" in step["run"] and "requirements-test.lock" in step["run"] and "--no-deps" in step["run"]
    lock = (HERE / "requirements-test.lock").read_text(encoding="utf-8")
    blocks = re.split(r"\n(?=[A-Za-z0-9_.-]+==)", lock.strip())
    assert any(b.startswith("pytest==") for b in blocks)
    assert all("--hash=sha256:" in b for b in blocks)
    pinned = dict(l.strip().split("==") for l in (HERE / "requirements-test.in").read_text().split() if "==" in l)
    assert pinned and all(re.search(rf"^{name}=={re.escape(v)} \\$", lock, re.MULTILINE) for name, v in pinned.items())


def test_the_selftest_passes_the_required_tooling_ref():
    call = load(SELFTEST)["jobs"]["call"]
    assert call["with"]["tooling-ref"]


# -- what the docs must say plainly --------------------------------------------------------------------


def test_the_limits_are_stated_in_the_readme_and_the_workflow_header():
    readme = (HERE / "README.md").read_text(encoding="utf-8")
    header = WORKFLOW.read_text(encoding="utf-8").split("name: security-static (org)")[0]
    for text in (readme, header):
        low = " ".join(text.lower().split())
        assert "advice" in low and "not blocked" in low
        assert "runner-group" in low or "runner group" in low
    low = " ".join(readme.lower().split())
    for phrase in ("base commit", "removed lines", "merge commit", "known gaps", "hidden by the repository's configuration"):
        assert phrase in low, phrase
