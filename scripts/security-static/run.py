#!/usr/bin/env python3
"""security-static: the checks behind .github/workflows/security-static.yml.

    run.py semgrep    Semgrep Community Edition with the local rule pack in rules/
    run.py workflows  zizmor (offline) plus the two custom workflow checks
    run.py secrets    tracked .env / private key files, and gitleaks on the pull request's commits

Every part prints GitHub annotations, appends to the job summary and decides its exit status from
`--mode`: `warn` always exits 0, `enforce` exits 1 on any finding or any tool failure.

Nothing here talks to the network. Semgrep runs with metrics off and no registry (`--config` is a
local directory), zizmor runs with `--offline`, gitleaks only reads the local clone.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import yaml

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

from common import (  # noqa: E402
    TOOLING_DIR_NAME,
    Config,
    ConfigError,
    Finding,
    PartResult,
    Scope,
    build_scope,
    emit,
    load_config,
)
import secret_checks  # noqa: E402
import workflow_checks  # noqa: E402

SEMGREP_EXTENSIONS = (".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs")
# Rules whose `pattern-sanitizers` the repository extends with its own guard functions.
GUARDED_RULES = ("customer-url-fetched-without-guard", "stored-url-fetched-without-guard")


# --------------------------------------------------------------------------------------------
# semgrep
# --------------------------------------------------------------------------------------------


def build_rules_dir(src: Path, dest: Path, guards: list[str]) -> int:
    """Copy the rule pack to `dest`, adding the repository's guard functions as sanitizers to the
    two URL rules. Returns the number of rule files written."""
    n = 0
    for path in sorted(src.glob("*.yaml")):
        doc = yaml.safe_load(path.read_text(encoding="utf-8"))
        for rule in doc.get("rules", []):
            if rule.get("id") in GUARDED_RULES:
                sanitizers = list(rule.get("pattern-sanitizers") or [])
                for g in guards:
                    # Two shapes, kept apart on purpose: when both match the same call, Semgrep
                    # uses the first and the by-side-effect one never cleans the variable.
                    #   value:        `safe = await guard(url)` / `fetch(guard(url))`: the result is clean
                    #   side effect:  `assertPublic(url);` as a statement: the argument is clean afterwards
                    sanitizers.append(
                        {
                            "patterns": [
                                {"pattern": f"{g}(...)"},
                                {"pattern-not-inside": f"{g}(...);\n"},
                                {"pattern-not-inside": f"await {g}(...);\n"},
                            ]
                        }
                    )
                    sanitizers.append(
                        {"patterns": [{"pattern": f"{g}($X)"}, {"focus-metavariable": "$X"}], "by-side-effect": True}
                    )
                rule["pattern-sanitizers"] = sanitizers
        (dest / path.name).write_text(yaml.safe_dump(doc, sort_keys=False, width=10_000), encoding="utf-8")
        n += 1
    return n


def semgrep_version(binary: str) -> str:
    try:
        out = subprocess.run([binary, "--version"], capture_output=True, text=True, timeout=60).stdout
    except (OSError, subprocess.SubprocessError):
        return ""
    return out.strip().splitlines()[-1][:40] if out.strip() else ""


def run_semgrep(root: Path, scope: Scope, cfg: Config, binary: str, rules_src: Path, timeout: int = 900) -> PartResult:
    res = PartResult("semgrep")
    res.version = semgrep_version(binary)
    if not res.version:
        res.errors.append("semgrep is not available on this runner")
        return res

    if scope.full:
        targets = ["."]
    else:
        targets = [p for p in scope.touched if p.lower().endswith(SEMGREP_EXTENSIONS) and not cfg.excluded(p)]
        if not targets:
            res.notes.append("no JavaScript or TypeScript file changed, so there was nothing to scan")
            return res
        if len(targets) > 3000:
            targets = ["."]

    with tempfile.TemporaryDirectory(prefix="security-static-") as tmp:
        rules_dir = Path(tmp) / "rules"
        rules_dir.mkdir()
        if build_rules_dir(rules_src, rules_dir, cfg.outbound_guards) == 0:
            res.errors.append("the rule pack is empty")
            return res
        cmd = [
            binary, "scan",
            "--config", str(rules_dir),
            "--metrics=off", "--disable-version-check", "--no-rewrite-rule-ids",
            "--json", "--quiet",
            "--timeout", "20", "--max-target-bytes", "1500000",
            "--exclude", TOOLING_DIR_NAME,
            *[a for g in cfg.exclude_paths for a in ("--exclude", g)],
            "--", *targets,
        ]  # fmt: skip
        env = {**os.environ, "SEMGREP_SEND_METRICS": "off", "SEMGREP_ENABLE_VERSION_CHECK": "0", "NO_COLOR": "1"}
        for k in ("SEMGREP_APP_TOKEN", "GITHUB_TOKEN", "GH_TOKEN"):
            env.pop(k, None)
        try:
            proc = subprocess.run(
                cmd, cwd=root, env=env, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout
            )
        except subprocess.TimeoutExpired:
            res.errors.append(f"semgrep did not finish within {timeout}s")
            return res

    try:
        data = json.loads(proc.stdout)
    except ValueError:
        res.errors.append(f"semgrep produced no report (exit status {proc.returncode})")
        return res
    res.findings = parse_semgrep(data)
    # Semgrep reports files it could not parse; that is a gap in coverage, not a finding.
    skipped = [e for e in data.get("errors", []) if e.get("level") == "error"]
    if skipped:
        res.notes.append(f"{len(skipped)} file(s) could not be fully analysed (parse errors); they are not covered")
    return res


def parse_semgrep(data: dict) -> list[Finding]:
    out: list[Finding] = []
    seen: set[tuple] = set()
    for r in data.get("results", []):
        extra = r.get("extra", {})
        meta = extra.get("metadata") or {}
        rule = str(r.get("check_id", "")).rsplit(".", 1)[-1]
        path = str(r.get("path", "")).replace("\\", "/").removeprefix("./")
        line = int(r.get("start", {}).get("line", 0))
        end = int(r.get("end", {}).get("line", line))
        key = (rule, path, line)
        if key in seen:  # one rule can match the same spot with several bindings
            continue
        seen.add(key)
        severity = "error" if str(extra.get("severity", "")).upper() == "ERROR" else "warning"
        # Only the rule's own text is used. `extra.lines` (the matched source) is never read.
        out.append(
            Finding(
                "semgrep", rule, path, line,
                str(meta.get("fix") or "see the rule notes"),
                severity=severity, end_line=end,
                detail=" ".join(str(extra.get("message", "")).split()),
            )
        )  # fmt: skip
    return out


# --------------------------------------------------------------------------------------------
# zizmor + custom workflow checks
# --------------------------------------------------------------------------------------------

_SEVERITY_ORDER = {"informational": 0, "low": 1, "medium": 2, "high": 3}


def parse_zizmor(data: list) -> list[Finding]:
    out: list[Finding] = []
    for f in data:
        if f.get("ignored"):
            continue
        locs = f.get("locations") or []
        primary = next((l for l in locs if l.get("symbolic", {}).get("kind") == "Primary"), locs[0] if locs else None)
        if not primary:
            continue
        key = primary["symbolic"]["key"]
        rel = (key.get("Local") or {}).get("verbatim_path") or (key.get("Local") or {}).get("given_path")
        if not rel:
            continue
        pt = primary["concrete"]["location"]
        ident = str(f.get("ident", "unknown"))
        sev = str(f.get("determinations", {}).get("severity", "")).lower()
        out.append(
            Finding(
                "zizmor", f"zizmor/{ident}", str(rel).replace("\\", "/").removeprefix("./"),
                int(pt["start_point"]["row"]) + 1,  # zizmor rows are 0-based
                f"{f.get('desc', ident)}; see https://docs.zizmor.sh/audits/#{ident}",
                severity="error" if sev == "high" else "warning",
                end_line=int(pt["end_point"]["row"]) + 1,
                detail=f"zizmor audit `{ident}` ({sev or 'unrated'} severity): {f.get('desc', '')}. https://docs.zizmor.sh/audits/#{ident}",
            )
        )  # fmt: skip
    return out


def zizmor_version(binary: str) -> str:
    try:
        out = subprocess.run([binary, "--version"], capture_output=True, text=True, timeout=60).stdout
    except (OSError, subprocess.SubprocessError):
        return ""
    return out.strip().replace("zizmor ", "")[:40]


def run_zizmor(root: Path, cfg: Config, binary: str, timeout: int = 300) -> PartResult:
    res = PartResult("zizmor")
    res.version = zizmor_version(binary)
    if not res.version:
        res.errors.append("zizmor is not available on this runner")
        return res
    if not (root / ".github").is_dir():
        res.notes.append("no .github directory")
        return res
    env = {**os.environ, "ZIZMOR_OFFLINE": "1", "NO_COLOR": "1"}
    for k in ("GITHUB_TOKEN", "GH_TOKEN", "ZIZMOR_GITHUB_TOKEN"):
        env.pop(k, None)
    cmd = [
        binary, "--offline", "--no-progress", "--format", "json", "--no-exit-codes",
        "--min-severity", cfg.zizmor_min_severity,
        "--collect", "workflows", "actions", "--", ".github",
    ]  # fmt: skip
    try:
        proc = subprocess.run(cmd, cwd=root, env=env, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout)
    except subprocess.TimeoutExpired:
        res.errors.append(f"zizmor did not finish within {timeout}s")
        return res
    try:
        res.findings = parse_zizmor(json.loads(proc.stdout or "[]"))
    except (ValueError, KeyError, TypeError):
        res.errors.append(f"zizmor produced no usable report (exit status {proc.returncode})")
    res.notes.append(f"offline: audits that need the GitHub API are not run; minimum severity {cfg.zizmor_min_severity}")
    return res


def run_workflows(root: Path, scope: Scope, cfg: Config, zizmor: str) -> PartResult:
    res = run_zizmor(root, cfg, zizmor)
    res.name = "zizmor and workflow checks"
    files = workflow_checks.workflow_files(root)
    res.findings += workflow_checks.run_checks(root, files)
    return res


def apply_filters(res: PartResult, scope: Scope, cfg: Config) -> None:
    kept = []
    for f in res.findings:
        if cfg.excluded(f.path) or cfg.allowed(f.rule, f.path):
            continue
        # gitleaks and the tracked-file check already looked at exactly the pull request's commits
        # and files; their line numbers belong to history, not to the current tree.
        if f.part in ("gitleaks", "secret-files") or scope.keeps(f):
            kept.append(f)
    res.findings = kept


# --------------------------------------------------------------------------------------------


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("part", choices=["semgrep", "workflows", "secrets"])
    ap.add_argument("--repo-root", default=".")
    ap.add_argument("--mode", choices=["warn", "enforce"], default="warn")
    ap.add_argument("--base", default="", help="base commit of the diff ratchet (empty: scan everything)")
    ap.add_argument("--head", default="HEAD", help="head commit of the pull request")
    ap.add_argument("--full-scan", action="store_true", help="report every finding, not just changed lines")
    ap.add_argument("--config", default=".security-static.yml")
    ap.add_argument("--summary-file", default=os.environ.get("GITHUB_STEP_SUMMARY"))
    ap.add_argument("--heading", action="store_true", help="write the summary heading (first part only)")
    ap.add_argument("--semgrep", default=shutil.which("semgrep") or "semgrep")
    ap.add_argument("--zizmor", default=shutil.which("zizmor") or "zizmor")
    ap.add_argument("--gitleaks", default=os.environ.get("GITLEAKS_BIN") or shutil.which("gitleaks") or "gitleaks")
    args = ap.parse_args(argv)

    root = Path(args.repo_root).resolve()
    scope = build_scope(root, args.base, args.head, args.full_scan)
    try:
        cfg = load_config(root, args.config)
    except ConfigError as exc:
        res = PartResult(args.part, errors=[f"configuration: {exc}"])
        emit(res, args.mode, args.summary_file, scope, args.heading)
        return 1 if args.mode == "enforce" else 0

    try:
        if args.part == "semgrep":
            res = run_semgrep(root, scope, cfg, args.semgrep, HERE / "rules")
            res.name = "Semgrep"
        elif args.part == "workflows":
            res = run_workflows(root, scope, cfg, args.zizmor)
        else:
            res = PartResult("Secrets")
            res.findings += secret_checks.check_tracked_files(root, scope, cfg)
            gl = secret_checks.run_gitleaks(root, scope, cfg, args.gitleaks)
            res.findings += gl.findings
            res.errors += gl.errors
            res.version = f"gitleaks {gl.version}" if gl.version else ""
            res.notes += gl.notes
    except Exception as exc:  # noqa: BLE001 - a crashed check must not turn a warn-mode run red
        res = PartResult(args.part, errors=[f"internal error ({type(exc).__name__}); the check did not run"])

    apply_filters(res, scope, cfg)
    if cfg.source and cfg.source != "(none: defaults)":
        res.notes.append(f"configuration read from `{cfg.source}`")
    emit(res, args.mode, args.summary_file, scope, args.heading)
    failed = bool(res.findings or res.errors)
    return 1 if (args.mode == "enforce" and failed) else 0


if __name__ == "__main__":
    sys.exit(main())
