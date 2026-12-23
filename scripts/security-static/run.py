#!/usr/bin/env python3
"""security-static: the checks behind .github/workflows/security-static.yml.

    run.py semgrep    Semgrep Community Edition with the local rule pack in rules/
    run.py workflows  zizmor (offline) plus the two custom workflow checks
    run.py secrets    tracked .env / private key files, and gitleaks on the pull request's commits

Every part prints GitHub annotations, appends to the job summary and decides its exit status from
`--mode`: `warn` always exits 0, `enforce` exits 1 on any finding, any tool failure and any file a tool
could not fully analyse.

Nothing here talks to the network. Semgrep runs with metrics off and no registry (`--config` is a
local directory), zizmor runs with `--offline`, gitleaks only reads the local clone.

The pull request under test cannot loosen the check that judges it: the repository config is read
from the base commit on a pull request, every tool runs with a configuration that ships with this
tooling, and inline suppression comments of the tools are not honoured.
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
    CONFIG_NAME,
    TOOLING_DIR_NAME,
    Config,
    ConfigError,
    Finding,
    PartResult,
    Scope,
    blob_id,
    build_scope,
    emit,
    gap_line,
    git,
    guard_problem,
    load_config,
    run_bounded,
    tool_error_annotation,
)
import secret_checks  # noqa: E402
import workflow_checks  # noqa: E402

SEMGREP_EXTENSIONS = (".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs")
# Rules whose `pattern-sanitizers` the repository extends with its own guard functions.
GUARDED_RULES = ("customer-url-fetched-without-guard", "stored-url-fetched-without-guard")
SEMGREP_MAX_TARGET_BYTES = 1_500_000

# Wall-clock bounds per tool, well under the job's 20 minutes (the three steps add up to 13).
TIMEOUT_SEMGREP = 420
TIMEOUT_ZIZMOR = 120
TIMEOUT_GITLEAKS = 240

# Files a tool would read as configuration if it were not told otherwise. This check does not read
# them (the tools run with the configuration that ships here); a pull request that changes one is
# still worth a reviewer's eye.
TOOL_CONFIG_FILES = {
    "semgrep": (".semgrepignore",),
    "workflows": ("zizmor.yml", "zizmor.yaml"),
    "secrets": secret_checks.GITLEAKS_CONFIG_FILES,
}


# --------------------------------------------------------------------------------------------
# semgrep
# --------------------------------------------------------------------------------------------


def build_rules_dir(src: Path, dest: Path, guards: list[str]) -> int:
    """Copy the rule pack to `dest`, adding the repository's guard functions as sanitizers to the
    two URL rules. Returns the number of rule files written."""
    guards = [g for g in guards if guard_problem(g) is None]  # the config already refused the rest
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


def _tool_version(cmd: list[str], strip: str = "") -> str:
    try:
        out = run_bounded(cmd, 30).stdout
    except (OSError, subprocess.SubprocessError):
        return ""
    out = out.strip()
    if not out:
        return ""
    return (out.splitlines()[-1] if not strip else out.replace(strip, ""))[:40]


def semgrep_version(binary: str) -> str:
    return _tool_version([binary, "--version"])


def _js_files(paths: list[str]) -> list[str]:
    return [p for p in paths if p.lower().endswith(SEMGREP_EXTENSIONS)]


_GAP_WORDS = {
    "PartialParsing": "could only be partly parsed, so part of it was not analysed",
    "SyntaxError": "could not be parsed",
    "Timeout": "timed out, so part of it was not analysed",
    "OutOfMemory": "ran out of memory, so part of it was not analysed",
    "LexicalError": "could not be tokenised",
}


def semgrep_gaps(root: Path, data: dict, expected: list[str], cfg: Config) -> list[str]:
    """Everything Semgrep did not fully cover: files it reported an error for (any level: a parse
    that gave up halfway is only a warning in its report), and files it was asked about and did not
    scan (size limit, ignore rules, symlinks aside). Excluded paths are not a gap."""
    gaps: dict[str, str] = {}
    for e in data.get("errors") or []:
        if not isinstance(e, dict):
            continue
        path = str(e.get("path") or "").replace("\\", "/").removeprefix("./")
        if path and cfg.excluded(path):
            continue
        kind = e.get("type")
        name = str(kind[0] if isinstance(kind, list) and kind else kind or "error")
        name = re.sub(r"[^A-Za-z0-9_]", "", name)[:40] or "error"
        gaps.setdefault(path or "(rule pack)", _GAP_WORDS.get(name, f"Semgrep reported {name}"))
    paths = data.get("paths")
    scanned = None
    if isinstance(paths, dict) and isinstance(paths.get("scanned"), list):
        scanned = {str(p).replace("\\", "/").removeprefix("./") for p in paths["scanned"]}
    if scanned is not None:
        for rel in expected:
            if rel in scanned or rel in gaps or cfg.excluded(rel):
                continue
            full = root / rel
            if full.is_symlink() or not full.is_file():
                continue
            try:
                big = full.stat().st_size > SEMGREP_MAX_TARGET_BYTES
            except OSError:
                big = False
            gaps[rel] = (
                f"is larger than {SEMGREP_MAX_TARGET_BYTES / 1_000_000:.1f} MB, so Semgrep did not scan it"
                if big
                else "was not scanned by Semgrep"
            )
    return [gap_line(p, why) for p, why in sorted(gaps.items())]


def run_semgrep(
    root: Path, scope: Scope, cfg: Config, binary: str, rules_src: Path, timeout: int = TIMEOUT_SEMGREP
) -> PartResult:
    res = PartResult("semgrep")
    res.version = semgrep_version(binary)
    if not res.version:
        res.errors.append("semgrep is not available on this runner")
        return res

    if scope.full:
        expected = _js_files([p for p in git(root, "ls-files", "-z").split("\0") if p])
    else:
        expected = _js_files(scope.touched)
    expected = [p for p in expected if not p.startswith(TOOLING_DIR_NAME + "/")]
    if not expected:
        res.notes.append("no JavaScript or TypeScript file changed, so there was nothing to scan")
        return res
    if scope.full or len(expected) > 3000:
        targets = ["."]
    else:
        present = [p for p in expected if os.path.lexists(root / p)]
        have = set(present)
        res.gaps += [gap_line(p, "is in the change but not in the checkout") for p in expected if p not in have]
        targets = present
        if not targets:
            return res

    with tempfile.TemporaryDirectory(prefix="security-static-") as tmp:
        rules_dir = Path(tmp) / "rules"
        rules_dir.mkdir()
        if build_rules_dir(rules_src, rules_dir, cfg.outbound_guards) == 0:
            res.errors.append("the rule pack is empty")
            return res
        # Findings are filtered against the config afterwards (so they can be counted), not with
        # `--exclude`. `--disable-nosem`: a `nosemgrep` comment in the code under review does not
        # silence a finding. `--x-ignore-semgrepignore-files`: neither does a `.semgrepignore` (it
        # also drops Semgrep's built-in ignore list, so tests/ and vendor/ are scanned too). Both
        # are checked against the pinned 1.190.0 by the self-test.
        cmd = [
            binary, "scan",
            "--config", str(rules_dir),
            "--metrics=off", "--disable-version-check", "--no-rewrite-rule-ids",
            "--json", "--quiet",
            "--disable-nosem", "--x-ignore-semgrepignore-files",
            "--timeout", "20", "--max-target-bytes", str(SEMGREP_MAX_TARGET_BYTES),
            "--exclude", TOOLING_DIR_NAME,
            "--", *targets,
        ]  # fmt: skip
        env = {**os.environ, "SEMGREP_SEND_METRICS": "off", "SEMGREP_ENABLE_VERSION_CHECK": "0", "NO_COLOR": "1"}
        for k in ("SEMGREP_APP_TOKEN", "GITHUB_TOKEN", "GH_TOKEN", "SEMGREP_RULES"):
            env.pop(k, None)
        try:
            proc = run_bounded(cmd, timeout, cwd=root, env=env)
        except subprocess.TimeoutExpired:
            res.errors.append(f"semgrep did not finish within {timeout}s")
            return res

    try:
        data = json.loads(proc.stdout)
    except ValueError:
        res.errors.append(f"semgrep produced no report (exit status {proc.returncode})")
        return res
    if not isinstance(data, dict) or not isinstance(data.get("results"), list):
        res.errors.append(f"semgrep produced no usable report (exit status {proc.returncode})")
        return res
    if proc.returncode not in (0, 1):
        # Valid JSON next to a failure status: a fatal rule error or a crash. What it found is kept,
        # but the run did not complete.
        res.errors.append(f"semgrep exited with status {proc.returncode}, so the scan may be incomplete")
    res.findings = parse_semgrep(data)
    res.gaps += semgrep_gaps(root, data, expected, cfg)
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
MAX_ZIZMOR_INPUTS = 400


def parse_zizmor(data: list) -> list[Finding]:
    out: list[Finding] = []
    for f in data:
        # A finding zizmor marks `ignored` (an inline `# zizmor: ignore` comment) is reported all the
        # same: a comment in the file under review does not silence the check that reads the file.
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
    return _tool_version([binary, "--version"], strip="zizmor ")


def run_zizmor(root: Path, cfg: Config, binary: str, timeout: int = TIMEOUT_ZIZMOR) -> PartResult:
    res = PartResult("zizmor")
    res.version = zizmor_version(binary)
    if not res.version:
        res.errors.append("zizmor is not available on this runner")
        return res
    files = workflow_checks.workflow_files(root)
    if not (root / ".github").is_dir() or not files:
        res.notes.append("no workflow or action file under .github")
        return res
    env = {**os.environ, "ZIZMOR_OFFLINE": "1", "NO_COLOR": "1"}
    for k in ("GITHUB_TOKEN", "GH_TOKEN", "ZIZMOR_GITHUB_TOKEN", "ZIZMOR_CONFIG"):
        env.pop(k, None)
    # The files are named one by one: pointing zizmor at the directory makes it honour `.gitignore`
    # files, and a `.gitignore` in the repository under review could hide a workflow from it.
    # `--no-config`: no `zizmor.yml` from the repository. `--no-ignores`: no inline ignore comments.
    inputs = files if len(files) <= MAX_ZIZMOR_INPUTS else [".github"]
    cmd = [
        binary, "--offline", "--no-progress", "--format", "json", "--no-exit-codes",
        "--no-config", "--no-ignores",
        "--min-severity", cfg.zizmor_min_severity,
        "--collect", "workflows", "actions", "--", *inputs,
    ]  # fmt: skip
    try:
        proc = run_bounded(cmd, timeout, cwd=root, env=env)
    except subprocess.TimeoutExpired:
        res.errors.append(f"zizmor did not finish within {timeout}s")
        return res
    try:
        res.findings = parse_zizmor(json.loads(proc.stdout or "[]"))
    except (ValueError, KeyError, TypeError, AttributeError):
        res.errors.append(f"zizmor produced no usable report (exit status {proc.returncode})")
    res.notes.append(f"offline: audits that need the GitHub API are not run; minimum severity {cfg.zizmor_min_severity}")
    return res


def run_workflows(root: Path, scope: Scope, cfg: Config, zizmor: str, timeout: int = TIMEOUT_ZIZMOR) -> PartResult:
    res = run_zizmor(root, cfg, zizmor, timeout)
    res.name = "zizmor and workflow checks"
    files = workflow_checks.workflow_files(root)
    gaps: list[tuple[str, str]] = []
    res.findings += workflow_checks.run_checks(root, files, res.suppressed, gaps)
    res.gaps += [gap_line(p, why) for p, why in gaps if not cfg.excluded(p)]
    return res


def apply_filters(res: PartResult, scope: Scope, cfg: Config) -> None:
    kept = []
    for f in res.findings:
        if cfg.excluded(f.path):
            res.suppressed["exclude-paths"] += 1
            continue
        if cfg.allowed(f.rule, f.path):
            res.suppressed["allow-list"] += 1
            continue
        # gitleaks and the tracked-file check already looked at exactly the pull request's commits
        # and files; their line numbers belong to history, not to the current tree.
        if f.part in ("gitleaks", "secret-files") or scope.keeps(f):
            kept.append(f)
    res.findings = kept


# --------------------------------------------------------------------------------------------


def _touched_tool_config(part: str, scope: Scope) -> list[str]:
    if scope.full:
        return []
    names = TOOL_CONFIG_FILES.get(part, ())
    return sorted({p for p in scope.touched if p.rsplit("/", 1)[-1] in names})


def _config_changed_by_pr(root: Path, name: str, ref: str) -> bool:
    return blob_id(root, ref, name) != blob_id(root, "HEAD", name)


def _execute(args: argparse.Namespace) -> tuple[PartResult, Scope]:
    root = Path(args.repo_root).resolve()
    scope = build_scope(root, args.base, args.head, args.full_scan)

    problems: list[str] = []
    try:
        cfg = load_config(root, args.config, args.config_ref)
    except ConfigError as exc:
        # The tools still run, with defaults: a config that cannot be read must never mean less
        # checking. In enforce mode the problem itself fails the run.
        cfg = Config(source="(defaults: the configuration could not be used)")
        problems.append(f"configuration: {exc}")
    except Exception as exc:  # noqa: BLE001 - a broken config must not turn a warn-mode run red
        cfg = Config(source="(defaults: the configuration could not be used)")
        problems.append(f"configuration: could not be read ({type(exc).__name__})")
    problems += [f"configuration: {p}" for p in cfg.problems]

    try:
        if args.part == "semgrep":
            res = run_semgrep(root, scope, cfg, args.semgrep, HERE / "rules")
            res.name = "Semgrep"
        elif args.part == "workflows":
            res = run_workflows(root, scope, cfg, args.zizmor)
        else:
            res = PartResult("Secrets")
            res.findings += secret_checks.check_tracked_files(root, scope, cfg, res.suppressed)
            gl = secret_checks.run_gitleaks(root, scope, cfg, args.gitleaks, TIMEOUT_GITLEAKS)
            res.findings += gl.findings
            res.errors += gl.errors
            res.version = f"gitleaks {gl.version}" if gl.version else ""
            res.notes += gl.notes
            for k, v in gl.suppressed.items():
                res.suppressed[k] = res.suppressed.get(k, 0) + v
    except Exception as exc:  # noqa: BLE001 - a crashed check must not turn a warn-mode run red
        res = PartResult(args.part, errors=[f"internal error ({type(exc).__name__}); the check did not run"])
    res.errors = problems + res.errors

    try:
        apply_filters(res, scope, cfg)
    except Exception as exc:  # noqa: BLE001
        res.errors.append(f"internal error ({type(exc).__name__}) while applying the configuration")

    # What a reviewer should know about the configuration that decided this run.
    if args.config_ref:
        try:
            if args.heading and _config_changed_by_pr(Path(args.repo_root).resolve(), args.config, args.config_ref):
                res.warnings.append(
                    f"this pull request changes {args.config}; the change takes effect after it is merged "
                    "(this run used the file from the base commit)"
                )
        except Exception:  # noqa: BLE001 - informational only
            pass
    touched = _touched_tool_config(args.part, scope)
    if touched:
        res.warnings.append(
            "this pull request changes "
            + ", ".join(f"`{p}`" for p in touched[:5])
            + "; this check does not read it (its tools run with the configuration that ships with ci-tooling)"
        )
    if cfg.source and cfg.source != "(none: defaults)":
        res.notes.append(f"configuration read from `{cfg.source}`")
    return res, scope


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("part", choices=["semgrep", "workflows", "secrets"])
    ap.add_argument("--repo-root", default=".")
    ap.add_argument("--mode", choices=["warn", "enforce"], default="warn")
    ap.add_argument("--base", default="", help="base commit of the diff ratchet (empty: scan everything)")
    ap.add_argument("--head", default="HEAD", help="head commit of the pull request")
    ap.add_argument("--full-scan", action="store_true", help="report every finding, not just changed lines")
    ap.add_argument("--config", default=CONFIG_NAME)
    ap.add_argument(
        "--config-ref", default="",
        help="read the config from this commit (the pull request's base) instead of the working tree",
    )  # fmt: skip
    ap.add_argument("--summary-file", default=os.environ.get("GITHUB_STEP_SUMMARY"))
    ap.add_argument("--heading", action="store_true", help="write the summary heading (first part only)")
    ap.add_argument("--semgrep", default=shutil.which("semgrep") or "semgrep")
    ap.add_argument("--zizmor", default=shutil.which("zizmor") or "zizmor")
    ap.add_argument("--gitleaks", default=os.environ.get("GITLEAKS_BIN") or shutil.which("gitleaks") or "gitleaks")
    args = ap.parse_args(argv)

    try:
        res, scope = _execute(args)
    except Exception as exc:  # noqa: BLE001 - nothing may turn a warn-mode run red except a bad command line
        res = PartResult(args.part, errors=[f"internal error ({type(exc).__name__}); the check did not run"])
        scope = Scope(full=True, fallback_note="the check did not run")
    try:
        emit(res, args.mode, args.summary_file, scope, args.heading)
    except Exception as exc:  # noqa: BLE001 - e.g. the summary file cannot be written
        print(tool_error_annotation(args.part, f"the report could not be written ({type(exc).__name__})", args.mode))
    failed = bool(res.findings or res.errors or res.gaps)
    return 1 if (args.mode == "enforce" and failed) else 0


if __name__ == "__main__":
    sys.exit(main())
