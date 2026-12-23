"""Part C: secrets.

  tracked-secret-files   tracked `.env*` files that are not examples, and tracked private key files
  gitleaks               the pull request's own commits, with `--redact`

A found value is never printed, never written to the summary and never kept: the gitleaks report is
read for the rule id, the file, the line and the commit, and the fields that could hold the value
(`Match`, `Secret`, `Line`) are not looked at. gitleaks itself runs with `--redact` and a log level
that prints nothing, and its output streams are discarded.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import tempfile
from pathlib import Path

from common import Config, Finding, PartResult, Scope, commit_exists, git

TEMPLATE_SUFFIXES = (".example", ".sample", ".template")

# Names whose content decides: a `.pem` may be a certificate, an `id_rsa.pub` is public.
_KEY_CONTENT_NAMES = re.compile(r"(?:^id_(?:rsa|dsa|ecdsa|ed25519)(?:_[\w-]+)?$|\.(?:pem|key|ppk|asc|priv)$)", re.I)
# Containers that hold a private key by construction.
_KEY_CONTAINER_EXT = (".p12", ".pfx", ".pkcs12", ".jks", ".keystore")
_PRIVATE_KEY_BLOCK = re.compile(rb"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----|^PuTTY-User-Key-File-", re.M)

_ENV_ADVICE = (
    "a `.env` file is tracked. Remove it from git (`git rm --cached`), keep it in .gitignore, rotate "
    "any value it ever held, and commit a `.env.example` with placeholder values instead."
)
_ENV_DETAIL = (
    "Environment files hold real credentials by convention. Once committed they stay in history. "
    "Files named `*.example`, `*.sample` and `*.template` are exempt."
)
_KEY_ADVICE = (
    "a private key file is tracked. Remove it from git, rotate the key (it is in history), and load "
    "it from a secret store at run time."
)
_KEY_DETAIL = (
    "A private key committed to a repository is readable by everyone who can read the repository, "
    "now and in every clone. Test fixtures that are not real keys can be listed under `allow:` "
    "in .security-static.yml with a reason."
)


def is_env_file(name: str) -> bool:
    return name.startswith(".env") and not name.endswith(TEMPLATE_SUFFIXES)


def is_key_file(root: Path, rel: str) -> bool:
    name = rel.rsplit("/", 1)[-1]
    if name.lower().endswith(_KEY_CONTAINER_EXT):
        return True
    if not _KEY_CONTENT_NAMES.search(name) or name.lower().endswith(".pub"):
        return False
    try:
        with open(root / rel, "rb") as fh:
            head = fh.read(8192)
    except OSError:
        return False
    return bool(_PRIVATE_KEY_BLOCK.search(head))


def check_tracked_files(root: Path, scope: Scope, cfg: Config) -> list[Finding]:
    if scope.full:
        names = [n for n in git(root, "ls-files", "-z").split("\0") if n]
    else:
        names = scope.touched
    out: list[Finding] = []
    for rel in names:
        if cfg.excluded(rel):
            continue
        name = rel.rsplit("/", 1)[-1]
        if is_env_file(name):
            out.append(Finding("secret-files", "tracked-env-file", rel, 0, _ENV_ADVICE, severity="error", detail=_ENV_DETAIL))
        elif is_key_file(root, rel):
            out.append(Finding("secret-files", "tracked-private-key", rel, 0, _KEY_ADVICE, severity="error", detail=_KEY_DETAIL))
    return [f for f in out if not cfg.allowed(f.rule, f.path)]


# --------------------------------------------------------------------------------------------
# gitleaks
# --------------------------------------------------------------------------------------------

_GITLEAKS_ADVICE = (
    "a {kind} was committed in {commit}. Treat it as leaked: rotate it first, then remove it from "
    "the branch. The value is deliberately not shown here."
)
_GITLEAKS_DETAIL = (
    "gitleaks found a credential in a commit of this pull request. The check reads the commits in "
    "`base..head`, so a secret that was added and then deleted again within the same pull request "
    "is still reported: it is in the history that will be merged. Add `gitleaks:allow` to a line "
    "that is a known false positive."
)

_SAFE_ID = re.compile(r"^[A-Za-z0-9._:-]{1,80}$")


def gitleaks_version(binary: str) -> str:
    try:
        out = subprocess.run([binary, "version"], capture_output=True, text=True, timeout=30).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return ""
    return out.splitlines()[0][:40] if out else ""


def parse_gitleaks_report(path: Path, cfg: Config) -> list[Finding]:
    """Findings from a gitleaks JSON report. Only rule id, file, line and commit are read."""
    try:
        records = json.loads(path.read_text(encoding="utf-8") or "[]")
    except (OSError, ValueError):
        raise RuntimeError("the gitleaks report could not be read") from None
    out: list[Finding] = []
    for r in records if isinstance(records, list) else []:
        rule = str(r.get("RuleID", "unknown"))
        rule = rule if _SAFE_ID.match(rule) else "unknown"
        rel = str(r.get("File", "")).replace("\\", "/")
        commit = str(r.get("Commit", ""))[:8]
        commit = commit if re.fullmatch(r"[0-9a-f]{0,8}", commit) else ""
        line = r.get("StartLine")
        line = line if isinstance(line, int) and line > 0 else 0
        if not rel or cfg.excluded(rel) or cfg.allowed("gitleaks", rel):
            continue
        out.append(
            Finding(
                "gitleaks",
                f"gitleaks:{rule}",
                rel,
                line,
                _GITLEAKS_ADVICE.format(kind=f"secret ({rule})", commit=commit or "an earlier commit"),
                severity="error",
                detail=_GITLEAKS_DETAIL,
            )
        )
    return out


def run_gitleaks(root: Path, scope: Scope, cfg: Config, binary: str, timeout: int = 600) -> PartResult:
    res = PartResult("gitleaks", gitleaks_version(binary))
    if not res.version:
        res.errors.append("the gitleaks binary is not available on this runner")
        return res
    if scope.full:
        log_opts: list[str] = []
        res.notes.append("scanned the whole history of the repository")
    else:
        head = scope.pr_head or scope.head
        if not commit_exists(root, head):
            res.errors.append("the pull request head commit is not in the checkout (fetch-depth: 0 is required)")
            return res
        log_opts = ["--log-opts", f"{scope.base}..{head}"]
        res.notes.append(f"scanned the commits in `{scope.base[:12]}..{head[:12]}` only")

    with tempfile.TemporaryDirectory(prefix="security-static-") as tmp:
        report = Path(tmp) / "report.json"
        cmd = [
            binary, "git", *log_opts,
            "--redact", "--no-banner", "--log-level", "error",
            "--report-format", "json", "--report-path", str(report),
            "--exit-code", "0", str(root),
        ]  # fmt: skip
        env = {k: v for k, v in os.environ.items() if not k.startswith(("GITHUB_TOKEN", "GH_TOKEN"))}
        try:
            proc = subprocess.run(
                cmd, cwd=root, env=env, stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=timeout,
            )  # fmt: skip
        except subprocess.TimeoutExpired:
            res.errors.append(f"gitleaks did not finish within {timeout}s")
            return res
        if proc.returncode != 0:
            # Nothing from gitleaks is echoed: its stderr can quote the line it matched.
            res.errors.append(f"gitleaks exited with status {proc.returncode}; run it locally with `--redact` to see why")
            return res
        if not report.exists():
            return res  # no report file means no findings
        try:
            res.findings = parse_gitleaks_report(report, cfg)
        except RuntimeError as exc:
            res.errors.append(str(exc))
    return res
