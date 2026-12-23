"""Shared pieces of the security-static checks: findings, the per-repo config, the diff ratchet and
the output (GitHub annotations and the job summary).

Nothing here ever reads or prints a source line. A finding carries a rule id, a path, a line and a
fixed piece of advice that comes from the rule itself, so no finding can contain a secret value.
"""

from __future__ import annotations

import fnmatch
import re
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

import yaml

CONFIG_NAME = ".security-static.yml"
# Where the reusable workflow checks this repository's tooling out inside the repository under
# review. Never scanned: it holds the rule test files, which are deliberately bad code.
TOOLING_DIR_NAME = ".security-static-tooling"

# A finding whose match spans more lines than this counts as "on" its first line only. A rule that
# matches a whole block (an `if` with a body) would otherwise re-report on every unrelated edit
# inside the block.
MAX_SPAN_LINES = 8


class ConfigError(ValueError):
    """The repository's .security-static.yml is not valid."""


@dataclass(frozen=True)
class Finding:
    part: str  # semgrep | zizmor | workflow | secret-files | gitleaks
    rule: str
    path: str  # repo-relative, forward slashes
    line: int  # 1-based; 0 means the file as a whole
    advice: str  # one line, safe to print, never derived from file content
    severity: str = "warning"  # error | warning
    end_line: int = 0
    detail: str = ""  # longer text for the summary's rule notes; fixed text from the rule

    def __post_init__(self) -> None:
        if self.end_line < self.line:
            object.__setattr__(self, "end_line", self.line)


@dataclass
class PartResult:
    name: str
    version: str = ""
    findings: list[Finding] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)  # neutral facts: "no JS/TS files changed"
    errors: list[str] = field(default_factory=list)  # the tool could not do its job


# --------------------------------------------------------------------------------------------
# glob matching
# --------------------------------------------------------------------------------------------


def glob_to_regex(glob: str) -> re.Pattern[str]:
    """`*` and `?` stay inside one path segment, `**` crosses segments. A glob with no `/` matches
    that name at any depth; a leading `/` anchors it at the repository root; a trailing `/` means
    everything under that directory."""
    g = glob.strip().replace("\\", "/")
    anchored = g.startswith("/")
    g = g.lstrip("/")
    if g.endswith("/"):
        g += "**"
    if not anchored and "/" not in g:
        g = "**/" + g
    out: list[str] = []
    i = 0
    while i < len(g):
        c = g[i]
        if g.startswith("**/", i):
            out.append("(?:.*/)?")
            i += 3
        elif g.startswith("**", i):
            out.append(".*")
            i += 2
        elif c == "*":
            out.append("[^/]*")
            i += 1
        elif c == "?":
            out.append("[^/]")
            i += 1
        else:
            out.append(re.escape(c))
            i += 1
    return re.compile("^" + "".join(out) + "$")


def matches_any(path: str, globs: list[re.Pattern[str]]) -> bool:
    return any(g.match(path) for g in globs)


# --------------------------------------------------------------------------------------------
# config
# --------------------------------------------------------------------------------------------

_NAME_RE = re.compile(r"^[A-Za-z_$][\w$]*(\.[A-Za-z_$][\w$]*)*$")
_SEVERITIES = ("informational", "low", "medium", "high")
_TOP_KEYS = {
    "version",
    "browser-helpers",
    "outbound-guards",
    "exclude-paths",
    "allow",
    "zizmor-min-severity",
}


@dataclass
class AllowEntry:
    rule: str
    paths: list[re.Pattern[str]]
    reason: str


@dataclass
class Config:
    browser_helpers: list[str] = field(default_factory=list)
    outbound_guards: list[str] = field(default_factory=list)
    exclude_paths: list[str] = field(default_factory=list)
    allow: list[AllowEntry] = field(default_factory=list)
    zizmor_min_severity: str = "medium"
    source: str = ""  # where it was read from, for the summary

    def __post_init__(self) -> None:
        self._exclude = [glob_to_regex(g) for g in self.exclude_paths + [TOOLING_DIR_NAME + "/"]]
        self._helpers = [glob_to_regex(g) for g in self.browser_helpers]

    def excluded(self, path: str) -> bool:
        return matches_any(path, self._exclude)

    def allowed(self, rule: str, path: str) -> bool:
        if rule == "browser-launch-outside-helper" and matches_any(path, self._helpers):
            return True
        return any(fnmatch.fnmatchcase(rule, a.rule) and matches_any(path, a.paths) for a in self.allow)


def _str_list(cfg: dict, key: str) -> list[str]:
    value = cfg.get(key, [])
    if value is None:
        return []
    if not isinstance(value, list) or not all(isinstance(v, str) and v.strip() for v in value):
        raise ConfigError(f"`{key}` must be a list of non-empty strings")
    return [v.strip() for v in value]


def parse_config(text: str, source: str = CONFIG_NAME) -> Config:
    try:
        raw = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise ConfigError(f"{source} is not valid YAML ({type(exc).__name__})") from None
    if raw is None:
        raw = {}
    if not isinstance(raw, dict):
        raise ConfigError(f"{source} must be a mapping at the top level")
    unknown = sorted(set(map(str, raw)) - _TOP_KEYS)
    if unknown:
        raise ConfigError(f"unknown key(s) in {source}: {', '.join(unknown)}")
    if raw.get("version", 1) != 1:
        raise ConfigError(f"{source}: only `version: 1` exists")

    guards = _str_list(raw, "outbound-guards")
    for g in guards:
        # These become code patterns in a rule; keep them to plain (dotted) identifiers.
        if not _NAME_RE.match(g):
            raise ConfigError(f"`outbound-guards` entry is not a function name: {g!r}")

    allow: list[AllowEntry] = []
    for i, entry in enumerate(raw.get("allow") or []):
        if not isinstance(entry, dict) or set(entry) - {"rule", "paths", "reason"}:
            raise ConfigError(f"`allow` entry {i + 1} takes `rule`, `paths` and `reason` only")
        rule, paths, reason = entry.get("rule"), entry.get("paths"), entry.get("reason")
        if not isinstance(rule, str) or not rule.strip():
            raise ConfigError(f"`allow` entry {i + 1} needs a `rule` (a rule id, or `*`)")
        if not isinstance(paths, list) or not paths or not all(isinstance(p, str) and p.strip() for p in paths):
            raise ConfigError(f"`allow` entry {i + 1} needs `paths`, a list of globs")
        if not isinstance(reason, str) or len(reason.strip()) < 3:
            raise ConfigError(f"`allow` entry {i + 1} needs a `reason`: the reason is what a reviewer reads")
        allow.append(AllowEntry(rule.strip(), [glob_to_regex(p) for p in paths], reason.strip()))

    severity = str(raw.get("zizmor-min-severity", "medium")).lower()
    if severity not in _SEVERITIES:
        raise ConfigError(f"`zizmor-min-severity` must be one of {', '.join(_SEVERITIES)}")

    return Config(
        browser_helpers=_str_list(raw, "browser-helpers"),
        outbound_guards=guards,
        exclude_paths=_str_list(raw, "exclude-paths"),
        allow=allow,
        zizmor_min_severity=severity,
        source=source,
    )


def load_config(root: Path, name: str = CONFIG_NAME) -> Config:
    path = root / name
    if not path.is_file():
        return Config(source="(none: defaults)")
    return parse_config(path.read_text(encoding="utf-8"), name)


# --------------------------------------------------------------------------------------------
# git and the diff ratchet
# --------------------------------------------------------------------------------------------


def git(root: Path, *args: str, check: bool = True) -> str:
    proc = subprocess.run(
        ["git", "-c", "core.quotepath=off", *args],
        cwd=root,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    if check and proc.returncode != 0:
        # git's stderr names refs and paths, never file content.
        raise RuntimeError(f"git {args[0]} failed: {proc.stderr.strip()[:300]}")
    return proc.stdout


def commit_exists(root: Path, sha: str) -> bool:
    if not sha or not re.fullmatch(r"[0-9a-fA-F]{7,64}", sha):
        return False
    return subprocess.run(
        ["git", "cat-file", "-e", f"{sha}^{{commit}}"], cwd=root, capture_output=True
    ).returncode == 0


_HUNK = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")


def parse_added_lines(diff: str) -> dict[str, set[int]]:
    """Added line numbers per file from `git diff -U0` output (new-file numbering)."""
    added: dict[str, set[int]] = {}
    current: str | None = None
    for line in diff.splitlines():
        if line.startswith("+++ "):
            target = line[4:].split("\t")[0]
            if target == "/dev/null":
                current = None
            else:
                current = target[2:] if target.startswith("b/") else target
                added.setdefault(current, set())
            continue
        m = _HUNK.match(line)
        if m and current is not None:
            start = int(m.group(1))
            count = 1 if m.group(2) is None else int(m.group(2))
            added[current].update(range(start, start + count))
    return added


@dataclass
class Scope:
    """What a run looks at. `full` scans everything; otherwise only lines added since `base`."""

    full: bool
    base: str = ""
    head: str = "HEAD"  # the working tree: on a pull request, the checked-out merge commit
    pr_head: str = ""  # the pull request's own head commit, for scanning its commits
    added: dict[str, set[int]] = field(default_factory=dict)
    touched: list[str] = field(default_factory=list)  # added/copied/modified/renamed files
    fallback_note: str = ""

    def describe(self) -> str:
        if self.full:
            return "full scan: every finding in the repository" + (
                f" ({self.fallback_note})" if self.fallback_note else ""
            )
        return f"diff-aware: only findings on lines changed since {self.base[:12]}"

    def keeps(self, f: Finding) -> bool:
        if self.full:
            return True
        lines = self.added.get(f.path)
        if lines is None:
            return False
        if f.line == 0:  # a whole-file finding: the file was touched
            return True
        end = f.end_line if f.end_line - f.line < MAX_SPAN_LINES else f.line
        return any(n in lines for n in range(f.line, end + 1))


def build_scope(root: Path, base: str, head: str, full_scan: bool) -> Scope:
    if full_scan:
        return Scope(full=True)
    if not commit_exists(root, base):
        return Scope(full=True, fallback_note="no usable base commit, so the diff ratchet is off")
    # Line numbers must be those of the files on disk, which on a pull request are the merge
    # commit's: so the diff is base..HEAD. `head` (the pull request's own tip) is only for the
    # commit-range scan.
    pr_head = head if commit_exists(root, head) else "HEAD"
    try:
        diff = git(root, "diff", "-U0", "--no-color", "--no-ext-diff", "--diff-filter=ACMR", base, "HEAD")
        names = git(root, "diff", "--name-only", "--diff-filter=ACMR", "-z", base, "HEAD")
    except RuntimeError:
        return Scope(full=True, fallback_note="the diff could not be computed, so the diff ratchet is off")
    touched = [n for n in names.split("\0") if n]
    return Scope(full=False, base=base, head="HEAD", pr_head=pr_head, added=parse_added_lines(diff), touched=touched)


# --------------------------------------------------------------------------------------------
# output
# --------------------------------------------------------------------------------------------


def _esc_data(s: str) -> str:
    return s.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def _esc_prop(s: str) -> str:
    return _esc_data(s).replace(":", "%3A").replace(",", "%2C")


def annotation(f: Finding, mode: str) -> str:
    # In warn mode nothing is red: every annotation is a warning.
    level = "error" if (mode == "enforce" and f.severity == "error") else "warning"
    props = [f"file={_esc_prop(f.path)}"]
    if f.line:
        props.append(f"line={f.line}")
        if f.end_line > f.line and f.end_line - f.line < MAX_SPAN_LINES:
            props.append(f"endLine={f.end_line}")
    props.append(f"title={_esc_prop(f.rule)}")
    return f"::{level} {','.join(props)}::{_esc_data(f.advice)}"


def tool_error_annotation(part: str, message: str, mode: str) -> str:
    level = "error" if mode == "enforce" else "warning"
    return f"::{level} title={_esc_prop('security-static ' + part)}::{_esc_data(message)}"


SUMMARY_ROW_CAP = 100


def _md(s: str) -> str:
    return s.replace("|", "\\|").replace("\n", " ")


def render_part(res: PartResult) -> str:
    title = res.name + (f" ({res.version})" if res.version else "")
    n = len(res.findings)
    out = [f"### {title}: {n} finding{'s' if n != 1 else ''}", ""]
    for note in res.notes:
        out.append(f"- {note}")
    for err in res.errors:
        out.append(f"- **could not run:** {err}")
    if res.notes or res.errors:
        out.append("")
    if res.findings:
        out += ["| Rule | Where | Fix |", "|---|---|---|"]
        for f in sorted(res.findings, key=lambda x: (x.path, x.line, x.rule))[:SUMMARY_ROW_CAP]:
            where = f"`{f.path}:{f.line}`" if f.line else f"`{f.path}`"
            out.append(f"| `{_md(f.rule)}` | {where} | {_md(f.advice)} |")
        if n > SUMMARY_ROW_CAP:
            out.append(f"| | | ...and {n - SUMMARY_ROW_CAP} more (not listed) |")
        out.append("")
        details: dict[str, str] = {}
        for f in res.findings:
            if f.detail and f.rule not in details:
                details[f.rule] = f.detail
        if details:
            out += ["<details><summary>What each rule means</summary>", ""]
            for rule, text in sorted(details.items()):
                out.append(f"**`{rule}`** {text}")
                out.append("")
            out.append("</details>")
            out.append("")
    return "\n".join(out)


def emit(res: PartResult, mode: str, summary_file: str | None, scope: Scope, heading: bool) -> None:
    for f in sorted(res.findings, key=lambda x: (x.path, x.line, x.rule)):
        print(annotation(f, mode))
    for err in res.errors:
        print(tool_error_annotation(res.name, err, mode))
    print(f"security-static {res.name}: {len(res.findings)} finding(s), {len(res.errors)} tool error(s)")
    if summary_file:
        with open(summary_file, "a", encoding="utf-8") as fh:
            if heading:
                fh.write(f"## security-static ({mode} mode)\n\n{scope.describe()}\n\n")
            fh.write(render_part(res) + "\n")
