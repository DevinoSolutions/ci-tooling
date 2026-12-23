"""Shared pieces of the security-static checks: findings, the per-repo config, the diff ratchet and
the output (GitHub annotations and the job summary).

Nothing here ever reads or prints a source line. A finding carries a rule id, a path, a line and a
fixed piece of advice that comes from the rule itself, so no finding can contain a secret value.

Everything that comes from the pull request under test (file names, the config file, the diff) is
treated as hostile: sizes and nesting are bounded before parsing, matching is linear, and every value
that reaches the job summary or a workflow command is escaped.
"""

from __future__ import annotations

import html
import os
import re
import signal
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

# Bounds on everything the repository's own config can make us do.
MAX_CONFIG_BYTES = 64 * 1024
MAX_CONFIG_INDENT = 40  # leading spaces on a line: block nesting needs indentation
MAX_FLOW_DEPTH = 16  # nested [ ] / { }
MAX_ENTRIES = 100  # per list
MAX_GUARDS = 30
MAX_GUARD_LEN = 80
MAX_GLOB_LEN = 200
MAX_GLOB_SEGMENTS = 24
MAX_GLOB_STARS = 8
MAX_RULE_PATTERN_LEN = 100


class ConfigError(ValueError):
    """The repository's .security-static.yml is not valid."""


SUPPRESSION_KINDS = ("allow-list", "exclude-paths", "inline markers")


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
    warnings: list[str] = field(default_factory=list)  # worth a reviewer's eye; never fail the job
    errors: list[str] = field(default_factory=list)  # the tool could not do its job
    gaps: list[str] = field(default_factory=list)  # files the tool did not (fully) analyse
    suppressed: dict[str, int] = field(default_factory=lambda: {k: 0 for k in SUPPRESSION_KINDS})


# --------------------------------------------------------------------------------------------
# process helper: a wall-clock bound that also stops the tool's children
# --------------------------------------------------------------------------------------------


def run_bounded(
    cmd: list[str],
    timeout: float,
    *,
    cwd: str | Path | None = None,
    env: dict[str, str] | None = None,
    capture: bool = True,
) -> subprocess.CompletedProcess:
    """Run `cmd` for at most `timeout` seconds. With `capture` stdout and stderr are returned as
    text; without it both are discarded (nothing a tool prints is ever echoed). On a timeout the
    whole process group is killed, because a tool such as Semgrep starts workers of its own that
    would otherwise keep the output pipe open and the job running. Raises TimeoutExpired."""
    popen_kw: dict = {"cwd": cwd, "env": env, "stdin": subprocess.DEVNULL}
    if os.name == "posix":
        popen_kw["start_new_session"] = True
    if capture:
        popen_kw.update(stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, encoding="utf-8", errors="replace")
    else:
        popen_kw.update(stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    proc = subprocess.Popen(cmd, **popen_kw)
    try:
        out, err = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        _kill_tree(proc)
        try:
            proc.communicate(timeout=10)
        except Exception:  # noqa: BLE001 - best effort; the caller reports the timeout
            pass
        raise
    return subprocess.CompletedProcess(cmd, proc.returncode, out, err)


def _kill_tree(proc: subprocess.Popen) -> None:
    try:
        if os.name == "posix":
            os.killpg(proc.pid, signal.SIGKILL)
        else:
            proc.kill()
    except (ProcessLookupError, PermissionError, OSError):
        try:
            proc.kill()
        except OSError:
            pass


# --------------------------------------------------------------------------------------------
# matching: linear in the size of the pattern times the size of the path, never backtracking
# --------------------------------------------------------------------------------------------


def _wild(pattern: str, text: str) -> bool:
    """`*` matches any run of characters, `?` one character, everything else itself. The classic
    two-pointer matcher: it remembers only the last `*`, so it is O(len(pattern) * len(text)) and
    cannot blow up however many `*` the pattern has."""
    p = t = 0
    star = -1
    mark = 0
    n, m = len(text), len(pattern)
    while t < n:
        if p < m and pattern[p] == "*":
            star, mark = p, t
            p += 1
        elif p < m and (pattern[p] == "?" or pattern[p] == text[t]):
            p += 1
            t += 1
        elif star != -1:
            p = star + 1
            mark += 1
            t = mark
        else:
            return False
    while p < m and pattern[p] == "*":
        p += 1
    return p == m


def rule_matches(pattern: str, rule: str) -> bool:
    return _wild(pattern, rule)


@dataclass(frozen=True)
class Glob:
    """A compiled path glob: segments split on `/`, where a segment that is exactly `**` crosses
    directories. Matching walks the path segments once per pattern segment (a small dynamic
    programme), so it is linear and a hostile `**/**/**/...` pattern costs nothing extra."""

    segments: tuple[str, ...]

    def match(self, path: str) -> bool:
        parts = path.split("/")
        size = len(parts)
        cur = {0}
        last = len(self.segments) - 1
        for i, seg in enumerate(self.segments):
            if seg == "**":
                lo = min(cur) if cur else size + 1
                # A `**` between segments may match nothing (`src/**/a.ts` matches `src/a.ts`);
                # a trailing one needs at least one segment (`dir/**` is what is *under* dir).
                cur = set(range(lo + (1 if i == last else 0), size + 1))
            else:
                cur = {k + 1 for k in cur if k < size and _wild(seg, parts[k])}
            if not cur:
                return False
        return size in cur


def compile_glob(glob: str) -> Glob:
    """`*` and `?` stay inside one path segment, `**` as a whole segment crosses segments. A glob
    with no `/` matches that name at any depth; a leading `/` anchors it at the repository root; a
    trailing `/` means everything under that directory."""
    g = glob.strip().replace("\\", "/")
    if len(g) > MAX_GLOB_LEN:
        raise ConfigError(f"a glob is longer than {MAX_GLOB_LEN} characters")
    anchored = g.startswith("/")
    g = g.lstrip("/")
    if g.endswith("/"):
        g += "**"
    if not anchored and "/" not in g:
        g = "**/" + g
    segs: list[str] = []
    for s in g.split("/"):
        if not s:
            continue
        if s == "**":
            if segs and segs[-1] == "**":
                continue  # `**/**` is `**`
            segs.append(s)
        else:
            segs.append(re.sub(r"\*+", "*", s))
    if len(segs) > MAX_GLOB_SEGMENTS:
        raise ConfigError(f"a glob has more than {MAX_GLOB_SEGMENTS} path segments")
    if sum(s.count("*") for s in segs if s != "**") > MAX_GLOB_STARS:
        raise ConfigError(f"a glob has more than {MAX_GLOB_STARS} wildcards")
    return Glob(tuple(segs))


def names_something(glob: str) -> bool:
    """True when the glob names a file or directory: some segment has a character that is not a
    wildcard once the last segment's extension is set aside (`**/*.ts` names nothing in particular)."""
    segs = [s for s in glob.strip().replace("\\", "/").split("/") if s]
    if segs:
        segs[-1] = re.sub(r"\.[A-Za-z0-9]+$", "", segs[-1])
    return any(c not in "*?" for s in segs for c in s)


def matches_any(path: str, globs: list[Glob]) -> bool:
    return any(g.match(path) for g in globs)


# --------------------------------------------------------------------------------------------
# config
# --------------------------------------------------------------------------------------------

_GUARD_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)*$")
# Names a guard must not have. A guard becomes a *sanitizer* in the URL rules, so a name that is a
# global, a builtin, a coercion or an HTTP client would clean every value that passes through it (or
# hide the fetch itself). The first or the last segment decides: `JSON.stringify`, `String` and
# `helpers.fetch` are out, `net.safeUrl` and `lib.http.safeUrl` are fine.
_GUARD_DENY = frozenset(
    """
    String Number Boolean Object Array JSON URL URLSearchParams Math Date Symbol BigInt Promise
    Buffer Map Set WeakMap WeakSet RegExp Error Function Reflect Proxy Intl Atomics
    encodeURIComponent encodeURI decodeURIComponent decodeURI escape unescape parseInt parseFloat
    isNaN isFinite eval require import fetch process console window document globalThis global
    self this super module exports undefined NaN Infinity null true false
    axios got undici ky ofetch superagent request http https http2 tls dns page browser
    new await async typeof void delete in of instanceof return throw yield var let const class
    function if else for while do switch case default try catch finally with
    """.split()
)
_SEVERITIES = ("informational", "low", "medium", "high")
_TOP_KEYS = {
    "version",
    "browser-helpers",
    "outbound-guards",
    "exclude-paths",
    "allow",
    "zizmor-min-severity",
}


def guard_problem(name: str) -> str | None:
    """Why `name` cannot be a guard function, or None when it can."""
    if len(name) > MAX_GUARD_LEN:
        return f"longer than {MAX_GUARD_LEN} characters"
    if not _GUARD_RE.match(name):
        return "not a plain (dotted) function name"
    parts = name.split(".")
    if parts[0] in _GUARD_DENY or parts[-1] in _GUARD_DENY:
        return "a global, builtin or HTTP client name cannot be a guard"
    return None


@dataclass
class AllowEntry:
    rule: str
    paths: list[Glob]
    reason: str


@dataclass
class Config:
    browser_helpers: list[str] = field(default_factory=list)
    outbound_guards: list[str] = field(default_factory=list)
    exclude_paths: list[str] = field(default_factory=list)
    allow: list[AllowEntry] = field(default_factory=list)
    zizmor_min_severity: str = "medium"
    source: str = ""  # where it was read from, for the summary
    problems: list[str] = field(default_factory=list)  # entries refused, or a config that was not usable

    def __post_init__(self) -> None:
        self._exclude = [compile_glob(g) for g in self.exclude_paths + [TOOLING_DIR_NAME + "/"]]
        self._helpers = [compile_glob(g) for g in self.browser_helpers]

    def excluded(self, path: str) -> bool:
        return matches_any(path, self._exclude)

    def allowed(self, rule: str, path: str) -> bool:
        if rule == "browser-launch-outside-helper" and matches_any(path, self._helpers):
            return True
        # `gitleaks:github-pat` is matched by `gitleaks` and by `gitleaks:*` alike.
        names = {rule, rule.split(":", 1)[0]}
        return any(any(rule_matches(a.rule, n) for n in names) and matches_any(path, a.paths) for a in self.allow)


def _str_list(cfg: dict, key: str) -> list[str]:
    value = cfg.get(key, [])
    if value is None:
        return []
    if not isinstance(value, list) or not all(isinstance(v, str) and v.strip() for v in value):
        raise ConfigError(f"`{key}` must be a list of non-empty strings")
    if len(value) > MAX_ENTRIES:
        raise ConfigError(f"`{key}` has more than {MAX_ENTRIES} entries")
    return [v.strip() for v in value]


def _check_shape(text: str, source: str) -> None:
    """Refuse a config that is too big or too deeply nested before the YAML parser sees it."""
    if len(text.encode("utf-8", errors="replace")) > MAX_CONFIG_BYTES:
        raise ConfigError(f"{source} is larger than {MAX_CONFIG_BYTES // 1024} KiB")
    depth = deepest = 0
    for ch in text:
        if ch in "[{":
            depth += 1
            deepest = max(deepest, depth)
        elif ch in "]}":
            depth = max(0, depth - 1)
    if deepest > MAX_FLOW_DEPTH:
        raise ConfigError(f"{source} is nested more than {MAX_FLOW_DEPTH} levels deep")
    for line in text.splitlines():
        stripped = line.lstrip(" ")
        if len(line) - len(stripped) > MAX_CONFIG_INDENT or re.match(r"(?:-\s+){%d}" % MAX_FLOW_DEPTH, stripped):
            raise ConfigError(f"{source} is nested too deeply")


def parse_config(text: str, source: str = CONFIG_NAME) -> Config:
    _check_shape(text, source)
    try:
        raw = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise ConfigError(f"{source} is not valid YAML ({type(exc).__name__})") from None
    except (RecursionError, MemoryError, ValueError, TypeError, OverflowError) as exc:
        raise ConfigError(f"{source} could not be parsed ({type(exc).__name__})") from None
    if raw is None:
        raw = {}
    if not isinstance(raw, dict):
        raise ConfigError(f"{source} must be a mapping at the top level")
    unknown = sorted(set(map(str, raw)) - _TOP_KEYS)
    if unknown:
        raise ConfigError(f"unknown key(s) in {source}: {', '.join(unknown)}")
    if raw.get("version", 1) != 1:
        raise ConfigError(f"{source}: only `version: 1` exists")

    problems: list[str] = []

    # Guard names become code patterns and sanitizers in the URL rules: plain dotted identifiers
    # only, never a global or a metavariable, and few of them. A refused entry is dropped, loudly.
    guards: list[str] = []
    for g in _str_list(raw, "outbound-guards"):
        why = guard_problem(g)
        if why:
            problems.append(f"`outbound-guards` entry ignored ({why}): {g[:MAX_GUARD_LEN]!r}")
        elif len(guards) >= MAX_GUARDS:
            problems.append(f"`outbound-guards` entry ignored (more than {MAX_GUARDS} guards): {g!r}")
        else:
            guards.append(g)

    helpers: list[str] = []
    for h in _str_list(raw, "browser-helpers"):
        if not names_something(h):
            problems.append(f"`browser-helpers` entry ignored (it names no file, it would match everything): {h[:60]!r}")
            continue
        try:
            compile_glob(h)
        except ConfigError as exc:
            problems.append(f"`browser-helpers` entry ignored ({exc}): {h[:60]!r}")
            continue
        if len(helpers) >= MAX_GUARDS:
            problems.append(f"`browser-helpers` entry ignored (more than {MAX_GUARDS} helpers): {h[:60]!r}")
            continue
        helpers.append(h)

    allow_raw = raw.get("allow") or []
    if not isinstance(allow_raw, list):
        raise ConfigError("`allow` must be a list")
    if len(allow_raw) > MAX_ENTRIES:
        raise ConfigError(f"`allow` has more than {MAX_ENTRIES} entries")
    allow: list[AllowEntry] = []
    for i, entry in enumerate(allow_raw):
        if not isinstance(entry, dict) or set(entry) - {"rule", "paths", "reason"}:
            raise ConfigError(f"`allow` entry {i + 1} takes `rule`, `paths` and `reason` only")
        rule, paths, reason = entry.get("rule"), entry.get("paths"), entry.get("reason")
        if not isinstance(rule, str) or not rule.strip():
            raise ConfigError(f"`allow` entry {i + 1} needs a `rule` (a rule id, or `*`)")
        if len(rule.strip()) > MAX_RULE_PATTERN_LEN:
            raise ConfigError(f"`allow` entry {i + 1}: `rule` is longer than {MAX_RULE_PATTERN_LEN} characters")
        if not isinstance(paths, list) or not paths or not all(isinstance(p, str) and p.strip() for p in paths):
            raise ConfigError(f"`allow` entry {i + 1} needs `paths`, a list of globs")
        if len(paths) > MAX_ENTRIES:
            raise ConfigError(f"`allow` entry {i + 1} has more than {MAX_ENTRIES} paths")
        if not isinstance(reason, str) or len(reason.strip()) < 3:
            raise ConfigError(f"`allow` entry {i + 1} needs a `reason`: the reason is what a reviewer reads")
        allow.append(AllowEntry(rule.strip(), [compile_glob(p) for p in paths], reason.strip()))

    severity = str(raw.get("zizmor-min-severity", "medium")).lower()
    if severity not in _SEVERITIES:
        raise ConfigError(f"`zizmor-min-severity` must be one of {', '.join(_SEVERITIES)}")

    exclude = _str_list(raw, "exclude-paths")
    for g in exclude:
        compile_glob(g)  # raises ConfigError for an over-long or over-wide glob

    return Config(
        browser_helpers=helpers,
        outbound_guards=guards,
        exclude_paths=exclude,
        allow=allow,
        zizmor_min_severity=severity,
        source=source,
        problems=problems,
    )


def _decode_config(raw: bytes, source: str) -> str:
    if len(raw) > MAX_CONFIG_BYTES:
        raise ConfigError(f"{source} is larger than {MAX_CONFIG_BYTES // 1024} KiB")
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        raise ConfigError(f"{source} is not valid UTF-8") from None


def load_config(root: Path, name: str = CONFIG_NAME, ref: str = "") -> Config:
    """The repository's config. With `ref` (the base commit of a pull request) it is read from that
    commit and not from the checked-out tree: a pull request cannot loosen the check that judges it.
    A file that is absent at `ref` means defaults, whatever the pull request adds."""
    if ref:
        if not commit_exists(root, ref):
            raise ConfigError(f"the base commit {ref[:12]} is not in the checkout, so {name} could not be read from it")
        blob = f"{ref}:{name}"
        size = subprocess.run(["git", "cat-file", "-s", blob], cwd=root, capture_output=True, text=True)
        if size.returncode != 0:
            return Config(source=f"(none at base commit {ref[:12]}: defaults)")
        if int(size.stdout.strip() or 0) > MAX_CONFIG_BYTES:
            raise ConfigError(f"{name} is larger than {MAX_CONFIG_BYTES // 1024} KiB")
        proc = subprocess.run(["git", "cat-file", "blob", blob], cwd=root, capture_output=True)
        if proc.returncode != 0:
            raise ConfigError(f"{name} could not be read from the base commit")
        return parse_config(_decode_config(proc.stdout, name), f"{name} at base commit {ref[:12]}")
    path = root / name
    if path.is_symlink():
        raise ConfigError(f"{name} is a symbolic link")
    if not path.is_file():
        return Config(source="(none: defaults)")
    with open(path, "rb") as fh:
        raw = fh.read(MAX_CONFIG_BYTES + 1)
    return parse_config(_decode_config(raw, name), name)


def blob_id(root: Path, rev: str, name: str) -> str:
    """The object id of `name` at `rev`, or '' when it does not exist there."""
    proc = subprocess.run(["git", "rev-parse", "--verify", "--quiet", f"{rev}:{name}"], cwd=root, capture_output=True, text=True)
    return proc.stdout.strip() if proc.returncode == 0 else ""


# --------------------------------------------------------------------------------------------
# git and the diff ratchet
# --------------------------------------------------------------------------------------------


def git(root: Path, *args: str, check: bool = True) -> str:
    proc = subprocess.run(
        ["git", "-c", "core.quotePath=false", *args],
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
_C_ESCAPES = {"a": 7, "b": 8, "f": 12, "n": 10, "r": 13, "t": 9, "v": 11, '"': 34, "\\": 92}


def unquote_git_path(s: str) -> str:
    """Undo git's C-style quoting of a path (`"a\\"b\\tc"`). git quotes a name with a quote, a
    backslash or a control character even with core.quotePath off."""
    if len(s) < 2 or not (s.startswith('"') and s.endswith('"')):
        return s
    body, out, i = s[1:-1], bytearray(), 0
    while i < len(body):
        c = body[i]
        if c != "\\" or i + 1 >= len(body):
            out += c.encode("utf-8")
            i += 1
            continue
        nxt = body[i + 1]
        if nxt in _C_ESCAPES:
            out.append(_C_ESCAPES[nxt])
            i += 2
        elif nxt in "01234567":
            j = i + 1
            while j < len(body) and j < i + 4 and body[j] in "01234567":
                j += 1
            out.append(int(body[i + 1 : j], 8) & 0xFF)
            i = j
        else:
            out += nxt.encode("utf-8")
            i += 2
    return out.decode("utf-8", errors="replace")


def _diff_target(raw: str) -> str | None:
    """The new-side path of a `+++ ` header (the part after `+++ `), or None for /dev/null."""
    raw = raw.rstrip("\r")
    if raw.startswith('"'):
        end = raw.rfind('"')
        name = unquote_git_path(raw[: end + 1])
    else:
        name = raw.split("\t")[0]  # git appends a tab after a name that contains a space
    if name == "/dev/null":
        return None
    return name[2:] if name.startswith("b/") else name


def parse_added_lines(diff: str) -> dict[str, set[int]]:
    """Added line numbers per file from `git diff -U0` output (new-file numbering)."""
    added: dict[str, set[int]] = {}
    current: str | None = None
    for line in diff.split("\n"):  # not splitlines(): a form feed or U+2028 in a line is not a break
        if line.startswith("+++ "):
            current = _diff_target(line[4:])
            if current is not None:
                added.setdefault(current, set())
            continue
        m = _HUNK.match(line)
        if m and current is not None:
            start = int(m.group(1))
            count = 1 if m.group(2) is None else int(m.group(2))
            added[current].update(range(start, start + count))
    return added


def parse_numstat_z(out: str) -> dict[str, int]:
    """Lines added per file from `git diff --numstat -z` (binary files, which show `-`, count as 1).
    Paths are NUL-terminated and never quoted, so this is the reliable list of what changed."""
    result: dict[str, int] = {}
    tokens = out.split("\0")
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        i += 1
        if not tok:
            continue
        fields = tok.split("\t", 2)
        if len(fields) != 3:
            continue
        added, _, path = fields
        if path == "":  # a rename or copy: the next two tokens are the old and the new path
            if i + 1 >= len(tokens):
                break
            path = tokens[i + 1]
            i += 2
        result[path] = 1 if added == "-" else int(added) if added.isdigit() else 1
    return result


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
    # Files git says gained lines but whose line numbers could not be read from the diff. Every
    # finding in them is kept: a reading failure must report more, never less.
    whole_files: set[str] = field(default_factory=set)

    def describe(self) -> str:
        if self.full:
            return "full scan: every finding in the repository" + (
                f" ({self.fallback_note})" if self.fallback_note else ""
            )
        return f"diff-aware: only findings on lines changed since {self.base[:12]}"

    def keeps(self, f: Finding) -> bool:
        if self.full:
            return True
        if f.path in self.whole_files:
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
    # `--text`: a `.gitattributes` the pull request carries (`* -diff`, `binary`) must not turn a
    # file's diff into "Binary files differ". No external diff driver, no textconv, fixed prefixes.
    common = ["--text", "--no-color", "--no-ext-diff", "--no-textconv", "--diff-filter=ACMR"]
    try:
        diff = git(root, "diff", "-U0", "--src-prefix=a/", "--dst-prefix=b/", *common, base, "HEAD")
        names = git(root, "diff", "--name-only", "-z", *common, base, "HEAD")
        numstat = git(root, "diff", "--numstat", "-z", *common, base, "HEAD")
    except RuntimeError:
        return Scope(full=True, fallback_note="the diff could not be computed, so the diff ratchet is off")
    touched = [n for n in names.split("\0") if n]
    added = parse_added_lines(diff)
    # Cross-check the parsed diff against the NUL-separated file list. A file that gained lines but
    # has no hunk in the parsed diff (an unusual name the parser did not match) is reported whole.
    whole = {p for p, n in parse_numstat_z(numstat).items() if n > 0 and not added.get(p)}
    return Scope(full=False, base=base, head="HEAD", pr_head=pr_head, added=added, touched=touched, whole_files=whole)


# --------------------------------------------------------------------------------------------
# output
# --------------------------------------------------------------------------------------------

_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")
MAX_SHOWN = 160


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


def warning_annotation(part: str, message: str) -> str:
    return f"::warning title={_esc_prop('security-static ' + part)}::{_esc_data(message)}"


def notice_annotation(part: str, message: str) -> str:
    return f"::notice title={_esc_prop('security-static ' + part)}::{_esc_data(message)}"


SUMMARY_ROW_CAP = 100
GAP_ROW_CAP = 20


def _md(s: str) -> str:
    """Our own fixed text (advice, rule notes) in a table cell or bullet: no breaks, no cell edges."""
    return _CONTROL.sub(" ", s).replace("|", "\\|")


def _plain(s: str) -> str:
    """Text that may carry something from the repository (a message that names a path): escape it
    so it cannot become markup, a link, an image or HTML."""
    s = html.escape(_CONTROL.sub(" ", s), quote=False)
    for ch in "\\`*_[]|!~":
        s = s.replace(ch, "\\" + ch)
    return s


def _code(s: str) -> str:
    """A repository path or name as an inline code span that cannot be closed from inside."""
    s = _CONTROL.sub(" ", s)
    if len(s) > MAX_SHOWN:
        s = s[:MAX_SHOWN] + "..."
    return "`" + s.replace("`", "'").replace("|", "\\|") + "`"


def render_part(res: PartResult) -> str:
    title = _md(res.name) + (f" ({_md(res.version)})" if res.version else "")
    n = len(res.findings)
    out = [f"### {title}: {n} finding{'s' if n != 1 else ''}", ""]
    for note in res.notes:
        out.append(f"- {_plain(note)}")
    for warning in res.warnings:
        out.append(f"- **warning:** {_plain(warning)}")
    for err in res.errors:
        out.append(f"- **could not run:** {_plain(err)}")
    s = res.suppressed
    out.append(
        "- hidden by the repository's configuration: "
        + ", ".join(f"{k} {s.get(k, 0)}" for k in SUPPRESSION_KINDS)
    )
    if res.gaps:
        out.append(f"- **not fully analysed ({len(res.gaps)} file{'s' if len(res.gaps) != 1 else ''}):**")
        for gap in res.gaps[:GAP_ROW_CAP]:
            out.append(f"  - {gap}")
        if len(res.gaps) > GAP_ROW_CAP:
            out.append(f"  - ...and {len(res.gaps) - GAP_ROW_CAP} more")
    out.append("")
    if res.findings:
        out += ["| Rule | Where | Fix |", "|---|---|---|"]
        for f in sorted(res.findings, key=lambda x: (x.path, x.line, x.rule))[:SUMMARY_ROW_CAP]:
            where = _code(f"{f.path}:{f.line}" if f.line else f.path)
            out.append(f"| {_code(f.rule)} | {where} | {_md(f.advice)} |")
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
                out.append(f"**{_code(rule)}** {_md(text)}")
                out.append("")
            out.append("</details>")
            out.append("")
    return "\n".join(out)


def gap_line(path: str, why: str) -> str:
    """One 'not fully analysed' entry, ready for the summary (the path is escaped here)."""
    return f"{_code(path)}: {_plain(why)}"


def emit(res: PartResult, mode: str, summary_file: str | None, scope: Scope, heading: bool) -> None:
    for f in sorted(res.findings, key=lambda x: (x.path, x.line, x.rule)):
        print(annotation(f, mode))
    for warning in res.warnings:
        print(warning_annotation(res.name, warning))
    for err in res.errors:
        print(tool_error_annotation(res.name, err, mode))
    if res.gaps:
        print(
            tool_error_annotation(
                res.name, f"{len(res.gaps)} file(s) were not fully analysed (see the job summary); they are not covered", mode
            )
        )
    hidden = sum(res.suppressed.values())
    if hidden:
        detail = ", ".join(f"{k} {res.suppressed.get(k, 0)}" for k in SUPPRESSION_KINDS)
        print(notice_annotation(res.name, f"{hidden} finding(s) hidden by the repository's configuration ({detail})"))
    print(
        f"security-static {res.name}: {len(res.findings)} finding(s), {len(res.errors)} tool error(s), "
        f"{len(res.gaps)} coverage gap(s), {hidden} hidden by configuration"
    )
    if summary_file:
        with open(summary_file, "a", encoding="utf-8") as fh:
            if heading:
                fh.write(f"## security-static ({mode} mode)\n\n{scope.describe()}\n\n")
            fh.write(render_part(res) + "\n")
