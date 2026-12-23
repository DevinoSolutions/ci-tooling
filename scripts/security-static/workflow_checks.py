"""Two workflow checks zizmor has no audit for, in the style of scripts/ci-lint/lint.py.

  toJSON-context      a step expands `toJSON(secrets)`, `toJSON(vars)` or `toJSON(env)`
  publish-no-env      a job that publishes a package, image or store build runs on a tag push or a
                      release and names no `environment:`

Both are findings about structure, never about values. The text of a command is never copied into a
finding: a publish step is reported by the kind of publish it is ("npm publish"), not by its line.

Escape hatch, in the same shape ci-lint uses and with the reason required:

    # security-static: allow-toJSON-context <reason>          same line, or the comment block above
    # security-static: allow-publish-no-env <reason>          anywhere in the job, or the file header
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from common import Finding

# --------------------------------------------------------------------------------------------
# YAML with line numbers
# --------------------------------------------------------------------------------------------


class LDict(dict):
    """A mapping that remembers the 1-based line of each key (and of itself)."""

    line: int = 0
    key_lines: dict


class LList(list):
    line: int = 0
    item_lines: list


class _LineLoader(yaml.SafeLoader):
    pass


def _construct_mapping(loader: _LineLoader, node: yaml.MappingNode) -> LDict:
    loader.flatten_mapping(node)
    out = LDict()
    out.line = node.start_mark.line + 1
    out.key_lines = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=True)
        out[key] = loader.construct_object(value_node, deep=True)
        out.key_lines[key] = key_node.start_mark.line + 1
    return out


def _construct_sequence(loader: _LineLoader, node: yaml.SequenceNode) -> LList:
    out = LList()
    out.line = node.start_mark.line + 1
    out.item_lines = []
    for item in node.value:
        out.append(loader.construct_object(item, deep=True))
        out.item_lines.append(item.start_mark.line + 1)
    return out


_LineLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _construct_mapping)
_LineLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_SEQUENCE_TAG, _construct_sequence)


def load_with_lines(text: str) -> Any:
    return yaml.load(text, Loader=_LineLoader)  # noqa: S506 - a SafeLoader subclass


# --------------------------------------------------------------------------------------------
# escape-hatch markers
# --------------------------------------------------------------------------------------------

_MARKER = re.compile(r"#\s*security-static:\s*(allow-[A-Za-z-]+)\b(.*)$")


def _marker_reason(line: str, name: str) -> str | None:
    """The reason text when `line` carries marker `name`, else None."""
    m = _MARKER.search(line)
    if m and m.group(1).lower() == name.lower():
        return m.group(2).strip()
    return None


def marker_near(lines: list[str], lineno: int, name: str) -> bool:
    """A marker with a reason on `lineno` (1-based) or in the comment block directly above it."""
    reason = _marker_reason(lines[lineno - 1], name)
    if reason:
        return True
    i = lineno - 2
    while i >= 0 and lines[i].lstrip().startswith("#"):
        reason = _marker_reason(lines[i], name)
        if reason:
            return True
        i -= 1
    return False


def marker_in_range(lines: list[str], first: int, last: int, name: str) -> bool:
    return any(_marker_reason(lines[i - 1], name) for i in range(first, min(last, len(lines)) + 1))


# --------------------------------------------------------------------------------------------
# check 1: toJSON(secrets | vars | env)
# --------------------------------------------------------------------------------------------

# GitHub expression functions are case-insensitive. The call has to sit inside `${{ ... }}`, so a
# step name or a comment that merely mentions the function is not a finding.
_TOJSON = re.compile(r"\$\{\{(?:(?!\}\}).)*?\btoJSON\s*\(\s*(secrets|vars|env)\s*\)", re.IGNORECASE)

_TOJSON_ADVICE = {
    "secrets": "toJSON(secrets) puts every secret in one string; log masking misses JSON-escaped or re-encoded values. Pass only the named secrets this step needs, through env.",
    "vars": "toJSON(vars) dumps every configuration variable into a step, including ones nobody meant to publish. Reference the variables this step needs by name.",
    "env": "toJSON(env) dumps every environment value, and secrets are often mapped into env. Reference the variables this step needs by name.",
}
_TOJSON_DETAIL = (
    "A step expands the whole `secrets`, `vars` or `env` context into one value. Whatever prints it "
    "(an echo, a debug action, an artifact) prints all of them, and the runner's log masking only "
    "catches a value that appears verbatim. Name the individual values the step needs."
)


# The expression pattern is quadratic on a long line with many `${{` and no `}}`, and the line is
# attacker-controlled: look only at the first MAX_LINE characters of a line that mentions toJSON.
MAX_LINE = 4000
MAX_FILE_BYTES = 1024 * 1024


def _bump(suppressed: dict[str, int] | None, kind: str = "inline markers") -> None:
    if suppressed is not None:
        suppressed[kind] = suppressed.get(kind, 0) + 1


def check_tojson(rel: str, text: str, suppressed: dict[str, int] | None = None) -> list[Finding]:
    lines = text.splitlines()
    out: list[Finding] = []
    for n, line in enumerate(lines, start=1):
        if "tojson" not in line.lower() or line.lstrip().startswith("#"):
            continue
        for m in _TOJSON.finditer(line[:MAX_LINE]):
            if marker_near(lines, n, "allow-toJSON-context"):
                _bump(suppressed)
                continue
            ctx = m.group(1).lower()
            out.append(
                Finding(
                    "workflow", "toJSON-context", rel, n, _TOJSON_ADVICE[ctx], severity="error", detail=_TOJSON_DETAIL
                )
            )
    return out


# --------------------------------------------------------------------------------------------
# check 2: publishing job on a tag push or release with no environment
# --------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class _Kind:
    label: str
    pattern: re.Pattern[str]


def _cmd(body: str) -> re.Pattern[str]:
    """A shell command at the start of a line or after a separator, not inside a word."""
    return re.compile(r"(?:^|[\s;&|(`]|\$\()" + body, re.MULTILINE)


# `publish` / `push` as a whole word: `publish-docs` and `publish:types` are script names.
_END = r"(?![-\w:./])"
RUN_KINDS: list[_Kind] = [
    _Kind("npm publish", _cmd(r"(?:npm|pnpm|yarn|bun)\s+(?:[\w.=@/-]+\s+){0,3}?publish" + _END)),
    _Kind("twine upload", _cmd(r"(?:python3?\s+-m\s+)?twine\s+upload" + _END)),
    _Kind("uv/poetry/flit/hatch/pdm publish", _cmd(r"(?:uv|poetry|flit|hatch|pdm)\s+publish" + _END)),
    _Kind("vsce/ovsx publish", _cmd(r"(?:npx\s+)?(?:vsce|ovsx)\s+publish" + _END)),
    _Kind("cargo publish", _cmd(r"cargo\s+publish" + _END)),
    _Kind("gem push", _cmd(r"gem\s+push" + _END)),
    _Kind("nuget push", _cmd(r"(?:dotnet\s+)?nuget\s+push" + _END)),
    _Kind("store upload", _cmd(r"(?:bundle\s+exec\s+)?fastlane\s+(?:supply|deliver|pilot|upload_to_\w+)" + _END)),
    _Kind("store upload", _cmd(r"(?:fastlane\s+)?upload_to_(?:play_store|testflight|app_store)" + _END)),
    _Kind("store upload", _cmd(r"xcrun\s+altool\s+[^\n]*--upload-app")),
    _Kind("store upload", _cmd(r"eas\s+submit" + _END)),
]
USES_KINDS: list[_Kind] = [
    _Kind("PyPI publish action", re.compile(r"^pypa/gh-action-pypi-publish(?:@|/|$)", re.I)),
    _Kind("npm publish action", re.compile(r"^JS-DevTools/npm-publish(?:@|$)", re.I)),
    _Kind("extension store publish action", re.compile(r"^(?:HaaLeo/publish-vscode-extension|PlasmoHQ/bpp|mnao305/chrome-extension-upload|wdzeng/firefox-addon|browser-actions/release-chrome-extension)(?:@|$)", re.I)),
    _Kind("store upload action", re.compile(r"^(?:r0adkll/upload-google-play|Apple-Actions/upload-testflight-build|wzieba/Firebase-Distribution-Github-Action)(?:@|$)", re.I)),
]

_PUBLIC_REGISTRY_HOSTS = {
    "docker.io", "index.docker.io", "registry-1.docker.io", "registry.hub.docker.com",
    "ghcr.io", "quay.io", "public.ecr.aws", "mcr.microsoft.com", "gcr.io", "registry.gitlab.com",
}  # fmt: skip
_DOCKER_PUSH = _cmd(r"docker\s+(?:image\s+)?push\s+(?:(?:-[-\w=]+)\s+)*([^\s;&|)]+)")
_DOCKER_BUILDX_PUSH = _cmd(r"docker\s+buildx\s+build\b[^\n]*\s--push\b")


def _registry_host(ref: str) -> str | None:
    """The registry host of an image reference with no variable in it, '' for Docker Hub, None when
    the reference cannot be resolved from the text."""
    if "$" in ref or "{" in ref or not ref:
        return None
    first, _, rest = ref.partition("/")
    if rest and ("." in first or ":" in first or first == "localhost"):
        return first.lower()
    return ""  # no host part: Docker Hub


def _is_public_registry(host: str | None) -> bool | None:
    if host is None:
        return None
    return host == "" or host in _PUBLIC_REGISTRY_HOSTS


def _tag_or_release_trigger(doc: dict) -> tuple[bool, bool]:
    """(runs on a release, runs on a tag push) for the workflow's `on:`.

    A bare `push:` or `push` with no filter also fires on tags; a `push` with only `branches`
    (and `paths`) does not. YAML 1.1 reads the key `on` as the boolean True.
    """
    on = doc.get("on", doc.get(True))
    release = tag = False
    if isinstance(on, str):
        on = [on]
    if isinstance(on, list):
        release = "release" in on
        tag = "push" in on
    elif isinstance(on, dict):
        release = "release" in on
        if "push" in on:
            push = on["push"]
            if not isinstance(push, dict):
                tag = True
            elif "tags" in push or "tags-ignore" in push:
                tag = True
            elif not ({"branches", "branches-ignore", "paths", "paths-ignore"} & set(push)):
                tag = True
    return release, tag


_TAG_GUARD = re.compile(r"refs/tags/|ref_type\s*==\s*['\"]tag['\"]|github\.event_name\s*==\s*['\"]release['\"]", re.I)


def _step_publish_kind(step: dict, job_registries_public: bool | None) -> str | None:
    uses = step.get("uses")
    if isinstance(uses, str):
        for kind in USES_KINDS:
            if kind.pattern.search(uses.strip()):
                return kind.label
        if uses.lower().startswith("docker/build-push-action"):
            with_ = step.get("with") or {}
            push = str(with_.get("push", "")).strip().lower() if isinstance(with_, dict) else ""
            if push in ("true", "1") or push.startswith("${{"):
                tags = str(with_.get("tags", "")) if isinstance(with_, dict) else ""
                hosts = [_registry_host(t.strip()) for t in re.split(r"[\s,]+", tags) if t.strip()]
                known = [_is_public_registry(h) for h in hosts]
                if any(k is True for k in known) or (not any(k is not None for k in known) and job_registries_public):
                    return "docker push"
    run = step.get("run")
    if isinstance(run, str):
        text = "\n".join(l for l in run.splitlines() if not l.lstrip().startswith("#"))
        for kind in RUN_KINDS:
            if kind.pattern.search(text):
                return kind.label
        for m in _DOCKER_PUSH.finditer(text):
            verdict = _is_public_registry(_registry_host(m.group(1)))
            if verdict is True or (verdict is None and job_registries_public):
                return "docker push"
        if _DOCKER_BUILDX_PUSH.search(text) and job_registries_public:
            return "docker push"
    return None


def _job_logs_in_to_public_registry(job: dict) -> bool | None:
    """True when a docker/login-action in the job targets a public registry (no `registry:` means
    Docker Hub), None when the job has no login step at all."""
    seen = False
    for step in job.get("steps") or []:
        uses = step.get("uses") if isinstance(step, dict) else None
        if isinstance(uses, str) and uses.lower().startswith("docker/login-action"):
            seen = True
            with_ = step.get("with") or {}
            registry = str(with_.get("registry", "")).strip().lower() if isinstance(with_, dict) else ""
            if "${{" in registry:
                continue
            if registry == "" or registry in _PUBLIC_REGISTRY_HOSTS:
                return True
    return False if seen else None


_PUBLISH_ADVICE = (
    "this job publishes ({kind}) on a tag push or release but names no `environment:`. Add "
    "`environment: <name>` so the publish credentials live in a protected environment with required "
    "reviewers and a tag rule, not in repository-wide secrets."
)
_PUBLISH_DETAIL = (
    "A job that publishes a package, image or store build and is triggered by a tag push or a "
    "release is the last gate before the artifact reaches users. Without `environment:` its "
    "credentials are repository-wide secrets that any workflow run on that ref can read, and no "
    "reviewer approval stands between a pushed tag and the publish."
)


def check_publish(rel: str, text: str, suppressed: dict[str, int] | None = None) -> list[Finding]:
    try:
        doc = load_with_lines(text)
    except (yaml.YAMLError, RecursionError):
        return []
    if not isinstance(doc, dict) or not isinstance(doc.get("jobs"), dict):
        return []
    lines = text.splitlines()
    on_release, on_tag = _tag_or_release_trigger(doc)
    if not (on_release or on_tag):
        return []
    jobs: LDict = doc["jobs"]
    job_names = list(jobs)
    first_job_line = min(jobs.key_lines.values())
    if marker_in_range(lines, 1, first_job_line - 1, "allow-publish-no-env"):
        _bump(suppressed)
        return []
    out: list[Finding] = []
    for idx, name in enumerate(job_names):
        job = jobs[name]
        if not isinstance(job, dict) or not isinstance(job.get("steps"), list):
            continue  # a job that calls a reusable workflow has no steps to read
        if job.get("environment"):
            continue
        # A push-only trigger without a release counts only when the job itself is tag-gated.
        if not on_release and on_tag:
            doc_push = (doc.get("on") or doc.get(True))
            push_cfg = doc_push.get("push") if isinstance(doc_push, dict) else None
            filtered_to_tags = isinstance(push_cfg, dict) and ("tags" in push_cfg or "tags-ignore" in push_cfg)
            if not filtered_to_tags and not _TAG_GUARD.search(str(job.get("if", ""))):
                continue
        first = jobs.key_lines[name]
        last = (jobs.key_lines[job_names[idx + 1]] - 1) if idx + 1 < len(job_names) else len(lines)
        if marker_in_range(lines, first, last, "allow-publish-no-env"):
            _bump(suppressed)
            continue
        registries_public = _job_logs_in_to_public_registry(job)
        steps: LList = job["steps"]
        for i, step in enumerate(steps):
            if not isinstance(step, dict):
                continue
            kind = _step_publish_kind(step, registries_public)
            if kind:
                key = "run" if "run" in step else "uses"
                line = getattr(step, "key_lines", {}).get(key, steps.item_lines[i])
                out.append(
                    Finding(
                        "workflow",
                        "publish-no-env",
                        rel,
                        line,
                        _PUBLISH_ADVICE.format(kind=kind),
                        severity="error",
                        detail=_PUBLISH_DETAIL,
                    )
                )
                break  # one finding per job is enough to act on
    return out


# --------------------------------------------------------------------------------------------


def workflow_files(root: Path) -> list[str]:
    out: list[str] = []
    wf = root / ".github" / "workflows"
    if wf.is_dir():
        out += sorted(p.relative_to(root).as_posix() for p in wf.iterdir() if p.suffix in (".yml", ".yaml"))
    actions = root / ".github" / "actions"
    if actions.is_dir():
        out += sorted(
            p.relative_to(root).as_posix()
            for p in actions.rglob("*")
            if p.name in ("action.yml", "action.yaml")
        )
    return out


def run_checks(
    root: Path,
    rels: list[str],
    suppressed: dict[str, int] | None = None,
    gaps: list[tuple[str, str]] | None = None,
) -> list[Finding]:
    """The custom checks over `rels`. A file that cannot be checked (too big, not readable, not
    parseable in bounded time) is added to `gaps` as (path, reason) and the others still run."""
    findings: list[Finding] = []
    for rel in rels:
        path = root / rel
        try:
            if not path.is_file() or path.is_symlink():
                continue
            if path.stat().st_size > MAX_FILE_BYTES:
                if gaps is not None:
                    gaps.append((rel, f"larger than {MAX_FILE_BYTES // 1024} KiB, so the workflow checks skipped it"))
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
            findings += check_tojson(rel, text, suppressed)
            if "/workflows/" in "/" + rel:
                findings += check_publish(rel, text, suppressed)
        except Exception as exc:  # noqa: BLE001 - one bad file must not stop the others
            if gaps is not None:
                gaps.append((rel, f"the workflow checks failed on it ({type(exc).__name__})"))
    return findings
