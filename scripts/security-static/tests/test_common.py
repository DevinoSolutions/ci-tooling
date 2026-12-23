"""Config, globs, the diff ratchet and the output format."""

import subprocess
from pathlib import Path

import pytest

import common
from common import (
    ConfigError,
    Finding,
    Scope,
    annotation,
    build_scope,
    glob_to_regex,
    parse_added_lines,
    parse_config,
    render_part,
    PartResult,
)


# -- globs -------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "glob,path,expected",
    [
        ("src/lib/browser.ts", "src/lib/browser.ts", True),
        ("src/lib/browser.ts", "src/lib/browser.tsx", False),
        ("browser.ts", "deep/er/browser.ts", True),  # no slash: any depth
        ("/browser.ts", "deep/browser.ts", False),  # leading slash anchors
        ("/browser.ts", "browser.ts", True),
        ("src/*.ts", "src/a.ts", True),
        ("src/*.ts", "src/x/a.ts", False),  # * stays in one directory
        ("src/**/*.ts", "src/x/y/a.ts", True),
        ("src/**/*.ts", "src/a.ts", True),
        ("e2e/", "e2e/a/b.ts", True),  # trailing slash: everything below
        ("e2e/", "src/e2e/a.ts", False),
        ("a?.ts", "ab.ts", True),
        ("a?.ts", "a/.ts", False),
        ("a.ts", "bba.ts", False),
    ],
)
def test_glob(glob, path, expected):
    assert bool(glob_to_regex(glob).match(path)) is expected


# -- config ------------------------------------------------------------------------------------


def test_empty_config_is_valid_and_has_defaults():
    cfg = parse_config("")
    assert cfg.browser_helpers == [] and cfg.outbound_guards == []
    assert cfg.zizmor_min_severity == "medium"


def test_example_config_parses():
    text = (Path(__file__).resolve().parents[1] / "security-static.example.yml").read_text(encoding="utf-8")
    cfg = parse_config(text)
    assert cfg.outbound_guards == ["assertPublicUrl", "guardedFetch", "net.safeUrl"]
    assert cfg.allowed("browser-launch-outside-helper", "src/lib/browser.ts")
    assert not cfg.allowed("browser-launch-outside-helper", "src/other.ts")
    assert cfg.allowed("secret-compared-with-equality", "src/legacy/webhook.ts")
    assert cfg.excluded("e2e/fixtures/a.ts")


@pytest.mark.parametrize(
    "text,fragment",
    [
        ("browser-helpers: x\n", "must be a list"),
        ("nonsense: 1\n", "unknown key"),
        ("version: 2\n", "version: 1"),
        ("outbound-guards: ['a(); evil']\n", "not a function name"),
        ("outbound-guards: ['a b']\n", "not a function name"),
        ("allow: [{rule: r, paths: [a]}]\n", "reason"),
        ("allow: [{rule: r, paths: [a], reason: ' '}]\n", "reason"),
        ("allow: [{rule: r, reason: because}]\n", "paths"),
        ("allow: [{paths: [a], reason: because}]\n", "rule"),
        ("allow: [{rule: r, paths: [a], reason: because, extra: 1}]\n", "only"),
        ("zizmor-min-severity: loud\n", "must be one of"),
        ("- a\n- b\n", "mapping"),
        ("a: [unclosed\n", "not valid YAML"),
    ],
)
def test_bad_config_is_refused_with_a_message(text, fragment):
    with pytest.raises(ConfigError, match=fragment):
        parse_config(text)


def test_allow_rule_may_be_a_wildcard():
    cfg = parse_config("allow:\n  - {rule: 'zizmor/*', paths: ['.github/workflows/old.yml'], reason: legacy}\n")
    assert cfg.allowed("zizmor/artipacked", ".github/workflows/old.yml")
    assert not cfg.allowed("secret-compared-with-equality", ".github/workflows/old.yml")


def test_tooling_checkout_is_always_excluded():
    assert parse_config("").excluded(".security-static-tooling/scripts/x.ts")


# -- the diff ratchet --------------------------------------------------------------------------

DIFF = """\
diff --git a/a.ts b/a.ts
index 111..222 100644
--- a/a.ts
+++ b/a.ts
@@ -3,0 +4,2 @@ ctx
+x
+y
@@ -10 +12 @@
-old
+new
@@ -20,2 +21,0 @@
-gone
-gone2
diff --git a/new file.ts b/new file.ts
new file mode 100644
--- /dev/null
+++ b/new file.ts
@@ -0,0 +1,3 @@
+a
+b
+c
diff --git a/del.ts b/del.ts
deleted file mode 100644
--- a/del.ts
+++ /dev/null
@@ -1,2 +0,0 @@
-a
-b
"""


def test_parse_added_lines():
    added = parse_added_lines(DIFF)
    assert added["a.ts"] == {4, 5, 12}  # the pure deletion adds nothing
    assert added["new file.ts"] == {1, 2, 3}
    assert "del.ts" not in added


def _scope(added):
    return Scope(full=False, base="abc", added=added)


def test_scope_keeps_only_findings_on_changed_lines():
    s = _scope({"a.ts": {10, 11}})
    assert s.keeps(Finding("semgrep", "r", "a.ts", 10, "x"))
    assert not s.keeps(Finding("semgrep", "r", "a.ts", 9, "x"))
    assert not s.keeps(Finding("semgrep", "r", "b.ts", 10, "x"))


def test_scope_uses_the_whole_span_of_a_short_match_and_the_first_line_of_a_long_one():
    s = _scope({"a.ts": {12}})
    assert s.keeps(Finding("semgrep", "r", "a.ts", 10, "x", end_line=13))  # edit inside a 4-line match
    assert not s.keeps(Finding("semgrep", "r", "a.ts", 1, "x", end_line=40))  # edit inside a 40-line block
    assert s.keeps(Finding("semgrep", "r", "a.ts", 12, "x", end_line=40))  # the first line itself


def test_scope_keeps_whole_file_findings_for_touched_files_only():
    s = _scope({"a.ts": {1}})
    assert s.keeps(Finding("secret-files", "r", "a.ts", 0, "x"))
    assert not s.keeps(Finding("secret-files", "r", "z.ts", 0, "x"))


def test_full_scope_keeps_everything():
    assert Scope(full=True).keeps(Finding("semgrep", "r", "any.ts", 99, "x"))


def _git(cwd, *args):
    subprocess.run(["git", "-c", "user.email=t@t", "-c", "user.name=t", *args], cwd=cwd, check=True, capture_output=True)


def test_build_scope_against_a_real_repository(tmp_path):
    _git(tmp_path, "init", "-q", "-b", "main")
    (tmp_path / "a.ts").write_text("one\ntwo\nthree\n")
    (tmp_path / "keep.ts").write_text("same\n")
    _git(tmp_path, "add", ".")
    _git(tmp_path, "commit", "-qm", "base")
    base = common.git(tmp_path, "rev-parse", "HEAD").strip()
    (tmp_path / "a.ts").write_text("one\nTWO\nthree\nfour\n")
    (tmp_path / "b.ts").write_text("new\n")
    _git(tmp_path, "add", ".")
    _git(tmp_path, "commit", "-qm", "change")
    scope = build_scope(tmp_path, base, "HEAD", full_scan=False)
    assert not scope.full
    assert scope.added == {"a.ts": {2, 4}, "b.ts": {1}}
    assert sorted(scope.touched) == ["a.ts", "b.ts"]


def test_build_scope_without_a_usable_base_falls_back_to_a_full_scan_and_says_so(tmp_path):
    _git(tmp_path, "init", "-q", "-b", "main")
    (tmp_path / "a.ts").write_text("x\n")
    _git(tmp_path, "add", ".")
    _git(tmp_path, "commit", "-qm", "c")
    for base in ("", "0" * 40, "not-a-sha"):
        scope = build_scope(tmp_path, base, "HEAD", full_scan=False)
        assert scope.full and scope.fallback_note
        assert "ratchet is off" in scope.describe()


def test_full_scan_flag_wins(tmp_path):
    assert build_scope(tmp_path, "abc1234", "HEAD", full_scan=True).full


# -- output ------------------------------------------------------------------------------------


def test_annotation_shape_and_escaping():
    f = Finding("semgrep", "my-rule", "src/a,b:c.ts", 7, "fix it: now\nsecond line 100%", severity="error", end_line=9)
    line = annotation(f, "enforce")
    assert line == "::error file=src/a%2Cb%3Ac.ts,line=7,endLine=9,title=my-rule::fix it: now%0Asecond line 100%25"


def test_warn_mode_never_emits_an_error_annotation():
    f = Finding("semgrep", "r", "a.ts", 1, "x", severity="error")
    assert annotation(f, "warn").startswith("::warning ")


def test_file_level_finding_has_no_line():
    assert "line=" not in annotation(Finding("secret-files", "r", "a/.env", 0, "x"), "warn")


def test_summary_lists_findings_and_caps_the_table():
    findings = [Finding("semgrep", "r", f"f{i}.ts", 1, "advice | with pipe", detail="what r means") for i in range(130)]
    text = render_part(PartResult("Semgrep", "1.2.3", findings))
    assert "### Semgrep (1.2.3): 130 findings" in text
    assert "advice \\| with pipe" in text
    assert "and 30 more" in text
    assert text.count("what r means") == 1  # each rule is explained once
