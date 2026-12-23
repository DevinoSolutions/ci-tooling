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
    compile_glob,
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
    assert compile_glob(glob).match(path) is expected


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


# -- linear matching (a hostile glob must not cost CPU) ------------------------------------------


def test_glob_with_many_doublestars_returns_fast_on_a_deep_path():
    import time

    hostile = "/".join(["**"] * 40) + "/x"  # the shape that made a regex matcher run for minutes
    deep = "/".join(["d"] * 60) + "/y"
    start = time.perf_counter()
    assert compile_glob(hostile).match(deep) is False
    assert compile_glob(hostile).match(deep.rsplit("/", 1)[0] + "/x") is True
    assert time.perf_counter() - start < 0.5


def test_a_star_chain_does_not_backtrack():
    import time

    from common import _wild

    start = time.perf_counter()
    assert _wild("*a" * 30 + "b", "a" * 2000) is False
    assert time.perf_counter() - start < 0.5


@pytest.mark.parametrize(
    "glob,fragment",
    [
        ("a" * 201, "longer than"),
        ("/".join(["d"] * 30), "path segments"),
        ("a*b*c*d*e*f*g*h*i*", "wildcards"),
    ],
)
def test_oversized_globs_are_refused(glob, fragment):
    with pytest.raises(ConfigError, match=fragment):
        compile_glob(glob)
    with pytest.raises(ConfigError, match=fragment):
        parse_config(f"exclude-paths: ['{glob}']\n")


# -- the config is bounded before it is parsed -----------------------------------------------------


def test_a_config_that_is_not_utf8_is_a_config_error_not_a_crash(tmp_path):
    (tmp_path / ".security-static.yml").write_bytes(b"allow: []\n# \xff\xfe\x00broken\n")
    with pytest.raises(ConfigError, match="UTF-8"):
        common.load_config(tmp_path)


@pytest.mark.parametrize(
    "text",
    [
        "a: " + "[" * 5000 + "]" * 5000 + "\n",  # flow nesting
        "- " * 5000 + "x\n",  # block sequences on one line
        "".join(" " * (2 * i) + "k:\n" for i in range(200)),  # indentation nesting
        "x: " + "a" * (70 * 1024) + "\n",  # size
    ],
)
def test_oversized_or_deeply_nested_config_is_refused_without_a_crash(text):
    with pytest.raises(ConfigError):
        parse_config(text)


def test_too_many_entries_are_refused():
    with pytest.raises(ConfigError, match="more than"):
        parse_config("exclude-paths: [" + ",".join(f"a{i}" for i in range(101)) + "]\n")
    entries = "".join(f"  - {{rule: r, paths: [a], reason: why}}\n" for _ in range(101))
    with pytest.raises(ConfigError, match="more than"):
        parse_config("allow:\n" + entries)


def test_a_config_symlink_is_refused(tmp_path):
    if not hasattr(__import__("os"), "symlink"):
        pytest.skip("no symlinks")
    target = tmp_path / "elsewhere.yml"
    target.write_text("version: 1\n")
    link = tmp_path / ".security-static.yml"
    try:
        link.symlink_to(target)
    except OSError:
        pytest.skip("cannot create symlinks here")
    with pytest.raises(ConfigError, match="symbolic link"):
        common.load_config(tmp_path)


# -- guards and helpers are validated -----------------------------------------------------------


@pytest.mark.parametrize(
    "name",
    [
        "$X", "$X.y", "foo$", "a(); evil", "a b", "a-b", "", "x" * 81,
        "String", "Number", "Boolean", "Object.keys", "Array", "JSON.stringify", "URL",
        "encodeURIComponent", "encodeURI", "parseInt", "fetch", "require", "axios.get", "new", "process.env",
        "helpers.fetch", "util.String",
    ],
)  # fmt: skip
def test_guard_names_that_are_metavariables_builtins_or_not_identifiers_are_refused(name):
    quoted = name.replace("'", "''")
    cfg = parse_config(f"outbound-guards: ['{quoted}']\n") if name.strip() else parse_config("outbound-guards: []\n")
    assert cfg.outbound_guards == []
    if name.strip():
        assert cfg.problems and "outbound-guards" in cfg.problems[0]


def test_ordinary_guard_names_are_kept_and_the_list_is_bounded():
    cfg = parse_config("outbound-guards: [assertPublicUrl, guardedFetch, net.safeUrl, lib.http.safeUrl]\n")
    assert cfg.outbound_guards == ["assertPublicUrl", "guardedFetch", "net.safeUrl", "lib.http.safeUrl"]
    assert cfg.problems == []
    many = parse_config("outbound-guards: [" + ",".join(f"g{i}" for i in range(40)) + "]\n")
    assert len(many.outbound_guards) == 30 and len(many.problems) == 10


def test_a_guard_cannot_reach_the_rule_pack_unvalidated(tmp_path):
    import run

    dest = tmp_path / "rules"
    dest.mkdir()
    run.build_rules_dir(Path(__file__).resolve().parents[1] / "rules", dest, ["$X", "String", "okGuard"])
    text = (dest / "customer-url-fetched-without-guard.yaml").read_text()
    assert "okGuard(...)" in text and "String(...)" not in text and "$X(...)" not in text


@pytest.mark.parametrize("glob", ["**", "*", "**/*", "**/*.ts", "/", "?"])
def test_a_browser_helper_that_names_nothing_is_refused(glob):
    cfg = parse_config(f"browser-helpers: ['{glob}']\n")
    assert cfg.browser_helpers == [] and cfg.problems
    assert not cfg.allowed("browser-launch-outside-helper", "src/anything.ts")


def test_a_browser_helper_that_names_a_file_is_kept():
    cfg = parse_config("browser-helpers: [src/lib/browser.ts, tools/**/browser.ts]\n")
    assert len(cfg.browser_helpers) == 2 and cfg.problems == []


# -- the config is read from the base commit on a pull request ------------------------------------


def _repo(tmp_path):
    _git(tmp_path, "init", "-q", "-b", "main")
    (tmp_path / "README.md").write_text("hi\n")
    _git(tmp_path, "add", ".")
    _git(tmp_path, "commit", "-qm", "base")
    return tmp_path


def test_config_comes_from_the_base_commit_not_the_pull_request_tree(tmp_path):
    repo = _repo(tmp_path)
    base = common.git(repo, "rev-parse", "HEAD").strip()
    # the pull request adds a config that silences everything
    (repo / ".security-static.yml").write_text(
        "exclude-paths: ['**']\nallow:\n  - {rule: '*', paths: ['**'], reason: nothing to see}\n"
        "browser-helpers: [src/lib/browser.ts]\n"
    )
    _git(repo, "add", ".")
    _git(repo, "commit", "-qm", "pr")
    tree_cfg = common.load_config(repo)
    assert tree_cfg.allowed("any-rule", "a/b.ts")  # what the old behaviour would have used
    base_cfg = common.load_config(repo, ref=base)
    assert not base_cfg.allowed("any-rule", "a/b.ts")
    assert not base_cfg.excluded("a/b.ts")
    assert base_cfg.allow == [] and base_cfg.browser_helpers == []
    assert "base commit" in base_cfg.source


def test_the_base_commits_config_wins_over_the_pull_requests(tmp_path):
    repo = _repo(tmp_path)
    (repo / ".security-static.yml").write_text("exclude-paths: [vendor/]\n")
    _git(repo, "add", ".")
    _git(repo, "commit", "-qm", "config")
    base = common.git(repo, "rev-parse", "HEAD").strip()
    (repo / ".security-static.yml").write_text("exclude-paths: ['**']\n")
    _git(repo, "commit", "-qam", "pr loosens it")
    cfg = common.load_config(repo, ref=base)
    assert cfg.excluded("vendor/a.ts") and not cfg.excluded("src/a.ts")
    assert common.blob_id(repo, base, ".security-static.yml") != common.blob_id(repo, "HEAD", ".security-static.yml")
    assert common.blob_id(repo, "HEAD", "nope.yml") == ""


def test_a_base_commit_that_is_not_in_the_checkout_is_a_config_error(tmp_path):
    repo = _repo(tmp_path)
    with pytest.raises(ConfigError, match="not in the checkout"):
        common.load_config(repo, ref="1" * 40)


# -- the diff ratchet cannot be blinded by the pull request ---------------------------------------


def test_a_gitattributes_in_the_pull_request_cannot_hide_added_lines(tmp_path):
    repo = _repo(tmp_path)
    base = common.git(repo, "rev-parse", "HEAD").strip()
    (repo / ".gitattributes").write_text("* -diff\n*.ts binary\n")
    (repo / "a.ts").write_text("one\ntwo\n")
    _git(repo, "add", ".")
    _git(repo, "commit", "-qm", "pr")
    scope = build_scope(repo, base, "HEAD", full_scan=False)
    assert scope.added.get("a.ts") == {1, 2}
    assert scope.keeps(Finding("semgrep", "r", "a.ts", 2, "x"))


def test_paths_with_quotes_backslashes_and_control_characters_keep_their_added_lines(tmp_path):
    import sys

    if sys.platform == "win32":
        pytest.skip("such file names cannot be created here")
    repo = _repo(tmp_path)
    base = common.git(repo, "rev-parse", "HEAD").strip()
    names = ['we"ird.ts', "back\\slash.ts", "tab\there.ts", "new\nline.ts", "sp ace.ts", "caf\u00e9.ts"]
    for n in names:
        (repo / n).write_text("a\nb\n")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "pr")
    scope = build_scope(repo, base, "HEAD", full_scan=False)
    assert sorted(scope.touched) == sorted(names)
    for n in names:
        assert scope.added.get(n) == {1, 2}, n
        assert scope.keeps(Finding("semgrep", "r", n, 2, "x")), n
    assert scope.whole_files == set()


def test_unquote_git_path():
    from common import unquote_git_path

    assert unquote_git_path('"a\\"b\\\\c\\td"') == 'a"b\\c\td'
    assert unquote_git_path('"caf\\303\\251.ts"') == "caf\u00e9.ts"
    assert unquote_git_path("plain.ts") == "plain.ts"


def test_parse_added_lines_reads_a_quoted_header_and_a_name_with_a_space():
    diff = (
        'diff --git "a/q\\"x.ts" "b/q\\"x.ts"\n--- "a/q\\"x.ts"\n+++ "b/q\\"x.ts"\n@@ -0,0 +1,2 @@\n+a\n+b\n'
        "diff --git a/sp ace.ts b/sp ace.ts\n--- a/sp ace.ts\t\n+++ b/sp ace.ts\t\n@@ -1 +3 @@\n-a\n+b\n"
    )
    assert parse_added_lines(diff) == {'q"x.ts': {1, 2}, "sp ace.ts": {3}}


def test_a_file_git_says_changed_but_the_diff_parser_missed_is_reported_whole():
    from common import parse_numstat_z

    out = "3\t0\tsrc/a.ts\0-\t-\timg.bin\0" + "2\t1\t\0old name.ts\0new name.ts\0" + "0\t4\tonly-deleted.ts\0"
    assert parse_numstat_z(out) == {"src/a.ts": 3, "img.bin": 1, "new name.ts": 2, "only-deleted.ts": 0}
    s = Scope(full=False, base="abc", added={}, whole_files={"odd.ts"})
    assert s.keeps(Finding("semgrep", "r", "odd.ts", 40, "x"))
    assert not s.keeps(Finding("semgrep", "r", "other.ts", 40, "x"))


# -- output: nothing from the repository can become markup or a workflow command ---------------------


HOSTILE = 'x`y|z\n## injected\r![beacon](https://example.invalid/p.png)<img src=x onerror=1>%0A::error::forged.ts'


def test_a_hostile_file_name_cannot_inject_markdown_into_the_summary():
    f = Finding("semgrep", "r", HOSTILE, 3, "advice")
    text = render_part(PartResult("Semgrep", "1", [f], errors=[f"could not read {HOSTILE}"], gaps=[common.gap_line(HOSTILE, f"bad {HOSTILE}")]))
    assert "\n## injected" not in text and "\r" not in text
    # the path sits inside one code span on a single table row
    row = next(l for l in text.splitlines() if l.startswith("| `r`"))
    assert row.count("|") - row.count("\\|") == 4
    # outside the code span of the table row there is no live image, link or tag
    import re

    outside = re.sub(r"(`+)[^\n]*?\1", "", "\n".join(l for l in text.splitlines() if not l.startswith("| `r`")))
    assert "<img" not in outside and "![" not in outside


def test_workflow_commands_escape_percent_returns_newlines_colons_and_commas():
    f = Finding("semgrep", "r:1,2", "a%b\rc\nd:e,f.ts", 1, "m\r\n::error::x 100%")
    line = annotation(f, "warn")
    assert "\n" not in line and "\r" not in line
    assert line == "::warning file=a%25b%0Dc%0Ad%3Ae%2Cf.ts,line=1,title=r%3A1%2C2::m%0D%0A::error::x 100%25"
    err = common.tool_error_annotation("part:x,y", "bad\r\nline", "warn")
    assert "\n" not in err and "%0D%0A" in err and "title=security-static part%3Ax%2Cy" in err


def test_the_summary_says_what_the_config_hid_and_lists_the_files_not_analysed():
    res = PartResult("Semgrep", "1", suppressed={"allow-list": 2, "exclude-paths": 5, "inline markers": 1}, gaps=[common.gap_line("big.ts", "too big")])
    text = render_part(res)
    assert "hidden by the repository's configuration: allow-list 2, exclude-paths 5, inline markers 1" in text
    assert "not fully analysed (1 file)" in text and "`big.ts`: too big" in text
    assert "allow-list 0, exclude-paths 0, inline markers 0" in render_part(PartResult("x"))


# -- a wall-clock bound that stops the tool's children too ------------------------------------------


def test_run_bounded_kills_the_whole_process_group_on_a_timeout():
    import subprocess
    import sys
    import time

    if sys.platform == "win32":
        pytest.skip("process groups are a POSIX feature")
    start = time.perf_counter()
    with pytest.raises(subprocess.TimeoutExpired):
        # the shell starts a worker that inherits the output pipe, like a scanner's child process
        common.run_bounded(["sh", "-c", "sleep 60 & sleep 60"], 1)
    assert time.perf_counter() - start < 6
