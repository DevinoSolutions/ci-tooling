"""The two custom workflow checks: toJSON of a whole context, and publish without an environment."""

import pytest

from workflow_checks import check_publish, check_tojson, run_checks


# -- toJSON ------------------------------------------------------------------------------------


@pytest.mark.parametrize("ctx", ["secrets", "vars", "env"])
def test_tojson_of_a_whole_context_is_a_finding(ctx):
    text = f"jobs:\n  a:\n    steps:\n      - run: echo '${{{{ toJSON({ctx}) }}}}'\n"
    found = check_tojson("w.yml", text)
    assert [(f.rule, f.line) for f in found] == [("toJSON-context", 4)]
    assert found[0].severity == "error"


def test_function_name_is_case_insensitive_and_spacing_is_free():
    for expr in ("${{toJson(secrets)}}", "${{ TOJSON( vars ) }}", "${{ format('{0}', toJSON(env)) }}"):
        assert check_tojson("w.yml", f"      - run: echo {expr}\n"), expr


def test_found_in_env_and_with_blocks_too():
    text = "      - uses: x/y@v1\n        with:\n          dump: ${{ toJSON(secrets) }}\n"
    assert [f.line for f in check_tojson("w.yml", text)] == [3]


@pytest.mark.parametrize(
    "text",
    [
        "      - run: echo '${{ toJSON(github.event) }}'\n",  # not one of the three contexts
        "      - run: echo '${{ toJSON(secrets.ONE) }}'\n",  # one named value
        "      - name: never print toJSON(secrets)\n",  # not inside an expression
        "      # - run: echo '${{ toJSON(secrets) }}'\n",  # commented out
        "      - run: echo '${{ toJSON(matrix) }}'\n",
    ],
)
def test_near_misses_are_quiet(text):
    assert check_tojson("w.yml", text) == []


def test_escape_hatch_needs_a_reason():
    ok = "      # security-static: allow-toJSON-context redacted by a masking step, reviewed 2026-12\n      - run: echo '${{ toJSON(vars) }}'\n"
    bare = "      # security-static: allow-toJSON-context\n      - run: echo '${{ toJSON(vars) }}'\n"
    same_line = "      - run: echo '${{ toJSON(vars) }}' # security-static: allow-toJSON-context public config only\n"
    assert check_tojson("w.yml", ok) == []
    assert len(check_tojson("w.yml", bare)) == 1
    assert check_tojson("w.yml", same_line) == []


def test_finding_text_never_contains_the_command():
    text = "      - run: curl -H 'X: super-secret-value' ${{ toJSON(secrets) }}\n"
    f = check_tojson("w.yml", text)[0]
    assert "super-secret-value" not in f.advice + f.detail + f.rule


# -- publish without an environment -------------------------------------------------------------


def wf(on, job_body):
    return f"name: t\non:\n{on}\njobs:\n  publish:\n    runs-on: ubuntu-latest\n{job_body}\n"


TAG_PUSH = "  push:\n    tags: ['v*']"
RELEASE = "  release:\n    types: [published]"


def steps(*runs):
    out = "    steps:\n"
    for r in runs:
        out += f"      - run: {r}\n"
    return out.rstrip("\n")


@pytest.mark.parametrize(
    "run,kind",
    [
        ("npm publish --provenance", "npm publish"),
        ("pnpm -r publish --access public", "npm publish"),
        ("yarn npm publish", "npm publish"),
        ("npx vsce publish -p $VSCE_PAT", "vsce/ovsx publish"),
        ("ovsx publish -p $OVSX_PAT", "vsce/ovsx publish"),
        ("python -m twine upload dist/*", "twine upload"),
        ("uv publish", "uv/poetry/flit/hatch/pdm publish"),
        ("cargo publish", "cargo publish"),
        ("docker push ghcr.io/acme/app:latest", "docker push"),
        ("docker push acme/app:1", "docker push"),
        ("docker push docker.io/acme/app", "docker push"),
        ("bundle exec fastlane supply --aab app.aab", "store upload"),
        ("xcrun altool --upload-app -f app.ipa", "store upload"),
    ],
)
@pytest.mark.parametrize("on", [TAG_PUSH, RELEASE], ids=["tag-push", "release"])
def test_publishing_job_without_environment_is_a_finding(run, kind, on):
    found = check_publish(".github/workflows/p.yml", wf(on, steps("echo hi", run)))
    assert [f.rule for f in found] == ["publish-no-env"]
    assert kind in found[0].advice
    assert found[0].line == 10  # the publish step's run line, not the job
    assert "$VSCE_PAT" not in found[0].advice and "dist/" not in found[0].advice  # command text is not echoed


def test_environment_on_the_job_makes_it_quiet():
    body = "    environment: npm-publish\n" + steps("npm publish")
    assert check_publish("w.yml", wf(TAG_PUSH, body)) == []
    body = "    environment:\n      name: pypi\n" + steps("twine upload dist/*")
    assert check_publish("w.yml", wf(RELEASE, body)) == []


def test_branch_only_push_is_not_a_tag_trigger():
    on = "  push:\n    branches: [main]"
    assert check_publish("w.yml", wf(on, steps("npm publish"))) == []


def test_workflow_dispatch_and_pull_request_only_are_out_of_scope():
    assert check_publish("w.yml", wf("  workflow_dispatch:\n  pull_request:", steps("npm publish"))) == []


def test_bare_push_counts_only_when_the_job_is_gated_on_a_tag():
    gated = "    if: startsWith(github.ref, 'refs/tags/v')\n" + steps("npm publish")
    assert len(check_publish("w.yml", wf("  push:", gated))) == 1
    assert check_publish("w.yml", wf("  push:", steps("npm publish"))) == []
    typed = "    if: github.ref_type == 'tag'\n" + steps("npm publish")
    assert len(check_publish("w.yml", wf("  push:", typed))) == 1


def test_list_and_string_forms_of_on():
    assert len(check_publish("w.yml", "on: release\njobs:\n  p:\n    runs-on: x\n    steps:\n      - run: npm publish\n")) == 1
    assert len(check_publish("w.yml", "on: [push, release]\njobs:\n  p:\n    runs-on: x\n    if: github.event_name == 'release'\n    steps:\n      - run: npm publish\n")) == 1


@pytest.mark.parametrize(
    "run",
    [
        "npm run publish-docs",  # a script name, not the command
        "npm run build && npm test",
        "echo done; echo npm-publish-is-next",  # the word is not in command position
        "docker build -t app .",
        "docker push registry.internal.example/app:1",  # a host that is not a public registry
        "docker push $IMAGE",  # unresolvable, and the job logs in to no public registry
        "# npm publish",
    ],
)
def test_things_that_are_not_a_publish(run):
    assert check_publish("w.yml", wf(TAG_PUSH, steps(run))) == []


def test_uses_based_publishers_are_found():
    body = "    steps:\n      - uses: pypa/gh-action-pypi-publish@release/v1\n"
    assert len(check_publish("w.yml", wf(RELEASE, body))) == 1
    body = "    steps:\n      - uses: r0adkll/upload-google-play@v1\n"
    assert len(check_publish("w.yml", wf(TAG_PUSH, body))) == 1


def test_build_push_action_counts_only_when_it_pushes_somewhere_public():
    pushing = "    steps:\n      - uses: docker/build-push-action@v6\n        with:\n          push: true\n          tags: ghcr.io/acme/app:1\n"
    not_pushing = pushing.replace("push: true", "push: false")
    private = pushing.replace("ghcr.io/acme/app:1", "registry.internal.example/app:1")
    assert len(check_publish("w.yml", wf(TAG_PUSH, pushing))) == 1
    assert check_publish("w.yml", wf(TAG_PUSH, not_pushing)) == []
    assert check_publish("w.yml", wf(TAG_PUSH, private)) == []


def test_docker_push_of_a_variable_follows_the_registry_login():
    login_hub = "    steps:\n      - uses: docker/login-action@v3\n      - run: docker push $IMAGE\n"
    login_private = "    steps:\n      - uses: docker/login-action@v3\n        with:\n          registry: registry.internal.example\n      - run: docker push $IMAGE\n"
    assert len(check_publish("w.yml", wf(TAG_PUSH, login_hub))) == 1  # no registry: means Docker Hub
    assert check_publish("w.yml", wf(TAG_PUSH, login_private)) == []


def test_marker_in_the_job_or_the_header_with_a_reason():
    body = "    # security-static: allow-publish-no-env a dry run, nothing is uploaded\n" + steps("npm publish --dry-run")
    assert check_publish("w.yml", wf(TAG_PUSH, body)) == []
    header = "# security-static: allow-publish-no-env internal registry only, no public artifact\n" + wf(TAG_PUSH, steps("npm publish"))
    assert check_publish("w.yml", header) == []
    bare = wf(TAG_PUSH, "    # security-static: allow-publish-no-env\n" + steps("npm publish"))
    assert len(check_publish("w.yml", bare)) == 1


def test_one_finding_per_job_and_only_for_the_job_that_publishes():
    text = (
        "on:\n  release:\n    types: [published]\njobs:\n"
        "  build:\n    runs-on: x\n    steps:\n      - run: npm test\n"
        "  publish:\n    runs-on: x\n    steps:\n      - run: npm publish\n      - run: cargo publish\n"
        "  safe:\n    runs-on: x\n    environment: prod\n    steps:\n      - run: npm publish\n"
    )
    found = check_publish("w.yml", text)
    assert len(found) == 1 and found[0].line == 12


def test_reusable_workflow_jobs_and_broken_yaml_do_not_crash():
    assert check_publish("w.yml", "on: release\njobs:\n  p:\n    uses: o/r/.github/workflows/x.yml@main\n") == []
    assert check_publish("w.yml", "on: [unclosed\n") == []
    assert check_publish("w.yml", "") == []
    assert check_publish("w.yml", "- not a mapping\n") == []


# -- bounded input and counted markers ----------------------------------------------------------


def test_a_very_long_line_with_many_expression_openers_is_scanned_in_bounded_time():
    import time

    line = "      - run: echo " + "${{ toJSON( " * 20000 + "\n"  # many `${{`, no `}}`: quadratic for an unbounded regex
    start = time.perf_counter()
    assert check_tojson("w.yml", line) == []
    assert time.perf_counter() - start < 2


def test_a_deeply_nested_workflow_does_not_crash_the_publish_check():
    text = "on: release\njobs: " + "[" * 3000 + "]" * 3000 + "\n"
    assert check_publish("w.yml", text) == []


def test_markers_are_counted_when_they_hide_a_finding():
    hidden = {}
    text = "      # security-static: allow-toJSON-context debugging only\n      - run: echo '${{ toJSON(secrets) }}'\n"
    assert check_tojson("w.yml", text, hidden) == []
    assert hidden == {"inline markers": 1}
    hidden = {}
    header = "# security-static: allow-publish-no-env internal only\n" + wf(TAG_PUSH, steps("npm publish"))
    assert check_publish("w.yml", header, hidden) == []
    assert hidden == {"inline markers": 1}


def test_a_workflow_file_that_cannot_be_checked_is_a_gap_not_a_crash(tmp_path):
    wfdir = tmp_path / ".github" / "workflows"
    wfdir.mkdir(parents=True)
    (wfdir / "big.yml").write_text("on: push\n# " + "x" * (1024 * 1024 + 10) + "\n")
    (wfdir / "ok.yml").write_text("on: push\njobs:\n  a:\n    steps:\n      - run: echo '${{ toJSON(secrets) }}'\n")
    gaps = []
    found = run_checks(tmp_path, [".github/workflows/big.yml", ".github/workflows/ok.yml"], {}, gaps)
    assert [f.path for f in found] == [".github/workflows/ok.yml"]
    assert len(gaps) == 1 and gaps[0][0] == ".github/workflows/big.yml"
