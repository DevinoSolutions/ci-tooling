# security-static: shared static security checks

A reusable workflow, `.github/workflows/security-static.yml`, that runs three kinds of check on every
pull request and reports them as annotations and a job summary. It is separate from `ci-lint.yml`
(whose callers track `@main`): adopting one does not change the other.

| Part | Tool | What it looks at |
|---|---|---|
| `semgrep` | Semgrep Community Edition, **local** rule pack in `rules/` | JavaScript and TypeScript source |
| `workflows` | zizmor (offline) and two custom checks | `.github/workflows` and `.github/actions` |
| `secrets` | gitleaks (`--redact`) and a tracked-file check | the pull request's commits, tracked `.env*` and key files |

Each part is its own workflow step, so each gets its own budget of GitHub annotations.

## Behaviour

* **`mode: warn` (default) advises; it does not fail the job.** Findings are annotations (`file:line`,
  rule id, one line of fix advice) and a job summary. A bad or oversized config, a tool that crashes or
  times out, a tooling checkout that fails and a file a tool could not analyse are all reported as
  warnings and the job still passes. (A caller whose `uses:` cannot be resolved is a different matter:
  GitHub fails that caller's whole run at startup, before any step.) `mode: enforce` fails on any
  finding, on any check that did not run, and on any file a tool could not fully analyse (Semgrep's
  parse errors, partial parses and timeouts, files over its size limit). Those files are listed in the
  summary in both modes.
* **The pull request under test cannot loosen the check that judges it.** On a `pull_request` the
  per-repository config is read from the **base commit**, not from the checked-out tree; if the pull
  request changes it the run says so once and the change takes effect after merge. Every tool runs with
  a configuration that ships with this tooling: gitleaks with `scripts/security-static/gitleaks.toml`
  (no `.gitleaks.toml`, no `.gitleaksignore`), zizmor with `--no-config`, Semgrep with no
  `.semgrepignore`. The tools' inline suppression comments (`nosemgrep`, `zizmor: ignore`,
  `gitleaks:allow`) are not honoured either; a false positive is silenced in the base-branch config
  (`allow:` with a reason). `git diff` runs with `--text`, so a `.gitattributes` in the pull request
  cannot hide added lines. What the config did hide is counted per part in the job summary
  ("hidden by the repository's configuration: allow-list N, exclude-paths N, inline markers N").
* **What it cannot do.** It is advice, not a gate. A pull request can still change the caller workflow
  (`mode`, `runner`, `tooling-ref`, even delete the job), the reusable workflow's pin, or the config
  file; those changes are visible in review and are not blocked. A warn-mode check protects against
  mistakes, not against a hostile author. If the check must hold against one, put the workflow files
  and `.security-static.yml` under CODEOWNERS with required review, use `mode: enforce` as a required
  status check, and keep the `uses:` pinned to a sha.
* **Diff-aware ratchet.** On a pull request only findings on lines the change adds or edits are
  reported, so an old codebase is not red on day one. `full-scan: true` reports everything (use it for
  a scheduled run). A finding counts as "on" a changed line when any line of its match changed, unless
  the match spans more than 8 lines, in which case only its first line counts. One filter in `run.py`
  covers Semgrep, zizmor, the workflow checks and the file checks; Semgrep's own `--baseline-commit`
  was not used because it scans the tree twice and cannot cover the other three.
* **No finding contains a secret.** A finding is a rule id, a path, a line number and a fixed sentence
  that comes from the rule. Source lines are never copied into output. gitleaks runs with `--redact`,
  its output streams are discarded, and only the rule id, file, line and short commit hash are read
  from its report.
* **Nothing leaves the runner, nothing writes back.** `permissions: contents: read` only, no pull
  request comments, no secrets, plain `pull_request` (never `pull_request_target`), so it is safe for
  pull requests from forks of a public repository. The only network traffic is fetching the pinned
  tools. Semgrep runs with `--metrics=off` and a local `--config` directory (no account, no `semgrep ci`,
  no registry); zizmor runs with `--offline` and no token; gitleaks only reads the local clone. The
  self-test runs Semgrep and zizmor inside a network-less namespace to prove it.

## Calling it

Copy `caller-template.yml` to `.github/workflows/security-static.yml`:

```yaml
jobs:
  security-static:
    uses: DevinoSolutions/ci-tooling/.github/workflows/security-static.yml@main
    with:
      mode: warn
      tooling-ref: main        # the same ref as after the `@` above
```

Inputs: `mode` (`warn`|`enforce`), `full-scan` (boolean), `runner` (label; empty picks `ubuntu-devino`
for a private caller and `ubuntu-latest` for a public one) and `tooling-ref` (required, see below).

**Public repositories and the runner.** For a public caller the first step fails the job (in both
modes: it is a safety rule, not a finding) when the runner is not a GitHub-hosted label or the job
landed on a self-hosted runner. That guard only stops this workflow. The control that matters is the
organisation's runner-group repository scoping: keep public repositories out of the self-hosted
groups, so a pull request that names a self-hosted label in its copy of the caller file queues for ever
instead of running there.

A **scheduled** caller has no repository visibility to read, so it must pass `runner:` (the workflow
refuses to start without it, before anything is checked out). The org `nightly-runner` lint rule wants
`runner: ubuntu-devino-nightly` for a private repository. The template shows the two lines to uncomment.

**`tooling-ref` is required.** A called workflow cannot learn its own commit (nothing inside it can
read the ref or sha the caller put after the `@`), so the rules and scripts are checked out from this
repository at `tooling-ref`, as `ci-lint.yml` does. A caller that pins `uses: ...@<40-hex sha>` **must
pass the same sha as `tooling-ref`**: otherwise a pinned workflow would run another commit's scripts.
There is no default to forget: leaving it out is a startup failure of the caller. `tooling-ref: main`
works and is reported as a warning in the job summary on every run. If the tooling cannot be fetched
(a bad ref, a GitHub outage) warn mode reports it and passes; enforce mode fails. If the `uses:` itself
cannot be resolved, GitHub fails the caller's run at startup in both modes.

## Per-repository config: `.security-static.yml`

Optional, at the repository root. See `security-static.example.yml`.

```yaml
version: 1
browser-helpers: [src/lib/browser.ts]        # files allowed to launch a headless browser
outbound-guards: [assertPublicUrl]           # functions that make a URL safe to fetch
exclude-paths: [e2e/fixtures/]               # paths no check looks at
allow:                                       # silence one rule for some paths; a reason is required
  - rule: secret-compared-with-equality
    paths: [src/legacy/webhook.ts]
    reason: compares a public identifier
zizmor-min-severity: medium
```

Globs: `*` and `?` stay inside one directory, a path segment that is exactly `**` crosses directories, a
name with no slash matches at any depth, a leading `/` anchors at the root, a trailing `/` means
everything below. `allow.rule` may use `*` and `?`. Matching is linear in the size of the glob and the
path (no regular expressions), and the config is bounded: at most 64 KiB, 100 entries per list, globs
of at most 200 characters, 24 path segments and 8 wildcards, 30 guard functions. A config that breaks a
bound, is not UTF-8, is nested too deeply or is not valid is reported as a tool error and the checks
run **with defaults** (so a broken config never means less checking).

`outbound-guards` must be plain dotted identifiers (`assertPublicUrl`, `net.safeUrl`): no Semgrep
metavariables (`$X`), no global, builtin or HTTP-client name (`String`, `Number`, `JSON.stringify`,
`encodeURIComponent`, `fetch`, `require`, `axios`...), at most 80 characters, at most 30 of them. A guard
becomes a sanitizer in the two URL rules, so a name that is a builtin would clean every value. An entry
that is refused is dropped and reported (a tool error: a warning in warn mode, a failure in enforce).
`browser-helpers` must name a file or directory (`**/*.ts` is refused: it would exempt everything).

**Where the file is read from.** On a `pull_request` it is read from the **base commit** (`git show
<base>:.security-static.yml`), not from the pull request's tree: a pull request cannot add an allow-list
entry for the finding it introduces. A file the base commit does not have means defaults, whatever the
pull request adds. If the pull request changes the file, the run emits one warning that the change
takes effect after merge. Push, scheduled and `full-scan` runs read it from the checked-out tree. Put
the file under CODEOWNERS if the check is enforced.

**Inline suppression is not honoured.** Neither Semgrep's `// nosemgrep`, zizmor's `# zizmor: ignore`
nor gitleaks' `gitleaks:allow` silences a finding: a comment in the file under review would let the
change silence the check that reads it. Use `allow:` (with a reason, reviewed with the config).
`# security-static: allow-...` markers in a workflow, which are this tooling's own, still work and are
counted. The summary of every part says how many findings the allow-list, `exclude-paths` and the
markers hid.

## Known gaps of the diff filter

The ratchet reports findings on lines a change adds or edits. It cannot see:

* **Removed lines.** Deleting a guard call (`assertPublicUrl(url);`) leaves the fetch on an unchanged
  line, so the finding it would now produce is not on an added line. The same goes for removing an
  `environment:` from a job, or adding a new source above an old sink. A `full-scan` (scheduled) run
  sees all of these.
* **A secret introduced only by a merge commit.** gitleaks reads the pull request's commits with
  `git log -p`, which shows no patch for a merge commit, so content that only a merge resolution brings
  in is not scanned. (The other parts read the tree, so they do see it, on changed lines.)
* A stale base: the diff is `base.sha..HEAD` of the merge commit, so when the base branch moved on, other
  people's lines can be reported. That is noise, not a miss.

A first push (no earlier commit to diff against) and a force-pushed branch fall back to a full scan and
say so; in `enforce` mode that reports the whole backlog, so use a `pull_request` caller.

Semgrep is given the changed files by name and run with `--disable-nosem` and
`--x-ignore-semgrepignore-files` (checked against the pinned 1.190.0 by the tests; the second is
marked internal by Semgrep, so re-check it when the pin moves). The second also drops Semgrep's
built-in ignore list, so `tests/`, `vendor/` and `*.min.js` are scanned; list what should not be under
`exclude-paths`. A full scan compares the tracked JavaScript and TypeScript files with what Semgrep
reports as scanned, so a file over its 1.5 MB limit is listed as not analysed instead of being skipped
quietly.

## Semgrep rules

Semgrep Community Edition, `mode: taint` where flow matters (taint mode is intra-function in the
Community Edition: a flow that crosses a function or file boundary is not seen). Each rule has a test
file next to it with `ruleid:` (must fire) and `ok:` (must not) cases; `semgrep --test` runs them in
the self-test.

| Rule | Fires on | Why it matters |
|---|---|---|
| `browser-launch-outside-helper` | `chromium/firefox/webkit/puppeteer.launch(...)` (and `launchPersistentContext`) outside the files listed under `browser-helpers` | One reviewed place should own the sandbox flags, timeouts and outbound policy of a browser that loads untrusted pages |
| `customer-url-fetched-without-guard` | a URL from a request (`req.body`, `.query`, `.params`, `await req.json()`, `searchParams`) reaching `fetch`, `axios`, `got`, `undici`, `page.goto`, unless it passes through a function in `outbound-guards` | Server-side request forgery: resolve once, check the address you connect to, re-check every redirect |
| `stored-url-fetched-without-guard` | the same sinks, for a url-named field (`url`, `website`, `webhookUrl`, ...) of a value read through an ORM-style `x.y.find*(...)` call | A URL saved earlier is as attacker-chosen as one just received |
| `csp-header-in-route-handler` | an exported `GET`/`POST`/... handler that sets `Content-Security-Policy` | `next.config` headers for the same path can replace the route's value; test the header actually served |
| `user-file-served-inline` | a body read from storage or disk sent with a non-literal `Content-Type` and no `Content-Disposition: attachment` (or an `inline` one) | A user file with an active type runs as a page on your origin |
| `secret-compared-with-equality` | `===`, `!==`, `==`, `!=` with `process.env.<NAME with SECRET\|TOKEN\|KEY\|PASSWORD>` on one side (also `Bearer ${...}` forms); not against a literal, and not `NEXT_PUBLIC_*` | Timing side channel: use a constant-time compare |
| `auth-skipped-outside-production` | a `NODE_ENV` / `isLocalDev` style test that returns early before a verification call, or wraps the verification call in a production-only branch | A non-production deployment, or a mistyped variable, accepts unauthenticated requests |

Both URL rules also treat `$guard(x)` as a sanitizer when it is used as a check statement
(`assertPublicUrl(url); fetch(url)`), and a literal `https://host/` prefix as one that fixes the host.
`scripts/security-static/run.py` appends the guard names from the config to a copy of the rules at run
time; the shipped rule files are not edited.

### Known gaps (false negatives, not widened yet)

Generic shapes the rules do not catch today. The rules are narrow on purpose (the noise of a wide
first version was worse than the misses), and recall is unmeasured: do not read a quiet run as
coverage of a vulnerability class.

* **URL fetched without a guard (request side).** Sources must be one of a short list of variable
  names (`req`, `request`, `ctx`, `context`, `event`); a framework that hands the request over under
  another name (`c.req.json()`, server-action form data, `input.url`, a decorated DTO, a renamed
  `searchParams`) is missed. Sinks miss `http(s).request/get`, `ky`, `ofetch`/`$fetch`, an aliased
  `node-fetch`, instances made with `axios.create()` or `got.extend`, and `new Request(url)`. Taint is
  within one function, so any helper that reads the request in another function hides the flow.
* **URL fetched without a guard (stored side).** Sources are ORM-style handles with `find*` methods; a
  query builder (`select().from()`), raw SQL, a `findBy*` on a name outside the list and a document
  model's static `find` are missed. The sink argument must mention `url` or `website`, so a stored
  `endpoint`, `target`, `domain` or `href` is missed. Calls that wrap the value (`new URL(x)`,
  `String(x)`, `x.trim()`) can stop the taint.
* **Headless browser outside the approved helper.** Only a bare `launch` on a known browser object;
  `connect`, `connectOverCDP`, a launch through a variable, an aliased default import and a spawned
  browser process are missed. Every e2e or screenshot script that launches a browser is reported (list
  them under `exclude-paths`). The rule says "not here"; it does not check that the helper is hardened.
* **CSP header in a route handler.** Only an exported `GET`/`POST`/... function declaration; arrow
  function exports, non-async handlers, Express-style `app.get`, middleware that sets headers and a
  header name held in a constant are missed. It reports every route that sets the header (a reminder,
  by design), and it cannot see the framework's own header configuration.
* **User file served inline.** Lower-case `content-type` keys, `new Headers({...})`, redirects to a
  signed URL, `sendFile`, proxying an upstream body, other storage SDKs and a presigned
  `ResponseContentDisposition` are missed. A literal `Content-Type` is exempt, so an active type
  (HTML, SVG) served inline from user content with a literal type is not reported.
* **Secret compared with equality.** Only a direct `process.env.X` operand. A secret copied into a
  constant first, an env wrapper object, a config property, a header read compared to an expected
  value, and `startsWith`/`includes` are missed. Any name containing `KEY` matches, so a cache key or a
  public key name is noise.
* **Auth skipped outside production.** The condition vocabulary is closed (`NODE_ENV`, `isDev`,
  `isProd`...); other switches (`SKIP_AUTH`, a platform environment name, `CI`, `isTest`), a check on
  an unset secret, ternaries and `isDev || verify(...)` in one condition are missed, and a call whose
  name contains `verify`/`auth`/`jwt`/`hmac`/`signature` after any early return under a dev flag may be
  noise.
* **Workflow checks.** `toJSON` and the `${{` that opens its expression must be on one line (and within
  the first 4000 characters of it). `publish-no-env` models tag pushes and releases only: a publishing
  job on a branch push, `workflow_dispatch` or `workflow_run`, or one that calls a reusable workflow, is
  not seen.

### Left out on purpose

* **"A header value alone skips an auth check"** (`req.headers.get("<literal>")` as the only condition):
  there is no way to tell from syntax that the header is the only gate. A rule that guessed would be
  noise, so it is not here; `auth-skipped-outside-production` covers the environment-keyed form instead.

### Known limits

Taint is within one function. A URL passed through a helper into another function is not followed, and
a guard that is inlined in a way the config cannot name is reported (silence it with `outbound-guards`
or `nosemgrep`). `user-file-served-inline` reads a body from `GetObjectCommand`, `getObject`, `fs.read*`,
`createReadStream` and bucket/Supabase `download`; other storage SDKs are not recognised.
`csp-header-in-route-handler` matches any exported HTTP-method function, not only Next.js `route.ts`.

## Workflow checks

zizmor runs `zizmor --offline --format json --collect workflows actions -- .github` with the persona
`regular` and `--min-severity` from `zizmor-min-severity` (default `medium`). Offline mode skips the
audits that need the GitHub API (for example known-vulnerable actions and impostor commits), so a
finding-free run is not a clean bill of health. A repository's own `zizmor.yml` is **not** read
(`--no-config`), inline `# zizmor: ignore` comments are not honoured (`--no-ignores`), and the workflow
and action files are named to zizmor one by one, so a `.gitignore` in the repository cannot hide one.

Two checks that zizmor has no audit for, in `workflow_checks.py`:

* **`toJSON-context`**: `toJSON(secrets)`, `toJSON(vars)` or `toJSON(env)` inside a `${{ }}` expression.
  Fix: reference the individual values the step needs.
* **`publish-no-env`**: a job that publishes (npm/pnpm/yarn publish, twine/uv/poetry publish,
  vsce/ovsx publish, cargo publish, gem/nuget push, docker push to Docker Hub or another public registry,
  fastlane/altool/eas store uploads, and the common publish actions) in a workflow triggered by a
  release or a tag push, with no `environment:` on the job. A bare `push:` trigger counts only when the
  job is gated on a tag. Fix: add `environment: <name>`, with required reviewers and a tag rule.

Escape hatches, with a required reason, like ci-lint's:

```yaml
# security-static: allow-toJSON-context <reason>        on the line, or in the comment block above it
# security-static: allow-publish-no-env <reason>        anywhere in the job, or in the workflow header
```

## Secrets

* **gitleaks** scans `base..head` of the pull request only (the whole history on a full scan), with
  `--redact`. A secret added and removed again inside the same pull request is still reported: it is in
  the history that would be merged. gitleaks runs with `--config scripts/security-static/gitleaks.toml`
  (its default rules, nothing else), `--gitleaks-ignore-path` pointing at an empty directory and
  `--ignore-gitleaks-allow`: a repository's `.gitleaks.toml`, `.gitleaksignore` and `gitleaks:allow`
  comments are **not** honoured, and `git log -p --text` keeps a `.gitattributes` from hiding a patch.
  Silence a known false positive with `allow:` (rule `gitleaks`, or `gitleaks:<rule-id>`) in
  `.security-static.yml`.
* **`tracked-env-file`**: a touched `.env`, `.env.*` or `.envrc` that is not `*.example`, `*.sample` or
  `*.template`.
* **`tracked-private-key`**: a touched private key file: `id_rsa`-style names, `*.pem`, `*.key`, `*.ppk`,
  `*.asc` whose first 8 KiB contain a private key block, and `*.p12`, `*.pfx`, `*.jks`, `*.keystore`.
  Only paths are reported, never content.

## How the tools are pinned

| Tool | Pin | Checked by |
|---|---|---|
| Semgrep CE 1.190.0, zizmor 1.33.1, PyYAML 6.0.2 and all 66 dependencies | `requirements.lock`, generated from `requirements.in` with `uv pip compile --generate-hashes` | `uv pip install --require-hashes --only-binary :all: --no-deps` |
| gitleaks 8.30.1 | version and sha256 in `.github/actions/fetch-security-tools/action.yml` | `sha256sum -c` on the cache path and on the download path, before extraction |
| `actions/cache`, `actions/checkout` | full commit sha with a version comment | the self-test |

`.github/actions/fetch-security-tools` restores a cache of the gitleaks tarball and uv's wheel cache,
installs, and saves the cache only where another run can read it (the same rule as `fetch-uv`: a
default-branch or scheduled run saves, a pull request run in another repository does not). The Semgrep
wheel is a `manylinux_2_34` build, so the runner needs glibc 2.34 or newer; the action says so rather
than installing something unverified. To upgrade: edit `requirements.in`, regenerate the lock
(`uv pip compile requirements.in --generate-hashes --python-version 3.12 --python-platform
x86_64-manylinux_2_34 --no-header -o requirements.lock`), and for gitleaks change version and sha256
together (the sha256 is the `linux_x64.tar.gz` line of the release's `checksums.txt`).

## Running it locally

```bash
uv venv .venv && uv pip install --python .venv/bin/python --require-hashes --only-binary :all: --no-deps -r scripts/security-static/requirements.lock
export PATH="$PWD/.venv/bin:$PATH"                      # plus a gitleaks binary on PATH
python scripts/security-static/run.py semgrep --full-scan
python scripts/security-static/run.py workflows --base origin/main
python scripts/security-static/run.py secrets --base origin/main --head HEAD
semgrep --test --metrics=off scripts/security-static/rules     # the rule tests
```

## Tests

```bash
python -m pytest scripts/security-static -q
```

The test dependencies are hash-locked too (`requirements-test.lock`, from `requirements-test.in`).
`tests/` covers the config and globs, the diff ratchet against real throwaway git repositories, the two
workflow checks (positive, negative and escape-hatch cases), the file checks, the gitleaks wrapper with a
stand-in binary (including that no output of the tool is ever echoed) and with the real one on a
synthetic token generated by the test, every Semgrep rule through `run.py`, the guard injection, the
no-network run, and static checks of the workflow, action and caller template (pins, permissions,
distinct concurrency groups, no `pull_request_target`, no token). Tests that need a tool skip when it is
not installed; `.github/workflows/security-static-selftest.yml` installs all three and runs everything,
the Semgrep rule tests included, and calls the reusable workflow on this repository.
