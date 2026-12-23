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

* **`mode: warn` (default) never fails the job.** Findings are annotations (`file:line`, rule id, one
  line of fix advice) and a job summary. A check that could not run says so, and still does not fail the
  job. `mode: enforce` fails on any finding and on any check that did not run.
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
```

Inputs: `mode` (`warn`|`enforce`), `full-scan` (boolean), `runner` (label; empty picks `ubuntu-devino`
for a private caller and `ubuntu-latest` for a public one) and `tooling-ref` (see below).

A **scheduled** caller has no repository visibility to read, so it must pass `runner:` (the workflow
refuses to start without it, before anything is checked out). The org `nightly-runner` lint rule wants
`runner: ubuntu-devino-nightly` for a private repository. The template shows the two lines to uncomment.

**`tooling-ref`.** A called workflow cannot learn its own commit, so the rules and scripts are checked
out from this repository at `tooling-ref` (default `main`), exactly as `ci-lint.yml` does. A caller
that pins `uses: ...@<sha>` should pass the same sha as `tooling-ref`; one on `@main` leaves it alone.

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

Globs: `*` and `?` stay inside one directory, `**` crosses directories, a name with no slash matches at
any depth, a leading `/` anchors at the root, a trailing `/` means everything below. `allow.rule` may end
in `*`. An invalid file is reported as a tool error rather than ignored.

The file is read from the checked-out tree, so changing it is an ordinary, reviewable diff; put it
under CODEOWNERS if the check is enforced. Per line, use Semgrep's `// nosemgrep: <rule-id>`; for
zizmor, its `# zizmor: ignore[<audit>]` comment.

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
finding-free run is not a clean bill of health. A repository's own `zizmor.yml` is honoured.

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
  the history that would be merged. `gitleaks:allow` on a line marks a known false positive; a repo's
  `.gitleaks.toml` and `.gitleaksignore` are honoured.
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

`tests/` covers the config and globs, the diff ratchet against real throwaway git repositories, the two
workflow checks (positive, negative and escape-hatch cases), the file checks, the gitleaks wrapper with a
stand-in binary (including that no output of the tool is ever echoed) and with the real one on a
synthetic token generated by the test, every Semgrep rule through `run.py`, the guard injection, the
no-network run, and static checks of the workflow, action and caller template (pins, permissions,
distinct concurrency groups, no `pull_request_target`, no token). Tests that need a tool skip when it is
not installed; `.github/workflows/security-static-selftest.yml` installs all three and runs everything,
the Semgrep rule tests included, and calls the reusable workflow on this repository.
