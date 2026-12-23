#!/usr/bin/env bash
# Install semgrep, zizmor and gitleaks into $SECTOOLS_DIR, using $SECTOOLS_CACHE_DIR as the cache the
# actions cache restores and saves. Inputs come in through the environment:
#   SECTOOLS_LOCK              hash-locked requirements file (workspace-relative)
#   SECTOOLS_GITLEAKS_VERSION  gitleaks release, no leading v
#   SECTOOLS_GITLEAKS_SHA256   sha256 of gitleaks_<version>_linux_x64.tar.gz
#   SECTOOLS_CACHE_DIR         directory the actions cache restores and saves
#   SECTOOLS_DIR               where the tools end up; exported as SECURITY_TOOLS_DIR
# Test-only: SECTOOLS_GITLEAKS_URL replaces the download URL (the digest check still runs).
#
# A failure here never fails the calling job on its own: the workflow runs this step with
# continue-on-error in warn mode, and every check then reports "tool not installed".
set -euo pipefail

lock="${SECTOOLS_LOCK:?}"
version="${SECTOOLS_GITLEAKS_VERSION:?}"
sha256="${SECTOOLS_GITLEAKS_SHA256:?}"
cache_dir="${SECTOOLS_CACHE_DIR:?}"
tools_dir="${SECTOOLS_DIR:?}"

asset="gitleaks_${version}_linux_x64.tar.gz"
url="${SECTOOLS_GITLEAKS_URL:-https://github.com/gitleaks/gitleaks/releases/download/v${version}/${asset}}"
tarball="$cache_dir/$asset"
mkdir -p "$cache_dir" "$tools_dir/bin"

# The lock file is workspace-relative: make it absolute, then leave the workspace. The workspace is
# the repository under review, and uv would otherwise read a `uv.toml`, a `[tool.uv]` table in a
# `pyproject.toml` or a `.python-version` from it (index URLs, `required-version`, find-links...).
lock="$(realpath "$lock")"
cd "$tools_dir"

matches_pin() {
  echo "${sha256}  $1" | sha256sum -c - >/dev/null 2>&1
}

# --- gitleaks ------------------------------------------------------------------------------------
if [ -f "$tarball" ] && ! matches_pin "$tarball"; then
  echo "::warning::cached $asset does not match the pinned sha256; downloading it again"
  rm -f "$tarball"
fi
if [ ! -f "$tarball" ]; then
  rm -f "$tarball.part"
  # Each attempt is bounded, and github.com release downloads redirect to a CDN that has answered
  # 5xx for minutes at a time: retry patiently, then give up loudly.
  curl --fail --silent --show-error --location \
    --max-time 60 --retry 20 --retry-delay 3 --retry-max-time 120 --retry-all-errors \
    --output "$tarball.part" "$url"
  if ! matches_pin "$tarball.part"; then
    rm -f "$tarball.part"
    echo "::error::$asset does not match the pinned sha256; not installing it"
    exit 1
  fi
  mv "$tarball.part" "$tarball"
fi
tar -xzf "$tarball" -C "$tools_dir/bin" gitleaks
chmod +x "$tools_dir/bin/gitleaks"

# --- semgrep, zizmor, pyyaml ---------------------------------------------------------------------
export UV_CACHE_DIR="$cache_dir/uv"
# `--no-config`: no uv.toml or pyproject.toml discovery at all, whatever the directory.
uv --no-config venv --python "${UV_PYTHON:-3.12}" "$tools_dir/venv" >/dev/null
uv --no-config pip install --python "$tools_dir/venv/bin/python" \
  --require-hashes --only-binary :all: --no-deps --quiet -r "$lock"
uv --no-config cache prune --ci >/dev/null 2>&1 || true

# --- what is installed ---------------------------------------------------------------------------
"$tools_dir/venv/bin/semgrep" --version
"$tools_dir/venv/bin/zizmor" --version
"$tools_dir/bin/gitleaks" version

{
  echo "SECURITY_TOOLS_DIR=$tools_dir"
} >> "${GITHUB_ENV:-/dev/null}"
