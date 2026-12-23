#!/usr/bin/env bash
# Run one security-static part with the pinned tools on PATH.
#
#   run.sh <semgrep|workflows|secrets> [run.py options...]
#
# Needs SECURITY_TOOLS_DIR (set by the fetch-security-tools action). When the tools are not there,
# warn mode says so and exits 0, enforce mode fails: a check that did not run must not pass quietly.
set -uo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" && pwd)"
py="${SECURITY_TOOLS_DIR:-/nonexistent}/venv/bin/python"

if [ ! -x "$py" ]; then
  mode="${SECURITY_MODE:-warn}"
  level="warning"
  [ "$mode" = "enforce" ] && level="error"
  echo "::${level} title=security-static::the pinned tools are not installed, so the '${1:-?}' check did not run"
  [ "$mode" = "enforce" ] && exit 1
  exit 0
fi

export PATH="$SECURITY_TOOLS_DIR/venv/bin:$SECURITY_TOOLS_DIR/bin:$PATH"
export SEMGREP_SEND_METRICS=off SEMGREP_ENABLE_VERSION_CHECK=0 ZIZMOR_OFFLINE=1 NO_COLOR=1
exec "$py" -I "$here/run.py" "$@"
