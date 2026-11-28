#!/usr/bin/env bash
# @comment -- "Checks that the TAP_GITHUB_TOKEN secret still authenticates and is not about to expire, so a dead tap token is reported by name instead of as a bare HTTP 401 after a release has already published"
#
# Why this exists: TAP_GITHUB_TOKEN was set on 2026-08-01 and began returning
# "HTTP 401: Bad credentials" between v1.7.0 (2026-10-26, green) and v1.8.0
# (2026-11-10, red) -- consistent with a 90-day personal access token. The
# release job then failed after binaries, the GitHub release and crates.io had
# all published, so the Homebrew tap sat on 1.7.0 through 1.9.2 and nothing
# said which secret was at fault.
#
# Usage: TAP_TOKEN=... check-tap-token.sh [min_days_left]
#   min_days_left  fail if the token expires in fewer than this many days
#                  (default 0: only fail if it no longer authenticates)
#
# What it can and cannot prove. It proves the token AUTHENTICATES (a revoked or
# expired token gets 401) and reads the expiry GitHub reports for it. It does
# NOT prove the token may DISPATCH the tap workflow (Actions: write): the tap is
# public, so any valid token can read it, and there is no read-only way to ask
# GitHub what a fine-grained token may write. Only a release proves that.
set -euo pipefail

TAP="Bugb-Technologies/homebrew-cxg"
MIN_DAYS="${1:-0}"
NEEDS="a token with access to ${TAP}: fine-grained PAT with Actions read+write and Contents read on that one repository (or a classic PAT with the repo and workflow scopes)"

fail() {
  echo "::error title=TAP_GITHUB_TOKEN::$1"
  echo "Fix: replace the cert-x-gen repository secret TAP_GITHUB_TOKEN with ${NEEDS}."
  echo "Then re-run only the failed release job: gh run rerun <run-id> --failed -R Bugb-Technologies/cert-x-gen"
  exit 1
}

# An empty secret would send no Authorization header, and the tap is public, so
# every read below would SUCCEED anonymously. Refuse that before any request.
if [ -z "${TAP_TOKEN:-}" ]; then
  fail "TAP_GITHUB_TOKEN is empty or not available to this workflow run."
fi

headers=$(mktemp)
trap 'rm -f "$headers"' EXIT

# @comment -- "One authenticated read of the tap's update-formula workflow; the token is sent only to api.github.com and never echoed"
code=$(curl -sS -o /dev/null -D "$headers" -w '%{http_code}' \
  -H "Authorization: Bearer ${TAP_TOKEN}" \
  -H "Accept: application/vnd.github+json" \
  -H "X-GitHub-Api-Version: 2022-11-28" \
  "https://api.github.com/repos/${TAP}/actions/workflows/update-formula.yml")

case "$code" in
  200) ;;
  401) fail "TAP_GITHUB_TOKEN no longer authenticates (HTTP 401: expired or revoked)." ;;
  403|404) fail "TAP_GITHUB_TOKEN authenticates but cannot see ${TAP}'s update-formula.yml (HTTP ${code})." ;;
  *) fail "Unexpected HTTP ${code} checking TAP_GITHUB_TOKEN against ${TAP}." ;;
esac

# GitHub sends this header for personal access tokens that have an expiry, e.g.
# "github-authentication-token-expiration: 2026-10-30 12:00:00 UTC". A token
# with no expiry (or a GitHub App token) sends none.
expiry=$(awk -F': ' 'tolower($1) == "github-authentication-token-expiration" { sub(/\r$/, "", $2); print $2 }' "$headers")

if [ -z "$expiry" ]; then
  echo "TAP_GITHUB_TOKEN authenticates and reports no expiry."
  exit 0
fi

# GNU date on the runner; gdate is the same tool under Homebrew on macOS.
DATE="date"
command -v gdate >/dev/null 2>&1 && DATE=gdate
if ! expiry_s=$("$DATE" -u -d "$expiry" +%s 2>/dev/null); then
  echo "::warning title=TAP_GITHUB_TOKEN::Could not parse the reported expiry '${expiry}'; skipping the days-left check."
  exit 0
fi
days_left=$(( (expiry_s - $("$DATE" -u +%s)) / 86400 ))

if [ "$days_left" -lt "$MIN_DAYS" ]; then
  fail "TAP_GITHUB_TOKEN expires ${expiry} (${days_left} days left, fewer than ${MIN_DAYS}). The next release would fail to update the Homebrew tap."
fi
echo "TAP_GITHUB_TOKEN authenticates; expires ${expiry} (${days_left} days left)."
