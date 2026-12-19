#!/usr/bin/env bash
# Run a command with bounded retries and exponential backoff. Used to wrap the
# network-heavy build steps (flutter build, gradlew) so a transient dependency
# resolution hiccup (e.g. a flaky plugins.gradle.org response) retries instead
# of failing a PR or, worse, a release build.
#
# Usage: retry.sh <command> [args...]
# Env:   RETRY_ATTEMPTS (default 3), RETRY_BASE_DELAY seconds (default 15)
#
# Backoff is RETRY_BASE_DELAY * 2^(attempt-1): 15s, 30s, 60s, ...
set -euo pipefail

attempts="${RETRY_ATTEMPTS:-3}"
base_delay="${RETRY_BASE_DELAY:-15}"

[ "$#" -ge 1 ] || { echo "usage: retry.sh <command> [args...]" >&2; exit 2; }

attempt=1
delay="$base_delay"
while true; do
  if "$@"; then
    exit 0
  fi
  status=$?
  if [ "$attempt" -ge "$attempts" ]; then
    echo "::error::command failed after ${attempts} attempts (exit ${status}): $*" >&2
    exit "$status"
  fi
  echo "::warning::attempt ${attempt}/${attempts} failed (exit ${status}); retrying in ${delay}s: $*" >&2
  sleep "$delay"
  attempt=$((attempt + 1))
  delay=$((delay * 2))
done
