#!/usr/bin/env bash
# Resolve the release version from the git tag that triggered the build, so
# artifacts and the embedded app version follow the tag (vX.Y.Z -> X.Y.Z) and
# no manual pubspec edit is needed to cut a release.
#
# Order of precedence:
#   1. RELEASE_VERSION env (explicit override, e.g. workflow_dispatch input)
#   2. GITHUB_REF_NAME when it looks like a vX.Y.Z tag (strips the leading v)
#   3. the version: line in pubspec.yaml (local/dev fallback)
set -euo pipefail

if [ -n "${RELEASE_VERSION:-}" ]; then
  printf '%s\n' "${RELEASE_VERSION#v}"
  exit 0
fi

ref="${GITHUB_REF_NAME:-}"
if printf '%s' "$ref" | grep -qE '^v[0-9]+\.[0-9]+\.[0-9]+'; then
  printf '%s\n' "${ref#v}"
  exit 0
fi

sed -n 's/^version:[[:space:]]*\([0-9][0-9.]*\).*/\1/p' pubspec.yaml
