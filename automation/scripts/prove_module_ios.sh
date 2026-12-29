#!/usr/bin/env bash
# prove_module_ios.sh <module_id>
# Drives one DVMA module on the connected iPad via the dvma:// deep link, then
# pulls and prints the on-device evidence artifact from the app container.
# FOR AUTHORIZED SECURITY-TRAINING USE ONLY.
#
# Unlike Android there is no `adb input`; we open the module with its deep link
# and rely on the module's action running (native-probe modules record on open
# or on a single auto-run). For modules that need a button tap, drive them from
# the UI and re-run the pull step.
set -uo pipefail

MOD="${1:?usage: prove_module_ios.sh <module_id>}"
DEV="${DVMA_IOS_UDID:-48cd43a5ebbf66d2925cb3e7f82951141f7b25df}"
PKG="com.dvma"
OUT=/tmp/dvma_ios_container

open_module() {
  xcrun devicectl device process launch \
    --device "$DEV" --terminate-existing \
    --environment "DVMA_OPEN_MODULE=$MOD" "$PKG" >/dev/null 2>&1
}

pull_artifact() {
  rm -rf "$OUT"
  xcrun devicectl device copy from --device "$DEV" \
    --domain-type appDataContainer --domain-identifier "$PKG" \
    --source "Documents/dvma-artifacts/$MOD.txt" \
    --destination "$OUT/$MOD.txt" >/dev/null 2>&1
}

# 1) Launch the module via the native openModuleOnLaunch seam (keyboard-free).
open_module
sleep 5

# 2) Pull the artifact for this module.
pull_artifact
echo "=== iOS ARTIFACT: ${MOD}.txt ==="
if [ -f "$OUT/$MOD.txt" ]; then
  cat "$OUT/$MOD.txt"
else
  echo "(no artifact file - module may need a manual button tap, or its iOS leg is a Dart fallback)"
fi
