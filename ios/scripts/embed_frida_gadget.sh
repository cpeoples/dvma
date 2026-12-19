#!/usr/bin/env bash
# Embed the Frida gadget into an iOS IPA for on-device instrumentation without
# jailbreaking. Produces <base-without-ext>-frida.ipa next to the input.
#
# Usage: embed_frida_gadget.sh <base.ipa> [output.ipa] [codesign-identity]
#
# With a codesign identity, the gadget and app are signed with it; without one
# the gadget is inserted and the binaries are ad-hoc pseudo-signed (ldid) so the
# artifact is complete and a researcher re-signs it for their own device.
#
# Tooling (installed here if missing): applesign (npm), insert_dylib (built from
# source), ldid (brew). FRIDA_GADGET_VERSION pins the gadget; keep it in one
# place by setting the env var in the caller.
set -euo pipefail

base="${1:?usage: embed_frida_gadget.sh <base.ipa> [output.ipa] [identity]}"
out="${2:-${base%.ipa}-frida.ipa}"
identity="${3:-}"
gadget_version="${FRIDA_GADGET_VERSION:-17.2.17}"

[ -f "$base" ] || { echo "::error::base IPA not found: $base" >&2; exit 1; }

command -v applesign >/dev/null || npm install -g applesign
command -v ldid >/dev/null || brew install ldid
if ! command -v insert_dylib >/dev/null; then
  work="$(mktemp -d)"
  git clone --depth 1 https://github.com/tyilo/insert_dylib "$work/insert_dylib" >/dev/null 2>&1
  clang -o /usr/local/bin/insert_dylib "$work/insert_dylib/insert_dylib/main.c" \
    -framework CoreFoundation
  rm -rf "$work"
fi

gadget_url="https://github.com/frida/frida/releases/download/${gadget_version}/frida-gadget-${gadget_version}-ios-universal.dylib.gz"
tmp_gadget="$(mktemp -d)/FridaGadget.dylib"
echo "Fetching Frida gadget ${gadget_version}" >&2
curl -fsSL "$gadget_url" -o "$tmp_gadget.gz"
gunzip -f "$tmp_gadget.gz"

if [ -n "$identity" ]; then
  applesign -I "$tmp_gadget" -i "$identity" -o "$out" "$base"
else
  applesign -I "$tmp_gadget" -Z -o "$out" "$base"
fi
rm -f "$tmp_gadget"

[ -f "$out" ] || { echo "::error::gadget-embedded IPA was not produced: $out" >&2; exit 1; }
echo "Gadget-embedded IPA: $out" >&2
