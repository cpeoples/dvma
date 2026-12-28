#!/usr/bin/env bash
# prove_module.sh <module_id>
# Drives one DVMA module on a connected device: searches for it, opens it,
# taps every DemoActionButton (scrolling as needed), then prints the on-device
# evidence artifact. FOR AUTHORIZED SECURITY-TRAINING USE ONLY.
set -uo pipefail

MOD="${1:?usage: prove_module.sh <module_id>}"
PKG="com.dvma"
UI=/sdcard/dvma_ui.xml

# Dump the current window, one node per line (uiautomator emits a single line).
dump() { adb shell uiautomator dump "$UI" >/dev/null 2>&1; adb shell cat "$UI" 2>/dev/null | tr '<' '\n<'; }

# center_of_node <line> -> echoes "CX CY" for the node's bounds="[x1,y1][x2,y2]"
center_of_node() {
  local b x1 y1 x2 y2
  b=$(echo "$1" | grep -oE 'bounds="\[[0-9]+,[0-9]+\]\[[0-9]+,[0-9]+\]"' | head -1)
  b=${b#bounds=\"}; b=${b%\"}
  x1=$(echo "$b" | sed -E 's/\[([0-9]+),([0-9]+)\]\[([0-9]+),([0-9]+)\]/\1/')
  y1=$(echo "$b" | sed -E 's/\[([0-9]+),([0-9]+)\]\[([0-9]+),([0-9]+)\]/\2/')
  x2=$(echo "$b" | sed -E 's/\[([0-9]+),([0-9]+)\]\[([0-9]+),([0-9]+)\]/\3/')
  y2=$(echo "$b" | sed -E 's/\[([0-9]+),([0-9]+)\]\[([0-9]+),([0-9]+)\]/\4/')
  echo "$(( (x1 + x2) / 2 )) $(( (y1 + y2) / 2 ))"
}

# 1) Return to the module list (unwind any open module via system Back).
for _ in 1 2 3; do
  if dump | grep -q 'dvma_search_field'; then break; fi
  adb shell input keyevent KEYCODE_BACK >/dev/null 2>&1 || true
  sleep 0.6
done
if ! dump | grep -q 'dvma_search_field'; then
  adb shell monkey -p "$PKG" -c android.intent.category.LAUNCHER 1 >/dev/null 2>&1
  sleep 1.2
fi

# 2) Focus the search field and type the id. A clean list (reached via Back)
#    already has an empty query; clear defensively with the clear button first.
CLR=$(dump | grep 'dvma_clear_search' | head -1)
if [ -n "$CLR" ]; then
  read -r qx qy <<<"$(center_of_node "$CLR")"
  adb shell input tap "$qx" "$qy"; sleep 0.8
fi
adb shell input tap 540 332; sleep 0.8
adb shell input text "$MOD"; sleep 2.0

# 3) Find the result row node and tap its center (retry once if text lagged).
ROW=$(dump | grep "vuln_row_${MOD}\"" | head -1)
if [ -z "$ROW" ]; then
  sleep 1.5
  ROW=$(dump | grep "vuln_row_${MOD}\"" | head -1)
fi
if [ -z "$ROW" ]; then echo "NO_ROW_FOR:$MOD"; exit 2; fi
read -r CX CY <<<"$(center_of_node "$ROW")"
adb shell input tap "$CX" "$CY"; sleep 1.2

# 4) Tap every demo_action button, twice over (scrolling between passes).
tap_buttons() {
  dump | grep 'resource-id="demo_action' | while IFS= read -r line; do
    read -r bx by <<<"$(center_of_node "$line")"
    [ -n "${bx:-}" ] && adb shell input tap "$bx" "$by" && sleep 1.3
  done
}
tap_buttons
adb shell input swipe 540 1800 540 700 300; sleep 0.6
tap_buttons
sleep 1.5

# 5) Print the evidence artifact.
echo "=== ARTIFACT: ${MOD}.txt ==="
adb shell "cat /storage/emulated/0/Android/data/${PKG}/files/dvma-artifacts/${MOD}.txt 2>/dev/null" || echo "(no artifact file)"
