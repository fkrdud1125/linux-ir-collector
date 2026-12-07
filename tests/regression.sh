#!/bin/bash
# Benign fixture tests only; never invokes collect() or reads host evidence.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd -P)
tmp=$(mktemp -d "$root/tests/.tmp.regression.XXXXXXXX")
trap 'rm -rf -- "$tmp"' EXIT
source "$root/modules/common.sh"
source "$root/modules/artifacts.sh"
busybox() { "$@"; }
busybox=busybox
usb_tool() { "$@"; }
tool_dir=$tmp
[[ $(escape_line $'a\tb\nc\\d') == 'a\tb\nc\\d' ]]
printf '1\t755\tuser\t2\todd\nname\twithtab\0' > "$tmp/list.nul"
[[ $(nul_lines "$tmp/list.nul") == $'1\t755\tuser\t2\todd\\nname\\twithtab' ]]
WEB_PATTERN_FILE=patterns.txt
printf '# comment\n\nexample[.]test\n' > "$tmp/patterns.txt"
[[ $(load_web_pattern) == '(example[.]test)' ]]
WEB_PATTERN_FILE=../outside
! load_web_pattern 2>/dev/null
printf '# architecture=x86_64\n# system=fixture\n/fixture\t4\t1\t%064d\n' 1 > "$tmp/baseline"
cp "$tmp/baseline" "$tmp/current"
compare_metadata "$tmp/baseline" "$tmp/current" > "$tmp/comparison"
awk -F '\t' '$1=="MATCH" {found=1} END {exit !found}' "$tmp/comparison"
printf '# architecture=aarch64\n# system=fixture\n/fixture\t4\t1\t%064d\n' 1 > "$tmp/current"
! compare_metadata "$tmp/baseline" "$tmp/current" > /dev/null 2>&1
printf 'PASS: existing escaping, NUL paths, pattern boundary and baseline checks (fixtures only)\n'
