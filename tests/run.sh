#!/bin/bash
# Benign macOS/Linux fixtures and mocked command boundaries only.
# Never invokes collect(), prepare_output(), Linux binaries or host evidence scans.
set -euo pipefail
if (( BASH_VERSINFO[0] < 5 )); then
    printf 'Bash 5+ is required. Run this file with a prepared Bash 5 interpreter.\n' >&2
    exit 2
fi
root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
tmp=$(mktemp -d "$root/tests/.tmp.unit.XXXXXXXX")
trap 'rm -rf -- "$tmp"' EXIT
assertions=0
skipped=0

fail() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }
assert_eq() {
    assertions=$((assertions + 1))
    [[ $1 == "$2" ]] || fail "$3: expected [$1], observed [$2]"
}
expect_status() {
    local expected=$1 observed
    shift
    if "$@"; then observed=0; else observed=$?; fi
    assert_eq "$expected" "$observed" "exit status: $*"
}
assert_contains() {
    local wanted=$1 value
    shift
    assertions=$((assertions + 1))
    for value; do [[ $value != "$wanted" ]] || return 0; done
    fail "array did not include: $wanted"
}

source "$root/modules/common.sh"
source "$root/modules/config.sh"
source "$root/modules/files.sh"

reset_config() {
    source "$root/collector.conf"
    tool_dir=$root
    memory=1
}

# Multi-role merging and profile parsing must remain data-only.
reset_config
profiles=default
expect_status 0 load_profiles
assert_eq 1 "$memory" 'default compatibility memory'
assert_eq default "${selected_profiles[*]}" 'default role recorded'
assert_eq 0 "${#profile_issues[@]}" 'default configuration issues'
expect_status 0 validate_config

reset_config
profiles=web
expect_status 0 load_profiles
assert_eq 0 "$memory" 'web memory default'
assert_contains nginx.service "${PROFILE_SERVICES[@]}"
assert_contains /var/log/skylogis/app.log "${REQUIRED_LOGS[@]}"
assert_contains /opt/skylogis "${FILE_SCAN_ROOTS[@]}"
assert_eq 0 "${#COPY_ROOTS[@]}" 'role does not silently approve content copies'

for profiles in db api siem; do
    reset_config
    expect_status 0 load_profiles
    if [[ $profiles == siem ]]; then
        assert_eq 0 "$memory" "$profiles memory default"
    else
        assert_eq 1 "$memory" "$profiles memory default"
    fi
done

reset_config
profiles=db,api
expect_status 0 load_profiles
assert_eq 'db api' "${selected_profiles[*]}" 'combined roles recorded'
assert_eq 1 "$memory" 'combined roles memory default'
assert_contains /var/log/mysql/general.log "${REQUIRED_LOGS[@]}"
assert_contains /home/skyapi/skylogis-api/logs/api.log "${REQUIRED_LOGS[@]}"
assert_contains /home/skyapi/skylogis-api/logs "${SERVICE_LOG_ROOTS[@]}"
assert_contains skyapi "${PROFILE_USERS[@]}"
assert_eq 0 "${#COPY_ROOTS[@]}" 'combined roles retain opt-in copy policy'
for profiles in '' ',web' 'web,' 'db,,api' '../web' 'WEB' 'web,web' 'unknown'; do
    expect_status 1 load_profiles
done

mkdir -p -- "$tmp/kit/profiles"
tool_dir="$tmp/kit"
# Literal shell syntax is the hostile data fixture; it must never be expanded.
# shellcheck disable=SC2016
printf 'MEMORY_DEFAULT=0\nLOG_ROOT=%s/literal/$(touch %s/executed)\nUNKNOWN=ignored\nSERVICE=bad;command\n' \
    "$tmp" "$tmp" > "$tool_dir/profiles/web.conf"
SERVICE_LOG_ROOTS=()
profiles=web
expect_status 0 load_profiles
assert_eq 2 "${#profile_issues[@]}" 'invalid records retained as issues'
assert_eq "$tmp/literal/\$(touch $tmp/executed)" "${SERVICE_LOG_ROOTS[0]}" 'metacharacters remain literal'
expect_status 1 test -e "$tmp/executed"
profiles=api
expect_status 0 load_profiles
assert_eq 1 "${#profile_issues[@]}" 'missing role recorded without stopping common work'

# Prepared private config is also data, can reset log requirements and adjust bounds.
mkdir -p -- "$tmp/kit/profiles/private"
printf 'RESET_LOGS=1\nREQUIRED_LOG=/fixture/normal.log\nLOG_TOTAL_BYTES=8589934592\n' > "$tmp/kit/profiles/private/site.conf"
site_config=profiles/private/site.conf
profiles=web
expect_status 0 load_profiles
assert_eq /fixture/normal.log "${REQUIRED_LOGS[*]}" 'site replaces role requirements explicitly'
assert_eq 8589934592 "$LOG_TOTAL_BYTES" 'site bound applied as numeric data'
assert_contains profiles/private/site.conf "${profile_files[@]}"
site_config=profiles/private/../outside.conf
expect_status 1 load_profiles
site_config=''

# Numeric and path boundaries must fail closed without touching those paths.
reset_config
expect_status 0 validate_config
for invalid in 0 -1 1.5 '1;touch anything' 9999999999999; do
    FILE_MAX_BYTES=$invalid
    expect_status 1 validate_config 2>/dev/null
done
reset_config
FILE_MAX_DEPTH=129
expect_status 1 validate_config
reset_config
LOG_MAX_COUNT=1000001
expect_status 1 validate_config
for bad_root in / /proc /proc/1 /sys/kernel /dev /dev/null /tmp/../etc /tmp//data $'/tmp/new\nline'; do
    reset_config
    COPY_ROOTS=("$bad_root")
    expect_status 1 validate_config
done
reset_config
COPY_ROOTS=(/dev/shm /opt/approved-data)
expect_status 0 validate_config

# Exact count limits succeed; an extra complete NUL record is a partial result.
FILE_MAX_COUNT=2
: > "$tmp/empty.nul"
printf 'first\0second\0' > "$tmp/exact.nul"
printf 'first\0second\0third\0' > "$tmp/overflow.nul"
expect_status 0 candidate_limit < "$tmp/empty.nul" > "$tmp/empty.result"
assert_eq 0 "$(wc -c < "$tmp/empty.result" | tr -d ' ')" 'empty inventory is a successful zero result'
expect_status 0 candidate_limit < "$tmp/exact.nul" > "$tmp/exact.result"
# expect_status prints nothing, so byte-for-byte NUL records remain comparable.
expect_status 0 cmp -s "$tmp/exact.nul" "$tmp/exact.result"
expect_status 5 candidate_limit < "$tmp/overflow.nul" > "$tmp/overflow.result" 2>/dev/null
expect_status 0 cmp -s "$tmp/exact.nul" "$tmp/overflow.result"
FILE_MAX_COUNT=0
expect_status 0 candidate_limit < "$tmp/overflow.nul" > "$tmp/overflow.result"
expect_status 0 cmp -s "$tmp/overflow.nul" "$tmp/overflow.result"

# In-depth has its own bounded candidate/detail budget; Initial stays unchanged.
reset_config
mode=initial
configure_file_mode
assert_eq 1000 "$FILE_MAX_COUNT" 'Initial candidate bound unchanged'
assert_eq 90 "$FILE_DETAIL_SECONDS" 'Initial file detail timeout unchanged'
mode=in-depth
configure_file_mode
assert_eq 0 "$FILE_MAX_COUNT" 'In-depth defaults to no candidate count cap'
assert_eq 600 "$FILE_DETAIL_SECONDS" 'In-depth bounded metadata budget'
expect_status 0 validate_config
FILE_INDEPTH_MAX_COUNT=1200
FILE_INDEPTH_DETAIL_SECONDS=240
configure_file_mode
assert_eq 1200 "$FILE_MAX_COUNT" 'prepared In-depth count bound respected'
assert_eq 240 "$FILE_DETAIL_SECONDS" 'prepared In-depth time bound respected'
reset_config
FILE_INDEPTH_MAX_COUNT=1000001
expect_status 1 validate_config
reset_config
FILE_INDEPTH_DETAIL_SECONDS=0
expect_status 1 validate_config
reset_config
mode=initial

# check_output gets synthetic mount/device/inode answers and temporary directories.
# No real findmnt/stat invocation and no retained /proc descriptor are used here.
source "$root/modules/media.sh"
mkdir -p -- "$tmp/media/display" "$tmp/media/pinned"
output_display="$tmp/media/display"
output_dir="$tmp/media/pinned"
output_mount=101
output_identity=202:303
fixture_mount=101
fixture_display_identity=202:303
fixture_pinned_identity=202:303
fixture_mount_rc=0
findmnt() { printf '%s\n' "$fixture_mount"; return "$fixture_mount_rc"; }
media_box() {
    local target=${!#}
    case $1 in
        timeout) shift 4; "$@" ;;
        stat)
            if [[ $target == "$output_display" ]]; then
                printf '%s\n' "$fixture_display_identity"
            elif [[ $target == "$output_dir" ]]; then
                printf '%s\n' "$fixture_pinned_identity"
            else
                fail 'media mock refused nonfixture stat path'
            fi ;;
        *) fail "media mock refused applet: $1" ;;
    esac
}
busybox=media_box
expect_status 0 check_output
fixture_mount=102
expect_status 1 check_output 2>/dev/null
fixture_mount=101
fixture_display_identity=999:303
expect_status 1 check_output 2>/dev/null
fixture_display_identity=202:303
fixture_pinned_identity=202:999
expect_status 1 check_output 2>/dev/null
fixture_pinned_identity=202:303
fixture_mount_rc=1
expect_status 1 check_output 2>/dev/null
fixture_mount_rc=0
if (( EUID != 0 )); then
    chmod 500 "$output_dir"
    expect_status 1 check_output 2>/dev/null
    chmod 700 "$output_dir"
else
    skipped=$((skipped + 1))
    printf 'SKIP: root cannot model an unwritable fixture with chmod alone.\n'
fi
expect_status 0 check_output

# A generated effective config must safely preserve combined arrays in a child.
# Use the current Bash 5 executable; /bin/bash is Bash 3.2 on macOS.
reset_config
profiles=db,api
expect_status 0 load_profiles
COPY_ROOTS=("$tmp/approved path/\$(touch $tmp/executed)")
work_dir="$tmp/config"
mkdir -p -- "$work_dir"
expect_status 0 save_effective_config
expected=$(declare -p SERVICE_LOG_ROOTS REQUIRED_LOGS COPY_ROOTS PROFILE_USERS FILE_MAX_BYTES)
# This program is intentionally expanded by the child, after config loading.
# shellcheck disable=SC2016
observed=$("$BASH" -uo pipefail -c '
    source "$1"
    declare -p SERVICE_LOG_ROOTS REQUIRED_LOGS COPY_ROOTS PROFILE_USERS FILE_MAX_BYTES
' _ "$work_dir/applied-config.sh") || fail 'child failed to load captured config'
assert_eq "$expected" "$observed" 'effective config child arrays and bounds'
expect_status 1 test -e "$tmp/executed"

# Mock only command execution, tool resolution and disk capacity. probe() itself
# must classify results and continue, preserving failed/partial output for review.
source "$root/modules/common.sh"
tool_dir=$root
work_dir="$tmp/probes"
run_dir="$tmp"
output_dir="$tmp"
output_display="$tmp"
tools_log=''
since='fixture cutoff'
mkdir -p -- "$work_dir"
fixture_records="$tmp/results.tsv"
: > "$fixture_records"
deadline=0
failures=0
fixture_rc=0
fixture_warning=0
fixture_resolve=0
fixture_free=1048576
fixture_calls=0
check_output() { return 0; }
tool_origin() { :; }
free_kib() { printf '%s\n' "$fixture_free"; }
record() { printf '%s\t%s\t%s\t%s\n' "$1" "$2" "$3" "$4" >> "$fixture_records"; }
resolve_trusted() { command_line=(fixture_command); return "$fixture_resolve"; }
probe_box() {
    if [[ $1 == grep ]]; then shift; grep "$@"; return $?; fi
    [[ $1 == du ]] || fail "probe mock refused applet: $1"
    printf '0\tfixture\n'
}
du() {
    [[ $# == 4 && $1 == -sk && $2 == "--exclude=.fuse_hidden*" && $3 == -- && $4 == "$work_dir" ]] ||
        fail 'staging capacity must exclude FUSE placeholders explicitly'
    printf '0\tfixture\n'
}
busybox=probe_box
run_limited() { shift 2; "$@"; }
fixture_command() {
    fixture_calls=$((fixture_calls + 1))
    printf 'retained fixture output\n'
    (( fixture_warning == 0 )) || printf 'fixture diagnostic\n' >&2
    return "$fixture_rc"
}
for pair in 0:ok 3:failed 4:failed 5:partial 13:denied 124:timeout 127:missing 1:failed; do
    fixture_rc=${pair%%:*}
    expected=${pair#*:}
    before=$failures
    expect_status 0 probe "case_${fixture_rc}.txt" 5 trusted fixture_command
    observed=$(tail -n 1 "$fixture_records" | cut -f 2)
    assert_eq "$expected" "$observed" "probe state for command exit $fixture_rc"
    case $fixture_rc in 0) increment=0 ;; *) increment=1 ;; esac
    assert_eq "$increment" "$((failures - before))" 'failure tally'
    assert_eq 'retained fixture output' "$(cat "$work_dir/case_${fixture_rc}.txt")" 'command output preserved'
done
# A reserved absence code applies only to collector-owned optional source jobs.
run_limited() { return 3; }
before=$failures
expect_status 0 probe optional.tar 5 job config_archive /fixture-absent
assert_eq absent "$(tail -n 1 "$fixture_records" | cut -f 2)" 'optional job absence'
assert_eq "$before" "$failures" 'optional job absence does not increase failures'
run_limited() { shift 2; "$@"; }
fixture_rc=0
fixture_warning=1
expect_status 0 probe warning.txt 5 trusted fixture_command
assert_eq warning "$(tail -n 1 "$fixture_records" | cut -f 2)" 'successful diagnostic is warning'
expect_status 0 test -s "$work_dir/warning.txt.stderr"
fixture_warning=0
fixture_resolve=1
before=$failures
expect_status 0 probe unresolved.txt 5 trusted __ir_missing_fixture_command__
assert_eq missing "$(tail -n 1 "$fixture_records" | cut -f 2)" 'missing trusted resolution'
assert_eq 1 "$((failures - before))" 'missing resolution counts as partial'
fixture_resolve=0
expect_status 0 probe missing_host.txt 5 __ir_missing_fixture_command__
assert_eq missing "$(tail -n 1 "$fixture_records" | cut -f 2)" 'missing host command'
deadline=$((SECONDS + 59))
before=$fixture_calls
expect_status 0 probe budget.txt 5 trusted fixture_command
assert_eq timeout "$(tail -n 1 "$fixture_records" | cut -f 2)" 'budget omission is timeout'
assert_eq "$before" "$fixture_calls" 'exhausted budget does not execute command'
deadline=0
fixture_free=1
before=$fixture_calls
expect_status 0 probe low_space.txt 5 trusted fixture_command
assert_eq no_space "$(tail -n 1 "$fixture_records" | cut -f 2)" 'capacity omission is explicit'
assert_eq "$before" "$fixture_calls" 'low capacity does not execute command'
fixture_free=1048576
expect_status 0 probe after_failures.txt 5 trusted fixture_command
assert_eq ok "$(tail -n 1 "$fixture_records" | cut -f 2)" 'later acquisition continues after failures'
assert_eq 'retained fixture output' "$(cat "$work_dir/after_failures.txt")" 'later acquisition output'

# Model BusyBox's prefer-applets dispatch: a bare du must fail this GNU option.
source "$root/modules/media.sh"
mkdir "$tmp/host-bin"
cat > "$tmp/host-bin/du" <<'HOST_DU'
#!/bin/bash
[[ $# == 4 && $1 == -sk && $2 == '--exclude=.fuse_hidden*' && $3 == -- ]] || exit 65
exit "${IR_DU_FIXTURE_RC:-0}"
HOST_DU
chmod +x "$tmp/host-bin/du"
dispatch_box() {
    [[ $1 == timeout && $2 == -k && $3 == 2 && $4 == 5 ]] || return 64
    shift 4
    [[ $1 == /* ]] || return 64
    "$@"
}
busybox=dispatch_box
PATH="$tmp/host-bin:$PATH"
expect_status 64 "$busybox" timeout -k 2 5 du -sk --exclude='.fuse_hidden*' -- "$tmp"
expect_status 0 probe_staging_du "$tmp"
export IR_DU_FIXTURE_RC=1
expect_status 1 probe_staging_du "$tmp"
unset IR_DU_FIXTURE_RC

printf 'PASS: %s assertions; %s skips (fixtures/mocks only; no Ubuntu/VM/media validation).\n' "$assertions" "$skipped"
