#!/bin/bash
# Real benign file I/O with mocked GNU metadata, mount table and /proc transport.
# This does not validate Linux descriptor pinning, mounts, services or collection.
set -euo pipefail
(( BASH_VERSINFO[0] >= 5 )) || { printf 'Bash 5+ required.\n' >&2; exit 2; }
root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
tmp=$(mktemp -d "$root/tests/.tmp.acquire.XXXXXXXX")
trap 'rm -rf -- "$tmp"' EXIT
assertions=0
fail() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }
eq() { assertions=$((assertions + 1)); [[ $1 == "$2" ]] || fail "$3: expected [$1], got [$2]"; }
rc() { local wanted=$1 observed; shift; if "$@"; then observed=0; else observed=$?; fi; eq "$wanted" "$observed" "status: $*"; }
source "$root/collector.conf"
source "$root/modules/common.sh"
source "$root/modules/files.sh"
source "$root/modules/logs.sh"
fixture_proc="$tmp/proc-view"
# Adapt only the OS-specific /proc path. Tests create a view pointing to fixture
# files instead of testing descriptor/inode semantics on a non-Linux kernel.
# Keep replacement expressions literal for the sourced function.
# shellcheck disable=SC2016
declare -f file_capture_content | sed 's@/proc/\$source_pid/fd/@$fixture_proc/$source_pid/fd/@g' > "$tmp/file-copy-bridge.sh"
# shellcheck source=/dev/null
source "$tmp/file-copy-bridge.sh"
mkdir -p -- "$tmp/source/deep/nested" "$tmp/kit" "$tmp/output" "$tmp/shared"
cat > "$tmp/stat.py" <<'PY'
import os, sys, stat, pwd, grp
args=sys.argv[1:]; follow='-L' in args
batch='--printf' in args
fmt=args[args.index('--printf' if batch else '-c')+1]
paths=args[args.index('--')+1:]
import re
rc=0
for path in paths:
    try:
        s=os.stat(path,follow_symlinks=follow)
    except OSError:
        rc=1
        continue
    type_='regular file' if stat.S_ISREG(s.st_mode) else 'directory' if stat.S_ISDIR(s.st_mode) else 'fifo' if stat.S_ISFIFO(s.st_mode) else 'symbolic link' if stat.S_ISLNK(s.st_mode) else 'other'
    values={'n':path,'F':type_,'s':str(s.st_size),'U':pwd.getpwuid(s.st_uid).pw_name,'G':grp.getgrgid(s.st_gid).gr_name,'a':oct(stat.S_IMODE(s.st_mode))[2:],'i':str(s.st_ino),'d':str(s.st_dev),'Y':str(int(s.st_mtime)),'Z':str(int(s.st_ctime)),'X':str(int(s.st_atime)),'y':str(s.st_mtime_ns),'z':str(s.st_ctime_ns),'w':'-'}
    template=fmt.replace(r'\0','\0').replace(r'\t','\t') if batch else fmt+'\n'
    sys.stdout.buffer.write(os.fsencode(re.sub(r'%([nFsUGaidYZXYZyzw])',lambda m:values[m[1]],template)))
sys.exit(rc)
PY
fixture_fs=ext4
fixture_mount=101
fixture_child_mount=101
fixture_replacement=''
fixture_wrong_inode=''
fixture_append=''
fixture_rewrite=''
host_tool() {
    local tool=$1; shift 2
    case $tool in
        findmnt)
            case " $* " in
                *' FSTYPE,TARGET '*) printf 'ext4 /\nfuse.vmhgfs-fuse %s\n' "$tmp/shared" ;;
                *' FSTYPE '*) printf '%s\n' "$fixture_fs" ;;
                *' ID '*) if [[ ${!#} == "$tmp/source/deep"* ]]; then printf '%s\n' "$fixture_child_mount"; else printf '%s\n' "$fixture_mount"; fi ;;
                *) fail 'unexpected findmnt fixture request' ;;
            esac ;;
        stat)
            if [[ ${!#} == "$fixture_proc/"* ]]; then
                local view=${!#} target=${fixture_wrong_inode:-${source:-${path:-}}}
                mkdir -p -- "${view%/*}"
                ln -sf -- "$target" "$view"
            fi
            python3 "$tmp/stat.py" "$@" ;;
        realpath) python3 -c 'import os,sys; sys.stdout.buffer.write(b"".join(os.fsencode(os.path.realpath(x))+b"\0" for x in sys.argv[1:]))' "${@:3}" ;;
        date) printf '0\n' ;;
        *) fail "unexpected host command $tool" ;;
    esac
}
usb_tool() {
    local tool=$1; shift
    case $tool in
        readlink) python3 -c 'import os,sys; print(os.path.realpath(sys.argv[-1]))' "$@" ;;
        stat)
            python3 "$tmp/stat.py" "$@" || return 1
            if [[ $1 == -c && $2 == '%d:%i' && $fixture_replacement && -f $fixture_replacement ]]; then
                mv -- "$source" "$source.rotated"
                mv -- "$fixture_replacement" "$source"
            fi ;;
        head)
            [[ $1 == -c ]] || fail 'unbounded fixture head'
            /usr/bin/head -c "$2" "${!#}" || return 1
            if [[ $fixture_append ]]; then printf '%s' "$fixture_append" >> "${!#}"; fi
            if [[ $fixture_rewrite ]]; then printf '%s' "$fixture_rewrite" > "${!#}"; fi ;;
        sha256sum) python3 -c 'import hashlib,sys; print(hashlib.sha256(sys.stdin.buffer.read()).hexdigest()+"  -")' ;;
        *) fail "unexpected applet $tool" ;;
    esac
}
now() { printf '2026-12-07T00:00:00Z\n'; }
free_kib() { printf '1048576\n'; }
tool_dir="$tmp/kit"
output_display="$tmp/output"
output_dir=$output_display
EXCLUDED_PATHS=()
COPY_ROOTS=()
since='fixture cutoff'
FILE_MAX_COUNT=100
FILE_MAX_BYTES=100
FILE_TOTAL_BYTES=1000
FILE_MAX_DEPTH=5
printf 'alpha' > "$tmp/source/one"
printf 'bravo' > "$tmp/source/two"
printf 'charlie' > "$tmp/source/deep/nested/three"
printf 'secret' > "$tool_dir/kitfile"
printf 'result' > "$output_dir/outputfile"
printf 'remote' > "$tmp/shared/remote"
ln -s -- "$tmp/source/one" "$tmp/source/link"
ln -s -- "$tmp/shared" "$tmp/source/alias"
mkfifo "$tmp/source/pipe"
unusual="$tmp/source/"$'odd\tname\nline'
printf 'delta' > "$unusual"

make_inventory() {
    work_dir="$tmp/work_$1"
    mkdir -p -- "$work_dir/08_files"
    shift
    local item
    for item; do printf '0\t600\tfixture\t5\t%s\0' "$item"; done > "$work_dir/08_files/recent_changed.nul"
}
field() { awk -F '\t' -v row="$1" -v col="$2" 'NR==row {print $col}' "$work_dir/08_files/file_evidence.tsv"; }
run_details() { file_details "$@" > "$work_dir/08_files/file_evidence.tsv"; }

# Unapproved roots produce metadata and bounded source hashes, no contents.
make_inventory unapproved "$tmp/source/one"
rc 0 run_details
eq metadata "$(field 2 15)" 'unapproved root stays metadata only'
eq '' "$(field 2 17)" 'unapproved root has no copy storage'
eq 0 "$(find "$work_dir/08_files/copies" -type f | wc -l | tr -d ' ')" 'no unapproved copies'
eq 64 "$(field 2 13 | tr -d '\n' | wc -c | tr -d ' ')" 'source SHA256 recorded'

# Real fixture bytes are copied and hashed by the actual helper body.
COPY_ROOTS=("$tmp/source")
make_inventory approved "$tmp/source/one" "$unusual"
rc 0 run_details
eq collected "$(field 2 15)" 'approved recent file copied'
rc 0 cmp -s "$tmp/source/one" "$work_dir/$(field 2 17)"
eq "$(field 2 13)" "$(field 2 14)" 'stable source and captured byte hashes agree'
eq "$(escape_line "$unusual")" "$(field 3 1)" 'tab and newline source path remains one TSV field'
rc 0 cmp -s "$unusual" "$work_dir/$(field 3 17)"
eq 3 "$(wc -l < "$work_dir/08_files/file_evidence.tsv" | tr -d ' ')" 'unusual source does not add TSV records'

FILE_MAX_BYTES=4
make_inventory perfile "$tmp/source/one"
rc 5 run_details
eq copy_limit "$(field 2 15)" 'approved per-file overflow is partial'
eq '' "$(field 2 17)" 'oversize file not copied'
FILE_MAX_BYTES=100
FILE_TOTAL_BYTES=5
make_inventory total "$tmp/source/one" "$tmp/source/two"
rc 5 run_details
eq collected "$(field 2 15)" 'first file fits exact total cap'
eq copy_limit "$(field 3 15)" 'next file exceeds total cap'
FILE_TOTAL_BYTES=1000
FILE_MAX_COUNT=1
make_inventory count "$tmp/source/one" "$tmp/source/two"
rc 5 run_details
eq 2 "$(wc -l < "$work_dir/08_files/file_evidence.tsv" | tr -d ' ')" 'detail count cap limits rows'
FILE_MAX_COUNT=100
FILE_MAX_DEPTH=2
make_inventory depth "$tmp/source/deep/nested/three"
rc 0 run_details
eq metadata "$(field 2 15)" 'copy root depth boundary prevents deeper copy'
FILE_MAX_DEPTH=5
fixture_child_mount=202
make_inventory mount "$tmp/source/deep/nested/three"
rc 0 run_details
eq metadata "$(field 2 15)" 'separate mount excluded from root approval'
fixture_child_mount=101

make_inventory excluded "$tool_dir/kitfile" "$output_dir/outputfile" "$tmp/shared/remote" "$tmp/source/link" "$tmp/source/alias/remote" "$tmp/source/pipe"
rc 0 run_details
for row in 2 3 4 5 6; do eq excluded "$(field "$row" 15)" 'kit/output/shared/symlink path excluded'; done
eq metadata_only "$(field 7 15)" 'FIFO records metadata without opening contents'
eq 0 "$(find "$work_dir/08_files/copies" -type f | wc -l | tr -d ' ')" 'special and excluded paths not copied'

# Duplicate source observations collapse into one metadata record.
make_inventory dedup "$tmp/source/one" "$tmp/source/one"
rc 0 run_details
eq 2 "$(wc -l < "$work_dir/08_files/file_evidence.tsv" | tr -d ' ')" 'deduplicated source record'

# The broad search cannot use up the metadata budget before targeted lists.
make_inventory priority "$tmp/source/one"
printf '0\t600\tfixture\t5\t%s\0' "$tmp/source/two" > "$work_dir/08_files/temp_executable.nul"
FILE_MAX_COUNT=1
rc 5 run_details 2> "$tmp/priority.stderr"
eq "$tmp/source/two" "$(field 2 1)" 'targeted candidates get the first bounded metadata rows'
FILE_MAX_COUNT=100

(
    make_inventory budget "$tmp/source/one" "$tmp/source/two"
    file_capture_content() { SECONDS=$((SECONDS + 10)); }
    rc 5 run_details 10 2> "$tmp/budget.stderr"
    eq "$tmp/source/one" "$(field 2 1)" 'time budget keeps the completed row'
    eq '' "$(field 3 1)" 'time budget stops before the next row'
    rc 0 grep -q 'Metadata time budget reached after 1 candidates' "$tmp/budget.stderr"
)

COPY_ROOTS=()
make_inventory missing "$tmp/source/one" "$tmp/source/missing" "$tmp/source/deep/nested/three"
rc 5 run_details
eq unavailable "$(field 3 15)" 'failed stat for a middle path is preserved'
eq 7 "$(field 4 3)" 'later stat output stays keyed to its own path'

make_inventory optional_time "$tmp/source/one"
rc 0 run_details 2
eq hash_limit "$(field 2 15)" 'optional hash budget does not stop metadata acquisition'
eq 5 "$(field 2 3)" 'time-limited optional hash keeps metadata'

make_inventory optional_changed "$tmp/source/one"
fixture_wrong_inode="$tmp/source/two"
rc 0 run_details
eq changed "$(field 2 15)" 'live optional hash changes are reported without claiming a hash'
eq '' "$(field 2 13)" 'optional live change has no source hash'
COPY_ROOTS=("$tmp/source")
make_inventory approved_changed "$tmp/source/one"
rc 5 run_details
eq changed "$(field 2 15)" 'a live change remains partial for approved acquisition'
fixture_wrong_inode=''

# Model a >1000-entry metadata job without host I/O. Origin recording must
# stay bounded per item and restore the caller's logging after completion.
(
    COPY_ROOTS=()
    FILE_MAX_COUNT=10000
    local_count=12050
    work_dir="$tmp/large_details"
    mkdir -p -- "$work_dir/08_files"
    for ((i=0; i<local_count; i++)); do
        printf '0\t600\tfixture\t0\t/fixture/item-%s\0' "$i"
    done > "$work_dir/08_files/fixture.nul"
    FILE_MAX_COUNT=0 candidate_limit < "$work_dir/08_files/fixture.nul" > "$work_dir/08_files/recent_changed.nul"
    rc 0 cmp -s "$work_dir/08_files/fixture.nul" "$work_dir/08_files/recent_changed.nul"
    tools_log="$tmp/detail-origins.tsv"
    : > "$tools_log"
    origin_log=$tools_log
    host_tool() {
        local tool=$1 item; shift 2
        tool_origin HOST "$tool" 'mock detail boundary'
        case $tool in
            findmnt) printf 'ext4 /\n' ;;
            date) printf '0\n' ;;
            realpath) printf '%s\0' "${@:3}" ;;
            stat)
                for item in "${@:4}"; do
                    printf '%s\0regular file\t0\tfixture\tfixture\t600\t1\t0\t0\t0\t-\t1:1:0:0:0\0' "$item"
                done ;;
            *) fail "unexpected detail tool $tool" ;;
        esac
    }
    file_capture_content() { return 0; }
    rc 5 run_details 2> "$tmp/detail-cap.stderr"
    eq 10001 "$(wc -l < "$work_dir/08_files/file_evidence.tsv" | tr -d ' ')" 'explicit 10000-row cap still honored'
    eq 8 "$(wc -l < "$origin_log" | tr -d ' ')" 'tool origins logged once per detail job'
    eq "$origin_log" "$tools_log" 'caller tool logging restored'
    FILE_MAX_COUNT=0
    rc 0 run_details
    eq 12051 "$(wc -l < "$work_dir/08_files/file_evidence.tsv" | tr -d ' ')" 'all 12050 metadata observations are retained'
    eq /fixture/item-12049 "$(field 12051 1)" 'last candidate survives beyond former cap'
    printf 'PASS: 12050 candidates and metadata rows; explicit limit and scoped tool origins.\n'
)

# Same bounded raw-log copy body with only /proc transport adapted to fixtures.
# shellcheck disable=SC2016
declare -f log_copy_one | sed 's@/proc/\$source_pid/fd/@$fixture_proc/$source_pid/fd/@g' > "$tmp/log-copy-bridge.sh"
# shellcheck source=/dev/null
source "$tmp/log-copy-bridge.sh"
declare -A log_seen=() log_state=() log_reason=() log_hash=() log_storage=()
reset_logs() {
    work_dir="$tmp/logwork_$1"
    log_spool="$work_dir/09_logs/.raw-staging"
    mkdir -p -- "$log_spool"
    log_seen=(); log_state=(); log_reason=(); log_hash=(); log_storage=()
    log_count=0; log_total=0; log_result=0; log_stop=0; log_enumeration_failed=0; log_archive_failed=0
    LOG_MAX_COUNT=100; LOG_MAX_BYTES=100; LOG_TOTAL_BYTES=1000
    REQUIRED_LOGS=(); OPTIONAL_LOGS=()
    printf 'SourcePath\tStoragePath\tAcquisitionTime_UTC\tSourceSizeBytes\tCapturedSizeBytes\tCopySHA256\tStatus\tReason\n' > "$work_dir/09_logs/log_files.tsv"
    : > "$work_dir/09_logs/source_metadata.nul"
    : > "$work_dir/09_logs/empty_log_candidates.nul"
}
required_field() { awk -F '\t' -v row="$1" -v col="$2" 'NR==row {print $col}' "$work_dir/09_logs/required_logs.tsv"; }
reset_logs copy
rc 0 log_copy_one "$tmp/source/one"
eq collected "${log_state[$tmp/source/one]}" 'raw log copy acquired'
rc 0 cmp -s "$tmp/source/one" "$log_spool/00000001.bin"
eq 64 "${#log_hash[$tmp/source/one]}" 'raw captured bytes SHA256 recorded'
eq 5 "$log_total" 'raw copy total tracks observed bytes'
REQUIRED_LOGS=("$tmp/source/one")
rc 0 write_required_logs
eq 0 "$log_result" 'exact required log acquired without partial'
eq collected "$(required_field 2 5)" 'exact required file collected'
eq 1 "$(required_field 2 6)" 'exact file count recorded'
eq "${log_hash[$tmp/source/one]}" "$(required_field 2 8)" 'required row uses captured hash'

reset_logs rotation
printf 'old' > "$tmp/source/audit.log"
fixture_replacement="$tmp/source/audit.next"
printf 'new audit log' > "$fixture_replacement"
REQUIRED_LOGS=("$tmp/source/audit.log")
rc 0 log_copy_one "${REQUIRED_LOGS[0]}"
rc 0 write_required_logs
eq 0 "$log_result" 'successful retry does not make the raw log partial'
eq collected "$(required_field 2 5)" 'required rotated path acquired on retry'
eq 1 "$(required_field 2 6)" 'rotation retry is recorded once'
rc 0 cmp -s "${REQUIRED_LOGS[0]}" "$log_spool/00000001.bin"
fixture_replacement=''

reset_logs unsettled
fixture_wrong_inode="$tmp/source/one"
REQUIRED_LOGS=("$tmp/source/audit.log")
rc 0 log_copy_one "${REQUIRED_LOGS[0]}"
rc 0 write_required_logs
eq 5 "$log_result" 'persistent mismatch remains partial after bounded retries'
eq changed "$(required_field 2 5)" 'unmatched inode never satisfies the required log'
eq 0 "$(required_field 2 6)" 'no bytes from wrong inode are acquired'
fixture_wrong_inode=''

reset_logs append
printf 'initial log' > "$tmp/source/appending.log"
fixture_append=' appended line'
REQUIRED_LOGS=("$tmp/source/appending.log")
rc 0 log_copy_one "${REQUIRED_LOGS[0]}"
rc 0 write_required_logs
eq collected "$(required_field 2 5)" 'successful bounded prefix is recorded for growing inode'
eq 'same live inode grew; captured prefix rechecked' "$(required_field 2 9)" 'growth is disclosed'
eq 'initial log' "$(cat "$log_spool/00000001.bin")" 'captured prefix is bounded at open'
eq 'initial log appended line appended line' "$(cat "${REQUIRED_LOGS[0]}")" 'both prefix reads tolerate live growth'
fixture_append=''

reset_logs rewrite
printf 'initial log' > "$tmp/source/rewritten.log"
fixture_rewrite='different prefix and larger file'
REQUIRED_LOGS=("$tmp/source/rewritten.log")
rc 0 log_copy_one "${REQUIRED_LOGS[0]}"
rc 0 write_required_logs
eq 5 "$log_result" 'size growth with a changed prefix is partial'
eq live_changed "$(required_field 2 5)" 'prefix mismatch stays visible'
eq 'initial log' "$(cat "$log_spool/00000001.bin")" 'changed copy is preserved for review'
fixture_rewrite=''

reset_logs perfile
LOG_MAX_BYTES=4
rc 0 log_copy_one "$tmp/source/one"
eq limit "${log_state[$tmp/source/one]}" 'raw per-file limit status'
eq 5 "$log_result" 'raw byte limit is partial'
reset_logs total
LOG_TOTAL_BYTES=5
rc 0 log_copy_one "$tmp/source/one"
rc 0 log_copy_one "$tmp/source/two"
eq collected "${log_state[$tmp/source/one]}" 'raw exact total fits'
eq limit "${log_state[$tmp/source/two]}" 'next raw log exceeds total'
eq 5 "$log_result" 'raw total limit partial'
reset_logs count
LOG_MAX_COUNT=1
rc 0 log_copy_one "$tmp/source/one"
rc 0 log_copy_one "$tmp/source/two"
eq limit "${log_state[$tmp/source/two]}" 'raw file count cap'
eq 1 "$log_stop" 'raw count cap stops remaining enumeration'
reset_logs symlink
rc 0 log_copy_one "$tmp/source/link"
eq excluded "${log_state[$tmp/source/link]}" 'raw symlink excluded'
eq 0 "$log_result" 'optional excluded source does not imply failure'

# Required matching is by exact file path. A collected sibling or prefix cannot
# satisfy a missing named source; no archive-success shortcut is accepted.
reset_logs exact_missing
REQUIRED_LOGS=("$tmp/source/missing.log")
log_state[$tmp/source/missing.log.1]=collected
log_storage[$tmp/source/missing.log.1]='09_logs/var_log.tar#00000001.bin'
log_hash[$tmp/source/missing.log.1]=fixture_hash
rc 0 write_required_logs
eq absent "$(required_field 2 5)" 'sibling rotation cannot satisfy required exact file'
eq 0 "$(required_field 2 6)" 'missing file has zero acquired count'
eq 5 "$log_result" 'missing required log makes partial'
reset_logs optional_missing
OPTIONAL_LOGS=("$tmp/source/optional-missing.log")
rc 0 write_required_logs
eq absent "$(required_field 2 5)" 'optional absent recorded'
eq 0 "$log_result" 'optional absent is successful exclusion'

mkdir -p -- "$tmp/empty-logs" "$tmp/log-dir" "$tmp/log-directory-other"
printf 'log' > "$tmp/log-dir/a.log"
printf 'other' > "$tmp/log-directory-other/a.log"
reset_logs required_empty
REQUIRED_LOGS=("$tmp/empty-logs")
rc 0 write_required_logs
eq empty "$(required_field 2 5)" 'required existing empty directory distinguished'
eq 5 "$log_result" 'required empty directory has no evidence'
reset_logs optional_empty
OPTIONAL_LOGS=("$tmp/empty-logs")
rc 0 write_required_logs
eq empty "$(required_field 2 5)" 'optional empty directory distinguished'
eq 0 "$log_result" 'optional empty directory not failure'
reset_logs prefix
REQUIRED_LOGS=("$tmp/log-dir")
log_state[$tmp/log-directory-other/a.log]=collected
rc 0 write_required_logs
eq empty "$(required_field 2 5)" 'directory name prefix cannot satisfy requirement'
eq 0 "$(required_field 2 6)" 'prefix sibling not counted'
reset_logs directory
REQUIRED_LOGS=("$tmp/log-dir")
log_state[$tmp/log-dir/a.log]=collected
log_storage[$tmp/log-dir/a.log]='09_logs/var_log.tar#00000001.bin'
log_hash[$tmp/log-dir/a.log]=fixture_hash
rc 0 write_required_logs
eq collected "$(required_field 2 5)" 'captured descendant satisfies directory requirement'
eq 1 "$(required_field 2 6)" 'directory captured file count'
eq 0 "$log_result" 'captured directory complete'
log_state[$tmp/log-dir/denied.log]=denied
rc 0 write_required_logs
eq partial "$(required_field 2 5)" 'denied descendant makes directory partial'
eq 5 "$log_result" 'directory partial contributes run partial'
unset 'log_state[$tmp/log-dir/denied.log]'
log_stop=1
rc 0 write_required_logs
eq partial "$(required_field 2 5)" 'enumeration stop cannot claim complete directory'
log_stop=0; log_enumeration_failed=1
rc 0 write_required_logs
eq partial "$(required_field 2 5)" 'failed enumeration cannot claim complete directory'
log_enumeration_failed=0; log_archive_failed=1
rc 0 write_required_logs
eq archive_failed "$(required_field 2 5)" 'failed raw archive overrides acquired count'

reset_logs disappeared
REQUIRED_LOGS=("$tmp/source/gone.log")
log_state[$tmp/source/gone.log]=collected
log_storage[$tmp/source/gone.log]='09_logs/var_log.tar#00000001.bin'
log_hash[$tmp/source/gone.log]=fixture_hash
rc 0 write_required_logs
eq live_changed "$(required_field 2 5)" 'disappeared after capture retains change state'
eq 1 "$(required_field 2 6)" 'captured bytes remain accounted after disappearance'
eq 5 "$log_result" 'live disappearance contributes partial'

LOG_MAX_COUNT=2
printf 'one\0two\0' > "$tmp/log-exact.nul"
printf 'one\0two\0three\0' > "$tmp/log-overflow.nul"
rc 0 log_enumeration_limit < "$tmp/log-exact.nul" > "$tmp/log-exact.out"
rc 0 cmp -s "$tmp/log-exact.nul" "$tmp/log-exact.out"
rc 5 log_enumeration_limit < "$tmp/log-overflow.nul" > "$tmp/log-overflow.out"
rc 0 cmp -s "$tmp/log-exact.nul" "$tmp/log-overflow.out"
printf 'PASS: %s acquisition assertions (benign real byte copies/hashes; GNU metadata, mounts and /proc transport mocked; no Linux descriptor or VM validation).\n' "$assertions"
