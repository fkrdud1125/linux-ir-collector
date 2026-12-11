# shellcheck shell=bash
die() {
    printf 'FAILED: %s\n' "$*" >&2
    if [[ ${run_dir:-} && -d $run_dir ]]; then
        printf 'result=FAILED\nreason=%s\n' "$(escape_line "$*")" > "$run_dir/status.txt" || :
    fi
    if [[ ${preflight_log-} ]]; then
        printf '%s\tERROR\t%s\n' "$(now)" "$*" >> "$preflight_log" ||
            printf 'Cannot write the preflight log.\n' >&2
    fi
    exit 1
}

prompt_if_interactive() {
    [[ -t 0 ]] || return 0
    IFS= read -r -p "$2" "$1" || :
}

verify_binary() {
    local name=$1 file="$tool_dir/bin/$arch/$1" expected actual
    [[ -f $file && ! -L $file && -x $file ]] || return 1
    expected=$(awk -F '\t' -v arch="$arch" -v tool="$name" '
        $1 == arch && $2 == tool && $3 == "bundled" {sum=$6; rows++}
        END {if (rows == 1) print sum; else exit 1}
    ' "$tool_dir/bin/manifest.tsv") || return 1
    [[ $expected =~ ^[0-9a-f]{64}$ ]] || return 1
    if [[ $name == busybox ]]; then
        actual=$(sha256sum < "$file") || return 1
    else
        actual=$("$busybox" sha256sum < "$file") || return 1
    fi
    [[ ${actual%% *} == "$expected" ]]
}

now() {
    if [[ ${busybox:-} && -x $busybox ]]; then
        "$busybox" date -u +%FT%TZ
    else
        date -u +%FT%TZ
    fi
}
free_kib() {
    # GNU df emits one numeric column even when source/target names contain spaces.
    local value
    tool_origin HOST df 'GNU numeric output capacity query'
    value=$(df -k --output=avail -- "$1") || return 1
    value=${value##*$'\n'}; value=${value//[[:space:]]/}
    [[ $value =~ ^[0-9]+$ ]] || return 1
    printf '%s\n' "$value"
}

escape_line() {
    local value=$1
    value=${value//\\/\\\\}
    value=${value//$'\n'/\\n}
    value=${value//$'\r'/\\r}
    value=${value//$'\t'/\\t}
    if [[ ${2-} ]]; then
        printf -v "$2" '%s' "$value"
    else
        printf '%s' "$value"
    fi
}

record() {
    check_output || die 'External output lost; no fallback.'
    printf '%s\t%s\t%s\t%s\t%s\n' "$(now)" "$1" "$2" "$3" "$(escape_line "$4")" >> "$results_log" ||
        die "Cannot update $results_log."
}

run_limited() {
    local seconds=$1 file_limit=$2 result guard_result=0
    shift 2
    (
        ulimit -f "$file_limit" || exit 1
        exec nice -n 19 ionice -c2 -n7 timeout -k 2s "${seconds}s" "$@"
    ) &
    active_pid=$!
    # Monitor the visible mount while long commands write via the pinned output fd.
    # Timeout forwards TERM to its managed process group. Never switch destinations.
    if [[ ${output_dir:-} ]]; then
        (
            local available
            while kill -0 "$active_pid" 2>/dev/null; do
                sleep 1
                if ! check_output; then kill -TERM "$active_pid" 2>/dev/null || :; exit 1; fi
                if (( ${output_reserve_kib:-0} > 0 )); then
                    if ! available=$(free_kib "$output_dir") || (( available < output_reserve_kib )); then
                        printf 'Output free space unavailable or below memory reserve (%s KiB).\n' "$output_reserve_kib" >&2
                        kill -TERM "$active_pid" 2>/dev/null || :
                        exit 1
                    fi
                fi
            done
        ) &
        active_guard_pid=$!
    fi
    wait "$active_pid"
    result=$?
    if [[ ${active_guard_pid:-} ]]; then
        kill "$active_guard_pid" 2>/dev/null || :
        wait "$active_guard_pid" 2>/dev/null || guard_result=$?
        active_guard_pid=''
    fi
    active_pid=''
    # A guard can detect lost space/mount as the command is exiting successfully.
    if (( result == 0 && guard_result == 1 )); then result=1; fi
    return "$result"
}

interrupted() {
    [[ ! ${active_guard_pid:-} ]] || kill "$active_guard_pid" 2>/dev/null || :
    if [[ $active_pid ]]; then
        kill -TERM "$active_pid" 2>/dev/null || :
        wait "$active_pid" 2>/dev/null || :
    fi
    printf 'result=FAILED\nreason=INTERRUPTED\n' > "$run_dir/status.txt"
    printf 'Interrupted. See %s\n' "$run_dir" >&2
    exit "$1"
}

# Seconds flags.tsv generation may use. In Initial mode it must not eat the time reserved for
# compression and hashing: at most 20s, and only what is left after 45s are kept for packaging.
flags_time_limit() {
    local limit=60
    if (( ${deadline:-0} > 0 )); then
        limit=$(( deadline - SECONDS - 45 ))
        (( limit > 20 )) && limit=20
    fi
    printf '%s' "$limit"
}

# Record tools at the evidence-item boundary, including tools used inside jobs.
tool_origin() {
    [[ ${tools_log:-} ]] || return 0
    [[ $1 != USB || ${COLLECTOR_PROFILE:-} != local ]] || set -- BUNDLED "$2" "$3"
    printf '%s\t%s\t%s\t%s\t%s\n' "$(now)" "${evidence_item:-preflight}" "$1" "$2" "$(escape_line "$3")" >> "$tools_log"
}

usb_tool() {
    local tool=$1
    shift
    tool_origin USB "$tool" "$busybox"
    "$busybox" "$tool" "$@"
}

host_tool() {
    local tool=$1 reason=$2 path
    shift 2
    if ! path=$(type -P -- "$tool"); then
        tool_origin MISSING "$tool" "$reason"
        printf 'Missing command: %s\n' "$tool" >&2
        return 127
    fi
    tool_origin HOST "$tool" "$path: $reason (신뢰 바이너리 미사용)"
    "$path" "$@"
}

# Prefer the USB copy for invocations whose options work with BusyBox.
resolve_trusted() {
    local applet=$1 path
    command_line=()
    if "$busybox" --list | "$busybox" awk -v name="$applet" '$0==name {ok=1} END {exit !ok}'; then
        command_line=("$busybox" "$applet")
        tool_origin USB "$applet" "$busybox"
    elif path=$(type -P -- "$applet"); then
        command_line=("$path")
        tool_origin HOST "$applet" "$path: no bundled applet (신뢰 바이너리 미사용)"
    else
        tool_origin MISSING "$applet" 'No bundled or host tool.'
        return 1
    fi
}

probe() {
    check_output || die 'External output lost before acquisition.'
    local relative=$1 limit=$2 block_limit output errors rc staged available job_kind=''
    local command_line=() evidence_item=$relative
    shift 2
    if (( deadline > 0 )); then
        local remaining=$(( deadline - SECONDS - 60 ))
        if (( remaining <= 0 )); then
            record "$relative" timeout 124 'Collection time budget exhausted.'
            failures=$(( failures + 1 ))
            return
        fi
        (( limit > remaining )) && limit=$remaining
    fi
    if [[ $1 == trusted ]]; then
        shift
        if ! resolve_trusted "$1"; then
            record "$relative" missing 127 "Missing command: $1."
            failures=$(( failures + 1 ))
            return
        fi
        shift
    elif [[ $1 == job ]]; then
        shift
        job_kind=$1
        command_line=(/bin/bash -uo pipefail -c '
            tool_dir=$1; busybox=$2; output_dir=$3; output_display=$4
            work_dir=$5; run_dir=$6; tools_log=$7; evidence_item=$8; since=$9
            shift 9
            source "$work_dir/applied-config.sh"
            source "$tool_dir/modules/common.sh"
            source "$tool_dir/modules/artifacts.sh"
            source "$tool_dir/modules/files.sh"
            source "$tool_dir/modules/logs.sh"
            "$@"
        ' _ "$tool_dir" "$busybox" "$output_dir" "$output_display" "$work_dir" "$run_dir" "$tools_log" "$relative" "$since")
    elif [[ $1 == "$tool_dir/bin/"* && -x $1 ]]; then
        command_line=("$1")
        tool_origin USB "${1##*/}" "$1"
        shift
    elif command -v "$1" >/dev/null; then
        command_line=("$(command -v "$1")")
        tool_origin HOST "$1" "${command_line[0]}: required host command or option set (신뢰 바이너리 미사용)"
        shift
    else
        tool_origin MISSING "$1" 'Command unavailable.'
        record "$relative" missing 127 "Missing command: $1."
        failures=$(( failures + 1 ))
        return
    fi

    available=$(free_kib "$work_dir") || die 'Cannot read remaining output capacity.'
    # HGFS can remove FUSE's unlinked-open placeholders during traversal. They
    # are excluded from the ledger/archive too; real traversal errors stay fatal.
    tool_origin HOST du 'GNU staging size query excluding FUSE placeholders'
    staged=$(du -sk --exclude='.fuse_hidden*' -- "$work_dir") || die 'Cannot estimate staging size.'
    staged=${staged%%[[:space:]]*}
    block_limit=$(( (available - staged - 65536) / 2 ))
    if (( block_limit <= 0 || block_limit < ${expected_output_kib:-0} )); then
        record "$relative" no_space 1 "output capacity reserve would be exceeded (limit=${block_limit} KiB, expected=${expected_output_kib:-0} KiB). Skipped: $*"
        failures=$(( failures + 1 ))
        return
    fi
    output="$work_dir/$relative"
    errors="$output.stderr"
    mkdir -p -- "${output%/*}" || die "Cannot create parent folder for $relative."
    record "$relative" started 0 "${command_line[*]} $*"
    run_limited "$limit" "$block_limit" "${command_line[@]}" "$@" \
        </dev/null > "$output" 2> "$errors"
    rc=$?
    check_output || die 'External output lost during acquisition.'
    case $rc in
        3)
            case $job_kind in
                config_archive|home_artifacts|login_history) record "$relative" absent 0 'Optional source absent; no content.' ;;
                *) record "$relative" failed 3 'Command exit 3; see stderr.'; failures=$(( failures + 1 )) ;;
            esac ;;
        4) record "$relative" failed 4 'Command exit 4; see stderr.'; failures=$(( failures + 1 )) ;;
        5) record "$relative" partial 5 'Bound, live change, required absence or partial acquisition; see manifests/stderr.'; failures=$(( failures + 1 )) ;;
        13) record "$relative" denied 13 'Permission denied; see stderr.'; failures=$(( failures + 1 )) ;;
        0)
            if [[ -s $errors ]]; then
                record "$relative" warning 0 'Command succeeded. See .stderr for diagnostics.'
            else
                rm -f -- "$errors"
                record "$relative" ok 0 ''
            fi ;;
        127)
            record "$relative" missing "$rc" 'Required command unavailable. See .stderr.'
            failures=$(( failures + 1 )) ;;
        124|137)
            record "$relative" timeout "$rc" 'Time limit or forced termination. Output may be incomplete. See .stderr.'
            failures=$(( failures + 1 )) ;;
        *)
            if "$busybox" grep -qiE 'Permission denied|Operation not permitted' "$errors"; then
                record "$relative" denied "$rc" 'Command reported a permission error. Output may be incomplete.'
            elif "$busybox" grep -qi 'No space left on device' "$errors"; then
                record "$relative" no_space "$rc" 'Command reported no remaining output space. Output may be incomplete.'
            else
                record "$relative" failed "$rc" 'Command failed. Output may be incomplete. See .stderr.'
            fi
            failures=$(( failures + 1 )) ;;
    esac
}

package_case() {
    check_output || return 1
    local archive="$run_dir/$base.tar.gz" budget=1800 space limit tool archive_tar evidence_item=packaging
    # Preflight already requires GNU tar. Bundled BusyBox was built without
    # --exclude support, so use and record the host implementation explicitly.
    archive_tar=$(type -P tar) || return 1
    space=$(free_kib "$run_dir") || return 1
    limit=$(( space - 16384 ))
    (( limit > 0 )) || return 1
    if (( deadline > 0 )); then
        budget=$(( deadline - SECONDS - 2 ))
        (( budget > 0 )) || return 1
    fi
    for tool in find sort xargs sha256sum gzip tee; do
        tool_origin USB "$tool" "$busybox: packaging"
    done
    tool_origin HOST tar "$archive_tar: GNU tar checked in preflight; excludes FUSE output temporaries"
    # Freeze: no tools/results/ledger writes after this point.
    check_output || return 1
    run_limited "$budget" "$limit" /bin/bash -o pipefail -c '
        cd -- "$1" || exit 1
        "$3" find . -type f ! -name ".fuse_hidden*" ! -path ./SHA256SUMS -print0 |
            "$3" sort -z | "$3" xargs -0 -r "$3" sha256sum > SHA256SUMS || exit 1
        "$4" --exclude=".fuse_hidden*" -cf - . | "$3" gzip -1 | "$3" tee "$2" | "$3" sha256sum
    ' _ "$work_dir" "$archive.partial" "$busybox" "$archive_tar" \
        > "$archive.digest.partial" 2> "$run_dir/packaging.stderr" || return 1
    check_output || return 1
    read -r archive_digest _ < "$archive.digest.partial" || return 1
    [[ $archive_digest =~ ^[a-f0-9]{64}$ && -s $archive.partial ]] || return 1
    printf '%s  %s\n' "$archive_digest" "${archive##*/}" > "$archive.sha256.partial" || return 1
    mv -- "$archive.partial" "$archive" && mv -- "$archive.sha256.partial" "$archive.sha256" || return 1
    rm -f -- "$archive.digest.partial" "$run_dir/packaging.stderr"
    # Staging retained for independent host verification; never auto-delete evidence.
    return 0
}

# Stable evidence records for ordinary command outputs and captured source files.
# Operational logs and collection summary are covered by SHA256SUMS, not recursively
# hashed by this ledger while they are still being finalized.
evidence_row() {
    local value sep=''
    for value; do
        printf '%s%s' "$sep" "$(escape_line "$value")" || return 1
        sep=$'\t'
    done
    printf '\n'
}

build_evidence_ledger() {
    local path relative digest size acquired id=0 status reason result=0 observation item method
    local list="$work_dir/.ledger-paths"
    tool_origin BUNDLED 'find sha256sum stat' "$busybox: evidence ledger; command details in results.tsv"
    printf 'CaseId\tRunId\tEvidenceId\tOperator\tHostName\tHostRole\tProfile\tSourcePath\tStoragePath\tAcquisitionMethod\tAcquisitionTime_UTC\tSizeBytes\tSHA256\tStatus\tErrorReason\n' > "$work_dir/evidence.tsv" || return 1
    # FUSE may expose unlinked-but-open output temporaries as .fuse_hidden*.
    # They can disappear during stat/hash; exclude transport bookkeeping only
    # in staging. Source archives and numeric acquired copies remain unchanged.
    "$busybox" find "$work_dir" -type f ! -name '.fuse_hidden*' ! -name evidence.tsv ! -name .ledger-paths \
        ! -name results.tsv ! -name tools.tsv ! -name collection.txt -print0 > "$list" || return 1
    while IFS= read -r -d '' path; do
        relative=${path#"$work_dir/"}; digest=''; status=collected; reason=''; method='kit_or_generated_record'
        check_output || return 1
        size=$("$busybox" stat -c %s -- "$path") || { result=1; continue; }
        acquired=$(now)
        item=${relative%.stderr}
        observation=$(IR_LEDGER_ITEM="$item" "$busybox" awk -F '\t' '
            $2==ENVIRON["IR_LEDGER_ITEM"] { t=$1; s=$3; d=$5 }
            END { if (t!="") printf "%s\034%s\034%s",t,s,d }
        ' "$results_log") || return 1
        if [[ $observation ]]; then
            IFS=$'\034' read -r acquired status reason <<< "$observation"
            method='command_output; see results.tsv'
            case $status in
                ok) status=collected ;;
                started) status=partial; reason='command did not record completion' ;;
            esac
        fi
        digest=$("$busybox" timeout -k 2 60 "$busybox" sha256sum < "$path") || { result=1; status=hash_failed; reason='ledger hash unavailable'; }
        digest=${digest%% *}
        [[ $digest =~ ^[0-9a-f]{64}$ ]] || { digest=''; result=1; status=hash_failed; }
        id=$((id + 1))
        evidence_row "$case_id" "$run_id" "EV-${stamp:0:8}-${hostname}-$id" "$operator" "$hostname" "$profiles" "$profiles" \
            "results.tsv:$relative" "$relative" "$method" "$acquired" "$size" "$digest" "$status" "$reason" \
            >> "$work_dir/evidence.tsv" || return 1
    done < "$list"
    rm -- "$list" || return 1
    # Detailed original-to-copy associations are retained as additional evidence rows.
    # Input paths have already been escaped once by the manifests; preserve them as data.
    if [[ -f $work_dir/08_files/file_evidence.tsv ]]; then
        IR_LEDGER_OPERATOR="$(escape_line "$operator")" "$busybox" awk -F '\t' -v OFS='\t' -v c="$(escape_line "$case_id")" -v r="$run_id" \
            -v h="$hostname" -v p="$profiles" '
            BEGIN { o=ENVIRON["IR_LEDGER_OPERATOR"] }
            NR>1 && $17!="" { print c,r,"FILE-"r"-"NR,o,h,p,p,$1,$17,"bounded_live_copy",$12,$3,$14,$15,$16 }
        ' "$work_dir/08_files/file_evidence.tsv" >> "$work_dir/evidence.tsv" || return 1
    fi
    if [[ -f $work_dir/09_logs/log_files.tsv ]]; then
        IR_LEDGER_OPERATOR="$(escape_line "$operator")" "$busybox" awk -F '\t' -v OFS='\t' -v c="$(escape_line "$case_id")" -v r="$run_id" \
            -v h="$hostname" -v p="$profiles" '
            BEGIN { o=ENVIRON["IR_LEDGER_OPERATOR"] }
            NR>1 { print c,r,"LOG-"r"-"NR,o,h,p,p,$1,$2,"bounded_live_log_copy",$3,$5,$6,$7,$8 }
        ' "$work_dir/09_logs/log_files.tsv" >> "$work_dir/evidence.tsv" || return 1
    fi
    if [[ ${memory_digest:-} ]]; then
        size=$("$busybox" stat -c %s -- "$run_dir/$base.lime") || return 1
        evidence_row "$case_id" "$run_id" "MEMORY-$run_id" "$operator" "$hostname" "$profiles" "$profiles" \
            physical_memory "$base.lime" AVML "$(now)" "$size" "$memory_digest" collected \
            'Separate image and checksum outside the archive' >> "$work_dir/evidence.tsv" || return 1
    fi
    return "$result"
}
