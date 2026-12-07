#!/bin/bash
set -uo pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
unset CDPATH BASH_ENV ENV GZIP TAR_OPTIONS POSIXLY_CORRECT

tool_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P) || exit 1
source "$tool_dir/collector.conf"
source "$tool_dir/modules/common.sh"
source "$tool_dir/modules/volatile.sh"
source "$tool_dir/modules/artifacts.sh"

COLLECTOR_VERSION=5.1.1
export COLLECTOR_PROFILE=local

usage() {
    cat <<'HELP'
sudo bash ./collect-ir.sh [--mode initial|in-depth] [--days N]
    [--memory|--no-memdump] [--case ID] [--operator NAME] [--summary TEXT]
    [--trace-references]
sudo bash ./collect-ir.sh --create-baseline

Local edition. Defaults: Initial, memory acquisition enabled, 7 days. Results go to ./results alongside this script.
Only omitted case/operator/summary are prompted. Enter or pass "" for unknown fields.
Exit codes: 0 complete, 2 partial result, 1 stopped or packaging failed.
HELP
}

mount_id() { findmnt -nro ID --target "$1"; }

preflight() {
    local options mem_kib available required
    local os_id='' os_version='' key value
    [[ $EUID == 0 ]] || die 'Run with root privileges.'
    usb_root=$tool_dir
    fs_type=$(findmnt -nro FSTYPE -T "$tool_dir") || die 'Cannot identify the local results filesystem.'
    preflight_log="$tool_dir/preflight.log"
    [[ ! -L $preflight_log && ( ! -e $preflight_log || -f $preflight_log ) ]] ||
        die 'preflight.log must be a regular file on the USB.'
    [[ ! -e $preflight_log || $(mount_id "$preflight_log") == "$(mount_id "$tool_dir")" ]] ||
        die 'Log path has a different mount.'
    if ! printf '%s\tSTART\n' "$(now)" >> "$preflight_log"; then
        preflight_log=''
        die 'Cannot write to the kit folder. Use a writable local path with free space.'
    fi
    case $fs_type in
        vfat|msdos) die 'FAT filesystems cannot be used for local collection. Use a local Linux filesystem.' ;;
        nfs*|cifs|smb*|sshfs|fuse.sshfs|9p|virtiofs) die 'Use a path on a local Linux disk.' ;;
    esac
    options=$(findmnt -nro OPTIONS -T "$tool_dir") || die 'Cannot read local mount options.'
    [[ ,$options, != *,noexec,* ]] || die 'The kit is on a noexec mount. Move it to a local path that allows execution.'

    [[ $BASELINE_FILE =~ ^[A-Za-z0-9][A-Za-z0-9_.-]*$ ]] || die 'BASELINE_FILE must be a filename.'
    [[ -r $OS_RELEASE_FILE ]] || die "Cannot read $OS_RELEASE_FILE."
    while IFS='=' read -r key value; do
        value=${value#\"}
        value=${value%\"}
        case $key in
            ID) os_id=$value ;;
            VERSION_ID) os_version=$value ;;
        esac
    done < "$OS_RELEASE_FILE"
    [[ $os_id == ubuntu && $os_version == 24.04 ]] || die 'Ubuntu Server 24.04 is required.'
    arch=$(uname -m) || die 'Cannot determine machine architecture.'
    case $arch in
        x86_64|aarch64) ;;
        *) die "Unsupported server architecture: $arch." ;;
    esac

    busybox="$tool_dir/bin/$arch/busybox"
    avml="$tool_dir/bin/$arch/avml"
    verify_binary busybox || die "Required BusyBox binary missing or checksum invalid for $arch."
    "$busybox" true || die "The BusyBox binary for $arch cannot run."
    avml_status=available
    if (( memory && ! create_baseline )); then
        if binary_declared_unsupported avml && [[ ! -e $avml ]]; then
            avml_status=unsupported
        elif ! verify_binary avml; then
            die "AVML is listed for $arch but its binary is missing or checksum invalid."
        fi
    fi

    if (( trace_references )); then
        verify_binary ir-elfrefs || die "Reference tool missing or checksum invalid for $arch."
    fi
    if [[ $mode == in-depth && $create_baseline == 0 ]]; then
        local paths=()
        log_roots
        persistent_log_roots=("${paths[@]}")
        [[ ! -d $RUNTIME_JOURNAL_ROOT || -L $RUNTIME_JOURNAL_ROOT ]] || runtime_log_roots=("$RUNTIME_JOURNAL_ROOT")
        persistent_log_kib=$(estimate_log_kib "${persistent_log_roots[@]}") ||
            die 'Cannot size persistent logs. Check the log roots before collecting.'
        runtime_log_kib=$(estimate_log_kib "${runtime_log_roots[@]}") ||
            die 'Cannot size the volatile journal before collecting.'
    fi
    available=$(free_kib "$tool_dir") || die 'Cannot determine local disk free space.'
    # Reserve staging and a worst-case archive for site logs.
    required=$(( EVIDENCE_MIN_KIB + 2 * (persistent_log_kib + runtime_log_kib) ))
    memory_limit=0
    if (( memory && ! create_baseline )) && [[ $avml_status == available ]]; then
        mem_kib=$("$busybox" awk '$1=="MemTotal:" && $2 ~ /^[0-9]+$/ {print $2; ok=1} END {exit !ok}' /proc/meminfo) ||
            die 'Cannot estimate memory image size from /proc/meminfo.'
        memory_limit=$(( mem_kib + mem_kib / 20 + 1024 ))
        required=$(( required + memory_limit ))
    fi
    (( available >= required )) ||
        die "Insufficient local disk space (available ${available} KiB, need ${required} KiB)."
    nice -n 19 ionice -c2 -n7 true || die 'Cannot apply nice 19 and ionice -c2 -n7.'
}

collect() {
    local begin hostname stamp run_dir deadline=0 memory_seconds=0 elapsed
    local mode=initial days=7 memory=1 trace_references=0 create_baseline=0
    local case_id='' operator='' summary='' case_given=0 operator_given=0 summary_given=0
    local fs_type usb_root arch busybox avml avml_status memory_limit
    local state=COMPLETE failures=0 since base
    local work_dir results_log tools_log='' active_pid='' archive_digest='' memory_digest=''
    local persistent_log_roots=() runtime_log_roots=() persistent_log_kib=0 runtime_log_kib=0
    local preflight_log='' limit

    while (( $# )); do
        case $1 in
            -h|--help) usage; return 0 ;;
            --memory) memory=1; shift ;;
            --no-memdump) memory=0; shift ;;
            --trace-references) trace_references=1; shift ;;
            --create-baseline) create_baseline=1; shift ;;
            --mode|--days|--case|--operator|--summary)
                (( $# >= 2 )) && [[ $2 != --* ]] || die "Missing value for $1."
                case $1 in
                    --mode) mode=${2,,} ;;
                    --days) days=$2 ;;
                    --case) case_id=$2; case_given=1 ;;
                    --operator) operator=$2; operator_given=1 ;;
                    --summary) summary=$2; summary_given=1 ;;
                esac
                shift 2 ;;
            *) die "Unknown argument: $1." ;;
        esac
    done
    [[ $mode != indepth ]] || mode=in-depth
    for limit in "$MEMORY_TIMEOUT_SECONDS" "$MEMORY_HASH_TIMEOUT_SECONDS" "$RAW_LOG_TIMEOUT_SECONDS"; do
        [[ $limit =~ ^[1-9][0-9]{0,7}$ ]] || die 'Timeout settings must be positive integer seconds.'
    done
    [[ $mode == initial || $mode == in-depth ]] || die 'Use initial or in-depth.'
    [[ $days =~ ^[1-9][0-9]{0,3}$ ]] && (( days <= 3650 )) || die 'Use 1 to 3650 days.'
    (( ! trace_references )) || [[ $mode == in-depth && $create_baseline == 0 ]] ||
        die '--trace-references requires In-depth collection.'

    if (( ! create_baseline )); then
        (( case_given )) || prompt_if_interactive case_id 'Case ID (blank if unknown): '
        # An interactive typo is asked again (3 tries); a bad --case value stops immediately.
        local tries=0
        while (( ! case_given && tries < 3 )) && [[ -t 0 && -n $case_id && ! $case_id =~ ^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$ ]]; do
            printf 'Case ID may use only ASCII letters, digits, dots, underscores and hyphens (max 64).\n' >&2
            IFS= read -r -p 'Case ID (blank if unknown): ' case_id || break
            tries=$(( tries + 1 ))
        done
        (( operator_given )) || prompt_if_interactive operator 'Operator (blank if unknown): '
        (( summary_given )) || prompt_if_interactive summary 'Incident summary (blank if unknown): '
        [[ -z $case_id || $case_id =~ ^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$ ]] ||
            die 'Case ID must be blank or 1–64 ASCII letters, digits, dots, underscores or hyphens.'
    fi
    begin=$SECONDS
    [[ $mode == initial ]] && deadline=$(( begin + 300 ))
    preflight
    if (( create_baseline )); then
        run_limited 45 16384 /bin/bash -o pipefail -c '
            source "$1/modules/artifacts.sh"
            create_clean_baseline "$2" "$3"
        ' _ "$tool_dir" "$tool_dir/$BASELINE_FILE" "$busybox" ||
            die 'Cannot create baseline. Check free space or move the existing baseline out of the way.'
        printf 'Baseline saved: %s\n' "$tool_dir/$BASELINE_FILE"
        return 0
    fi

    hostname=$("$busybox" hostname) || hostname=unknown
    hostname=${hostname//[^a-zA-Z0-9_.-]/_}
    stamp=$("$busybox" date -u +%Y%m%dT%H%M%SZ) || die 'Cannot read the system clock.'
    since=$(date -u -d "$days days ago" '+%F %T UTC') || die 'Cannot calculate log cutoff.'
    base="${case_id:-UNKNOWN}_${hostname:0:63}_${stamp}_${mode}"
    [[ ! -L $tool_dir/results ]] || die 'results/ must be a real directory beside the script.'
    mkdir -p -- "$tool_dir/results" || die 'Cannot create results/ on the USB.'
    [[ $(mount_id "$tool_dir/results") == "$(mount_id "$tool_dir")" ]] || die 'results/ is on another mount.'
    run_dir=$(mktemp -d -- "$tool_dir/results/${base}_XXXXXXXX") || die 'Cannot create case folder.'
    work_dir="$run_dir/.work"
    mkdir -- "$work_dir" || die 'Cannot create evidence staging folder.'
    results_log="$work_dir/results.tsv"
    tools_log="$work_dir/tools.tsv"
    printf 'utc\titem\tsource\ttool\tdetail\n' > "$tools_log" || die 'Cannot initialize tools.tsv.'
    tool_origin HOST findmnt 'Local results mount and filesystem checks (신뢰 바이너리 미사용)'
    printf 'utc\titem\tstatus\texit_code\tdetail\n' > "$results_log" || die 'Cannot initialize results.tsv.'
    printf '%s\n' RUNNING > "$run_dir/status.txt" || die 'Cannot initialize status.txt.'
    trap 'interrupted 130' INT
    trap 'interrupted 143' TERM
    trap 'interrupted 129' HUP

    printf 'case_id=%s\noperator=%s\nsummary=%s\nstarted_host_utc=%s\nmode=%s\ndays=%s\narchitecture=%s\nfilesystem=%s\nrun_profile=local\n' \
        "$case_id" "$(escape_line "$operator")" "$(escape_line "$summary")" "$stamp" "$mode" "$days" "$arch" "$fs_type" > "$work_dir/case.txt" ||
        die 'Cannot write case metadata.'

    if [[ $mode == in-depth ]]; then
        for limit in find stat awk timeout; do
            tool_origin USB "$limit" "$busybox: preflight log sizing"
        done
        {
            printf 'persistent_estimate_kib=%s\nruntime_estimate_kib=%s\n' "$persistent_log_kib" "$runtime_log_kib"
            printf 'persistent_root=%s\n' "${persistent_log_roots[@]}"
            printf 'runtime_root=%s\n' "${runtime_log_roots[@]}"
        } > "$work_dir/log_scope.txt" || die 'Cannot write log scope.'
    fi

    printf 'collector_version=%s\n' "$COLLECTOR_VERSION" >> "$work_dir/case.txt" || die 'Cannot write case metadata.'
    # Hashes of the collector itself, so the evidence shows exactly which scripts produced it.
    ( cd -- "$tool_dir" && "$busybox" sha256sum collect-ir.sh collector.conf "$WEB_PATTERN_FILE" bin/manifest.tsv modules/*.sh ) \
        > "$work_dir/collector.sha256" 2>/dev/null || { record collector.sha256 failed 1 'Cannot hash collector files.'; failures=$(( failures + 1 )); }

    probe 01_time/utc.txt 5 date -u --iso-8601=ns
    probe 01_time/local.txt 5 date --iso-8601=ns
    probe 01_time/uptime.txt 5 trusted cat /proc/uptime
    collect_time_details
    if (( memory )); then
        local memory_begin=$SECONDS
        collect_memory
        memory_seconds=$(( SECONDS - memory_begin ))
        (( deadline > 0 )) && deadline=$(( deadline + memory_seconds ))
    else
        record 02_memory skipped 0 'Disabled by operator (--no-memdump).'
    fi
    collect_system
    collect_network
    collect_processes
    probe 06_accounts/current_sessions.txt 8 trusted who -a
    if [[ $mode == in-depth ]]; then
        collect_accounts
        collect_persistence
        collect_files
        collect_logs
        collect_integrity
    fi

    local flags_count=0 flags_limit
    flags_limit=$(flags_time_limit)
    if (( flags_limit < 5 )); then
        record flags.tsv skipped 0 'Initial time budget left no room for flags.tsv; inspect the evidence files directly.'
        failures=$(( failures + 1 ))
    elif run_limited "$flags_limit" 65536 /bin/bash -o pipefail -c '
            source "$1/collector.conf"
            source "$1/modules/common.sh"
            source "$1/modules/artifacts.sh"
            busybox=$2
            build_flags "$3"
        ' _ "$tool_dir" "$busybox" "$work_dir"; then
        record flags.tsv ok 0 ''
        flags_count=$("$busybox" awk -F'\t' '$1 !~ /^#/ && $2 != "category" {n++} END {print n+0}' "$work_dir/flags.tsv")
    else
        record flags.tsv failed 1 'Could not build flags.tsv; inspect the evidence files directly.'
        failures=$(( failures + 1 ))
    fi

    (( failures > 0 )) && state=PARTIAL
    printf 'collection=%s\ncollection_finished_host_utc=%s\nexcluded_memory_seconds=%s\n' \
        "$state" "$(now)" "$memory_seconds" > "$work_dir/collection.txt" || die 'Cannot write collection summary.'
    package_case || {
        printf '%s\n' PACKAGING_FAILED > "$run_dir/status.txt"
        printf 'Packaging failed. Collection data retained in %s\n' "$work_dir" >&2
        return 1
    }
    elapsed=$(( SECONDS - begin - memory_seconds ))
    if [[ $mode == initial ]] && (( elapsed > 300 )); then
        state=PARTIAL
    fi
    printf 'result=%s\nseconds_excluding_memory=%s\nexcluded_memory_seconds=%s\n' \
        "$state" "$elapsed" "$memory_seconds" > "$run_dir/status.txt" || die 'Cannot update status.txt.'
    printf 'Results: %s\nArchive SHA-256: %s\n' "$run_dir" "$archive_digest"
    printf 'Indicators for analyst review: %s (flags.tsv in the archive; not a verdict)\n' "$flags_count"
    [[ -z $memory_digest ]] || printf 'Memory SHA-256: %s\n' "$memory_digest"
    [[ $state == COMPLETE ]] || return 2
}

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
    collect "$@"
fi
