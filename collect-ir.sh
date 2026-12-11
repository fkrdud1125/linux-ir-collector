#!/bin/bash
[[ ${BASH_VERSINFO[0]} -ge 4 ]] && (( BASH_VERSINFO[0] > 4 || BASH_VERSINFO[1] >= 4 )) || { printf 'Bash 4.4+ is required.\n' >&2; exit 1; }
set -uo pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
unset CDPATH BASH_ENV ENV GZIP TAR_OPTIONS POSIXLY_CORRECT

tool_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P) || exit 1
source "$tool_dir/collector.conf"
source "$tool_dir/modules/common.sh"
source "$tool_dir/modules/volatile.sh"
source "$tool_dir/modules/artifacts.sh"
source "$tool_dir/modules/config.sh"
source "$tool_dir/modules/media.sh"
source "$tool_dir/modules/logs.sh"
source "$tool_dir/modules/files.sh"

COLLECTOR_VERSION=5.2.8
export COLLECTOR_PROFILE=local

usage() {
    cat <<'HELP'
sudo bash ./collect-ir.sh --output-dir /approved/evidence --media hgfs|usb|ebs|local
    [--profile default|web|db|api|siem|db,api] [--mode initial|in-depth|memory]
    [--memory|--no-memdump] [--days N] [--case ID] [--operator NAME] [--summary TEXT]
    [--site-config profiles/private/site.conf] [--copy-root /approved/source] [--volume-id FILESYSTEM_UUID] [--trace-references]
sudo bash ./collect-ir.sh --create-baseline --output-dir /approved/evidence --media ...

Explicit output directory and media required; local is a development-only opt-in.
Memory defaults: on for default, db and api; off for web and siem.
Only omitted case/operator/summary are prompted. Empty values mean unknown.
Exit: 0 COMPLETE; 2 PARTIAL; 1 FAILED; signals 128+signal (data retained).
HELP
}

preflight() {
    local mem_kib available required memory_min_kib=0
    local os_id='' os_version='' key value
    [[ $EUID == 0 ]] || die 'Run with root privileges.'
    [[ $(uname -s) == Linux ]] || die 'Linux collection only; macOS is for static/fixture tests.'
    [[ -r $OS_RELEASE_FILE ]] || die "Cannot read $OS_RELEASE_FILE."
    while IFS='=' read -r key value; do
        value=${value#\"}; value=${value%\"}
        case $key in ID) os_id=$value ;; VERSION_ID) os_version=$value ;; esac
    done < "$OS_RELEASE_FILE"
    [[ $os_id == ubuntu && $os_version == 24.04 ]] || die 'Ubuntu 24.04 is required.'
    arch=$(uname -m) || die 'Cannot determine architecture.'
    case $arch in x86_64|aarch64) ;; *) die "Unsupported architecture: $arch" ;; esac
    busybox="$tool_dir/bin/$arch/busybox"
    avml="$tool_dir/bin/$arch/avml"
    verify_binary busybox || die "BusyBox missing or checksum invalid for $arch."
    "$busybox" true || die 'Bundled BusyBox cannot execute; check architecture/noexec/permissions.'
    prepare_output
    # Missing optional/requested RAM acquisition must never block common evidence.
    avml_status=disabled
    if (( memory && ! create_baseline )); then
        avml_status=available
        if ! verify_binary avml; then
            avml_status=unavailable
        elif ! mem_kib=$("$busybox" awk '$1=="MemTotal:" && $2~/^[0-9]+$/ {print $2; ok=1} END {exit !ok}' /proc/meminfo); then
            avml_status=unavailable
        else
            # MemTotal excludes reserved physical pages; it is not an AVML file cap.
            memory_min_kib=$mem_kib
        fi
    fi
    if (( trace_references )); then
        verify_binary ir-elfrefs || die 'Reference tool missing or checksum invalid.'
    fi
    if [[ $mode == in-depth && $create_baseline == 0 ]]; then
        local paths=()
        log_roots
        persistent_log_roots=("${paths[@]}")
        [[ ! -d $RUNTIME_JOURNAL_ROOT || -L $RUNTIME_JOURNAL_ROOT ]] || runtime_log_roots=("$RUNTIME_JOURNAL_ROOT")

    fi
    available=$(free_kib "$output_dir") || die 'Cannot determine output free space.'
    required=$EVIDENCE_MIN_KIB
    (( available >= required )) || die "Insufficient output space: $available KiB; need $required KiB."
    if [[ $avml_status == available ]] && (( available < required + memory_min_kib )); then avml_status=no_space; fi
    nice -n 19 ionice -c2 -n7 true || die 'Cannot apply nice/ionice.'
}

collect() {
    local begin hostname stamp run_dir deadline=0 memory_seconds=0 elapsed
    local mode=initial days=7 memory=1 memory_choice=-1 trace_references=0 create_baseline=0
    local profiles=default site_config='' output_requested='' media='' volume_id=''
    local output_dir='' output_display='' output_fd='' output_mount='' output_identity=''
    local selected_profiles=() profile_files=() profile_issues=()
    local run_id='' run_dir_display=''
    local case_id='' operator='' summary='' case_given=0 operator_given=0 summary_given=0
    local fs_type arch busybox avml avml_status
    local state=COMPLETE failures=0 since base
    local work_dir results_log tools_log='' active_pid='' active_guard_pid='' archive_digest='' memory_digest=''
    local persistent_log_roots=() runtime_log_roots=()
    local preflight_log='' limit

    while (( $# )); do
        case $1 in
            -h|--help) usage; return 0 ;;
            --memory) memory_choice=1; shift ;;
            --no-memdump) memory_choice=0; shift ;;
            --trace-references) trace_references=1; shift ;;
            --create-baseline) create_baseline=1; shift ;;
            --mode|--days|--case|--operator|--summary|--profile|--site-config|--output-dir|--media|--volume-id|--copy-root)
                (( $# >= 2 )) && [[ $2 != --* ]] || die "Missing value for $1."
                case $1 in
                    --mode) mode=${2,,} ;;
                    --profile) profiles=$2 ;;
                    --site-config) site_config=$2 ;;
                    --output-dir) output_requested=$2 ;;
                    --media) media=$2 ;;
                    --volume-id) volume_id=$2 ;;
                    --copy-root) COPY_ROOTS+=("$2") ;;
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
    [[ $mode == initial || $mode == in-depth || $mode == memory ]] || die 'Use initial, in-depth or memory.'
    load_profiles || die 'Invalid profile selection.'
    (( memory_choice < 0 )) || memory=$memory_choice
    [[ $mode != memory || $memory_choice != 0 ]] || die '--mode memory conflicts with --no-memdump.'
    [[ $mode != memory ]] || memory=1
    configure_file_mode
    validate_config || die 'Invalid configuration bounds or paths.'
    [[ $output_requested && $media ]] || die 'Explicit --output-dir and --media are required.'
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
        ' _ "$tool_dir" "$output_dir/$BASELINE_FILE" "$busybox" ||
            die 'Cannot create baseline. Check free space or move the existing baseline out of the way.'
        printf 'Baseline saved: %s\n' "$output_display/$BASELINE_FILE"
        close_output
        return 0
    fi

    hostname=$("$busybox" hostname) || hostname=unknown
    hostname=${hostname//[^a-zA-Z0-9_.-]/_}
    stamp=$("$busybox" date -u +%Y%m%dT%H%M%SZ) || die 'Cannot read the system clock.'
    since=$(date -u -d "$days days ago" '+%F %T UTC') || die 'Cannot calculate log cutoff.'
    base="${case_id:-UNKNOWN}_${hostname:0:63}_${stamp}_${mode}"
    check_output || die 'Output disconnected before run creation.'
    run_dir=$(mktemp -d -- "$output_dir/${base}_XXXXXXXX") || die 'Cannot create case folder.'
    run_id=${run_dir##*/}
    run_dir_display="$output_display/$run_id"
    mkdir -- "$run_dir/.tmp" || die 'Cannot create output temporary directory.'
    export TMPDIR="$run_dir/.tmp"
    work_dir="$run_dir/.work"
    mkdir -- "$work_dir" || die 'Cannot create evidence staging folder.'
    results_log="$work_dir/results.tsv"
    tools_log="$work_dir/tools.tsv"
    printf 'utc\titem\tsource\ttool\tdetail\n' > "$tools_log" || die 'Cannot initialize tools.tsv.'
    tool_origin HOST sha256sum 'Bootstrap checksum verification of bundled BusyBox'
    tool_origin BUNDLED busybox "$busybox: manifest verified and execution probed"
    tool_origin HOST 'nice ionice timeout tar' 'Resource limits and GNU tar output probe; see preflight.log'
    tool_origin HOST findmnt 'Output mount and filesystem checks (신뢰 바이너리 미사용)'
    printf 'utc\titem\tstatus\texit_code\tdetail\n' > "$results_log" || die 'Cannot initialize results.tsv.'
    printf '%s\n' RUNNING > "$run_dir/status.txt" || die 'Cannot initialize status.txt.'
    cp -- "$preflight_log" "$work_dir/preflight.log" || die 'Cannot preserve preflight log.'
    save_effective_config || die 'Cannot save effective configuration.'
    trap 'interrupted 130' INT
    trap 'interrupted 143' TERM
    trap 'interrupted 129' HUP

    printf 'case_id=%s\noperator=%s\nsummary=%s\nstarted_host_utc=%s\nmode=%s\ndays=%s\narchitecture=%s\nfilesystem=%s\nrun_profile=%s\nmedia=%s\noutput=%s\nrun_id=%s\n' \
        "$case_id" "$(escape_line "$operator")" "$(escape_line "$summary")" "$stamp" "$mode" "$days" "$arch" "$fs_type" "$profiles" "$media" "$(escape_line "$output_display")" "$run_id" > "$work_dir/case.txt" ||
        die 'Cannot write case metadata.'

    if [[ $mode == in-depth ]]; then
        {
            printf 'size_estimate=not_performed_to_prioritize_volatile_collection\nlimits=applied-config.sh; capacity_checked_per_copy\n'
            printf 'persistent_root=%s\n' "${persistent_log_roots[@]}"
            printf 'runtime_root=%s\n' "${runtime_log_roots[@]}"
        } > "$work_dir/log_scope.txt" || die 'Cannot write log scope.'
    fi

    cp -- "$tool_dir/bin/manifest.tsv" "$work_dir/bin-manifest.tsv" || die 'Cannot preserve tool manifest.'
    printf 'collector_version=%s\n' "$COLLECTOR_VERSION" >> "$work_dir/case.txt" || die 'Cannot write case metadata.'
    # Hashes of the collector itself, so the evidence shows exactly which scripts produced it.
    ( cd -- "$tool_dir" && "$busybox" sha256sum collect-ir.sh collector.conf "$WEB_PATTERN_FILE" bin/manifest.tsv modules/*.sh "${profile_files[@]}" ) \
        > "$work_dir/collector.sha256" 2>/dev/null || { record collector.sha256 failed 1 'Cannot hash collector files.'; failures=$(( failures + 1 )); }

    for limit in "${profile_issues[@]}"; do
        record profiles partial 5 "$limit; common collection continues."
        failures=$(( failures + 1 ))
    done
    [[ $mode != memory ]] || record scope skipped 0 'Memory-only mode: other modules intentionally excluded.'
    probe 01_time/utc.txt 5 date -u --iso-8601=ns
    probe 01_time/local.txt 5 date --iso-8601=ns
    probe 01_time/uptime.txt 5 trusted cat /proc/uptime
    collect_time_details
    [[ $mode != initial ]] || record in-depth skipped 0 'Accounts/persistence/files/raw logs/integrity intentionally excluded in Initial.'
    if (( memory )); then
        local memory_begin=$SECONDS
        collect_memory
        memory_seconds=$(( SECONDS - memory_begin ))
        (( deadline > 0 )) && deadline=$(( deadline + memory_seconds ))
    else
        record 02_memory skipped 0 'Memory excluded by profile or --no-memdump.'
    fi
    if [[ $mode != memory ]]; then
    collect_system
    collect_profile_status
    collect_network
    collect_processes
    probe 06_accounts/current_sessions.txt 8 trusted who -a
    if [[ $mode == in-depth ]]; then
        collect_accounts
        collect_persistence
        collect_logs
        collect_files
        collect_integrity
    fi
    fi

    local flags_count=0 flags_limit
    flags_limit=$(flags_time_limit)
    if (( flags_limit < 5 )); then
        record flags.tsv skipped 0 'Initial time budget left no room for flags.tsv; inspect the evidence files directly.'
        failures=$(( failures + 1 ))
    elif run_limited "$flags_limit" 65536 /bin/bash -o pipefail -c '
            source "$3/applied-config.sh"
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

    build_evidence_ledger || { record evidence.tsv failed 1 'Evidence ledger hashing failed.'; failures=$(( failures + 1 )); }
    (( failures > 0 )) && state=PARTIAL
    printf 'collection=%s\ncollection_finished_host_utc=%s\nexcluded_memory_seconds=%s\nfailures=%s\nfinal_result=status.txt outside archive\n' \
        "$state" "$(now)" "$memory_seconds" "$failures" > "$work_dir/collection.txt" || die 'Cannot write collection summary.'
    package_case || {
        printf '%s\n' result=FAILED > "$run_dir/status.txt"
        printf 'Packaging failed. Collection data retained in %s\n' "$work_dir" >&2
        return 1
    }
    check_output || die 'External output lost during finalization.'
    elapsed=$(( SECONDS - begin ))
    if [[ $mode == initial ]] && (( elapsed - memory_seconds > 300 )); then
        state=PARTIAL
    fi
    printf 'result=%s\nseconds_total=%s\nexcluded_memory_seconds=%s\nseconds_excluding_memory=%s\n'  \
        "$state" "$elapsed" "$memory_seconds" "$(( elapsed - memory_seconds ))" > "$run_dir/status.txt" || die 'Cannot update status.txt.'
    printf 'Results: %s\nArchive SHA-256: %s\n' "$run_dir_display" "$archive_digest"
    printf 'Indicators for analyst review: %s (flags.tsv in the archive; not a verdict)\n' "$flags_count"
    [[ -z $memory_digest ]] || printf 'Memory SHA-256: %s\n' "$memory_digest"
    printf 'State: %s (total %ss, memory %ss)\n' "$state" "$elapsed" "$memory_seconds"
    trap - INT TERM HUP
    close_output
    [[ $state == COMPLETE ]] || return 2
}

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
    collect "$@"
fi
