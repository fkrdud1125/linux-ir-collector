# shellcheck shell=bash
# Raw logs are copied as bounded live observations, then archived from private staging.
# No event/attack filter or --days cutoff is applied to these originals.
log_source_allowed() {
    local source=$1 scope=${2:-} canonical blocked fs source_mount scope_mount
    [[ $source == /* && ! -L $source ]] || return 1
    canonical=$(usb_tool readlink -f -- "$source") || return 1
    [[ $canonical == "$source" ]] || return 1
    for blocked in "$tool_dir" "${output_display:-$output_dir}" /proc /sys; do
        [[ $source != "$blocked" && $source != "$blocked/"* ]] || return 1
    done
    fs=$(host_tool findmnt 'raw log source filesystem' -nro FSTYPE -T "$source") || return 1
    case $fs in nfs*|cifs|smb*|fuse*|vmhgfs*|hgfs*|9p|virtiofs|autofs|ceph|afs|davfs*|glusterfs|lustre|gpfs) return 1 ;; esac
    if [[ $scope && $source != "$scope" ]]; then
        source_mount=$(host_tool findmnt 'raw log mount boundary' -nro ID -T "$source") || return 1
        scope_mount=$(host_tool findmnt 'raw log scope mount boundary' -nro ID -T "$scope") || return 1
        [[ $source_mount == "$scope_mount" ]] || return 4
    fi
}

log_row() {
    local value separator=''
    for value; do
        printf '%s%s' "$separator" "$(escape_line "$value")" || return 1
        separator=$'\t'
    done
    printf '\n'
}

log_scope_roots() {
    # Explicit children stay separate: a child may be a separate mount, unlike its parent.
    local root
    local -A seen_roots=()
    paths=()
    for root in "${REQUIRED_LOGS[@]}" "$SYSTEM_LOG_ROOT" "$SYSTEM_LOG_ROOT/journal" "$RUNTIME_JOURNAL_ROOT" \
        "${WEB_LOG_DIRS[@]}" "${SERVICE_LOG_ROOTS[@]}" "${OPTIONAL_LOGS[@]}"; do
        [[ $root == /* && $root != / ]] || continue
        root=${root%/}
        [[ ! ${seen_roots[$root]+yes} ]] || continue
        seen_roots[$root]=1
        paths+=("$root")
    done
}

log_skip_one() {
    local source=$1 state=$2 reason=$3 size=${4:-unknown}
    log_state[$source]=$state
    log_reason[$source]=$reason
    [[ $state == excluded ]] || log_result=5
    log_row "$source" '' "$(now)" "$size" 0 '' "$state" "$reason" >> "$work_dir/09_logs/log_files.tsv"
}

log_copy_one() {
    local source=$1 info identity after source_fd source_pid=$BASHPID fd_path attempt
    local device inode size mtime ctime after_device after_inode after_size
    local captured member digest confirmed_digest state=collected why='bounded live copy; source may change' open_state=changed
    local open_reason='source identity changed during open'
    [[ ! ${log_seen[$source]+yes} ]] || return 0
    log_seen[$source]=1
    log_state[$source]=unsupported
    log_reason[$source]='not a canonical regular file'
    if [[ -L $source ]]; then
        log_skip_one "$source" excluded 'symbolic link recorded; not followed'
        return $?
    fi
    [[ -f $source && ! -L $source ]] || { log_skip_one "$source" unsupported 'not a regular file'; return $?; }
    local allowed_rc=0
    log_source_allowed "$source" "${active_log_root:-}" || allowed_rc=$?
    if (( allowed_rc == 4 )); then
        log_skip_one "$source" excluded 'mount boundary; only explicitly listed child roots are visited' || return 1
        unset 'log_seen[$source]' # An explicitly listed child root may acquire it later.
        return 0
    elif (( allowed_rc != 0 )); then
        log_skip_one "$source" unsupported 'not a canonical regular file on an approved source filesystem'
        return $?
    fi
    if (( log_count >= LOG_MAX_COUNT )); then
        log_stop=1; log_skip_one "$source" limit 'file count cap'; return $?
    fi
    log_count=$((log_count + 1))
    # Rotation can replace the path before open. Retry the checked path, and
    # take size and timestamps from the pinned inode. Ordinary appends before
    # opening do not make the inode a different source.
    for attempt in 1 2 3; do
        if (( attempt > 1 )); then
            [[ -f $source ]] && log_source_allowed "$source" "${active_log_root:-}" || break
        fi
        identity=$(usb_tool stat -c '%d:%i' -- "$source" 2>/dev/null) || continue
        if ! { exec {source_fd}< "$source"; } 2>/dev/null; then
            open_state=denied; open_reason='source open failed'
            continue
        fi
        fd_path="/proc/$source_pid/fd/$source_fd"
        if info=$(host_tool stat 'raw log metadata from opened file' -L \
            -c $'%d\t%F\t%s\t%U\t%G\t%a\t%i\t%Y\t%Z\t%X\t%w' -- "$fd_path" 2>/dev/null) && [[ -f $fd_path ]]; then
            IFS=$'\t' read -r device _ size _ _ _ inode mtime ctime _ <<< "$info"
            if [[ $identity == "$device:$inode" && $size =~ ^[0-9]+$ ]]; then break; fi
        fi
        exec {source_fd}<&-
        fd_path=''
        open_state=changed; open_reason='source identity changed during open'
    done
    if [[ -z ${fd_path:-} ]]; then
        log_skip_one "$source" "$open_state" "$open_reason"; return $?
    fi
    printf '%s\t%s\t%s\0' "${info#*$'\t'}" "$(now)" "$source" >> "$work_dir/09_logs/source_metadata.nul" ||
        { exec {source_fd}<&-; return 1; }
    if (( size == 0 )); then
        printf '0\t0\t0\t0\t%s\0' "$source" >> "$work_dir/09_logs/empty_log_candidates.nul" ||
            { exec {source_fd}<&-; return 1; }
    fi
    if (( size > LOG_MAX_BYTES || log_total + size > LOG_TOTAL_BYTES )); then
        exec {source_fd}<&-
        log_skip_one "$source" limit 'per-file or total byte cap' "$size"; return $?
    fi
    local available
    available=$(free_kib "$work_dir") || { exec {source_fd}<&-; return 1; }
    if (( available * 1024 < 3 * size + 67108864 )); then
        exec {source_fd}<&-
        log_stop=1; log_skip_one "$source" no_space 'raw copy/archive reserve' "$size"; return $?
    fi
    printf -v member '%08d.bin' "$log_count"
    if ! usb_tool head -c "$size" -- "$fd_path" > "$log_spool/$member.partial"; then
        state=failed; why='bounded copy failed; partial staging retained'; log_result=5
    fi
    captured=$(usb_tool stat -c %s -- "$log_spool/$member.partial") || captured=-1
    digest=$(usb_tool sha256sum < "$log_spool/$member.partial") || digest=''
    digest=${digest%% *}
    if [[ ! $digest =~ ^[0-9a-f]{64}$ || $captured != "$size" ]]; then
        state=failed; why='copy size/hash failed; partial staging retained'; log_result=5
    fi
    after=$(usb_tool stat -c '%d:%i:%s:%Y:%Z' -- "$source" 2>/dev/null) || after=''
    IFS=: read -r after_device after_inode after_size _ <<< "$after"
    if [[ $state == collected && $after != "$identity:$size:$mtime:$ctime" ]]; then
        confirmed_digest=''
        # A larger size alone cannot establish that the captured prefix stayed intact.
        if [[ $after_device:$after_inode == "$identity" && $after_size =~ ^[0-9]+$ ]] && (( after_size > size )); then
            confirmed_digest=$(usb_tool head -c "$size" -- "$fd_path" | usb_tool sha256sum) || confirmed_digest=''
        fi
        if [[ ${confirmed_digest%% *} == "$digest" && $source -ef $fd_path && ! -L $source ]]; then
            why='same live inode grew; captured prefix rechecked'
        else
            state=live_changed; why='source replaced, truncated or metadata changed during acquisition'; log_result=5
        fi
    fi
    exec {source_fd}<&-
    if [[ $state == collected || $state == live_changed ]]; then
        mv -- "$log_spool/$member.partial" "$log_spool/$member" || return 1
        log_storage[$source]="09_logs/var_log.tar#$member"
        log_hash[$source]=$digest
        log_total=$((log_total + captured))
    else
        log_storage[$source]="09_logs/.raw-staging/$member.partial"
    fi
    log_state[$source]=$state
    log_reason[$source]=$why
    log_row "$source" "${log_storage[$source]}" "$(now)" "$size" "$captured" "$digest" "$state" "$why" \
        >> "$work_dir/09_logs/log_files.tsv"
}

write_required_logs() {
    local source required exists readable count state reason storage hash item bad
    local -A reported=()
    printf 'Requirement\tSourcePath\tExists\tReadable\tStatus\tFileCount\tStoragePath\tSHA256\tErrorReason\n' > "$work_dir/09_logs/required_logs.tsv" || return 1
    for required in required optional; do
        local requested=()
        if [[ $required == required ]]; then requested=("${REQUIRED_LOGS[@]}"); else requested=("${OPTIONAL_LOGS[@]}"); fi
        for source in "${requested[@]}"; do
            [[ ! ${reported[$source]+yes} ]] || continue
            reported[$source]=1
            exists=no; readable=no; count=0; state=absent; reason='source absent'; storage=''; hash=''; bad=0
            [[ ! -e $source && ! -L $source ]] || exists=yes
            [[ ! -r $source ]] || readable=yes
            if [[ $exists == yes ]]; then
                state=${log_state[$source]:-not_collected}; reason=${log_reason[$source]:-not enumerated}
                if [[ -d $source && ! -L $source ]]; then
                    reason='see log_files.tsv for per-file copies and hashes'
                    for item in "${!log_state[@]}"; do
                        [[ $item == "$source/"* ]] || continue
                        case ${log_state[$item]} in collected) count=$((count + 1)) ;; live_changed) count=$((count + 1)); bad=1 ;; excluded) ;; *) bad=1 ;; esac
                    done
                    state=empty
                    (( count == 0 )) || state=collected
                    if (( bad || log_stop || log_enumeration_failed )); then state=partial; fi
                    storage='09_logs/var_log.tar#members listed in log_files.tsv'
                    hash='per-file SHA256 in log_files.tsv'
                else
                    storage=${log_storage[$source]-}; hash=${log_hash[$source]-}
                    case $state in collected|live_changed) count=1 ;; esac
                fi
                [[ $readable == yes ]] || { state=denied; reason='source not readable'; }
            fi
            if [[ $exists == no && ${log_storage[$source]:-} ]]; then
                storage=${log_storage[$source]}; hash=${log_hash[$source]:-}
                state=live_changed; count=1; reason='source disappeared after acquisition; captured bytes retained'
                log_result=5
            fi
            if (( log_archive_failed )) && (( count > 0 )); then state=archive_failed; reason='raw archive failed; staging retained'; fi
            log_row "$required" "$source" "$exists" "$readable" "$state" "$count" "$storage" "$hash" "$reason" >> "$work_dir/09_logs/required_logs.tsv" || return 1
            if [[ $required == required && $state != collected ]]; then log_result=5; fi
        done
    done
}

capture_raw_logs() {
    local paths=() root source relative remainder depth rc=0 active_log_root=''
    local log_count=0 log_total=0 log_result=0 log_stop=0 log_enumeration_failed=0 log_archive_failed=0
    local log_spool="$work_dir/09_logs/.raw-staging"
    local -A log_seen=() log_state=() log_reason=() log_hash=() log_storage=()
    mkdir -p -- "$log_spool" || return 1
    printf 'SourcePath\tStoragePath\tAcquisitionTime_UTC\tSourceSizeBytes\tCapturedSizeBytes\tCopySHA256\tStatus\tReason\n' > "$work_dir/09_logs/log_files.tsv" || return 1
    : > "$work_dir/09_logs/source_metadata.nul" || return 1
    : > "$work_dir/09_logs/empty_log_candidates.nul" || return 1
    write_required_logs || return 1
    log_result=0 # Initial pending rows are not a terminal failure.
    log_scope_roots
    for root in "${paths[@]}"; do
        active_log_root=$root
        [[ -e $root || -L $root ]] || continue
        if ! log_source_allowed "$root"; then
            log_state[$root]=unsupported; log_reason[$root]='source links, shared filesystem or excluded scope'
            if [[ -L $root ]]; then log_state[$root]=excluded; else log_result=5; fi
            continue
        fi
        if [[ -f $root ]]; then
            log_copy_one "$root" || return 1
        elif [[ -d $root ]]; then
            # Persist the enumeration first so find errors are not hidden by process substitution.
            if ! host_tool find 'raw log traversal, no links/mount crossing, bounded depth' -P "$root" -xdev \
                -maxdepth "$LOG_MAX_DEPTH" \
                \( -path "$(find_literal_path "$tool_dir")" -o -path "$(find_literal_path "${output_display:-$output_dir}")" \) -prune -o \
                \( -type f -o -type l -o -type d \) -print0 | log_enumeration_limit > "$work_dir/09_logs/.enumeration.nul"; then
                log_enumeration_failed=1; log_result=5
            fi
            while IFS= read -r -d '' source; do
                if [[ -d $source && ! -L $source ]]; then
                    [[ $source != "$root" ]] || continue
                    relative=${source#"$root/"}; depth=1; remainder=$relative
                    while [[ $remainder == */* ]]; do depth=$((depth + 1)); remainder=${remainder#*/}; done
                    if (( depth >= LOG_MAX_DEPTH )); then
                        log_state[$source]=limit; log_reason[$source]='depth boundary reached; descendants not visited'; log_result=5
                    fi
                    continue
                fi
                log_copy_one "$source" || return 1
                (( log_stop == 0 )) || break
            done < "$work_dir/09_logs/.enumeration.nul"
        else
            log_state[$root]=unsupported; log_reason[$root]='not a regular file or directory'; log_result=5
        fi
        (( log_stop == 0 )) || break
    done
    # Numeric members are private, frozen regular files; archive original paths via the TSV map.
    host_tool tar 'archive acquired raw log copies (not live originals)' -cf - -C "$log_spool" . || { rc=$?; log_archive_failed=1; }
    write_required_logs || return 1
    if (( rc != 0 )); then return 1; fi
    if (( log_result == 0 )); then
        rm -r -- "$log_spool" || return 1
    else
        # Preserve failed copies but successful copies are already in the verified tar stream.
        local captured
        for captured in "$log_spool"/*.bin; do [[ ! -f $captured ]] || rm -- "$captured" || return 1; done
    fi
    rm -f -- "$work_dir/09_logs/.enumeration.nul" || return 1
    return "$log_result"
}

log_enumeration_limit() {
    local source count=0
    while IFS= read -r -d '' source; do
        (( count < LOG_MAX_COUNT )) || { printf 'Log enumeration count cap; partial scope.\n' >&2; return 5; }
        printf '%s\0' "$source" || return 1
        count=$((count + 1))
    done
}
