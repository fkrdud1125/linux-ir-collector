# shellcheck shell=bash
# NUL inventory keeps the original schema. A positive count cap is optional.
candidate_limit() {
    local row count=0
    while IFS= read -r -d '' row; do
        if (( FILE_MAX_COUNT > 0 && count >= FILE_MAX_COUNT )); then
            printf 'Candidate count limit reached (%s); partial inventory.\n' "$FILE_MAX_COUNT" >&2
            return 5
        fi
        printf '%s\0' "$row" || return 1
        count=$((count + 1))
    done
}

file_canonical_source() {
    local canonical
    [[ $1 == /* && ! -L $1 ]] || return 1
    canonical=$(usb_tool readlink -f -- "$1") || return 1
    [[ $canonical == "$1" ]]
}

# Exclude every shared/network mount and the kit and output independently.
file_path_allowed() {
    local path=$1 root
    for root in "${file_blocked_roots[@]}"; do
        [[ -n $root && $root != / ]] || continue
        [[ $path != "$root" && $path != "$root/"* ]] || return 1
    done
    return 0
}

file_copy_approved() {
    local path=$1 root relative depth remainder root_device file_device root_mount file_mount
    for root in "${COPY_ROOTS[@]}"; do
        [[ $root != / && $path == "$root/"* ]] || continue
        file_canonical_source "$root" || continue
        relative=${path#"$root/"}; depth=1; remainder=$relative
        while [[ $remainder == */* ]]; do depth=$((depth + 1)); remainder=${remainder#*/}; done
        (( depth <= FILE_MAX_DEPTH )) || continue
        root_device=$(usb_tool stat -c %d -- "$root") || continue
        file_device=$(usb_tool stat -c %d -- "$path") || continue
        [[ $root_device == "$file_device" ]] || continue
        root_mount=$(host_tool findmnt 'approved-copy root mount boundary' -nro ID -T "$root") || continue
        file_mount=$(host_tool findmnt 'approved-copy source mount boundary' -nro ID -T "$path") || continue
        [[ $root_mount == "$file_mount" ]] && return 0
    done
    return 1
}

# Caller owns row variables. Pin the opened inode, cap reads at the observed
# size, and compare identities before/after. Live bytes are not a snapshot.
file_capture_content() {
    local before=$identity after opened source_fd eligible=0 actual_size source_pid=$BASHPID fd_path
    if file_copy_approved "$path" && \
        { (( mtime >= cutoff || ctime >= cutoff )) || \
          { [[ $path == /tmp/* || $path == /var/tmp/* || $path == /dev/shm/* ]] && [[ -x $path ]]; }; }; then
        eligible=1
    fi
    if (( size > FILE_MAX_BYTES || hashed + size > FILE_TOTAL_BYTES )); then
        status=hash_limit; reason="$kind; source hashing byte cap"
        if (( eligible )); then status=copy_limit; reason="$kind; approved copy exceeds byte cap"; result=5; fi
        return
    fi
    if (( ! eligible && SECONDS >= hash_stop_at )); then
        status=hash_limit; reason="$kind; optional source hashing time budget"
        return
    fi
    if [[ ! -f $path ]] || ! file_canonical_source "$path"; then
        status=changed; reason="$kind; source path changed before content read"
        if (( eligible )); then result=5; fi
        return
    fi
    if ! exec {source_fd}< "$path"; then status=denied; reason="$kind; open failed"; result=5; return; fi
    fd_path="/proc/$source_pid/fd/$source_fd"
    opened=$(host_tool stat 'opened file identity' -L -c '%d:%i:%s:%y:%z' -- "$fd_path") || opened=''
    if [[ $opened != "$before" || ! -f $fd_path ]]; then
        exec {source_fd}<&-
        status=changed; reason="$kind; source identity or metadata changed during open"
        if (( eligible )); then result=5; fi
        return
    else
        digest=$(usb_tool head -c "$size" -- "$fd_path" | usb_tool sha256sum) || digest=''
        digest=${digest%% *}; hashed=$((hashed + size))
        [[ $digest =~ ^[0-9a-f]{64}$ ]] || { status=failed; reason="$kind; source hash failed"; result=5; }
        if (( eligible )); then
            if (( total + size > FILE_TOTAL_BYTES )); then
                status=copy_limit; reason="$kind; total copy byte cap"; result=5
            else
                printf -v dest '08_files/copies/%06d.bin' "$count"
                if usb_tool head -c "$size" -- "$fd_path" > "$work_dir/$dest.partial"; then
                    copy_digest=$(usb_tool sha256sum < "$work_dir/$dest.partial") || copy_digest=''
                    copy_digest=${copy_digest%% *}
                    actual_size=$(usb_tool stat -c %s -- "$work_dir/$dest.partial") || actual_size=''
                    if [[ $copy_digest =~ ^[0-9a-f]{64}$ && $actual_size == "$size" ]] && \
                        mv -- "$work_dir/$dest.partial" "$work_dir/$dest"; then
                        total=$((total + size)); status=collected
                    else
                        status=failed; reason="$kind; copy size/hash/rename failed"; dest="$dest.partial"; result=5
                    fi
                else
                    status=failed; reason="$kind; bounded copy failed"; dest="$dest.partial"; result=5
                fi
            fi
        fi
    fi
    exec {source_fd}<&-
    after=$(host_tool stat 'file identity after acquisition' -c '%d:%i:%s:%y:%z' -- "$path") || after=''
    if [[ $before != "$after" ]] || ! file_canonical_source "$path" || \
        { [[ -n $copy_digest && -n $digest ]] && [[ $copy_digest != "$digest" ]]; }; then
        status=changed; reason="$kind; live source changed during content read"; digest=''
        if (( eligible )); then
            reason="$reason; copy hash identifies captured bytes only"
            result=5
        fi
    fi
}

file_detail_batch() {
    local kind=$1 path field i acquired digest copy_digest dest status reason
    local size mode inode owner group mtime ctime atime birth type identity
    shift
    local -a paths=() resolved=() stat_paths=() observations=()
    local -A approved=() metadata=()
    for path; do
        if [[ ! -L $path ]] && file_path_allowed "$path"; then paths+=("$path"); fi
    done
    if (( ${#paths[@]} )); then
        # Preserve one resolved path per input. Fall back to independent checks
        # when a resolver error could otherwise shift the records.
        readarray -d '' -t resolved < <(
            host_tool realpath 'batch file path validation' -zm -- "${paths[@]}" && printf '\0'
        )
        if (( ${#resolved[@]} == ${#paths[@]} + 1 )) && [[ -z ${resolved[${#paths[@]}]} ]]; then
            for i in "${!paths[@]}"; do
                path=${paths[i]}
                if [[ ${resolved[i]} == "$path" ]]; then stat_paths+=("$path"); fi
            done
        else
            for path in "${paths[@]}"; do
                if file_canonical_source "$path"; then stat_paths+=("$path"); fi
            done
        fi
    fi
    printf -v acquired '%(%Y-%m-%dT%H:%M:%SZ)T' -1
    if (( ${#stat_paths[@]} )); then
        # GNU stat's %n is literal. NUL framing keeps names with control bytes
        # intact and keys surviving observations even if a middle path vanished.
        readarray -d '' -t observations < <(
            host_tool stat 'batched file metadata; birth time may be unsupported' \
                --printf '%n\0%F\t%s\t%U\t%G\t%a\t%i\t%Y\t%Z\t%X\t%w\t%d:%i:%s:%y:%z\0' -- "${stat_paths[@]}"
        )
        for path in "${stat_paths[@]}"; do approved[$path]=1; done
        for (( i=0; i+1<${#observations[@]}; i+=2 )); do
            path=${observations[i]}
            [[ $path == /* && ${approved[$path]+yes} ]] || return 1
            metadata[$path]=${observations[i+1]}
        done
    fi
    for path; do
        if (( SECONDS >= stop_at )); then
            printf 'Metadata time budget reached after %s candidates; partial inventory.\n' "$count" >&2
            return 5
        fi
        count=$((count + 1))
        status=metadata; reason=$kind; dest=''; digest=''; copy_digest=''
        size=''; mode=''; inode=''; owner=''; group=''; mtime=''; ctime=''; atime=''; birth=''; type=''
        if [[ ! ${approved[$path]+yes} ]]; then
            status=excluded; reason="$kind; symlink/noncanonical/excluded path"
        elif [[ ! ${metadata[$path]+yes} ]]; then
            status=unavailable; reason="$kind; disappeared or metadata denied"; result=5
        else
            IFS=$'\t' read -r type size owner group mode inode mtime ctime atime birth identity <<< "${metadata[$path]}"
            if [[ $type == 'symbolic link' ]]; then
                status=excluded; reason="$kind; source changed to a symbolic link"
            elif [[ ( $type == 'regular file' || $type == 'regular empty file' ) && $size =~ ^[0-9]+$ ]]; then
                file_capture_content
            else
                status=metadata_only; reason="$kind; nonregular content excluded"
            fi
        fi
        for field in path type owner group birth reason dest; do
            escape_line "${!field}" "$field"
        done
        printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
            "$path" "$type" "$size" "$owner" "$group" "$mode" "$inode" "$mtime" "$ctime" "$atime" "$birth" \
            "$acquired" "$digest" "$copy_digest" "$status" "$reason" "$dest" || return 1
    done
}

file_details() {
    local list row path field kind count=0 total=0 hashed=0 result=0 cutoff batch_bytes=0
    local -a batch=()
    local -A seen=()
    local file_mount_table fs raw decoded TZ=UTC0
    local -a file_blocked_roots=(/proc /sys /snap "$tool_dir" "${output_display:-$output_dir}" "${EXCLUDED_PATHS[@]}")
    local detail_seconds=${1:-${FILE_DETAIL_SECONDS:-$FILE_SCAN_SECONDS}} stop_at hash_stop_at
    # Leave time for a graceful partial result before the external hard timeout.
    stop_at=$((SECONDS + detail_seconds - 5))
    (( detail_seconds > 5 )) || stop_at=$((SECONDS + detail_seconds))
    # Metadata coverage takes priority over the optional source digests.
    hash_stop_at=$((SECONDS + detail_seconds / 3))
    # Record origins once for this evidence item, rather than reopening the HGFS
    # tools log for every stat/readlink/hash. Scope the suppression to this job.
    local tools_log=${tools_log:-} origin_tool origin_path
    for origin_tool in readlink stat head sha256sum; do
        tool_origin USB "$origin_tool" "${busybox:-unavailable}"
    done
    for origin_tool in findmnt date stat realpath; do
        origin_path=$(type -P -- "$origin_tool") || origin_path=unavailable
        tool_origin HOST "$origin_tool" "$origin_path: file details; host metadata (신뢰 바이너리 미사용)"
    done
    tools_log=''
    file_mount_table=$(host_tool findmnt 'file metadata shared-mount exclusions' -rn -o FSTYPE,TARGET) || return 1
    while read -r fs raw; do
        case $fs in
            nfs*|cifs|smb*|ceph|9p|afs|davfs*|glusterfs|fuse*|vmhgfs*|hgfs*|lustre|gpfs|virtiofs|autofs)
                printf -v decoded '%b' "$raw"
                file_blocked_roots+=("$decoded") ;;
        esac
    done <<< "$file_mount_table"
    cutoff=$(host_tool date 'file evidence cutoff in UTC' -u -d "$since" +%s) || return 1
    mkdir -p -- "$work_dir/08_files/copies" || return 1
    printf 'SourcePath\tType\tSizeBytes\tOwner\tGroup\tMode\tInode\tMtime_epoch\tCtime_epoch\tAtime_epoch\tBirthTime\tAcquisitionTime_UTC\tSourceSHA256\tCopySHA256\tStatus\tReason\tStoragePath\n'
    # Review targeted candidate lists before the broad recent-change list.
    for kind in temp_executable dev_regular suid_sgid web_recent web_account_files hidden recent_changed; do
        list="$work_dir/08_files/$kind.nul"
        [[ -f $list && ! -L $list ]] || continue
        while IFS= read -r -d '' row; do
            path=$row
            for field in 1 2 3 4; do
                [[ $path == *$'\t'* ]] || continue 2
                path=${path#*$'\t'}
            done
            [[ $path == /* && ! ${seen[$path]+yes} ]] || continue
            if (( FILE_MAX_COUNT > 0 && count + ${#batch[@]} >= FILE_MAX_COUNT )); then
                file_detail_batch "$kind" "${batch[@]}" || return $?
                printf 'Metadata count cap reached (%s); partial inventory.\n' "$FILE_MAX_COUNT" >&2
                return 5
            fi
            seen[$path]=1
            batch+=("$path")
            batch_bytes=$((batch_bytes + ${#path} + 1))
            if (( ${#batch[@]} >= 128 || batch_bytes >= 49152 )); then
                file_detail_batch "$kind" "${batch[@]}" || return $?
                batch=(); batch_bytes=0
            fi
        done < "$list"
        if (( ${#batch[@]} )); then
            file_detail_batch "$kind" "${batch[@]}" || return $?
            batch=(); batch_bytes=0
        fi
    done
    return "$result"
}
