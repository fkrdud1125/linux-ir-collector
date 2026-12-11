# shellcheck shell=bash
# Output media is independent of the read-only executable kit.
# This module is for Linux only. Do not run its media probes on a development Mac.

media_error() {
    printf 'Output media: %s\n' "$*" >&2
    return 1
}

check_output() {
    local current_mount current_identity pinned_identity
    [[ -n ${output_dir:-} && -n ${output_display:-} && -n ${output_mount:-} ]] || {
        media_error 'the output directory has not been prepared.'
        return 1
    }
    # Check the operator-visible pathname as well as the retained directory fd.
    # A lazy unmount must stop collection even if the retained fd still works.
    current_mount=$("$busybox" timeout -k 2 5 findmnt -nro ID -T "$output_display") || {
        media_error 'cannot read the output mount; stopping without a local fallback.'
        return 1
    }
    [[ $current_mount == "$output_mount" ]] || {
        media_error 'the output mount changed or was disconnected.'
        return 1
    }
    current_identity=$("$busybox" timeout -k 2 5 "$busybox" stat -L -c '%d:%i' -- "$output_display") || return 1
    pinned_identity=$("$busybox" timeout -k 2 5 "$busybox" stat -L -c '%d:%i' -- "$output_dir") || return 1
    [[ $current_identity == "$output_identity" && $pinned_identity == "$output_identity" &&
       -d $output_dir && -w $output_dir ]] || {
        media_error 'the output directory changed or is no longer writable.'
        return 1
    }
}

close_output() {
    if [[ ${output_fd:-} =~ ^[0-9]+$ ]]; then
        exec {output_fd}<&-
    fi
    output_dir=''
}

probe_staging_du() {
    local du_path
    du_path=$(type -P du) || return 1
    # BusyBox can dispatch a bare applet name internally even with a clean PATH.
    # An absolute executable path forces the host's GNU option implementation.
    "$busybox" timeout -k 2 5 "$du_path" -sk --exclude='.fuse_hidden*' -- "$1" >/dev/null
}

prepare_output() {
    local requested root_mount root_uuid root_device output_device source uuid transport tool_options
    local probe tar_path tar_version available probe_identity probe_mode
    [[ ${output_requested:-} == /* && $output_requested != *$'\n'* &&
       $output_requested != *$'\r'* && $output_requested != *$'\t'* ]] ||
        die '--output-dir must be an absolute directory path without control characters.'
    requested=${output_requested%/}
    [[ -n $requested && -d $requested && ! -L $requested ]] ||
        die 'The output directory must already exist and must not be a symbolic link or /.'
    output_display=$(realpath -e -- "$requested") || die 'Cannot resolve the output directory.'
    [[ $output_display == "$requested" ]] ||
        die 'Use the canonical output directory path; symbolic-link ancestry and . or .. are not accepted.'
    [[ -w $output_display ]] || die 'The output directory is not writable.'
    [[ $output_display != "$tool_dir" && $output_display != "$tool_dir/"* ]] ||
        die 'Choose an output directory outside the executable kit.'
    output_mount=$(findmnt -nro ID -T "$output_display") || die 'Cannot identify the output mount.'
    root_mount=$(findmnt -nro ID -T /) || die 'Cannot identify the system root mount.'
    fs_type=$(findmnt -nro FSTYPE -T "$output_display") || die 'Cannot identify the output filesystem.'
    source=$(findmnt -nro SOURCE -T "$output_display") || die 'Cannot identify the output device.'
    [[ $output_mount =~ ^[0-9]+$ && -n $fs_type ]] || die 'Ambiguous output mount information.'
    case $fs_type in
        vfat|msdos|fat*) die 'FAT output cannot preserve files larger than 4 GiB.' ;;
        nfs*|cifs|smb*|sshfs|fuse.sshfs|9p|virtiofs|ceph|afs|davfs*|glusterfs|fuse.rclone|fuse.s3fs|fuse.gcsfuse|fuse.glusterfs|lustre|gpfs|autofs)
            die 'This network filesystem is not approved evidence output media.' ;;
    esac
    root_device=$("$busybox" stat -L -c '%d' -- /) || die 'Cannot identify the root filesystem device.'
    output_device=$("$busybox" stat -L -c '%d' -- "$output_display") || die 'Cannot identify the output filesystem device.'
    if [[ ${media:-} != local && $output_device == "$root_device" ]]; then
        die 'External output must not use the system root filesystem, including a bind mount.'
    fi
    case ${media:-} in
        hgfs)
            [[ $output_mount != "$root_mount" ]] || die 'HGFS output must be a separate mounted share.'
            case $fs_type in
                fuse.vmhgfs-fuse|vmhgfs-fuse|vmhgfs|hgfs|fuse) ;;
                *) die 'The selected HGFS output is not an HGFS/FUSE mount.' ;;
            esac ;;
        usb)
            [[ $output_mount != "$root_mount" ]] || die 'USB output must be a separate mounted device.'
            [[ $source == /dev/* ]] || die 'USB output has no block-device source.'
            transport=$(lsblk -s -n -o TRAN -- "$source") || die 'Cannot confirm USB transport.'
            [[ $transport =~ (^|[[:space:]])usb($|[[:space:]]) ]] ||
                die 'USB transport was not confirmed by lsblk.' ;;
        ebs)
            [[ $output_mount != "$root_mount" && $source == /dev/* ]] ||
                die 'EBS output must be a separate mounted block device.'
            uuid=$(findmnt -nro UUID -T "$output_display") || die 'Cannot read the output filesystem UUID.'
            root_uuid=$(findmnt -nro UUID -T /) || die 'Cannot read the system filesystem UUID.'
            [[ -n ${volume_id:-} && -n $uuid && $uuid == "$volume_id" && $uuid != "$root_uuid" ]] ||
                die 'EBS output UUID must match --volume-id and differ from the system filesystem UUID.' ;;
        local)
            # Development only: explicit operator choice, never a fallback.
            case $fs_type in
                ext2|ext3|ext4|xfs|btrfs|zfs|tmpfs|overlay|exfat|ntfs|ntfs3|fuseblk) ;;
                *) die 'Development local output requires a recognized local filesystem.' ;;
            esac ;;
        *) die 'Choose --media hgfs, usb, ebs, or explicit development --media local.' ;;
    esac
    if [[ $media != ebs && -n ${volume_id:-} ]]; then
        die '--volume-id applies only to --media ebs.'
    fi
    tool_options=$(findmnt -nro OPTIONS -T "$tool_dir") || die 'Cannot inspect the executable kit mount.'
    [[ ,$tool_options, != *,noexec,* ]] ||
        die 'The executable kit is on a noexec mount. Prepare approved executable media; no automatic copy or policy change is performed.'

    output_identity=$("$busybox" stat -L -c '%d:%i' -- "$output_display") || die 'Cannot identify the output directory.'
    exec {output_fd}< "$output_display" || die 'Cannot retain the output directory descriptor.'
    # All future output uses this retained directory, not the mountpoint pathname.
    # If the mount is removed, writes cannot spill into the underlying internal disk.
    output_dir="/proc/$$/fd/$output_fd"
    export TMPDIR="$output_dir"
    check_output || die 'Output media is unavailable.'
    preflight_log=$(mktemp -- "$output_dir/preflight.XXXXXXXX.log") || die 'Cannot create the output preflight log.'
    printf '%s\tSTART\tmedia=%s filesystem=%s output=%s mount=%s identity=%s\n' \
        "$(now)" "$media" "$fs_type" "$output_display" "$output_mount" "$output_identity" > "$preflight_log" ||
        die 'Cannot write the output preflight log.'
    probe=$(mktemp -d -- "$output_dir/.media-probe.XXXXXXXX") || die 'Cannot create an output media probe.'
    if ! printf 'IR evidence media probe\n' > "$probe/input" ||
        ! mv -- "$probe/input" "$probe/renamed" ||
        ! "$busybox" cmp -s "$probe/renamed" - <<<'IR evidence media probe'; then
        die "Output write/read/rename test failed; retained probe: $probe"
    fi
    tar_path=$(type -P tar) || die 'GNU tar is required; install approved tools before collection.'
    tar_version=$("$busybox" timeout -k 2 5 "$tar_path" --version) || die 'GNU tar cannot execute.'
    [[ $tar_version == *'GNU tar'* ]] || die 'GNU tar is required for bounded archive options.'
    probe_staging_du "$probe" ||
        die 'GNU du with FUSE placeholder exclusion is required for staging capacity checks.'
    if ! "$busybox" timeout -k 2 10 "$tar_path" --exclude='.fuse_hidden*' --format=posix -cf "$probe/probe.tar" -C "$probe" renamed ||
        ! "$busybox" timeout -k 2 10 "$tar_path" -tf "$probe/probe.tar" > "$probe/members" ||
        ! "$busybox" grep -qx renamed "$probe/members"; then
        die "GNU tar execution/output test failed; retained probe: $probe"
    fi
    available=$(free_kib "$output_dir") || die 'Output free space is unknown; collection cannot safely continue.'
    [[ $available =~ ^[0-9]+$ ]] || die 'Output free space is not a valid number.'
    probe_identity=$("$busybox" stat -c '%u:%g' -- "$probe/renamed") || die 'Cannot inspect probe ownership.'
    probe_mode=$("$busybox" stat -c '%a' -- "$probe/renamed") || die 'Cannot inspect probe permissions.'
    printf '%s\tPROBE_OK\twrite/read/rename/delete pending; available_kib=%s owner=%s mode=%s; GNU_tar=%s\n' \
        "$(now)" "$available" "$probe_identity" "$probe_mode" "$tar_path" >> "$preflight_log" ||
        die 'Cannot record output media probe.'
    if [[ $probe_identity != 0:0 || $probe_mode != 600 ]]; then
        printf '%s\tWARNING\tOutput does not reproduce root:root/0600; enforce access control on the storage host.\n' \
            "$(now)" >> "$preflight_log" || die 'Cannot record output permissions warning.'
    fi
    rm -- "$probe/renamed" "$probe/probe.tar" "$probe/members" && rmdir -- "$probe" ||
        die 'Output deletion test failed.'
    printf '%s\tPROBE_OK\tcreate/write/read/rename/delete and GNU tar passed; >4GiB capacity is NOT tested by this small probe.\n' \
        "$(now)" >> "$preflight_log" || die 'Cannot finish the output media probe log.'
    check_output || die 'Output media changed during preflight.'
}
