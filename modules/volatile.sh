# shellcheck shell=bash
inspect_memory_security() {
    local sys_root=${1:-/sys} path state value
    local -a secure_boot_vars=()
    lockdown_state=unknown
    secure_boot_state=unknown
    if IFS= read -r state 2>/dev/null < "$sys_root/kernel/security/lockdown"; then
        lockdown_state=$state
    fi
    if [[ ! -d $sys_root/firmware/efi ]]; then
        secure_boot_state=efi_not_visible
        return 0
    fi
    secure_boot_vars=("$sys_root"/firmware/efi/efivars/SecureBoot-*)
    for path in "${secure_boot_vars[@]}"; do
        [[ -r $path ]] || continue
        value=$("$busybox" od -An -tu1 -j 4 -N 1 "$path" 2>/dev/null) || continue
        case ${value//[[:space:]]/} in
            0) secure_boot_state=disabled; break ;;
            1) secure_boot_state=enabled; break ;;
        esac
    done
}

validate_lime_image() {
    local path=$1 size offset=0 header magic start end padding remaining range_span
    local address_pattern='^([0-9a-f]{1,15}|[0-7][0-9a-f]{15})$'
    size=$("$busybox" stat -c %s -- "$path") || return 1
    [[ $size =~ ^[0-9]+$ ]] && (( size > 32 )) || return 1

    # LiME v1 uses 32-byte little-endian headers with inclusive addresses.
    # Both bundled architectures are little-endian. Read only headers here.
    while (( offset < size )); do
        remaining=$(( size - offset - 32 ))
        (( remaining > 0 )) || return 1
        header=$("$busybox" od -An -v -tx8 -j "$offset" -N 32 "$path") || return 1
        read -r magic start end padding <<< "${header//$'\n'/ }"
        [[ $magic =~ ^0*14c694d45$ && $padding =~ ^0+$ &&
           $start =~ $address_pattern && $end =~ $address_pattern ]] || return 1
        range_span=$(( 0x$end - 0x$start ))
        (( range_span >= 0 && range_span < remaining )) || return 1
        offset=$(( offset + 32 + range_span + 1 ))
    done
}

collect_memory() {
    local output rc digest lockdown_state secure_boot_state evidence_item=02_memory
    local available memory_limit output_reserve_kib=0
    if [[ $avml_status != available ]]; then
        record 02_memory "$avml_status" 1 "Requested memory unavailable: $avml_status ($arch); other evidence continues."
        failures=$(( failures + 1 ))
        return
    fi
    if ! mkdir -- "$work_dir/02_memory"; then
        record 02_memory failed 1 'Cannot create memory log directory; other evidence continues.'
        failures=$(( failures + 1 ))
        return
    fi
    inspect_memory_security
    if ! printf 'secure_boot=%s\nkernel_lockdown=%s\n' "$secure_boot_state" "$lockdown_state" > "$work_dir/02_memory/security.txt"; then
        record 02_memory failed 1 'Cannot write memory security diagnostics; other evidence continues.'
        failures=$(( failures + 1 ))
        return
    fi
    if [[ $lockdown_state == *'[integrity]'* || $lockdown_state == *'[confidentiality]'* ]]; then
        record 02_memory blocked 1 "Kernel lockdown blocks AVML. secure_boot=$secure_boot_state, lockdown=$lockdown_state"
        failures=$(( failures + 1 ))
        return
    fi
    if ! available=$(free_kib "$output_dir") || (( available <= EVIDENCE_MIN_KIB )); then
        record 02_memory no_space 1 'Cannot reserve output capacity for memory; other evidence continues.'
        failures=$(( failures + 1 ))
        return
    fi
    # AVML includes physical pages missing from MemTotal. Bound disk consumption by
    # the actual output capacity, while retaining space for the other evidence.
    memory_limit=$(( available - EVIDENCE_MIN_KIB ))
    output_reserve_kib=$EVIDENCE_MIN_KIB
    output="$run_dir/$base.lime"
    tool_origin BUNDLED avml "$avml"
    tool_origin BUNDLED sha256sum "$busybox: memory hash"
    run_limited 5 1024 "$avml" --version > "$work_dir/02_memory/avml_version.txt" 2>&1
    record 02_memory started 0 "AVML acquisition to designated output. output_limit_kib=$memory_limit reserve_kib=$output_reserve_kib dump_timeout=${MEMORY_TIMEOUT_SECONDS}s hash_timeout=${MEMORY_HASH_TIMEOUT_SECONDS}s."
    run_limited "$MEMORY_TIMEOUT_SECONDS" "$memory_limit" "$avml" acquire "$output.partial" \
        </dev/null > "$work_dir/02_memory/avml.stdout" 2> "$work_dir/02_memory/avml.stderr"
    rc=$?
    if (( rc == 0 )) && validate_lime_image "$output.partial" &&
        run_limited "$MEMORY_HASH_TIMEOUT_SECONDS" 1024 "$busybox" sha256sum -- "$output.partial" > "$output.digest.partial" &&
        read -r digest _ < "$output.digest.partial" && [[ $digest =~ ^[0-9a-f]{64}$ &&
            $digest != e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 ]] &&
        printf '%s  %s\n' "$digest" "${output##*/}" > "$output.sha256.partial" &&
        mv -- "$output.partial" "$output" && mv -- "$output.sha256.partial" "$output.sha256"; then
        memory_digest=$digest
        rm -f -- "$output.digest.partial"
        record 02_memory ok 0 "${output##*/} SHA-256=$memory_digest"
    else
        (( rc != 0 )) || rc=1
        [[ ! -e $output ]] || mv -- "$output" "$output.partial"
        record 02_memory failed "$rc" "Acquisition, LiME validation or dump hashing failed. secure_boot=$secure_boot_state, lockdown=$lockdown_state. See AVML logs. Incomplete images use .partial."
        failures=$(( failures + 1 ))
    fi
}

collect_time_details() {
    probe 01_time/timezone.txt 5 job time_status
    probe 01_time/clock_reference.txt 8 job clock_reference
}

collect_system() {
    probe 03_system/hostname.txt 5 trusted hostname
    probe 03_system/kernel.txt 5 trusted uname -a
    probe 03_system/os_release.txt 5 trusted cat "$OS_RELEASE_FILE"
    probe 03_system/services.txt 10 systemctl list-units --type=service --state=running --all --no-legend --no-pager
    probe 03_system/installed_packages.tsv 10 dpkg-query -W '-f=${Package}\t${Version}\t${Architecture}\t${db:Status-Abbrev}\n'
    probe 03_system/reboot_required.txt 5 job reboot_status
}

collect_network() {
    probe 04_network/sockets.txt 12 ss -H -anptu
    probe 04_network/listeners_fuser.txt 20 job listener_owners
    probe 04_network/proc_sockets.txt 5 job proc_network
    probe 04_network/interfaces_basic.txt 5 trusted ip address show
    probe 04_network/interfaces.txt 5 ip -details -statistics address show
    probe 04_network/arp.txt 5 trusted cat /proc/net/arp
    probe 04_network/neighbors.txt 5 trusted ip neigh show
    probe 04_network/ipv4_routes.txt 5 trusted ip -4 route show table all
    probe 04_network/ipv6_routes.txt 5 trusted ip -6 route show table all
    probe 04_network/crosscheck_sockets.tsv 40 job crosscheck_sockets
    probe 04_network/dns.txt 8 job dns_status
    probe 04_network/firewall.txt 12 job firewall_status
}

collect_processes() {
    probe 05_processes/ps_basic.txt 12 trusted ps -o pid,ppid,user,args
    probe 05_processes/ps.txt 12 ps -ww -eo user,pid,ppid,lstart,stat,args --forest
    probe 05_processes/proc.tsv 35 job proc_processes
    probe 05_processes/crosscheck_ps.tsv 40 job crosscheck_processes
    probe 05_processes/modules.txt 5 trusted cat /proc/modules
}
