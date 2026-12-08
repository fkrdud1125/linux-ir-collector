# shellcheck shell=bash
time_status() {
    printf 'local_timezone='
    date +'%Z %z'
    printf 'localtime_link='
    readlink /etc/localtime || printf 'regular file or unavailable\n'
}

clock_reference() {
    if command -v chronyc >/dev/null && host_tool chronyc "NTP clock offset" -n tracking 2>/dev/null; then
        return 0
    fi
    if command -v timedatectl >/dev/null && host_tool timedatectl "systemd time synchronization" show-timesync --all 2>/dev/null; then
        return 0
    fi
    printf 'No local NTP telemetry for clock offset. Host timestamps are uncorrected.\n'
}

reboot_status() {
    if [[ -f /run/reboot-required ]]; then
        cat /run/reboot-required
        [[ ! -f /run/reboot-required.pkgs ]] || cat /run/reboot-required.pkgs
    else
        printf 'No reboot-required marker observed.\n'
    fi
}

listener_owners() {
    local listeners protocol port out rc
    command -v fuser >/dev/null || { tool_origin MISSING fuser "Port owner cross-check"; printf "fuser is unavailable.\n" >&2; return 127; }
    listeners=$(host_tool ss "socket inspection is not bundled" -H -lntu) || return 1
    while read -r protocol port; do
        [[ $port =~ ^[0-9]+$ ]] || continue
        printf '%s/%s\t' "$port" "$protocol"
        out=$(host_tool fuser "port owner cross-check" -n "$protocol" "$port" 2>/dev/null)
        rc=$?
        if (( rc == 0 )); then
            printf '%s\n' "$out"
        else
            printf 'no owner returned (exit %s)\n' "$rc"
        fi
    done < <(usb_tool awk '{n=split($5,p,":"); print $1, p[n]}' <<< "$listeners" | usb_tool sort -u)
}

proc_network() {
    local item
    tool_origin USB cat "$busybox: /proc/net evidence"
    for item in tcp tcp6 udp udp6 route ipv6_route; do
        [[ -r /proc/net/$item ]] || continue
        printf '\n[%s]\n' "$item"
        "$busybox" cat "/proc/net/$item" || return 1
    done
}

dns_status() {
    usb_tool cat /etc/resolv.conf || return 1
    if command -v resolvectl >/dev/null; then
        host_tool resolvectl 'systemd resolver query' --no-pager status 2>/dev/null || printf '\nResolver service unavailable.\n'
    fi
}

firewall_status() {
    local cmd found=0 result=0
    if command -v nft >/dev/null; then
        found=1
        printf '\n[nftables]\n'
        host_tool nft 'nftables kernel query' list ruleset || result=1
    fi
    for cmd in iptables-save ip6tables-save; do
        command -v "$cmd" >/dev/null || continue
        found=1
        printf '\n[%s]\n' "$cmd"
        host_tool "$cmd" 'firewall rules export' || result=1
    done
    if (( ! found )); then
        tool_origin MISSING 'nft iptables-save ip6tables-save' 'Firewall rules export'
        printf 'No local nftables or iptables reporting command is available.\n' >&2
        return 127
    fi
    return "$result"
}

proc_processes() {
    local entry pid uid exe descriptor target web_uid marker parent argv
    local args=()
    web_uid=$(usb_tool awk -F: -v user="$WEB_USER" '$1==user {print $3; exit}' /etc/passwd)
    tool_origin USB 'awk readlink' "$busybox: /proc process attributes"
    printf 'pid\tuid\tweb_user\trecord\tvalue_shell_quoted\n'
    for entry in /proc/[0-9]*; do
        [[ -r $entry/status ]] || continue
        pid=${entry##*/}
        uid=$("$busybox" awk '$1=="Uid:" {print $2; exit}' "$entry/status" 2>/dev/null) || continue
        [[ $uid =~ ^[0-9]+$ ]] || continue
        marker=no
        [[ $uid == "$web_uid" ]] && marker=yes
        if parent=$("$busybox" awk '$1=="PPid:" {print $2; exit}' "$entry/status" 2>/dev/null); then
            printf '%s\t%s\t%s\tppid\t%s\n' "$pid" "$uid" "$marker" "$parent"
        fi
        if mapfile -d '' -t args 2>/dev/null < "$entry/cmdline" && (( ${#args[@]} )); then
            printf -v argv '%q ' "${args[@]}"
            printf '%s\t%s\t%s\tcmdline\t%s\n' "$pid" "$uid" "$marker" "${argv% }"
        fi
        if exe=$("$busybox" readlink -- "$entry/exe" 2>/dev/null); then
            if [[ $exe == *' (deleted)' ]]; then
                printf '%s\t%s\t%s\tdeleted_executable\t%q\n' "$pid" "$uid" "$marker" "$exe"
            else
                printf '%s\t%s\t%s\texecutable\t%q\n' "$pid" "$uid" "$marker" "$exe"
            fi
        fi
        # Process and descriptors can disappear during enumeration.
        for descriptor in "$entry"/fd/[0-9]*; do
            target=$("$busybox" readlink -- "$descriptor" 2>/dev/null) || continue
            printf '%s\t%s\t%s\tfd:%s\t%q\n' "$pid" "$uid" "$marker" "${descriptor##*/}" "$target"
        done
    done
}

collect_accounts() {
    probe 06_accounts/login_success.txt 15 job login_history last wtmp
    probe 06_accounts/login_failure.txt 15 job login_history lastb btmp
    probe 06_accounts/passwd.txt 5 trusted cat /etc/passwd
    probe 06_accounts/group.txt 5 trusted cat /etc/group
    probe 06_accounts/account_flags.tsv 5 job account_flags
    probe 06_accounts/new_accounts.txt 30 job new_account_events "$since"
    probe 06_accounts/account_file_changes.tsv 20 job account_file_changes "$since"
    probe 06_accounts/auth_account_events.txt 30 job auth_account_events "$since"
    probe 06_accounts/sudo_config.tar 15 job config_archive /etc/sudoers /etc/sudoers.d
    probe 06_accounts/shell_history.tar 30 job home_artifacts history
}

login_history() {
    local cmd=$1 file=$2 item found=0
    for item in "/var/log/$file" "/var/log/$file.1"; do
        [[ -f $item && ! -L $item ]] || continue
        found=1
        printf '\n[%s]\n' "$item"
        host_tool "$cmd" 'binary login history reader' -Fai -f "$item" || return 1
    done
    (( found )) || return 3
}

account_flags() {
    printf 'account\tflag\n'
    usb_tool awk -F: '$3==0 {print $1 "\tUID_0"}' /etc/passwd || return 1
    usb_tool awk -F: '$2=="" {print $1 "\tEMPTY_PASSWORD_FIELD"}' /etc/shadow
}

new_account_events() {
    local cutoff=$1
    host_tool journalctl 'systemd journal reader' --no-pager --since "$cutoff" -t useradd -t adduser -t systemd-sysusers -o short-iso
}

config_archive() {
    local item
    local paths=()
    for item; do
        [[ -e $item || -L $item ]] || continue
        paths+=("${item#/}")
    done
    (( ${#paths[@]} )) || { printf 'Optional configuration absent.\n' >&2; return 3; }
    host_tool tar 'BusyBox tar lacks --one-file-system' --one-file-system -cf - -C / --files-from /dev/null -- "${paths[@]}"
}

home_artifacts() {
    local kind=$1 dirname field pathname
    local paths=()
    while IFS=: read -r _ _ _ _ _ dirname field; do
        [[ $dirname == /* && $dirname != / && -d $dirname && ! -L $dirname ]] || continue
        case $kind in
            history)
                for field in .bash_history .zsh_history .sh_history .local/share/fish/fish_history; do
                    pathname="$dirname/$field"
                    [[ -f $pathname && ! -L $pathname && $(realpath -e -- "$pathname") == "$pathname" ]] &&
                        paths+=("$pathname")
                done ;;
            systemd)
                pathname="$dirname/.config/systemd/user"
                [[ -d $pathname && ! -L $pathname && $(realpath -e -- "$pathname") == "$pathname" ]] && paths+=("$pathname") ;;
            ssh)
                for field in authorized_keys authorized_keys2; do
                    pathname="$dirname/.ssh/$field"
                    [[ -f $pathname && ! -L $pathname && $(realpath -e -- "$pathname") == "$pathname" ]] &&
                        paths+=("$pathname")
                done ;;
        esac
    done < /etc/passwd
    config_archive "${paths[@]}"
}

collect_persistence() {
    probe 07_persistence/cron.tar 20 job config_archive /etc/crontab /etc/cron.d /etc/cron.hourly \
        /etc/cron.daily /etc/cron.weekly /etc/cron.monthly /etc/anacrontab /var/spool/cron/crontabs
    probe 07_persistence/systemd_units.txt 18 systemctl list-unit-files --type=service,timer --no-pager
    probe 07_persistence/systemd_user_config.tar 20 job home_artifacts systemd
    probe 07_persistence/service_execution.txt 30 job service_execution
    probe 07_persistence/systemd_timers.txt 12 systemctl list-timers --all --no-pager
    probe 07_persistence/systemd_config.tar 25 job config_archive /etc/systemd/system /run/systemd/system /usr/local/lib/systemd/system
    probe 07_persistence/rc.tar 20 job config_archive /etc/rc.local /etc/rc[0-6].d /etc/rcS.d /etc/init.d
    probe 07_persistence/ssh_config.tar 15 job config_archive /etc/ssh/sshd_config /etc/ssh/sshd_config.d /etc/ssh/authorized_keys
    probe 07_persistence/authorized_keys.tar 15 job home_artifacts ssh
    probe 07_persistence/ld_preload.tar 8 job config_archive /etc/ld.so.preload
}

collect_files() {
    local detail_seconds=${FILE_DETAIL_SECONDS:-$FILE_SCAN_SECONDS}
    probe 08_files/recent_changed.nul "$FILE_SCAN_SECONDS" job find_candidates recent "$since"
    probe 08_files/suid_sgid.nul "$FILE_SCAN_SECONDS" job find_candidates privileged
    probe 08_files/hidden.nul "$FILE_SCAN_SECONDS" job find_candidates hidden
    probe 08_files/dev_regular.nul "$FILE_SCAN_SECONDS" job find_candidates dev_regular
    probe 08_files/temp_executable.nul "$FILE_SCAN_SECONDS" job find_candidates temp
    probe 08_files/web_recent.nul "$FILE_SCAN_SECONDS" job find_candidates web "$since"
    probe 08_files/web_account_files.nul "$FILE_SCAN_SECONDS" job find_candidates web_owner
    probe 08_files/file_evidence.tsv "$detail_seconds" job file_details "$detail_seconds"
}

find_candidates() {
    local kind=$1 cutoff=${2-} root result=0 web_uid run_path fs raw mount_table pattern
    local out_format='%C@\t%m\t%u\t%s\t%p\0'
    local required_roots=(/tmp /var/tmp /dev/shm /dev /run)
    local blocked=(/proc /sys /snap "$tool_dir" "${output_display:-$output_dir}")
    local roots=() filter=() prune=() excluded
    mount_table=$(host_tool findmnt 'mount table with filesystem types' -rn -o FSTYPE,TARGET) || return 1
    while read -r fs raw; do
        case $fs in
            nfs*|cifs|smb*|ceph|9p|afs|davfs*|glusterfs|fuse*|vmhgfs*|hgfs*|lustre|gpfs|virtiofs|autofs)
                printf -v run_path '%b' "$raw"
                blocked+=("$run_path") ;;
        esac
    done <<< "$mount_table"
    for excluded in "${EXCLUDED_PATHS[@]}"; do
        excluded=${excluded%/}
        case $excluded in
            ''|/tmp|/var|/var/tmp|/dev|/dev/shm|/run)
                printf 'Ignoring exclusion for mandatory root or its ancestor: %s\n' "$excluded" >&2 ;;
            /*) blocked+=("$excluded") ;;
        esac
    done
    case $kind in
        recent) roots=("${required_roots[@]}" "${FILE_SCAN_ROOTS[@]}" /); filter=(-type f -newerct "$cutoff") ;;
        privileged) roots=(/ "${required_roots[@]}" "${FILE_SCAN_ROOTS[@]}"); filter=(-type f '(' -perm -4000 -o -perm -2000 ')') ;;
        hidden) roots=(/ "${required_roots[@]}" "${FILE_SCAN_ROOTS[@]}"); filter=('(' -type f -o -type d ')' -name '.*') ;;
        dev_regular) roots=(/dev); filter=(-type f) ;;
        temp) roots=(/tmp /var/tmp /dev/shm); filter=(-type f -perm /111) ;;
        web) roots=("${WEB_ROOTS[@]}"); filter=(-type f -newerct "$cutoff") ;;
        web_owner)
            roots=("${WEB_ROOTS[@]}" /tmp /var/tmp /dev/shm)
            web_uid=$(usb_tool awk -F: -v user="$WEB_USER" '$1==user {print $3; exit}' /etc/passwd)
            [[ $web_uid ]] || return 0
            filter=(-type f -uid "$web_uid") ;;
        *) return 1 ;;
    esac
    local -a scan_visited=()
    {
    for root in "${roots[@]}"; do
        [[ $root == /* ]] || continue
        for run_path in "${blocked[@]}"; do
            [[ $root != "$run_path" && $root != "$run_path/"* ]] || continue 2
        done
        [[ -d $root && ! -L $root && $(usb_tool readlink -f -- "$root") == "$root" ]] || continue
        prune=('(' -false)
        for run_path in "${blocked[@]}" "${roots[@]}"; do
            [[ -n $run_path && $run_path != / && $run_path != "$root" ]] || continue
            pattern=$(find_literal_path "$run_path")
            prune+=(-o -path "$pattern")
        done
        prune+=(')' -prune -o)
        for run_path in "${scan_visited[@]}"; do
            [[ $root != "$run_path" ]] || continue 2
        done
        host_tool find 'BusyBox find lacks -printf and -newerct' -P "$root" -xdev -maxdepth "$FILE_MAX_DEPTH" -mindepth 1 "${prune[@]}" "${filter[@]}" -printf "$out_format" || result=$?
        # Descendants are pruned from other roots, so deduplicate only identical roots.
        scan_visited+=("$root")
    done
    exit "$result"
    } | candidate_limit
    local codes=("${PIPESTATUS[@]}")
    (( codes[1] == 5 )) && return 5
    (( codes[0] == 0 && codes[1] == 0 ))
}

collect_logs() {
    # Source paths, limits and results are recorded by the acquisition job itself.
    probe 09_logs/var_log.tar "$RAW_LOG_TIMEOUT_SECONDS" job capture_raw_logs
    probe 09_logs/deleted_open_logs.tsv 40 job deleted_open_logs
    probe 09_logs/journal_boots.txt 20 journalctl --no-pager --list-boots
    probe 09_logs/journal_verification.txt 120 journalctl --no-pager --verify
    probe 09_logs/journal_recent.txt 120 journalctl --utc --no-pager --since "$since" -o short-iso-precise
    probe 09_logs/web_indicators.txt 90 job web_log_indicators "$since"
}

log_roots() {
    # Preserve explicit mount roots; the raw acquisition job deduplicates actual files.
    local root
    local -A seen_roots=()
    paths=()
    for root in "$SYSTEM_LOG_ROOT" "$SYSTEM_LOG_ROOT/journal" "${WEB_LOG_DIRS[@]}" \
        "${SERVICE_LOG_ROOTS[@]}" "${REQUIRED_LOGS[@]}" "${OPTIONAL_LOGS[@]}"; do
        [[ -d $root && ! -L $root && ! ${seen_roots[$root]+yes} ]] || continue
        seen_roots[$root]=1
        paths+=("$root")
    done
}

deleted_open_logs() {
    local paths=() descriptor path root pid
    log_roots
    [[ ! -d $RUNTIME_JOURNAL_ROOT ]] || paths+=("$RUNTIME_JOURNAL_ROOT")
    printf 'pid\tfd\tdeleted_log_path_shell_quoted\n'
    tool_origin USB readlink "$busybox: deleted log descriptors"
    for descriptor in /proc/[0-9]*/fd/[0-9]*; do
        path=$("$busybox" readlink -- "$descriptor" 2>/dev/null) || continue
        [[ $path == *' (deleted)' ]] || continue
        path=${path%' (deleted)'}
        for root in "${paths[@]}" "${REQUIRED_LOGS[@]}" "${OPTIONAL_LOGS[@]}"; do
            [[ $path == "$root" || $path == "$root/"* ]] || continue
            pid=${descriptor#/proc/}
            printf '%s\t%s\t%q\n' "${pid%%/*}" "${descriptor##*/}" "$path"
            break
        done
    done
}

load_web_pattern() {
    local file line pattern=''
    [[ $WEB_PATTERN_FILE =~ ^[A-Za-z0-9][A-Za-z0-9_.-]*$ ]] || { printf 'WEB_PATTERN_FILE must be a filename.\n' >&2; return 1; }
    file="$tool_dir/$WEB_PATTERN_FILE"
    [[ -f $file && ! -L $file ]] || { printf 'Web pattern file missing: %s\n' "$file" >&2; return 1; }
    while IFS= read -r line || [[ $line ]]; do
        line=${line%$'\r'}
        [[ -z ${line//[[:space:]]/} || $line == '#'* ]] && continue
        pattern+=${pattern:+|}"($line)"
    done < "$file"
    [[ $pattern ]] || { printf 'Web pattern file has no patterns: %s\n' "$file" >&2; return 1; }
    printf '%s' "$pattern"
}

web_log_indicators() {
    local cutoff=$1 start_epoch local_wall local_epoch dir file reader name_pattern
    start_epoch=$(host_tool date 'GNU parser for compound UTC timestamp' -u -d "$cutoff" +%s) || return 1
    local_wall=$(host_tool date 'GNU parser for compound UTC timestamp' -d "$cutoff" '+%F %T') || return 1
    local_epoch=$(host_tool date 'GNU parser for compound UTC timestamp' -u -d "$local_wall UTC" +%s) || return 1
    local result=0
    local indicator
    # Pass the regex through the environment: awk -v would process backslash escapes.
    indicator=$(load_web_pattern) || return 1
    export IR_WEB_PATTERN=$indicator
    printf '# pattern_file=%s patterns=%s\n' "$WEB_PATTERN_FILE" "$("$busybox" grep -cvE '^[[:space:]]*(#|$)' "$tool_dir/$WEB_PATTERN_FILE")"
    shopt -s nullglob
    for dir in "${WEB_LOG_DIRS[@]}"; do
        [[ -d $dir && ! -L $dir ]] || continue
        local -A seen_file=()
        for name_pattern in "${WEB_LOG_NAME_PATTERNS[@]}"; do
          [[ $name_pattern != */* ]] || { printf 'Ignoring WEB_LOG_NAME_PATTERNS entry with a slash: %s\n' "$name_pattern" >&2; continue; }
          for file in "$dir"/$name_pattern; do
            [[ -f $file && ! -L $file && -z ${seen_file[$file]+x} ]] || continue
            seen_file[$file]=1
            reader=(usb_tool cat --)
            [[ $file == *.gz ]] && reader=(usb_tool gzip -cd --)
            "${reader[@]}" "$file" | TZ=UTC0 usb_tool awk -v utc_begin="$start_epoch" -v local_begin="$local_epoch" -v path="$file" '
                BEGIN {
                    pattern=ENVIRON["IR_WEB_PATTERN"]
                    split("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec", a)
                    for (i in a) month[a[i]]=i
                }
                tolower($0) ~ pattern {
                    if (match($0, /\[[0-9][0-9]\/[A-Z][a-z][a-z]\/[0-9]{4}:[0-9:]{8} [+-][0-9]{4}\]/)) {
                        s=substr($0,RSTART+1,RLENGTH-2)
                        split(s,f,"[/ :]")
                        tz=(substr(f[7],2,2)*60+substr(f[7],4,2))*60
                        if (substr(f[7],1,1)=="-") tz=-tz
                        epoch=mktime(f[3]" "month[f[2]]" "f[1]" "f[4]" "f[5]" "f[6]" 0")-tz
                        begin=utc_begin
                    } else if (match($0, /^[0-9]{4}\/[0-9]{2}\/[0-9]{2} [0-9:]{8}/)) {
                        s=substr($0,RSTART,RLENGTH)
                        gsub("[/ :]"," ",s)
                        epoch=mktime(s" 0")
                        begin=local_begin
                    } else if (match($0, /\[[A-Z][a-z][a-z] [A-Z][a-z][a-z] +[0-9]{1,2} [0-9:]{8}(\.[0-9]+)? [0-9]{4}\]/)) {
                        s=substr($0,RSTART+1,RLENGTH-2)
                        gsub(/ +/," ",s)
                        split(s,f,/[ .:]/)
                        year=substr(s,length(s)-3)
                        epoch=mktime(year" "month[f[2]]" "f[3]" "f[4]" "f[5]" "f[6]" 0")
                        begin=local_begin
                    } else {
                        undated++
                        next
                    }
                    if (epoch>=begin) print path ":" FNR ":" $0
                }
                END {
                    if (undated) print "# unmatched timestamp format in " path ": " undated " candidate lines"
                }' || result=1
          done
        done
    done
    return "$result"
}

find_literal_path() {
    local path=$1
    path=${path//\\/\\\\}
    path=${path//\*/\\*}
    path=${path//\?/\\?}
    path=${path//\[/\\[}
    printf '%s' "$path"
}

collect_integrity() {
    probe 10_integrity/01_dpkg_verify.txt 180 job package_integrity
    probe 10_integrity/command_metadata.tsv 30 job command_metadata "$busybox"
    if [[ -f $tool_dir/$BASELINE_FILE && ! -L $tool_dir/$BASELINE_FILE ]]; then
        probe 10_integrity/02_baseline.tsv 20 job compare_metadata \
            "$tool_dir/$BASELINE_FILE" "$work_dir/10_integrity/command_metadata.tsv"
    else
        record 10_integrity/02_baseline.tsv skipped 0 'No known-good baseline supplied.'
    fi
    if (( trace_references )); then
        probe 10_integrity/references.txt 60 job trace_command_references \
            "$work_dir/10_integrity/01_dpkg_verify.txt" "$work_dir/10_integrity/02_baseline.tsv"
    fi
}

package_integrity() {
    local result
    host_tool dpkg 'package database verification' --verify | usb_tool awk '
        substr($0,3,1)=="5" {print "SUSPECT_DPKG", $0; next}
        /^missing[[:space:]]/ {print "MISSING_DPKG", $0; next}
        {print "DPKG_NOTICE", $0}
    '
    result=$?
    # A reported mismatch is evidence, while command failures remain visible.
    return "$result"
}

command_metadata() {
    local hash_tool=$1 name path result=0
    printf '# architecture=%s\n' "$("$hash_tool" uname -m)"
    printf '# system=%s\n' "$("$hash_tool" awk -F= '$1=="PRETTY_NAME" {print $2; exit}' /etc/os-release)"
    printf '# path\tbytes\tmtime_epoch\tsha256\n'
    for name in bash cat ls ps ss ip find tar dpkg journalctl; do
        path=$(type -P "$name") || continue
        file_metadata "$hash_tool" "$path" || result=1
    done
    return "$result"
}

file_metadata() {
    local hash_tool=$1 path=$2 digest metadata
    [[ -f $path ]] || return 1
    metadata=$("$hash_tool" stat -L -c $'%s\t%Y' -- "$path") || return 1
    digest=$("$hash_tool" sha256sum < "$path") || return 1
    printf '%s\t%s\t%s\n' "$path" "$metadata" "${digest%% *}"
}

create_clean_baseline() {
    local destination=$1 hash_tool=$2 temporary
    [[ ! -e $destination && ! -L $destination ]] || return 1
    temporary=$(mktemp -- "$destination.XXXXXXXX") || return 1
    if command_metadata "$hash_tool" > "$temporary" && mv -n -- "$temporary" "$destination" &&
        [[ ! -e $temporary ]]; then
        return 0
    fi
    rm -f -- "$temporary"
    return 1
}

compare_metadata() {
    local baseline=$1 current=$2
    [[ -s $baseline && -s $current ]] || return 1
    usb_tool awk -F '\t' '
        BEGIN {
            OFS="\t"
            print "status","path","baseline_bytes","current_bytes","baseline_mtime","current_mtime","baseline_sha256","current_sha256"
        }
        /^# architecture=/ {
            if (FILENAME == ARGV[1]) architecture=$0
            else if ($0 != architecture) {print "BASELINE_ARCH_MISMATCH" > "/dev/stderr"; bad=1}
            next
        }
        /^# system=/ {
            if (FILENAME == ARGV[1]) system_release=$0
            else if ($0 != system_release) {print "BASELINE_SYSTEM_MISMATCH" > "/dev/stderr"; bad=1}
            next
        }
        /^#/ {next}
        NF!=4 || $1!~/^\// || $2!~/^[0-9]+$/ || $3!~/^-?[0-9]+$/ ||
            length($4)!=64 || $4!~/^[[:xdigit:]]+$/ {bad=1; next}
        FILENAME == ARGV[1] {
            bytes[$1]=$2; mtime[$1]=$3; hash[$1]=tolower($4); next
        }
        $1 in hash {
            seen[$1]=1
            if (bad) next
            status=(tolower($4)==hash[$1] ? "MATCH" : "SUSPECT_SHA256")
            print status,$1,bytes[$1],$2,mtime[$1],$3,hash[$1],$4
            next
        }
        !bad {print "NO_BASELINE_ENTRY",$1,"",$2,"",$3,"",$4}
        END {
            if (bad || architecture=="" || system_release=="" || length(hash)==0) exit 1
            for (path in hash)
                if (!(path in seen)) print "MISSING_CURRENT",path,bytes[path],"",mtime[path],"",hash[path],""
        }
    ' "$baseline" "$current"
}

trace_command_references() {
    local primary=$1 secondary=$2 helper="${busybox%/*}/ir-elfrefs"
    local path entry name cache='' details rc=0
    local paths=()
    if [[ -f $primary ]]; then
        mapfile -t paths < <(usb_tool awk '/^SUSPECT_DPKG / {sub(/^SUSPECT_DPKG [^ ]+ +([a-z] +)?/, ""); if ($0 ~ /^\//) print}' "$primary")
    fi
    if [[ -f $secondary ]]; then
        while IFS=$'\t' read -r entry path _; do
            [[ $entry != SUSPECT_SHA256 ]] || paths+=("$path")
        done < "$secondary"
    fi
    if (( ! ${#paths[@]} )); then
        printf 'No hash mismatch to trace.\n'
        return 0
    fi
    if command -v ldconfig >/dev/null; then
        cache=$(host_tool ldconfig 'read existing linker cache' -p) || rc=1
    fi
    local -A visited=()
    for path in "${paths[@]}"; do
        [[ $path == /* && -f $path && ! ${visited[$path]+seen} ]] || continue
        visited[$path]=1
        printf '\n[%s]\n' "$path"
        tool_origin USB ir-elfrefs "$helper"
        details=$("$helper" "$path") || { rc=1; continue; }
        while IFS=$'\t' read -r entry name; do
            [[ $entry ]] || continue
            printf '%s\t%s\n' "$entry" "$name"
            case $entry in
                interpreter) file_metadata "$busybox" "$name" || rc=1 ;;
                needed)
                    while IFS= read -r name; do
                        [[ -z $name ]] || file_metadata "$busybox" "$name" || rc=1
                    done < <(usb_tool awk -v library="$name" '$1==library && $(NF-1)=="=>" {print $NF}' <<< "$cache")
                    ;;
            esac
        done <<< "$details"
    done
    return "$rc"
}

# ---- /proc cross-checks: compare what the host tools report with what the kernel exposes ----
proc_listener_records() {
    local item proto want laddr st inode hex port _
    for item in tcp tcp6 udp udp6; do
        [[ -r /proc/net/$item ]] || continue
        proto=${item%6}
        want=0A
        [[ $proto == udp ]] && want=07
        while read -r _ laddr _ st _ _ _ _ _ inode _; do
            [[ $st == "$want" ]] || continue
            hex=${laddr##*:}
            [[ $hex =~ ^[0-9A-Fa-f]+$ ]] || continue
            port=$((16#$hex))
            printf '%s/%s\t%s\n' "$proto" "$port" "$inode"
        done < <("$busybox" tail -n +2 "/proc/net/$item")
    done
}

socket_owner_records() {
    # The last line reports whether this shell's own fd directory appeared in the scan,
    # so an empty or failed scan is not mistaken for "no process owns the socket".
    "$busybox" ls -l /proc/[0-9]*/fd 2>/dev/null | "$busybox" awk -v self="$$" '
        /^\/proc\/[0-9]+\/fd:$/ { split($0, a, "/"); pid = a[3]; if (pid == self) seen = 1; next }
        /socket:\[[0-9]+\]/ { s = $0; sub(/.*socket:\[/, "", s); sub(/\].*/, "", s); print s "\t" pid }
        END { print "#self_seen\t" (seen ? 1 : 0) }'
}

# Listening sockets are tracked per (proto/port, inode): several sockets can share one port.
# Reported: ports in /proc/net absent from ss, ports only ss lists, listeners no process holds
# (only when the owner scan itself worked), and an owner-scan failure as its own category.
crosscheck_sockets() {
    local key inode pid netid laddr ss_out owner_out pair own_ok=1 marker=0 listeners=0
    local -A a_pair=() b_pair=() c_pair=() a_key=() b_key=() ssset=() owners=() hid=() cand=()
    printf 'category\titem\tdetail\n'
    while IFS=$'\t' read -r key inode; do a_pair["$key $inode"]=1; a_key[$key]=1; done < <(proc_listener_records)
    ss_out=$(host_tool ss 'listening socket cross-check' -H -lntu) || return $?
    while IFS=$'\t' read -r key inode; do b_pair["$key $inode"]=1; b_key[$key]=1; done < <(proc_listener_records)
    while read -r netid _ _ _ laddr _; do
        [[ $netid == tcp || $netid == udp ]] || continue
        ssset["$netid/${laddr##*:}"]=1
    done <<< "$ss_out"
    owner_out=$(socket_owner_records) || own_ok=0
    while IFS=$'\t' read -r inode pid; do
        [[ -n $inode ]] || continue
        if [[ $inode == '#self_seen' ]]; then
            marker=1
            [[ $pid == 1 ]] || own_ok=0
            continue
        fi
        owners[$inode]=${owners[$inode]:+${owners[$inode]},}$pid
    done <<< "$owner_out"
    (( marker )) || own_ok=0
    for pair in "${!a_pair[@]}"; do
        [[ ${b_pair[$pair]+x} ]] || continue
        key=${pair% *}
        inode=${pair##* }
        listeners=$(( listeners + 1 ))
        if [[ -z ${ssset[$key]+x} && -z ${hid[$key]+x} ]]; then
            hid[$key]=1
            printf 'PORT_HIDDEN_FROM_SS\t%s\tlistening in /proc/net but absent from ss output\n' "$key"
        fi
        [[ -n ${owners[$inode]+x} ]] || cand[$pair]=1
    done
    if (( ! own_ok )); then
        (( listeners == 0 )) ||
            printf 'OWNER_LOOKUP_FAILED\tsocket owners\tfd scan did not complete; listeners were not checked for an owning process\n'
    elif (( ${#cand[@]} )); then
        # A listener that closed during the run is not reported: it must still exist in a third read.
        while IFS=$'\t' read -r key inode; do c_pair["$key $inode"]=1; done < <(proc_listener_records)
        for pair in "${!cand[@]}"; do
            [[ ${c_pair[$pair]+x} ]] || continue
            printf 'LISTENER_WITHOUT_PROCESS\t%s\tinode=%s; no process holds this socket\n' "${pair% *}" "${pair##* }"
        done
    fi
    for key in "${!ssset[@]}"; do
        [[ ${a_key[$key]+x} || ${b_key[$key]+x} ]] || printf 'PORT_ONLY_IN_SS\t%s\tlisted by ss but absent from /proc/net\n' "$key"
    done
    return 0
}

# Processes in /proc (present before and after the ps run) that ps did not list.
crosscheck_processes() {
    local d p ps_out exe cmd
    local -A before=() after=() inps=()
    printf 'category\titem\tdetail\n'
    for d in /proc/[0-9]*; do before[${d#/proc/}]=1; done
    ps_out=$(host_tool ps 'process list cross-check' -e -o pid=) || return $?
    for d in /proc/[0-9]*; do after[${d#/proc/}]=1; done
    for p in $ps_out; do inps[$p]=1; done
    for p in "${!before[@]}"; do
        [[ ${after[$p]+x} && ! ${inps[$p]+x} ]] || continue
        exe=$("$busybox" readlink "/proc/$p/exe" 2>/dev/null)
        cmd=$("$busybox" tr '\0' ' ' < "/proc/$p/cmdline" 2>/dev/null | "$busybox" head -c 200)
        printf 'PROCESS_HIDDEN_FROM_PS\tpid=%s\t%s\n' "$p" "$(escape_line "exe=$exe cmd=$cmd")"
    done | "$busybox" sort -t "$(printf '\t')" -k2,2
    return 0
}

# Account databases whose change time falls inside the investigation period.
account_file_changes() {
    local cutoff=$1 cutoff_epoch f ctime mtime
    cutoff_epoch=$(host_tool date 'GNU parser for compound UTC timestamp' -u -d "$cutoff" +%s) || return 1
    printf 'category\titem\tdetail\n'
    for f in /etc/passwd /etc/shadow /etc/group /etc/gshadow /etc/sudoers /etc/sudoers.d/*; do
        [[ -f $f && ! -L $f ]] || continue
        read -r ctime mtime < <("$busybox" stat -c '%Z %Y' -- "$f") || continue
        (( ctime >= cutoff_epoch )) &&
            printf 'ACCOUNT_FILE_CHANGED\t%s\tctime=%s mtime=%s\n' "$f" "$ctime" "$mtime"
    done
    return 0
}

# Normalise a NUL-separated find list to "f1 f2 f3 f4 path" lines. Newlines and tabs inside file
# names are written as \n and \t so a path is never cut short; the .nul original keeps the exact bytes.
nul_lines() {
    local record path prefix field
    while IFS= read -r -d '' record; do
        path=$record
        for field in 1 2 3 4; do
            [[ $path == *$'\t'* ]] || continue 2
            path=${path#*$'\t'}
        done
        prefix=${record%"$path"}
        path=${path//\\/\\\\}
        path=${path//$'\n'/\\n}
        path=${path//$'\r'/\\r}
        path=${path//$'\t'/\\t}
        printf '%s%s\n' "$prefix" "$path"
    done < "$1"
}

# Account-management lines (useradd, usermod, ...) from auth.log and its rotations. Lines with an ISO
# timestamp are kept from the cutoff date onward (date granularity); other formats are listed unfiltered.
auth_account_events() {
    local cutoff=$1 day file reader
    day=$(host_tool date 'GNU parser for compound UTC timestamp' -d "$cutoff" +%F) || return 1
    printf '# iso_timestamped_lines_from=%s (date granularity); lines in other timestamp formats are not filtered by period\n' "$day"
    shopt -s nullglob
    for file in "$SYSTEM_LOG_ROOT"/auth.log "$SYSTEM_LOG_ROOT"/auth.log.*; do
        [[ -f $file && ! -L $file ]] || continue
        reader=(usb_tool cat --)
        [[ $file == *.gz ]] && reader=(usb_tool gzip -cd --)
        "${reader[@]}" "$file" | usb_tool awk -v day="$day" -v path="$file" '
            /(useradd|adduser|usermod|userdel|groupadd|groupmod|chpasswd|passwd)\[[0-9]+\]:/ {
                if (match($0, /^[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]/) && substr($0, RSTART, 10) < day) next
                print path ":" FNR ":" $0
            }' || return 1
    done
    return 0
}

# ---- Consolidated indicator list. Indicators only: nothing here is a verdict. ----
build_flags() {
    local w=$1 out=$1/flags.tsv f
    local t
    t=$(now)
    {
        printf '# Indicators for analyst review. Not a verdict; each row points to the evidence file.\n'
        printf 'utc\tcategory\titem\tsource\tdetail\n'
        if [[ -f $w/10_integrity/01_dpkg_verify.txt ]]; then
            "$busybox" awk -v t="$t" -v src=10_integrity/01_dpkg_verify.txt '
                /^SUSPECT_DPKG / { line = $0; sub(/^SUSPECT_DPKG [^ ]+ +([a-z] +)?/, "", line); if (line ~ /^\//) print t "\tSUSPECT_DPKG\t" line "\t" src "\tpackage database hash mismatch"; next }
                /^MISSING_DPKG / { line = $0; sub(/^MISSING_DPKG +missing +([a-z] +)?/, "", line); if (line ~ /^\/(usr\/(s?bin|lib)|s?bin|lib)/) print t "\tMISSING_PACKAGE_FILE\t" line "\t" src "\tfile recorded by package database is missing" }
            ' "$w/10_integrity/01_dpkg_verify.txt"
        fi
        if [[ -f $w/10_integrity/02_baseline.tsv ]]; then
            "$busybox" awk -F'\t' -v t="$t" -v src=10_integrity/02_baseline.tsv '
                $1 == "SUSPECT_SHA256" { print t "\tSUSPECT_SHA256\t" $2 "\t" src "\tbaseline=" $7 " current=" $8 }
                $1 == "MISSING_CURRENT" { print t "\tBASELINE_COMMAND_MISSING\t" $2 "\t" src "\tin baseline but not on this server" }
            ' "$w/10_integrity/02_baseline.tsv"
        fi
        if [[ -f $w/06_accounts/account_flags.tsv ]]; then
            "$busybox" awk -F'\t' -v t="$t" -v src=06_accounts/account_flags.tsv '
                $2 == "UID_0" && $1 != "root" { print t "\tUID0_ACCOUNT\t" $1 "\t" src "\taccount other than root has UID 0" }
                $2 == "EMPTY_PASSWORD_FIELD" { print t "\tEMPTY_PASSWORD\t" $1 "\t" src "\tempty password field in /etc/shadow" }
            ' "$w/06_accounts/account_flags.tsv"
        fi
        for f in 06_accounts/account_file_changes.tsv 04_network/crosscheck_sockets.tsv 05_processes/crosscheck_ps.tsv; do
            [[ -f $w/$f ]] || continue
            "$busybox" awk -F'\t' -v t="$t" -v src="$f" 'NR > 1 && NF >= 2 { gsub(/\t/, " ", $3); print t "\t" $1 "\t" $2 "\t" src "\t" $3 }' "$w/$f"
        done
        if [[ -f $w/05_processes/proc.tsv ]]; then
            "$busybox" awk -F'\t' -v t="$t" -v src=05_processes/proc.tsv '
                $4 == "deleted_executable" { print t "\tPROCESS_DELETED_EXECUTABLE\tpid=" $1 "\t" src "\t" $5 }
                $4 == "executable" && $5 ~ /^(\/tmp\/|\/var\/tmp\/|\/dev\/shm\/|\/dev\/)/ { print t "\tPROCESS_EXEC_FROM_TEMP\tpid=" $1 "\t" src "\t" $5 }
                $3 == "yes" && $4 == "executable" && $5 ~ /(^|\/)(a|ba|da)?sh$/ { print t "\tWEB_USER_SHELL_PROCESS\tpid=" $1 "\t" src "\t" $5 }
            ' "$w/05_processes/proc.tsv"
        fi
        if [[ -f $w/08_files/temp_executable.nul ]]; then
            nul_lines "$w/08_files/temp_executable.nul" |
                "$busybox" awk -F'\t' -v t="$t" -v src=08_files/temp_executable.nul 'NF >= 5 { print t "\tEXECUTABLE_IN_TEMP\t" $5 "\t" src "\tmode=" $2 " uid=" $3 " size=" $4 }'
        fi
        if [[ -f $w/08_files/dev_regular.nul ]]; then
            nul_lines "$w/08_files/dev_regular.nul" |
                "$busybox" awk -F'\t' -v t="$t" -v src=08_files/dev_regular.nul 'NF >= 5 { print t "\tREGULAR_FILE_IN_DEV\t" $5 "\t" src "\tmode=" $2 " uid=" $3 " size=" $4 }'
        fi
        if [[ -f $w/08_files/suid_sgid.nul ]]; then
            nul_lines "$w/08_files/suid_sgid.nul" |
                "$busybox" awk -F'\t' -v t="$t" -v src=08_files/suid_sgid.nul 'NF >= 5 && $5 !~ /^\/(usr|bin|sbin|lib|lib64|snap|opt)\// { print t "\tSUID_SGID_UNUSUAL_PATH\t" $5 "\t" src "\tmode=" $2 " uid=" $3 }'
        fi
        if [[ -f $w/08_files/hidden.nul ]]; then
            nul_lines "$w/08_files/hidden.nul" |
                "$busybox" awk -F'\t' -v t="$t" -v src=08_files/hidden.nul 'NF >= 5 { n = split($5, a, "/"); b = a[n]; if (b ~ /^\.\.+/ || b ~ /^\. / || b ~ / $/) print t "\tODD_HIDDEN_NAME\t" $5 "\t" src "\tname resembles . or .. or has trailing space" }'
        fi
        if [[ -f $w/08_files/web_recent.nul ]]; then
            nul_lines "$w/08_files/web_recent.nul" |
                "$busybox" awk -F'\t' -v t="$t" -v src=08_files/web_recent.nul 'NF >= 5 && tolower($5) ~ /\.(php[0-9]?|phtml|phar|jsp|jspx|asp|aspx|cgi|pl|py|sh)$/ { print t "\tWEB_SCRIPT_RECENT_CHANGE\t" $5 "\t" src "\tuid=" $3 " size=" $4 }'
        fi
        if [[ -f $w/08_files/web_account_files.nul ]]; then
            nul_lines "$w/08_files/web_account_files.nul" |
                "$busybox" awk -F'\t' -v t="$t" -v src=08_files/web_account_files.nul 'NF >= 5 && $5 ~ /^(\/tmp\/|\/var\/tmp\/|\/dev\/shm\/)/ { print t "\tWEB_USER_FILE_IN_TEMP\t" $5 "\t" src "\tmode=" $2 " size=" $4 }'
        fi
        if [[ -f $w/09_logs/deleted_open_logs.tsv ]]; then
            "$busybox" awk -F'\t' -v t="$t" -v src=09_logs/deleted_open_logs.tsv 'NR > 1 && NF >= 3 { print t "\tDELETED_OPEN_LOG\t" $3 "\t" src "\tpid=" $1 " fd=" $2 }' "$w/09_logs/deleted_open_logs.tsv"
        fi
        if [[ -f $w/09_logs/empty_log_candidates.nul ]]; then
            nul_lines "$w/09_logs/empty_log_candidates.nul" |
                "$busybox" awk -F'\t' -v t="$t" -v src=09_logs/empty_log_candidates.nul 'NF >= 5 { print t "\tEMPTY_LOG_FILE\t" $5 "\t" src "\tsize=" $3 }'
        fi
        if [[ -f $w/06_accounts/auth_account_events.txt ]]; then
            "$busybox" awk -v t="$t" -v src=06_accounts/auth_account_events.txt '
                /^#/ { next }
                {
                    p = $0; sub(/:[0-9]+:.*/, "", p)
                    if ($0 ~ /(useradd|adduser)\[[0-9]+\]: (new user|Adding (new )?user)/ && ++shown <= 200) {
                        d = substr($0, length(p) + 2); sub(/^[0-9]+:/, "", d)
                        print t "\tNEW_ACCOUNT_EVENT\t" p "\t" src "\t" substr(d, 1, 200)
                    } else if ($0 !~ /(useradd|adduser)\[[0-9]+\]: (new user|Adding (new )?user)/) m[p]++
                }
                END { for (p in m) print t "\tACCOUNT_MODIFY_EVENT\t" p "\t" src "\t" m[p] " usermod/userdel/group/passwd lines in the period" }
            ' "$w/06_accounts/auth_account_events.txt"
        fi
        if [[ -f $w/09_logs/web_indicators.txt ]]; then
            "$busybox" awk -v t="$t" -v src=09_logs/web_indicators.txt '
                /^# unmatched timestamp format/ { print t "\tWEB_LOG_TIME_UNPARSED\t-\t" src "\t" substr($0, 3); next }
                /^#/ { next }
                { p = $0; sub(/:[0-9]+:.*/, "", p); n[p]++ }
                END { for (p in n) print t "\tWEB_ATTACK_PATTERN\t" p "\t" src "\t" n[p] " matching lines in the investigation period" }
            ' "$w/09_logs/web_indicators.txt"
        fi
        if [[ -f $w/07_persistence/ld_preload.tar ]] &&
            "$busybox" tar -tf "$w/07_persistence/ld_preload.tar" 2>/dev/null | "$busybox" grep -q 'ld\.so\.preload'; then
            printf '%s\tLD_SO_PRELOAD_PRESENT\t/etc/ld.so.preload\t07_persistence/ld_preload.tar\tfile exists\n' "$t"
        fi
    } > "$out" || return 1
    "$busybox" awk -F'\t' '$1 !~ /^#/ && $2 != "category" { n[$2]++ } END { for (k in n) printf "%6d  %s\n", n[k], k }' "$out" |
        "$busybox" sort -rn > "$w/flag_summary.txt"
}

# Unit properties are read as data; no victim config/unit is sourced or executed.
service_execution() {
    local unit rest result=0
    local list
    list=$(host_tool systemctl 'service unit enumeration' list-units --all --type=service --no-pager --no-legend --plain) || return 1
    while read -r unit rest; do
        [[ $unit =~ ^[A-Za-z0-9_.@:-]+\.service$ ]] || continue
        host_tool systemctl 'service user and executable properties' show --no-pager "$unit" \
            -p Id -p User -p Group -p ExecStart -p FragmentPath -p PrivateTmp -p RootDirectory || result=1
    done <<< "$list"
    return "$result"
}
