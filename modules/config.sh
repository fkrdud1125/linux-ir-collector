# shellcheck shell=bash
# Profiles are data, never shell code. collector.conf remains trusted kit code.
load_profiles() {
    local name file line key value line_no
    local names=() seen=','
    local site=${site_config:-}
    profile_issues=()
    selected_profiles=()
    profile_files=()
    IFS=',' read -r -a names <<< "$profiles"
    [[ $profiles && $profiles != ,* && $profiles != *, && $profiles != *,,* ]] || return 1
    [[ ! $site ]] || names+=(site)
    for name in "${names[@]}"; do
        if [[ $name == site && $site ]]; then
            [[ $site == profiles/private/*.conf && $site != *..* && -f $tool_dir/$site && ! -L $tool_dir/$site ]] || return 1
            [[ $(cd -- "${tool_dir}/${site%/*}" && pwd -P) == "$tool_dir/${site%/*}" ]] || return 1
            file="$tool_dir/$site"
        else
            [[ $name =~ ^(default|web|db|api|siem)$ && $seen != *",$name,"* ]] || return 1
            seen+="$name,"
            selected_profiles+=("$name")
            file="$tool_dir/profiles/$name.conf"
        fi
        [[ -f $file && ! -L $file ]] || { profile_issues+=("Missing profile: $name"); continue; }
        profile_files+=("${file#"$tool_dir/"}")
        line_no=0
        while IFS= read -r line || [[ $line ]]; do
            line_no=$(( line_no + 1 ))
            line=${line%$'\r'}
            [[ -z $line || $line == '#'* ]] && continue
            [[ $line == *=* && $line != *$'\t'* && $line != *$'\r'* ]] || {
                profile_issues+=("$name:$line_no invalid record"); continue;
            }
            key=${line%%=*}; value=${line#*=}
            # Shell metacharacters are literal data. Path control bytes/traversal are rejected.
            case $key in
                RESET_LOGS)
                    if [[ $name == site && $value == 1 ]]; then REQUIRED_LOGS=(); OPTIONAL_LOGS=(); SERVICE_LOG_ROOTS=(); else profile_issues+=("$name:$line_no invalid reset"); fi ;;
                FILE_INDEPTH_MAX_COUNT)
                    if [[ $value =~ ^(0|[1-9][0-9]{0,11})$ ]]; then FILE_INDEPTH_MAX_COUNT=$value; else profile_issues+=("$name:$line_no invalid bound"); fi ;;
                FILE_MAX_BYTES|FILE_TOTAL_BYTES|FILE_MAX_COUNT|FILE_MAX_DEPTH|FILE_SCAN_SECONDS|FILE_INDEPTH_DETAIL_SECONDS|LOG_MAX_BYTES|LOG_TOTAL_BYTES|LOG_MAX_COUNT|LOG_MAX_DEPTH)
                    if [[ $value =~ ^[1-9][0-9]{0,11}$ ]]; then printf -v "$key" '%s' "$value"; else profile_issues+=("$name:$line_no invalid bound"); fi ;;
                SERVICE)
                    if [[ $value =~ ^[A-Za-z0-9_.@:-]+\.service$ ]]; then PROFILE_SERVICES+=("$value"); else profile_issues+=("$name:$line_no invalid service"); fi ;;
                SERVICE_USER)
                    if [[ $value =~ ^[a-zA-Z_][a-zA-Z0-9_-]*$ ]]; then PROFILE_USERS+=("$value"); else profile_issues+=("$name:$line_no invalid user"); fi ;;
                WEB_ROOT|SCAN_ROOT|LOG_ROOT|REQUIRED_LOG|OPTIONAL_LOG)
                    if ! valid_scope_path "$value"; then profile_issues+=("$name:$line_no invalid path"); continue; fi
                    case $key in
                        WEB_ROOT) WEB_ROOTS+=("$value"); FILE_SCAN_ROOTS+=("$value") ;;
                        SCAN_ROOT) FILE_SCAN_ROOTS+=("$value") ;;
                        LOG_ROOT) SERVICE_LOG_ROOTS+=("$value") ;;
                        REQUIRED_LOG) REQUIRED_LOGS+=("$value") ;;
                        OPTIONAL_LOG) OPTIONAL_LOGS+=("$value") ;;
                    esac ;;
                MEMORY_DEFAULT)
                    if [[ $value == 0 || $value == 1 ]]; then
                        # A selected project role disables implicit memory even with default,web.
                        [[ $name == default ]] || memory=$value
                    else profile_issues+=("$name:$line_no invalid memory default"); fi ;;
                *) profile_issues+=("$name:$line_no unsupported key: $key") ;;
            esac
        done < "$file"
    done
    # Metadata must include the normal service executable/configuration and home scopes.
    FILE_SCAN_ROOTS+=("${COPY_ROOTS[@]}" /home /root /etc/systemd /etc/cron.d /var/spool/cron)
    return 0
}

valid_scope_path() {
    [[ $1 == /* && $1 != / && $1 != *'//'* && $1 != */../* && $1 != */.. &&
       $1 != */./* && $1 != */. && $1 != *$'\n'* && $1 != *$'\r'* && $1 != *$'\t'* ]]
}

# Separate In-depth workload limits without changing Initial's deadline/bounds.
configure_file_mode() {
    FILE_DETAIL_SECONDS=$FILE_SCAN_SECONDS
    if [[ $mode == in-depth ]]; then
        FILE_MAX_COUNT=$FILE_INDEPTH_MAX_COUNT
        FILE_DETAIL_SECONDS=$FILE_INDEPTH_DETAIL_SECONDS
    fi
}

validate_config() {
    local key value path
    for key in MEMORY_TIMEOUT_SECONDS MEMORY_HASH_TIMEOUT_SECONDS RAW_LOG_TIMEOUT_SECONDS \
        FILE_MAX_BYTES FILE_TOTAL_BYTES FILE_MAX_DEPTH FILE_SCAN_SECONDS \
        FILE_INDEPTH_DETAIL_SECONDS \
        LOG_MAX_BYTES LOG_TOTAL_BYTES LOG_MAX_COUNT LOG_MAX_DEPTH EVIDENCE_MIN_KIB; do
        value=${!key}
        [[ $value =~ ^[1-9][0-9]{0,11}$ ]] && (( value <= 1099511627776 )) || {
            printf 'Invalid positive bound: %s\n' "$key" >&2; return 1;
        }
    done
    [[ $FILE_MAX_COUNT =~ ^[1-9][0-9]{0,6}$ || ( ${mode:-initial} == in-depth && $FILE_MAX_COUNT == 0 ) ]] || return 1
    [[ $FILE_INDEPTH_MAX_COUNT =~ ^(0|[1-9][0-9]{0,6})$ ]] || return 1
    (( FILE_MAX_DEPTH <= 128 && LOG_MAX_DEPTH <= 128 && FILE_MAX_COUNT <= 1000000 && FILE_INDEPTH_MAX_COUNT <= 1000000 && LOG_MAX_COUNT <= 1000000 )) || return 1
    for path in "${COPY_ROOTS[@]}"; do
        valid_scope_path "$path" || return 1
        case $path in
            /dev/shm|/dev/shm/*) ;;
            /proc|/proc/*|/sys|/sys/*|/dev|/dev/*) return 1 ;;
        esac
    done
    [[ $BASELINE_FILE =~ ^[A-Za-z0-9][A-Za-z0-9_.-]*$ && $WEB_PATTERN_FILE =~ ^[A-Za-z0-9][A-Za-z0-9_.-]*$ ]]
}

save_effective_config() {
    FILE_DETAIL_SECONDS=${FILE_DETAIL_SECONDS:-$FILE_SCAN_SECONDS}
    # Generated only from trusted kit settings and validated CLI/profile data.
    # declare -p quotes values; no eval and no victim file is sourced.
    local key
    for key in OS_RELEASE_FILE WEB_USER WEB_ROOTS WEB_LOG_DIRS WEB_LOG_NAME_PATTERNS \
        FILE_SCAN_ROOTS EXCLUDED_PATHS COPY_ROOTS BASELINE_FILE WEB_PATTERN_FILE \
        SYSTEM_LOG_ROOT RUNTIME_JOURNAL_ROOT SERVICE_LOG_ROOTS REQUIRED_LOGS OPTIONAL_LOGS \
        PROFILE_SERVICES PROFILE_USERS MEMORY_TIMEOUT_SECONDS MEMORY_HASH_TIMEOUT_SECONDS \
        RAW_LOG_TIMEOUT_SECONDS FILE_MAX_BYTES FILE_TOTAL_BYTES FILE_MAX_COUNT FILE_MAX_DEPTH \
        FILE_SCAN_SECONDS FILE_INDEPTH_MAX_COUNT FILE_INDEPTH_DETAIL_SECONDS FILE_DETAIL_SECONDS LOG_MAX_BYTES LOG_TOTAL_BYTES LOG_MAX_COUNT LOG_MAX_DEPTH EVIDENCE_MIN_KIB; do
        declare -p "$key" || return 1
    done > "$work_dir/applied-config.sh"
}

collect_profile_status() {
    local service user
    for service in "${PROFILE_SERVICES[@]}"; do
        probe "03_system/profile_${service}.txt" 8 systemctl show --no-pager "$service" \
            -p Id -p LoadState -p ActiveState -p FragmentPath -p User -p Group -p ExecStart
        if [[ -f $work_dir/03_system/profile_${service}.txt ]] &&
            grep -q '^LoadState=not-found' "$work_dir/03_system/profile_${service}.txt"; then
            record profiles partial 5 "Configured service absent: $service"
            failures=$(( failures + 1 ))
        fi
    done
    for user in "${PROFILE_USERS[@]}"; do
        probe "03_system/profile_user_${user}.txt" 5 getent passwd "$user"
    done
}
