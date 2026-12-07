die() {
    printf '%s\n' "$*" >&2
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

binary_declared_unsupported() {
    "$busybox" awk -F '\t' -v arch="$arch" -v tool="$1" '
        $1 == arch && $2 == tool && $3 == "unsupported" {ok=1}
        END {exit !ok}
    ' "$tool_dir/bin/manifest.tsv"
}
now() {
    if [[ ${busybox:-} && -x $busybox ]]; then
        "$busybox" date -u +%FT%TZ
    else
        date -u +%FT%TZ
    fi
}
free_kib() {
    "$busybox" df -Pk -- "$1" |
        "$busybox" awk 'NR==2 && $4 ~ /^[0-9]+$/ {print $4; found=1} END {exit !found}'
}

escape_line() {
    local value=$1
    value=${value//\\/\\\\}
    value=${value//$'\n'/\\n}
    value=${value//$'\r'/\\r}
    value=${value//$'\t'/\\t}
    printf '%s' "$value"
}

record() {
    printf '%s\t%s\t%s\t%s\t%s\n' "$(now)" "$1" "$2" "$3" "$(escape_line "$4")" >> "$results_log" ||
        die "Cannot update $results_log."
}

run_limited() {
    local seconds=$1 file_limit=$2 result
    shift 2
    (
        ulimit -f "$file_limit" || exit 1
        exec nice -n 19 ionice -c2 -n7 timeout -k 2s "${seconds}s" "$@"
    ) &
    active_pid=$!
    wait "$active_pid"
    result=$?
    active_pid=''
    return "$result"
}

interrupted() {
    if [[ $active_pid ]]; then
        kill -TERM "$active_pid" 2>/dev/null || :
        wait "$active_pid" 2>/dev/null || :
    fi
    printf '%s\n' INTERRUPTED > "$run_dir/status.txt"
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
    local relative=$1 limit=$2 block_limit output errors rc staged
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
        command_line=(/bin/bash -o pipefail -c '
            source "$1/collector.conf"
            source "$1/modules/common.sh"
            source "$1/modules/artifacts.sh"
            tool_dir=$1
            busybox=$2
            usb_root=$3
            tools_log=$4
            evidence_item=$5
            shift 5
            "$@"
        ' _ "$tool_dir" "$busybox" "$usb_root" "$tools_log" "$relative")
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

    available=$(free_kib "$work_dir") || die 'Cannot read remaining local disk capacity.'
    staged=$("$busybox" du -sk "$work_dir") || die 'Cannot estimate staging size.'
    staged=${staged%%[[:space:]]*}
    block_limit=$(( (available - staged - 65536) / 2 ))
    if (( block_limit <= 0 || block_limit < ${expected_output_kib:-0} )); then
        record "$relative" no_space 1 "local disk reserve would be exceeded (limit=${block_limit} KiB, expected=${expected_output_kib:-0} KiB). Skipped: $*"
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
    case $rc in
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
            record "$relative" failed "$rc" 'Command failed. Output may be incomplete. See .stderr.'
            failures=$(( failures + 1 )) ;;
    esac
}

package_case() {
    local archive="$run_dir/$base.tar.gz" budget=1800 space limit tool evidence_item=packaging
    space=$(free_kib "$run_dir") || return 1
    limit=$(( space - 16384 ))
    (( limit > 0 )) || return 1
    if (( deadline > 0 )); then
        budget=$(( deadline - SECONDS - 2 ))
        (( budget > 0 )) || return 1
    fi
    for tool in find sort xargs sha256sum tar gzip tee; do
        tool_origin USB "$tool" "$busybox: packaging"
    done
    run_limited "$budget" "$limit" /bin/bash -o pipefail -c '
        cd -- "$1" || exit 1
        "$3" find . -type f ! -path ./SHA256SUMS -print0 |
            "$3" sort -z | "$3" xargs -0 -r "$3" sha256sum > SHA256SUMS || exit 1
        "$3" tar -cf - . | "$3" gzip -1 | "$3" tee "$2" | "$3" sha256sum
    ' _ "$work_dir" "$archive.partial" "$busybox" \
        > "$archive.digest.partial" 2> "$run_dir/packaging.stderr" || return 1
    read -r archive_digest _ < "$archive.digest.partial" || return 1
    [[ $archive_digest =~ ^[a-f0-9]{64}$ && -s $archive.partial ]] || return 1
    printf '%s  %s\n' "$archive_digest" "${archive##*/}" > "$archive.sha256.partial" || return 1
    mv -- "$archive.partial" "$archive" && mv -- "$archive.sha256.partial" "$archive.sha256" || return 1
    rm -f -- "$archive.digest.partial" "$run_dir/packaging.stderr"
    rm -r -- "$work_dir" || printf 'Archive available. Staging cleanup failed: %s\n' "$work_dir" >&2
    return 0
}
