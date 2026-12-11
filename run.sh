#!/bin/bash
# SkyLogis VMware entry point. Run as the logged-in operator, without sudo.
set -uo pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
unset CDPATH BASH_ENV ENV GZIP TAR_OPTIONS POSIXLY_CORRECT

usage() {
    cat <<'HELP'
bash /mnt/hgfs/IR-Tools/linux-ir-collector/run.sh [test|initial|in-depth]
  기본 실행: DB In-depth, API·FS Initial 휘발성 정보와 각각 원본 로그·Samba 파일 보존
  test: DB·API Initial과 In-depth, FS 파일·로그 보존 시험
  initial / in-depth: DB·API의 수집기 모드를 직접 선택
  모든 실행은 라이브 메모리를 한 번 요청합니다.
HELP
}

fail() {
    printf '%s\n' "$*" >&2
    exit 1
}

verify_archive() (
    local result=$1 expected_file recorded file actual
    local -a archives
    cd -- "$result" || return 1
    archives=(*.tar.gz)
    (( ${#archives[@]} == 1 )) || return 1
    file=${archives[0]}
    expected_file="$file.sha256"
    [[ -s $file && -f $expected_file && ! -L $file && ! -L $expected_file ]] || return 1
    IFS= read -r recorded < "$expected_file" || return 1
    actual=$(sha256sum -- "$file") || return 1
    [[ $actual == "$recorded" ]]
)

verify_memory() (
    local result=$1 file digest name actual recorded
    local -a images
    shopt -s nullglob
    cd -- "$result" || return 1
    images=(*.lime)
    (( ${#images[@]} != 0 )) || return 3
    (( ${#images[@]} == 1 )) || return 1
    file=${images[0]}
    [[ -f $file && -s $file && ! -L $file && -f $file.sha256 && ! -L $file.sha256 ]] || return 1
    # The sidecar must describe this image, not an arbitrary path or empty input.
    IFS=' ' read -r digest name < "$file.sha256" || return 1
    [[ $digest =~ ^[0-9a-f]{64}$ && $name == "$file" ]] || return 1
    [[ $digest != e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 ]] || return 1
    actual=$(sha256sum -- "$file") || return 1
    recorded=$(cat -- "$file.sha256") || return 1
    [[ $actual == "$recorded" ]]
)

run_collector() {
    local mode=$1 memory_option=$2 profile=$role run_id rc memory_rc=0
    local -a results
    case $mode in
        initial) run_id="$case_id-I" ;;
        in-depth) run_id="$case_id-D" ;;
        memory) run_id="$case_id-M" ;;
    esac
    # FS uses the common volatile collector; original shares/logs stay separate.
    [[ $role != fs ]] || profile=default

    results=("$out/${run_id}_${source_host}_"*"_${mode}_"*)
    if (( ${#results[@]} != 0 )); then
        printf '이 VM에서 이미 사용한 실행 ID입니다: %s. 재수집 ID를 사용하세요.\n' "$run_id" >&2
        return 1
    fi
    sudo /bin/bash "$kit/collect-ir.sh" --profile "$profile" --mode "$mode" "$memory_option" --days 7 \
        --output-dir "$out" --media hgfs --case "$run_id" --operator "$operator" --summary "SkyLogis $asset $action"
    rc=$?
    printf 'collector_exit=%s\nrun_id=%s\nsource_host=%s\n' "$rc" "$run_id" "$source_host"

    results=("$out/${run_id}_${source_host}_"*"_${mode}_"*)
    if (( ${#results[@]} == 1 )); then
        printf 'result_dir=%s\n' "${results[0]}"
        if [[ -f ${results[0]}/status.txt ]]; then
            cat -- "${results[0]}/status.txt"
        fi
    fi
    if (( rc != 0 && rc != 2 )); then
        return "$rc"
    fi
    if (( ${#results[@]} != 1 )) || ! verify_archive "${results[0]}"; then
        printf 'archive_verify=FAILED\n' >&2
        return 1
    fi
    printf 'archive_verify=PASS\n'
    if [[ $memory_option == --memory ]]; then
        verify_memory "${results[0]}" || memory_rc=$?
        case $memory_rc in
            0) printf 'memory_verify=PASS\n' ;;
            3)
                if (( rc == 2 )); then
                    printf 'memory_verify=NOT_ACQUIRED\n'
                else
                    printf 'memory_verify=FAILED\n' >&2
                    return 1
                fi ;;
            *) printf 'memory_verify=FAILED\n' >&2; return 1 ;;
        esac
    else
        printf 'memory_verify=NOT_REQUESTED\n'
    fi
    return "$rc"
}

run_originals() {
    source "$kit/modules/skylogis-originals.sh" || return 1
    preserve_originals "$role" "$case_id" "$operator" "$out"
}

report_combined_result() {
    local status=0 code state
    for code in "$@"; do
        case $code in
            0) ;;
            2) status=2 ;;
            *) status=$code; break ;;
        esac
    done
    case $status in
        0) state=COMPLETE ;;
        2) state=PARTIAL ;;
        *) state=FAILED ;;
    esac
    printf 'run_result=%s\n' "$state"
    return "$status"
}

run_action() {
    local memory_code=0 originals_code=0 initial_code=0 in_depth_code=0
    case "$role:$action" in
        fs:*|api:incident)
            run_collector initial --memory || memory_code=$?
            run_originals || originals_code=$?
            printf 'memory_exit=%s\noriginals_exit=%s\n' "$memory_code" "$originals_code"
            report_combined_result "$memory_code" "$originals_code"
            ;;
        db:test|api:test)
            run_collector initial --memory || initial_code=$?
            if [[ $role == api ]]; then
                run_originals || originals_code=$?
            fi
            if (( initial_code == 0 || initial_code == 2 )); then
                run_collector in-depth --no-memdump || in_depth_code=$?
            fi
            report_combined_result "$initial_code" "$originals_code" "$in_depth_code"
            ;;
        *:initial) run_collector initial --memory ;;
        *) run_collector in-depth --memory ;;
    esac
}

if [[ ${BASH_SOURCE[0]} != "$0" ]]; then return 0; fi

action=${1:-incident}
if [[ $action == -h || $action == --help ]]; then
    usage
    exit 0
fi
case "$action" in
    incident|test|initial|in-depth) ;;
    *) usage >&2; exit 1 ;;
esac
(( $# <= 1 )) || fail '실행 모드는 한 개만 지정하세요.'
[[ $(uname -s) == Linux ]] || fail 'Linux VM 안에서 실행하세요.'
kit=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P) || exit 1
out=/mnt/hgfs/IR-Linux-Evidence
[[ -d $out && -w $out && ! -L $out ]] || fail '쓰기 가능한 VMware 공유 IR-Linux-Evidence를 연결하세요.'
case "$(findmnt -nro FSTYPE -T "$out")" in
    fuse.vmhgfs-fuse|vmhgfs-fuse|vmhgfs|hgfs) ;;
    *) fail 'IR-Linux-Evidence가 VMware 공유로 마운트되지 않았습니다.' ;;
esac

source_host=$(hostname) || fail '호스트명을 확인할 수 없습니다.'
host=${source_host%%.*}
case "$(printf '%s' "$host" | tr '[:upper:]' '[:lower:]')" in
    sky-db01|skydb01|skydb) role=db; asset=SKY-DB01 ;;
    sky-api01|skyapi01|skyapi) role=api; asset=SKY-API01 ;;
    sky-fs01|skyfs01|skyfs) role=fs; asset=SKY-FS01 ;;
    *) fail "대상 VM을 식별하지 못했습니다: $source_host (SKY-DB01, SKY-API01, SKY-FS01)" ;;
esac
source_host=${source_host//[^a-zA-Z0-9_.-]/_}
source_host=${source_host:0:63}
operator=${SUDO_USER:-}
if (( EUID != 0 )) || [[ -z $operator ]]; then
    operator=$(id -un) || fail '로그인 계정을 확인할 수 없습니다.'
fi
printf 'asset=%s\noperator=%s\n' "$asset" "$operator"

case "$role:$action" in
    fs:initial|fs:in-depth) fail 'FS에서는 기본 실행 또는 test를 사용하세요.' ;;
esac
if [[ $action == test ]]; then
    stamp=$(date -u +%Y%m%dT%H%M%SZ) || exit 1
    case_id="LAB-$asset-$stamp-$$"
else
    read -r -p '사건 ID (재수집이면 -R2 등 추가): ' case_id || exit 1
    [[ $case_id =~ ^[A-Za-z0-9][A-Za-z0-9-]{0,59}$ ]] || fail '사건 ID는 영문·숫자로 시작하는 영문·숫자·하이픈 1~60자입니다.'
fi
printf 'case_id=%s\n' "$case_id"
shopt -s nullglob
run_action
