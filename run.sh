#!/bin/bash
# SkyLogis VMware entry point. Run as the logged-in operator, without sudo.
set -uo pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
unset CDPATH BASH_ENV ENV GZIP TAR_OPTIONS POSIXLY_CORRECT

usage() {
    cat <<'HELP'
bash /mnt/hgfs/IR-Tools/linux-ir-collector/run.sh [test|initial|in-depth]
  기본 실행: DB In-depth, API 원본 로그, FS Samba 파일·로그
  test: DB·API Initial과 In-depth, FS 파일·로그 보존 시험
  initial / in-depth: DB·API의 수집기 모드를 직접 선택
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

run_collector() {
    local mode=$1 run_id="$case_id-D" rc
    local -a results
    [[ $mode != initial ]] || run_id="$case_id-I"

    results=("$out/${run_id}_${source_host}_"*"_${mode}_"*)
    if (( ${#results[@]} != 0 )); then
        printf '이 VM에서 이미 사용한 실행 ID입니다: %s. 재수집 ID를 사용하세요.\n' "$run_id" >&2
        return 1
    fi
    sudo /bin/bash "$kit/collect-ir.sh" --profile "$role" --mode "$mode" --no-memdump --days 7 \
        --output-dir "$out" --media hgfs --case "$run_id" --operator "$operator" --summary "SkyLogis $action"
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
    return "$rc"
}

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

run_trial() {
    local initial_code=0 in_depth_code=0
    run_collector initial || initial_code=$?
    (( initial_code == 0 || initial_code == 2 )) || return "$initial_code"
    run_collector in-depth || in_depth_code=$?
    (( in_depth_code == 0 )) || return "$in_depth_code"
    return "$initial_code"
}

case "$role:$action" in
    fs:*|api:incident|api:test)
        source "$kit/modules/skylogis-originals.sh" || exit 1
        originals_code=0
        preserve_originals "$role" "$case_id" "$operator" "$out" || originals_code=$?
        if [[ $role == api && $action == test ]]; then
            trial_code=0
            run_trial || trial_code=$?
            (( trial_code == 0 || trial_code == 2 )) || exit "$trial_code"
            (( originals_code == 0 )) || exit "$originals_code"
            exit "$trial_code"
        fi
        exit "$originals_code"
        ;;
    db:test) run_trial ;;
    *:initial) run_collector initial ;;
    *) run_collector in-depth ;;
esac
