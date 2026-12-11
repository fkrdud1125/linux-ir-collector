#!/bin/bash
# Synthetic acquisition only: real asynchronous run_limited, no physical memory reads.
# shellcheck disable=SC2034
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd -P)
tmp=$(mktemp -d "$root/tests/.tmp.memory.XXXXXXXX")
trap 'rm -rf -- "$tmp"' EXIT
mkdir "$tmp/bin"
cat > "$tmp/bin/ionice" <<'SH'
#!/bin/bash
shift 2
exec "$@"
SH
cat > "$tmp/bin/timeout" <<'SH'
#!/bin/bash
# Portability adapter: command completes or is killed by the real output guard.
shift 3
exec "$@"
SH
cat > "$tmp/bin/box" <<'SH'
#!/bin/bash
applet=$1; shift
case $applet in
 sha256sum)
    if [[ ${IR_FIXTURE_DIGEST:-} == empty ]]; then
        printf 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855  -\n'
    else
        printf '%s\n' "$*" >> "$IR_FIXTURE_HASH_ARGS"
        exec shasum -a 256 "$@"
    fi ;;
 stat) wc -c < "${@: -1}" | tr -d '[:space:]' ;;
 od) exec od "$@" ;;
 date) exec date "$@" ;;
 *) exit 1 ;;
esac
SH
cat > "$tmp/bin/avml" <<'PY'
#!/usr/bin/env python3
import os, struct, sys, time
if sys.argv[1:] == ['--version']:
    print('synthetic AVML fixture'); sys.exit(0)
assert sys.argv[1] == 'acquire' and len(sys.argv) == 3
outcome = os.environ['IR_FIXTURE_OUTCOME']
with open(os.environ['IR_FIXTURE_CALLS'], 'a') as log: log.write('acquire\n')
size = 2 * 1024 * 1024
with open(sys.argv[2], 'wb') as out:
    if outcome == 'empty': sys.exit(0)
    if outcome == 'invalid': out.write(b'Invalid memory contents' * 4); sys.exit(0)
    out.write(struct.pack('<IIQQQ', 0x4c694d45, 1, 0x4000, 0x4000 + size - 1, 0))
    if outcome == 'lowspace':
        open(os.environ['IR_FIXTURE_LOWSPACE'], 'w').close()
        out.flush()
        time.sleep(5)
    out.write(b'X' * (size - 1 if outcome == 'truncated' else size))
sys.exit(1 if outcome == 'failure' else 0)
PY
chmod +x "$tmp/bin/"*
(
    source "$root/collect-ir.sh"
    # Optional historical-source override reproduces regressions without editing core.
    # shellcheck disable=SC1090
    [[ ! ${IR_TEST_VOLATILE:-} ]] || source "$IR_TEST_VOLATILE"
    set +e
    export PATH="$tmp/bin:$PATH"
    arch=x86_64 avml_status=available memory_limit=${IR_TEST_OLD_LIMIT:-32}
    EVIDENCE_MIN_KIB=64 MEMORY_TIMEOUT_SECONDS=10 MEMORY_HASH_TIMEOUT_SECONDS=10
    busybox="$tmp/bin/box" avml="$tmp/bin/avml"
    inspect_memory_security() { secure_boot_state=disabled; lockdown_state='[none]'; }
    check_output() { :; }
    free_kib() {
        case $IR_FIXTURE_OUTCOME in
            no_space) printf '64\n' ;;
            free_error) return 1 ;;
            lowspace) if [[ -e $IR_FIXTURE_LOWSPACE ]]; then printf '1\n'; else printf '16384\n'; fi ;;
            *) printf '16384\n' ;;
        esac
    }
    for outcome in success failure empty invalid truncated no_space free_error lowspace empty_hash; do
        run_dir="$tmp/$outcome" base=fixture failures=0 memory_digest=''
        work_dir="$run_dir/work" output_dir=$run_dir
        mkdir -p "$work_dir" || exit 1
        results_log="$work_dir/results.tsv" tools_log="$work_dir/tools.tsv"
        export IR_FIXTURE_OUTCOME=$outcome IR_FIXTURE_CALLS="$run_dir/calls"
        export IR_FIXTURE_LOWSPACE="$run_dir/lowspace" IR_FIXTURE_HASH_ARGS="$run_dir/hash-args"
        export IR_FIXTURE_DIGEST=''
        [[ $outcome != empty_hash ]] || IR_FIXTURE_DIGEST=empty
        collect_memory > "$run_dir/stdout" 2> "$run_dir/stderr" || exit 1
        if [[ $outcome == success ]]; then
            [[ $failures == 0 && $memory_digest =~ ^[0-9a-f]{64}$ ]] || { cat "$results_log" "$work_dir/02_memory/avml.stderr" >&2; exit 1; }
            [[ $(wc -c < "$run_dir/fixture.lime") -gt 2097152 ]] || exit 1
            (cd "$run_dir" && shasum -a 256 -c fixture.lime.sha256) || exit 1
            grep -qx -- "-- $run_dir/fixture.lime.partial" "$IR_FIXTURE_HASH_ARGS" || exit 1
        else
            [[ $failures == 1 && -z $memory_digest && ! -e $run_dir/fixture.lime &&
               ! -e $run_dir/fixture.lime.sha256 ]] || exit 1
            if [[ $outcome == no_space || $outcome == free_error ]]; then
                [[ ! -e $IR_FIXTURE_CALLS ]] || exit 1
                grep -q $'02_memory\tno_space\t1\t' "$results_log" || exit 1
            else
                [[ -f $run_dir/fixture.lime.partial ]] || exit 1
                grep -q $'02_memory\tfailed\t' "$results_log" || exit 1
            fi
        fi
        if [[ $outcome == lowspace ]]; then
            grep -q 'below memory reserve' "$work_dir/02_memory/avml.stderr" || exit 1
        fi
        printf 'PASS: asynchronous synthetic memory %s\n' "$outcome"
    done
) || exit 1

# Independently verify memory sidecars at the launcher boundary.
(
    source "$root/run.sh"
    set -e
    sha256sum() { shasum -a 256 "$@"; }
    result="$tmp/verify"; mkdir "$result"
    expect_verify() {
        local expected=$1 actual=0
        verify_memory "$result" || actual=$?
        [[ $actual == "$expected" ]] || { printf 'Memory verification expected %s, got %s\n' "$expected" "$actual" >&2; return 1; }
    }
    expect_verify 3
    printf 'synthetic nonempty bytes\n' > "$result/fixture.lime"
    (cd "$result" && sha256sum fixture.lime > fixture.lime.sha256)
    expect_verify 0
    printf 'extra line\n' >> "$result/fixture.lime.sha256"
    expect_verify 1
    (cd "$result" && sha256sum fixture.lime > fixture.lime.sha256)
    printf 'tampered\n' >> "$result/fixture.lime"
    expect_verify 1
    printf 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855  fixture.lime\n' > "$result/fixture.lime.sha256"
    expect_verify 1
    (cd "$result" && sha256sum fixture.lime > fixture.lime.sha256)
    cp "$result/fixture.lime" "$result/second.lime"
    expect_verify 1
    rm "$result/second.lime"
    mv "$result/fixture.lime" "$result/original"
    ln -s original "$result/fixture.lime"
    expect_verify 1
    rm "$result/fixture.lime"
    mv "$result/original" "$result/fixture.lime"
    mv "$result/fixture.lime.sha256" "$result/hash-original"
    ln -s hash-original "$result/fixture.lime.sha256"
    expect_verify 1
    printf 'PASS: launcher memory hashes, strict sidecars, tampering, empty digest, multiple images and symlinks\n'
)

# Wrapper must not label archive verification as successful memory acquisition.
(
    source "$root/run.sh"
    set -e
    shopt -s nullglob
    sha256sum() { shasum -a 256 "$@"; }
    kit=$root role=api source_host=fixture operator=fixture asset=SKY-API01 action=incident
    out="$tmp/wrapper"; mkdir "$out"
    sudo() {
        local result="$out/${case_id}-I_fixture_20261211_initial_fixture"
        mkdir "$result"
        printf 'synthetic archive bytes\n' > "$result/fixture.tar.gz"
        (cd "$result" && sha256sum fixture.tar.gz > fixture.tar.gz.sha256)
        case $image in
            valid|mismatch)
                printf 'synthetic memory bytes\n' > "$result/fixture.lime"
                (cd "$result" && sha256sum fixture.lime > fixture.lime.sha256)
                [[ $image != mismatch ]] || printf 'changed\n' >> "$result/fixture.lime"
                ;;
        esac
        return "$collector_code"
    }
    index=0
    for specification in '0 valid 0 PASS' '2 valid 2 PASS' '2 missing 2 NOT_ACQUIRED' '0 missing 1 FAILED' '2 mismatch 1 FAILED' '0 mismatch 1 FAILED'; do
        read -r collector_code image expected marker <<< "$specification"
        index=$((index + 1)); case_id="WRAPPER-$index"; actual=0
        run_collector initial --memory > "$tmp/wrapper-$index.log" 2>&1 || actual=$?
        [[ $actual == "$expected" ]] || exit 1
        grep -qx "memory_verify=$marker" "$tmp/wrapper-$index.log"
    done
    case_id=WRAPPER-OPTOUT collector_code=0 image=missing
    run_collector initial --no-memdump > "$tmp/wrapper-optout.log"
    grep -qx 'memory_verify=NOT_REQUESTED' "$tmp/wrapper-optout.log"
    printf 'PASS: wrapper distinguishes PASS, NOT_ACQUIRED, FAILED and NOT_REQUESTED\n'
)
