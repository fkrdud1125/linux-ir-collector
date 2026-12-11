#!/bin/bash
# Orchestration only. All collection and media boundaries are mocked; no host evidence read.
# shellcheck disable=SC2034
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd -P)
tmp=$(mktemp -d "$root/tests/.tmp.main.XXXXXXXX")
trap 'rm -rf -- "$tmp"' EXIT
for outcome in complete partial packaging_failure memory_failure memory_only_failure memory_opt_out; do
    mkdir "$tmp/$outcome"
    (
        source "$root/collect-ir.sh"
        set +e
        tool_dir=$root
        fake_box() {
            case $1 in
                hostname) printf 'fixture\n' ;;
                date) printf '20261207T000000Z\n' ;;
                sha256sum) shift; shasum -a 256 "$@" ;;
                awk) shift; awk "$@" ;;
                *) printf 'Refused unexpected mock applet: %s\n' "$1" >&2; return 1 ;;
            esac
        }
        date() { printf '2026-11-30 00:00:00 UTC\n'; }
        preflight() {
            output_dir="$tmp/$outcome"; output_display=$output_dir; fs_type=mock
            busybox=fake_box; arch=x86_64; avml_status=unavailable; memory_limit=0
            preflight_log="$output_dir/preflight.log"; printf 'mock only\n' > "$preflight_log"
        }
        check_output() { :; }
        close_output() { :; }
        probe() {
            mkdir -p "${work_dir}/${1%/*}"
            printf 'mock collection\n' > "$work_dir/$1"
            record "$1" ok 0 'mock only'
        }
        collect_time_details() { :; }
        collect_system() { record system ok 0 'mock only'; }
        collect_network() {
            if [[ $outcome == partial ]]; then record network failed 1 'injected'; failures=$((failures+1)); fi
        }
        collect_processes() { record process ok 0 'continued after network'; }
        run_limited() { printf 'utc\tcategory\titem\tsource\tdetail\n' > "$work_dir/flags.tsv"; }
        build_evidence_ledger() { :; }
        package_case() { [[ $outcome != packaging_failure ]] || return 1; archive_digest=fixture; return 0; }
        args=(--profile web --mode initial --case CASE-TEST --operator fixture --summary '' --output-dir "$tmp/$outcome" --media local)
        case $outcome in
            memory_failure) args+=(--profile db) ;;
            memory_only_failure) args+=(--mode memory) ;;
            memory_opt_out) args+=(--profile api --no-memdump) ;;
        esac
        collect "${args[@]}" > "$tmp/$outcome/stdout" 2> "$tmp/$outcome/stderr"
        printf '%s\n' "$?" > "$tmp/$outcome/exit"
    )
    case $outcome in complete|memory_opt_out) state=COMPLETE; code=0 ;; packaging_failure) state=FAILED; code=1 ;; *) state=PARTIAL; code=2 ;; esac
    [[ $(cat "$tmp/$outcome/exit") == "$code" ]]
    status_files=("$tmp/$outcome"/CASE-*/status.txt)
    grep -q "^result=$state$" "${status_files[0]}"
    if [[ $outcome != packaging_failure && $outcome != memory_only_failure ]]; then
        grep -q $'process\tok\t0\tcontinued after network' "${status_files[0]%/status.txt}/.work/results.tsv"
        grep -q '^seconds_total=' "${status_files[0]}"
    fi
    if [[ $outcome == memory_failure || $outcome == memory_only_failure ]]; then
        grep -q $'02_memory\tunavailable\t1\t' "${status_files[0]%/status.txt}/.work/results.tsv"
    fi
    printf 'PASS: mocked orchestration %s -> %s/%s\n' "$outcome" "$state" "$code"
done
for args in '--mode bad' '--profile bad' '--days 0' '--days 3651' '--output-dir' '--mode memory --no-memdump'; do
    # The fixture options above contain no spaces requiring quoting; no eval.
    read -r -a invalid <<< "$args"
    if "$BASH" "$root/collect-ir.sh" "${invalid[@]}" >/dev/null 2>&1; then
        printf 'FAIL: invalid CLI accepted: %s\n' "$args" >&2; exit 1
    fi
done
printf 'PASS: malformed CLI rejected before any collection\n'

# Exercise the launcher routing with mocked collection boundaries.
(
    source "$root/run.sh"
    trace="$tmp/launcher.trace"
    run_collector() {
        printf '%s %s\n' "$1" "$2" >> "$trace"
        case $2 in --memory) return "$ram_status" ;; *) return 0 ;; esac
    }
    run_originals() {
        printf 'originals\n' >> "$trace"
        return "$originals_status"
    }
    expect_route() {
        local expected_status=$1 expected_trace=$2 rc=0
        : > "$trace"
        run_action > "$tmp/launcher.stdout" || rc=$?
        [[ $rc == "$expected_status" && $(cat "$trace") == "$expected_trace" ]] || {
            printf 'Unexpected route: %s/%s, exit=%s, calls=\n' "$role" "$action" "$rc" >&2
            cat "$trace" >&2
            return 1
        }
    }
    originals_status=0 ram_status=0
    role=db action=incident
    expect_route 0 'in-depth --memory'
    role=api action=initial
    expect_route 0 'initial --memory'
    action=in-depth
    expect_route 0 'in-depth --memory'
    action='test'
    expect_route 0 $'initial --memory\noriginals\nin-depth --no-memdump'
    role=db
    expect_route 0 $'initial --memory\nin-depth --no-memdump'
    role=api action=incident ram_status=2
    expect_route 2 $'initial --memory\noriginals'
    grep -qx 'run_result=PARTIAL' "$tmp/launcher.stdout"
    role=fs
    expect_route 2 $'initial --memory\noriginals'
    action='test' ram_status=1
    expect_route 1 $'initial --memory\noriginals'
    grep -qx 'run_result=FAILED' "$tmp/launcher.stdout"
    role=api action='test'
    expect_route 1 $'initial --memory\noriginals'
    ram_status=2
    expect_route 2 $'initial --memory\noriginals\nin-depth --no-memdump'
    ram_status=0 originals_status=2
    expect_route 2 $'initial --memory\noriginals\nin-depth --no-memdump'
)
printf 'PASS: launcher memory routing and original evidence continuation\n'
