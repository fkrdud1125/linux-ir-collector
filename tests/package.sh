#!/bin/bash
# Context variables are consumed by the sourced collector functions.
# shellcheck disable=SC2034
# Actual collector finalization functions, with benign macOS command adapters only.
# Python is a test-host dependency, never a collector runtime dependency.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd -P)
[[ ${BASH_VERSINFO[0]} -ge 4 ]] || { printf 'Run with Bash 4.4+ (BASH_BIN may select a prepared Bash).\n' >&2; exit 1; }
TEST_BASH=${BASH_BIN:-$BASH}
export TEST_BASH
scratch=$(mktemp -d "$root/tests/.tmp.package.XXXXXXXX")
trap 'rm -rf -- "$scratch"' EXIT
source "$root/modules/common.sh"
IR_TEST_HOST_TAR=$(command -v tar)
export IR_TEST_HOST_TAR
mkdir "$scratch/host-tools"
cat > "$scratch/host-tools/tar" <<'SH'
#!/bin/bash
if [[ ${IR_TEST_FAILURE:-} == tar ]]; then exit 1; fi
exec "$IR_TEST_HOST_TAR" "$@"
SH
chmod +x "$scratch/host-tools/tar"
export PATH="$scratch/host-tools:$PATH"
cat > "$scratch/box" <<'PY'
#!/usr/bin/env python3
import hashlib, os, subprocess, sys
op, *args = sys.argv[1:]
if op == 'tar':
    print('test guard: bundled BusyBox tar must not receive GNU options', file=sys.stderr)
    sys.exit(1)
failure = os.environ.get('IR_TEST_FAILURE', '')
if (failure == 'tar' and op == 'tar') or (failure == 'hash' and op == 'sha256sum'):
    print('injected test-only failure: '+op, file=sys.stderr)
    sys.exit(1)
if op == 'sha256sum':
    if args:
        for path in args:
            data = open(path, 'rb').read()
            name = path
            prefix = ''
            if '\n' in name or '\\' in name:
                name = name.replace('\\', '\\\\').replace('\n', '\\n')
                prefix = '\\'
            print(prefix+hashlib.sha256(data).hexdigest()+'  '+name)
    else:
        print(hashlib.sha256(sys.stdin.buffer.read()).hexdigest()+'  -')
elif op == 'stat':
    assert args[:2] == ['-c','%s'], args
    print(os.stat(args[-1]).st_size)
elif op == 'sort' and args == ['-z']:
    rows = sys.stdin.buffer.read().split(b'\0')
    sys.stdout.buffer.write(b'\0'.join(sorted(row for row in rows if row))+b'\0')
elif op == 'xargs':
    assert args[:2] == ['-0','-r'], args
    rows = [os.fsdecode(row) for row in sys.stdin.buffer.read().split(b'\0') if row]
    if rows:
        sys.exit(subprocess.run(args[2:]+rows).returncode)
elif op == 'timeout':
    if args[:2] == ['-k','2']:
        args = args[2:]
    sys.exit(subprocess.run(args[1:]).returncode)
else:
    assert op in ('find','tar','gzip','tee','awk','date'), op
    sys.exit(subprocess.run([op]+args).returncode)
PY
chmod +x "$scratch/box"
busybox="$scratch/box"
check_output() { return 0; }
free_kib() { printf '10000000\n'; }
run_limited() {
    shift 2
    if [[ $1 == /bin/bash ]]; then shift; "$TEST_BASH" "$@"; else "$@"; fi
}
new_case() {
    local name=$1
    run_dir="$scratch/$name"; work_dir="$run_dir/.work"; base=fixture
    mkdir -p "$work_dir/03_system" "$work_dir/08_files/copies" "$work_dir/09_logs"
    tools_log="$work_dir/tools.tsv"; results_log="$work_dir/results.tsv"
    printf 'utc\titem\tsource\ttool\tdetail\n' > "$tools_log"
    printf 'utc\titem\tstatus\texit_code\tdetail\n' > "$results_log"
    printf '2026-12-07T00:00:00Z\t03_system/host.txt\ttimeout\t124\tfixture time limit\n' >> "$results_log"
    printf 'collection=PARTIAL\n' > "$work_dir/collection.txt"
    printf 'benign fixture bytes\n' > "$work_dir/03_system/host.txt"
    # FUSE unlink bookkeeping is transport state, not an acquired output.
    printf 'transport bookkeeping\n' > "$work_dir/03_system/.fuse_hidden0000004d0000001b"
    printf 'ordinary hidden output\n' > "$work_dir/03_system/.keep"
    printf 'spaces and newlines\n' > "$work_dir/03_system/odd name"$'\n'".txt"
    printf 'copy bytes\n' > "$work_dir/08_files/copies/000001.bin"
    local hash size
    hash=$(python3 -c 'import hashlib,sys;print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$work_dir/08_files/copies/000001.bin")
    size=$(wc -c < "$work_dir/08_files/copies/000001.bin"); size=${size//[[:space:]]/}
    printf 'SourcePath\tType\tSizeBytes\tOwner\tGroup\tMode\tInode\tMtime_epoch\tCtime_epoch\tAtime_epoch\tBirthTime\tAcquisitionTime_UTC\tSourceSHA256\tCopySHA256\tStatus\tReason\tStoragePath\n' > "$work_dir/08_files/file_evidence.tsv"
    printf '/approved/source.txt\tregular file\t%s\tuser\tgroup\t600\t1\t1\t1\t1\t-\t2026-12-07T00:00:00Z\t%s\t%s\tcollected\trecent\t08_files/copies/000001.bin\n' "$size" "$hash" "$hash" >> "$work_dir/08_files/file_evidence.tsv"
    printf 'raw rotated log fixture\n' > "$work_dir/09_logs/member.bin"
    tar -cf "$work_dir/09_logs/var_log.tar" -C "$work_dir/09_logs" member.bin
    hash=$(python3 -c 'import hashlib,sys;print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$work_dir/09_logs/member.bin")
    size=$(wc -c < "$work_dir/09_logs/member.bin"); size=${size//[[:space:]]/}
    rm "$work_dir/09_logs/member.bin"
    printf 'SourcePath\tStoragePath\tAcquisitionTime_UTC\tSourceSizeBytes\tCapturedSizeBytes\tCopySHA256\tStatus\tReason\n' > "$work_dir/09_logs/log_files.tsv"
    printf '/logs/app.log.1\t09_logs/var_log.tar#member.bin\t2026-12-07T00:00:00Z\t%s\t%s\t%s\tcollected\tbounded live copy\n' "$size" "$size" "$hash" >> "$work_dir/09_logs/log_files.tsv"
    case_id=CASE-TEST; run_id=$name; operator=$'Fixture\tAnalyst\nNext\\Name'; hostname=fixture-host
    stamp=20261207T000000Z; profiles=db,api; deadline=0; archive_digest=''
}
new_case success
build_evidence_ledger
# A snapshot of stable inputs proves packaging does not mutate acquired files.
python3 - "$work_dir" "$scratch/before.json" <<'PY'
import hashlib,json,pathlib,sys
root=pathlib.Path(sys.argv[1]); out={}
for p in root.rglob('*'):
    if p.is_file() and p.name not in ('tools.tsv','SHA256SUMS'):
        out[str(p.relative_to(root))]=hashlib.sha256(p.read_bytes()).hexdigest()
pathlib.Path(sys.argv[2]).write_text(json.dumps(out))
PY
package_case
[[ -s $run_dir/fixture.tar.gz && -s $run_dir/fixture.tar.gz.sha256 && -d $work_dir ]]
printf 'result=COMPLETE\n' > "$run_dir/status.txt"
python3 - "$work_dir" "$run_dir" "$scratch/before.json" <<'PY'
import csv,hashlib,io,json,pathlib,tarfile,sys
work,run=map(pathlib.Path,sys.argv[1:3])
def sha(data):return hashlib.sha256(data).hexdigest()
archive=run/'fixture.tar.gz'
expected=(run/'fixture.tar.gz.sha256').read_text().split()[0]
assert sha(archive.read_bytes())==expected, 'archive hash mismatch'
with tarfile.open(archive,'r:gz') as t:
    members={m.name.lstrip('./'):t.extractfile(m).read() for m in t.getmembers() if m.isfile()}
assert 'evidence.tsv' in members and 'SHA256SUMS' in members
assert '03_system/.keep' in members
assert not any(pathlib.PurePosixPath(name).name.startswith('.fuse_hidden') for name in members), 'FUSE bookkeeping included in archive'
assert b'.fuse_hidden' not in members['evidence.tsv'], 'FUSE bookkeeping included in ledger'
assert b'.fuse_hidden' not in members['SHA256SUMS'], 'FUSE bookkeeping included in checksum list'
# GNU-style checksum path escaping, including a fixture with an embedded newline.
for row in members['SHA256SUMS'].decode().splitlines():
    escaped=row.startswith('\\')
    if escaped:row=row[1:]
    digest,name=row[:64],row[66:]
    if escaped:
        out='';i=0
        while i<len(name):
            if name[i]=='\\':
                i+=1;out+= '\n' if name[i]=='n' else '\\'
            else:out+=name[i]
            i+=1
        name=out
    name=name.removeprefix('./')
    assert sha(members[name])==digest,(name,'archive member hash mismatch')
    assert sha((work/name).read_bytes())==digest,(name,'staging changed after freeze')
before=json.loads(pathlib.Path(sys.argv[3]).read_text())
assert all(sha((work/name).read_bytes())==digest for name,digest in before.items()),'acquired input mutated'
rows=list(csv.reader(io.StringIO(members['evidence.tsv'].decode()),delimiter='\t'))
assert len(rows)>3 and all(len(row)==15 for row in rows),'ledger field count'
assert all(row[3]=='Fixture\\tAnalyst\\nNext\\\\Name' for row in rows[1:]), 'operator TSV escape lost'
outputs=[row for row in rows[1:] if row[8]=='03_system/host.txt']
assert len(outputs)==1 and outputs[0][13]=='timeout' and outputs[0][14]=='fixture time limit'
assert outputs[0][10]=='2026-12-07T00:00:00Z'
files=[row for row in rows[1:] if row[9]=='bounded_live_copy']
logs=[row for row in rows[1:] if row[9]=='bounded_live_log_copy']
assert len(files)==1 and len(logs)==1
assert files[0][7]=='/approved/source.txt' and sha(members[files[0][8]])==files[0][12]
assert int(files[0][11])==len(members[files[0][8]])
log=logs[0]
container,member=log[8].split('#',1)
with tarfile.open(fileobj=io.BytesIO(members[container])) as t:
    captured=t.extractfile(member).read()
assert log[7]=='/logs/app.log.1' and sha(captured)==log[12] and int(log[11])==len(captured)
# Independently prove tampering is detectable while leaving original evidence untouched.
tampered=bytearray(archive.read_bytes());tampered[len(tampered)//2]^=1
assert sha(tampered)!=expected,'tamper undetected'
assert sha(archive.read_bytes())==expected
print('PASS: actual ledger and package pipelines; archive/member/staging hashes; source mappings; tamper detection')
PY
new_case tar_failure
export IR_TEST_FAILURE=tar
if package_case; then printf 'FAIL: tar failure reported success\n' >&2; exit 1; fi
[[ -d $work_dir && -s $work_dir/03_system/host.txt && ! -e $run_dir/fixture.tar.gz.sha256 ]]
[[ ! -e $run_dir/status.txt ]] || ! grep -q COMPLETE "$run_dir/status.txt"
unset IR_TEST_FAILURE
new_case hash_failure
export IR_TEST_FAILURE=hash
if build_evidence_ledger; then printf 'FAIL: ledger hash failure reported success\n' >&2; exit 1; fi
if package_case; then printf 'FAIL: package hash failure reported success\n' >&2; exit 1; fi
[[ -d $work_dir && -s $work_dir/03_system/host.txt && ! -e $run_dir/fixture.tar.gz.sha256 ]]
[[ ! -e $run_dir/status.txt ]] || ! grep -q COMPLETE "$run_dir/status.txt"
unset IR_TEST_FAILURE
printf 'PASS: injected archive/hash failures retain staging and never publish a success checksum\n'
