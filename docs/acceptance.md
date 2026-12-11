# Ubuntu 실환경 인수 시험

최신 보완: 2026-12-11 KST. **수정본의 아래 실환경 인수 시험은 미실행이다.** 제공된 구버전 실제 결과의 결함 확인은 수정본 통과 증거와 구분한다. macOS의 Bash 문법·ShellCheck·fixture·명령 모의 검사는 Ubuntu, 커널, AVML, HGFS 또는 EBS 검증을 대신하지 않는다. 아래 명령은 운영자가 승인한 Ubuntu 24.04 시험 복제본에서 실행한다. 이 문서 작성 과정에서 실행하지 않았다.

실행 방법은 [README](../README.md), 매체 준비·경로 확인·인수인계는 [운영 절차](operations.md)를 함께 본다. 각 시험은 사용한 커밋, OS/커널, 아키텍처, VMware/공유 설정, 매체 종류·파일시스템·UUID, 명령, 시작·종료 UTC, 종료 코드, 결과 경로 및 해시를 남긴다. 결과 표의 상태는 실제 출력과 별도 호스트 검증을 확인한 뒤 운영자가 바꾼다.

## 1. 시험 환경과 보호 범위

- Ubuntu Server 24.04 `x86_64`와 `aarch64`에서 각각 수행한다. 호스트 Mac의 CPU 아키텍처 확인만으로 ARM Linux 통과로 기록하지 않는다.
- WEB, DB, API, SIEM 역할은 실제 정상 서비스가 존재하는 복제본에서 확인한다. DB·API 결합 시험은 해당 두 역할을 함께 설치한 시험 복제본에서만 한다. 문서상 별도 호스트를 임의로 병합하지 않는다.
- 시험 전 VMware 복제본·스냅샷 등 복구 지점을 확보한다. 보관 중인 증거와 분리한 전용 시험 매체를 사용한다. 운영 매체를 가득 채우거나 운영 중인 볼륨·공유 연결을 끊지 않는다.
- 도구 공유는 읽기 전용, 결과 공유는 쓰기 가능으로 준비한다. 결과 위치는 존재하는 실제 절대 경로이며 도구 폴더 바깥이어야 한다. 코드·프로파일·동봉 도구는 신뢰할 수 있는 준비 호스트에서 검토한다.
- 대상에 도구를 설치하거나 보안 정책을 해제하지 않는다. 실행 불가 시 승인된 실행 가능한 별도 도구 매체를 준비하고, 결과 경로는 계속 외부 매체로 지정한다.
- RAM은 DB·API·FS 런처 기본 수집 대상이다. 충분한 출력 용량과 시간을 확보하고, 시험 복제본의 AVML 전체 획득·실제 해시 대조를 수행한다.
- 모든 fixture는 정상 텍스트·임의 바이트·빈 파일·링크 등 무해한 자료만 사용한다. 실제 개인정보·암호·키·공격 코드로 시험하지 않는다.

## 2. 환경 확인과 첫 실행

다음은 SkyLogis VMware의 실제 공유 경로다. 출력 공유 자체를 호스트에서 준비하며 아래 명령으로 내부 경로를 자동 생성하지 않는다.

```bash
ir_kit=/mnt/hgfs/IR-Tools/linux-ir-collector
ir_out=/mnt/hgfs/IR-Linux-Evidence
cd "$ir_kit" || exit 1
uname -srm
cat /etc/os-release
id
findmnt -T "$ir_kit" -o ID,SOURCE,FSTYPE,OPTIONS,TARGET
findmnt -T "$ir_out" -o ID,SOURCE,FSTYPE,OPTIONS,TARGET
sudo test -r "$ir_kit/collect-ir.sh" && printf 'root: kit readable\n'
sudo test -w "$ir_out" && printf 'root: output writable\n'
df -k -- "$ir_out"
ir_arch=$(uname -m)
awk -F '\t' -v arch="$ir_arch" \
  '$1==arch && $3=="bundled" {printf "%s  bin/%s/%s\n",$6,$1,$2}' \
  bin/manifest.tsv | sha256sum -c -
```

마지막 검사는 동봉 파일과 manifest의 일치 여부이다. 공식 원본의 진위까지 증명하지 않는다. 준비 호스트에서 공급 출처·버전·아키텍처·라이선스를 따로 대조한다. 임의의 체크섬으로 manifest를 다시 써서 무결성 오류를 통과시키지 않는다.

```bash
sudo bash ./collect-ir.sh --profile web --mode initial --no-memdump \
  --output-dir "$ir_out" --media hgfs \
  --case ACCEPT-WEB --operator vm-tester --summary 'benign acceptance test'
ir_rc=$?
printf 'collector_exit=%s\n' "$ir_rc"
```

명령 직후 `ir_rc=$?`를 실행한다. `tee` 등의 파이프를 추가한다면 수집기 자체의 종료 코드를 별도로 보존한다. 화면에 표시된 실제 결과 디렉터리와 압축본 SHA-256을 독립 점검표에 기록한다.

| 코드·상태 | 의미와 합격 판정 |
| --- | --- |
| `0`, `COMPLETE` | 선택한 모드의 예정 수집·최종화가 완료됨. 공격이 없다는 뜻이 아니다. |
| `2`, `PARTIAL` | 누락·한도·시간 초과·필수 자료 부재 등 부분 수집. 원인과 확보 자료가 남아 있어야 한다. |
| `1`, `FAILED` 또는 실행 전 오류 | 사전 조건·출력·압축·해시 등 완료 불가. `.work`, `.partial`, 오류 출력 등 남은 자료를 보존한다. 실행 폴더 생성 전 실패는 콘솔에만 남을 수 있다. |
| 신호 `128+signal` | 중단. 이미 수집한 자료를 삭제하지 않아야 하며 완성 압축본으로 취급하지 않는다. |

명시적으로 `--no-memdump`로 생략한 메모리, 선택 로그 부재, 정상 조회 0건 때문에 실패해서는 안 된다. 요청한 메모리를 확보하지 못하면 PARTIAL이며, 메모리 해시 검증 실패는 런처 FAILED다. Initial에 로그·계정·지속성·파일·무결성 심화 항목이 없는 것은 의도한 범위이다. Initial 실행에 In-depth의 필수 로그 판정을 요구하지 않는다. 실제 서비스가 없거나 필수 수집 명령이 실패한 경우는 별도 PARTIAL 원인이다.

## 3. 정상 실행 조합

아래 명령의 `--media hgfs`는 실제 HGFS 출력일 때만 사용한다. USB는 `--media usb`, 승인한 별도 EBS는 `--media ebs --volume-id 실제파일시스템UUID`로 바꾼다. EBS의 UUID와 AWS Volume ID는 서로 다른 값이다.

```bash
sudo bash ./collect-ir.sh --profile web --mode in-depth --no-memdump --days 7 \
  --output-dir "$ir_out" --media hgfs --case ACCEPT-WEB-D --operator vm-tester --summary ''
sudo bash ./collect-ir.sh --profile db --mode in-depth --no-memdump --days 7 \
  --output-dir "$ir_out" --media hgfs --case ACCEPT-DB --operator vm-tester --summary ''
sudo bash ./collect-ir.sh --profile api --mode in-depth --no-memdump --days 7 \
  --output-dir "$ir_out" --media hgfs --case ACCEPT-API --operator vm-tester --summary ''
sudo bash ./collect-ir.sh --profile db,api --mode in-depth --no-memdump --days 7 \
  --output-dir "$ir_out" --media hgfs --case ACCEPT-COMBINED --operator vm-tester --summary ''
sudo bash ./collect-ir.sh --profile siem --mode in-depth --no-memdump --days 7 \
  --output-dir "$ir_out" --media hgfs --case ACCEPT-SIEM --operator vm-tester --summary ''
sudo bash ./collect-ir.sh --profile default --mode initial --no-memdump \
  --output-dir "$ir_out" --media hgfs --case ACCEPT-DEFAULT --operator vm-tester --summary ''
```

`default`는 기존 호환성 때문에 메모리 기본값이 켜져 있다. 일반 기본 역할 시험에서는 위와 같이 `--no-memdump`를 준다. 옵션을 생략하면 DB·API 및 결합 역할은 메모리 수집을 요청하고 WEB·SIEM은 생략해야 한다. `--memory`는 이 기본값을 덮어쓴다. `--mode memory`는 명시적인 메모리 시험이며 시간 정보와 메모리 이외의 일반 모듈은 제외한다.

| ID | 확인 방법 | 합격 기준 | 상태 |
| --- | --- | --- | --- |
| ENV-01 | 위 환경 확인을 두 아키텍처에서 각각 실행 | Ubuntu24.04, 실제 Linux 아키텍처, 해당 도구 검증·실행 확인 | 미실행 |
| RUN-01 | 역할별 Initial 실행 | 시간·시스템·네트워크·프로세스·현재 사용자 자료, 선택 역할 기록, 역할별 기본 메모리 동작 | 미실행 |
| RUN-02 | 정상 서비스가 있는 각 역할에서 In-depth 실행 | 공통 자료와 역할별 실제 로그·필수 판정·증거 대장·해시 확보 | 미실행 |
| RUN-03 | `db,api` 단일 실행 | 하나의 RunId에 두 역할 설정과 로그가 반영되며 두 번 실행하지 않음 | 미실행 |
| RUN-04 | `default --no-memdump`, 프로젝트 역할의 옵션 생략·명시 비교 | 메모리 기본값·명시 옵션이 문서와 일치 | 미실행 |
| RUN-05 | 동일 CaseId·모드로 연속 두 번 실행 | 서로 다른 실행 디렉터리·RunId, 첫 결과 바이트와 해시 불변 | 미실행 |
| RUN-06 | 호스트명이 예상과 다른 정상 복제본 | 호스트명만으로 중단하지 않고 실제 호스트·서비스 상태 기록 | 미실행 |
| RUN-07 | 메모리 없는 Initial의 시작·종료·최종 상태 비교 | `seconds_total <= 300`, 압축·개별 해시·압축본 해시 포함; 넘으면 PARTIAL | 미실행 |
| RUN-08 | 승인한 RAM 시험에서 `--memory` 또는 `--mode memory` | 실제 덤프·별도 SHA 확보 또는 구체적 실패 사유; `seconds_total`과 `excluded_memory_seconds` 모두 기록 | 미실행 |

메모리 포함 Initial의 300초 목표는 `seconds_total - excluded_memory_seconds`로 확인한다. 전체 실제 경과 시간도 반드시 남긴다. 시간 제한 때문에 생략된 항목을 단순 정상 완료로 기록하면 불합격이다. 메모리·대용량 파일 시험은 300초 목표와 별도로 평가한다.

## 4. VMware·USB·EBS 매체 시험

| ID | 순서와 방법 | 합격 기준 | 상태 |
| --- | --- | --- | --- |
| MEDIA-01 | 호스트에서 도구 공유 읽기 전용·결과 공유 쓰기 가능으로 설정 → VM root로 §2 실행 → 도구 공유의 실행 전후 목록·해시 비교 | 도구 폴더에 preflight·임시·결과 파일이 생기지 않음. 출력에 고유 preflight 로그와 실행 폴더 생성 | 미실행 |
| MEDIA-02 | HGFS의 실제 FSTYPE·마운트 옵션·root 접근과 BusyBox/GNU tar 실행 확인 | 작은 생성·쓰기·읽기·rename·삭제·tar 시험이 통과하거나 구체적 오류로 중단 | 미실행 |
| MEDIA-03 | 호스트에서 결과 폴더 권한·소유권 의미 확인 | HGFS가 0600/root 소유권을 재현하지 못하면 경고 기록, 저장 호스트에서 접근 통제 확인 | 미실행 |
| MEDIA-04 | 사전 준비한 noexec 도구 매체에서 실행 시도 | BusyBox 또는 매체 점검에서 명확히 실패. 자동 chmod·마운트 변경·로컬 도구 복사 없음 | 미실행 |
| MEDIA-05 | 실행 가능한 도구 매체 + noexec 출력 매체 조합 | 출력 자체에서 실행할 필요가 없어 정상 쓰기·압축·해시 가능 | 미실행 |
| MEDIA-06 | 별도 USB 매체에서 `--media usb` 실행 | root와 다른 파일시스템, lsblk USB transport 확인, 실제 출력 매체 여유 공간 사용 | 미실행 |
| MEDIA-07 | 승인한 별도 EBS의 AWS Volume ID·NVMe serial/연결 대상·마운트·UUID를 사전 대조 후 실행 | 예상 파일시스템 UUID 일치 및 root 파일시스템과 구분. 단순 로컬 블록 장치라는 이유만으로 승인하지 않음 | 미실행 |
| MEDIA-08 | 다른 UUID를 `--volume-id`로 지정; root와 같은 파일시스템 또는 bind mount를 외부 매체로 지정 | 명확히 거부, 내부 디스크로 자동 대체 저장 없음 | 미실행 |
| MEDIA-09 | 아래 4GiB 초과 fixture 시험 | 실제 큰 파일 쓰기·읽기·해시·호스트 인수 검증. 작은 preflight 통과만으로 대용량 통과 표시 금지 | 미실행 |
| MEDIA-10 | 격리한 복제본의 긴 수집 중 시험용 공유/장치를 운영자가 연결 해제 | 마운트 ID/identity 또는 쓰기 오류로 중단. 고정 FD를 통해 외부 매체에 쓰거나 실패하며, 해제된 마운트점 아래 내부 디스크에 대체 결과 없음 | 미실행 |
| MEDIA-11 | FAT 출력 또는 승인하지 않은 NFS/CIFS/SSHFS 출력 지정 | 사용 불가 사유로 중단 | 미실행 |

MEDIA-10은 수집 중 매체 손상이 가능한 **격리한 음성 시험**이다. 운영 매체를 강제 분리하는 명령을 실행하지 않는다. 복제본을 복구한 뒤 마운트가 없는 지점과 원래 출력 매체를 각각 검사해 대체 파일이 없는지 확인한다. 이미 열린 외부 디렉터리 FD 때문에 정상 unmount가 거부되는 것은 안전한 결과이며, 이 경우 연결 해제 분기는 미검증으로 남긴다.

### 4GiB 초과 무해 fixture

전용 시험 출력 매체에 충분한 여유 공간이 있는지 먼저 확인한다. 파일 생성 위치는 외부 증거 매체 내부이다. `fallocate`나 `truncate`의 sparse 파일만으로 실제 4GiB 쓰기 통과를 주장하지 않는다. 아래는 약 4.001GiB의 임의 바이트를 실제 기록하므로 시간과 공간이 필요하다.

```bash
ir_fixture=$(mktemp -d -- "$ir_out/acceptance-fixtures.XXXXXXXX") || exit 1
df -k -- "$ir_fixture"
# 운영자가 시험 전용 매체의 여유 공간을 확인한 후 실행한다.
dd if=/dev/urandom of="$ir_fixture/large-benign.bin" bs=1M count=4097 conv=fsync status=progress
stat -c 'logical_bytes=%s allocated_blocks=%b block_bytes=%B' -- "$ir_fixture/large-benign.bin"
du -B1 -- "$ir_fixture/large-benign.bin"
(cd "$ir_fixture" && sha256sum -- large-benign.bin > large-benign.bin.sha256 && sha256sum -c large-benign.bin.sha256)
```

신뢰 호스트에서도 같은 파일의 크기·할당·SHA-256을 대조한다. 임의 바이트 파일도 압축/중복 제거 매체에서 할당량이 다를 수 있으므로 매체 특성과 함께 기록한다. 위 큰 파일은 **출력 경로 안이므로 수집 탐색에서 제외되는 것이 정상**이다. 이 시험은 매체의 대용량 저장 능력을 확인하며, 수집기의 대용량 로그 수집 통과까지 의미하지 않는다. 시험 fixture는 보관 정책에 따라 별도로 정리하며 실제 사건 결과와 섞지 않는다.

대용량 로그의 실제 복사·내부 tar·최종 압축 시험이 필요하면, 준비 호스트에서 만든 별도 시험 키트와 전용 USB/EBS 시험 볼륨을 사용한다. 같은 외부 볼륨의 `fixtures/`와 `runs/`를 서로 형제로 두고 `runs/`만 출력으로 지정한다. `fixtures/`의 큰 일반 파일을 시험 키트의 `LOG_ROOT`/`REQUIRED_LOG`로 등록하고 `LOG_MAX_BYTES`, `LOG_TOTAL_BYTES`, 시간·출력 여유 공간을 승인 범위로 늘린 뒤 In-depth를 실행한다. 기본 1GiB 로그 파일 한도에서는 4GiB 파일이 `limit`/PARTIAL로 남는 것이 정상이다. HGFS는 원본 조사 대상에서 제외하므로 해당 긍정 복사 시험은 USB/EBS 원본에서 수행한다. 변경한 시험 키트의 해시를 기록하고 운영 키트 설정을 그대로 사용했다고 주장하지 않는다. 이 추가 시험 상태도 **미실행**이다.

## 5. 로그·파일·증거 범위 시험

서비스의 정상 로그 생성과 수집은 분리한다. 기존 승인된 설정으로 정상 요청·로그인·쿼리 등 무해한 활동을 수행해 로그가 기록되는지 먼저 확인한다. 수집기 시험 때문에 auditd, MySQL general/slow log, 애플리케이션 설정을 사고 이후에 변경하지 않는다. 비활성 로그의 과거 내용은 나중에 생성되지 않는다.

필요한 fixture와 수정한 시험용 키트는 준비 호스트에서 만든다. 피해 서비스 경로에 시험 파일을 직접 넣지 않는다. 출력과 도구 경로를 조사 대상으로 등록해 자기 수집을 유도하지 않는다. 실제 파일 사본 시험에서는 운영자가 승인한 무해한 소스 디렉터리를 다음과 같이 명시한다.

```bash
# 실제로 준비한 소스 디렉터리로 교체한다. /, /proc, /sys, 특수 장치는 사용하지 않는다.
ir_source=/srv/ir-acceptance-fixtures
sudo bash ./collect-ir.sh --profile default --mode in-depth --no-memdump \
  --copy-root "$ir_source" --output-dir "$ir_out" --media hgfs \
  --case ACCEPT-FILES --operator vm-tester --summary 'benign bounded copy fixtures'
```

| ID | 순서와 방법 | 합격 기준 | 상태 |
| --- | --- | --- | --- |
| EVID-01 | 기본 설정에서 최근 파일·실행 파일·숨김·SUID/SGID·홈·서비스 경로를 비교 | 일반 기준의 목록/NUL·상세 메타데이터 확보, 알려진 파일명/공격자 주소가 없어도 탐색 가능 | 미실행 |
| EVID-02 | 같은 fixture에서 `--copy-root` 없는 실행과 있는 실행 비교 | 기본은 파일 사본 미확보; 승인 루트 안에서 일반 조건에 맞는 일반 파일만 복사 | 미실행 |
| EVID-03 | 최근 정상 텍스트, 예전 파일, 실행 가능 임시 파일, 큰 파일, 개수 초과 fixture 준비 | 조건·파일당/전체 바이트·개수 한도가 작동하고 누락/한도 사유가 남음 | 미실행 |
| EVID-04 | 깊이 경계와 깊은 하위 디렉터리, 짧은 제한 시간 설정의 별도 시험 키트 | 깊이·시간으로 확인하지 못한 범위를 PARTIAL/timeout 등으로 표시; 무제한 계속 탐색하지 않음 | 미실행 |
| EVID-05 | 탭·개행·공백·긴 이름·비ASCII 경로, 내부/외부 심볼릭 링크, FIFO와 일반 파일 fixture | NUL은 실제 경로 보존, TSV는 이스케이프, 링크를 따라 범위 밖 복사하지 않음, FIFO/장치 읽기로 멈추지 않음 | 미실행 |
| EVID-06 | 별도 원본 마운트와 그 아래 추가 마운트의 fixture | `-xdev` 및 승인 루트 경계 준수; 별도 마운트는 명시 등록된 범위만 처리 | 미실행 |
| EVID-07 | 도구·전체 HGFS 공유·출력 경로 안에 무해 파일 준비 후 탐색 목록 확인 | 도구·출력·공유폴더 전체 재귀 탐색/자기 수집 없음 | 미실행 |
| EVID-08 | 복사 중 정상 fixture 파일을 별도 시험 프로세스가 변경 | 변경/부분 상태와 원본/사본 해시 구분; 라이브 동일성·시점 스냅샷 주장 없음 | 미실행 |
| EVID-09 | 계정·그룹·UID0·로그인 성공/실패·sudo·이력·시스템/사용자 cron·systemd/timer·사용자 unit·SSH 승인 키·rc·ld.so.preload·서비스 계정/실행 경로 확인 | 존재/부재/읽기 실패를 구분하고 승인된 인증 관련 자료는 접근 통제된 증거에 보존; 인증정보 추출/복호화나 불필요한 화면 출력 없음 | 미실행 |
| LOG-01 | 현재·오래된 순환·gzip 로그를 설정 루트에 준비, `--days 1`로 실행 | 원본 로그는 기간과 무관하게 수집; 기간 옵션은 최근 검색/추출에 적용 | 미실행 |
| LOG-02 | `/var/log` 밖 API 등 서비스 로그와 별도 마운트 로그를 명시 등록 | 실제 사본과 원본 경로 대응·메타데이터·해시 기록, 별도 마운트의 명시 범위 확보 | 미실행 |
| LOG-03 | 필요한 서비스 로그가 모두 있는 정상 복제본 | `required_logs.tsv` 각 원본의 존재·읽기·상태·개수·보관 위치·해시를 실제 내용과 대조 | 미실행 |
| LOG-04 | 별도 시험 키트에 존재하지 않는 무해 경로를 REQUIRED_LOG로 등록 | 해당 요구 미확보, 공통 수집 계속, 최종 PARTIAL; 압축 성공만으로 COMPLETE 금지 | 미실행 |
| LOG-05 | 선택 로그만 없는 복제본 | optional/absent로 구분, 그 부재만으로 실패 증가 없음 | 미실행 |
| LOG-06 | journal 원본 및 최근 텍스트, 정지 전 삭제됐지만 열려 있는 무해 시험 로그 비교 | 바이너리 원본 보존, 변환본은 별도, 삭제된 열린 파일의 경로/프로세스 정보 기록 | 미실행 |
| LOG-07 | SIEM 역할의 현재 alerts/archives와 일별 순환 로그 확인 | 실제 선택 범위의 중앙 로그만 로컬 수집; 다른 호스트에서 원격 중앙 수집 없음 | 미실행 |
| LOG-08 | 빈 로그·0건 조회·정상 서비스 로그와 객관적 단서 목록 비교 | 0건·빈 파일과 실패 구분, 단서만으로 악성 판정/대응하지 않음 | 미실행 |

메타데이터에서 ctime은 상태 변경 시각이며 생성 시각이 아니다. birth time 미지원은 미지원으로 남길 수 있다. 긴 경로가 파일시스템 자체 제한을 넘으면 fixture 생성 실패를 수집기 통과로 표시하지 않는다.

## 6. 예외·중단·최종화 시험

음성 시험은 별도 복제본·출력 볼륨·시험용 키트에서 하나씩 수행한다. 운영 키트·운영 계정·운영 파일 권한·보안 정책을 바꿔 오류를 유도하지 않는다. chmod 000만으로 root 읽기 거부 시험이 성립한다고 판단하지 않는다. 실제 커널/접근 통제 환경에서 해당 오류를 재현하지 못한 경우 모의 검사로만 기록한다.

| ID | 주입/확인 방법 | 합격 기준 | 상태 |
| --- | --- | --- | --- |
| ERR-01 | sudo 없이 실행 | root 필요 오류, 일반 수집 시작 안 함 | 미실행 |
| ERR-02 | 미지원 OS/아키텍처 복제본에서 실행 | 해당 조건 명확히 거부, 다른 아키텍처 바이너리 실행/자동 설치 없음 | 미실행 |
| ERR-03 | 잘못된 mode/profile/days/누락 옵션/상대 출력 경로 지정 | 검증 오류, 임의 경로 쓰기 없음 | 미실행 |
| ERR-04 | 존재하지 않거나 read-only인 출력, 출력 권한 거부 | 명확한 실패, 도구 폴더/내부 디스크 자동 대체 저장 없음 | 미실행 |
| ERR-05 | 제한된 전용 출력 볼륨의 시작 전 부족 공간; 실행 중 부족 공간 | 실제 출력 매체 기준 거부 또는 no_space/PARTIAL/FAILED, 기존 자료 보존 | 미실행 |
| ERR-06 | free-space 조회 실패를 재현하는 격리 환경 또는 시험 harness | unknown을 0/무제한으로 간주하지 않고 중단; 모의인지 실환경인지 구분 | 미실행 |
| ERR-07 | 시험 키트의 필수 BusyBox 삭제/내용 변경/실행 권한 제거 | manifest 불일치·실행 불가에서 사전 중단 | 미실행 |
| ERR-08 | 시험 키트의 AVML 누락 후 `--no-memdump` 실행 | 다른 모듈 정상 실행, AVML/RAM 용량에 의존하지 않음 | 미실행 |
| ERR-09 | 같은 키트에서 `--memory` 요청 | RAM 미확보 사유·PARTIAL, 안전한 공통 수집 계속 | 미실행 |
| ERR-10 | 필요한 호스트 명령 누락 또는 실제 권한 거부 환경 | missing/denied/failed 구분·stderr 기록, 다른 항목 계속 | 미실행 |
| ERR-11 | 준비 호스트의 별도 프로파일 파일에 잘못된 데이터·알 수 없는 키·누락 서비스 등록 | 설정 문제를 기록하고 공통 수집 계속; 설정 문자열을 Bash 코드로 실행하지 않음 | 미실행 |
| ERR-12 | 정상 키트의 제한 시간을 줄인 별도 시험 키트로 장시간 fixture 처리 | timeout/PARTIAL 및 이미 확보한 자료 보존; 시간 한도 후 COMPLETE 금지 | 미실행 |
| ERR-13 | 격리 시험의 장시간 항목 중 터미널 Ctrl+C 1회 | 자식 작업 종료·중단 상태, `.work`/`.partial` 자료 자동 삭제 없음 | 미실행 |
| ERR-14 | 전용 용량 제한 매체 또는 오류 주입 harness로 최종 tar/gzip 실패 | FAILED/종료1, 수집 자료 유지, 완성 압축본·성공 해시로 오인하지 않음 | 미실행 |
| ERR-15 | 별도 harness에서 최종 개별/압축본 SHA 계산 실패 | FAILED/종료1 또는 명확한 부분 기록, 성공 해시 위조/이전 해시 재사용 없음 | 미실행 |
| ERR-16 | 실행 전후 대상 시스템 설정·서비스 및 키트 해시 비교 | 수집기 자체의 서비스 재시작·보안/로깅 정책 변경·대상 도구 설치 없음 | 미실행 |

오류 주입 harness만 실행한 항목은 실제 디스크 오류·접근 거부·매체 해제 시험을 통과했다고 쓰지 않는다. 최종화 실패를 강제로 만들기 위해 운영 증거 파일이나 시스템 바이너리를 바꾸지 않는다.

## 7. 신뢰 호스트에서 무결성 인수

수집 화면에 나온 압축본 해시와 별도 해시 파일을 인수 기록에 복사하고, 출력 매체를 분리한 후 신뢰 호스트에서 검증한다. 원본을 그대로 보존하고 분석·변조 시험은 복사본에서 수행한다. [운영 절차 §6](operations.md#6-독립-호스트에서-확인)의 명령은 사건 ID를 입력받아 실제 번들·압축본 이름을 자동 선택하고 새 분석 디렉터리를 만든다. `archive_verify`와 별도로 메모리 이미지의 실제 SHA를 대조한다.

| ID | 확인 방법 | 합격 기준 | 상태 |
| --- | --- | --- | --- |
| HASH-01 | 원본 압축본 SHA를 수집 화면·독립 인수 기록·sidecar와 비교 | 세 값 일치, 신뢰 호스트 재계산 성공 | 미실행 |
| HASH-02 | 새 분석 디렉터리에 압축 해제 후 `SHA256SUMS` 검증 | 개별 수집 파일 검증 성공, 빠진 파일·뒤늦게 변경된 파일 없음 | 미실행 |
| HASH-03 | `evidence.tsv`, `file_evidence.tsv`, `log_files.tsv`, `required_logs.tsv` 대조 | Case/Run/Evidence ID, 원본·보관 위치·시각·크기·사본 해시·상태 연결 | 미실행 |
| HASH-04 | `var_log.tar`의 숫자 member를 별도 분석 디렉터리에 해제하고 `log_files.tsv`의 매핑·사본 해시와 대조 | 원본 경로를 이름 추정으로 연결하지 않고 TSV로 연결, 실제 member 바이트 해시 일치 | 미실행 |
| HASH-05 | 보존된 `.work`와 압축 해제본 비교, 종료 후 다시 해시 확인 | 최종 SHA 생성 후 해시 범위 파일 불변. 최종 `status.txt`는 압축본 밖 별도 실행 상태임을 확인 | 미실행 |
| HASH-06 | 사본의 파일 하나에 무해 문자열을 덧붙이고 개별 SHA 검사 | 변조 탐지 실패가 실제로 발생. 원본은 그대로 보존 | 미실행 |
| HASH-07 | 압축본 사본을 변경한 뒤 sidecar 검사 | 압축본 변조 탐지. 해시 목록 자체는 별도 인수 기록으로 보호 | 미실행 |
| HASH-08 | 승인해 생성한 메모리 이미지가 있는 경우 별도 sidecar 검사 | 메모리 SHA 일치; RAM 미수집 실행에 이미지가 없어도 정상 | 미실행 |

GNU `sha256sum`을 쓰는 신뢰 호스트 기준 명령이다. macOS 기본 `shasum`을 쓴다면 호환 옵션과 긴/개행 파일명 처리를 별도로 확인한다. 해시 목록과 증거를 같은 장소에서 함께 바꿀 수 있는 상태만으로 진위를 보증하지 않는다.

## 8. 최종 기록과 별도 획득

시험 기록에는 통과/실패/미실행과 근거 파일을 구분하고, 모의 검사에는 `macOS fixture/mock`를 명시한다. 실패가 수집기의 정상 방어 동작인 음성 시험은 예상 오류·종료 코드·자료 보존까지 확인해야 해당 시험에 합격으로 쓴다. 실제 전체 수집 상태가 COMPLETE였다고 바꾸지 않는다.

수집기 결과만으로 EBS 스냅샷, VMware 디스크/VMDK, ALB S3, VPC Flow Logs, CloudTrail, 중앙 DNS, 다른 호스트의 Wazuh 로그 확보가 끝났다고 표시하지 않는다. 각 별도 획득의 증거 ID·시각·원본 저장 위치·해시·인수자를 별도 대장에 남긴다. 실제 VM 시험을 마치기 전 배포 준비 상태는 **실환경 검증 대기**이다.


## DB·API In-depth 10,000건 초과 재시험 (미실행)

기존 시험 결과를 보관하고 DB와 API에서 새 사건 ID로 In-depth를 실행한다. 이전 시험과 동일한 7일 범위와 VMware 공유폴더를 사용하며, 현재 런처의 메모리 포함 기본값을 확인한다. `.work/applied-config.sh`에서 `FILE_MAX_COUNT=0`, `FILE_DETAIL_SECONDS=600`, `FILE_SCAN_SECONDS=90`을 확인한다.

`.work/08_files/recent_changed.nul`과 `.work/08_files/file_evidence.tsv`의 레코드 수가 이전 상한 10,000건을 넘어 유지되는지 확인한다. 최근 변경 범위가 달라 10,000건을 넘지 않으면 대량 무해 시험 파일을 준비한 별도 복제본에서 검증한다. 두 작업이 `.work/results.tsv`에서 완료됐는지, 선택적 해시 한도에 든 행도 메타데이터와 사유를 보존하는지 확인한다. 양의 개수 상한을 명시한 시험이나 실제 시간 초과는 `PARTIAL`이어야 한다. DB 현재 `audit.log`를 포함한 필수 로그와 최종 압축본 및 내부 `SHA256SUMS`의 검증을 완료한다.


## 5.2.7 메모리·휘발성 재시험 (수정본 실환경 미실행)

기존 결과를 보존하고 새 사건 ID로 각 VM에서 `bash /mnt/hgfs/IR-Tools/linux-ir-collector/run.sh`를 실행한다. 테스트 경로도 확인할 때는 `bash /mnt/hgfs/IR-Tools/linux-ir-collector/run.sh test`를 별도 새 ID로 실행한다. 재시험 때문에 사고 서버를 재부팅하지 않는다.

| ID | 확인 방법 | 합격 기준 | 상태 |
| --- | --- | --- | --- |
| MEM-01 | 기존에 종료153이 난 DB·FS와 정상 API에서 기본 런처 실행 | 완전한 LiME 범위 검사·비어 있지 않은 이미지 확보, RAM+5%를 넘는 정상 출력의 인위적 절단 없음 | 미실행 |
| MEM-02 | 신뢰 Linux 호스트에서 `.lime.sha256`을 실제 이미지와 재대조 | `memory_verify=PASS`, 실제 SHA 일치, 비어 있지 않은 파일에 빈 입력 SHA 없음. 압축본 PASS와 독립 확인 | 미실행 |
| MEM-03 | API·FS Initial 번들 내용 확인 | 시간·메모리·시스템·네트워크·프로세스·현재 세션 자료와 별도 원본 번들 확보; Initial `09_logs` 제외는 의도한 범위 | 미실행 |
| MEM-04 | 격리 복제본의 전용 제한 출력 볼륨으로 시작 전/획득 중 공간 부족 시험 | 실제 출력 기준 예비 공간 보호·부분 사유·남은 자료 보존. 운영 볼륨 고갈 금지 | 미실행 |
| MEM-05 | 시험 사본의 메모리 sidecar 불일치·누락 및 이미지 절단 | 정상 RAM 확보로 표시하지 않음. 요청 미확보와 실제 해시 검증 실패를 구분, `run_result`에 실패/부분 전파 | 미실행 |
| MEM-06 | DB·API `test` 실행 | Initial 메모리 검증 PASS, 후속 In-depth NOT_REQUESTED, 중복 메모리 요청 없음, 원본·전체 결과도 확인 | 미실행 |

API·FS에서는 Initial의 세션/프로세스/소켓이 실제 존재 시점과 대응하는지 내용까지 확인한다. LiME 구조·해시는 파일 형식/바이트 검증이며 커널이 모든 물리 메모리를 제공했는지 또는 이후 분석 도구가 해당 커널을 지원하는지까지 보증하지 않는다.

| ID | 확인 방법 | 합격 기준 | 상태 |
| --- | --- | --- | --- |
| HGFS-12 | DB의 기존 `Cannot estimate staging size` 발생 공유에서 새 사건 ID로 재수집; 별도 시험 fixture에서 `.fuse_hidden*`와 일반 숨김 파일을 함께 확인 | GNU du 제외 옵션 사전 점검 통과, HOST 출처 기록, FUSE 임시 이름만 크기 추정에서 제외. 일반 파일 크기 조회 오류는 계속 실패 처리하고 실제 자료 보존 | 미실행 |
