# 운영과 인수인계

## 1. 사고 전 준비

도구 공유는 읽기 전용, 증거 공유는 담당자만 읽고 쓸 수 있도록 호스트에서 준비한다. 공격 재현 중에는 둘 다 분리하고, 획득 시에만 연결한다. 대상 서버에는 패키지를 설치하거나 서비스·보안·감사 정책을 변경하지 않는다. Bash 4.4+, GNU tar/find/stat/date/df/timeout, nice, ionice 및 기존 systemd/dpkg/ss 등의 가용성을 미리 확인한다. 동봉 BusyBox/AVML은 Linux ELF이므로 macOS에서 실행하지 않는다. `bin/manifest.tsv`의 버전·아키텍처·SHA-256, 소스/라이선스를 준비 호스트에서 확인한다.

공유 경로가 noexec이면 도구 실행을 중단한다. 실행 정책을 자동 변경하거나 내부 디스크로 도구를 복사하지 않는다. 승인된 실행 가능 도구 매체를 준비하거나 배포 담당자가 정한 별도 방식으로 배포한다. **출력 매체**의 noexec는 실행을 요구하지 않으므로 허용된다. FAT는 거부한다. HGFS/FUSE를 명시적으로 선택한 뒤 실제 작은 파일 생성/쓰기/읽기/이름변경/삭제와 GNU tar 실행/출력을 시험한다. 권한·소유권이 동일하게 보존되지 않으면 호스트에서 접근 통제한다. 이 작은 시험은 4GiB 시험을 대신하지 않는다.

EBS는 로컬 블록 장치라는 이유로 승인하지 않는다. 운영자가 AWS 콘솔의 별도 증거 볼륨 ID, 게스트 `lsblk -o NAME,SERIAL,UUID,FSTYPE,MOUNTPOINTS`, NVMe의 볼륨 serial, `findmnt -T /mnt/ir-evidence`를 대조한다. 루트/서비스 데이터 볼륨이 아닌 사전에 지정한 증거 볼륨인지 확인한 후 **그 파일시스템 UUID**를 `--volume-id`에 넣는다. 수집기가 AWS API로 볼륨을 생성/연결하거나 매핑을 검증하지는 않는다.

```bash
findmnt -T /mnt/hgfs/IR-Tools
findmnt -T /mnt/hgfs/IR-Linux-Evidence
lsblk -o NAME,SERIAL,UUID,FSTYPE,MOUNTPOINTS
sudo bash /mnt/hgfs/IR-Tools/linux-ir-collector/collect-ir.sh --help
```

## 2. 역할과 설정

`collector.conf`는 신뢰 키트의 Bash 설정으로 기존 형식을 유지한다. 피해 서버 파일을 이 설정에 source하지 않는다. `profiles/*.conf`는 `KEY=value` 데이터로만 읽으며 따옴표/변수/명령 치환을 해석하지 않는다. 정상 서비스명·계정·경로를 설정하며 공격 지표를 입력하지 않는다.

| 역할 | 기본 메모리 | 필수 원본 로그 | 선택 항목 |
|---|---|---|---|
| default | 켬 | 별도 지정 없음 | 공통 auth/syslog/kern/audit/패키지 로그, 저널 |
| web | 끔 | Nginx 접근 JSON·오류, Spring app, audit | Apache 등 실제 사용 시 |
| db | 켬 | MySQL general/error, auth/audit | slow query/플러그인 감사(실제 활성화·경로 확인) |
| api | 켬 | API 요청 로그, auth/audit | 서비스 저널 등 확인된 추가 범위 |
| siem | 끔 | Wazuh alerts/archives JSON | 운영 로그·일별 회전본(지정 루트 전체에서 확보) |

Initial은 원본 로그·계정·지속성·파일·무결성을 의도적으로 제외하므로 위 필수 로그 판정은 In-depth에 적용된다. SkyLogis VMware에서는 `run.sh`가 실행당 한 번 라이브 메모리를 요청한다. API·FS 기본 실행은 메모리 포함 Initial 번들(시스템·네트워크·프로세스·현재 세션)과 원본 번들을 각각 생성하며 전체 상태를 `run_result`로 표시한다. `--memory`/`--no-memdump`가 역할 기본값보다 우선한다. 메모리 요청에 실패하면 PARTIAL로 남기고 다른 항목을 계속한다. `--mode memory --no-memdump`는 충돌 오류다.

`WEB_LOG_DIRS`/`WEB_LOG_NAME_PATTERNS`는 기존 웹 패턴 추출용이며, `SERVICE_LOG_ROOTS`/`REQUIRED_LOGS`/`OPTIONAL_LOGS`는 원본 확보 범위다. 원본은 `--days`로 자르지 않고 순환/압축본도 포함한다. 저널 원본은 `/var/log/journal`, `/run/log/journal`에서 존재하는 것을 확보하고, `journal_recent.txt` 등은 파생 조회다. 기록되지 않은 로그는 사고 후 수집기로 복원되지 않는다. general log/audit/앱 로그 정책은 사고 전에 별도 준비해야 한다.

운영 경로가 다르면 준비 호스트에서 데이터형 설정을 작성한다. 공개 저장소에 사설 설정·비밀번호·토큰·키를 커밋하지 않는다. `profiles/private/`는 Git 제외 대상이다.

```text
# profiles/private/site.conf — 준비 호스트에서 작성하는 데이터 예시
RESET_LOGS=1
LOG_ROOT=/srv/service-logs
REQUIRED_LOG=/srv/service-logs/application.log
OPTIONAL_LOG=/var/log/auth.log
LOG_MAX_BYTES=2147483648
LOG_TOTAL_BYTES=8589934592
```

`--site-config profiles/private/site.conf`로 선택한다. RESET_LOGS는 기존 역할의 필수·선택·서비스 로그 설정만 비우므로 현재 정상 운영 요구사항 전체를 다시 기술해야 한다. 공통 `/var/log`·저널 원본 범위는 유지한다. 허용 키는 SERVICE, SERVICE_USER, WEB_ROOT, SCAN_ROOT, LOG_ROOT, REQUIRED_LOG, OPTIONAL_LOG, MEMORY_DEFAULT, FILE_*/LOG_* 한도(구체 목록은 config.sh)이다. 누락/잘못된 프로파일 레코드는 사유를 기록하고 공통 수집을 계속한다. 알 수 없는 CLI 프로파일명, 불가능한 숫자 한도 등은 명확한 입력 오류로 중단한다. 실제 적용 설정과 선택된 설정 파일 해시는 결과에 보존한다.

## 3. 수집 범위와 한도

기존 시간→메모리(선택)→시스템→네트워크→프로세스→현재 세션 순서를 유지한다. In-depth는 계정·지속성·일반 후보 파일·원본 로그·무결성을 추가한다. sudo/history/승인 SSH키 등 민감한 자료는 증거 저장소에만 보존하고 콘솔에 인증정보를 출력하지 않는다. systemd 서비스/타이머·사용자 unit·cron·rc·ld.so.preload와 서비스 실행 계정/경로를 확보한다. 설정 파일을 실행하지 않는다.

| 한도 | 기본값 |
|---|---|
| 파일당 해시/승인 사본 | 32 MiB |
| 파일 해시 총량 / 사본 총량 | 각각 256 MiB |
| 후보 목록별/상세 메타데이터 최대 개수 | 각각 1,000개 |
| 파일 탐색 깊이/각 작업 시간 | 12 / 90초 |
| 원본 로그 파일당/전체/개수/깊이 | 1 GiB / 4 GiB / 20,000 / 16 |
| 원본 로그 작업 | 1,800초 |
| 사전 출력 여유 공간 하한 | 512 MiB(메모리는 RAM 총량을 추가 하한으로 확인) |

메모리 파일의 크기를 RAM 총량 또는 RAM+5%로 제한하지 않는다. LiME의 물리 주소 범위와 헤더 때문에 그보다 클 수 있다. AVML 파일 한도는 실제 출력 여유 공간에서 `EVIDENCE_MIN_KIB`(기본 512 MiB)를 뺀 값이고 획득 중에도 여유 공간을 감시한다. 부족하면 중단·부분 기록을 남기며, 사전 하한 통과만으로 전체 메모리 확보를 보장하지 않는다.

한도를 넘으면 원본 로그나 승인된 사본을 전부 확보했다고 표시하지 않는다. 메타데이터에는 파일 유형, 크기, 소유자, 그룹, 권한, inode, mtime·ctime·atime·birth(지원 시), UTC, 해시와 사유가 남는다. **ctime은 생성 시각이 아니다.** In-depth의 `FILE_INDEPTH_MAX_COUNT=0`은 개수 상한 없이 설정된 조사 범위를 처리하며, 시간·출력 용량·탐색 깊이 제한은 유지한다. 현장에 맞춰 양의 개수 상한을 설정할 수 있다.

선택적 원본 해시가 바이트나 시간 한도에 걸리면 메타데이터를 계속 수집하고 해당 행에 `hash_limit`과 사유를 기록한다. 메타데이터 획득 뒤 선택적 원본 해시 도중 파일이 바뀌면 해당 행은 `changed`와 빈 원본 해시를 남긴다. 메타데이터 조사 중단, 필수 로그 또는 명시적으로 승인된 사본의 누락은 `PARTIAL`로 처리한다. 압축과 최종 해시는 별도의 시간·용량 예산을 사용한다.

`--copy-root`가 없으면 일반 파일 내용 사본은 확보하지 않는다(원본 로그·기존 계정/지속성 아카이브는 해당 모듈 범위대로 확보). 승인 경로가 있으면 그 안의 최근 mtime/ctime 파일 또는 임시 위치의 실행 가능 파일에만 적용한다. 여러 번 지정할 수 있다. source→numeric 사본 매핑을 남긴다. 수집기·증거 출력·공유/네트워크 마운트·/proc·/sys를 일반 탐색에서 제외하고 -P/-xdev 및 깊이 제한을 적용한다. 별도 파일시스템은 명시한 조사/로그 루트로만 방문한다. 링크를 따라 원본 범위를 확장하지 않는다. 모든 사용자 파일/전체 디스크의 무제한 복사는 하지 않는다.

일반 후보가 0건이면 성공한 조회다. 선택 설정의 미존재, 선택 메모리 제외, 기준선 미제공은 실패가 아니다. 필수 로그 미존재/접근 불가, 필수 명령 실패·누락, 시간/개수/내용 수집 한도와 라이브 변경은 PARTIAL로 구분한다. 일반 후보/패턴 flags는 분석자의 후속 검토용이며 침해 판정이 아니다. 순간적인 프로세스/소켓 변화로 교차 비교 결과가 생길 수 있다.

## 4. 실행 예시

SKY-DB01·SKY-API01·SKY-FS01은 로그인 계정으로 같은 명령을 입력한다. sudo는 런처가 요청한다. DB는 In-depth+메모리, API·FS는 Initial+메모리 후 별도 원본 보존이며 FS의 Initial은 공통 `default` 프로파일을 사용한다.

```bash
bash /mnt/hgfs/IR-Tools/linux-ir-collector/run.sh
```

최종 시험은 아래처럼 명령 끝에 공백과 `test`를 붙인다. DB·API는 Initial에서 한 번 메모리를 요청하고 In-depth를 이어서 실행한다. FS는 기본 실행과 같다.

```bash
bash /mnt/hgfs/IR-Tools/linux-ir-collector/run.sh test
```

사건 ID만 프롬프트에 입력한다. 재수집은 `0001-2`처럼 이전과 구분되는 새 ID를 사용한다. 기존 실패/부분 결과와 `.partial`은 보존하고 획득 시각 차이를 증거대장에 기록한다. 재수집 때문에 재부팅하거나 서비스를 정지하지 않는다. 이후 수집으로 과거 휘발성 상태를 복원할 수는 없다.

아래는 준비 호스트에서 범위를 검토한 뒤 사용하는 직접 실행 예시다. `collect-ir.sh`가 있는 디렉터리에서 실행한다.

```bash
sudo bash ./collect-ir.sh --profile db --mode in-depth --days 7 \
  --output-dir /mnt/hgfs/IR-Linux-Evidence --media hgfs --case SKY-IR-002 --operator analyst01
sudo bash ./collect-ir.sh --profile api --mode in-depth --days 7 \
  --output-dir /mnt/hgfs/IR-Linux-Evidence --media hgfs --case SKY-IR-003 --operator analyst01
sudo bash ./collect-ir.sh --profile db,api --mode in-depth \
  --output-dir /mnt/ir-evidence --media usb --case SKY-IR-004 --operator analyst01
sudo bash ./collect-ir.sh --profile web --mode in-depth --no-memdump \
  --output-dir /mnt/ir-evidence --media ebs --volume-id REPLACE_WITH_VERIFIED_FILESYSTEM_UUID \
  --case SKY-IR-005 --operator analyst01
sudo bash ./collect-ir.sh --profile siem --mode in-depth --no-memdump \
  --output-dir /mnt/hgfs/IR-Linux-Evidence --media hgfs --case SKY-IR-006 --operator analyst01
sudo bash ./collect-ir.sh --mode memory --output-dir /mnt/ir-evidence --media usb \
  --case SKY-IR-007 --operator analyst01
```

case/operator/summary 생략 시 대화형 터미널에서만 묻는다. 비대화형에서 빈 값은 unknown이다. 사건 번호만 파일명에 반영하며 64자 이하 ASCII 식별자를 검증한다. 각 실행은 mktemp의 새 디렉터리를 사용해 같은 사건/호스트/시각도 덮어쓰지 않는다. 대상 시각을 외부 기준으로 자동 보정하지 않으며 chrony/systemd 정보 또는 차이 확인 불가를 기록한다.

정상 서버 기준선은 기존 `--create-baseline` 기능으로 명시한 출력 위치에 새로 만든다. 기존 기준선은 덮어쓰지 않는다. 사고 전 동일 아키텍처·OS/패키지 빌드의 신뢰 기준선을 검증해 키트의 `baseline-command-metadata.tsv`로 준비한다. 대상 피해 서버의 현재 상태로 만든 기준선을 정상 근거로 쓰지 않는다.

## 5. 결과와 최종화

```text
<출력>/
  preflight.<random>.log
  <case>_<host>_<UTC>_<mode>_<random>/
    status.txt                    # 최종 COMPLETE/PARTIAL/FAILED, 총시간/메모리시간
    <base>.tar.gz
    <base>.tar.gz.sha256
    <base>.lime[.sha256]           # 명시적/기본 메모리 요청 성공 시
    .work/                        # 호스트 검증 전까지 자동 삭제하지 않음
      case.txt  collection.txt  applied-config.sh  collector.sha256
      bin-manifest.tsv  results.tsv  tools.tsv  evidence.tsv
      SHA256SUMS  flags.tsv  flag_summary.txt
      01_time/ ... 10_integrity/
      08_files/file_evidence.tsv  copies/<번호>.bin
      09_logs/var_log.tar          # /var/log 외 추가 로그·저널도 포함
      09_logs/log_files.tsv        # 원본→var_log.tar#숫자 member, 사본 SHA
      09_logs/required_logs.tsv    # 필수/선택 경로별 실제 확보 결과
      09_logs/source_metadata.nul  # 상세 원본 metadata(확장 형식)
      09_logs/empty_log_candidates.nul
      09_logs/deleted_open_logs.tsv
```

NUL 파일은 경로의 탭/줄바꿈을 보존한다. TSV는 백슬래시, 탭, CR/LF를 이스케이프한다. 기존 파일 후보 .nul의 4필드+경로는 유지하며 로그 source_metadata.nul에는 타입·소유권·각 시각·birth·획득 UTC를 확장했다. `required_logs.tsv`는 압축 성공만 보고 COLLECTED로 판단하지 않는다. exact 파일 또는 디렉터리별 확보 개수/접근/미확보 이유를 남기며 per-file 해시는 `log_files.tsv`로 연결한다.

명령별 시작·종료 상태와 명령/출처/오류는 results/tools/.stderr에 남는다. 증거 대장은 CaseId/RunId/EvidenceId/Operator/HostName/HostRole/Profile/SourcePath/StoragePath/AcquisitionMethod/UTC/Size/SHA256/Status/ErrorReason의 15필드다. 계층 안의 원본→사본 상세 TSV도 함께 확인한다. 명령 산출물은 results.tsv 항목을 SourcePath로 가리킨다. 증거 식별자는 실행 내 고유한 EV/FILE/LOG ID이며 공통 인수인계 대장에 매핑한다.

수집 요약·대장·도구 기록을 닫은 뒤 SHA256SUMS를 작성하고 압축한다. 그 뒤 해시 대상 파일에는 쓰지 않는다. 최종 압축/해시 시간·실패/300초 초과는 아카이브 밖 status.txt가 최종 기준이다. collection.txt는 패키징 전 수집 상태이며 서로 혼동하지 않는다. status.txt와 preflight의 외부 사본은 아카이브 내부 SHA 범위가 아니므로 독립 호스트에서 추가 해시해 인수인계한다. 메모리도 별도 .sha256으로 검증한다. 런처는 실제 이미지의 SHA-256을 다시 계산해 `memory_verify=PASS`를 표시한다. `archive_verify=PASS`만으로 메모리를 검증했다고 판단하지 않는다. `NOT_ACQUIRED`는 요청했지만 미확보(부분 결과), `FAILED`는 이미지/sidecar 오류(실패), `NOT_REQUESTED`는 해당 번들에서 요청하지 않았다는 뜻이다. `test`의 후속 In-depth에서 NOT_REQUESTED가 나오는 경우 앞선 Initial의 PASS를 확인한다.

출력 마운트 ID와 디렉터리 inode/device를 점검하고 FD로 출력 위치를 고정한다. 연결 해제 시 내부 마운트 지점 아래로 대체 저장하지 않는다. 장기 작업 중 감시도 수행한다. 강제 중단·용량·압축·해시 실패 시 `.work/`와 실행 디렉터리의 `*.partial`을 삭제하지 않는다. I/O 자체가 커널에서 멈추거나 호스트가 꺼지면 상태 기록까지 보장할 수 없으며 재연결 후 보존 자료를 별도 점검한다.

## 6. 독립 호스트에서 확인

대상 서버 화면의 해시와 함께 실행ID·수집자·획득 UTC·매체 ID를 따로 기록한다. 읽기 전용 인수 후 **별도 분석 사본**으로 확인한다. 추출은 격리된 빈 디렉터리에서 한다.

```bash
# 신뢰 Linux 분석 호스트에서 실제 증거 공유를 연결한 뒤 Bash로 실행한다.
# 사건 ID만 입력하면 해당 ID의 번들 이름은 자동으로 선택한다.
(
  set -euo pipefail
  shopt -s nullglob
  ir_out=/mnt/hgfs/IR-Linux-Evidence
  read -r -p '검증할 사건 ID: ' ir_case
  [[ $ir_case =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$ ]] || exit 1
  ir_results=("$ir_out/$ir_case"-[IDM]_* "$ir_out/$ir_case"_*)
  ((${#ir_results[@]} > 0)) || { echo '해당 사건 결과 없음'; exit 1; }
  for ir_result in "${ir_results[@]}"; do
    [[ -d $ir_result && -f $ir_result/status.txt ]] || continue
    (
      cd -- "$ir_result"
      printf '\nresult_dir=%s\n' "$ir_result"
      cat status.txt
      if [[ -f SHA256SUMS ]]; then
        # API·FS originals 번들: 원본 압축본과 획득 기록의 대장
        sha256sum --strict -c SHA256SUMS
      else
        ir_archives=(*.tar.gz)
        ((${#ir_archives[@]} == 1)) || exit 1
        sha256sum --strict -c "${ir_archives[0]}.sha256"
        ir_verify=$(mktemp -d /tmp/ir-verify.XXXXXXXX)
        tar -xzf "${ir_archives[0]}" -C "$ir_verify"
        (cd -- "$ir_verify" && sha256sum --strict -c SHA256SUMS)
        printf 'analysis_copy=%s\n' "$ir_verify"
        ir_images=(*.lime)
        if ((${#ir_images[@]} == 1)); then
          sha256sum --strict -c "${ir_images[0]}.sha256"
        else
          echo '메모리 완성본 없음: 요청 여부·부분 파일·실패 사유 별도 확인'
        fi
      fi
    )
  done
)
```

위 명령은 신뢰하는 키트가 만든 결과를 분석 호스트의 새 임시 디렉터리에 풀며, 원본 결과에 쓰지 않는다. 런처의 `-I`/`-D`/이전 `-M`과 해당 사건의 원본 번들을 선택하므로 출력된 `result_dir`를 확인한다. 분석 사본의 저장 경로는 화면에 자동 표시된다. 원본 `status.txt`와 sidecar 자체도 별도 인수대장/보관소에서 해시해 보호한다.

macOS 준비 호스트에서는 `shasum -a 256 -c <파일>`을 사용할 수 있다. 공격자가 변경할 수 있었던 호스트의 자체 해시만으로 출처 신뢰나 라이브 파일의 시점 일관성을 입증하지 않는다. SourceSHA256과 CopySHA256을 구분하고 사본 해시는 확보 바이트의 식별값으로 사용한다. 후속 전체 디스크 이미지/스냅샷이 정합성과 누락 범위를 보완한다.

## 7. 별도 획득

EC2 EBS 스냅샷(생성뿐 아니라 completed 확인), VMware VMDK/메모리 스냅샷, ALB/VPC Flow/CloudTrail/DNS 로그의 실제 저장소 다운로드, pfSense/Suricata 로그, 중앙 Wazuh JSON/회전본·인덱스는 별도 절차다. WEB/DB/API에서 Wazuh 원격 접속 기능을 수행하지 않는다. SIEM 프로파일도 실행한 중앙 서버의 지정 로컬 파일만 확보한다. 별도 증거의 획득은 수집기가 확인하지 않으므로 완료라고 표시하지 않는다. SSM을 사용한 획득 행위는 방어자의 시스템 변경/CloudTrail 기록으로 별도 남긴다.
