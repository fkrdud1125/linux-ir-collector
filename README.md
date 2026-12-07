# Ubuntu 서버 침해사고 초동대응 수집기

Ubuntu Server 24.04에서 관리자가 시스템 시간, 메모리, 시스템·네트워크·프로세스 정보와 추가 포렌식 아티팩트를 수집합니다. 대상 서버에 패키지를 설치하지 않습니다. 결과는 로컬 디스크에 저장합니다.

## 1. 로컬 실행

Ubuntu 24.04 x86_64 또는 ARM64의 로컬 디스크에 압축을 풀고, 폴더로 들어가 실행합니다.

```bash
cd linux-ir
sudo bash ./collect-ir.sh --case CASE-001
sudo bash ./collect-ir.sh --mode in-depth --case CASE-002
```

기본값은 Initial, 메모리 덤프 수행, 조사 기간 7일입니다. 메모리 덤프를 생략하려면 `--no-memdump`를 사용합니다. 덤프와 해시는 `results/`의 해당 실행 폴더에 별도 파일로 저장합니다. 사건 정보는 플래그 또는 대화형 입력으로 제공합니다. 나머지 옵션은 `bash ./collect-ir.sh --help`에서 확인할 수 있습니다.

결과는 실행 파일 옆의 `results/`에 저장합니다. 이 패키지는 USB 장치 확인과 exFAT 요구를 적용하지 않습니다. root 권한, Ubuntu 버전, 아키텍처, 실행 가능한 마운트 및 여유 공간은 점검합니다. 로컬 디스크에 수집 결과를 쓰는 방식이므로 시연이나 시험 장비에서 사용합니다.

Initial의 5분에는 압축과 압축본 해시가 포함되며, RAM 획득과 해당 해시 계산은 제외합니다. In-depth에서는 원본 로그와 압축본에 필요한 공간을 사전에 확인합니다. `collector.conf`에서 메모리와 원본 로그 수집 시간 제한을 조정할 수 있습니다.

## 2. 서버에 맞게 설정

- `collector.conf`의 `WEB_ROOTS`와 `WEB_LOG_DIRS`로 웹 루트와 로그 경로를 추가합니다. 기본값은 `/var/www`, `/var/log/apache2`, `/var/log/nginx`입니다.
- 파일 탐색에서 `/proc`, `/sys`, `/snap`, 수집기와 결과가 있는 폴더 전체와 식별한 네트워크 파일시스템을 제외합니다. `/proc`의 시스템·프로세스 수집 항목은 블록에서 필요한 파일만 직접 읽습니다. `/tmp`, `/var/tmp`, `/dev/shm`, `/dev`, `/run`은 별도로 탐색합니다. 추가 로컬 마운트와 제외 경로는 `FILE_SCAN_ROOTS`와 `EXCLUDED_PATHS`에 지정합니다.
- `web-patterns.txt`에서 웹 로그 공격 흔적 패턴(확장 정규식, 한 줄에 하나)을 관리합니다. 소문자로 쓰고 점은 `[.]`로 씁니다. 파일 이름은 `collector.conf`의 `WEB_PATTERN_FILE`로 바꿉니다. 검색할 로그 파일 이름은 `WEB_LOG_NAME_PATTERNS`(기본 `*access*`, `*error*`)에서 추가하며, 슬래시가 든 항목은 무시합니다. 패턴은 awk `-v`가 아니라 환경 변수로 전달하므로 백슬래시가 변하지 않습니다. 일치는 의심 단서일 뿐 판정이 아닙니다.
- 내부 로그의 비정상 패턴, 빈 로그, 패키지 해시 차이는 분석자가 다시 확인할 단서입니다. 삭제된 뒤에도 프로세스가 열고 있는 로그의 경로를 `deleted_open_logs.tsv`에 표시합니다. 빈 파일은 별도 후보 목록에 기록합니다.
- 외부 포트 상태를 별도 확인해야 하는 경우 승인된 시험 서버에 대해 외부 관리 PC에서 `nmap -sT -p 1-65535 192.0.2.10`처럼 실행합니다. 예시 주소를 승인된 시험 서버 주소로 바꿉니다.

## 3. 무결성 검사 기준선

사고 전 **동일 아키텍처와 동일 빌드·패키지 버전의 정상 서버**에서 다음 명령을 실행합니다. 같은 폴더에 기준선 파일이 있으면 기존 파일을 보존합니다.

```bash
sudo bash ./collect-ir.sh --create-baseline
```

- **1차 대조** `01_dpkg_verify.txt`는 Ubuntu 패키지 DB의 파일 해시와 현재 파일을 비교합니다. 패키지 DB의 MD5 기록이 있는 항목을 대상으로 하고, 불일치에는 `SUSPECT_DPKG`를 표시합니다.
- **2차 대조** `02_baseline.tsv`는 실행 폴더의 `baseline-command-metadata.tsv`가 있는 경우에 실행합니다. 크기와 수정 시각을 함께 기록하며, SHA-256이 다른 파일에는 `SUSPECT_SHA256`을 표시합니다. 양쪽 값이 달라진 이유는 분석자가 확인합니다.

## 4. 저장 결과와 검증

`linux-ir/results/` 아래에 실행마다 새 디렉터리를 만듭니다. 파일명의 `<기본이름>`은 `<사고번호>_<호스트명>_<UTC시각>_<모드>`입니다.

| 파일 | 내용 |
|---|---|
| `<기본이름>.tar.gz` | 사건 입력, 수집 파일, `results.tsv`, `tools.tsv`, 수집 파일의 `SHA256SUMS` |
| `<기본이름>.tar.gz.sha256` | 압축 파일 SHA-256 |
| `<기본이름>.lime` 및 `<기본이름>.lime.sha256` | 압축하지 않은 RAM 이미지와 별도 SHA-256. 정상 수집 시 생성 |
| `status.txt` | 실행 상태와 RAM 관련 시간을 제외한 소요 시간 |
| `.work/` 또는 `*.partial` | 중단이나 실패 시 확인할 수집 자료 또는 불완전 파일 |

실행 완료 때 화면에 표시된 압축본 SHA-256과 덤프 SHA-256을 점검표에 기록합니다. 분석 PC에서는 결과 디렉터리에서 확인합니다.

```bash
sha256sum -c CASE-001_PC01_20261201T010000Z_initial.tar.gz.sha256
mkdir evidence
tar -xzf CASE-001_PC01_20261201T010000Z_initial.tar.gz -C evidence
(cd evidence && sha256sum -c SHA256SUMS)
```

`tools.tsv`는 수집 항목에 사용한 동봉 도구와 서버 도구를 구분합니다. 예를 들어 GNU `find -printf`와 `tar --one-file-system`은 해당 옵션이 필요해 서버 도구로 실행하며 그 사유를 기록합니다. In-depth의 `log_scope.txt`는 원본 보존 범위와 수집 전 추정 크기를 담습니다.

`results.tsv`의 `warning`은 명령이 성공했고 진단 메시지가 남았음을 뜻합니다. 누락된 명령(`missing`), 실행 실패(`failed`), 시간 초과(`timeout`), 용량 부족(`no_space`)과 구분합니다. 진단 메시지는 해당 항목의 `.stderr`에 남습니다.

종료 코드 `0`은 완료, `2`는 일부 수집 실패 또는 시간 기준 초과를 뜻합니다. `1`은 실행 전 점검 또는 결과물 생성 실패입니다. 종료 신호를 받으면 `INTERRUPTED`를 기록합니다. 계정 이력과 메모리가 담긴 결과물은 지정된 분석 담당자에게 전달합니다.

BusyBox의 배포판 소스와 라이선스, AVML과 Go 런타임의 라이선스는 `licenses/`에서 확인할 수 있습니다.

## 5. 의심 항목 목록과 교차 비교

수집이 끝나면 `flags.tsv`(`utc`, `category`, `item`, `source`, `detail`)가 만들어지고, 분류별 건수는 `flag_summary.txt`에 담깁니다. 판정이 아니라 증거 파일을 가리키는 표시입니다. 화면에는 표시 건수만 출력합니다.

| 분류 | 근거 |
|---|---|
| `SUSPECT_DPKG`, `MISSING_PACKAGE_FILE`, `SUSPECT_SHA256`, `BASELINE_COMMAND_MISSING` | 무결성 1차·2차 대조 |
| `UID0_ACCOUNT`, `EMPTY_PASSWORD`, `ACCOUNT_FILE_CHANGED` | 계정 파일과 조사 기간 내 변경 시각 |
| `NEW_ACCOUNT_EVENT`, `ACCOUNT_MODIFY_EVENT` | `auth.log`와 순환본의 useradd·adduser·usermod 등 기록(`06_accounts/auth_account_events.txt`). ISO 시각 줄은 기준일부터 날짜 단위로 거르고, 다른 시각 형식은 거르지 않고 모두 담습니다 |
| `PORT_HIDDEN_FROM_SS`, `PORT_ONLY_IN_SS`, `LISTENER_WITHOUT_PROCESS`, `OWNER_LOOKUP_FAILED` | `/proc/net`과 `ss` 출력, 소켓 소유 프로세스 교차 비교. 소켓은 프로토콜·포트·inode로 구분하며, 소유자 조회 자체가 실패하면 `OWNER_LOOKUP_FAILED`만 남기고 미확인으로 판단하지 않습니다 |
| `PROCESS_HIDDEN_FROM_PS` | `/proc` 프로세스와 `ps` 출력 비교(실행 전후 두 번 본 PID만) |
| `PROCESS_DELETED_EXECUTABLE`, `PROCESS_EXEC_FROM_TEMP`, `WEB_USER_SHELL_PROCESS` | `/proc` 프로세스 정보 |
| `EXECUTABLE_IN_TEMP`, `REGULAR_FILE_IN_DEV`, `SUID_SGID_UNUSUAL_PATH`, `ODD_HIDDEN_NAME`, `WEB_SCRIPT_RECENT_CHANGE`, `WEB_USER_FILE_IN_TEMP` | 의심 파일 목록 |
| `DELETED_OPEN_LOG`, `EMPTY_LOG_FILE`, `WEB_ATTACK_PATTERN`, `WEB_LOG_TIME_UNPARSED` | 로그 점검 |
| `LD_SO_PRELOAD_PRESENT` | 지속성 점검 |

교차 비교는 서버의 `ss`, `ps`가 변조됐거나 프로세스·포트가 숨겨진 경우를 단서로 남기는 용도입니다. 일시적으로 생기고 사라지는 프로세스나 소켓은 오탐일 수 있으므로 분석자가 확인합니다. `ss`나 `ps`를 쓸 수 없으면 해당 항목은 `missing`으로 기록합니다.

수집기 버전은 `case.txt`에, 스크립트·설정·`bin/manifest.tsv`의 SHA-256은 `collector.sha256`에 기록합니다. 대화형 입력에서 사고 번호 형식이 틀리면 최대 3번 다시 묻고, `--case`로 준 값이 틀리면 바로 중단합니다.

Initial 모드에서 `flags.tsv` 생성은 최대 20초만 쓰고, 압축과 해시용 45초가 남지 않으면 생략하며 `results.tsv`에 `skipped`로 기록합니다. 파일 이름에 줄바꿈이나 탭이 있으면 `flags.tsv`에는 `\n`, `\t`로 바꿔 적고, 원본 `.nul` 목록에는 실제 바이트가 그대로 남습니다.
