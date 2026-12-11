# 구현 및 검증 보고

기준일: 2026-12-07 KST. 변경 전 원격/로컬 기준은 `b54d098011bb0457d1f39a618bc9e64ff6524b47`이다. 원본 커밋이 이미 있어 중복 최초 커밋은 만들지 않았다. 변경 후 커밋·push 결과는 Git 이력과 최종 채팅 보고를 따른다. 변경 범위는 이 Linux 저장소뿐이다.

아래 2026-12-07 절은 당시 구현 기록이며, 현재 메모리·런처 동작은 문서 끝의 5.2.7 보완과 운영 절차를 따른다.

## 기존 구조와 유지한 기능

기존 5.1.1은 collect-ir.sh에서 초기 점검/CLI/수집/압축을 조율하고 common.sh가 명령 출처·시간·예외·해시/압축, volatile.sh가 메모리/기본 시스템·네트워크·프로세스, artifacts.sh가 시간 세부·계정·지속성·파일·로그·무결성·교차 비교·검토 단서를 담당했다. 결과는 수집기 옆 results/, 메모리는 기본 켬, Initial 300초(메모리 제외), in-depth 추가 수집, SHA256SUMS 후 tar.gz와 sidecar 구조였다.

기존 명령·/proc·BusyBox 교차 조회, 정상 기준선/패키지 대조, AVML, ELF 참조 도구, 웹 패턴 추출/flags의 검토 단서 기능, TSV/TXT/NUL/TAR 형식과 01~10 디렉터리를 유지했다. bin·manifest·tools/elfrefs.go·web-patterns.txt·licenses 내용은 변경하지 않았다.

## 필요했던 변경과 적용 파일

| 요구사항 | 변경 이유와 구현 | 주요 파일 |
|---|---|---|
| 실행/출력 분리 | 읽기 전용 코드에서도 실행, 모든 로그/임시/증거/압축/해시는 명시한 출력에 저장. 출력 FD 고정·마운트/identity 감시·자동 로컬 대체 없음 | collect-ir.sh, common.sh, **media.sh 신규** |
| HGFS/USB/EBS | 실행 noexec와 출력 조건 분리, 실제 작은 I/O·GNU tar 시험, USB transport/EBS UUID 및 운영자 볼륨 매핑 절차 | media.sh, operations/acceptance |
| 정상 역할 설정 | default/web/db/api/siem 데이터형 프로파일, db,api 병합, site-config·적용 설정/해시 기록. 잘못된 데이터 항목과 서비스 부재는 공통 수집 지속 | **config.sh·profiles/*.conf 신규**, collector.conf |
| 모드/메모리 | 프로젝트 기본 메모리 제외, AVML/RAM 공간 문제가 공통 수집을 막지 않음. 요청 실패는 PARTIAL. 별도 memory 모드 유지/명확화 | collect-ir.sh, volatile.sh |
| 휘발성 | 기존 시간/OS/packages/services/인터페이스/소켓/ARP/route/DNS/firewall/process/tree/cmdline/fd/deleted/modules/sessions 유지. 대규모 사전 로그 크기 탐색 제거로 휘발성 우선 | 기존 모듈 유지, main 사전 점검 조정 |
| 계정/지속성 | 기존 사용자/그룹/UID0/login/sudo/history/cron/units/timers/SSH/rc/preload 유지, 사용자 systemd와 서비스 User/ExecStart 등 추가. 선택 설정 부재 코드 구분 | artifacts.sh |
| 파일 증거 | 기존 NUL 목록 유지, 상세 metadata/객관적 사유/원본·사본 SHA/경로 매핑. 사본은 명시적 COPY_ROOTS 안의 일반 기준만, 개수/크기/깊이/시간/마운트/링크 제한 | artifacts.sh, **files.sh 신규** |
| 원본 로그 | common/role/external-var-log/별도 명시 마운트·journal·rotation/gzip 원본의 실제 사본 확보. 조사 기간으로 원본을 제한하지 않음. 로그별 SHA와 매핑 | artifacts.sh, **logs.sh 신규** |
| 필수 로그 | exact 원본 파일/디렉터리마다 존재/접근/확보/개수/보관/해시/이유 판정. 압축 성공이나 유사 이름이 대신 만족하지 못함 | logs.sh required_logs.tsv |
| SIEM/AWS/VMware 경계 | SIEM은 해당 서버 로컬만. 중앙 원격 획득, 디스크/메모리 스냅샷, S3/SSM 절차는 별도 | profiles/siem.conf, 운영/프로젝트 문서 |
| 무결성/대장 | 15필드 evidence.tsv, 프로파일+적용 설정+도구 manifest 기록, 실패한 산출물 상태 전파, 사본 해시/원본 해시 구분. 최종 SHA 이후 대상 파일 불변 | common.sh, main |
| 실행 상태 | COMPLETE0/PARTIAL2/FAILED1, signals 별도. 0건/선택 제외/부재/미지원/명령 누락/권한/용량/시간/부분/실패/압축·해시 실패 구분 | common.sh, main, logs.sh |
| 시험/문서/Git | 원본 회귀→fixture/경계 모의→실제 패키징·독립 해시/변조→실환경 체크리스트. 증거/비밀/로컬 개발 도구 Git 제외 | **tests/·docs/·.gitignore 신규**, README 재정리 |

삭제/단순화: 불필요해진 `usb_root`와 kit/results 경로 가정, 중복 원본 로그 아카이브/metadata helper, 요청 메모리를 사전 치명 오류로 만들던 조건, 사용되지 않는 AVML unsupported 선언 helper와 로그 크기 추정 함수를 제거했다. 전체 모듈을 재작성하거나 타깃 Python/패키지 의존성을 추가하지 않았다.

## 공통과 역할별 범위·시나리오 독립성

공통은 시스템 상태·프로세스/소켓·계정/지속성·일반 파일 metadata·설정 로그·무결성이다. 역할은 **정상** 서비스·계정·배포/로그 루트·필수 로그를 정의한다. 구체 경로 근거와 미확정 값은 [프로젝트 검토](project-review.md)에 있다. 특정 공격 ZIP/피해 파일명/IP/명령/계정의 출현을 성공 조건으로 만들지 않았다. 후보 0건은 정상 조회이며 flags는 판정이 아니다. 파일 내용은 opt-in 한도이며 전체 디스크·모든 사용자 파일 자동 복사가 아니다.

운영 경로는 정상 범위를 지정하는 데이터이고 공격 정답을 찾는 필터와 구분한다. 메타데이터 ctime은 상태 변경 시각이며 birth time이 지원되지 않으면 미지원 값으로 둔다. 라이브 파일은 수집 중 바뀔 수 있으며 파일/사본 SHA와 live_changed로 표시한다.

## 검증과 남는 한계

[개발 시험 결과](../tests/README.md)에 실제 수행 범위와 실행 방법을 기록했다. 원본 regression은 수정 전에 통과시켰다. macOS에서 프로파일/probe/FD guard 모의, 정상 파일 복사와 경로/한도/필수 로그 판정, 실제 대장·압축·독립 SHA/변조 검증, 전체 상태/종료 흐름을 확인했다. 정적 동료 검토의 세 문제(정상 링크의 불필요한 실패, 일반 대장의 실패 상태/획득 시각, awk 운영자 이스케이프)를 수정하고 관련 fixture로 확인했다.

**실제 Ubuntu24.04 두 아키텍처·VMware RO/HGFS·USB·EBS·AVML·4GiB·Initial300초는 미실행**이다. macOS에서 Linux root 수집을 실행하지 않았다. 수집기는 라이브 호스트 신뢰 자체, Bash만으로 원자적 O_NOFOLLOW open, 컨테이너/PrivateTmp 모든 namespace, 불연속 라이브 로그의 snapshot 정합성을 보장하지 않는다. 도구/manifest 일치도 공급 출처의 진위 확인과 다르다. 커널에서 I/O가 멈추거나 출력이 물리 분리되면 최종 상태 기록까지 보장할 수 없다. 한도 밖 자료는 별도 디스크 이미지/스냅샷으로 보완한다.

운영자가 추가 확인할 값: API 실제 systemd unit·실행 방식, MySQL slow/audit 활성/경로, Wazuh 운영 로그·archives 활성, 실제 역할별 경로/권한/순환/별도 마운트, 아키텍처·HGFS root 접근/실행/용량·실제 EBS ID 매핑. [운영 절차](operations.md)의 최종 명령·출력 구조·SHA 검증을 사용하고 [인수 시험](acceptance.md)의 미실행 항목을 실제 VM에서 기록한다.

공개 Git에는 실제 증거/개인정보/DB dump/메모리/키/환경변수/사설 설정을 넣지 않는다. 최종 Git 상태·스테이징 파일·민감정보 패턴·바이너리/라이선스 hash·diff를 확인하고 일반 push만 수행한다. 재현 시험을 아직 수행하지 않았다는 사실은 커밋에도 남긴다.


## 5.2.7 현장 결과 기반 보완 — 2026-12-11 KST

실제 제공된 구버전 자료를 확인한 결과, DB·FS AVML은 `File size limit exceeded`/종료 153과 절단된 LiME 범위를 남겼다. API 이미지는 LiME 구조가 유효했지만 sidecar와 대장에 빈 입력 SHA-256이 기록돼 실제 바이트의 해시와 달랐다. 압축본 검증 성공을 메모리 검증 성공으로 해석할 수 없었다. API·FS의 기존 기본 런처에는 시스템·프로세스·소켓·현재 세션 직접 수집도 빠져 있었다.

MemTotal 기반 파일 상한을 실제 출력 용량 한도로 바꾸고 예비 공간과 획득 중 공간 감시는 유지한다. 메모리 해시는 이미지 파일 경로를 명시해 계산하고, 비어 있지 않은 이미지의 빈 입력 해시를 거부한다. 런처는 이미지 sidecar를 실제 바이트와 독립 대조해 `memory_verify`를 표시한다. API·FS 기본은 메모리 포함 Initial 뒤 기존 원본 보존으로 바꿨다. 일반 TSV 구조·인코딩·기존 메모리 전용 CLI·최종 해시 이후 불변 원칙은 유지한다.

구버전 실제 증거 검토와 수정본 검증을 구분한다. 개발 검증의 수행 결과는 [tests/README](../tests/README.md)를 따른다. **수정본 실제 Ubuntu/HGFS/AVML, 대용량 LiME 및 공간 부족 VM 시험은 미실행**이다. 기존 자료와 잘못된 sidecar를 보존하고, 수정본으로 새 사건 ID의 추가 획득을 수행해야 한다. 이전 시점의 휘발성 상태는 추가 획득으로 복원되지 않는다. API의 기존 이미지는 별도 신뢰 호스트 재해시와 정정 이력을 남겨 활용할 수 있지만, 절단된 DB·FS 이미지를 완전한 메모리 증거로 바꿀 수는 없다.


같은 DB 결과의 `Cannot estimate staging size`는 HGFS가 정리 중인 `.fuse_hidden*` 파일과 크기 추정이 경합한 경우였다. staging 크기 추정은 호스트 GNU `du -sk --exclude='.fuse_hidden*'`로 통일하고, 해당 옵션을 출력 매체 사전 점검에도 적용한다. 도구 출처를 HOST로 기록하며 임시 이름 외 실제 증거의 크기 조회 실패는 계속 실패 처리한다. 이 변경 역시 수정본 실제 HGFS 재시험과 구분한다.

### 5.2.8 사전 점검의 실행 파일 선택 수정

운영자 DB 재시험에서 BusyBox `du`가 `--exclude`를 거부해 수집 전 중단됐다. 5.2.7 사전 점검이 BusyBox `timeout`에 bare `du`를 넘겨 내장 applet이 우선 선택될 수 있었기 때문이다. `type -P du`로 얻은 호스트 실행 파일의 전체 경로를 넘기도록 수정했다. 공유폴더 삭제가 이 오류의 원인은 아니다. 실제 수집 전 사전 점검 실패이므로 해당 실행을 수집 완료로 취급하지 않는다. 모의 dispatch 회귀와 실제 VM 재시험은 구분한다.
