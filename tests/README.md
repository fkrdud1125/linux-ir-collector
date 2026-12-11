# 개발 검사와 실제 환경 시험의 구분

macOS에서는 Linux root 수집을 실행하지 않는다. 테스트는 무해한 임시 파일과 모의 명령 경계만 사용하며 `tests/.tmp.*` 안에 생성 후 정리한다. Python3는 테스트 호스트에서 applet/메타데이터·해시를 검증하는 데만 사용한다. 수집 대상의 런타임 의존성은 Bash 및 사전 준비 도구로 유지된다.

준비된 Bash5와 ShellCheck0.11.0을 사용한다. macOS 기본 `/bin/bash` 3.2는 수집기 실행에 사용할 수 없다. 개발 도구를 준비하는 디렉터리 `.test-tools/`는 Git에 포함하지 않는다. 다음 `bash`는 **Bash5의 실제 경로**로 바꾼다.

```bash
bash tests/regression.sh
bash tests/run.sh
bash tests/acquisition.sh
bash tests/package.sh
bash tests/main.sh
bash tests/memory.sh
# 각 파일을 따로 문법 검사한다. bash -n에 여러 파일을 한 번에 넘기면 첫 파일만 검사된다.
for ir_file in collect-ir.sh run.sh collector.conf modules/*.sh tests/*.sh; do
  bash -n "$ir_file" || exit 1
done
shellcheck --shell=bash --severity=warning --exclude=SC1091,SC2034,SC2154,SC2329 \
  collect-ir.sh run.sh modules/*.sh tests/*.sh
git diff --check
```

SC1091은 테스트/모듈의 런타임 source 경계, SC2034/SC2154는 main과 모듈의 공유 실행 문맥, SC2329는 fixture의 동적 mock 호출 때문에 제외한다. 변경 파일은 이 제외 목록 외 warning/error를 확인한다. 전체 `modules/*.sh` 검사에는 기존 `skylogis-originals.sh`의 사용자 소유 결과 경로에 대한 sudo 리다이렉션에서 SC2024 4건이 남아 있다. 전체 경고가 0건이라고 기록하지 않으며 SC2024를 전역 제외하지 않는다. ShellCheck는 Windows/Ubuntu 동작을 증명하지 않는다.

## 실제 수행 결과 — 2026-12-07 KST

| 검사 | 결과와 범위 |
|---|---|
| regression.sh | 수정 전에도 통과. escape_line, NUL 경로, 패턴 경계, 정상 기준선 대조 회귀 |
| run.sh | 125 assertions, 0 skips. 프로파일/사설 설정·무실행 데이터·숫자/경로 한도·개수·출력 guard·설정 전달·probe 분류 및 계속 진행. OS/매체는 모의 |
| acquisition.sh | 95 assertions. 실제 정상 파일 바이트 복사·해시·TSV 대응, 승인 범위/개수/크기/깊이/원본·출력 제외·필수 로그 판정. GNU metadata/findmnt 및 /proc 전송은 모의 |
| package.sh | 실제 대장·패키징 함수, 압축본과 모든 내부 SHA256SUMS 검증·원본 매핑·운영자명/파일명 이스케이프·실패/timeout 대장 상태·변조 탐지·아카이브/해시 실패 주입/자료 보존. macOS applet adapter 사용 |
| main.sh | 실제 CLI/수집 흐름에 모의 경계 적용. COMPLETE0/PARTIAL2/FAILED1, 메모리 실패 후 계속 수집, 잘못된 CLI 거부 |
| Bash5 문법/ShellCheck | 각 shell 파일 검사. 상기 공유 문맥 제외 외 warning/error 없음 |
| binary/license SHA | 6개 동봉 바이너리 및 3개 BusyBox 소스 자료의 SHA 일치. 출처 진위/실행 동작과 구분 |
| Ubuntu/HGFS/USB/EBS/AVML/4GiB | **미실행**. [실환경 인수 시험](../docs/acceptance.md)에서 별도로 수행 |

테스트의 stat/findmnt/timeout/df 또는 `/proc` 경계를 모의 처리한 사실을 Linux 커널 FD 고정·매체 분리·I/O 중단 통과로 표현하지 않는다. 현재 VM/EC2에 접속 가능한 세션이 없으므로 실제 역할별 수집, Initial 300초, RO 공유 실행, 대용량/디스크 부족/강제 분리·긴 경로·실제 권한 거부는 아직 검증하지 않았다. 테스트 결과를 다시 수행하지 않고 날짜나 PASS를 갱신하지 않는다.

5.2.1 후속: 운영자가 SKY-API01 HGFS Initial 실행에서 .fuse_hidden stat 오류 및 증거 대장 해시 실패(PARTIAL/18초)를 보고했다. package.sh에 해당 임시 이름과 일반 숨김 파일 fixture를 추가해 수정 전 실패를 재현했다. 수정 후 임시 파일의 대장/SHA256SUMS/압축 제외와 일반 숨김 파일 보존, 기존 해시 오류의 실패 처리를 확인했다. 이는 실제 FUSE unlink 동작 재현이 아닌 이름 기반 회귀 시험이며 수정본 HGFS 시험은 대기다.

5.2.2 후속: 운영자 재시험에서 동봉 BusyBox tar가 --exclude를 거부했다. 기존 macOS adapter가 이 옵션 차이를 검증하지 못했다. 테스트에 BusyBox tar 호출 거부 guard를 추가해 수정 전 실패를 확인하고, 호스트 tar를 명시적으로 사용하는 수정 후 패키징/해시/실패 주입을 다시 검증한다. macOS host tar adapter는 Ubuntu GNU tar와 동일하지 않으며 실제 HGFS 재시험을 대체하지 않는다. 프로덕션은 기존 필수 GNU tar 사전 점검에 --exclude probe도 추가한다.


5.2.3 후속: 제공된 API-D-001(5.2.2)은 COMPLETE가 아니라 PARTIAL/240초/failures=2였다. 최근 변경 목록이 1000개에서 잘렸고 상세 목록은 470행(헤더 포함)에서 시간 초과였다. 원래 1000개 목록은 /usr/bin 965개와 /usr/sbin 35개였다. 필수 API/auth/audit 로그, 압축본 해시, 내부 SHA256SUMS 88개와 증거대장 collected 141건의 크기·해시는 제공 파일에서 일치했다.

수정본은 파일 조사 항목의 도구 출처를 항목 경계에서 한 번씩 기록하여 파일별 tools.tsv 재열기 비용을 줄인다. In-depth에는 FILE_INDEPTH_MAX_COUNT=10000 및 FILE_INDEPTH_DETAIL_SECONDS=600을 별도로 적용한다. Initial의 1000개/90초와 전체 300초 예산은 유지한다. 파일별/전체 해시·복사 바이트 제한, symlink/공유 마운트 제외, FD 고정과 변경 감지는 유지한다. 상한/시간 초과는 계속 PARTIAL이며 모든 시스템에서 COMPLETE를 보장하는 설정이 아니다.

로컬 fixture: run.sh 133 assertions, acquisition.sh 기존 95 assertions 및 별도 1101행·상한/도구 출처 fixture 통과. 기존 regression/package/main, Bash5 문법 및 ShellCheck도 통과했다. 시간/명령 경계 모의 검사는 실제 Ubuntu/HGFS 속도 검증이 아니다. 수정본의 실제 API In-depth 재시험은 대기다.


## 5.2.7 메모리 회귀 범위 — 2026-12-11 KST

`memory.sh`는 무해한 합성 LiME·모의 AVML과 실제 `run_limited` 실행 경계를 결합한다. 비동기 자식의 stdin과 명시적 해시 파일 인수, MemTotal과 출력 파일 상한의 분리, 공간 부족 감시·부분 자료 보존·비정상 해시 거부를 확인한다. `main.sh`는 런처의 API·FS Initial 범위와 독립 메모리 검증·전체 상태 전파를 모의 경계로 확인한다. 수행 결과는 아래 표와 같다.

이 검사는 실제 커널 메모리 접근·AVML 바이너리·HGFS FUSE 동작·실제 공간 고갈·Ubuntu 서비스 상태 검증이 아니다. 12/11 제공된 구버전 DB·FS 메모리 절단 및 API 빈 입력 해시 결함의 확인과도 구분한다. 수정본 실환경 시험은 [acceptance.md](../docs/acceptance.md)의 MEM-01~06에서 수행 대기다.


### 실제 수행한 로컬 검사 — 2026-12-11 KST

| 검사 | 결과와 범위 |
| --- | --- |
| regression.sh | PASS, 기존 순수 함수 회귀 |
| run.sh | PASS, 142 assertions·0 skips; 프로파일·매체/명령 경계 모의 |
| acquisition.sh | PASS, 131 assertions와 12,050개 후보 fixture; 실제 무해 파일 처리와 모의 호스트 경계 |
| package.sh | PASS, 대장·패키징·해시·오류 보존 회귀 |
| main.sh | PASS, 전체 실행·상태 보고 8개 사례 |
| memory.sh | PASS, 합성 획득 9개 사례·엄격한 독립 sidecar 검증·런처 상태 7개 사례; 실제 비동기 run_limited 경계 사용 |

GNU du staging 크기 추정과 `.fuse_hidden*` 제외 옵션의 경계도 로컬 fixture로 확인했다. 이 표는 macOS의 개발 검사 결과이며 **수정본 Ubuntu/HGFS/AVML·공간 부족 VM 시험은 미실행**이다. 위 2026-12-07 및 중간 버전 결과는 당시 이력으로 보존한다.

전체 ShellCheck의 기존 SC2024 4건은 위 6개 동작 시험 PASS와 별개다. 이번 변경 파일의 정적 검사 결과와 전체 저장소의 기존 경고를 구분해 보고한다.

5.2.8 후속: `run.sh` 시험 145 assertions·0 skips 통과. BusyBox timeout의 bare applet 선택을 모의하여 이름만 넘기면 실패하고 호스트 절대 경로이면 성공하는지, 호스트 명령 실패가 유지되는지 확인했다. 수정 파일 Bash 문법·ShellCheck 및 diff 검사를 수행했다. 실제 동봉 BusyBox/HGFS 재시험은 운영자 수행 대기다.
