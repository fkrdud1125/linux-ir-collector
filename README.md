# Linux 침해사고 초동대응 수집기

Ubuntu 24.04의 시스템 시간·네트워크·프로세스 등 휘발성 정보와 계정·지속성·파일 메타데이터·원본 로그를 수집한다. 기존 Bash 모듈, BusyBox·AVML·ELF 참조 도구, TSV/NUL/TAR.GZ와 라이선스를 유지한다. 서버 설정을 바꾸거나 침해 여부를 판정하지 않는다.

실행 위치와 **명시적인 결과 저장 위치**가 분리되어 읽기 전용 도구 공유에서 실행할 수 있다. root, Bash 4.4+, Ubuntu 24.04 x86_64/aarch64, 사전 준비된 GNU 도구가 필요하다. 수집 도중 도구를 설치하지 않는다.

## 실행

SkyLogis VMware에서 로그인 계정으로 다음을 실행하면 라이브 물리 메모리를 한 번 요청한다.

```bash
bash /mnt/hgfs/IR-Tools/linux-ir-collector/run.sh
```

SKY-DB01은 In-depth에 메모리를 포함한다. SKY-API01과 SKY-FS01의 기본 실행은 메모리와 Initial 휘발성 정보(시스템·네트워크·프로세스·현재 세션)를 먼저 수집한 뒤 각각 원본 로그와 Samba 파일·로그를 별도로 보존한다. API·DB의 `test`는 Initial에서 한 번 수집하고 In-depth를 이어서 실행한다. API·DB의 명시적 `initial` 또는 `in-depth` 실행에도 메모리를 포함한다. FS의 `test`는 기본 실행과 같은 수집 범위를 사용한다.

출력은 `/mnt/hgfs/IR-Linux-Evidence`에 저장한다. AVML 획득, LiME 구조 검사, SHA-256 계산이 끝나면 비압축 LiME 이미지와 `.sha256`이 아카이브 옆에 생긴다. 커널 제한, 공간 부족 또는 획득·해시 실패는 수집 결과에 기록하며 원본 수집을 계속한다. 별도 번들을 생성하는 실행에서는 각 번들의 상태와 함께 전체 `run_result`를 확인한다. LiME 파일은 RAM 총량보다 클 수 있다. RAM 총량은 시작 전 공간 하한 확인에만 사용하며, 실제 출력 여유 공간에서 512 MiB 예비 공간을 제외한 한도와 획득 중 공간 감시를 적용한다. 원본 증거를 위한 공간도 별도로 필요하다.

완료 화면의 `archive_verify=PASS`는 압축본 검증이다. 메모리를 요청한 실행에서는 `memory_verify=PASS`도 확인한다. `NOT_ACQUIRED`는 메모리 미확보, `FAILED`는 파일·해시 검증 실패이며 정상 완료로 취급하지 않는다. API·FS에서는 `initial` 번들과 `originals` 번들, 전체 `run_result`를 함께 확인한다.

2026-12-11 제공된 구버전 결과에서 DB·FS 메모리 절단과 API 메모리 해시 오류가 확인됐다. 기존 결과를 보존하고 수정본을 배포한 뒤 위 명령을 다시 실행해 **새 사건 ID**(예: `0001-2`)를 입력한다. 새 획득은 현재 상태이며 이전 시점의 휘발성 정보를 복원하지 않는다. 수정본의 실제 Ubuntu/HGFS/AVML 재시험은 아직 수행하지 않았다.

### 수집기 직접 실행

수집 도구 공유와 증거 공유는 별도로 준비한다. 출력 디렉터리는 미리 존재해야 하며 실제 마운트를 확인한 정규 절대 경로를 사용한다. 다음은 예시 경로다.

```bash
# VMware: Initial, 메모리 제외
sudo bash ./collect-ir.sh --profile web --mode initial --no-memdump \
  --output-dir /mnt/hgfs/IR-Linux-Evidence --media hgfs \
  --case SKY-IR-001 --operator analyst01

# WEB: 원본 로그 + 메타데이터. 파일 내용 사본은 기본 제외
sudo bash ./collect-ir.sh --profile web --mode in-depth --days 7 \
  --output-dir /mnt/hgfs/IR-Linux-Evidence --media hgfs \
  --case SKY-IR-001 --operator analyst01

# 운영자가 이 정상 배포 경로의 내용 수집까지 승인한 경우에만 추가
sudo bash ./collect-ir.sh --profile web --mode in-depth --days 7 \
  --copy-root /var/www/skylogis --output-dir /mnt/hgfs/IR-Linux-Evidence --media hgfs \
  --case SKY-IR-001 --operator analyst01
```

DB는 `--profile db`, API는 `--profile api`, 실제 같은 서버라면 `--profile db,api`, 중앙 Wazuh 서버 자체는 `--profile siem`을 사용한다. 문서상 DB·API는 별도 서버이다. `db`, `api`, `db,api`, `default`는 메모리를 기본 수집한다. `web`과 `siem`은 기본 제외다. 기본 수집을 끄려면 `--no-memdump`를 명시한다. `--memory`로 추가하거나 `--mode memory`로 시간 정보와 메모리만 별도 획득할 수 있다.

`--media usb`는 USB 전송 유형을 확인한다. EC2의 **사전에 지정한 별도 증거 EBS**는 `--media ebs --volume-id <파일시스템_UUID>`로 식별하며, 운영자가 AWS 볼륨 ID/serial 매핑도 별도 확인해야 한다. `--media local`은 명시적 개발 시험용이다. 출력 누락 시 자동 로컬 저장은 하지 않는다.

일부 항목이 실패해도 나머지를 계속 수집한다. 전체 상태와 종료 코드는 `COMPLETE=0`, `PARTIAL=2`, `FAILED=1`이며 신호 중단은 `128+signal`이다. 중단 시 기존 수집 자료를 보존한다. Initial은 압축·해시를 포함해 메모리 시간을 제외한 300초가 목표이며 실제 총시간도 기록한다.

## 운영·결과·검증

- [운영 및 해시 검증 절차](docs/operations.md): 준비, 역할/설정, 저장 구조, 한도, 필수·선택 로그, 인수인계
- [프로젝트 문서 검토](docs/project-review.md): 정상 서비스 근거, 미확정 경로와 문서 불일치, 외부 획득 경계
- [변경 계획](docs/change-plan.md) · [구현·검증 보고](docs/implementation-report.md)
- [Ubuntu·VMware 실제 환경 시험](docs/acceptance.md): 아직 미실행인 시험과 합격 기준
- [개발 시험](tests/README.md): macOS fixture/mock 결과와 실제 Ubuntu 시험의 차이

수집기는 특정 ZIP 이름·공격자 IP·명령을 찾는 성공 조건을 갖지 않는다. 일반 후보의 존재 자체는 실패도 침해 판정도 아니다. 원본 로그는 조사 기간과 관계없이 설정된 범위의 현재·순환·압축본을 수집한다. 상세 사본은 설정된 크기·개수·시간 제한 안에서 확보하며, 누락·한도·라이브 변경은 명시한다. 전체 디스크와 중앙/클라우드 증거는 별도 획득한다.

동봉 도구의 버전·아키텍처·출처·해시는 `bin/manifest.tsv`, 재배포 자료와 라이선스는 `licenses/`에 있다. manifest 일치만으로 공식 배포 원본임을 입증하지는 않는다. 수집 키트 전체는 신뢰할 수 있는 준비 호스트에서 별도 검증한다.
