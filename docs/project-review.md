# 프로젝트 근거와 VM에서 확인할 값

기준일: 2026-12-07 KST. 읽기 전용 로컬 `skylogis-docs` 커밋 `431e33bf690ea305f6b8fc6a720388344938ccab`의 Markdown 38개를 확인했다. 해당 저장소와 Windows 수집기는 수정하지 않았다. 아래 값은 **문서에서 확인한 운영 명세**이며 현재 VM에서 실측했다는 뜻은 아니다. 비밀번호·내부 공격 기록 원문은 이 저장소로 복사하지 않았다.

## 정상 환경과 반영

| 역할 | 문서 근거 | 설정에 반영한 정상 범위 |
|---|---|---|
| WEB | `00-ssot/hosts-and-network.md`, `01-infra/cloud-aws-web-dmz.md` §3–4 | Ubuntu24.04, Nginx1.24/Spring Boot2.7.18/Temurin8u432; nginx·skylogis 서비스; skylogis 계정; `/opt/skylogis`, `/var/www/skylogis`; `/var/log/nginx/skylogis_access.json`, `skylogis_error.log`, `/var/log/skylogis/app.log`, audit |
| DB | `01-infra/onprem-servers-dc-db-api.md` §2 | Ubuntu24.04/MySQL8; general/error/auth/audit 로그, `/var/log/mysql` 회전본 |
| API | 같은 문서 §3, `00-ssot/accounts-registry.md` §4 | Ubuntu24.04/FastAPI/Uvicorn, skyapi; `/home/skyapi/skylogis-api`, 그 아래 `logs/api.log`, auth/audit |
| SIEM | `01-infra/onprem-wazuh-siem.md` §1·4·6 | Ubuntu24.04/Wazuh4.14.11; `/var/ossec/logs/alerts/alerts.json`, `archives/archives.json`, 일별 회전본; 실제 OS 호스트명과 자산명이 다를 수 있으므로 이름으로 실행 거부하지 않음 |

SSOT는 DB/API를 별도 호스트로 정의한다. 복수 프로파일 지원은 실제 결합 배치도 처리하기 위한 기능이며 두 호스트를 합쳤다는 가정이 아니다. Apache, MySQL slow/audit plugin 로그는 실제 사용 여부가 확정되지 않아 필수로 두지 않았다. `/var/ossec/logs/ossec.log`는 일반 Wazuh 운영 경로 예시이고 프로젝트 문서에서 정확한 파일명을 확인한 항목과 구분하여 선택 설정에 두었다.

공격 문서의 고정 파일명/목적지/공격 계정은 필수 조건이나 코드 필터로 전용하지 않았다. DFIR 문서는 분석팀이 공격 실행 기록 없이 증거로 재구성하도록 정하고 있다. 공통 프로세스·소켓·감사·전체 설정 로그·일반 파일 metadata를 확보하고 정밀 분석은 후속 단계로 남긴다.

## 불일치·미확정 값과 확인 방법

아래 명령은 운영자가 실제 VM에서 **읽기 전용으로 확인할 절차**이며 이번 macOS 작업에서 실행하지 않았다. 출력에 환경변수·암호·토큰이 섞일 수 있는 전체 서비스 설정 파일은 채팅/공개 Git에 붙이지 않는다.

1. 해당 VM에서 `hostnamectl`, `uname -m`, `cat /etc/os-release`로 실제 역할·OS·아키텍처를 확인한다.
2. WEB: `systemctl show nginx.service skylogis.service -p LoadState -p User -p ExecStart -p FragmentPath -p StandardOutput -p StandardError -p PrivateTmp`로 실제 서비스·배포/출력 방식을 확인한다. `sudo stat /opt/skylogis /var/www/skylogis /var/log/nginx /var/log/skylogis/app.log /var/log/audit/audit.log`와 `findmnt -T <각 경로>`로 경로·별도 마운트를 확인한다. 전체 `nginx -T` 출력은 인증정보 노출 우려가 있으므로 운영자가 로컬에서 필요한 로그 지시문만 확인한다.
3. DB: `systemctl show mysql.service -p LoadState -p User -p ExecStart -p FragmentPath`, `sudo stat /var/log/mysql/general.log /var/log/mysql/error.log /var/log/audit/audit.log`를 확인한다. 운영자가 로컬의 `mysqld.cnf`에서 general/error/slow/audit 출력 설정과 경로만 읽는다. 수집기로 DB 로그인·쿼리·dump·로깅 활성화를 수행하지 않는다. slow/audit plugin의 실제 활성화와 경로는 미확정이다.
4. API: `systemctl list-units --all --type=service --no-pager`에서 실제 unit을 식별한 후 `systemctl show <확인한 unit> -p User -p ExecStart -p FragmentPath -p StandardOutput -p StandardError`로 실행·로그 방식을 확인한다. `sudo stat /home/skyapi/skylogis-api /home/skyapi/skylogis-api/logs/api.log`로 실제 파일을 확인한다. 인프라 소유 문서는 systemd 서비스화 예정/응답501인데 WBS는 Running/정상응답 완료로 표시해 **현황 불일치**가 있다. unit 이름을 임의로 확정하지 않았다.
5. SIEM: `sudo stat /var/ossec/logs/alerts/alerts.json /var/ossec/logs/archives/archives.json /var/ossec/logs/ossec.log`, `sudo find /var/ossec/logs/alerts /var/ossec/logs/archives -maxdepth 3 -type f -printf '%p\n'`로 현재·회전 경로와 공간을 확인한다. archives 실제 활성화·증가량·권한과 Wazuh 설치 방식 차이도 확인한다.
6. 모든 역할에서 리디렉션·bind/별도 로그 볼륨·journald 전용 출력·systemd PrivateTmp/컨테이너 namespace 차이를 확인하고 **준비 호스트의 설정**에 반영한다. 수집기는 숨겨진 namespace/컨테이너 전체를 자동 탐색하지 않는다.

경로 미확정 시 임의 운영 경로를 채우지 않는다. 공통 수집은 계속하고, 필수 운영 로그 미확보를 명시한다. 사후에 로그 기록을 켜도 과거 기록은 생성되지 않는다.

## 문서 전체 확인 범위

| 문서 | 이번 작업에 적용한 내용 |
|---|---|
| AGENTS.md / CLAUDE.md / GEMINI.md / README.md (4) | 소유 문서·정본 관계, 미정 자동 확정 금지, 실제 수행 없는 PASS 금지 |
| 00-ssot/accounts-registry.md | 정상 서비스 계정만 참고, 비밀번호 복사 금지 |
| 00-ssot/company-profile.md | 포털·DB·API 정상 업무 역할 |
| 00-ssot/decision-log.md | UTC·SSM·감사·Wazuh·AI 입력/원본 증거 경계, 미정 O-11 유지 |
| 00-ssot/hosts-and-network.md | Linux 자산·OS, 별도 DB/API, SIEM 실제 호스트명 |
| 00-ssot/project-plan.md | 초동 수집과 후속 분석 구분 |
| 00-ssot/safety-checklist.md | 격리·비밀정보·증거 보관 경계 |
| 00-ssot/wbs-schedule.md | 운영 분담, API 현황 불일치 |
| 01-infra/cloud-aws-web-dmz.md | WEB 정상 배포·서비스·로그·순환·AWS 증거 |
| 01-infra/onprem-servers-dc-db-api.md | DB/API 정상 설정, DC는 Linux 범위 밖 |
| 01-infra/onprem-wazuh-siem.md | 중앙 JSON·회전·보관, alerts/archives 차이 |
| 01-infra/onprem-pfsense-suricata.md | FreeBSD 장비 별도 획득, 관측 한계 보완 |
| 01-infra/onprem-workstation-sky-pc01.md | Windows 자료는 별도 획득 |
| 02-attack/killchain-overview.md | 증거 종류만 참고, 정답 필터 금지 |
| 02-attack/stage1-log4shell-db.md | WEB/app/audit/DB/클라우드의 상호 보완 |
| 02-attack/stage2-phishing-winrar.md | 메일·Windows 증거는 별도, Linux는 공통 자료 |
| 02-attack/stage3-ad-lateral.md | Windows/AD 후속 분석 범위 |
| 02-attack/stage4-wateringhole-supply.md | 정상 웹 배포 metadata·사본·로그 필요성 |
| 02-attack/stage5-exfil-skylock.md | 원본 삭제 가능성·중앙 사본 보완; 고정 ZIP명 불사용 |
| 03-dfir/triage-and-wazuh-logs.md | 초동 순서, 증거 대장/해시, 별도 획득 경계 |
| 03-dfir/memory-vol3-and-disk-eztools.md | 사본에서 진행할 디스크·메모리 후속 분석 |
| 03-dfir/integrity-wateringhole.md | 승인 원본/획득 사본 해시 구분 |
| 03-dfir/master-timeline-ioc.md | 증거 ID·원본 UTC·미확인 상태 |
| 04-ai/ai-anomaly-timeline-module.md | alerts만 쓰는 AI 설계를 원본 수집 축소 근거로 사용하지 않음 |
| 04-ai/local-llm-build-log.md | 다른 노드 실측을 이번 collector 시험 통과로 전용하지 않음 |
| 04-ai/local-llm-setup-guide.md | 별도 분석 노드 설치/격리, 피해 호스트 변경 금지 |
| 05-remediation/secure-coding-and-hardening.md | 패치/PrivateTmp/보안정책은 수집 이후 별도 조치 |
| 05-remediation/suricata-wazuh-rules.md | 탐지/차단 룰 배포는 collector 범위 밖 |
| 05-remediation/verification-off-vs-on.md | 원복·ON 검증과 수집 테스트 구분 |
| 06-compliance/deliverables-checklist.md | 증거 목록·검증 결과 보고 |
| 06-compliance/pipa-ismsp-gap-diagnosis.md | 민감 로그 접근 통제, 법적/침해 판단은 별도 |
| 07-feedback/feedback-01-mentor.md | 증거로 원인·유출 범위 재구성 |
| 07-feedback/feedback-02-instructor.md | DB·VPN 가시성은 사고 전 준비 |
| 07-feedback/feedback-03-mentor.md | 모사·원인 분석·보고 범위 |
| 07-feedback/feedback-tracker.md | 오래된 피드백보다 현행 SSOT 우선 |

## 별도 획득 경계

프로젝트 E5(EBS snapshot), E7(DB/API 원본 로그+VM snapshot), E9(Wazuh 중앙 JSON/회전), E10(ALB/VPC Flow/CloudTrail/DNS 저장소 다운로드)는 역할 담당자의 별도 증거 획득이다. 이 수집기의 성공으로 해당 작업 완료를 주장하지 않는다. SSM 실행 기록은 방어자 행위로 구분한다. 인수인계 대장은 프로젝트의 `EV-YYYYMMDD-자산-순번`에 실행별 대장 ID를 매핑하고 수집 직후/분석 전 검증값을 따로 보존한다.
