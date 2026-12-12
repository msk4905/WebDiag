# WebDiag v1.1.0 검증 기록

2026-12-11 Windows에서 새 소스와 Windows x64 EXE를 각각 실행했습니다.

| 검사 | 관측 결과 |
| --- | --- |
| Python 자동 검사 | 56건 통과. 이름 해석·TCP·TLS 오류 분류, 후속 검사 기록, IPv4·IPv6 조건 대조, 이전 결과 읽기와 공유 보고서의 URL 쿼리 제외를 확인했습니다. |
| Windows x64 EXE | Python 실행 경로를 제외한 환경에서 로컬 HTTPS 인증서 검증, HTTP 200, Windows 환경 수집, 지정 IP 재검사, TXT·ZIP 일치와 사건 인계 ZIP 생성을 확인했습니다. 임시 인증서는 테스트 프로세스에서만 신뢰했습니다. |
| 로컬 HTTPS 주소 계열 대조 | 같은 URL에서 IPv4는 HTTP 200, IPv6는 HTTP 503을 반환했습니다. 두 계열 모두 TLS 검증이 성공했고 IPv6의 실패 관측 단계는 HTTP였습니다. |
| 로컬 HTTPS 장애·복구 | 예정된 검사에서 `200 → 502 → 502 → 200 → 200`을 기록했습니다. 장애 확정 때 502를 후속 검사로 한 번 더 관측했고, 두 번째 연속 200에서 복구를 확정했습니다. 타임라인 재생성 및 사건 ZIP 생성을 확인했습니다. |
| 외부 HTTPS | 2026-12-12 17:09 KST에 배포 ZIP에서 꺼낸 EXE를 일반 Windows PowerShell에서 실행했습니다. `https://www.microsoft.com/`의 이름 해석과 TCP 연결, TLS 1.3 인증서 검증, HTTP 200, JSON 저장을 확인했습니다. 실측에 사용한 EXE와 배포 ZIP의 EXE는 SHA-256이 일치했습니다. |
| 두 네트워크 비교 | 실제 네트워크 전환은 이번 검증에서 미실행입니다. |

[사용법](README.md) · [모의 인계 예시](example-handoff.txt) · [로컬 사건 인계 예시](example-case-handoff.txt)
