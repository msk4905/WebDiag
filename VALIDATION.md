# v1.0.0 검증 기록

| 검사 | 관측 결과 |
| --- | --- |
| Python 자동 검사 | 38건 통과. 단계별 실패, 대상 IP 차이, TCP 오류 분류, 인증서 검증 오류, 인계 보고서와 사건 기록을 확인했습니다. |
| Windows 루프백 HTTP | 같은 URL에서 정상 → 서버 중단 → 복구를 재현했습니다. WebDiag는 HTTP 200 → TCP 연결 거부 → HTTP 200을 기록했습니다. `Test-NetConnection`은 True → False → True, `curl.exe` 종료 코드는 0 → 7 → 0이었습니다. |
| 로컬 게이트웨이와 백엔드 | 백엔드 중단·복구 동안 게이트웨이 TCP 연결은 성립했고 HTTP가 200 → 502 → 502 → 200으로 바뀌었습니다. 장애 시점의 업스트림 시간 초과를 게이트웨이 로그에서 확인했습니다. |
| 최종 EXE의 사건 인계 | 게이트웨이 실측 표본으로 처음 달라진 HTTP 단계와 복구를 표시했습니다. 복구 뒤의 직접·고정 IP·프록시 대조와 조치 기록을 인계 자료에 연결했습니다. |
| HTTPS 직접 연결 | 개발 후보 EXE를 별도 Windows PC에서 실행해 TLS 1.3 인증서 검증, HTTP 200, JSON 저장을 확인했습니다. |
| 배포 ZIP의 HTTPS 직접 연결 | 2026-12-03 23:29 KST에 Windows x64 ZIP에서 꺼낸 v1.0.0 EXE로 `https://www.microsoft.com/`을 검사했습니다. TCP 연결, TLS 1.3 인증서 검증, HTTP 200과 JSON 저장을 확인했습니다. |

[사건 인계 예시](example-case-handoff.txt) · [사용법](README.md)
