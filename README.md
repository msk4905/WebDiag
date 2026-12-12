# WebDiag v1.1.0

WebDiag는 Windows에서 웹 접속이 어느 단계까지 진행됐는지 확인하고, 정상·장애 결과를 비교해 다음 점검 항목을 정리하는 명령줄 도구입니다. **이름 해석 → TCP → TLS → HTTP 응답 헤더** 순서의 결과와 소요 시간을 기록합니다.

## 빠른 시작

GitHub 릴리즈의 Windows x64 ZIP을 풀고 `WebDiag.exe`가 있는 폴더에서 PowerShell을 엽니다. EXE에는 Python 런타임이 포함돼 있습니다.

Windows ZIP의 `PYTHON-LICENSE.txt`와 `OPENSSL-LICENSE.txt`에서 동봉된 Python 런타임과 OpenSSL의 라이선스를 확인할 수 있습니다.

```powershell
.\WebDiag.exe --version
.\WebDiag.exe check 'https://www.microsoft.com/' --label '기준' --context --save .\baseline.json
```

장애가 발생했을 때 같은 URL을 검사하고 앞서 저장한 기준과 비교합니다.

```powershell
.\WebDiag.exe check 'https://www.microsoft.com/' --label '현재' --context --save .\current.json
.\WebDiag.exe compare .\baseline.json .\current.json --report .\handoff.txt --bundle .\handoff.zip
```

[모의 인계 보고서](example-handoff.txt)에서 출력 형식을 확인할 수 있습니다.

## 사건 단위 인계

```powershell
.\WebDiag.exe case init 'https://www.microsoft.com/' --title '웹 접속 장애' --output .\case-001
.\WebDiag.exe case capture .\case-001 baseline --label '평시'
# 장애가 발생했을 때 실행합니다.
.\WebDiag.exe case capture .\case-001 incident --label '장애 시점'
# 조치 후 실행합니다.
.\WebDiag.exe case capture .\case-001 recovery --label '조치 후'
```

사건마다 URL과 연결 조건을 고정합니다. 같은 단계에서 재검사하면 기존 표본과 함께 남습니다. 기존 `check` JSON은 `case capture <폴더> <단계> --from-json <파일>`로 추가할 수 있습니다. 각 등록 후 최초 관측 차이, 정상 기준 충족 여부, Windows 환경 변화와 다음 점검 항목이 `index.html`, `handoff.txt`, `summary.json`, `handoff.zip`에 갱신됩니다. 인계 ZIP은 세 보고서를 담습니다. `case report <폴더>`로 다시 생성할 수 있습니다.

마지막 정상 기준, 장애 시점의 첫 비정상 결과, 최신 복구 검사를 비교에 사용합니다. 기본 정상 HTTP 범위는 `200–399`이며 `case init --expect-status 200`처럼 설정합니다. 원본은 사건 폴더의 `captures/`에 보관합니다. 공개용 인계 자료에서 URL 쿼리를 제외합니다. URL 경로와 IP, 환경 이름이 들어갈 수 있으므로 공유 전에 확인하세요.

### 사건 재검사와 조치 기록

```powershell
.\WebDiag.exe case diagnose .\case-001 --sample 2 --address-families
.\WebDiag.exe case attach .\case-001 .\diagnose-run --sample 2
.\WebDiag.exe case note .\case-001 --sample 2 --action '게이트웨이 로그 확인' --observation '업스트림 시간 초과 관측' --evidence '게이트웨이 이벤트 로그'
.\WebDiag.exe case list .
```

`case diagnose`는 사건 URL로 지정 IP·DNS·프록시 조건을 다시 검사합니다. 예시 IP는 검사할 주소로 바꾸세요. `case attach`는 저장한 `diagnose` 결과를 같은 URL의 사건에 추가합니다. `--sample`을 생략하면 최근 표본을 참조합니다. 보고서에는 표본 번호와 실제 재검사 시각이 함께 표시됩니다. `case note`의 조치·관측 결과·근거는 인계 자료에 포함됩니다. `case list`는 바로 아래의 사건 상태와 표본·재검사·조치 기록 수를 보여줍니다.

### 검증 사례 · 게이트웨이 뒤 백엔드 중단

로컬 실습에서 백엔드를 중단한 뒤 복구하자 HTTP 응답이 `200 → 502 → 502 → 200`으로 바뀌었습니다. 네 표본 모두 게이트웨이까지의 TCP 연결은 성공했습니다. 장애 중 업스트림 시간 초과 두 건은 게이트웨이 로그에서 확인했습니다. [사건 인계 예시](example-case-handoff.txt)는 이 실측 기록을 불러와 최초 차이가 HTTP였던 구간과 복구를 한 보고서로 정리한 결과입니다.

## 반복 검사와 조건 대조

```powershell
.\WebDiag.exe watch 'https://www.microsoft.com/' --interval 5 --count 12 --failures 2 --recoveries 2 --follow-up --output .\watch-run
.\WebDiag.exe watch-report .\watch-run --output .\watch-replayed
.\WebDiag.exe case import-watch .\watch-run --incident 1 --output .\case-from-watch
```

`watch`는 표본을 `samples.jsonl`에 저장하고 `index.html`에 장애·복구 타임라인과 단계별 시간 통계를 정리합니다. 지정한 연속 실패 기준을 충족하면 장애를 기록합니다. 기준 또는 복구 표본이 있으면 해당 구간의 TXT·ZIP을 만듭니다. 기본 정상 범위는 HTTP `200–399`이며 `--expect-status`로 바꿀 수 있습니다.

`--follow-up`은 장애 확정 시 같은 연결 조건으로 후속 검사를 한 번 실행합니다. 후속 관측은 원본 표본이나 연속 복구 횟수를 바꾸지 않습니다. `--recoveries`는 복구를 확정할 연속 정상 횟수를 지정합니다. `watch-report`는 저장된 표본으로 보고서를 다시 생성합니다. 장애가 기록됐을 때 `case import-watch`로 해당 장애를 사건 인계 자료에 추가할 수 있습니다.

```powershell
.\WebDiag.exe diagnose 'https://example.com/' --address-families --output .\family-run
.\WebDiag.exe diagnose 'https://example.com/' --dns-server 192.0.2.53 --connect-ip 192.0.2.10 --proxy 'http://192.0.2.30:3128' --output .\diagnose-run
```

예시 주소를 검사 환경의 값으로 바꾸고 필요한 옵션만 지정합니다. `watch`와 `diagnose`에는 새 출력 폴더를 지정합니다.

| 옵션 | 확인 내용 |
| --- | --- |
| `--address-families` | URL 호스트명을 유지하고 IPv4와 IPv6로 각각 검사합니다. 해당 계열의 주소가 해석되지 않으면 접속은 미실행으로 표시합니다. |
| `--dns-server` | Windows 이름 해석 결과와 지정 서버의 A·AAAA 응답을 비교합니다. |
| `--connect-ip` | URL의 호스트명을 유지한 채 지정 IP로 연결하고, HTTP Host 및 HTTPS 인증서 검사에 원래 호스트명을 사용합니다. |
| `--proxy` | 명시적 HTTP 프록시를 사용합니다. HTTPS는 CONNECT 터널을 확인한 뒤 대상 호스트의 인증서를 검증합니다. 프록시 인증은 지원 범위 밖입니다. |
| `--context` | `check`와 `diagnose`에서 인터페이스, 설정된 DNS 서버, 게이트웨이, 프록시 설정 여부와 경로·이웃 캐시를 수집합니다. |

## 출력과 해석 범위

- `check`는 정상·실패 결과를 모두 JSON으로 저장합니다. 종료 코드 `0`은 결과 저장 성공을 뜻합니다. 접속 결과는 출력이나 JSON의 단계별 상태를 확인하세요.
- `check`와 `case capture`는 `--follow-up`으로 실패 시 재검사 증거를 수집합니다. 관측에 따른 점검 명령과 조치 제안을 출력하며, 시스템 설정 변경은 담당자가 수행합니다.
- `compare`는 동일한 URL의 검사 결과를 비교합니다. 처음 달라진 단계와 다음 점검 항목을 정리합니다. `--bundle`의 ZIP에는 인계 TXT와 요약 JSON이 들어갑니다.
- WebDiag는 HTTP 응답 헤더와 상태 코드를 관측합니다. 리다이렉트 추적, 응답 본문 검증, 브라우저와 동일한 프록시·DNS 동작은 별도 범위입니다. 단계 차이만으로 근본 원인을 확정할 수 없습니다.
- 원본 JSON과 JSONL에는 입력 URL의 쿼리와 시스템 환경 정보가 포함될 수 있습니다. 인계 TXT·요약 JSON·HTML은 대상 URL에서 쿼리와 프래그먼트를 제외합니다. 외부 공유 전에는 URL 경로와 내부 주소도 확인하세요.

## 소스 실행과 검증

소스 실행 및 EXE 빌드에는 Windows PowerShell과 Python 3.10 이상이 필요합니다.

```powershell
python -B .\webdiag.py --help
python -B .\verify.py
python -B .\verify.py --advanced --output .\verification-advanced
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\build-exe.ps1 -Python (Get-Command python).Source
```

`verify.py`는 자동 검사 56건을 실행합니다. `--advanced`는 로컬 게이트웨이와 백엔드를 띄워 HTTP `200 → 502 → 502 → 200`, 프록시 대조, 인계 ZIP 생성을 검증합니다. 개발 중 지정 DNS A·AAAA, HTTPS CONNECT, 인증서 호스트명 불일치도 별도로 실측했습니다.

[변경 이력](CHANGELOG.md) · [검증 기록](VALIDATION.md)
