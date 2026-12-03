"""Run offline checks and optional Windows loopback and HTTPS comparisons."""

import argparse
from contextlib import ExitStack, closing, contextmanager, redirect_stdout, redirect_stderr
import errno
import http.client
from http.server import BaseHTTPRequestHandler, HTTPServer
from io import BytesIO, StringIO
import json
from pathlib import Path
import socket
import ssl
import subprocess
import tempfile
from threading import Thread
import unittest
from unittest.mock import MagicMock, patch
from zipfile import ZipFile

import webdiag
import webdiag_runs


MOCK_URL = "https://webdiag.example/status?token=demo-secret"
BASE_IP = "192.0.2.10"
OTHER_IP = "198.51.100.20"


def mock_result(label, ip=BASE_IP, tcp="connected", http=200, url=MOCK_URL):
    target = webdiag.parse_url(url)
    result = webdiag.new_result(url, label, target, None)
    result["checked_at"] = "2026-11-25T15:00:00+09:00"
    result["resolution"].update(status="resolved", ips=[ip])
    attempt = {"ip": ip, "port": target.port, "status": tcp}
    result["tcp"].update(status="connected" if tcp == "connected" else "failed", attempts=[attempt])
    if tcp == "connected":
        attempt.update(source_ip="192.0.2.50", source_port=51000, peer_ip=ip, peer_port=target.port)
        if target.scheme == "https":
            result["tls"].update(status="verified", protocol="TLSv1.3")
        result["http"].update(status="response", status_code=http)
    return result


class OfflineTests(unittest.TestCase):
    def test_resolution_failure_skips_later_https_stages(self):
        with patch("webdiag.resolve_addresses", side_effect=socket.gaierror(11001, "mock name error")), \
                patch("webdiag.connect_addresses") as connect:
            result = webdiag.check(MOCK_URL, "DNS 오류")
        self.assertEqual(result["resolution"]["code"], 11001)
        self.assertEqual(result["resolution"]["status"], "resolution_error")
        for stage in ("tcp", "tls", "http"):
            self.assertEqual(result[stage]["status"], "skipped")
        connect.assert_not_called()

    def test_mixed_tcp_attempts_preserve_order_and_endpoints(self):
        sockets = [MagicMock(), MagicMock()]
        sockets[0].connect.side_effect = ConnectionRefusedError(errno.ECONNREFUSED, "mock refusal")
        sockets[1].getsockname.return_value = ("192.0.2.50", 51000)
        sockets[1].getpeername.return_value = (OTHER_IP, 443)
        addresses = [(socket.AF_INET, (ip, 443)) for ip in (BASE_IP, OTHER_IP)]
        with patch("webdiag.socket.socket", side_effect=sockets):
            attempts, connection = webdiag.connect_addresses(addresses, 4)
        self.assertEqual([item["status"] for item in attempts], ["refused", "connected"])
        self.assertEqual([item["ip"] for item in attempts], [BASE_IP, OTHER_IP])
        self.assertEqual(attempts[1]["source_ip"], "192.0.2.50")
        self.assertEqual(attempts[1]["peer_ip"], OTHER_IP)
        sockets[0].close.assert_called_once()
        self.assertIs(connection, sockets[1])

    def test_tcp_refusal(self):
        self.assertEqual(webdiag.tcp_error_status(OSError(10061, "refused")), "refused")

    def test_tcp_timeout(self):
        for error in (TimeoutError("timeout"), OSError(10060, "timeout")):
            self.assertEqual(webdiag.tcp_error_status(error), "timeout")

    def test_tcp_permission_error(self):
        for error in (PermissionError(errno.EACCES, "denied"), OSError(10013, "denied")):
            self.assertEqual(webdiag.tcp_error_status(error), "permission_denied")

    def test_other_tcp_error(self):
        self.assertEqual(webdiag.tcp_error_status(OSError(10051, "route error")), "socket_error")

    def test_tls_certificate_rejection_skips_http(self):
        attempt = mock_result("기준")["tcp"]["attempts"][0]
        error = ssl.SSLCertVerificationError(1, "mock certificate error")
        error.verify_code = 62
        error.verify_message = "Hostname mismatch"
        with patch("webdiag.resolve_addresses", return_value=[(socket.AF_INET, (BASE_IP, 443))]), \
                patch("webdiag.connect_addresses", return_value=([attempt], MagicMock())), \
                patch("webdiag.ssl.create_default_context") as context, \
                patch("webdiag.read_http_status") as http:
            context.return_value.wrap_socket.side_effect = error
            result = webdiag.check(MOCK_URL, "인증서 오류")
        self.assertEqual(result["tcp"]["status"], "connected")
        self.assertEqual(result["tls"]["status"], "certificate_error")
        self.assertEqual(result["tls"]["verify_code"], 62)
        self.assertEqual(result["http"]["status"], "skipped")
        self.assertIn("검증 코드 62 · Hostname mismatch", webdiag.stage_text(result, "tls"))
        http.assert_not_called()

    def test_compare_timeout_on_same_ip(self):
        report = webdiag.make_report(mock_result("기준"), mock_result("장애", tcp="timeout"))
        for expected in ("처음 관측된 차이  TCP", "같은 IP가 현재 시간 초과", "필터링 정책", "대상 서비스 상태",
                         "HTTP  200 응답 수신 → 미실행", "확인된 원인  미확인"):
            self.assertIn(expected, report)

    def test_compare_timeout_on_different_ip(self):
        report = webdiag.make_report(mock_result("기준"), mock_result("장애", ip=OTHER_IP, tcp="timeout"))
        for expected in ("처음 관측된 차이  이름 해석", BASE_IP, OTHER_IP,
                         "1. 망별 이름 해석", "--connect-ip <같은-IP>"):
            self.assertIn(expected, report)
        self.assertNotIn("같은 IP가 현재 시간 초과", report)

    def test_compare_http_200_and_502(self):
        normal, outage = mock_result("기준"), mock_result("장애", http=502)
        outage["tcp"]["attempts"][0]["source_ip"] = "192.0.2.99"
        report = webdiag.make_report(normal, outage)
        for expected in ("처음 관측된 차이  HTTP", "200 응답 수신 → 502 응답 수신",
                         "프록시·게이트웨이 로그", "업스트림 서비스 상태"):
            self.assertIn(expected, report)

    def test_recovery_report(self):
        report = webdiag.make_report(mock_result("중단", tcp="refused"), mock_result("복구"))
        self.assertIn("연결 실패 (연결 거부) → 연결 성공", report)
        self.assertIn("복구 상태를 재확인", report)

    def test_different_attempts_with_same_resolved_ips(self):
        baseline = mock_result("기준")
        current = mock_result("현재", ip=OTHER_IP, tcp="timeout")
        for result in (baseline, current):
            result["resolution"]["ips"] = [BASE_IP, OTHER_IP]
        report = webdiag.make_report(baseline, current)
        self.assertIn("처음 관측된 차이  TCP", report)
        self.assertIn("1. 망별 이름 해석", report)

    def test_pinned_tcp_preserves_resolution_and_tls_hostname(self):
        attempt = mock_result("지정", ip=OTHER_IP)["tcp"]["attempts"][0]
        resolved = [(socket.AF_INET, (BASE_IP, 443))]
        pinned = [(socket.AF_INET, (OTHER_IP, 443))]
        connection = MagicMock()
        with patch("webdiag.resolve_addresses", side_effect=[resolved, pinned]), \
                patch("webdiag.connect_addresses", return_value=([attempt], connection)) as connect, \
                patch("webdiag.ssl.create_default_context") as context, \
                patch("webdiag.read_http_status", return_value=200) as request:
            result = webdiag.check(MOCK_URL, "지정", connect_ip=OTHER_IP)
        self.assertEqual(result["resolution"]["ips"], [BASE_IP])
        self.assertEqual(result["tcp"]["attempts"][0]["ip"], OTHER_IP)
        connect.assert_called_once_with(pinned, 4)
        context.return_value.wrap_socket.assert_called_once_with(connection, server_hostname="webdiag.example")
        self.assertEqual(request.call_args.args[1].authority, "webdiag.example")

    def test_http_request_and_response_headers(self):
        connection = MagicMock()
        connection.makefile.return_value = BytesIO(b"HTTP/1.1 103 Early Hints\r\nLink: </style>\r\n\r\n"
                                                   b"HTTP/1.1 502 Bad Gateway\r\nX-Example: yes\r\n\r\n")
        target = webdiag.parse_url(MOCK_URL)
        self.assertEqual(webdiag.read_http_status(connection, target), 502)
        request = connection.sendall.call_args.args[0]
        self.assertIn(b"GET /status?token=demo-secret HTTP/1.1\r\n", request)
        self.assertIn(b"\r\nHost: webdiag.example\r\n", request)

    def test_http_truncated_headers(self):
        connection = MagicMock()
        connection.makefile.return_value = BytesIO(b"HTTP/1.1 200 OK\r\nX-Test: incomplete\r\n")
        with self.assertRaises(webdiag.http.client.IncompleteRead):
            webdiag.read_http_status(connection, webdiag.parse_url(MOCK_URL))

    def test_interface_context_keeps_configured_and_responding_dns_distinct(self):
        interfaces = [{"name": "이더넷", "addresses": ["192.0.2.50"],
                       "configured_dns_servers": ["192.0.2.53"], "gateways": ["192.0.2.1"]}]
        with patch("webdiag.subprocess.run") as powershell:
            powershell.return_value.stdout = json.dumps({"status": "collected", "interfaces": interfaces,
                                                        "responding_dns_server": None}, ensure_ascii=False)
            context = webdiag.collect_context(BASE_IP)
        self.assertEqual(context["interfaces"], interfaces)
        self.assertIsNone(context["responding_dns_server"])
        self.assertEqual(powershell.call_args.kwargs["env"]["WEBDIAG_ROUTE_TARGET"], BASE_IP)

    def test_compare_context_does_not_mark_connection_failure(self):
        baseline, current = mock_result("기준"), mock_result("현재")
        for result, dns, gateway, proxy, neighbor in (
            (baseline, "192.0.2.53", "192.0.2.1", False, "Reachable"),
            (current, "192.0.2.54", "192.0.2.2", True, "Stale"),
        ):
            result["context"] = {
                "status": "collected", "elevated": False,
                "interfaces": [{"name": "이더넷", "configured_dns_servers": [dns], "gateways": [gateway]}],
                "proxy": {"status": "collected", "user_manual_proxy": proxy,
                          "user_pac_url_configured": False, "proxy_env_configured": False},
                "route": {"status": "collected", "target_ip": BASE_IP, "interface": "이더넷",
                          "prefix": "0.0.0.0/0", "next_hop": gateway, "neighbor_ip": "192.0.2.1",
                          "neighbor_status": "collected", "neighbor_state": neighbor},
            }
        report = webdiag.make_report(baseline, current)
        for expected in ("처음 관측된 차이  검사 항목에서 확인되지 않음", "Windows 실행 권한  일반",
                         "설정된 DNS 서버", "게이트웨이", "사용자 수동 프록시",
                         "같은 대상의 선택 경로", "Reachable → Stale"):
            self.assertIn(expected, report)

    def test_legacy_result_can_be_bundled_without_raw_json(self):
        with tempfile.TemporaryDirectory() as directory:
            base, current, report, bundle = (Path(directory) / name
                                             for name in ("base.json", "current.json", "handoff.txt", "case.zip"))
            legacy = mock_result("기준")
            legacy["version"] = "0.2"
            legacy["http"]["detail"] = "raw-only test observation"
            webdiag.save_json(base, legacy)
            webdiag.save_json(current, mock_result("현재", http=502))
            with redirect_stdout(StringIO()):
                status = webdiag.main(["compare", str(base), str(current), "--report", str(report),
                                       "--bundle", str(bundle)])
            self.assertEqual(status, 0)
            with ZipFile(bundle) as archive:
                self.assertEqual(set(archive.namelist()), {"handoff.txt", "summary.json"})
                for member in archive.namelist():
                    payload = archive.read(member)
                    self.assertNotIn(b"demo-secret", payload)
                    self.assertNotIn(b"raw-only test observation", payload)
                self.assertEqual(json.loads(archive.read("summary.json"))["current"]["http_status"], 502)

    def test_report_does_not_overwrite_input(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory) / "base.json"
            webdiag.save_json(base, mock_result("기준"))
            original = base.read_bytes()
            with redirect_stderr(StringIO()):
                status = webdiag.main(["compare", str(base), str(base), "--report", str(base)])
            self.assertEqual(status, 1)
            self.assertEqual(base.read_bytes(), original)

    def test_cli_saves_dns_failure_to_json(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "check.json"
            with patch("webdiag.resolve_addresses", side_effect=socket.gaierror(11001, "mock")), \
                    redirect_stdout(StringIO()):
                exit_code = webdiag.main(["check", MOCK_URL, "--label", "현재", "--save", str(path)])
            result = webdiag.load_result(path)
        self.assertEqual(exit_code, 0)
        self.assertEqual(result["url"], MOCK_URL)
        self.assertEqual(result["resolution"]["status"], "resolution_error")

    def test_cli_writes_report_without_query(self):
        with tempfile.TemporaryDirectory() as directory:
            base, current, report = (Path(directory) / name for name in ("base.json", "current.json", "handoff.txt"))
            webdiag.save_json(base, mock_result("기준"))
            webdiag.save_json(current, mock_result("현재", http=502))
            with redirect_stdout(StringIO()):
                exit_code = webdiag.main(["compare", str(base), str(current), "--report", str(report)])
            self.assertEqual(exit_code, 0)
            output = report.read_text(encoding="utf-8")
            self.assertIn("https://webdiag.example/status\n", output)
            self.assertNotIn("demo-secret", output)
            self.assertIn("demo-secret", base.read_text(encoding="utf-8"))

    def test_cli_rejects_mismatched_urls_including_query(self):
        with tempfile.TemporaryDirectory() as directory:
            base, current, report = (Path(directory) / name for name in ("base.json", "current.json", "handoff.txt"))
            webdiag.save_json(base, mock_result("기준"))
            webdiag.save_json(current, mock_result("현재", url=MOCK_URL.replace("demo-secret", "other")))
            with redirect_stderr(StringIO()):
                exit_code = webdiag.main(["compare", str(base), str(current), "--report", str(report)])
            self.assertEqual(exit_code, 1)
            self.assertFalse(report.exists())

    def test_stage_timing_records_failed_step_and_leaves_later_steps_absent(self):
        with patch("webdiag.resolve_addresses", side_effect=socket.gaierror(11001, "mock")):
            result = webdiag.check(MOCK_URL, "검사")
        self.assertGreaterEqual(result["duration_ms"], result["resolution"]["duration_ms"])
        for stage in ("tcp", "tls", "http"):
            self.assertNotIn("duration_ms", result[stage])

    def test_explicit_ip_can_check_path_when_system_resolution_fails(self):
        peer = [(socket.AF_INET, (BASE_IP, 80))]
        attempt = {"ip": BASE_IP, "port": 80, "status": "connected", "peer_ip": BASE_IP}
        with patch("webdiag.resolve_addresses", side_effect=[socket.gaierror(11001, "mock"), peer]), \
                patch("webdiag.connect_addresses", return_value=([attempt], MagicMock())), \
                patch("webdiag.read_http_status", return_value=200):
            result = webdiag.check("http://webdiag.example/", "지정 IP", connect_ip=BASE_IP)
        self.assertEqual(result["resolution"]["status"], "resolution_error")
        self.assertEqual(result["http"]["status_code"], 200)
        self.assertIn("duration_ms", result["tcp"])
        self.assertNotIn("duration_ms", result["tls"])

    def test_http_proxy_sends_absolute_target(self):
        connection = MagicMock()
        connection.makefile.return_value = BytesIO(b"HTTP/1.1 200 OK\r\n\r\n")
        target = webdiag.parse_url("http://webdiag.example/status?demo=example")
        self.assertEqual(webdiag.read_http_status(connection, target, forward_proxy=True), 200)
        request = connection.sendall.call_args.args[0]
        self.assertIn(b"GET http://webdiag.example/status?demo=example HTTP/1.1", request)
        self.assertIn(b"Host: webdiag.example\r\n", request)

    def test_https_proxy_tunnel_rejection_skips_tls_and_http(self):
        proxy = webdiag.parse_proxy("http://192.0.2.10:3128")
        attempt = {"ip": BASE_IP, "port": 3128, "status": "connected", "peer_ip": BASE_IP}
        connection = MagicMock()
        connection.makefile.return_value = BytesIO(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
        with patch("webdiag.connect_addresses", return_value=([attempt], connection)), \
                patch("webdiag.ssl.create_default_context") as tls:
            result = webdiag.check(MOCK_URL, "프록시", proxy=proxy)
        connection.sendall.assert_called_once_with(b"CONNECT webdiag.example:443 HTTP/1.1\r\nHost: webdiag.example:443\r\n\r\n")
        tls.assert_not_called()
        self.assertEqual(result["resolution"]["host"], BASE_IP)
        self.assertEqual(result["proxy"]["tunnel"]["status_code"], 407)
        self.assertEqual(webdiag_runs.assessment(result)["stage"], "proxy")
        self.assertEqual(result["http"]["status"], "skipped")

    def test_https_proxy_tunnel_success_keeps_origin_hostname_for_tls(self):
        proxy = webdiag.parse_proxy("http://192.0.2.10:3128")
        attempt = {"ip": BASE_IP, "port": 3128, "status": "connected", "peer_ip": BASE_IP}
        connection = MagicMock()
        connection.makefile.return_value = BytesIO(b"HTTP/1.1 200 Connection established\r\n\r\n")
        tls_socket = MagicMock()
        tls_socket.version.return_value = "TLSv1.3"
        tls_socket.makefile.return_value = BytesIO(b"HTTP/1.1 200 OK\r\n\r\n")
        with patch("webdiag.connect_addresses", return_value=([attempt], connection)), \
                patch("webdiag.ssl.create_default_context") as tls:
            wrap = tls.return_value.wrap_socket
            wrap.return_value.__enter__.return_value = tls_socket
            result = webdiag.check(MOCK_URL, "프록시", proxy=proxy)
        wrap.assert_called_once_with(connection, server_hostname="webdiag.example")
        self.assertEqual(result["proxy"]["tunnel"]["status"], "connected")
        self.assertEqual(result["http"]["status_code"], 200)

    def test_run_dns_uses_separate_family_results(self):
        records = [{"type": "A", "status": "answered", "ips": [BASE_IP], "duration_ms": 2},
                   {"type": "AAAA", "status": "query_error", "ips": [], "duration_ms": 4, "error": "test code"}]
        with patch("webdiag_runs.subprocess.run") as run:
            run.return_value.stdout = json.dumps(records)
            result = webdiag_runs.query_dns("webdiag.example", OTHER_IP)
        self.assertEqual(result["records"], records)
        self.assertEqual(run.call_args.kwargs["env"]["WEBDIAG_QUERY_NAME"], "webdiag.example.")
        self.assertEqual(run.call_args.kwargs["env"]["WEBDIAG_DNS_SERVER"], OTHER_IP)

    def test_watch_exports_confirmed_failure_recovery_and_ignores_single_failure(self):
        results = [mock_result("음영", http=code) for code in (200, 502, 200, 502, 502, 502, 200)]
        for number, result in enumerate(results):
            result["checked_at"] = f"2026-12-01T15:00:0{number}+09:00"
            result["duration_ms"] = number + 1
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "run"
            with patch("webdiag_runs.webdiag.check", side_effect=results), patch("webdiag_runs.sleep"), \
                    redirect_stdout(StringIO()):
                status = webdiag.main(["watch", MOCK_URL, "--output", str(output), "--count", "7"])
            summary = json.loads((output / "summary.json").read_text(encoding="utf-8"))
            self.assertEqual(status, 0)
            self.assertEqual(summary["sample_count"], 7)
            self.assertEqual(len(summary["incidents"]), 1)
            incident = summary["incidents"][0]
            self.assertEqual(incident["last_normal"], results[2]["checked_at"])
            self.assertEqual(incident["first_failure"], results[3]["checked_at"])
            self.assertEqual(incident["confirmed_at"], results[4]["checked_at"])
            self.assertEqual(incident["failure_count"], 3)
            self.assertEqual(incident["recovered_at"], results[6]["checked_at"])
            for filename in ("normal-to-failure", "failure-to-recovery"):
                with ZipFile(output / "incident-001" / f"{filename}.zip") as archive:
                    self.assertIn("연속 실패 표본  3회", archive.read("handoff.txt").decode("utf-8"))
                    self.assertNotIn(b"demo-secret", archive.read("summary.json"))
            self.assertNotIn("demo-secret", (output / "index.html").read_text(encoding="utf-8"))
            self.assertEqual(len((output / "samples.jsonl").read_text(encoding="utf-8").splitlines()), 7)

    def test_watch_preserves_open_incident_when_stopped(self):
        failure = mock_result("검사", http=503)
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "run"
            with patch("webdiag_runs.webdiag.check", side_effect=[failure, failure, KeyboardInterrupt]), \
                    patch("webdiag_runs.sleep"), redirect_stdout(StringIO()):
                status = webdiag.main(["watch", MOCK_URL, "--output", str(output)])
            summary = json.loads((output / "summary.json").read_text(encoding="utf-8"))
            self.assertEqual(status, 130)
            self.assertEqual(summary["status"], "interrupted")
            self.assertIsNone(summary["incidents"][0]["last_normal"])
            self.assertIsNone(summary["incidents"][0]["recovered_at"])
            self.assertFalse((output / "incident-001" / "normal-to-failure.zip").exists())

    def test_watch_can_expect_a_specific_http_code(self):
        self.assertTrue(webdiag_runs.assessment(mock_result("검사", http=401), [401])["healthy"])
        self.assertFalse(webdiag_runs.assessment(mock_result("검사", http=200), [401])["healthy"])

    def test_diagnose_writes_conditions_without_query_in_shared_reports(self):
        direct, pinned, proxy = (mock_result("검사", http=code) for code in (502, 200, 200))
        for result in (direct, pinned, proxy):
            result["resolution"]["host"] = "webdiag.example"
        pinned["connect_ip"] = BASE_IP
        proxy["proxy"] = {"endpoint": f"http://{OTHER_IP}:3128/", "tunnel": {"status": "connected", "status_code": 200}}
        records = [{"type": "A", "status": "answered", "ips": [OTHER_IP], "duration_ms": 1.0}]
        dns = {"status": "observed", "server": BASE_IP, "records": records}
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "run"
            with patch("webdiag_runs.webdiag.check", side_effect=[direct, pinned, proxy]) as check, \
                    patch("webdiag_runs.query_dns", return_value=dns), redirect_stdout(StringIO()):
                status = webdiag.main(["diagnose", MOCK_URL, "--output", str(output), "--dns-server", BASE_IP,
                                       "--connect-ip", BASE_IP, "--proxy", f"http://{OTHER_IP}:3128"])
            self.assertEqual(status, 0)
            self.assertEqual(check.call_args_list[1].kwargs["connect_ip"], BASE_IP)
            self.assertEqual(check.call_args_list[2].kwargs["proxy"].host, OTHER_IP)
            summary = json.loads((output / "summary.json").read_text(encoding="utf-8"))
            self.assertEqual([item["http_status"] for item in summary["conditions"]], [502, 200, 200])
            self.assertIn("주소 집합이 다릅니다", " ".join(summary["findings"]))
            for filename in ("index.html", "summary.json"):
                self.assertNotIn("demo-secret", (output / filename).read_text(encoding="utf-8"))
            self.assertIn("demo-secret", (output / "direct.json").read_text(encoding="utf-8"))

    def test_advanced_gateway_accepts_timeout_and_refusal_during_backend_stop(self):
        healthy = {"upstream_http": 200}
        for error in ("TimeoutError", "ConnectionRefusedError"):
            with self.subTest(error=error):
                failed = {"upstream_error": error}
                self.assertTrue(gateway_transition_observed([healthy, failed, failed, healthy]))
        self.assertFalse(gateway_transition_observed([healthy, healthy, healthy, healthy]))
        unexpected = {"upstream_error": "PermissionError"}
        self.assertFalse(gateway_transition_observed([healthy, unexpected, unexpected, healthy]))

    def test_case_preserves_attempts_and_updates_single_handoff(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            folder = root / "case"
            with redirect_stdout(StringIO()):
                self.assertEqual(webdiag.main(["case", "init", MOCK_URL, "--title", "웹 <검사>",
                                               "--output", str(folder), "--expect-status", "200"]), 0)
                for number, (phase, code) in enumerate((("baseline", 502), ("baseline", 200), ("incident", 502),
                                                         ("recovery", 503), ("recovery", 200)), 1):
                    evidence = root / f"{number}.json"
                    webdiag.save_json(evidence, mock_result(f"표본 {number}", http=code))
                    self.assertEqual(webdiag.main(["case", "capture", str(folder), phase, "--from-json", str(evidence)]), 0)
                self.assertEqual(webdiag.main(["case", "report", str(folder)]), 0)
            summary = json.loads((folder / "summary.json").read_text(encoding="utf-8"))
            self.assertEqual(len(summary["samples"]), 5)
            self.assertEqual(summary["comparisons"]["기준 → 장애 시점"]["first_difference"], "http")
            self.assertIsNone(summary["comparisons"]["기준 → 최근 복구 검사"]["first_difference"])
            self.assertIn("최근 복구 검사에서 정상 HTTP 기준 충족", summary["status"])
            self.assertTrue(any("게이트웨이" in check for check in summary["next_checks"]))
            self.assertEqual(len(list((folder / "captures").glob("*.json"))), 5)
            with ZipFile(folder / "handoff.zip") as archive:
                self.assertEqual(set(archive.namelist()), {"handoff.txt", "index.html", "summary.json"})
                for name in archive.namelist():
                    self.assertNotIn(b"demo-secret", archive.read(name))
                self.assertIn("웹 &lt;검사&gt;", archive.read("index.html").decode("utf-8"))
            self.assertIn("demo-secret", (folder / "captures" / "000002-baseline.json").read_text(encoding="utf-8"))

    def test_case_rejects_unmatched_url_and_out_of_order_capture(self):
        with tempfile.TemporaryDirectory() as temp:
            folder = Path(temp) / "case"
            evidence = Path(temp) / "probe.json"
            with redirect_stdout(StringIO()), redirect_stderr(StringIO()):
                self.assertEqual(webdiag.main(["case", "init", MOCK_URL, "--output", str(folder)]), 0)
                webdiag.save_json(evidence, mock_result("검사"))
                capture = ["case", "capture", str(folder)]
                from_json = ["--from-json", str(evidence)]
                self.assertEqual(webdiag.main([*capture, "incident", *from_json]), 1)
                self.assertEqual(webdiag.main([*capture, "baseline", *from_json]), 0)
                self.assertEqual(webdiag.main([*capture, "recovery", *from_json]), 1)
                webdiag.save_json(evidence, mock_result("검사", url=MOCK_URL.replace("demo-secret", "other")))
                self.assertEqual(webdiag.main([*capture, "incident", *from_json]), 1)
                webdiag.save_json(evidence, mock_result("검사", http=502))
                self.assertEqual(webdiag.main([*capture, "incident", *from_json]), 0)
                self.assertEqual(webdiag.main([*capture, "baseline", *from_json]), 1)
            self.assertEqual(len(list((folder / "captures").glob("*.json"))), 2)

    def test_case_diagnosis_and_action_notes_share_one_handoff(self):
        with tempfile.TemporaryDirectory() as temp, redirect_stdout(StringIO()) as stdout:
            root = Path(temp)
            folder = root / "case-dns"
            self.assertEqual(webdiag.main(["case", "init", MOCK_URL, "--output", str(folder)]), 0)
            baseline = root / "baseline.json"
            webdiag.save_json(baseline, mock_result("기준"))
            self.assertEqual(webdiag.main(["case", "capture", str(folder), "baseline", "--from-json", str(baseline)]), 0)
            direct = webdiag.new_result(MOCK_URL, "DNS 실패", webdiag.parse_url(MOCK_URL), None)
            direct["resolution"].update(status="resolution_error", host="webdiag.example", code=11001)
            pinned = mock_result("지정 IP 성공")
            pinned["resolution"]["host"] = "webdiag.example"
            pinned["connect_ip"] = BASE_IP
            incident = root / "incident.json"
            webdiag.save_json(incident, direct)
            self.assertEqual(webdiag.main(["case", "capture", str(folder), "incident", "--from-json", str(incident)]), 0)
            with patch("webdiag.check", side_effect=[direct, pinned]) as checks:
                self.assertEqual(webdiag.main(["case", "diagnose", str(folder), "--connect-ip", BASE_IP]), 0)
            self.assertEqual([call.args[0] for call in checks.call_args_list], [MOCK_URL, MOCK_URL])
            self.assertEqual(webdiag.main(["case", "note", str(folder), "--sample", "2", "--action", "DNS 응답 대조",
                                           "--observation", "지정 IP에서 HTTP 200", "--evidence", "조건별 재검사 #1"]), 0)
            self.assertEqual(webdiag.main(["case", "report", str(folder)]), 0)
            self.assertEqual(webdiag.main(["case", "list", str(root)]), 0)
            self.assertIn("case-dns | 웹 접속 장애 | 장애 관측 · 복구 검사 대기 | 2 | 1 | 1", stdout.getvalue())
            with ZipFile(folder / "handoff.zip") as archive:
                summary = json.loads(archive.read("summary.json"))
                self.assertEqual(summary["diagnoses"][0]["ref_sample"], 2)
                self.assertEqual(summary["diagnoses"][0]["conditions"][1]["http_status"], 200)
                self.assertEqual(summary["operator_notes"][0]["evidence"], "조건별 재검사 #1")
                report = archive.read("handoff.txt").decode("utf-8")
                self.assertIn("Windows 이름 해석 경로부터 대조하세요", report)
                self.assertIn("담당자 조치 및 확인 근거", report)
                self.assertTrue(all(b"demo-secret" not in archive.read(name) for name in archive.namelist()))

    def test_case_attach_checks_full_url_and_saved_records_stay_portable(self):
        with tempfile.TemporaryDirectory() as temp, redirect_stdout(StringIO()), redirect_stderr(StringIO()):
            root = Path(temp)
            folder = root / "case-attach"
            diagnosis = root / "diagnose"
            diagnosis.mkdir()
            baseline = root / "baseline.json"
            direct = mock_result("정상")
            direct["version"] = "1.0.0"
            direct["resolution"]["host"] = "webdiag.example"
            webdiag.save_json(baseline, direct)
            self.assertEqual(webdiag.main(["case", "init", MOCK_URL, "--output", str(folder)]), 0)
            self.assertEqual(webdiag.main(["case", "capture", str(folder), "baseline", "--from-json", str(baseline)]), 0)
            webdiag.save_json(diagnosis / "direct.json", direct)
            dns = {"status": "observed", "server": BASE_IP, "records": [
                {"type": "A", "status": "answered", "ips": [OTHER_IP], "duration_ms": 2.0}]}
            webdiag.save_json(diagnosis / "dns.json", dns)
            attach = ["case", "attach", str(folder), str(diagnosis)]
            self.assertEqual(webdiag.main([*attach, "--sample", "99"]), 1)
            webdiag.save_json(diagnosis / "direct.json", {**direct, "url": MOCK_URL.replace("demo-secret", "other")})
            self.assertEqual(webdiag.main(attach), 1)
            webdiag.save_json(diagnosis / "direct.json", direct)
            self.assertEqual(webdiag.main(attach), 0)
            (diagnosis / "direct.json").unlink()
            self.assertEqual(webdiag.main(["case", "report", str(folder)]), 0)
            summary = json.loads((folder / "summary.json").read_text(encoding="utf-8"))
            self.assertEqual(len(summary["diagnoses"]), 1)
            self.assertEqual(summary["diagnoses"][0]["dns"]["records"][0]["ips"], [OTHER_IP])

    def test_html_escapes_report_content(self):
        self.assertIn("&lt;script&gt;", webdiag_runs.table(("값",), [("<script>",)]))
        self.assertNotIn("<script>", webdiag_runs.table(("값",), [("<script>",)]))


class TestHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, format, *args):
        pass


@contextmanager
def local_server(port, handler=TestHandler, tls_context=None):
    with HTTPServer(("127.0.0.1", port), handler) as server:
        if tls_context is not None:
            server.socket = tls_context.wrap_socket(server.socket, server_side=True)
        worker = Thread(target=server.serve_forever)
        worker.start()
        try:
            yield server.server_port
        finally:
            server.shutdown()
            worker.join()


def command_result(args, timeout):
    try:
        result = subprocess.run(args, capture_output=True, encoding="utf-8", errors="replace", timeout=timeout)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {"exit_code": None, "stdout": "", "stderr": type(exc).__name__}
    return {"exit_code": result.returncode, "stdout": result.stdout.strip(), "stderr": result.stderr.strip()}


def test_net_connection(port):
    script = (
        "[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)\n"
        f"$test = Test-NetConnection -ComputerName 127.0.0.1 -Port {port} "
        "-InformationLevel Detailed -WarningAction SilentlyContinue\n"
        "[pscustomobject]@{ RemoteAddress = [string]$test.RemoteAddress; RemotePort = $test.RemotePort; "
        "InterfaceAlias = $test.InterfaceAlias; SourceAddress = [string]$test.SourceAddress; "
        "TcpTestSucceeded = $test.TcpTestSucceeded } | ConvertTo-Json -Compress"
    )
    result = command_result(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script], 20)
    try:
        result["observation"] = json.loads(result["stdout"])
    except ValueError:
        result["observation"] = {}
    return result


def curl_check(url):
    result = command_result(["curl.exe", "-q", "--noproxy", "*", "--http1.1", "--connect-timeout", "4",
                             "--max-time", "8", "--silent", "--show-error", "--output", "NUL",
                             "--write-out", "%{http_code} %{remote_ip} %{local_ip}", "--", url], 12)
    fields = result["stdout"].split()
    result["http_status"] = int(fields[0]) if fields and fields[0].isdigit() and fields[0] != "000" else None
    return result


def record_loopback_state(output, url, port, name, label):
    result = webdiag.check(url, label)
    webdiag.save_json(output / f"{name}.json", result)
    manual = {"Test-NetConnection": test_net_connection(port), "curl.exe": curl_check(url)}
    attempts = result["tcp"]["attempts"]
    outcome = attempts[0]["status"] if attempts else result["tcp"]["status"]
    print(f"{label} | WebDiag TCP {outcome}, HTTP {result['http'].get('status_code')} | "
          f"Test-NetConnection {manual['Test-NetConnection']['observation'].get('TcpTestSucceeded')} | "
          f"curl 종료 {manual['curl.exe']['exit_code']}, HTTP {manual['curl.exe']['http_status']}", flush=True)
    return result, manual


def verify_loopback(output):
    results = {}
    manual = {}
    with local_server(0) as port:
        url = f"http://127.0.0.1:{port}/health?case=local-verification"
        results["normal"], manual["normal"] = record_loopback_state(output, url, port, "normal", "정상")
    results["stopped"], manual["stopped"] = record_loopback_state(output, url, port, "stopped", "서버 중단")
    with local_server(port):
        results["recovered"], manual["recovered"] = record_loopback_state(output, url, port, "recovered", "복구")
    for earlier, later in (("normal", "stopped"), ("stopped", "recovered")):
        report = webdiag.make_report(results[earlier], results[later])
        (output / f"{earlier}-to-{later}.txt").write_text(report, encoding="utf-8")
    webdiag.save_json(output / "windows-tools.json", manual)

    probe_passed = (
        [results[name]["http"].get("status_code") for name in ("normal", "stopped", "recovered")] == [200, None, 200]
        and [item["status"] for item in results["stopped"]["tcp"]["attempts"]] == ["refused"]
        and results["stopped"]["http"]["status"] == "skipped"
    )
    tnc = [manual[name]["Test-NetConnection"] for name in ("normal", "stopped", "recovered")]
    curls = [manual[name]["curl.exe"] for name in ("normal", "stopped", "recovered")]
    manual_passed = (
        [item["observation"].get("TcpTestSucceeded") for item in tnc] == [True, False, True]
        and all(item["exit_code"] == 0 and not item["stderr"] for item in tnc)
        and [item["http_status"] for item in curls] == [200, None, 200]
        and [item["exit_code"] for item in curls] == [0, 7, 0]
    )
    print(f"루프백 전환 {'통과' if probe_passed else '미충족'} | 수동 대조 {'통과' if manual_passed else '미충족'}")
    return probe_passed and manual_passed


def verify_https(output, url):
    result = webdiag.check(url, "실제 HTTPS")
    manual = curl_check(url)
    webdiag.save_json(output / "https.json", result)
    webdiag.save_json(output / "https-curl.json", manual)
    status = result["http"].get("status_code")
    webdiag_passed = result["tls"]["status"] == "verified" and status is not None
    comparison_passed = webdiag_passed and manual["exit_code"] == 0 and manual["http_status"] == status
    stages = " | ".join(webdiag.stage_text(result, stage) for stage in webdiag.STAGES)
    print(f"WebDiag HTTPS {'통과' if webdiag_passed else '미충족'} | {stages}")
    print(f"HTTPS curl 대조 {'통과' if comparison_passed else '미충족'} | "
          f"curl 종료 {manual['exit_code']}, HTTP {manual['http_status']}")
    return comparison_passed


def gateway_transition_observed(events):
    if len(events) < 4:
        return False
    normal, first_failure, second_failure, recovered = events[:4]
    expected_errors = {"ConnectionRefusedError", "TimeoutError"}
    return (normal.get("upstream_http") == recovered.get("upstream_http") == 200
            and all(event.get("upstream_error") in expected_errors for event in (first_failure, second_failure)))


def advanced_outcomes(run, proxy_port):
    watch = run / "watch"
    samples = [json.loads(line)["sample"] for line in (watch / "samples.jsonl").read_text(encoding="utf-8").splitlines()]
    incidents = json.loads((watch / "summary.json").read_text(encoding="utf-8"))["incidents"]
    upstream_events = json.loads((run / "gateway-events.json").read_text(encoding="utf-8"))
    conditions = json.loads((run / "diagnose" / "summary.json").read_text(encoding="utf-8"))["conditions"]
    watch_ok = ([item["http_status"] for item in samples] == [200, 502, 502, 200]
                and all(item["stage_ms"]["tcp"] is not None for item in samples)
                and gateway_transition_observed(upstream_events)
                and len(incidents) == 1 and incidents[0]["first_stage"] == "http"
                and incidents[0]["failure_count"] == 2 and incidents[0]["recovered_at"] is not None
                and all((watch / "incident-001" / f"{stem}.zip").is_file()
                        for stem in ("normal-to-failure", "failure-to-recovery")))
    proxy_attempts = webdiag.load_result(run / "diagnose" / "proxy.json")["tcp"]["attempts"]
    diagnose_ok = ([item["http_status"] for item in conditions] == [200, 200, 200]
                   and conditions[-1]["proxy"] == f"http://127.0.0.1:{proxy_port}/"
                   and len(proxy_attempts) == 1 and proxy_attempts[0].get("peer_port") == proxy_port)
    return watch_ok, diagnose_ok


def verify_advanced(output):
    run = Path(tempfile.mkdtemp(prefix="advanced-", dir=output))
    upstream_events = []

    class Gateway(TestHandler):
        def do_GET(self):
            with closing(http.client.HTTPConnection("127.0.0.1", backend_port, timeout=2)) as upstream:
                try:
                    upstream.request("GET", "/health")
                    status = upstream.getresponse().status
                    upstream_events.append({"upstream_http": status})
                except (OSError, http.client.HTTPException) as exc:
                    status = 502
                    upstream_events.append({"upstream_error": type(exc).__name__, "code": getattr(exc, "winerror", None)})
            self.send_response(status)
            self.send_header("Content-Length", "0")
            self.end_headers()

    class FixtureProxy(TestHandler):
        def do_GET(self):
            if self.path != target_url:
                self.send_error(403)
                return
            with closing(http.client.HTTPConnection("127.0.0.1", gateway_port, timeout=2)) as selected:
                selected.request("GET", "/health?case=advanced")
                status = selected.getresponse().status
            self.send_response(status)
            self.send_header("Content-Length", "0")
            self.end_headers()

    with ExitStack() as listeners, ExitStack() as backend:
        backend_port = backend.enter_context(local_server(0))
        gateway_port = listeners.enter_context(local_server(0, Gateway))
        proxy_port = listeners.enter_context(local_server(0, FixtureProxy))
        target_url = f"http://127.0.0.1:{gateway_port}/health?case=advanced"
        gaps = iter(("stop", "hold", "restore"))

        def change_backend(_delay):
            action = next(gaps)
            if action == "stop":
                backend.close()
            elif action == "restore":
                backend.enter_context(local_server(backend_port))

        with patch("webdiag_runs.sleep", side_effect=change_backend):
            watch_code = webdiag.main(["watch", target_url, "--count", "4", "--interval", "1",
                                       "--output", str(run / "watch")])
        diagnose_code = webdiag.main(["diagnose", target_url, "--connect-ip", "127.0.0.1", "--proxy",
                                      f"http://127.0.0.1:{proxy_port}", "--output", str(run / "diagnose")])
    webdiag.save_json(run / "gateway-events.json", upstream_events)
    watch_ok, diagnose_ok = advanced_outcomes(run, proxy_port)
    watch_ok = watch_code == 0 and watch_ok
    diagnose_ok = diagnose_code == 0 and diagnose_ok
    print(f"반복 검사·인계 {'통과' if watch_ok else '미충족'} | 조건 대조 {'통과' if diagnose_ok else '미충족'}")
    print(f"실측 자료  {run}")
    return watch_ok and diagnose_ok


def write_example(path):
    baseline = mock_result("기준망 (모의)")
    current = mock_result("장애망 (모의)", tcp="timeout")
    current["checked_at"] = "2026-11-25T15:05:00+09:00"
    current["tcp"]["attempts"][0]["code"] = 10060
    path.write_text(webdiag.make_report(baseline, current, simulated=True), encoding="utf-8")
    print(f"모의 예시 저장  {path}")


def main():
    parser = argparse.ArgumentParser(description="WebDiag 검증")
    parser.add_argument("--loopback", action="store_true", help="Windows 루프백 HTTP 및 수동 명령 검증")
    parser.add_argument("--advanced", action="store_true", help="로컬 게이트웨이 502·복구, 반복 검사, 명시적 프록시 실측")
    parser.add_argument("--preflight", metavar="BASELINE_JSON", type=Path, help="지정 DNS와 로컬 HTTPS CONNECT 실측")
    parser.add_argument("--https", metavar="URL", help="실제 HTTPS와 curl.exe 대조")
    parser.add_argument("--output", type=Path, default=Path("verification"), help="실제 검증 증거 저장 폴더")
    parser.add_argument("--example", type=Path, help="모의 인계 예시를 지정한 파일에 생성")
    args = parser.parse_args()
    if args.https and webdiag.parse_url(args.https).scheme != "https":
        parser.error("--https에는 HTTPS URL을 입력하세요.")
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(OfflineTests)
    passed = unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful()
    if args.example:
        write_example(args.example)
    if args.loopback or args.https or args.advanced or args.preflight:
        args.output.mkdir(parents=True, exist_ok=True)
    if args.loopback:
        try:
            passed = verify_loopback(args.output) and passed
        except OSError as exc:
            print(f"루프백 검증 오류  {exc}")
            passed = False
    if args.https:
        passed = verify_https(args.output, args.https) and passed
    if args.advanced:
        try:
            passed = verify_advanced(args.output) and passed
        except OSError as exc:
            print(f"반복 검사·조건 대조 실측 오류  {exc}")
            passed = False
    if args.preflight:
        import verify_preflight

        try:
            passed = verify_preflight.run_preflight(args.preflight, args.output, local_server) and passed
        except (OSError, ValueError, KeyError) as exc:
            print(f"배포 전 실측 오류  {exc}")
            passed = False
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
