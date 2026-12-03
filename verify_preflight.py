"""Run release preflight checks for DNS and an isolated TLS CONNECT fixture."""

from contextlib import contextmanager
import json
import os
from pathlib import Path
import select
import socket
from socketserver import StreamRequestHandler, ThreadingTCPServer
import ssl
import subprocess
from tempfile import TemporaryDirectory, mkdtemp
from threading import Thread
from unittest.mock import patch

import webdiag


CERTIFICATE_SCRIPT = r"""
$ErrorActionPreference = 'Stop'
$parameters = [Security.Cryptography.CngKeyCreationParameters]::new()
$parameters.ExportPolicy = [Security.Cryptography.CngExportPolicies]::AllowPlaintextExport
$length = [Security.Cryptography.CngProperty]::new('Length', [BitConverter]::GetBytes(2048), 0)
$parameters.Parameters.Add($length)
$key = [Security.Cryptography.CngKey]::Create([Security.Cryptography.CngAlgorithm]::Rsa, $null, $parameters)
try {
    $rsa = [Security.Cryptography.RSACng]::new($key)
    try {
        $request = [Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=localhost', $rsa,
            [Security.Cryptography.HashAlgorithmName]::SHA256, [Security.Cryptography.RSASignaturePadding]::Pkcs1)
        $san = [Security.Cryptography.X509Certificates.SubjectAlternativeNameBuilder]::new()
        $san.AddDnsName('localhost')
        $request.CertificateExtensions.Add($san.Build())
        $cert = $request.CreateSelfSigned([DateTimeOffset]::UtcNow.AddMinutes(-5), [DateTimeOffset]::UtcNow.AddDays(1))
        try {
            $der = $cert.Export([Security.Cryptography.X509Certificates.X509ContentType]::Cert)
            $pkcs8 = $key.Export([Security.Cryptography.CngKeyBlobFormat]::Pkcs8PrivateBlob)
            $certPem = [Convert]::ToBase64String($der, 'InsertLineBreaks')
            $keyPem = [Convert]::ToBase64String($pkcs8, 'InsertLineBreaks')
            [IO.File]::WriteAllText($env:WEBDIAG_TEST_CERT, "-----BEGIN CERTIFICATE-----`n$certPem`n-----END CERTIFICATE-----`n")
            [IO.File]::WriteAllText($env:WEBDIAG_TEST_KEY, "-----BEGIN PRIVATE KEY-----`n$keyPem`n-----END PRIVATE KEY-----`n")
        } finally { $cert.Dispose() }
    } finally { $rsa.Dispose() }
} finally { $key.Dispose() }
"""


def create_test_certificate(certificate, key):
    subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", CERTIFICATE_SCRIPT],
                   env={**os.environ, "WEBDIAG_TEST_CERT": str(certificate), "WEBDIAG_TEST_KEY": str(key)},
                   check=True, capture_output=True, timeout=20)


def verify_dns(baseline, output):
    context = baseline.get("context", {})
    interface = context.get("route", {}).get("interface")
    servers = [server for item in context.get("interfaces", []) if item["name"] == interface
               for server in item.get("configured_dns_servers", []) if webdiag.absolute_ip(server)]
    if not servers:
        print("지정 DNS 미실행 | 기준 JSON에 선택 경로 인터페이스의 DNS 서버가 없습니다.")
        return False
    server = next((address for address in servers if ":" not in address), servers[0])
    code = webdiag.main(["diagnose", baseline["url"], "--dns-server", server, "--output", str(output)])
    if code != 0:
        return False
    summary = json.loads((output / "summary.json").read_text(encoding="utf-8"))
    records = summary["dns"]["records"]
    system_ips = summary["conditions"][0]["resolved_ips"]
    passed = (bool(system_ips) and {record["type"] for record in records} == {"A", "AAAA"}
              and any(record["status"] == "answered" and record["ips"] for record in records))
    statuses = ", ".join(f"{r['type']} {r['status']}({len(r['ips'])})" for r in records) or "조회 결과 없음"
    print(f"지정 DNS {'통과' if passed else '미충족'} | Windows 주소 {len(system_ips)}개 | {statuses}")
    return passed


@contextmanager
def local_connect_proxy(upstream_port):
    class ConnectHandler(StreamRequestHandler):
        def handle(self):
            self.request.settimeout(5)
            try:
                request = self.rfile.readline(1024).split()
                valid_hosts = {f"localhost:{upstream_port}".encode(), f"127.0.0.1:{upstream_port}".encode()}
                if len(request) != 3 or request[0] != b"CONNECT" or request[1] not in valid_hosts:
                    self.request.sendall(b"HTTP/1.1 403 Forbidden\r\n\r\n")
                    return
                for _ in range(16):
                    if self.rfile.readline(4096) == b"\r\n":
                        break
                else:
                    return
                with socket.create_connection(("127.0.0.1", upstream_port), timeout=5) as upstream:
                    self.request.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
                    peers = {self.request: upstream, upstream: self.request}
                    while True:
                        ready, _, _ = select.select(list(peers), [], [], 5)
                        if not ready:
                            return
                        for stream in ready:
                            data = stream.recv(16384)
                            if not data:
                                return
                            peers[stream].sendall(data)
            except OSError:
                return

    with ThreadingTCPServer(("127.0.0.1", 0), ConnectHandler) as proxy:
        worker = Thread(target=proxy.serve_forever, args=(0.1,))
        worker.start()
        try:
            yield proxy.server_address[1]
        finally:
            proxy.shutdown()
            worker.join()


def verify_connect(output, local_server):
    with TemporaryDirectory(prefix="webdiag-tls-") as work:
        certificate = Path(work) / "localhost.pem"
        key = Path(work) / "localhost-key.pem"
        create_test_certificate(certificate, key)
        server_tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server_tls.load_cert_chain(certificate, key)
        client_tls = ssl.create_default_context(cafile=str(certificate))
        with local_server(0, tls_context=server_tls) as upstream_port, local_connect_proxy(upstream_port) as proxy_port:
            proxy = webdiag.parse_proxy(f"http://127.0.0.1:{proxy_port}")
            with patch("webdiag.ssl.create_default_context", return_value=client_tls):
                positive = webdiag.check(f"https://localhost:{upstream_port}/health", "CONNECT 정상 인증서", proxy=proxy)
                negative = webdiag.check(f"https://127.0.0.1:{upstream_port}/health", "CONNECT 호스트명 불일치", proxy=proxy)
    webdiag.save_json(output / "connect.json", positive)
    webdiag.save_json(output / "connect-wrong-host.json", negative)
    positive_ok = (positive["proxy"]["tunnel"].get("status_code") == 200
                   and positive["tls"]["status"] == "verified" and positive["http"].get("status_code") == 200
                   and positive["tcp"]["attempts"][-1].get("peer_port") == proxy_port)
    negative_ok = (negative["proxy"]["tunnel"].get("status_code") == 200
                   and negative["tls"]["status"] == "certificate_error" and negative["http"]["status"] == "skipped")
    print(f"HTTPS CONNECT {'통과' if positive_ok and negative_ok else '미충족'} | "
          f"정상 HTTP {positive['http'].get('status_code')} | 호스트명 불일치 {negative['tls']['status']}")
    return positive_ok and negative_ok


def run_preflight(baseline_path, parent, local_server):
    baseline = webdiag.load_result(baseline_path)
    output = Path(mkdtemp(prefix="preflight-", dir=parent))
    dns_ok = verify_dns(baseline, output / "dns")
    try:
        connect_ok = verify_connect(output, local_server)
    except subprocess.CalledProcessError as exc:
        detail = exc.stderr.decode(errors="replace").strip() if exc.stderr else ""
        print(f"HTTPS CONNECT 인증서 생성 오류 | 코드 {exc.returncode} {detail}")
        connect_ok = False
    except (OSError, subprocess.SubprocessError) as exc:
        print(f"HTTPS CONNECT 실측 오류 | {exc}")
        connect_ok = False
    print(f"실측 자료  {output}")
    return dns_ok and connect_ok
