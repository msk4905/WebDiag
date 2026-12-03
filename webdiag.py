"""Collect and compare direct web connectivity observations."""

import argparse
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from datetime import datetime
import errno
import http.client
import ipaddress
import json
import os
from pathlib import Path
import socket
import ssl
import subprocess
import sys
from tempfile import NamedTemporaryFile
from time import perf_counter
from urllib.parse import quote, urlsplit, urlunsplit
from zipfile import ZIP_DEFLATED, ZipFile


VERSION = "1.0.0"
RESULT_VERSIONS = ("0.2", "0.9.0", "1.0", "1.1", "1.1.0", VERSION)
STAGES = ("resolution", "tcp", "tls", "http")
STAGE_NAMES = dict(zip(STAGES, ("이름 해석", "TCP", "TLS", "HTTP")))
STATUS = {
    "resolved": "해석 성공", "literal": "IP 주소 직접 입력", "resolution_error": "해석 실패",
    "connected": "연결 성공", "failed": "연결 실패", "refused": "연결 거부",
    "timeout": "시간 초과", "permission_denied": "권한 오류", "socket_error": "소켓 오류",
    "verified": "인증서 검증 성공", "certificate_error": "인증서 검증 실패",
    "tls_error": "TLS 오류", "response": "응답 수신", "http_error": "HTTP 오류",
    "skipped": "미실행", "not_applicable": "해당 없음 (HTTP URL)",
}

CONTEXT_SCRIPT = r"""
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$context = [ordered]@{ status = 'collected'; responding_dns_server = $null }
try {
    $context.interfaces = @(
    foreach ($nic in [Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()) {
        if ($nic.OperationalStatus -ne 'Up') { continue }
        $properties = $nic.GetIPProperties()
        $addresses = @($properties.UnicastAddresses | ForEach-Object { $_.Address.ToString() })
        if ($addresses.Count -eq 0) { continue }
        [pscustomobject]@{
            name = $nic.Name
            addresses = $addresses
            configured_dns_servers = @($properties.DnsAddresses | ForEach-Object { $_.ToString() })
            gateways = @($properties.GatewayAddresses | ForEach-Object { $_.Address.ToString() })
        }
    }
    )
} catch {
    $context.interfaces = @()
    $context.status = 'error'
    $context.detail = $_.Exception.Message
}
try {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    $context.elevated = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
} catch { $context.elevated = $null }
try {
    $proxy = Get-ItemProperty -LiteralPath 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
    $context.proxy = [ordered]@{
        status = 'collected'
        user_manual_proxy = [bool]$proxy.ProxyEnable
        user_pac_url_configured = [bool]$proxy.AutoConfigURL
        proxy_env_configured = [bool]($env:HTTP_PROXY -or $env:HTTPS_PROXY -or $env:ALL_PROXY)
    }
} catch { $context.proxy = @{ status = 'unavailable' } }
$target = $env:WEBDIAG_ROUTE_TARGET
$context.route = [ordered]@{ status = 'skipped' }
if ($target) {
    $context.route = [ordered]@{ status = 'unavailable'; target_ip = $target }
    try {
        $selection = Find-NetRoute -RemoteIPAddress $target
        $route = $selection | Where-Object { $_.PSObject.Properties['DestinationPrefix'] } | Select-Object -First 1
        $source = $selection | Where-Object { $_.PSObject.Properties['IPAddress'] } | Select-Object -First 1
        if ($route) {
            $next = $route.NextHop
            $neighborIp = if ($next -in @('0.0.0.0', '::')) { $target } else { $next }
            $context.route = [ordered]@{
                status = 'collected'; target_ip = $target; interface = $route.InterfaceAlias
                source_ip = $source.IPAddress; prefix = $route.DestinationPrefix; next_hop = $next
                neighbor_ip = $neighborIp; neighbor_status = 'unavailable'; neighbor_state = $null
            }
            try {
                $neighbor = Get-NetNeighbor -InterfaceIndex $route.InterfaceIndex -IPAddress $neighborIp | Select-Object -First 1
                $context.route.neighbor_status = if ($neighbor) { 'collected' } else { 'not_found' }
                if ($neighbor) { $context.route.neighbor_state = [string]$neighbor.State }
            } catch {
                if ($_.CategoryInfo.Category -eq 'ObjectNotFound') { $context.route.neighbor_status = 'not_found' }
            }
        }
    } catch { $context.route.detail = $_.Exception.Message }
}
ConvertTo-Json -InputObject $context -Depth 6 -Compress
"""


@dataclass(frozen=True)
class Target:
    scheme: str
    host: str
    port: int
    path: str
    query: str

    @property
    def authority(self):
        host = f"[{self.host}]" if ":" in self.host else self.host
        default_port = 443 if self.scheme == "https" else 80
        return host if self.port == default_port else f"{host}:{self.port}"

    @property
    def report_url(self):
        return urlunsplit((self.scheme, self.authority, self.path, "", ""))

    @property
    def request_target(self):
        return self.path + (f"?{self.query}" if self.query else "")


def parse_url(url):
    if url != url.strip() or any(ord(char) < 32 or ord(char) == 127 for char in url):
        raise ValueError("URL 양 끝의 공백과 제어 문자를 제거하세요.")
    try:
        parts = urlsplit(url)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise ValueError
        if parts.username is not None or parts.password is not None:
            raise ValueError
        host = parts.hostname
        if ":" in host:
            # Decode the URI's %25 zone separator for Windows sockets.
            host = str(ipaddress.IPv6Address(host.replace("%25", "%", 1)))
        else:
            host = host.encode("idna").decode("ascii")
            if any(not (char.isalnum() or char in "-._") for char in host):
                raise ValueError
        port = parts.port if parts.port is not None else (443 if parts.scheme == "https" else 80)
        if port == 0:
            raise ValueError
    except (ValueError, UnicodeError):
        raise ValueError("사용자 정보가 없는 올바른 HTTP 또는 HTTPS URL을 입력하세요.") from None
    path = quote(parts.path or "/", safe="/%:@!$&'()*+,;=-._~")
    query = quote(parts.query, safe="/%?:@!$&'()*+,;=-._~[]")
    return Target(parts.scheme, host, port, path, query)


def absolute_ip(address):
    try:
        return str(ipaddress.ip_address(address))
    except ValueError:
        return None


def endpoint_ip(sockaddr):
    ip = sockaddr[0]
    if len(sockaddr) == 4 and sockaddr[3] and "%" not in ip:
        return f"{ip}%{sockaddr[3]}"
    return ip


def endpoint_text(ip, port):
    return f"[{ip}]:{port}" if ":" in ip else f"{ip}:{port}"


@contextmanager
def measure(entry):
    started = perf_counter()
    try:
        yield
    finally:
        entry["duration_ms"] = round((perf_counter() - started) * 1000, 3)


def resolve_addresses(host, port):
    flags = socket.AI_NUMERICHOST if absolute_ip(host) else 0
    records = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM, flags=flags)
    return list(dict.fromkeys((family, sockaddr) for family, _, _, _, sockaddr in records))


def error_details(exc):
    return {"code": getattr(exc, "winerror", None) or getattr(exc, "errno", None),
            "detail": str(exc)}


def tcp_error_status(exc):
    code = getattr(exc, "winerror", None) or exc.errno
    if isinstance(exc, ConnectionRefusedError) or code in (errno.ECONNREFUSED, 10061):
        return "refused"
    if isinstance(exc, TimeoutError) or code in (errno.ETIMEDOUT, 10060):
        return "timeout"
    if isinstance(exc, PermissionError) or code in (errno.EPERM, errno.EACCES, 10013):
        return "permission_denied"
    return "socket_error"


def connect_addresses(addresses, timeout):
    attempts = []
    for family, sockaddr in addresses:
        attempt = {"ip": endpoint_ip(sockaddr), "port": sockaddr[1]}
        attempts.append(attempt)
        connection = None
        try:
            with measure(attempt):
                connection = socket.socket(family, socket.SOCK_STREAM)
                connection.settimeout(timeout)
                connection.connect(sockaddr)
                local = connection.getsockname()
                peer = connection.getpeername()
        except OSError as exc:
            if connection is not None:
                connection.close()
            attempt.update(status=tcp_error_status(exc), **error_details(exc))
            continue
        attempt.update(status="connected", source_ip=endpoint_ip(local), source_port=local[1],
                       peer_ip=endpoint_ip(peer), peer_port=peer[1])
        return attempts, connection
    return attempts, None


def collect_context(target_ip=None):
    sample_ip = ""
    if target_ip and "%" not in target_ip and not ipaddress.ip_address(target_ip).is_loopback:
        sample_ip = target_ip
    try:
        output = subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", CONTEXT_SCRIPT],
            capture_output=True, encoding="utf-8", errors="replace", timeout=12, check=True,
            env={**os.environ, "WEBDIAG_ROUTE_TARGET": sample_ip},
        )
        return json.loads(output.stdout)
    except (OSError, subprocess.SubprocessError, ValueError) as exc:
        return {"status": "error", "interfaces": [], "responding_dns_server": None,
                "detail": getattr(exc, "stderr", None) or type(exc).__name__}


def read_http_status(connection, target, forward_proxy=False):
    request_target = target.request_target
    if forward_proxy:
        request_target = f"{target.scheme}://{target.authority}{request_target}"
    request = (f"GET {request_target} HTTP/1.1\r\nHost: {target.authority}\r\n"
               f"User-Agent: WebDiag/{VERSION}\r\nConnection: close\r\n\r\n")
    connection.sendall(request.encode("ascii"))
    return read_response_headers(connection)


def read_response_headers(connection):
    with connection.makefile("rb") as response:
        for _ in range(10):
            line = response.readline(65537)
            if len(line) > 65536:
                raise http.client.LineTooLong("status line")
            fields = line.split(None, 2)
            if (len(fields) < 2 or fields[0] not in (b"HTTP/1.0", b"HTTP/1.1")
                    or len(fields[1]) != 3 or not fields[1].isdigit()):
                raise http.client.HTTPException("유효한 HTTP 상태 줄을 받지 못했습니다.")
            status = int(fields[1])
            if not 100 <= status <= 599:
                raise http.client.HTTPException("HTTP 상태 코드가 유효 범위를 벗어났습니다.")
            for _ in range(100):
                header = response.readline(65537)
                if not header:
                    raise http.client.IncompleteRead(b"")
                if len(header) > 65536:
                    raise http.client.LineTooLong("header line")
                if header in (b"\r\n", b"\n"):
                    break
            else:
                raise http.client.HTTPException("HTTP 응답 헤더가 줄 수 제한을 초과했습니다.")
            if status == 101 or status >= 200:
                return status
    raise http.client.HTTPException("중간 HTTP 응답이 제한을 초과했습니다.")


def new_result(url, label, target, connect_ip):
    return {
        "version": VERSION,
        "url": url,
        "label": label,
        "checked_at": datetime.now().astimezone().isoformat(timespec="seconds"),
        "connect_ip": connect_ip,
        "resolution": {"status": "skipped", "ips": [], "responding_dns_server": None},
        "tcp": {"status": "skipped", "attempts": []},
        "tls": {"status": "skipped" if target.scheme == "https" else "not_applicable"},
        "http": {"status": "skipped"},
    }


def parse_proxy(url):
    target = parse_url(url)
    parts = urlsplit(url)
    if target.scheme != "http" or parts.path not in ("", "/") or parts.query or parts.fragment:
        raise ValueError("프록시는 인증 정보와 경로가 없는 http://호스트:포트 형식이어야 합니다.")
    return target


def check(url, label, timeout=4, include_context=False, connect_ip=None, proxy=None):
    target = parse_url(url)
    if connect_ip is not None:
        connect_ip = absolute_ip(connect_ip)
        if not connect_ip:
            raise ValueError("--connect-ip에는 IPv4 또는 IPv6 주소를 입력하세요.")
    result = new_result(url, label, target, connect_ip)
    if proxy is not None:
        if connect_ip is not None:
            raise ValueError("프록시와 지정 IP 연결은 각각 실행하세요.")
        result["proxy"] = {"endpoint": proxy.report_url}
        if target.scheme == "https":
            result["proxy"]["tunnel"] = {"status": "skipped"}
    with measure(result):
        probe_connection(result, target, timeout, proxy)
    if include_context:
        attempts = result["tcp"]["attempts"]
        sampled_ip = peer_ip(result) or (attempts[0]["ip"] if attempts else None)
        result["context"] = collect_context(sampled_ip)
    return result


def probe_connection(result, target, timeout, proxy):
    endpoint = proxy or target
    resolution = result["resolution"]
    resolution["host"] = endpoint.host
    addresses = []
    with measure(resolution):
        try:
            addresses = resolve_addresses(endpoint.host, endpoint.port)
            if not addresses:
                raise socket.gaierror("Windows에서 대상 주소를 반환하지 않았습니다.")
        except socket.gaierror as exc:
            resolution.update(status="resolution_error", **error_details(exc))
        else:
            resolution.update(status="literal" if absolute_ip(endpoint.host) else "resolved",
                              ips=list(dict.fromkeys(endpoint_ip(address) for _, address in addresses)))
    if not addresses and result["connect_ip"] is None:
        return
    tcp = result["tcp"]
    with measure(tcp):
        if result["connect_ip"] is not None:
            try:
                addresses = resolve_addresses(result["connect_ip"], target.port)
            except socket.gaierror as exc:
                tcp.update(status="failed", **error_details(exc))
                return
        attempts, connection = connect_addresses(addresses, timeout)
        tcp.update(status="connected" if connection else "failed", attempts=attempts)
    if connection is None:
        return
    with ExitStack() as sockets:
        sockets.enter_context(connection)
        if proxy is not None and target.scheme == "https":
            tunnel = result["proxy"]["tunnel"]
            authority = endpoint_text(target.host, target.port)
            with measure(tunnel):
                try:
                    connection.sendall(f"CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n".encode("ascii"))
                    code = read_response_headers(connection)
                except (OSError, http.client.HTTPException) as exc:
                    tunnel.update(status="timeout" if isinstance(exc, TimeoutError) else "failed",
                                  **error_details(exc))
                    return
                tunnel.update(status="connected" if 200 <= code < 300 else "rejected", status_code=code)
                if tunnel["status"] != "connected":
                    return
        if target.scheme == "https":
            with measure(result["tls"]):
                try:
                    tls_context = ssl.create_default_context()
                    tls_host = target.host.split("%", 1)[0].rstrip(".")
                    connection = sockets.enter_context(tls_context.wrap_socket(connection, server_hostname=tls_host))
                except ssl.SSLCertVerificationError as exc:
                    result["tls"].update(status="certificate_error", verify_code=exc.verify_code,
                                         verify_message=exc.verify_message, **error_details(exc))
                    return
                except OSError as exc:
                    result["tls"].update(status="timeout" if isinstance(exc, TimeoutError) else "tls_error",
                                         **error_details(exc))
                    return
                result["tls"].update(status="verified", protocol=connection.version())
        with measure(result["http"]):
            try:
                if proxy is not None and target.scheme == "http":
                    code = read_http_status(connection, target, forward_proxy=True)
                else:
                    code = read_http_status(connection, target)
            except (OSError, http.client.HTTPException) as exc:
                result["http"].update(status="timeout" if isinstance(exc, TimeoutError) else "http_error",
                                      **error_details(exc))
            else:
                result["http"].update(status="response", status_code=code)


def peer_ip(result):
    return next((item["peer_ip"] for item in result["tcp"]["attempts"]
                 if item["status"] == "connected"), None)


def stage_signature(result, stage):
    observation = result[stage]
    status = observation["status"]
    if stage == "resolution":
        return status, frozenset(observation["ips"]), observation.get("code")
    if stage == "tcp":
        attempts = tuple((item["ip"], item["port"], item["status"], item.get("peer_ip"))
                         for item in observation["attempts"])
        return status, attempts, observation.get("code")
    if stage == "tls":
        return status, observation.get("protocol"), observation.get("verify_code")
    return status, observation.get("status_code")


def next_checks(baseline, current, difference):
    tests = current["tcp"]["attempts"]
    old_tests = baseline["tcp"]["attempts"]
    tested_ips = {item["ip"] for item in tests}
    old_ips = {item["ip"] for item in old_tests}
    peer = peer_ip(current)
    old_peer = peer_ip(baseline)
    tcp_status = current["tcp"]["status"]
    http_code = current["http"].get("status_code")
    checks = []
    if tested_ips and old_ips and (tested_ips != old_ips or (peer and old_peer and peer != old_peer)):
        checks.append("망별 이름 해석 결과와 연결 순서가 의도된 값인지 먼저 확인하세요. "
                      "양쪽 환경에서 같은 URL에 --connect-ip <같은-IP>를 지정해 다시 검사하세요. "
                      "HTTP Host와 HTTPS 인증서 검증에 쓰는 호스트명은 유지됩니다.")
    if current["resolution"]["status"] == "resolution_error":
        checks.append("URL 호스트명, Windows DNS 캐시·hosts, 활성 인터페이스의 DNS 설정을 "
                      "확인하고 Resolve-DnsName으로 응답을 확인하세요.")
    if tcp_status == "failed":
        statuses = {item["status"] for item in tests}
        if "timeout" in statuses:
            matched = any(item["status"] == "timeout" and item["ip"] == old_peer for item in tests)
            prefix = "기준 환경에서 연결된 같은 IP가 현재 시간 초과됐습니다. " if matched else ""
            checks.append(prefix + "대상 IP·포트까지의 경로, 방화벽·ACL 등 필터링 정책, "
                          "대상 서비스 상태를 확인하세요.")
        if "refused" in statuses:
            checks.append("대상 IP·포트의 서비스 실행 및 수신 대기 상태와 바인딩 주소를 확인하세요.")
        if "permission_denied" in statuses:
            checks.append("검사 PC의 실행 권한, Windows 방화벽 및 실행 환경의 네트워크 접근 정책을 확인하세요.")
        if not statuses or "socket_error" in statuses:
            checks.append("JSON의 소켓 오류 코드를 확인하고 대상 IP·포트를 Test-NetConnection으로 대조하세요.")
        route = current.get("context", {}).get("route", {})
        if route.get("neighbor_state") in ("Incomplete", "Unreachable"):
            checks.append("샘플 경로의 이웃 캐시에서 주소 확인이 완료되지 않았습니다. "
                          "선택된 인터페이스와 다음 홉의 연결을 확인하세요.")
    if current["tls"]["status"] == "certificate_error":
        checks.append("검사 PC의 시각, 인증서 호스트명·유효기간·신뢰 체인과 TLS 중간 장비 설정을 확인하세요.")
    if current["tls"]["status"] in ("tls_error", "timeout"):
        checks.append("대상 서비스의 TLS 설정과 핸드셰이크 로그를 확인하세요.")
    if current["http"]["status"] in ("http_error", "timeout"):
        checks.append("같은 URL과 대상 IP에서 curl.exe로 응답 헤더를 대조하고 서비스 응답 로그를 확인하세요.")
    if http_code == 502:
        checks.append("프록시·게이트웨이 로그와 업스트림 서비스 상태를 확인하세요.")
    elif http_code is not None and http_code >= 400:
        checks.append("응답을 생성한 웹 서비스의 요청 처리 상태와 로그를 확인하세요.")
    if not checks and difference is not None and baseline["http"]["status"] != "response" and http_code is not None:
        checks.append("이전 실패 시각의 대상 서비스 및 네트워크 기록을 확인하고 동일 조건에서 복구 상태를 재확인하세요.")
    proxy = current.get("context", {}).get("proxy", {})
    if any(proxy.get(field) for field in ("user_manual_proxy", "user_pac_url_configured", "proxy_env_configured")):
        checks.append("프록시 설정이 관측됐습니다. 브라우저에서 증상이 있으면 실제 적용된 프록시 경로를 확인하세요.")
    if not checks:
        checks.append("브라우저에서 증상이 지속되면 브라우저의 프록시와 이름 해석 설정을 직접 연결 결과와 대조하세요.")
    return checks


def stage_text(result, stage):
    entry = result[stage]
    text = STATUS[entry["status"]]
    if stage == "http" and entry["status"] == "response":
        return f"{entry['status_code']} {text}"
    if stage == "tls" and entry["status"] == "verified":
        return f"{text} ({entry['protocol']})"
    if stage == "tls" and entry.get("verify_code") is not None:
        message = " ".join(entry.get("verify_message", "").split())
        detail = f"검증 코드 {entry['verify_code']}"
        return f"{text} ({detail} · {message})" if message else f"{text} ({detail})"
    if stage == "tcp" and entry["status"] == "failed":
        statuses = ", ".join(dict.fromkeys(STATUS[item["status"]] for item in entry["attempts"]))
        if statuses:
            return f"{text} ({statuses})"
    if entry.get("code") is not None:
        return f"{text} (코드 {entry['code']})"
    return text


def difference_text(result, stage):
    summary = stage_text(result, stage)
    if stage == "resolution" and result[stage]["ips"]:
        return f"{summary} ({', '.join(result[stage]['ips'])})"
    if stage == "tcp" and result[stage]["attempts"]:
        attempts = ", ".join(f"{endpoint_text(item['ip'], item['port'])} {STATUS[item['status']]}"
                             for item in result[stage]["attempts"])
        return f"{summary} [{attempts}]"
    return summary


def report_side(role, result):
    label = " ".join(result["label"].split())
    timestamp = " ".join(result["checked_at"].split())
    addresses = ", ".join(result["resolution"]["ips"]) or "없음"
    lines = [f"{role} | {label} | {timestamp}", f"  해석 IP  {addresses}"]
    if result.get("connect_ip"):
        lines.append(f"  TCP 대상 지정  {result['connect_ip']}")
    attempts = result["tcp"]["attempts"]
    lines.append("  TCP 실제 시도" if attempts else "  TCP 실제 시도  없음")
    for attempt in attempts:
        endpoint = endpoint_text(attempt["ip"], attempt["port"])
        status = STATUS[attempt["status"]]
        if attempt["status"] == "connected":
            source = endpoint_text(attempt["source_ip"], attempt["source_port"])
            peer = endpoint_text(attempt["peer_ip"], attempt["peer_port"])
            status += f" ({source} → {peer})"
        elif attempt.get("code") is not None:
            status += f" (코드 {attempt['code']})"
        lines.append(f"    {endpoint}  {status}")
    context = result.get("context", {})
    if "elevated" in context:
        level = {True: "상승됨", False: "일반", None: "확인 불가"}[context["elevated"]]
        lines.append(f"  Windows 실행 권한  {level}")
    route = context.get("route", {})
    if route.get("status") == "collected":
        lines.append(f"  선택 경로 ({route['target_ip']})  {route['interface']} / "
                     f"{route['prefix']} / 다음 홉 {route['next_hop']}")
        neighbor = route.get("neighbor_state") or {"not_found": "항목 없음"}.get(
            route.get("neighbor_status"), "확인 불가")
        lines.append(f"  이웃 캐시 ({route['neighbor_ip']})  {neighbor}")
    elif route.get("status") == "unavailable":
        lines.append(f"  선택 경로 ({route['target_ip']})  확인 불가")
    return lines


def interface_settings(context, field):
    return sorted((item["name"], sorted(set(item[field])))
                  for item in context["interfaces"] if item.get(field))


def context_changes(baseline, current):
    old = baseline.get("context", {})
    new = current.get("context", {})
    changes = []
    if old.get("status") == new.get("status") == "collected":
        for field, label in (("configured_dns_servers", "설정된 DNS 서버"), ("gateways", "게이트웨이")):
            before, after = (interface_settings(context, field) for context in (old, new))
            if before != after:
                texts = [", ".join(f"{name} ({', '.join(ips)})" for name, ips in settings) or "없음"
                         for settings in (before, after)]
                changes.append(f"{label}  {' → '.join(texts)}")
    old_proxy, new_proxy = (context.get("proxy", {}) for context in (old, new))
    if old_proxy.get("status") == new_proxy.get("status") == "collected":
        for field, label in (("user_manual_proxy", "사용자 수동 프록시"),
                             ("user_pac_url_configured", "사용자 PAC URL"),
                             ("proxy_env_configured", "프록시 환경 변수")):
            if old_proxy[field] != new_proxy[field]:
                before, after = ("설정됨" if proxy[field] else "설정 없음" for proxy in (old_proxy, new_proxy))
                changes.append(f"{label}  {before} → {after}")
    old_route, new_route = (context.get("route", {}) for context in (old, new))
    if (old_route.get("status") == new_route.get("status") == "collected"
            and old_route["target_ip"] == new_route["target_ip"]):
        fields = ("interface", "prefix", "next_hop")
        before, after = (tuple(route[field] for field in fields) for route in (old_route, new_route))
        if before != after:
            changes.append("같은 대상의 선택 경로가 달라졌습니다. 위의 인터페이스·접두사·다음 홉을 확인하세요.")
        if (old_route["neighbor_ip"] == new_route["neighbor_ip"]
                and old_route.get("neighbor_status") == new_route.get("neighbor_status") == "collected"
                and old_route["neighbor_state"] != new_route["neighbor_state"]):
            changes.append(f"같은 이웃의 캐시 상태  {old_route['neighbor_state']} → {new_route['neighbor_state']}")
    return changes


def first_difference(baseline, current):
    return next((stage for stage in STAGES
                 if stage_signature(baseline, stage) != stage_signature(current, stage)), None)


def make_report(baseline, current, simulated=False):
    target = parse_url(baseline["url"])
    if target != parse_url(current["url"]):
        raise ValueError("같은 URL에서 저장한 두 결과를 지정하세요. 쿼리도 일치해야 합니다.")
    difference = first_difference(baseline, current)
    lines = ["WebDiag 접속 장애 인계", f"대상  {target.report_url}"]
    if simulated:
        lines.append("구분  모의 입력으로 생성한 예시")
    lines.extend(["", *report_side("기준", baseline), "", *report_side("현재", current), "",
                  "단계별 결과  기준 → 현재"])
    for stage in STAGES:
        lines.append(f"  {STAGE_NAMES[stage]}  {stage_text(baseline, stage)} → {stage_text(current, stage)}")
    timings = [(STAGE_NAMES[stage], baseline[stage].get("duration_ms"), current[stage].get("duration_ms"))
               for stage in STAGES]
    if any(before is not None or after is not None for _, before, after in timings):
        lines.extend(["", "단계별 소요 시간  기준 → 현재 (ms)"])
        lines.extend(f"  {name}  {before if before is not None else '—'} → {after if after is not None else '—'}"
                     for name, before, after in timings)
    if difference:
        lines.append(f"\n처음 관측된 차이  {STAGE_NAMES[difference]}")
        lines.append(f"  {difference_text(baseline, difference)} → {difference_text(current, difference)}")
    else:
        lines.append("\n처음 관측된 차이  검사 항목에서 확인되지 않음")
    lines.append("확인된 원인  미확인 (클라이언트 검사 결과 기준)")
    changes = context_changes(baseline, current)
    if changes:
        lines.extend(["", "Windows 설정 변화  기준 → 현재", *(f"  {change}" for change in changes)])
    lines.extend(["", "다음 점검"])
    lines.extend(f"  {index}. {step}" for index, step in enumerate(next_checks(baseline, current, difference), 1))
    return "\n".join(lines) + "\n"


def load_result(path):
    result = json.loads(path.read_text(encoding="utf-8-sig"))
    if not isinstance(result, dict) or result.get("version") not in RESULT_VERSIONS:
        raise ValueError(f"지원하는 검사 결과 버전은 {', '.join(RESULT_VERSIONS)}입니다: {path}")
    return result


def save_json(path, result):
    path.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def save_bundle(path, report, baseline, current):
    summary = {"url": parse_url(baseline["url"]).report_url}
    for role, result in (("baseline", baseline), ("current", current)):
        summary[role] = {
            "checked_at": result["checked_at"],
            "resolved_ips": result["resolution"]["ips"],
            "peer_ip": peer_ip(result),
            "stages": {stage: result[stage]["status"] for stage in STAGES},
            "http_status": result["http"].get("status_code"),
        }
        if "duration_ms" in result:
            summary[role]["duration_ms"] = result["duration_ms"]
            summary[role]["stage_ms"] = {stage: result[stage].get("duration_ms") for stage in STAGES}
    with NamedTemporaryFile(dir=path.parent, prefix=".webdiag-", suffix=".zip", delete=False) as handle:
        temporary = Path(handle.name)
    try:
        with ZipFile(temporary, "w", compression=ZIP_DEFLATED) as archive:
            archive.writestr("handoff.txt", report)
            archive.writestr("summary.json", json.dumps(summary, ensure_ascii=False, indent=2) + "\n")
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)


def main(argv=None):
    import webdiag_case
    import webdiag_runs

    parser = argparse.ArgumentParser(description="WebDiag 웹 접속 장애 진단 도구")
    parser.add_argument("--version", action="version", version=f"WebDiag {VERSION}")
    commands = parser.add_subparsers(required=True, dest="command")
    probe = commands.add_parser("check", help="직접 연결을 검사하고 JSON에 저장")
    probe.add_argument("url")
    probe.add_argument("--label", required=True)
    probe.add_argument("--context", action="store_true")
    probe.add_argument("--connect-ip", help="URL의 호스트명을 유지하고 지정한 IP에 연결")
    probe.add_argument("--save", required=True, type=Path)
    compare = commands.add_parser("compare", help="같은 URL의 두 검사 결과를 TXT에 저장")
    compare.add_argument("baseline", type=Path)
    compare.add_argument("current", type=Path)
    compare.add_argument("--report", required=True, type=Path)
    compare.add_argument("--bundle", type=Path, help="인계 TXT와 요약 JSON을 ZIP에 저장")
    webdiag_runs.add_commands(commands)
    webdiag_case.add_commands(commands)
    args = parser.parse_args(argv)
    try:
        if args.command == "check":
            result = check(args.url, args.label, include_context=args.context, connect_ip=args.connect_ip)
            save_json(args.save, result)
            summary = " | ".join(stage_text(result, stage) for stage in STAGES)
            print(f"{summary}\n저장  {args.save}")
        elif args.command == "compare":
            inputs = {args.baseline.resolve(), args.current.resolve()}
            report_path = args.report.resolve()
            if report_path in inputs or (args.bundle and args.bundle.resolve() in inputs | {report_path}):
                raise ValueError("보고서와 ZIP은 입력 JSON 및 서로 다른 경로에 저장하세요.")
            baseline, current = load_result(args.baseline), load_result(args.current)
            report = make_report(baseline, current)
            args.report.write_text(report, encoding="utf-8")
            print(f"저장  {args.report}")
            if args.bundle:
                save_bundle(args.bundle, report, baseline, current)
                print(f"저장  {args.bundle}")
        else:
            return args.run(args)
    except (OSError, ValueError, TypeError, AttributeError, KeyError) as exc:
        print(f"WebDiag 오류  {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
