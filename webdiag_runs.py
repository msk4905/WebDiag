"""Repeated probes, condition comparisons, and offline reports."""

import csv
from datetime import datetime
from html import escape
import json
import math
import os
from pathlib import Path
from statistics import median
import subprocess
from time import monotonic, perf_counter, sleep

import webdiag


FAMILY_CONDITIONS = (("ipv4", "IPv4 직접 연결"), ("ipv6", "IPv6 직접 연결"))


DNS_SCRIPT = r"""
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$server = @{}
if ($env:WEBDIAG_DNS_SERVER) { $server.Server = $env:WEBDIAG_DNS_SERVER }
$answer = @(
    foreach ($type in @('A', 'AAAA')) {
        $clock = [Diagnostics.Stopwatch]::StartNew()
        try {
            $records = Resolve-DnsName -Name $env:WEBDIAG_QUERY_NAME @server `
                -Type $type -DnsOnly -NoHostsFile -QuickTimeout
            $ips = @($records | Where-Object IPAddress |
                ForEach-Object { $_.IPAddress } | Sort-Object -Unique)
            $state = if ($ips.Count) { 'answered' } else { 'no_address' }
            [pscustomobject]@{ type = $type; status = $state; ips = $ips; duration_ms = $clock.Elapsed.TotalMilliseconds }
        } catch {
            [pscustomobject]@{ type = $type; status = 'query_error'; ips = @();
                duration_ms = $clock.Elapsed.TotalMilliseconds; error = $_.FullyQualifiedErrorId }
        }
    }
)
ConvertTo-Json -InputObject $answer -Depth 4 -Compress
"""


STYLE = """
:root { color-scheme: light; font-family: system-ui, 'Malgun Gothic', sans-serif; color: #182638; background: #f3f6fa }
body { margin: 0 auto; max-width: 1140px; padding: clamp(20px, 5vw, 54px) }
header { border-bottom: 3px solid #205a62; padding-bottom: 14px; margin-bottom: 26px }
h1 { font-size: clamp(1.7rem, 4vw, 2.5rem); margin: 0 0 .35em }
h2 { font-size: 1.2rem; margin: 0 0 .75em }
p { line-height: 1.6; overflow-wrap: anywhere; margin: .35em 0 }
section { padding: 20px; margin: 14px 0; background: white; border: 1px solid #d5e0e9; border-radius: 8px }
.scroll { overflow: auto } table { width: 100%; border-collapse: collapse; text-align: left; font-size: .92rem }
td, th { padding: 9px 12px; vertical-align: top; border-bottom: 1px solid #dce4ec; overflow-wrap: anywhere }
th { background: #eef3f7 } tbody tr:nth-child(even) { background: #f8fafc }
a { color: #145866 } .failed { background: #ffece9 !important }
@media print { body { max-width: none; padding: 0 } section { break-inside: avoid } }
"""


def observed_at():
    return datetime.now().astimezone().isoformat(timespec="milliseconds")


def link(path):
    # Only call with project-generated relative filenames.
    return f'<a href="{escape(path, quote=True)}">{escape(Path(path).name)}</a>'


def table(headings, rows):
    head = "".join(f"<th scope='col'>{escape(heading)}</th>" for heading in headings)
    body = []
    for row in rows:
        first = row[0]
        css = " class='failed'" if first == "실패" else ""
        cells = "".join(f"<td>{escape(str(value))}</td>" for value in row)
        body.append(f"<tr{css}>{cells}</tr>")
    return f"<div class='scroll'><table><thead><tr>{head}</tr></thead><tbody>{''.join(body)}</tbody></table></div>"


def write_html(path, title, url, sections):
    body = "".join(f"<section><h2>{escape(heading)}</h2>{content}</section>" for heading, content in sections)
    page = ("<!doctype html><html lang='ko'><head><meta charset='utf-8'>"
            "<meta name='viewport' content='width=device-width, initial-scale=1'>"
            f"<title>{escape(title)} · WebDiag</title><style>{STYLE}</style></head><body>"
            f"<header><h1>{escape(title)}</h1><p>{escape(url)}</p></header><main>{body}</main></body></html>\n")
    path.write_text(page, encoding="utf-8")


def clean_lines(lines):
    return "".join(f"<p>{escape(line)}</p>" for line in lines)


def duration(value):
    return f"{value:.1f}" if value is not None else "—"


def stage_label(stage):
    return webdiag.TIMING_NAMES.get(stage, "—")


def expected_http_codes(codes):
    if codes and any(not 100 <= code <= 599 for code in codes):
        raise ValueError("--expect-status에는 100~599의 상태 코드를 지정하세요.")
    return sorted(set(codes or []))


LATENCY_STAGES = ("resolution", "tcp", "proxy", "tls", "http", "total")


def checked_latency_limits(limits):
    if (not isinstance(limits, dict) or any(stage not in LATENCY_STAGES or type(value) not in (int, float)
            or not math.isfinite(value) or value <= 0 for stage, value in limits.items())):
        raise ValueError("지연 기준은 검사 단계와 0보다 큰 유한한 밀리초 값이어야 합니다.")
    return limits


def parse_latency_limits(values):
    limits = {}
    for item in values or ():
        stage, separator, value = item.partition("=")
        if not separator or not value or stage in limits:
            raise ValueError("--max-latency는 단계마다 한 번씩 단계=밀리초 형식으로 지정하세요.")
        limits[stage] = float(value)
    return checked_latency_limits(limits)


def add_latency_option(parser):
    parser.add_argument("--max-latency", action="append", metavar="STAGE=MS",
                        help=f"정상 HTTP 응답의 지연 기준(밀리초). 단계는 {', '.join(LATENCY_STAGES)}. 반복 지정 가능")


def latency_criteria(limits):
    return " · ".join(f"{stage_label(stage)} {limits[stage]:g} ms 이하" for stage in LATENCY_STAGES if stage in limits)


def assessment(result, expected=None, limits=None):
    http = result["http"]
    code = http.get("status_code")
    if code is not None:
        healthy = code in expected if expected else 200 <= code < 400
        if not healthy:
            return {"healthy": False, "stage": "http", "reason": f"HTTP {code}"}
        if limits:
            stages = {**result, "total": result, "proxy": result.get("proxy", {}).get("tunnel", {})}
            for stage in LATENCY_STAGES:
                observation = stages[stage] if stage in limits else None
                if not observation or observation.get("status") in ("skipped", "not_applicable"):
                    continue
                elapsed, limit = observation.get("duration_ms"), limits[stage]
                if elapsed is None or elapsed > limit:
                    reason = "측정값 없음" if elapsed is None else f"지연 {elapsed:g} ms"
                    return {"healthy": False, "stage": stage,
                            "reason": f"HTTP {code} · {stage_label(stage)} {reason} (기준 {limit:g} ms 이하)",
                            "latency": {"observed_ms": elapsed, "limit_ms": limit}}
        return {"healthy": True, "stage": None, "reason": f"HTTP {code}"}
    tunnel = result.get("proxy", {}).get("tunnel", {})
    if tunnel.get("status") in ("rejected", "timeout", "failed"):
        detail = tunnel.get("status_code") or tunnel["status"]
        return {"healthy": False, "stage": "proxy", "reason": f"CONNECT {detail}"}
    stage = next((name for name in reversed(webdiag.STAGES)
                  if result[name]["status"] not in ("skipped", "not_applicable")), "resolution")
    return {"healthy": False, "stage": stage, "reason": webdiag.stage_text(result, stage)}


def sample_row(result, health, number):
    return {
        "number": number, "checked_at": result["checked_at"], **health,
        "peer_ip": webdiag.peer_ip(result), "http_status": result["http"].get("status_code"),
        "duration_ms": result.get("duration_ms"),
        "stage_ms": {stage: result[stage].get("duration_ms") for stage in webdiag.STAGES},
    }


def timed_rows(samples):
    rows = []
    all_stages = (*webdiag.STAGES, "total")
    for stage in all_stages:
        observed = (sample["duration_ms"] if stage == "total" else sample["stage_ms"][stage] for sample in samples)
        values = sorted(value for value in observed if value is not None)
        if values:
            rows.append((webdiag.STAGE_NAMES.get(stage, "접속 검사 전체"), len(values),
                         duration(median(values)), duration(values[math.ceil(len(values) * .95) - 1])))
    return rows


def export_transition(folder, stem, before, after, observation, advice, *, expected_http=None, incident_follow_up=None):
    report = webdiag.make_report(before, after, advice=advice, expected_http=expected_http)
    if observation:
        report += "\n반복 검사 관측\n" + observation + "\n"
    (folder / f"{stem}.txt").write_text(report, encoding="utf-8")
    webdiag.save_bundle(folder / f"{stem}.zip", report, before, after, advice=advice, incident_follow_up=incident_follow_up)


def export_incident(output, incident, baseline, failure, recovery):
    prefix = f"incident-{incident['number']:03d}"
    folder = output / prefix
    folder.mkdir(exist_ok=True)
    observation = (f"첫 실패  {incident['first_failure']}\n"
                   f"첫 실패 결과  {incident['first_reason']}\n"
                   f"연속 실패 표본  {incident['failure_count']}회\n"
                   f"첫 복구  {incident['recovered_at'] or '관측되지 않음'}\n"
                   f"복구 확정  {incident.get('recovery_confirmed_at') or '관측되지 않음'}")
    follow_up = incident.get("follow_up")
    if follow_up:
        observation += f"\n후속 확인 · 표본 #{follow_up['sample']}\n" + "\n".join(webdiag.follow_up_lines(follow_up["observation"]))
    if baseline is not None:
        export_transition(folder, "normal-to-failure", baseline, failure, observation, incident["recommendations"],
                          incident_follow_up=follow_up)
    if recovery is not None:
        export_transition(folder, "failure-to-recovery", failure, recovery, observation, [],
                          expected_http=[recovery["http"]["status_code"]], incident_follow_up=follow_up)
    webdiag.save_json(folder / "incident.json", incident)


def incident_section(incidents):
    if not incidents:
        return "<p>지정한 연속 실패 횟수에 도달한 장애가 없습니다.</p>"
    rows = ((item["number"], item["last_normal"] or "—", item["first_failure"], stage_label(item["first_stage"]), item["first_reason"],
             item["confirmed_at"],
             item["failure_count"], item["recovered_at"] or "미관측", item.get("recovery_confirmed_at") or "미관측")
            for item in incidents)
    listing = table(("번호", "마지막 정상", "첫 실패", "실패 단계", "첫 실패 결과", "장애 기준 충족", "연속 실패 횟수",
                     "첫 복구", "복구 기준 충족"), rows)
    for item in incidents:
        prefix = f"incident-{item['number']:03d}"
        links = [link(f"{prefix}/incident.json")]
        for key, stem in (("last_normal", "normal-to-failure"), ("recovered_at", "failure-to-recovery")):
            if item[key]:
                links.extend(link(f"{prefix}/{stem}.{ext}") for ext in ("txt", "zip"))
        listing += f"<p>장애 {item['number']} · {' · '.join(links)}</p>"
        if item.get("follow_up"):
            follow_up = item["follow_up"]
            listing += clean_lines([f"후속 확인 · 표본 #{follow_up['sample']}", *webdiag.follow_up_lines(follow_up["observation"])])
        listing += clean_lines(webdiag.recommendation_lines(item.get("recommendations", [])))
    return listing


class WatchHistory:
    def __init__(self, output, threshold, recovery_threshold=1):
        self.output = output
        self.threshold = threshold
        self.recovery_threshold = recovery_threshold
        self.samples = []
        self.incidents = []
        self.last_normal = None
        self.first_failure = None
        self.consecutive = 0
        self.recovery_candidate = None
        self.consecutive_healthy = 0

    @property
    def active_incident(self):
        if self.incidents and self.incidents[-1]["recovered_at"] is None:
            return self.incidents[-1]
        return None

    def save_incident(self, recovery=None):
        if self.output is not None:
            baseline = self.last_normal[0] if self.last_normal else None
            export_incident(self.output, self.incidents[-1], baseline, self.first_failure[0], recovery)

    def add(self, result, sample):
        self.samples.append(sample)
        active = self.active_incident
        if sample["healthy"]:
            if active is not None:
                if self.recovery_candidate is None:
                    self.recovery_candidate = result, sample
                self.consecutive_healthy += 1
                if self.consecutive_healthy < self.recovery_threshold:
                    return None
                first_result, first_sample = self.recovery_candidate
                active.update(recovered_at=first_sample["checked_at"], recovery_sample=first_sample["number"],
                              recovery_confirmed_at=sample["checked_at"], recovery_confirmed_sample=sample["number"])
                self.save_incident(first_result)
            self.last_normal = result, sample
            self.first_failure = None
            self.consecutive = 0
            self.recovery_candidate = None
            self.consecutive_healthy = 0
            return f"장애 {len(self.incidents)} 복구 관측" if active is not None else None

        self.recovery_candidate = None
        self.consecutive_healthy = 0
        if active is not None:
            if sample["number"] == active["first_failure_sample"] + active["failure_count"]:
                active["failure_count"] += 1
            active["failed_samples_total"] += 1
            return None

        if self.consecutive == 0:
            self.first_failure = result, sample
        self.consecutive += 1
        if self.consecutive == self.threshold:
            baseline = self.last_normal[1] if self.last_normal else None
            failure = self.first_failure[1]
            self.incidents.append({"number": len(self.incidents) + 1,
                                   "last_normal": baseline["checked_at"] if baseline else None,
                                   "last_normal_sample": baseline["number"] if baseline else None,
                                   "first_failure": failure["checked_at"], "first_failure_sample": failure["number"],
                                   "first_reason": failure["reason"], "first_stage": failure["stage"],
                                   "recommendations": webdiag.recommendations(self.first_failure[0], failure),
                                   "confirmed_at": sample["checked_at"], "confirmed_sample": sample["number"],
                                   "failure_count": self.consecutive, "failed_samples_total": self.consecutive,
                                   "recovered_at": None, "recovery_sample": None,
                                   "recovery_confirmed_at": None, "recovery_confirmed_sample": None})
            if sample.get("follow_up"):
                observed = sample["follow_up"]
                self.incidents[-1].update(follow_up={"sample": sample["number"], "observation": observed},
                                          recommendations=webdiag.recommendations({**result, "follow_up": observed}, sample))
            self.save_incident()
            return f"장애 {len(self.incidents)} 관측"


def csv_cell(value):
    if isinstance(value, str) and value.lstrip().startswith(("=", "+", "-", "@")):
        return "'" + value
    return value


def write_watch_csv(path, samples):
    with path.open("w", newline="", encoding="utf-8-sig") as stream:
        writer = csv.writer(stream)
        writer.writerow(("sample", "checked_at", "healthy", "stage", "reason", "peer_ip", "http_status",
                         *(f"{stage}_ms" for stage in webdiag.STAGES), "total_ms", "latency_observed_ms", "latency_limit_ms"))
        for sample in samples:
            latency = sample.get("latency", {})
            row = (sample["number"], sample["checked_at"], sample["healthy"], sample["stage"], sample["reason"],
                   sample["peer_ip"], sample["http_status"], *sample["stage_ms"].values(), sample["duration_ms"],
                   latency.get("observed_ms"), latency.get("limit_ms"))
            writer.writerow(map(csv_cell, row))


def write_watch_report(history, settings, status, discarded_tail=False):
    output, samples, incidents = history.output, history.samples, history.incidents
    if history.active_incident is not None:
        history.save_incident()
    summary = {**settings, "status": status, "sample_count": len(samples), "incidents": incidents}
    if status == "reconstructed":
        summary["discarded_incomplete_sample"] = discarded_tail
    webdiag.save_json(output / "summary.json", summary)
    write_watch_csv(output / "samples.csv", samples)
    rows = (("정상" if sample["healthy"] else "실패", sample["number"], sample["checked_at"],
             stage_label(sample["stage"]), sample["reason"], sample["peer_ip"] or "—",
             *(duration(sample["stage_ms"][stage]) for stage in webdiag.STAGES), duration(sample["duration_ms"]))
            for sample in samples)
    status_text = {"interrupted": "사용자 중지", "completed": "지정한 횟수만큼 검사 완료",
                   "failed": "장애 확정 후 검사 종료", "recovered": "복구 확정 후 검사 종료",
                   "reconstructed": "저장된 표본으로 보고서 재생성"}[status]
    if discarded_tail:
        status_text += " · 기록이 끝나지 않은 마지막 표본 제외"
    criteria = [f"표본 {len(samples)}건 · 장애 {len(incidents)}건 · 정상 HTTP {settings['expected_http']}",
                f"검사 간격 {settings['interval_seconds']:g}초 · 연속 실패 {history.threshold}회부터 장애 기록 "
                f"· 연속 정상 {history.recovery_threshold}회부터 복구 기록",
                status_text]
    if settings.get("connect_ip"):
        criteria.append(f"지정 IP {settings['connect_ip']}")
    if settings.get("latency_limits_ms"):
        criteria.append(f"지연 기준 {latency_criteria(settings['latency_limits_ms'])}")
    if settings.get("follow_up_enabled"):
        criteria.append("장애 확정 시 후속 검사 1회")
    sections = [
        ("검사 기준", clean_lines(criteria)),
        ("장애와 복구", incident_section(incidents)),
        ("단계별 소요 시간 (ms)", table(("구간", "표본 수", "중앙값", "95백분위"), timed_rows(samples))),
        ("전체 검사 이력 (ms)", f"<p>{link('samples.csv')}</p>" +
         table(("상태", "번호", "시각", "실패 단계", "관측 결과", "대상 IP", *webdiag.STAGE_NAMES.values(), "전체"), rows)),
    ]
    write_html(output / "index.html", "WebDiag 장애 타임라인", settings["url"], sections)
    print(f"보고서  {output / 'index.html'}")


def monitor(args):
    target = webdiag.parse_url(args.url)
    if not math.isfinite(args.interval) or args.interval < 1 or not 1 <= args.count <= 10000:
        raise ValueError("--interval은 1초 이상, --count는 1~10000이어야 합니다.")
    threshold = min(2, args.count) if args.failures is None else args.failures
    if not 1 <= threshold <= args.count:
        raise ValueError("--failures는 1 이상이며 --count 이하여야 합니다.")
    if not 1 <= args.recoveries <= args.count:
        raise ValueError("--recoveries는 1 이상이며 --count 이하여야 합니다.")
    expected = expected_http_codes(args.expect_status)
    limits = parse_latency_limits(args.max_latency)
    connect_ip = webdiag.absolute_ip(args.connect_ip) if args.connect_ip else None
    if args.connect_ip and not connect_ip:
        raise ValueError("--connect-ip에는 IPv4 또는 IPv6 주소를 지정하세요.")
    settings = {"version": webdiag.VERSION, "mode": "watch", "url": target.report_url,
                "expected_http": expected or "200–399", "connect_ip": connect_ip,
                "interval_seconds": args.interval, "failure_threshold": threshold, "recovery_threshold": args.recoveries,
                "latency_limits_ms": limits, "timeout_seconds": args.timeout}
    if args.follow_up:
        settings["follow_up_enabled"] = True
    args.output.mkdir(parents=True)
    webdiag.save_json(args.output / "watch.json", settings)
    history = WatchHistory(args.output, threshold, args.recoveries)
    status = "completed"
    with (args.output / "samples.jsonl").open("x", encoding="utf-8") as log:
        try:
            for number in range(1, args.count + 1):
                started = monotonic()
                result = webdiag.check(args.url, args.label, timeout=args.timeout, connect_ip=connect_ip, include_context=args.context)
                sample = sample_row(result, assessment(result, expected, limits), number)
                log.write(json.dumps({"sample": sample, "probe": result}, ensure_ascii=False) + "\n")
                log.flush()
                print(f"[{number}/{args.count}] {sample['reason']} · {duration(sample['duration_ms'])} ms", flush=True)
                try:
                    if (args.follow_up and not sample["healthy"] and history.active_incident is None
                            and history.consecutive + 1 == threshold):
                        observed = run_follow_up(result, args.timeout, expected, limits)
                        if observed["dns"] or observed["tcp"]:
                            with (args.output / "follow-ups.jsonl").open("a", encoding="utf-8") as auxiliary:
                                auxiliary.write(json.dumps({"sample": number, "observation": observed}, ensure_ascii=False) + "\n")
                            sample["follow_up"] = observed
                finally:
                    event = history.add(result, sample)
                if event:
                    print(f"{event} · 인계 자료 저장", flush=True)
                if args.stop_after_failure and history.incidents and history.incidents[-1]["confirmed_sample"] == number:
                    status = "failed"
                    break
                if (args.stop_after_recovery and history.incidents
                        and history.incidents[-1]["recovery_confirmed_sample"] == number):
                    status = "recovered"
                    break
                if number < args.count:
                    sleep(max(0, args.interval - (monotonic() - started)))
        except KeyboardInterrupt:
            status = "interrupted"
    write_watch_report(history, settings, status)
    return 130 if status == "interrupted" else 0


def load_watch_run(folder):
    configuration = folder / "watch.json"
    if not configuration.exists():
        configuration = folder / "summary.json"
    if not configuration.is_file():
        raise ValueError("원본 실행 폴더에 watch.json 또는 기존 summary.json이 필요합니다.")
    saved = json.loads(configuration.read_text(encoding="utf-8"))
    threshold, interval, expected = saved["failure_threshold"], saved["interval_seconds"], saved["expected_http"]
    recovery_threshold = saved.get("recovery_threshold", 1)
    if (saved["mode"] != "watch" or type(threshold) is not int or not 1 <= threshold <= 10000
            or type(recovery_threshold) is not int or not 1 <= recovery_threshold <= 10000
            or type(interval) not in (int, float) or not math.isfinite(interval) or interval < 1
            or (expected != "200–399" and (not isinstance(expected, list) or not expected
                or any(type(code) is not int or not 100 <= code <= 599 for code in expected)))):
        raise ValueError("저장된 반복 검사 설정이 올바르지 않습니다.")
    report_url = webdiag.parse_url(saved["url"]).report_url
    connect_ip = saved.get("connect_ip")
    if connect_ip is not None:
        connect_ip = webdiag.absolute_ip(connect_ip)
        if not connect_ip:
            raise ValueError("저장된 반복 검사의 지정 IP가 올바르지 않습니다.")
    settings = {"version": webdiag.VERSION, "mode": "watch", "url": report_url, "expected_http": expected,
                "interval_seconds": interval, "failure_threshold": threshold, "recovery_threshold": recovery_threshold,
                "latency_limits_ms": checked_latency_limits(saved.get("latency_limits_ms", {})),
                "timeout_seconds": webdiag.socket_timeout(saved.get("timeout_seconds", webdiag.DEFAULT_TIMEOUT))}
    if "connect_ip" in saved:
        settings["connect_ip"] = connect_ip
    if saved.get("follow_up_enabled") is True:
        settings["follow_up_enabled"] = True
    records = []
    recorded_target = None
    discarded_tail = False
    with (folder / "samples.jsonl").open("rb") as log:
        for number, line in enumerate(log, 1):
            try:
                entry = json.loads(line.decode("utf-8"))
            except (json.JSONDecodeError, UnicodeDecodeError) as exc:
                if not line.endswith(b"\n"):
                    discarded_tail = True
                    break
                raise ValueError(f"samples.jsonl {number}행이 손상됐습니다.") from exc
            result = entry["probe"]
            target = webdiag.parse_url(result["url"])
            if (entry["sample"]["number"] != number or result["version"] not in webdiag.RESULT_VERSIONS
                    or target.report_url != report_url or (recorded_target is not None and target != recorded_target)
                    or result.get("connect_ip") != connect_ip or result.get("proxy")):
                raise ValueError(f"samples.jsonl {number}행의 번호, 버전, URL 또는 연결 조건이 일치하지 않습니다.")
            recorded_target = target
            health = assessment(result, expected if isinstance(expected, list) else None, settings["latency_limits_ms"])
            records.append((result, sample_row(result, health, number)))
    follow_up_log = folder / "follow-ups.jsonl"
    if follow_up_log.is_file():
        with follow_up_log.open("rb") as log:
            for line in log:
                try:
                    entry = json.loads(line.decode("utf-8"))
                except (json.JSONDecodeError, UnicodeDecodeError):
                    if not line.endswith(b"\n"):
                        break
                    raise ValueError("follow-ups.jsonl의 후속 확인 기록이 손상됐습니다.") from None
                number = entry["sample"]
                if type(number) is not int or not 1 <= number <= len(records) or "follow_up" in records[number - 1][1]:
                    raise ValueError("follow-ups.jsonl의 표본 번호가 일치하지 않습니다.")
                records[number - 1][1]["follow_up"] = entry["observation"]
    return settings, records, discarded_tail


def watch_report(args):
    settings, records, discarded_tail = load_watch_run(args.run_folder)
    args.output.mkdir(parents=True)
    history = WatchHistory(args.output, settings["failure_threshold"], settings["recovery_threshold"])
    for result, sample in records:
        history.add(result, sample)
    write_watch_report(history, settings, "reconstructed", discarded_tail)
    return 0


def query_dns(host, server=None):
    if webdiag.absolute_ip(host):
        return {"status": "skipped", "server": server, "records": [], "detail": "URL 호스트가 IP 주소입니다."}
    result = {"status": "error", "server": server, "records": []}
    with webdiag.measure(result):
        try:
            proc = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", DNS_SCRIPT],
                                  env={**os.environ, "WEBDIAG_QUERY_NAME": host.rstrip(".") + ".",
                                       "WEBDIAG_DNS_SERVER": server or ""}, check=True, capture_output=True,
                                  encoding="utf-8", errors="replace", timeout=20)
            result["records"] = json.loads(proc.stdout)
        except (OSError, subprocess.SubprocessError, ValueError) as exc:
            result["detail"] = getattr(exc, "stderr", None) or type(exc).__name__
        else:
            result["status"] = "observed"
    return result


def run_follow_up(result, timeout, expected=None, limits=None):
    dns_failed = result["resolution"]["status"] == "resolution_error"
    tcp_status = result["tcp"]["status"]
    observed = {"checked_at": observed_at(), "dns": None, "tcp": [], "omitted_tcp_endpoints": 0}
    unhealthy = not assessment(result, expected, limits)["healthy"]
    if not dns_failed and tcp_status != "failed" and not unhealthy:
        return observed

    target = webdiag.parse_url(result["url"])
    proxy = result.get("proxy", {}).get("endpoint")
    endpoint = webdiag.parse_proxy(proxy) if proxy else target
    if dns_failed and not webdiag.absolute_ip(endpoint.host):
        lookup = query_dns(endpoint.host)
        observed["dns"] = {"host": endpoint.host, "status": lookup["status"], "records": [
            {"type": record["type"], "status": record["status"],
             "ips": list(dict.fromkeys(ip for value in record["ips"] if (ip := webdiag.absolute_ip(value))))}
            for record in lookup["records"]]}

    candidates = []
    if tcp_status == "failed":
        candidates = [(attempt["ip"], attempt["port"]) for attempt in result["tcp"]["attempts"]]
        if not candidates and result.get("connect_ip"):
            candidates = [(result["connect_ip"], endpoint.port)]
    elif tcp_status == "skipped" and observed["dns"]:
        candidates = [(ip, endpoint.port) for record in observed["dns"]["records"] for ip in record["ips"]]
    elif tcp_status == "connected" and unhealthy:
        candidates = [(attempt["peer_ip"], attempt.get("peer_port", attempt["port"]))
                      for attempt in result["tcp"]["attempts"] if attempt["status"] == "connected"]

    candidates = list(dict.fromkeys(candidates))
    max_endpoints = 3
    observed["omitted_tcp_endpoints"] = max(0, len(candidates) - max_endpoints)
    retry_timeout = min(timeout, 3)
    for ip, port in candidates[:max_endpoints]:
        started = perf_counter()
        try:
            addresses = webdiag.resolve_addresses(ip, port)
            attempts, connection = webdiag.connect_addresses(addresses, retry_timeout)
        except OSError as exc:
            attempts = [{"status": "socket_error", "code": webdiag.error_details(exc)["code"]}]
        else:
            if connection is not None:
                if "recovery" in observed:
                    connection.close()
                else:
                    retry = webdiag.new_result(result["url"], "후속 웹 검사", target, ip if not proxy else None)
                    if proxy and target.scheme == "https":
                        retry["proxy"] = {"endpoint": endpoint.report_url, "tunnel": {"status": "skipped"}}
                    tcp_ms = round((perf_counter() - started) * 1000, 3)
                    retry["tcp"].update(status="connected", attempts=attempts, duration_ms=tcp_ms)
                    webdiag.probe_http(retry, target, connection, endpoint if proxy else None)
                    retry["duration_ms"] = round((perf_counter() - started) * 1000, 3)
                    observed["recovery"] = {"ip": ip, "port": port, "tls_status": retry["tls"]["status"],
                                            "http_status": retry["http"]["status"],
                                            "http_status_code": retry["http"].get("status_code"),
                                            "duration_ms": retry["duration_ms"],
                                            "outcome": assessment(retry, expected, limits)}
        attempt = attempts[-1] if attempts else {"status": "socket_error"}
        observed["tcp"].append({"ip": ip, "port": port, **{key: attempt[key] for key in ("status", "code", "duration_ms")
                                                          if key in attempt}})
    return observed


def condition_row(mode, result, expected=None, limits=None):
    proxy = result.get("proxy", {})
    tunnel = proxy.get("tunnel", {})
    outcome = assessment(result, expected, limits)
    if result["resolution"]["status"] == "family_unavailable":
        outcome = {"healthy": None, "stage": None, "reason": "해당 주소 계열 없음 · 검사 미실행"}
    return {
        "mode": mode, "checked_at": result["checked_at"], "resolution_host": result["resolution"]["host"],
        "resolved_ips": result["resolution"]["ips"], "peer_ip": webdiag.peer_ip(result),
        "connect_ip": result.get("connect_ip"), "proxy": proxy.get("endpoint"),
        "tunnel": {key: tunnel[key] for key in ("status", "status_code", "duration_ms") if key in tunnel},
        "http_status": result["http"].get("status_code"), "healthy": outcome["healthy"],
        "failure_stage": outcome["stage"], "failure_reason": outcome["reason"],
        "address_family": result.get("address_family"),
        "recommendations": webdiag.recommendations(result, outcome),
        **({"latency": outcome["latency"]} if "latency" in outcome else {}),
        "stages": {stage: {key: result[stage][key] for key in ("status", "duration_ms") if key in result[stage]}
                   for stage in webdiag.STAGES}, "duration_ms": result.get("duration_ms"),
    }


def diagnosis_findings(rows, dns):
    direct = rows[0]
    findings = []
    for item in rows[1:]:
        if item.get("address_family"):
            continue
        findings.append(f"{item['mode']} · 직접 연결 {direct['failure_reason']} / 대조 {item['failure_reason']}")
        if direct["healthy"] != item["healthy"]:
            findings.append("이 실행에서 접속 결과가 조건에 따라 달라졌습니다. 같은 조건에서 반복해 재현 여부를 확인하세요.")
        if direct["failure_stage"] == "resolution" and item["connect_ip"] and item["healthy"]:
            findings.append("기본 이름 해석이 실패했고 지정 IP에서는 정상 기준을 충족했습니다. Windows 이름 해석 경로부터 대조하세요.")
    families = [item for item in rows if item.get("address_family")]
    if families:
        findings.extend(f"{item['mode']} · {item['failure_reason']}" for item in families)
    if len(families) == 2:
        first, second = families
        if any(item["healthy"] is None for item in families):
            findings.append("주소가 관측된 계열에서만 접속 결과를 판단할 수 있습니다.")
        elif first["healthy"] != second["healthy"]:
            failed = first if not first["healthy"] else second
            findings.append(f"{failed['mode']}에서만 정상 기준을 충족하지 못했습니다. 해당 계열의 주소와 접속 경로를 대조하세요.")
    if dns and dns["status"] == "observed":
        windows = set(direct["resolved_ips"])
        alternate = {ip for record in dns["records"] for ip in record["ips"]}
        if alternate and windows != alternate:
            findings.append("Windows 이름 해석과 지정 DNS의 주소 집합이 다릅니다. DNS 응답별 상태와 연결 대상 IP를 확인하세요.")
        elif alternate:
            findings.append("관측한 Windows 이름 해석 주소 집합과 지정 DNS 응답의 주소 집합이 일치합니다.")
        else:
            findings.append("지정 DNS에서 주소를 얻지 못했습니다. A와 AAAA의 조회 상태를 확인하세요.")
    findings.append("각 검사는 순차 실행했습니다. 결과 차이의 원인은 서비스·DNS·프록시 로그로 확인하세요.")
    return findings


def diagnose(args, announce_report=True, *, latency_limits=None):
    target = webdiag.parse_url(args.url)
    expected = expected_http_codes(getattr(args, "expect_status", None))
    limits = (parse_latency_limits(getattr(args, "max_latency", None)) if latency_limits is None
              else checked_latency_limits(latency_limits))
    timeout = webdiag.socket_timeout(getattr(args, "timeout", webdiag.DEFAULT_TIMEOUT))
    address_families = getattr(args, "address_families", False)
    if not (args.dns_server or args.connect_ip or args.proxy or address_families):
        raise ValueError("--address-families, --dns-server, --connect-ip, --proxy 중 하나 이상의 대조 조건을 지정하세요.")
    server = webdiag.absolute_ip(args.dns_server) if args.dns_server else None
    if args.dns_server and not server:
        raise ValueError("--dns-server에는 DNS 서버의 IPv4 또는 IPv6 주소를 지정하세요.")
    if args.connect_ip and not webdiag.absolute_ip(args.connect_ip):
        raise ValueError("--connect-ip에는 IPv4 또는 IPv6 주소를 지정하세요.")
    proxy = webdiag.parse_proxy(args.proxy) if args.proxy else None
    output = args.output
    output.mkdir(parents=True)
    cases = [("direct", "직접 연결", {})]
    if args.connect_ip:
        cases.append(("pinned", "IP 지정", {"connect_ip": args.connect_ip}))
    if proxy is not None:
        cases.append(("proxy", "프록시", {"proxy": proxy}))
    if address_families:
        cases.extend((family, mode, {"address_family": family}) for family, mode in FAMILY_CONDITIONS)
    rows = []
    for slug, mode, options in cases:
        result = webdiag.check(args.url, mode, timeout=timeout, include_context=args.context, **options)
        webdiag.save_json(output / f"{slug}.json", result)
        rows.append(condition_row(mode, result, expected, limits))
        print(f"{mode}  {rows[-1]['failure_reason']}", flush=True)
    dns = query_dns(target.host, server) if server else None
    if dns:
        webdiag.save_json(output / "dns.json", dns)
    findings = diagnosis_findings(rows, dns)
    summary_dns = None if dns is None else {key: dns[key] for key in ("server", "status", "records")}
    webdiag.save_json(output / "summary.json", {"version": webdiag.VERSION, "mode": "diagnose", "url": target.report_url,
                      "created_at": observed_at(), "expected_http": expected or "200–399",
                      "latency_limits_ms": limits, "timeout_seconds": timeout,
                      "conditions": rows, "dns": summary_dns, "findings": findings})
    connection_rows = ((item["mode"], {True: "정상", False: "실패", None: "미실행"}[item["healthy"]],
                        stage_label(item["failure_stage"]), item["failure_reason"],
                        item["resolution_host"], ", ".join(item["resolved_ips"]) or "—",
                        item["peer_ip"] or "—", item["connect_ip"] or item["proxy"] or "—",
                        item["tunnel"].get("status_code") or item["tunnel"].get("status", "—")) for item in rows)
    timings = ((item["mode"], *(duration(item["stages"][stage].get("duration_ms")) for stage in webdiag.STAGES),
                duration(item["tunnel"].get("duration_ms")), duration(item["duration_ms"])) for item in rows)
    criteria = [f"정상 HTTP 기준 {', '.join(map(str, expected)) if expected else '200–399'}"]
    if limits:
        criteria.append(f"지연 기준 {latency_criteria(limits)}")
    sections = [
        ("조건별 관측", clean_lines(criteria) +
         table(("조건", "상태", "실패 단계", "결과", "이름 해석 대상", "해석 주소", "TCP 상대 IP", "명시 설정", "CONNECT"),
               connection_rows)),
        ("단계별 소요 시간 (ms)", table(("조건", *webdiag.STAGE_NAMES.values(), "CONNECT", "전체"), timings)),
        ("비교 결과", clean_lines(findings)),
    ]
    advice = [line for item in rows if item["recommendations"] for line in
              (item["mode"], *webdiag.recommendation_lines(item["recommendations"]))]
    if advice:
        sections.append(("관측 근거와 조치 제안", clean_lines(advice)))
    if dns:
        dns_rows = ((record["type"], record["status"], ", ".join(record["ips"]) or "—", duration(record["duration_ms"]),
                     record.get("error", "—"))
                    for record in dns["records"])
        sections.insert(1, ("지정 DNS 서버", clean_lines([f"서버 {server} · {dns['status']}"]) +
                            table(("종류", "조회 상태", "응답 주소", "조회 시간 (ms)", "오류 식별자"), dns_rows)))
    write_html(output / "index.html", "WebDiag 연결 조건 대조", target.report_url, sections)
    if announce_report:
        print(f"보고서  {output / 'index.html'}")
    return 0


def add_commands(commands):
    watch = commands.add_parser("watch", help="반복 검사로 장애·복구 타임라인을 저장")
    watch.add_argument("url")
    watch.add_argument("--output", type=Path, required=True, help="새 실행 기록 폴더")
    watch.add_argument("--label", default="반복 검사")
    watch.add_argument("--interval", type=float, default=5, help="검사 시작 사이의 간격(초)")
    watch.add_argument("--count", type=int, default=12, help="최대 검사 횟수")
    watch.add_argument("--failures", type=int, help="장애로 기록할 연속 실패 횟수(기본 2회)")
    watch.add_argument("--recoveries", type=int, default=1, help="복구로 기록할 연속 정상 횟수(기본 1회)")
    stop = watch.add_mutually_exclusive_group()
    stop.add_argument("--stop-after-failure", action="store_true", help="첫 장애가 확정되면 검사 종료")
    stop.add_argument("--stop-after-recovery", action="store_true", help="첫 장애가 복구되면 검사 종료")
    watch.add_argument("--expect-status", type=int, action="append", help="정상 HTTP 상태 코드. 반복 지정 가능")
    watch.add_argument("--connect-ip", help="같은 IP를 대상으로 반복 검사")
    watch.add_argument("--context", action="store_true", help="각 표본에서 Windows 환경 수집")
    watch.add_argument("--follow-up", action="store_true", help="장애 확정 시 같은 연결 조건으로 후속 검사 1회 실행")
    webdiag.add_timeout_option(watch)
    add_latency_option(watch)
    watch.set_defaults(run=monitor)
    report = commands.add_parser("watch-report", help="저장된 반복 검사 표본으로 타임라인과 인계 자료를 재생성")
    report.add_argument("run_folder", type=Path, help="samples.jsonl이 있는 원본 반복 검사 폴더")
    report.add_argument("--output", type=Path, required=True, help="보고서를 저장할 새 폴더")
    report.set_defaults(run=watch_report)
    diagnostic = commands.add_parser("diagnose", help="직접 연결과 지정 DNS·IP·프록시 조건을 한 번에 대조")
    diagnostic.add_argument("url")
    diagnostic.add_argument("--output", type=Path, required=True, help="새 실행 기록 폴더")
    diagnostic.add_argument("--dns-server", help="A·AAAA를 조회할 DNS 서버 IP")
    diagnostic.add_argument("--connect-ip", help="HTTP Host와 HTTPS 서버 이름을 유지한 채 지정 IP에 연결")
    diagnostic.add_argument("--proxy", help="명시적 HTTP 프록시 URL. 인증 정보는 지원 범위 밖입니다.")
    diagnostic.add_argument("--address-families", action="store_true", help="같은 URL을 IPv4와 IPv6로 각각 검사")
    diagnostic.add_argument("--context", action="store_true", help="각 연결 조건에서 Windows 환경 수집")
    diagnostic.add_argument("--expect-status", type=int, action="append", help="정상 HTTP 상태 코드. 반복 지정 가능")
    webdiag.add_timeout_option(diagnostic)
    add_latency_option(diagnostic)
    diagnostic.set_defaults(run=diagnose)
