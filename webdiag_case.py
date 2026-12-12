"""Capture comparable snapshots and export a single incident handoff."""

from argparse import Namespace
from contextlib import contextmanager
import json
import msvcrt
from pathlib import Path
import re
from tempfile import NamedTemporaryFile, TemporaryDirectory
from zipfile import ZIP_DEFLATED, ZipFile

import webdiag
from webdiag_runs import (FAMILY_CONDITIONS, WatchHistory, add_latency_option, assessment, checked_latency_limits, clean_lines, condition_row,
                          diagnose, diagnosis_findings, duration, expected_http_codes, latency_criteria, load_watch_run,
                          observed_at, parse_latency_limits, run_follow_up, stage_label, table, write_html)


PHASES = {"baseline": "기준", "incident": "장애 시점", "recovery": "복구 확인"}
CAPTURE_NAME = re.compile(r"(\d{6})-(baseline|incident|recovery)\.json")
DIAGNOSTIC_CONDITIONS = (("direct", "직접 연결"), ("pinned", "IP 지정"), ("proxy", "프록시"), *FAMILY_CONDITIONS)


@contextmanager
def case_lock(folder):
    with (folder / ".lock").open("a+b") as handle:
        handle.seek(0)
        try:
            msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
        except OSError as exc:
            raise ValueError("이 사건에서 다른 작업이 실행 중입니다. 완료 후 다시 실행하세요.") from exc
        try:
            yield
        finally:
            handle.seek(0)
            msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)


def write_snapshot(path, result):
    with NamedTemporaryFile(dir=path.parent, prefix=".capture-", suffix=".tmp", delete=False) as handle:
        temporary = Path(handle.name)
    try:
        webdiag.save_json(temporary, result)
        temporary.rename(path)
    finally:
        temporary.unlink(missing_ok=True)


def load_case(folder):
    config = json.loads((folder / "case.json").read_text(encoding="utf-8"))
    if config.get("schema") != 1:
        raise ValueError("지원하지 않는 사건 기록 형식입니다.")
    config["latency_limits_ms"] = checked_latency_limits(config.get("latency_limits_ms", {}))
    config["timeout_seconds"] = webdiag.socket_timeout(config.get("timeout_seconds", webdiag.DEFAULT_TIMEOUT))
    return config


def snapshot_matches(config, result):
    return (webdiag.parse_url(result["url"]) == webdiag.parse_url(config["url"])
            and result.get("connect_ip") == config["connect_ip"] and not result.get("proxy")
            and not result.get("address_family"))


def read_snapshots(folder, config):
    rows = []
    for path in sorted((folder / "captures").glob("*.json")):
        match = CAPTURE_NAME.fullmatch(path.name)
        if match is None:
            continue
        number, phase = match.groups()
        result = webdiag.load_result(path)
        if not snapshot_matches(config, result):
            raise ValueError(f"사건의 URL 또는 연결 조건과 다른 검사 기록입니다. {path.name}")
        rows.append((int(number), phase, result, assessment(result, config["expected_http"], config["latency_limits_ms"])))
    return rows


def selected_snapshots(rows):
    baselines = [row for row in rows if row[1] == "baseline" and row[3]["healthy"]]
    incidents = [row for row in rows if row[1] == "incident"]
    recoveries = [row for row in rows if row[1] == "recovery"]
    incident = next((row for row in incidents if not row[3]["healthy"]), incidents[-1] if incidents else None)
    return baselines[-1] if baselines else None, incident, recoveries[-1] if recoveries else None


def summarize_observations(baseline, incident, recovery, with_latency=False):
    if incident is None:
        return "정상 기준 대기" if baseline is None else "장애 시점 관측 대기"
    missing_baseline = " · 정상 기준 표본 없음" if baseline is None else ""
    criteria = "HTTP·지연" if with_latency else "정상 HTTP"
    if incident[3]["healthy"]:
        if recovery is not None and not recovery[3]["healthy"]:
            return "장애 시점에 정상 기준 충족 · 최근 복구 검사에서 기준 미충족"
        return f"장애 시점에 {criteria} 기준 충족"
    if recovery is None:
        return "장애 관측 · 복구 검사 대기" + missing_baseline
    if not recovery[3]["healthy"]:
        return "최근 복구 검사도 정상 기준 미충족" + missing_baseline
    return f"최근 복구 검사에서 {criteria} 기준 충족" + missing_baseline


def comparison(before, after):
    stage = webdiag.first_difference(before[2], after[2])
    timings = webdiag.timing_changes(before[2], after[2])
    common = {"from_sample": before[0], "to_sample": after[0], "timing_changes": timings}
    if stage is None and before[3]["healthy"] != after[3]["healthy"]:
        failed = after[3] if before[3]["healthy"] else before[3]
        if "latency" in failed:
            return {**common, "first_difference": failed["stage"],
                    "before": before[3]["reason"], "after": after[3]["reason"]}
    return {**common, "first_difference": stage,
            "before": webdiag.difference_text(before[2], stage) if stage else None,
            "after": webdiag.difference_text(after[2], stage) if stage else None}


def case_entries(folder, kind):
    return [json.loads(path.read_text(encoding="utf-8"))
            for path in sorted((folder / kind).glob("[0-9][0-9][0-9][0-9][0-9][0-9].json"))]


def record_entry(folder, kind, data):
    directory = folder / kind
    directory.mkdir(exist_ok=True)
    sequence = max((record["number"] for record in case_entries(folder, kind)), default=0) + 1
    if sequence > 999999:
        raise ValueError("사건의 추가 기록 한도를 초과했습니다.")
    write_snapshot(directory / f"{sequence:06d}.json", {"number": sequence, "recorded_at": observed_at(), **data})


def reference_sample(rows, number):
    if not rows:
        raise ValueError("먼저 비교 기준이 될 검사 표본을 저장하세요.")
    if number is None:
        return rows[-1][0]
    if not any(row[0] == number for row in rows):
        raise ValueError(f"사건에 #{number} 표본이 없습니다.")
    return number


def read_diagnosis(directory, config):
    target = webdiag.parse_url(config["url"])
    probes = {}
    for name, _ in DIAGNOSTIC_CONDITIONS:
        path = directory / f"{name}.json"
        if not path.is_file() and name != "direct":
            continue
        result = webdiag.load_result(path)
        if webdiag.parse_url(result["url"]) != target:
            raise ValueError(f"사건과 URL(쿼리 포함)이 다른 진단 결과입니다. {path.name}")
        if (bool(result.get("proxy")) != (name == "proxy")
                or bool(result.get("connect_ip")) != (name == "pinned")
                or result.get("address_family") != (name if name in webdiag.ADDRESS_FAMILIES else None)):
            raise ValueError(f"진단 파일의 연결 조건이 올바르지 않습니다. {path.name}")
        probes[name] = result
    dns_path = directory / "dns.json"
    dns = json.loads(dns_path.read_text(encoding="utf-8")) if dns_path.is_file() else None
    if len(probes) == 1 and dns is None:
        raise ValueError("직접 연결과 대조할 주소 계열, 지정 IP, DNS 또는 프록시 결과가 필요합니다.")
    if dns is not None:
        if dns["status"] not in {"observed", "skipped", "error"} or not webdiag.absolute_ip(dns["server"]):
            raise ValueError("지정 DNS 검사 형식이 올바르지 않습니다.")
        for record in dns["records"]:
            if (record["type"] not in {"A", "AAAA"} or record["status"] not in {"answered", "no_address", "query_error"}
                    or any(not webdiag.absolute_ip(ip) for ip in record["ips"])):
                raise ValueError("지정 DNS 응답 형식이 올바르지 않습니다.")
    return {"probes": probes, "dns": dns}


def summarize_diagnosis(entry, expected, limits):
    rows = [condition_row(label, entry["probes"][name], expected, limits) for name, label in DIAGNOSTIC_CONDITIONS
            if name in entry["probes"]]
    dns = entry["dns"]
    summarized_dns = None
    if dns is not None:
        summarized_dns = {"server": dns["server"], "status": dns["status"],
                          "records": [{key: item[key] for key in ("type", "status", "ips", "duration_ms")}
                                      for item in dns["records"]]}
    return {"number": entry["number"], "ref_sample": entry["ref_sample"], "recorded_at": entry["recorded_at"],
            "conditions": rows, "dns": summarized_dns, "findings": diagnosis_findings(rows, dns)}


def append_investigation(sections, text, diagnoses, notes):
    for run in diagnoses:
        heading = f"조건별 재검사 #{run['number']} · 참조 표본 #{run['ref_sample']}"
        rows = [(item["mode"], item["checked_at"], item["failure_reason"], stage_label(item["failure_stage"]),
                 item["peer_ip"] or "—", item["connect_ip"] or item["proxy"] or "—",
                 str(item["tunnel"].get("status_code") or item["tunnel"].get("status", "—")), duration(item["duration_ms"]))
                for item in run["conditions"]]
        headings = ("조건", "실측 시각", "결과", "실패 단계", "TCP 상대 IP", "지정 조건", "CONNECT", "전체 시간 (ms)")
        findings = list(run["findings"])
        for item in run["conditions"]:
            if item["recommendations"]:
                findings.extend([f"{item['mode']} 조치 제안", *webdiag.recommendation_lines(item["recommendations"])])
        if run["dns"]:
            dns = run["dns"]
            findings.append(f"지정 DNS {dns['server']} · {dns['status']}")
            findings.extend(f"{item['type']} {item['status']} · {', '.join(item['ips']) or '주소 없음'}"
                            for item in dns["records"])
        sections.append((heading, table(headings, rows) + clean_lines(findings)))
        text.extend(["", heading, "  " + " | ".join(headings), *("  " + " | ".join(row) for row in rows),
                     *(f"  {finding}" for finding in findings)])
    if notes:
        heading = "담당자 조치 및 확인 근거"
        rows = [(note["number"], note["ref_sample"], note["recorded_at"], note["action"],
                 note["observation"] or "—", note["evidence"] or "—") for note in notes]
        headings = ("기록", "참조 표본", "기록 시각", "조치", "관측 결과", "확인 근거")
        sections.append((heading, table(headings, rows)))
        text.extend(["", heading, "  " + " | ".join(headings), *("  " + " | ".join(map(str, row)) for row in rows)])


def render_case(folder, config, rows, *, announce=True):
    target = webdiag.parse_url(config["url"])
    baseline, incident, recovery = selected_snapshots(rows)
    limits = config["latency_limits_ms"]
    status = summarize_observations(baseline, incident, recovery, bool(limits))
    pairs = (("기준 → 장애 시점", baseline, incident), ("장애 시점 → 최근 복구 검사", incident, recovery),
             ("기준 → 최근 복구 검사", baseline, recovery))
    comparisons = {label: comparison(before, after) for label, before, after in pairs if before and after}
    checks = []
    if baseline and incident:
        delta = comparisons["기준 → 장애 시점"]["first_difference"]
        checks.extend(webdiag.next_checks(baseline[2], incident[2], delta, config["expected_http"]))
    if baseline and recovery and not recovery[3]["healthy"]:
        delta = comparisons["기준 → 최근 복구 검사"]["first_difference"]
        checks.extend(webdiag.next_checks(baseline[2], recovery[2], delta, config["expected_http"]))
    if baseline and recovery and recovery[3]["healthy"] and comparisons["기준 → 최근 복구 검사"]["first_difference"]:
        checks.append("정상 판정 기준은 충족했습니다. 기준 기록과 달라진 접속 단계도 확인하세요." if limits else
                      "정상 HTTP 기준은 충족했습니다. 기준 기록과 달라진 접속 단계도 확인하세요.")
    for row in (incident, recovery):
        if row and "latency" in row[3]:
            stage = stage_label(row[3]["stage"])
            observation = row[3]["latency"]["observed_ms"]
            checks.append(f"{stage} 단계의 측정값이 없는 표본입니다. 시간을 기록하는 버전으로 다시 검사하세요." if observation is None else
                          f"{stage} 구간의 소요 시간을 동일 조건에서 재측정하고 해당 시각의 경로 또는 서비스 로그와 대조하세요.")
    checks = list(dict.fromkeys(checks))
    expected = ", ".join(map(str, config["expected_http"])) if config["expected_http"] else "200–399"

    timeline = []
    for number, phase, result, health in rows:
        timeline.append(("정상" if health["healthy"] else "실패", number, PHASES[phase], result["checked_at"],
                         " ".join(result["label"].split()), health["reason"], webdiag.peer_ip(result) or "—"))
    selected = [row for row in (baseline, incident, recovery) if row]
    stage_rows = [(name, *(f"{webdiag.stage_text(row[2], stage)} · {duration(row[2][stage].get('duration_ms'))} ms"
                           for row in selected)) for stage, name in webdiag.STAGE_NAMES.items()]
    comparison_rows = [(label, stage_label(item["first_difference"]) if item["first_difference"] else "차이 미관측",
                        f"{item['before']} → {item['after']}" if item["first_difference"] else "—")
                       for label, item in comparisons.items()]
    lines = [f"사건  {config['title']}", f"대상  {target.report_url}", f"관측 상태  {status}",
             f"정상 HTTP 기준  {expected}", "원인  미확정 (클라이언트 측 관측)"]
    if config["connect_ip"]:
        lines.append(f"지정 IP  {config['connect_ip']}")
    if limits:
        lines.append(f"지연 기준  {latency_criteria(limits)}")
    phase_table = ("표본", "기록 번호", "구분", "시각", "환경", "결과", "실제 연결 상대 IP")
    sections = [("사건 요약", clean_lines(lines)), ("검사 기록", table(phase_table, timeline))]
    text = ["WebDiag 사건 인계", *lines, "", "검사 기록"]
    text.extend("  " + " | ".join(map(str, row)) for row in timeline)
    watch_incident = config.get("watch_incident")
    if watch_incident:
        origin = [f"반복 검사 장애 #{watch_incident['number']} · 연속 실패 {watch_incident['failure_count']}회",
                  f"첫 실패 표본 #{watch_incident['first_failure_sample']} · 장애 확정 표본 #{watch_incident['confirmed_sample']}"]
        if watch_incident["discarded_incomplete_sample"]:
            origin.append("기록이 끝나지 않은 마지막 표본은 제외했습니다.")
        if watch_incident.get("recovery_confirmed_sample") is not None:
            origin.append(f"첫 복구 표본 #{watch_incident['recovery_sample']} · 복구 확정 표본 #{watch_incident['recovery_confirmed_sample']}")
        sections.insert(1, ("반복 검사 근거", clean_lines(origin)))
        text.extend(["", "반복 검사 근거", *origin])
    if selected:
        headings = ("검사 단계", *(f"{PHASES[row[1]]} #{row[0]}" for row in selected))
        sections.append(("단계별 결과와 시간", table(headings, stage_rows)))
        text.extend(["", "단계별 결과와 시간", "  " + " | ".join(headings)])
        text.extend("  " + " | ".join(row) for row in stage_rows)
    if comparison_rows:
        sections.append(("최초 관측 차이", table(("비교 구간", "처음 달라진 단계", "관측값"), comparison_rows)))
        text.extend(["", "최초 관측 차이"])
        text.extend("  " + " | ".join(row) for row in comparison_rows)
    timing_rows = [(label, *row) for label, item in comparisons.items()
                   for row in webdiag.timing_rows(item["timing_changes"])]
    if timing_rows:
        headings = ("비교 구간", "단계", "이전", "이후", "변화량")
        sections.append(("소요 시간 변화 (ms)", table(headings, timing_rows)))
        text.extend(["", "소요 시간 변화 (ms)", *("  " + " | ".join(row) for row in timing_rows)])
    context = {}
    for label, before, after in pairs:
        if before and after:
            changes = webdiag.context_changes(before[2], after[2])
            if changes:
                context[label] = changes
    if context:
        context_lines = [f"{label} | {change}" for label, changes in context.items() for change in changes]
        sections.append(("Windows 환경 변화", clean_lines(context_lines)))
        text.extend(["", "Windows 환경 변화", *context_lines])
    if checks:
        sections.append(("다음 점검", clean_lines(checks)))
        text.extend(["", "다음 점검", *(f"  {index}. {item}" for index, item in enumerate(checks, 1))])
    follow_ups = [{"sample": row[0], "observation": row[2]["follow_up"]} for row in rows if row[2].get("follow_up")]
    if follow_ups:
        lines = [line for entry in follow_ups for line in (f"표본 #{entry['sample']}",
                 *webdiag.follow_up_lines(entry["observation"]))]
        sections.append(("후속 확인 관측", clean_lines(lines)))
        text.extend(["", "후속 확인 관측", *lines])
    advice = []
    for row in rows:
        if row in (incident, recovery) or row[2].get("follow_up"):
            items = webdiag.recommendations(row[2], row[3])
            if items:
                advice.append({"sample": row[0], "phase": row[1], "items": items})
    if advice:
        lines = [line for entry in advice for line in (f"{PHASES[entry['phase']]} 표본 #{entry['sample']}",
                 *webdiag.recommendation_lines(entry["items"]))]
        sections.append(("관측 근거와 조치 제안", clean_lines(lines)))
        text.extend(["", "관측 근거와 조치 제안", *lines])
    diagnoses = [summarize_diagnosis(run, config["expected_http"], limits) for run in case_entries(folder, "diagnoses")]
    notes = case_entries(folder, "notes")
    append_investigation(sections, text, diagnoses, notes)

    (folder / "handoff.txt").write_text("\n".join(text) + "\n", encoding="utf-8")
    write_html(folder / "index.html", "WebDiag 사건 인계", target.report_url, sections)
    webdiag.save_json(folder / "summary.json", {"version": webdiag.VERSION, "url": target.report_url,
                     "title": config["title"], "status": status, "expected_http": expected,
                     "latency_limits_ms": limits, "timeout_seconds": config["timeout_seconds"],
                     "samples": [{"number": row[0], "phase": row[1], "checked_at": row[2]["checked_at"],
                                  "peer_ip": webdiag.peer_ip(row[2]), **row[3]} for row in rows],
                     "comparisons": comparisons, "context_changes": context, "next_checks": checks, "recommendations": advice,
                     "diagnoses": diagnoses, "operator_notes": notes,
                     **({"follow_ups": follow_ups} if follow_ups else {}),
                     **({"watch_incident": watch_incident} if watch_incident else {})})

    with NamedTemporaryFile(dir=folder, prefix=".handoff-", suffix=".zip", delete=False) as handle:
        temporary = Path(handle.name)
    try:
        with ZipFile(temporary, "w", compression=ZIP_DEFLATED) as archive:
            for name in ("handoff.txt", "index.html", "summary.json"):
                archive.write(folder / name, name)
        temporary.replace(folder / "handoff.zip")
    finally:
        temporary.unlink(missing_ok=True)
    if announce:
        print(f"{status}\n인계 자료  {folder / 'handoff.zip'}")
    return status


def init_case(args):
    webdiag.parse_url(args.url)
    connect_ip = webdiag.absolute_ip(args.connect_ip) if args.connect_ip else None
    if args.connect_ip and not connect_ip:
        raise ValueError("--connect-ip에는 IPv4 또는 IPv6 주소를 지정하세요.")
    expected = expected_http_codes(args.expect_status)
    limits = parse_latency_limits(args.max_latency)
    args.output.mkdir(parents=True)
    (args.output / "captures").mkdir()
    config = {"schema": 1, "title": " ".join(args.title.split()), "url": args.url, "connect_ip": connect_ip,
              "expected_http": expected, "latency_limits_ms": limits, "timeout_seconds": args.timeout}
    webdiag.save_json(args.output / "case.json", config)
    return report_case(args)


def validate_phase(rows, phase):
    if rows and tuple(PHASES).index(phase) < tuple(PHASES).index(rows[-1][1]):
        raise ValueError("기준 → 장애 시점 → 복구 확인 순서로 기록하세요. 같은 단계의 재검사는 가능합니다.")
    baseline, incident, _ = selected_snapshots(rows)
    if phase != "baseline" and baseline is None and incident is None:
        raise ValueError("먼저 정상 HTTP 기준을 충족하는 기준 검사를 저장하세요.")
    if phase == "recovery" and incident is None:
        raise ValueError("먼저 장애 시점 검사를 저장하세요.")


def capture_case(args):
    if args.from_json and args.follow_up:
        raise ValueError("--follow-up은 새 검사를 실행할 때만 지정할 수 있습니다.")
    with case_lock(args.output):
        config = load_case(args.output)
        rows = read_snapshots(args.output, config)
        validate_phase(rows, args.phase)
        if args.from_json:
            result = webdiag.load_result(args.from_json)
            if not snapshot_matches(config, result):
                raise ValueError("같은 URL(쿼리 포함)과 직접 연결 조건에서 검사한 JSON을 지정하세요.")
        else:
            result = webdiag.check(config["url"], args.label or PHASES[args.phase], include_context=True,
                                   timeout=config["timeout_seconds"],
                                   connect_ip=config["connect_ip"])
            if args.follow_up:
                observed = run_follow_up(result, config["timeout_seconds"], config["expected_http"], config["latency_limits_ms"])
                if observed["dns"] or observed["tcp"]:
                    result["follow_up"] = observed
        number = max((row[0] for row in rows), default=0) + 1
        if number > 999999:
            raise ValueError("사건의 검사 기록 한도를 초과했습니다.")
        write_snapshot(args.output / "captures" / f"{number:06d}-{args.phase}.json", result)
        rows.append((number, args.phase, result, assessment(result, config["expected_http"], config["latency_limits_ms"])))
        render_case(args.output, config, rows)
    return 0


def report_case(args):
    with case_lock(args.output):
        config = load_case(args.output)
        render_case(args.output, config, read_snapshots(args.output, config))
    return 0


def import_watch(args):
    if args.incident < 1:
        raise ValueError("--incident에는 1 이상의 장애 번호를 지정하세요.")
    if args.output.exists():
        raise FileExistsError(f"이미 존재하는 사건 폴더입니다. {args.output}")
    settings, records, discarded_tail = load_watch_run(args.run_folder)
    history = WatchHistory(None, settings["failure_threshold"], settings["recovery_threshold"])
    for result, sample in records:
        history.add(result, sample)
    if args.incident > len(history.incidents):
        raise ValueError(f"반복 검사에 장애 #{args.incident} 기록이 없습니다.")
    incident = history.incidents[args.incident - 1]
    numbers = ((incident["last_normal_sample"], "baseline"), (incident["first_failure_sample"], "incident"),
               (incident["confirmed_sample"], "incident"), (incident["recovery_sample"], "recovery"),
               (incident["recovery_confirmed_sample"], "recovery"))
    expected = settings["expected_http"]
    config = {"schema": 1, "title": " ".join(args.title.split()), "url": records[0][0]["url"],
              "connect_ip": settings.get("connect_ip"), "expected_http": expected if isinstance(expected, list) else [],
              "latency_limits_ms": settings["latency_limits_ms"], "timeout_seconds": settings["timeout_seconds"],
              "watch_incident": {**incident, "discarded_incomplete_sample": discarded_tail}}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(prefix=".case-import-", dir=args.output.parent) as temp:
        staging = Path(temp) / "case"
        captures = staging / "captures"
        captures.mkdir(parents=True)
        webdiag.save_json(staging / "case.json", config)
        for number, phase in dict.fromkeys(numbers):
            if number is not None:
                result, sample = records[number - 1]
                if sample.get("follow_up"):
                    result = {**result, "follow_up": sample["follow_up"]}
                webdiag.save_json(captures / f"{number:06d}-{phase}.json", result)
        status = render_case(staging, config, read_snapshots(staging, config), announce=False)
        staging.rename(args.output)
    print(f"{status}\n인계 자료  {args.output / 'handoff.zip'}")
    return 0


def case_diagnosis(args):
    with case_lock(args.output):
        config = load_case(args.output)
        rows = read_snapshots(args.output, config)
        number = reference_sample(rows, args.sample)
        if args.case_command == "attach":
            recorded = read_diagnosis(args.from_dir, config)
        else:
            with TemporaryDirectory(prefix=".diagnose-", dir=args.output) as temp:
                run = Namespace(url=config["url"], output=Path(temp) / "result", dns_server=args.dns_server,
                                connect_ip=args.connect_ip, proxy=args.proxy, context=args.context,
                                address_families=args.address_families,
                                expect_status=config["expected_http"], timeout=config["timeout_seconds"])
                diagnose(run, announce_report=False, latency_limits=config["latency_limits_ms"])
                recorded = read_diagnosis(run.output, config)
        record_entry(args.output, "diagnoses", {"ref_sample": number, **recorded})
        render_case(args.output, config, rows)
    return 0


def case_note(args):
    note = {name: " ".join(getattr(args, name).split()) for name in ("action", "observation", "evidence")}
    if not note["action"]:
        raise ValueError("--action에 실제 조치 또는 확인 내용을 입력하세요.")
    with case_lock(args.output):
        config = load_case(args.output)
        rows = read_snapshots(args.output, config)
        record_entry(args.output, "notes", {"ref_sample": reference_sample(rows, args.sample), **note})
        render_case(args.output, config, rows)
    return 0


def list_cases(args):
    cases = [path for path in sorted(args.root.iterdir()) if path.is_dir() and (path / "case.json").is_file()]
    if not cases:
        print("이 폴더에 저장된 사건이 없습니다.")
        return 0
    print("사건 폴더 | 제목 | 상태 | 표본 | 재검사 | 조치 기록")
    for folder in cases:
        config = load_case(folder)
        rows = read_snapshots(folder, config)
        status = summarize_observations(*selected_snapshots(rows), with_latency=bool(config["latency_limits_ms"]))
        print(f"{folder.name} | {config['title']} | {status} | {len(rows)} | "
              f"{len(case_entries(folder, 'diagnoses'))} | {len(case_entries(folder, 'notes'))}")
    return 0


def add_commands(commands):
    case = commands.add_parser("case", help="기준·장애·복구를 한 사건으로 기록")
    steps = case.add_subparsers(dest="case_command", required=True)
    init = steps.add_parser("init", help="접속 조건을 고정하고 사건 폴더 생성")
    init.add_argument("url")
    init.add_argument("--output", type=Path, required=True)
    init.add_argument("--title", default="웹 접속 장애")
    init.add_argument("--connect-ip")
    init.add_argument("--expect-status", type=int, action="append")
    webdiag.add_timeout_option(init)
    add_latency_option(init)
    init.set_defaults(run=init_case)
    capture = steps.add_parser("capture", help="단계별 검사 또는 기존 JSON 추가 및 인계 갱신")
    capture.add_argument("output", type=Path)
    capture.add_argument("phase", choices=tuple(PHASES))
    capture_input = capture.add_mutually_exclusive_group()
    capture_input.add_argument("--from-json", type=Path)
    capture_input.add_argument("--label")
    capture.add_argument("--follow-up", action="store_true", help="검사 실패 시 DNS·TCP 확인 및 같은 주소의 웹 재검사 실행")
    capture.set_defaults(run=capture_case)
    report = steps.add_parser("report", help="저장 기록으로 인계 자료 재생성")
    report.add_argument("output", type=Path)
    report.set_defaults(run=report_case)
    importer = steps.add_parser("import-watch", help="반복 검사 장애의 표본을 새 사건 폴더로 가져오기")
    importer.add_argument("run_folder", type=Path, help="samples.jsonl이 있는 원본 반복 검사 폴더")
    importer.add_argument("--output", type=Path, required=True, help="새 사건 폴더")
    importer.add_argument("--incident", type=int, default=1, help="가져올 장애 번호. 기본값은 1")
    importer.add_argument("--title", default="반복 검사에서 발견한 웹 접속 장애")
    importer.set_defaults(run=import_watch)
    differential = steps.add_parser("diagnose", help="사건 URL을 재검사하고 조건 대조 결과 추가")
    differential.add_argument("output", type=Path)
    differential.add_argument("--sample", type=int, help="참조 표본 번호. 기본값은 최근 표본")
    differential.add_argument("--dns-server")
    differential.add_argument("--connect-ip")
    differential.add_argument("--proxy")
    differential.add_argument("--address-families", action="store_true", help="같은 URL을 IPv4와 IPv6로 각각 검사")
    differential.add_argument("--context", action="store_true")
    differential.set_defaults(run=case_diagnosis)
    attach = steps.add_parser("attach", help="기존 diagnose 폴더를 사건에 추가")
    attach.add_argument("output", type=Path)
    attach.add_argument("from_dir", type=Path)
    attach.add_argument("--sample", type=int, help="참조 표본 번호. 기본값은 최근 표본")
    attach.set_defaults(run=case_diagnosis)
    note = steps.add_parser("note", help="담당자 조치와 확인 근거 추가")
    note.add_argument("output", type=Path)
    note.add_argument("--sample", type=int, help="참조 표본 번호. 기본값은 최근 표본")
    note.add_argument("--action", required=True)
    note.add_argument("--observation", default="")
    note.add_argument("--evidence", default="")
    note.set_defaults(run=case_note)
    listing = steps.add_parser("list", help="상위 폴더의 사건 상태와 기록 수 보기")
    listing.add_argument("root", type=Path)
    listing.set_defaults(run=list_cases)
