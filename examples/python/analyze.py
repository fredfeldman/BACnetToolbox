"""Analyze BACnet/IP or MS/TP traffic: a saved capture, or live. It only listens.

    python analyze.py file site.pcapng --report site.html
    python analyze.py file trunk.pcapng --kind mstp --baud 38400 --problems
    python analyze.py sources
    python analyze.py listen "\\Device\\NPF_{...}" --duration 10m
    python analyze.py listen COM5 --kind mstp --duration 1h --report trunk.html
    python analyze.py listen agent://192.0.2.10 --kind mstp
    python analyze.py listen sim --kind mstp --duration 20s

A capture is read here and sent to the API. A live source is one of the API's computer: name it yourself (sources
lists them) and be sure a serial port is the trunk's. New findings are printed as they are made; Ctrl+C stops
listening and still prints the results. The read level is enough and no BACnet connection is needed.

An agent must be known on the API's computer, or give --fingerprint (bactb-agent fingerprint prints it) with the
agent's token in BACTB_AGENT_TOKEN here.

Exit code: 0, 1 when a finding is at least as bad as --fail-on, or 2 when the API refused or the analysis failed.
"""

import argparse
import os
import pathlib
import queue
import sys
import threading
import time

from bactb_api import ApiError, from_environment

SEVERITIES = ["info", "warning", "problem"]


def show_sources(api) -> None:
    sources = api.capture_sources()
    print(f"Npcap/libpcap: {sources.get('npcap') or 'not available: ' + str(sources.get('npcapProblem'))}")
    for i in sources["interfaces"]:
        state = "loopback" if i["loopback"] else "up" if i["up"] else "down"
        print(f"  {i['name']}\n      {i.get('description') or ''} ({state}) {', '.join(i['addresses'])}")
    print(f"Serial ports: {', '.join(sources['serialPorts']) or 'none'}")


def finding_line(finding: dict) -> str:
    times = f" (x{finding['count']})" if finding["count"] > 1 else ""
    return f"{finding['severity'].upper():8} {finding['kind']}: {finding['text']}{times}"


def milliseconds(timing) -> str:
    return "-" if not timing else f"median {timing['median']:.1f} ms, 95% {timing['p95']:.1f} ms, max {timing['max']:.1f} ms"


def show(analysis: dict) -> list:
    """Print the results; returns the findings."""
    print(f"\n{analysis['source']} ({analysis['id']}, {analysis['state']})")
    if analysis.get("ip"):
        ip = analysis["ip"]
        findings = ip["findings"]
        print(f"  {ip['bacnet']} BACnet/IP packets of {ip['packets']} in {ip['seconds']:.1f} s, {ip['malformed']} malformed; "
              f"{ip['deviceCount']} devices, {analysis['transactions']} requests")
        for d in ip["devices"][:10]:
            print(f"    {d['address']}{' (device %d)' % d['instance'] if d.get('instance') is not None else ''}: "
                  f"{d['requestsReceived']} requests, {d['timeouts']} unanswered; {milliseconds(d.get('latencyMs'))}")
    elif analysis.get("mstp"):
        trunk = analysis["mstp"]
        findings = trunk["findings"]
        print(f"  {trunk['validFrames']} good frames at {trunk['baud']} baud in {trunk['seconds']:.1f} s; "
              f"{trunk['headerCrcErrors']} header and {trunk['dataCrcErrors']} data CRC errors; "
              f"bus busy {100 * trunk['utilisation']:.0f}%, token lost {trunk['lostTokens']} times")
        print(f"    ring {' > '.join(map(str, trunk['ring'])) or '-'}; token loop {milliseconds(trunk.get('tokenLoopMs'))}")
    else:
        findings = []
    for note in analysis["notes"]:
        print(f"  Note: {note}")
    for f in findings:
        print(f"  {finding_line(f)}")
    if not findings:
        print("  No findings.")
    return findings


def show_problems(api, analyzer_id: str) -> None:
    page = api.analyzer_transactions(analyzer_id, problems=True, limit=50)
    print(f"\n{page['total']} requests failed, went unanswered or were retried{' (the first 50)' if page['total'] > 50 else ''}:")
    for t in page["items"]:
        print(f"  {t['timeUtc']}  {t['client']} -> {t['server']}  {t['service']}: {t['outcome']}, {t['retries']} retries")


def listen(api, args) -> str:
    """Start a live analyzer, print its findings as they come, and return its id when it has ended."""
    events = queue.Queue()
    stream_open = threading.Event()

    def follow() -> None:
        try:
            for e in api.events(on_open=stream_open.set):
                if e["type"] == "finding":
                    events.put(e["data"])
        except (ApiError, OSError) as error:
            print(f"The event stream ended ({error}); the results still follow.", file=sys.stderr)
        finally:
            stream_open.set()

    threading.Thread(target=follow, daemon=True).start()
    stream_open.wait(10)  # so the first finding is not missed

    agent = {"fingerprint": args.fingerprint, "agentToken": os.environ.get("BACTB_AGENT_TOKEN")} if args.fingerprint else {}
    job = api.start_analyzer(args.kind, args.source, args.duration, name=args.name, baud=args.baud, filter=args.filter, **agent)
    analyzer_id = job["id"]
    print(f"{analyzer_id}: listening on {args.source} for {args.duration}; Ctrl+C stops it and keeps the results", flush=True)

    def print_new() -> None:
        while not events.empty():
            e = events.get()
            if e["analyzer"] == analyzer_id:
                print(f"{time.strftime('%H:%M:%S')}  {finding_line(e['finding'])}", flush=True)

    try:
        while job["state"] == "running":
            time.sleep(0.5)
            print_new()
            job = api.job(analyzer_id)
    except KeyboardInterrupt:
        print("Stopping...", flush=True)
        api.cancel(analyzer_id)
        while api.job(analyzer_id)["state"] == "running":
            time.sleep(0.2)
    except ApiError:
        # Whatever went wrong, do not leave it listening.
        try:
            api.cancel(analyzer_id)
        except ApiError:
            pass
        raise
    print_new()
    return analyzer_id


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    actions = parser.add_subparsers(dest="action", required=True)
    actions.add_parser("sources", help="the API computer's capture interfaces and serial ports; opens none")

    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--baud", type=int, help="mstp: the trunk's baud rate (a serial port's is found by listening)")
    common.add_argument("--name", help="shown in the results and the report")
    common.add_argument("--report", type=pathlib.Path, metavar="FILE", help="save the report: .html or .pdf")
    common.add_argument("--problems", action="store_true", help="also list the requests that failed or were retried")
    common.add_argument("--fail-on", choices=SEVERITIES, help="exit with 1 for a finding this bad or worse")

    file = actions.add_parser("file", parents=[common], help="a saved pcapng, pcap or .bactbraw")
    file.add_argument("file", type=pathlib.Path)
    file.add_argument("--kind", choices=["ip", "mstp"], help="default: mstp for a .bactbraw, else ip")

    live = actions.add_parser("listen", parents=[common], help="a capture interface, serial port, agent or sim")
    live.add_argument("source", help="ip: interface name, IPv4 address or part of its description; mstp: serial port, agent://HOST or sim")
    live.add_argument("--kind", choices=["ip", "mstp"], default="ip")
    live.add_argument("--duration", default="10m", help="e.g. 30s, 10m, 2h (default 10m, at most 24h)")
    live.add_argument("--filter", help="ip: capture filter (default: udp portrange 47808-47823)")
    live.add_argument("--fingerprint", help="an agent's certificate fingerprint, when the API's computer does not know it yet")
    args = parser.parse_args()
    if getattr(args, "report", None) and args.report.suffix.lower() not in (".html", ".pdf"):
        parser.error("--report ends in .html or .pdf")

    for stream in (sys.stdout, sys.stderr):
        stream.reconfigure(errors="replace")  # findings have characters (Ω) that a redirected Windows console cannot encode
    api = from_environment("analyze.py")
    try:
        if args.action == "sources":
            show_sources(api)
            return 0

        if args.action == "file":
            kind = args.kind or ("mstp" if args.file.suffix.lower() == ".bactbraw" else "ip")
            analysis = api.analyze(kind, args.file.read_bytes(), name=args.name or args.file.name, baud=args.baud)
        else:
            analysis = api.analyzer(listen(api, args))

        findings = show(analysis)
        if args.problems:
            show_problems(api, analysis["id"])
        if args.report:
            args.report.write_bytes(api.report(analysis["id"], args.report.suffix[1:].lower()))
            print(f"\nReport: {args.report}")
        if analysis["state"] != "succeeded":
            print(f"The analysis {analysis['state']}: {analysis.get('error')}", file=sys.stderr)
            return 2
    except (ApiError, OSError) as e:
        print(f"API: {e}" if isinstance(e, ApiError) else e, file=sys.stderr)
        return 2
    if args.fail_on and any(SEVERITIES.index(f["severity"]) >= SEVERITIES.index(args.fail_on) for f in findings):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
