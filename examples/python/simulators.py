"""Start, list, change and stop simulated devices and emulated sites that the API runs.

    python simulators.py start --instance 4401 --objects ai:2,av:2,bo:1 --port 47809
    python simulators.py start --emulation ahu1.bacdev.json --instance 4402
    python simulators.py faults sim-1 --offline
    python simulators.py faults sim-1 --fault "service=read-property delay=800"
    python simulators.py value sim-1 av:1 present-value 21.5
    python simulators.py site site.json
    python simulators.py list
    python simulators.py stop sim-1

The API owns them: they run until you stop them or the API stops (a CI job ends with it, so nothing is left running).
On 127.0.0.1 (the default) the read level is enough and nothing leaves this computer. Any other interface answers the
devices and front ends on that network: that needs device control and --yes, and the person at the app is asked.

`site` reads site.json and the device profiles it names (.bacdev.json, next to site.json) on this computer and sends
them; the API never reads files. Profiles with a script are refused. Discover a site's devices through a router:
--address <router address> --network 65535.

`start` prints the simulator's id and address; with --github-output it also writes them for later steps.
"""

import argparse
import json
import os
import sys
from pathlib import Path

from bactb_api import ApiError, from_environment


def read_json(path: Path) -> dict:
    with open(path, encoding="utf-8-sig") as f:
        return json.load(f)


def show_simulator(sim: dict) -> None:
    faults = "; ".join((sim.get("faults") or []) + ([f"B/IP {sim['ipFaults']}"] if sim.get("ipFaults") else [])) or "no faults"
    # A named port is shared (as with bactb sim): it listens there and sends from a port of its own; both work.
    listening = f" (listening on :{sim['port']})" if sim.get("port") else ""
    print(f"{sim['id']}: {sim['kind']} {sim['instance']} \"{sim['name']}\" at {sim['address']}{listening}, {sim['objects']} objects, "
          f"{sim['requests']} requests, {faults}{', off line' if sim.get('offline') else ''} (started by {sim['startedBy']})")


def show_site(site: dict) -> None:
    routers = ", ".join(r["address"] for r in site["routers"])
    print(f"{site['id']}: site \"{site['name']}\", {len(site['devices'])} devices, routers at {routers}, "
          f"{site['requests']} requests (started by {site['startedBy']})")


def site_profiles(site: dict, folder: Path) -> dict:
    names = set()
    for router in site.get("routers") or []:
        for network in router.get("networks") or []:
            names.update(network.get("devices") or [])
            names.update(c["profile"] for c in network.get("copies") or [])
    profiles = {}
    for name in sorted(names):
        path = folder / name
        if not path.is_file():
            raise SystemExit(f"The site names {name}, but {path} does not exist.")
        profiles[name] = read_json(path)
    return profiles


def number_or_text(text: str):
    for kind in (int, float):
        try:
            return kind(text)
        except ValueError:
            pass
    return {"true": True, "false": False, "null": None}.get(text.lower(), text)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--interface", default="127.0.0.1", help="the PC's address to run on (default 127.0.0.1: this PC only)")
    parser.add_argument("--yes", action="store_true", help="confirm: needed for any interface other than loopback")
    sub = parser.add_subparsers(dest="action", required=True)

    start = sub.add_parser("start", help="start a simulated device, or emulate one from a device profile")
    start.add_argument("--instance", type=int)
    start.add_argument("--name")
    start.add_argument("--port", type=int, default=0, help="UDP port (default: a free one)")
    start.add_argument("--objects", help='e.g. "ai:2,av:2,bo:1" (default: a small mix)')
    start.add_argument("--profile", type=Path, help="a simulator profile (bactb sim --save)")
    start.add_argument("--emulation", type=Path, help="a device profile (.bacdev.json from bactb clone or learn)")
    start.add_argument("--replay", choices=["off", "first", "only"], help="with --emulation: answer with recorded replies")
    start.add_argument("--fault", action="append", default=[], help='a fault rule, e.g. "service=read-property every=3 delay=800" (repeat for more)')
    start.add_argument("--github-output", action="store_true", help="also write id and address to $GITHUB_OUTPUT")

    faults = sub.add_parser("faults", help="change a simulator's faults")
    faults.add_argument("id")
    faults.add_argument("--fault", action="append", help="a fault rule (repeat); --clear removes them all")
    faults.add_argument("--clear", action="store_true")
    faults.add_argument("--ip-faults", help='B/IP faults, e.g. "bad-length=5" or "nak"')
    faults.add_argument("--offline", action="store_true", help="stop answering")
    faults.add_argument("--online", action="store_true", help="answer again")

    value = sub.add_parser("value", help="set a property inside a simulator, as its own program would")
    value.add_argument("id")
    value.add_argument("object")
    value.add_argument("property")
    value.add_argument("value")

    site = sub.add_parser("site", help="start an emulated site from site.json and its profiles")
    site.add_argument("file", type=Path)

    sub.add_parser("list", help="the simulators and sites the API runs")

    stop = sub.add_parser("stop", help="stop a simulator (sim-N) or site (site-N)")
    stop.add_argument("id")

    args = parser.parse_args()
    api = from_environment("simulators.py")
    try:
        if args.action == "start":
            options = {"instance": args.instance, "name": args.name, "port": args.port, "objects": args.objects,
                       "profile": read_json(args.profile) if args.profile else None,
                       "emulation": read_json(args.emulation) if args.emulation else None,
                       "replay": args.replay, "faults": args.fault or None}
            sim = api.start_simulator(args.interface, args.yes, **{k: v for k, v in options.items() if v is not None})
            show_simulator(sim)
            if args.github_output and os.environ.get("GITHUB_OUTPUT"):
                with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as out:
                    out.write(f"id={sim['id']}\naddress={sim['address']}\n")
        elif args.action == "faults":
            change = {}
            if args.clear or args.fault:
                change["faults"] = [] if args.clear else args.fault
            if args.ip_faults is not None:
                change["ipFaults"] = args.ip_faults
            if args.offline or args.online:
                change["offline"] = args.offline
            show_simulator(api.set_simulator_faults(args.id, args.yes, **change))
        elif args.action == "value":
            answer = api.set_simulator_value(args.id, args.object, args.property, number_or_text(args.value), args.yes)
            print(f"{args.object} {answer['property']} = {', '.join(str(v.get('value')) for v in answer.get('values') or [])}")
        elif args.action == "site":
            data = read_json(args.file)
            show_site(api.start_site(data, site_profiles(data, args.file.parent), args.interface, args.yes))
        elif args.action == "list":
            for sim in api.simulators():
                show_simulator(sim)
            for running in api.sites():
                show_site(running)
        elif args.id.startswith("site-"):
            show_site(api.stop_site(args.id, args.yes))
            print("stopped")
        else:
            show_simulator(api.stop_simulator(args.id, args.yes))
            print("stopped")
    except ApiError as e:
        print(f"API: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
