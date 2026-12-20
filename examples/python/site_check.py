"""Nightly site check: what changed since the saved inventory, and tests on the devices you name.

    python site_check.py --inventory site.json                        # first run: saves the inventory
    python site_check.py --inventory site.json                        # later: lists what changed, exit code 1
    python site_check.py --inventory site.json --accept               # the changes are right: save the new one
    python site_check.py --out reports --sequence 1234 read_only_test.yaml --soak 1234 --duration 10m
    python site_check.py --out reports --compliance 1234 --ede 1234

Reports go to --out: JUnit XML for CI, HTML to read, the inventory and EDE as CSV. Exit code 0 when nothing changed
and every test passed, 1 when something did not.

The inventory, EDE export, soak test and sequences that only read need the read level. The compliance check needs the
write level: it changes nothing, but it probes the write services with an object that does not exist. A sequence with
write steps needs device control and --yes, which says that you agree to what it writes.

Uses BACTB_API_URL (default http://127.0.0.1:47880/api/v1/) and BACTB_API_TOKEN.
"""

import argparse
import json
import os

from bactb_api import ApiError, from_environment


def save(path: str, data: bytes) -> None:
    # Written next to the file and then renamed, so an interrupted run never leaves half an inventory.
    with open(path + ".new", "wb") as f:
        f.write(data)
    os.replace(path + ".new", path)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--inventory", metavar="FILE", help="compare the site with this inventory (JSON); saved when it does not exist")
    parser.add_argument("--accept", action="store_true", help="replace the saved inventory with today's")
    parser.add_argument("--compliance", type=int, action="append", default=[], metavar="DEVICE")
    parser.add_argument("--sequence", nargs=2, action="append", default=[], metavar=("DEVICE", "FILE"), help="a .json or .yaml test sequence")
    parser.add_argument("--soak", type=int, action="append", default=[], metavar="DEVICE")
    parser.add_argument("--duration", default="10m", help="of each soak test, e.g. 30s, 10m or 8h (default 10m)")
    parser.add_argument("--ede", type=int, action="append", default=[], metavar="DEVICE", help="save the point list")
    parser.add_argument("--out", default=".", help="folder for the reports (default: the current one)")
    parser.add_argument("--seconds", type=float, default=3, help="how long to wait for I-Am")
    parser.add_argument("--address", help="Who-Is to this address only (where broadcasts do not arrive)")
    parser.add_argument("--yes", action="store_true", help="agree to the write steps of the sequences")
    args = parser.parse_args()
    if not (args.inventory or args.compliance or args.sequence or args.soak or args.ede):
        parser.error("nothing to do: give --inventory, --compliance, --sequence, --soak or --ede")
    if args.accept and not args.inventory:
        parser.error("--accept needs --inventory")

    # Read the files first, so a wrong path shows before anything is sent.
    previous = None
    if args.inventory and os.path.exists(args.inventory):
        with open(args.inventory, encoding="utf-8-sig") as f:
            previous = json.load(f)
    sequences = []
    for device, path in args.sequence:
        with open(path, encoding="utf-8-sig") as f:
            text = f.read()
        sequences.append((int(device), path, json.loads(text) if path.lower().endswith(".json") else text))
    os.makedirs(args.out, exist_ok=True)

    api = from_environment("site_check.py")
    print(f"{len(api.discover(args.seconds, address=args.address))} device(s) answered Who-Is")
    failed = []

    def report(job: dict, name: str, *formats: str) -> None:
        for fmt in formats:
            extension = "xml" if fmt == "junit" else fmt
            save(os.path.join(args.out, f"{name}.{extension}"), api.report(job["id"], fmt))

    def run(name: str, test) -> None:
        """One check; the rest still run when it fails."""
        try:
            passed, detail = test()
        except ApiError as e:
            passed, detail = False, str(e)
        print(f"{'PASS' if passed else 'FAIL'}  {name}: {detail}", flush=True)
        if not passed:
            failed.append(name)

    def inventory():
        job = api.inventory(previous)
        result = job["result"]
        report(job, "inventory", "csv")
        changes = result.pop("changes", None) or []
        for change in changes:
            print(f"  {change['text']}")
        for device in result["devices"]:
            if device.get("problem") and previous is None:
                print(f"  Device {device['instance']}: {device['problem']}")
        if previous is None or args.accept:
            save(args.inventory, json.dumps(result, indent=2, ensure_ascii=False).encode("utf-8"))
            return True, f"{len(result['devices'])} device(s) saved to {args.inventory}"
        return not changes, f"{len(result['devices'])} device(s), {len(changes)} change(s) since {previous.get('taken', 'the saved one')}"

    def checks(job: dict, name: str):
        report(job, name, "junit", "html")
        result = job["result"]
        for check in result["results"]:
            if check["status"] == "fail":
                print(f"  {check['id']} {check['title']}: {check['detail']}")
        return result["passed"], f"{result['pass']} passed, {result['fail']} failed, {result['warn']} warnings, {result['skip']} skipped"

    def soak(device: int):
        job = api.soak(device, args.duration)
        report(job, f"soak-{device}", "junit", "html", "csv")
        r = job["result"]
        return r["passed"], f"{r['successRate']:.2%} of {r['requests']} answered, p99 {r['p99Ms']} ms, {r['timeouts']} without an answer"

    def ede(device: int):
        path = os.path.join(args.out, f"points-{device}.csv")
        save(path, api.ede(device))
        return True, f"saved to {path}"

    if args.inventory:
        run("inventory", inventory)
    for device in args.ede:
        run(f"EDE of device {device}", lambda: ede(device))
    for device in args.compliance:
        run(f"compliance of device {device}", lambda: checks(api.compliance(device), f"compliance-{device}"))
    for number, (device, path, sequence) in enumerate(sequences, 1):
        run(f"{os.path.basename(path)} on device {device}",
            lambda: checks(api.test_sequence(device, sequence, confirm=args.yes), f"sequence-{number}-{device}"))
    for device in args.soak:
        run(f"soak of device {device}", lambda: soak(device))

    print(f"{len(failed)} failed: {', '.join(failed)}" if failed else "All passed.")
    return 1 if failed else 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except ApiError as error:
        raise SystemExit(f"API: {error}")
    except KeyboardInterrupt:
        raise SystemExit("Stopped waiting. A job that has started goes on: see GET /jobs, and DELETE /jobs/{id} to cancel it.")
