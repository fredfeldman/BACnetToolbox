"""Checks a device through the API, for CI: found by Who-Is, object list readable, values readable, and (when the API
allows writes) a commanded value takes effect and is relinquished. Exit code 0 when every check passes.

    python ci_check.py --device 4401 --address 127.0.0.1:47809 --junit results.xml

Uses BACTB_API_URL (default http://127.0.0.1:47880/api/v1/) and BACTB_API_TOKEN.
"""

import argparse
import time
import xml.etree.ElementTree as ET

from bactb_api import ApiError, from_environment


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--device", type=int, required=True)
    parser.add_argument("--address", help="Who-Is to this address only (where broadcasts do not arrive)")
    parser.add_argument("--seconds", type=float, default=2)
    parser.add_argument("--junit", help="write the results as JUnit XML to this file")
    args = parser.parse_args()

    api = from_environment("ci_check.py")
    results = []

    def check(name, test):
        started = time.monotonic()
        try:
            detail = test()
            results.append((name, None, time.monotonic() - started))
            print(f"PASS  {name}{f': {detail}' if detail else ''}")
        except (ApiError, AssertionError, KeyError) as e:
            results.append((name, str(e) or type(e).__name__, time.monotonic() - started))
            print(f"FAIL  {name}: {e}")

    state = {}

    def connected():
        status = api.status()
        assert status["connected"], "the API is not connected"
        state["level"] = status["level"]
        return f"{status['link']}, level {status['level']}"

    def found():
        devices = api.discover(args.seconds, args.device, args.device, args.address)
        assert any(d["instance"] == args.device for d in devices), f"device {args.device} did not answer Who-Is"
        return f"{len(devices)} device(s)"

    def object_list():
        objects = api.objects(args.device)
        state["objects"] = [o for o in objects if o["type"] != "device"]
        assert state["objects"], "no objects besides the device"
        return f"{len(objects)} objects"

    def values():
        read = 0
        for o in state.get("objects", []):
            if o["type"] in ("analog-input", "analog-value", "analog-output", "binary-input", "binary-value", "binary-output"):
                api.read_value(args.device, o["id"])
                read += 1
        assert read > 0, "no analog or binary objects to read"
        return f"{read} present values"

    def command_and_relinquish():
        target = next((o["id"] for o in state.get("objects", []) if o["type"] == "analog-value"), None)
        if state.get("level") == "read" or target is None:
            return "skipped (read-only API or no analog-value)"
        api.write(args.device, target, "present-value", 42.5, priority=8)
        assert abs(api.read_value(args.device, target) - 42.5) < 0.01, "the written value did not take effect"
        api.relinquish(args.device, target, 8)
        return f"{target} commanded to 42.5 at priority 8 and relinquished"

    for name, test in [("connected", connected), ("device answers Who-Is", found), ("object list", object_list),
                       ("present values", values), ("command and relinquish", command_and_relinquish)]:
        check(name, test)

    if args.junit:
        suite = ET.Element("testsuite", name="bactb device check", tests=str(len(results)),
                           failures=str(sum(1 for _, f, _ in results if f)))
        for name, failure, seconds in results:
            case = ET.SubElement(suite, "testcase", classname=f"device-{args.device}", name=name, time=f"{seconds:.3f}")
            if failure:
                ET.SubElement(case, "failure", message=failure)
        ET.ElementTree(suite).write(args.junit, encoding="utf-8", xml_declaration=True)

    failed = sum(1 for _, f, _ in results if f)
    print(f"{len(results) - failed} passed, {failed} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except ApiError as error:
        raise SystemExit(f"API: {error}")
