"""Discover devices and print each one's objects with their present values.

    set BACTB_API_TOKEN=...            (bactb serve prints it; the app's API tab: Copy token)
    python discover_and_read.py --seconds 3
    python discover_and_read.py --address 127.0.0.1:47809     (Who-Is to one device only)

Read only: nothing on a device changes.
"""

import argparse

from bactb_api import ApiError, from_environment


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--seconds", type=float, default=3, help="how long to listen for I-Am (default 3)")
    parser.add_argument("--address", help="send the Who-Is to this address only, e.g. 127.0.0.1:47809")
    parser.add_argument("--max-objects", type=int, default=20, help="objects to read per device (default 20)")
    args = parser.parse_args()

    api = from_environment("discover-and-read.py")
    status = api.status()
    if not status["connected"]:
        raise SystemExit("The API is not connected: start bactb serve with --connect -i <interface>, or connect in the app.")
    print(f"{status['product']} {status['version'].split('+')[0]}, level {status['level']}, {status['link']}")

    devices = api.discover(args.seconds, address=args.address)
    print(f"{len(devices)} device(s)")
    for d in devices:
        info = api.device(d["instance"])
        print(f"\nDevice {d['instance']} '{info.get('name')}' at {d['address']} (vendor {d['vendorId']})")
        for obj in api.objects(d["instance"])[: args.max_objects]:
            if obj["type"] == "device":
                continue
            try:
                value = api.read_value(d["instance"], obj["id"])
            except ApiError as e:
                value = f"({e.message})"
            print(f"  {obj['id']:<24} {obj.get('name') or '':<30} {value}")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except ApiError as error:
        raise SystemExit(f"API: {error}")
