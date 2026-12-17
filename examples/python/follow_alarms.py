"""Follow a device's alarms: show what is in alarm now, then print event notifications as they come.

    python follow_alarms.py 1234 nc:1 --seconds 300
    python follow_alarms.py 1234 nc:1 --confirmed --acknowledge "night shift"

This PC is added to the Notification Class's Recipient_List, so the API must allow writes
(bactb serve --allow-writes). The entry is removed at the end (and by the API if this script is
stopped hard, when the API disconnects or stops). With --acknowledge, every notification that asks
for acknowledgement is acknowledged (AcknowledgeAlarm) in that name: the device records it and tells
its other recipients, so only use it where that is what you want.
"""

import argparse
import threading
import time

from bactb_api import ApiError, from_environment


def show_alarms(api, device: int) -> None:
    alarms = api.alarms(device)
    if not alarms:
        print("Nothing in alarm.")
    for a in alarms:
        open_ = ", ".join(a.get("unacknowledged", [])) or "acknowledged"
        print(f"  {a['object']}: {a['state']} since {a.get('since', '?')} ({open_})")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("device", type=int)
    parser.add_argument("notification_class", help="e.g. nc:1 or 1")
    parser.add_argument("--seconds", type=float, default=60)
    parser.add_argument("--confirmed", action="store_true", help="ask for confirmed notifications")
    parser.add_argument("--acknowledge", metavar="NAME", help="acknowledge alarms that ask for it, as NAME")
    args = parser.parse_args()

    api = from_environment("follow-alarms.py")
    print(f"Device {args.device} now:")
    show_alarms(api, args.device)

    heard = []
    ready = threading.Event()

    def listen():
        ready.set()
        for e in api.events(args.seconds):
            if e["type"] != "event" or e["data"].get("device") != args.device:
                continue
            n = e["data"]
            heard.append(n)
            if n["notifyType"] == "ack-notification":
                # Someone (perhaps this script) acknowledged a transition: there is no change of state.
                print(f"{n['receivedUtc']}  {n['object']}: acknowledged ({n['toState']})", flush=True)
                continue
            print(f"{n['receivedUtc']}  {n['object']}: {n.get('fromState', '?')} -> {n['toState']}"
                  f"  [{n['notifyType']}, priority {n['priority']}{', ack required' if n.get('ackRequired') else ''}]"
                  f"{'  ' + n['message'] if n.get('message') else ''}", flush=True)
            if args.acknowledge and n.get("ackRequired"):
                try:
                    done = api.acknowledge(args.device, n["object"], source=args.acknowledge)
                    print(f"    {done['action']}", flush=True)
                except ApiError as error:
                    print(f"    not acknowledged: {error}", flush=True)

    listener = threading.Thread(target=listen, daemon=True)
    listener.start()
    ready.wait()
    time.sleep(0.5)  # let the stream open before enrolling, so the first notification is not missed
    entry = api.add_recipient(args.device, args.notification_class, confirmed=args.confirmed)
    print(f"Added this PC ({entry['recipient']}, process {entry['process']}) to {args.notification_class}; "
          f"following for {args.seconds:g} s...", flush=True)
    try:
        listener.join(args.seconds + 20)
    finally:
        removed = api.remove_recipient(args.device, args.notification_class, process=entry["process"])
    print(f"{len(heard)} notification(s); removed {removed['removed']} Recipient_List entry.")
    print(f"Device {args.device} now:")
    show_alarms(api, args.device)
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except ApiError as error:
        raise SystemExit(f"API: {error}")
