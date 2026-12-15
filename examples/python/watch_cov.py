"""Subscribe to COV of an object and print the notifications for a while.

    python watch_cov.py 1234 ai:1 --seconds 60

A COV subscription adds an entry to the device's subscription list, so the API must allow writes
(bactb serve --allow-writes). The subscription is cancelled at the end.
"""

import argparse
import threading
import time

from bactb_api import ApiError, from_environment


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("device", type=int)
    parser.add_argument("object")
    parser.add_argument("--seconds", type=float, default=30)
    args = parser.parse_args()

    api = from_environment("watch-cov.py")
    events = []
    ready = threading.Event()

    def listen():
        ready.set()
        for e in api.events(args.seconds):
            if e["type"] == "cov" and e["data"]["device"] == args.device:
                events.append(e)
                values = ", ".join(f"{p['property']}={p['values'][0]['text']}" for p in e["data"]["values"] if p.get("values"))
                print(f"{e['timeUtc']}  {e['data']['object']}: {values}", flush=True)

    listener = threading.Thread(target=listen, daemon=True)
    listener.start()
    ready.wait()
    time.sleep(0.5)  # let the stream open before subscribing, so the first notification is not missed
    sub = api.subscribe(args.device, args.object, lifetime=max(60, int(args.seconds) + 30))
    print(f"Subscribed (id {sub['id']}) for {args.seconds:g} s…", flush=True)
    try:
        listener.join(args.seconds + 20)
    finally:
        api.unsubscribe(sub["id"])
    print(f"{len(events)} notification(s); unsubscribed.")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except ApiError as error:
        raise SystemExit(f"API: {error}")
