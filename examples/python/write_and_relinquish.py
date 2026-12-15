"""Command a value at a priority, read it back, then relinquish it.

    python write_and_relinquish.py 1234 av:1 21.5 --priority 8

Changes a device: the API must allow writes (bactb serve --allow-writes, or "Read and write" on the app's API tab),
and the person at the app is asked unless they allowed changes. Run it against a simulator or with the owner's OK.
"""

import argparse

from bactb_api import ApiError, from_environment


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("device", type=int)
    parser.add_argument("object", help="e.g. av:1, binary-output,2")
    parser.add_argument("value", help="number, active/inactive, or text")
    parser.add_argument("--priority", type=int, default=8)
    parser.add_argument("--property", default="present-value")
    parser.add_argument("--keep", action="store_true", help="leave the value in place (do not relinquish)")
    args = parser.parse_args()

    api = from_environment("write-and-relinquish.py")
    value = _number(args.value)
    before = api.read_value(args.device, args.object, args.property)
    try:
        api.write(args.device, args.object, args.property, value, priority=args.priority)
    except ApiError as e:
        raise SystemExit(f"Write refused: {e.message}")
    after = api.read_value(args.device, args.object, args.property)
    print(f"{args.object} {args.property}: {before} -> {after} (priority {args.priority})")
    if not args.keep:
        api.relinquish(args.device, args.object, args.priority, args.property)
        print(f"Relinquished priority {args.priority}: now {api.read_value(args.device, args.object, args.property)}")
    return 0


def _number(text: str):
    try:
        return int(text)
    except ValueError:
        try:
            return float(text)
        except ValueError:
            return text


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except ApiError as error:
        raise SystemExit(f"API: {error}")
