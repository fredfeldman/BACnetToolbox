"""Add a date to a calendar, keeping its other dates.

    python add_holiday.py 1234 cal:1 2027-07-05
    python add_holiday.py 1234 cal:1 2027-12-24 --to 2027-12-31
    python add_holiday.py 1234 cal:1 2027-07-05 --remove

BACnet replaces a calendar's whole date list at once, so this reads the list, adds (or removes) one entry and
writes the list back. Schedules that use the calendar follow it at once, so the API must allow writes
(bactb serve --allow-writes). The list is shown before and after; the API's audit file has both.
"""

import argparse

from bactb_api import ApiError, from_environment


def show(dates: list) -> None:
    for d in dates:
        print(f"  {d['text']}")
    if not dates:
        print("  (none)")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("device", type=int)
    parser.add_argument("calendar", help="e.g. cal:1")
    parser.add_argument("date", help="yyyy-MM-dd, or a pattern such as *-12-25")
    parser.add_argument("--to", help="the last day, for a range")
    parser.add_argument("--remove", action="store_true", help="remove the date (or range) instead")
    args = parser.parse_args()

    api = from_environment("add-holiday.py")
    before = api.calendar(args.device, args.calendar)["dates"]
    print(f"{args.calendar} on device {args.device} now:")
    show(before)

    # Keep what the device returned, in its own shape: dates, ranges and week-n-day patterns.
    # A pattern reads back as "*-12-25 (*)"; "(*)" (any day of the week) is the same as leaving it out.
    def plain(v):
        return v.removesuffix(" (*)") if isinstance(v, str) else v

    keep = [{k: plain(d[k]) for k in ("date", "from", "to", "weekNDay") if d.get(k) is not None} for d in before]
    entry = {"from": plain(args.date), "to": plain(args.to)} if args.to else {"date": plain(args.date)}
    if args.remove:
        dates = [d for d in keep if d != entry]
        if len(dates) == len(keep):
            print(f"{entry} is not in the list; nothing changed.")
            return 1
    else:
        if entry in keep:
            print(f"{entry} is in the list already; nothing changed.")
            return 0
        dates = keep + [entry]

    after = api.set_calendar_dates(args.device, args.calendar, dates)["dates"]
    print("Written. Now:")
    show(after)
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except ApiError as error:
        raise SystemExit(f"API: {error}")
