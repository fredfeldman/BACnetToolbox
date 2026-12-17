"""Save a trend log's records to a CSV file.

    python trend_to_csv.py 1234 tl:1 zone.csv
    python trend_to_csv.py 1234 tl:1 zone.csv --count 500 --newest

Read only. The columns are the Trend tab's: timestamp (the device's local time), sequence, kind, value, and the
four status flags. On MS/TP a long log takes a while; --count keeps it short.
"""

import argparse

from bactb_api import ApiError, from_environment


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("device", type=int)
    parser.add_argument("log", help="e.g. tl:1")
    parser.add_argument("file")
    parser.add_argument("--count", type=int, default=10000, help="at most this many records (default 10000)")
    parser.add_argument("--newest", action="store_true", help="the latest records instead of the oldest")
    args = parser.parse_args()

    api = from_environment("trend-to-csv.py")
    text = api.trend_csv(args.device, args.log, args.count, args.newest)
    with open(args.file, "w", encoding="utf-8", newline="") as out:
        out.write(text)
    rows = text.splitlines()[1:]
    if rows:
        print(f"Saved {len(rows)} record{'' if len(rows) == 1 else 's'}, {rows[0].split(',')[0]} to {rows[-1].split(',')[0]}, to {args.file}.")
    else:
        print(f"The log is empty; saved the header to {args.file}.")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except ApiError as error:
        raise SystemExit(f"API: {error}")
