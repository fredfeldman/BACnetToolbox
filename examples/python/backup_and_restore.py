"""Back up a device's configuration to a file, or restore one.

    python backup_and_restore.py backup 1234 ahu1.json
    python backup_and_restore.py restore 1234 ahu1.json

The file is the JSON that `bactb backup` writes and `bactb restore` reads, so either can use the other's.

Both need the device-control level (bactb serve --allow-device-control). A backup only reads, but many devices stop
their control program until it ends. A restore replaces the device's configuration and may restart it, so the script
shows what it will write and asks first (--yes skips the question).

If the device has a Reinitialize password, put it in BACTB_DEVICE_PASSWORD or use --ask-password. It is not saved in
the file.
"""

import argparse
import getpass
import json
import os

from bactb_api import ApiError, from_environment


def size(file: dict) -> str:
    if file.get("recordAccess"):
        return f"{len(file.get('records') or [])} records"
    data = file.get("data") or ""
    return f"{len(data) * 3 // 4 - data.count('=')} octets"


def show(backup: dict) -> None:
    print(f"  device {backup['device']} \"{backup.get('deviceName', '')}\", taken {backup.get('taken', '?')}")
    for file in backup["files"]:
        print(f"  {file['object']} {file.get('name') or ''}: {size(file)}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("action", choices=["backup", "restore"])
    parser.add_argument("device", type=int)
    parser.add_argument("file", help="the backup file (JSON)")
    parser.add_argument("--ask-password", action="store_true", help="prompt for the device's Reinitialize password")
    parser.add_argument("--other-device", action="store_true", help="restore: allow a backup taken from another device")
    parser.add_argument("--yes", action="store_true", help="restore: do not ask")
    args = parser.parse_args()

    api = from_environment("backup-and-restore.py")
    password = getpass.getpass("Reinitialize password: ") if args.ask_password else os.environ.get("BACTB_DEVICE_PASSWORD")

    def step(job: dict) -> None:
        print(f"  … {job['message']}", flush=True)

    if args.action == "backup":
        # Mode "x" refuses to overwrite an older backup. Opened first, so a bad path shows before the device is touched.
        try:
            out = open(args.file, "x", encoding="utf-8")
        except FileExistsError:
            raise SystemExit(f"{args.file} exists already; choose another name.")
        saved = False
        try:
            with out:
                backup = api.backup(args.device, password, on_message=step)
                json.dump(backup, out, indent=2, ensure_ascii=False)
                saved = True
        finally:
            if not saved:
                os.remove(args.file)
        print(f"Saved to {args.file}:")
        show(backup)
        return 0

    with open(args.file, encoding="utf-8-sig") as f:
        backup = json.load(f)
    print(f"Restore device {args.device} from:")
    show(backup)
    if backup["device"] != args.device:
        print(f"  This backup is from device {backup['device']}, NOT {args.device}.")
    if not args.yes and input("This replaces the device's configuration. Type yes to go on: ").strip().lower() != "yes":
        print("Nothing was sent.")
        return 1
    api.restore(args.device, backup, password, other_device=args.other_device, on_message=step)
    print("Restored.")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except ApiError as error:
        raise SystemExit(f"API: {error}")
    except KeyboardInterrupt:
        raise SystemExit("Stopped waiting. A job that has started goes on: see GET /jobs, and DELETE /jobs/{id} to cancel it.")
