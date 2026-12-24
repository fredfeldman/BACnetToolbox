# Examples

- [`python/`](python): a small client for the integration API (`bactb_api.py`, standard library only) and scripts to
  discover and read, write and relinquish, watch COV, follow alarms, work with trends, calendars and backups, compare a
  site with its saved inventory, run compliance, sequence and soak tests, start simulated devices and emulated sites,
  analyze captures or live traffic, and check a device in CI.
- [`ci/`](ci): run a device check against `bactb serve` on loopback and a simulated device the API starts (PowerShell,
  bash, and a GitHub Actions workflow to copy into `.github/workflows/`).

The guide is [docs/integration-api.md](../docs/integration-api.md). Run the scripts against a simulator
(`bactb sim -i 127.0.0.1 --iam-to-asker`) or with the site owner's permission: several scripts change devices
(the guide's table says which level each needs).

In one terminal, a simulated device:

```powershell
bactb sim -i 127.0.0.1 --port 47809 --instance 4401 --iam-to-asker
```

In a second, the API (it prints a token; or set `BACTB_API_TOKEN` first):

```powershell
bactb serve --connect -i 127.0.0.1 --allow-writes
```

In a third, with `BACTB_API_TOKEN` set to that token:

```powershell
python examples/python/discover_and_read.py --address 127.0.0.1:47809
```
