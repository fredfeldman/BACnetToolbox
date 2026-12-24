# BACnet Tool Box

A Windows tool for testing and troubleshooting **BACnet/IP** and **BACnet MS/TP** networks. There is a desktop
app (`BACnetToolBox.exe`) and a command line (`bactb`); both are built on the same libraries.

<img width="1919" height="1040" alt="image" src="https://github.com/user-attachments/assets/65efa841-8bae-4ec2-b7c9-900a9d9c9929" />

- **Client:** find devices and routers (Who-Is, Who-Is-Router-To-Network), browse objects and properties, read
  and write, COV subscriptions, schedules and calendars, trend logs, alarms and events, file transfer, backup and
  restore, and device management (clock sync, creating and deleting objects, Who-Has, text messages, giving new
  devices an instance with You-Are, ReadRange), and audit logs (who changed what, with AuditLogQuery). Over B/IP, B/IPv6, MS/TP (an RS-485 adapter, joining the token ring) and BACnet/SC (TLS 1.3 to a hub).
- **Simulator and emulation:** simulated devices that answer like real ones, with fault injection (errors,
  rejects, aborts, delays, MS/TP faults). A real controller can be cloned to an editable profile and emulated.
- **Passive analysis:** an MS/TP bus analyzer (token ring, timing, missed tokens, late replies, CRC errors) and a
  BACnet/IP analyzer (Npcap or capture files). Captures are saved as PCAPNG that opens in Wireshark.
- **Audits and tests:** a BBMD and foreign-device audit, a compliance check, test sequences (YAML or JSON), soak
  runs and inventories, with HTML, PDF and JUnit reports.
- **Tools:** a frame decoder and builder, calculators (CRCs, tags, MS/TP timing) and field troubleshooting guides.
- **Remote MS/TP agent:** `bactb-agent` runs on a Raspberry Pi with an RS-485 HAT and streams the bus to the
  toolbox over TLS; see [deploy/agent/README.md](deploy/agent/README.md).

Version 0.10.0. Every feature is covered by automated tests against the built-in simulators; checks against more
real third-party devices, trunks and a real BACnet/SC device are still to come.

## Safe on a live site

- **Passive by default.** The analyzers only listen. Nothing is sent until you connect and act.
- **Changes need confirming.** In the app, writes and other changes to a device ask first ("Confirm writes" is on
  by default). In `bactb`, `write` writes only what you give it; other commands change a device only with an
  explicit option: `--write-tests` or `--dcc-test` for the compliance check, `--yes` for restore and for alarm
  enrolment and acknowledgement.
- **Nothing is picked for you.** Serial ports and outputs are never chosen automatically. With more than one
  network on the PC, you choose the interface; the simulators default to 127.0.0.1.
- **No secrets on disk.** Passwords, API keys, agent tokens and certificate passwords are kept in memory only.
  Project files never contain them, and cloned device profiles never contain real DCC/Reinitialize passwords or
  certificates.

## Requirements

- Windows 10 or 11 (x64) for the app.
- [.NET 10 SDK](https://dotnet.microsoft.com/download) to build.
- [Npcap](https://npcap.com) for live BACnet/IP capture (not included). Saved captures, the MS/TP analyzer and
  everything else work without it.
- For MS/TP: a USB RS-485 adapter. For passive capture, use a listen-only adapter.

## Build and run

```powershell
dotnet build BACnetToolbox.slnx
dotnet test BACnetToolbox.slnx
dotnet run --project src/BACnetToolbox.App
dotnet run --project src/BACnetToolbox.Cli -- --help
```

A first try without any hardware: start a simulator on the loopback address and discover it.

```powershell
dotnet run --project src/BACnetToolbox.Cli -- sim -i 127.0.0.1 --duration 2m
dotnet run --project src/BACnetToolbox.Cli -- discover -i 127.0.0.1
```

### Windows release

`deploy/windows/build.ps1` publishes the app and `bactb` self-contained for win-x64, then makes a portable zip
and an installer with [Inno Setup 6](https://jrsoftware.org/isinfo.php). Code signing is optional
(`-SignThumbprint`). The outputs go to `out/`.

## Command line

`bactb --help` lists the commands; `bactb <command> --help` explains each one. Common options: `-i` (local
interface), `-p` (UDP port), `--bbmd`, `-a` (device address, skipping Who-Is), `--duration` (90s, 5m, 2h).

| Exit code | Meaning |
|-----------|---------|
| 0 | OK |
| 1 | The device answered with an error, or a check failed |
| 2 | No response |
| 3 | Usage, file or network problem |
| 4 | A bug in `bactb` (set `BACTB_DEBUG=1` for details) |
| 130 | Cancelled with Ctrl+C |

### Device management

| Command | Does | Changes the device |
|---------|------|--------------------|
| `bactb time-sync --device N` (or `--broadcast`, `--network N`) `[--utc] [--time T]` | TimeSynchronization / UTCTimeSynchronization | Yes: `--yes` |
| `bactb who-has av:1` or `bactb who-has --name "Zone temp"` | Which devices have an object (Who-Has / I-Have) | No |
| `bactb create-object N av [--instance I] [--name X] [--set units=degrees-celsius …]` | CreateObject with initial values | Yes: `--yes` |
| `bactb delete-object N av:5` | DeleteObject | Yes: `--yes` |
| `bactb text "message" --device N [--urgent] [--class C]` (or `--broadcast`) | Confirmed / UnconfirmedTextMessage | Yes: `--yes` |
| `bactb who-am-i` | List devices without an instance that send Who-Am-I | No |
| `bactb you-are SERIAL INSTANCE` | Give such a device its instance (You-Are), then check its I-Am | Yes: `--yes` |
| `bactb read-range N tl:1 [--position P \| --sequence S \| --time T] [--count C]` | ReadRange of any list property | No |

In the app, the **Device** tab does the same for the device selected in the network map: read and set its
clock (or every device's, as a separate button), create and delete objects (the map's object list is read again
after), Who-Has, text messages, listening for Who-Am-I and assigning an instance, and ReadRange. Every change asks
first and is written to the log. Nothing is broadcast unless `--broadcast` or `--network` says so. The simulator answers all of these. With
`--unconfigured --serial SN` it starts without an instance and sends Who-Am-I until a matching You-Are, and
`--allow-delete-all` lets DeleteObject remove its profile's objects too (by default only objects made by
CreateObject).

### Audit logs

BACnet 2020 devices can keep an Audit Log: a record of each change made to them (writes, created and deleted
objects, communication control, resets, subscriptions, clock changes), who asked for it and whether it worked.
`bactb audit` reads it and changes nothing:

| Command | Does |
|---------|------|
| `bactb audit query N [--log al:1] [--object av:1] [--property pv] [--priority P] [--operations write,create] [--successful]` | AuditLogQuery by target: changes made to device N, oldest first |
| `bactb audit query N --source-device S` (or `--source-address ip:port`) | AuditLogQuery by source: changes asked for by that device or address |
| `bactb audit query N … --start SEQ --count C` | Page through a long log (the end of each run says where to carry on) |
| `bactb audit listen [--seconds S]` | Print audit notifications sent to this PC; confirmed ones are acknowledged |
| `bactb read-range N al:1 log-buffer [--position P --count C]` | The raw Log_Buffer with ReadRange |

In the app, the **Audit** tab does the same for the device selected in the network map: query by target or by
source with the same filters, page through with Read more (failed changes show in red), save the records as CSV,
and listen for audit notifications. It only reads. The integration API and its MCP tools offer the same at the read
level (`POST /devices/{i}/audit-logs/query`, `query_audit_log`); see the guide.

A simulated device keeps one with `--objects …,al:1` (or `al:1` in the app's Simulator objects): it records what is done to it (including attempts that
failed), clock changes, and audit notifications other devices send it, and answers AuditLogQuery and ReadRange.

## Integration API

An HTTP + JSON API for scripts, CI, other software and AI assistants (MCP): connect over B/IP, discover (as a job), read devices,
objects and properties, read lists by range, find objects (Who-Has), hear new devices (Who-Am-I), read alarms and
event enrollments, read schedules, calendars and trend logs (JSON or CSV), list and read files, inventory
the site and compare it with an earlier inventory, export EDE point lists, run soak tests and read-only test sequences, decode frames, and follow events (Server-Sent Events), including event notifications sent to this
computer. Clients can also start simulated devices, emulate a device from its profile and run whole emulated sites
(routers, networks and devices), with faults: on 127.0.0.1 that needs only the read level, since nothing leaves this
PC; on any other interface they answer that network, so it is device control. The analyzers are there too: send a
capture file, or listen to an Npcap interface, a serial port or a remote agent, and get findings, statistics and a
report. They never transmit and need only the read level. The API is read only unless whoever
starts it allows more:

- **Write** (`--allow-writes`, or "Clients may" on the API tab): write properties, relinquish priorities, COV
  subscriptions, the compliance check, create objects, set the clock of or send a text message to one device, acknowledge alarms, change
  schedules and calendars, and add or remove this PC in a Notification Class's Recipient_List (entries it adds go again when it disconnects or stops).
- **Device control** (`--allow-device-control`): also DeviceCommunicationControl and ReinitializeDevice (cold or warm
  start, activate changes), back up and restore a device, write files, tests that write (compliance write and DCC tests, sequences with write steps), delete objects, give a new device its instance (You-Are), and broadcast the time or a text
  message to every device. Each request must carry `"confirm": true`, and disabling communication needs minutes,
  so the device comes back by itself.
- In the app, each change is shown for you to allow or refuse, unless you tick "Allow changes without asking".
- Every change a client asks for (allowed, refused or failed) goes to the log and an audit file of JSON lines:
  `--audit`, else `bactb-api-audit.jsonl` in the current folder; in the app, next to the saved project. Passwords and
  the token are never written.

- In the app, the API tab starts it. It shares the window's connection: what a script connects and discovers
  shows in the window, and the tab lists the clients.
- `bactb serve` runs it without the window.

```powershell
bactb serve --connect -i 127.0.0.1
```

- It listens on 127.0.0.1:47880 only. Another address (`--listen`) is served over TLS, with `--api-cert` or a
  certificate made in memory for the run (its fingerprint is printed).
- Every request needs `Authorization: Bearer <token>`. The token is new each start and printed once, or taken
  from `BACTB_API_TOKEN`. It is never written to a file or a log.
- The API is described at `/api/v1/openapi.json`. Long operations return `202` with a job (`/api/v1/jobs/{id}`).
- Requests are limited to one at a time per device, and fewer in flight on MS/TP, so a busy script cannot flood the bus.

With `BACTB_API_TOKEN` set before starting `serve`, from PowerShell:

```powershell
$h = @{ Authorization = "Bearer $env:BACTB_API_TOKEN" }
Invoke-RestMethod http://127.0.0.1:47880/api/v1/discover -Method Post -Headers $h -ContentType application/json -Body '{"seconds":3}'
Invoke-RestMethod http://127.0.0.1:47880/api/v1/devices/1234/objects/ai:1/properties/pv -Headers $h
```

With `--allow-writes`, write and relinquish priority 8:

```powershell
Invoke-RestMethod http://127.0.0.1:47880/api/v1/devices/1234/objects/av:1/properties/pv -Method Put -Headers $h -ContentType application/json -Body '{"value":21.5,"priority":8}'
Invoke-RestMethod "http://127.0.0.1:47880/api/v1/devices/1234/objects/av:1/properties/pv?priority=8" -Method Delete -Headers $h
```

### AI assistants (MCP)

The same operations are offered as Model Context Protocol tools (`discover`, `read_property`, `write_property`,
`relinquish`, `subscribe_cov`, `device_communication_control` …), with read-only and destructive hints. The server's
level decides which tools are listed and allowed; an assistant cannot raise it, and changes still go through the
app's confirm dialog and the audit file. Device-control tools need `confirm: true`.

- `bactb mcp` serves the tools over stdio, with its own connection and no network port. Read only unless
  `--allow-writes` or `--allow-device-control`:

  ```json
  { "mcpServers": { "bactb": { "command": "bactb", "args": ["mcp", "--connect", "-i", "127.0.0.1"] } } }
  ```

- `bactb mcp --url http://127.0.0.1:47880/api/v1/` gives an assistant the open app's (or a `bactb serve`'s)
  connection, with the token in `BACTB_API_TOKEN`. On the app's API tab, **Copy MCP setup** copies this entry with the
  address and token filled in.
- Assistants that speak MCP over HTTP can use `http://127.0.0.1:47880/api/v1/mcp` with the bearer token. Some security
  software (seen with Norton) breaks plain HTTP to paths ending in `/mcp`; use `bactb mcp --url` there.

### Guide, Python and CI

The full guide (safety rules, values and errors, every endpoint, events, MCP, troubleshooting) is
[docs/integration-api.md](docs/integration-api.md). [examples/python](examples/python) has a standard-library client
and scripts (discover and read, write and relinquish, watch COV, follow and acknowledge alarms, save a trend log as CSV, add a holiday to a calendar, back up and restore a device, a nightly site check with inventory changes and test reports, start simulators and emulated sites, analyze a capture or live traffic, a CI check with JUnit output), and
[examples/ci](examples/ci) runs that check against `bactb serve` on loopback and a simulated device the API starts,
with a GitHub Actions workflow to copy.

## Repository layout

| Folder | Contents |
|--------|----------|
| `src/BACnetToolbox.Protocol` | Encoding and decoding: tags, services, NPDU/APDU |
| `src/BACnetToolbox.Datalink` | B/IP and B/IPv6 BVLL, MS/TP frames and state machines, BVLC-SC |
| `src/BACnetToolbox.Transport` | B/IP, B/IPv6, MS/TP serial, BACnet/SC, capture |
| `src/BACnetToolbox.Engine` | Client, simulator, emulation, analyzers, tests and audits |
| `src/BACnetToolbox.Hosting` | One connection shared by the window, the CLI and the integration API: opening each datalink, the session with its client, COV and devices heard |
| `src/BACnetToolbox.Api` | The integration API: HTTP + JSON, jobs, event stream, token and TLS rules (`bactb serve`), and its MCP tools (`bactb mcp`) |
| `src/BACnetToolbox.Project` | Project files, reports, exports, capture logs |
| `src/BACnetToolbox.Scripting` | C# scripts for emulated devices |
| `src/BACnetToolbox.App` | The WPF desktop app |
| `src/BACnetToolbox.Cli` | `bactb` |
| `src/BACnetToolbox.Agent` | `bactb-agent` for the Raspberry Pi |
| `tests/` | Unit and integration tests |
| `docs/` | The integration API guide |
| `examples/` | Python client and scripts for the API, and a CI sample |
| `deploy/` | Windows installer and Pi agent setup |
| `tools/` | Enumeration generator and icon script |

Only the app targets `net10.0-windows`; every other project is plain `net10.0`.

## Licence

MIT; see [LICENSE](LICENSE). Third-party components and their licences are listed in
[THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md). BACnet is a registered trademark of ASHRAE; this project is
not affiliated with or endorsed by ASHRAE.
