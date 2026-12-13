# BACnet Tool Box

A Windows tool for testing and troubleshooting **BACnet/IP** and **BACnet MS/TP** networks. There is a desktop
app (`BACnetToolBox.exe`) and a command line (`bactb`); both are built on the same libraries.

<img width="1919" height="1040" alt="image" src="https://github.com/user-attachments/assets/65efa841-8bae-4ec2-b7c9-900a9d9c9929" />

- **Client:** find devices and routers (Who-Is, Who-Is-Router-To-Network), browse objects and properties, read
  and write, COV subscriptions, schedules and calendars, trend logs, alarms and events, file transfer, backup and
  restore. Over B/IP, B/IPv6, MS/TP (an RS-485 adapter, joining the token ring) and BACnet/SC (TLS 1.3 to a hub).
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

## Repository layout

| Folder | Contents |
|--------|----------|
| `src/BACnetToolbox.Protocol` | Encoding and decoding: tags, services, NPDU/APDU |
| `src/BACnetToolbox.Datalink` | B/IP and B/IPv6 BVLL, MS/TP frames and state machines, BVLC-SC |
| `src/BACnetToolbox.Transport` | B/IP, B/IPv6, MS/TP serial, BACnet/SC, capture |
| `src/BACnetToolbox.Engine` | Client, simulator, emulation, analyzers, tests and audits |
| `src/BACnetToolbox.Project` | Project files, reports, exports, capture logs |
| `src/BACnetToolbox.Scripting` | C# scripts for emulated devices |
| `src/BACnetToolbox.App` | The WPF desktop app |
| `src/BACnetToolbox.Cli` | `bactb` |
| `src/BACnetToolbox.Agent` | `bactb-agent` for the Raspberry Pi |
| `tests/` | Unit and integration tests |
| `deploy/` | Windows installer and Pi agent setup |
| `tools/` | Enumeration generator and icon script |

Only the app targets `net10.0-windows`; every other project is plain `net10.0`.

## Licence

MIT; see [LICENSE](LICENSE). Third-party components and their licences are listed in
[THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md). BACnet is a registered trademark of ASHRAE; this project is
not affiliated with or endorsed by ASHRAE.
