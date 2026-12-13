# BACnet Tool Box MS/TP agent (`bactb-agent`)

A small headless program for a Raspberry Pi with an RS-485 HAT on its hardware UART. It reads the MS/TP trunk,
stamps every read with the Pi's monotonic clock, and streams the raw octets (plus UART errors) to the toolbox
over TLS. Decoding and analysis happen in the toolbox, the same as for a local adapter. If the configuration
allows it, the agent can also run an MS/TP master node on the trunk for one client at a time ("active mode").

## Install

On the PC:

```
dotnet publish src/BACnetToolbox.Agent -c Release -r linux-arm64 -o publish/agent
copy deploy\agent\* publish\agent\
scp -r publish/agent pi@<pi>:bactb-agent
```

On the Pi (64-bit Raspberry Pi OS):

```
cd bactb-agent && sudo sh install.sh --line /dev/ttyAMA0 --baud 76800
```

The installer:

- creates the `bactb-agent` system user (in `dialout`);
- copies the program to `/opt/bactb-agent`;
- writes `/etc/bactb-agent/agent.json` with a new token and a self-signed TLS certificate, and prints both;
- starts the `bactb-agent` systemd service.

Running it again upgrades the program and keeps the configuration.

UART set-up:

- Turn the UART on: `dtparam=uart0=on` (Pi 5) or `enable_uart=1` (Pi 4) in `/boot/firmware/config.txt`.
- Turn the serial console off: raspi-config → Interface → Serial: login shell No, hardware Yes.
- Reboot.
- On a Pi 5, the GPIO 14/15 UART is `/dev/ttyAMA0`. `/dev/ttyAMA10` is the debug header.

## Use from the toolbox

```
bactb mstp capture agent://<pi> --agent-token <token> --fingerprint <fingerprint> [--pcap trunk.pcapng]
bactb discover --mstp agent://<pi> --agent-token <token>          (active mode, if allowed)
```

`BACTB_AGENT_TOKEN` can hold the token instead of `--agent-token`.

Without `--fingerprint`, the toolbox trusts the certificate it sees the first time and remembers it in
`%APPDATA%\BACnetToolbox\known-agents.json`. A different certificate later is refused.

**TLS interception.** Antivirus "web shields" (Norton does this even on loopback) and TLS-inspecting proxies
re-sign the agent's certificate. The toolbox notices this, because agent certificates are always self-signed,
and refuses to connect. Either:

- exclude the Pi's address or port from TLS scanning, or
- pass `--accept-intercepted`. The intercepting program can then read the token and the traffic.

## Configuration (`/etc/bactb-agent/agent.json`)

| Key | Default | Meaning |
| --- | --- | --- |
| `name` | host name | Shown in the toolbox. |
| `listen`, `port` | `0.0.0.0`, `47900` | TLS listener. |
| `line` | `/dev/ttyAMA0` | UART device, or `sim` for a simulated trunk (demonstrations). |
| `baud` | `38400` | Any rate. 76800 works: it is set through `termios2`. |
| `rs485.enabled` | `true` | Kernel RS-485 mode (`TIOCSRS485`): the kernel drives the transmitter enable from RTS for exactly the length of each write. Set `false` for adapters that switch direction themselves. |
| `rs485.rtsOnSend` | `true` | Driver-enable polarity. |
| `rs485.receiveDuringSend` | `false` | Set `true` if the HAT reads back its own transmissions, so they are not reported twice. |
| `rxLatencyUs` | `0` | Time from the last stop bit to the read returning. It is subtracted from every timestamp. Measure it once with a scope (see below). |
| `token` | generated | Pre-shared token, at least 16 characters. |
| `certificate` | `agent.pfx` | TLS certificate and key (PKCS#12, readable only by the agent). |
| `maxClients` | `8` | |
| `active.allowed` | `false` | Allow active mode. Only then is the UART opened for writing. |
| `active.mac`, `maxMaster`, `maxInfoFrames` | `127`, `127`, `1` | The agent's master node. |

`bactb-agent fingerprint` prints the certificate's fingerprint.

## Timing

Each `read()` is stamped as it returns, on a dedicated thread, with `CLOCK_MONOTONIC`. The analyzer works back
from that stamp to each octet's time using the baud rate. The PL011 UART raises its receive interrupt when the
FIFO fills or after about 32 bit times of silence, so frame ends are stamped late by a nearly constant amount.

To calibrate:

1. Put a scope or logic analyser on the RS-485 A/B pair and a GPIO.
2. Compare frame ends with the agent's stamps over a few hundred frames.
3. Set `rxLatencyUs` to the mean offset.

The aim is ±50 µs. That has not been measured yet; the agent has only been run on a Linux pseudo-terminal so far.
