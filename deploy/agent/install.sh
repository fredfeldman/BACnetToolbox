#!/bin/sh
# Install the BACnet Tool Box MS/TP agent on a Raspberry Pi (64-bit Raspberry Pi OS / Debian).
#   On the PC:  dotnet publish src/BACnetToolbox.Agent -c Release -r linux-arm64 -o publish/agent
#               copy deploy/agent/* into publish/agent, then: scp -r publish/agent pi@<pi>:bactb-agent
#   On the Pi:  cd bactb-agent && sudo sh install.sh [--line /dev/ttyAMA0] [--baud 38400]
# Re-running it upgrades the binary and keeps the configuration, token and certificate.
set -eu

LINE=/dev/ttyAMA0
BAUD=38400
while [ $# -gt 0 ]; do
    case "$1" in
        --line) LINE="$2"; shift 2 ;;
        --baud) BAUD="$2"; shift 2 ;;
        *) echo "unknown option $1" >&2; exit 2 ;;
    esac
done

[ "$(id -u)" -eq 0 ] || { echo "run with sudo" >&2; exit 1; }
HERE=$(cd "$(dirname "$0")" && pwd)
[ -f "$HERE/bactb-agent" ] || { echo "bactb-agent (the linux-arm64 publish output) is not next to install.sh" >&2; exit 1; }

id bactb-agent >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin --groups dialout bactb-agent

# The whole publish folder (self-contained runtime and native libraries), minus the deploy files.
systemctl stop bactb-agent 2>/dev/null || true
rm -rf /opt/bactb-agent
install -d -m 755 /opt/bactb-agent
cp -r "$HERE"/. /opt/bactb-agent/
rm -f /opt/bactb-agent/install.sh /opt/bactb-agent/bactb-agent.service /opt/bactb-agent/README.md
chmod 755 /opt/bactb-agent/bactb-agent
chown -R root:root /opt/bactb-agent
install -d -m 750 -o root -g bactb-agent /etc/bactb-agent

if [ ! -f /etc/bactb-agent/agent.json ]; then
    /opt/bactb-agent/bactb-agent init --config /etc/bactb-agent/agent.json --line "$LINE" --baud "$BAUD"
    chown bactb-agent:bactb-agent /etc/bactb-agent/agent.json /etc/bactb-agent/agent.pfx
    echo "Keep the token above; the app needs it (and the fingerprint) to connect."
else
    echo "Keeping /etc/bactb-agent/agent.json."
fi

install -m 644 "$HERE/bactb-agent.service" /etc/systemd/system/bactb-agent.service
systemctl daemon-reload
systemctl enable bactb-agent
systemctl restart bactb-agent
sleep 1
systemctl --no-pager status bactb-agent | head -n 12
echo
echo "UART checklist: 'dtparam=uart0=on' (Pi 5) or 'enable_uart=1' (Pi 4) in /boot/firmware/config.txt,"
echo "the serial console off (raspi-config > Interface > Serial: login shell No, hardware Yes), then reboot."
echo "Logs: journalctl -u bactb-agent -f"
