#!/usr/bin/env bash
# CI sample: start a simulated device and the integration API on loopback, run ci_check.py and site_check.py against them, stop both.
# Nothing leaves this computer. Writes results.xml, the test reports (JUnit and HTML) and api-audit.jsonl into $OUT_DIR. Exit 0 when all pass.
#
#   BACTB="dotnet src/BACnetToolbox.Cli/bin/Release/net10.0/bactb.dll" examples/ci/run-check.sh
set -euo pipefail

BACTB=${BACTB:-bactb}
PYTHON=${PYTHON:-python3}
OUT_DIR=${OUT_DIR:-.}
DEVICE=${DEVICE:-4401}
SIM_PORT=${SIM_PORT:-47809}
CLIENT_PORT=${CLIENT_PORT:-47808}
HTTP_PORT=${HTTP_PORT:-47880}
HERE=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$OUT_DIR"

# A token for this run only; never printed (masked in GitHub Actions logs too).
BACTB_API_TOKEN=$("$PYTHON" -c "import secrets; print(secrets.token_urlsafe(32))")
export BACTB_API_TOKEN
export BACTB_API_URL="http://127.0.0.1:$HTTP_PORT/api/v1/"
[ -n "${GITHUB_ACTIONS:-}" ] && echo "::add-mask::$BACTB_API_TOKEN"

$BACTB sim -i 127.0.0.1 --port "$SIM_PORT" --instance "$DEVICE" --objects ai:2,av:2,bo:1 --iam-to-asker -q --duration 10m \
  > "$OUT_DIR/sim.out.log" 2> "$OUT_DIR/sim.err.log" &
SIM=$!
$BACTB serve --connect -i 127.0.0.1 --port "$CLIENT_PORT" --http-port "$HTTP_PORT" --allow-writes \
  --audit "$OUT_DIR/api-audit.jsonl" --duration 10m > "$OUT_DIR/serve.out.log" 2> "$OUT_DIR/serve.err.log" &
API=$!
trap 'kill $API $SIM 2>/dev/null || true' EXIT

for _ in $(seq 1 100); do
  curl -fs -H "Authorization: Bearer $BACTB_API_TOKEN" "${BACTB_API_URL}status" > /dev/null && break
  sleep 0.3
done

# Both run, so one failure does not hide the other's results.
CODE=0
"$PYTHON" "$HERE/../python/ci_check.py" --device "$DEVICE" --address "127.0.0.1:$SIM_PORT" --junit "$OUT_DIR/results.xml" || CODE=1
"$PYTHON" "$HERE/../python/site_check.py" --address "127.0.0.1:$SIM_PORT" --out "$OUT_DIR" --ede "$DEVICE" \
  --sequence "$DEVICE" "$HERE/../python/read_only_test.yaml" --compliance "$DEVICE" --soak "$DEVICE" --duration 10s || CODE=1
exit $CODE
