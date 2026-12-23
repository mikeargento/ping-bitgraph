#!/bin/bash
# A rehearsal on one computer: the same programs over the loopback network, with no enclave and no attestation.
set -euo pipefail
cd "$(dirname "$0")"
W=$(mktemp -d) PIDS=()
trap 'kill "${PIDS[@]}" 2>/dev/null; wait 2>/dev/null; rm -rf "$W"' EXIT
go build -o "$W/" ./cmd/...
K=$("$W/host" keygen -out "$W/k")
echo "{\"same-zone\":{\"key\":\"$K\",\"dial\":\"tcp:127.0.0.1:17101\"}}" > "$W/config.json"
echo "{\"same-zone\":{\"key\":\"$K\",\"dial\":\"tcp:127.0.0.1:17001\"}}" > "$W/direct.json"
up() { "$W/$@" 2>> "$W/log" & PIDS+=($!); }
up host responder -listen tcp:127.0.0.1:17001 -key "$W/k"
up host relay -listen tcp:127.0.0.1:17101 -dial tcp:127.0.0.1:17001
up enclave -plain -control tcp:127.0.0.1:17000 -config "$W/config.json"
sleep 0.5
"$W/host" run -control tcp:127.0.0.1:17000 -target same-zone -out "$W/runs" -note "through the relay" > /dev/null
"$W/host" baseline -config "$W/direct.json" -target same-zone -out "$W/runs" -note direct > /dev/null
"$W/host" report "$W"/runs/*.json
# One round made faster inside a signed result, and one letter of its signature changed: both must be refused.
f=$(ls "$W"/runs/run-*.json)
python3 - "$f" "$W" <<'PY'
import base64, json, sys
env = json.load(open(sys.argv[1]))
body = json.loads(base64.b64decode(env["body"])); body["ns"][0] = 1
json.dump({**env, "body": base64.b64encode(json.dumps(body).encode()).decode()}, open(sys.argv[2] + "/faster.json", "w"))
sig = bytearray(base64.b64decode(env["sig"])); sig[0] ^= 1
json.dump({**env, "sig": base64.b64encode(sig).decode()}, open(sys.argv[2] + "/forged.json", "w"))
PY
for bad in faster forged; do
  said=$("$W/host" report "$W/$bad.json" || true)
  case $said in *"REFUSED $W/$bad.json: the result's signature is wrong"*) echo "$bad.json: refused" ;; *) echo "$bad.json was accepted"; exit 1 ;; esac
done
cat "$W/log"
