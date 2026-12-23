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
f=$(ls "$W"/runs/run-*.json)
"$W/host" check "$f"
# A closer distance, a faster round and one changed letter of a signature: all three must be refused.
python3 - "$f" "$W" <<'PY'
import base64, copy, json, sys
r = json.load(open(sys.argv[1]))
def save(name, edit):
    x = copy.deepcopy(r); edit(x); json.dump(x, open(f"{sys.argv[2]}/{name}.json", "w"))
def forge(x):
    sig = bytearray(base64.b64decode(x["bindSignatures"]["mlDsa87"])); sig[0] ^= 1
    x["bindSignatures"]["mlDsa87"] = base64.b64encode(sig).decode()
save("untouched", lambda x: None)
save("closer", lambda x: x["bind"].update(farthestM=1))
save("faster", lambda x: x["rounds"]["ns"].__setitem__(0, 1))
save("forged", forge)
PY
"$W/host" check "$W/untouched.json" > /dev/null
for bad in "closer:the bind's Ed25519 signature is wrong" "faster:the rounds are not the ones that were bound" "forged:the bind's ML-DSA-87 signature is wrong"; do
  said=$("$W/host" check "$W/${bad%%:*}.json" 2>&1 || true)
  case $said in *"REFUSED: ${bad#*:}"*) echo "${bad%%:*}.json: refused" ;; *) echo "${bad%%:*}.json was accepted"; exit 1 ;; esac
done
cat "$W/log"
