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
"$W/host" run -control tcp:127.0.0.1:17000 -target same-zone -n 2 -out "$W/runs/through the relay" > /dev/null
"$W/host" baseline -config "$W/direct.json" -target same-zone -out "$W/runs/direct" > /dev/null
"$W/host" report "$W"/runs/*/*.json
f=$(ls "$W/runs/through the relay"/run-*[0-9].json | head -1)
"$W/host" check "$f"
# A closer distance, a faster round, one changed letter of a signature, and a claim to be from an enclave: all refused.
python3 - "$f" "$W" <<'PY'
import base64, json, sys
file, receipt = open(sys.argv[1]).read(), open(sys.argv[1] + ".bitgraph.json").read()
r = json.loads(file)
def save(name, file=file, receipt=receipt):
    open(f"{sys.argv[2]}/{name}.json", "w").write(file); open(f"{sys.argv[2]}/{name}.json.bitgraph.json", "w").write(receipt)
def edit(change):
    x = json.loads(receipt); change(x); return json.dumps(x)
def forge(x):
    sig = bytearray(base64.b64decode(x["signer"]["mldsaSignatureB64"])); sig[0] ^= 1
    x["signer"]["mldsaSignatureB64"] = base64.b64encode(sig).decode()
save("untouched")
save("closer", file.replace(f'"farthestM":{r["farthestM"]}', '"farthestM":1'))
save("faster", file.replace(f'"ns":[{r["ns"][0]}', '"ns":[1'))
save("forged", receipt=edit(forge))
save("dressed-up", receipt=edit(lambda x: x["environment"].update(enforcement="measured-tee", measurement="00" * 48)))
PY
"$W/host" check "$W/untouched.json" > /dev/null
for bad in "closer:the receipt is for another file" "faster:the receipt is for another file" "forged:the receipt's ML-DSA-87 signature is wrong" "dressed-up:the receipt's Ed25519 signature is wrong"; do
  said=$("$W/host" check "$W/${bad%%:*}.json" 2>&1 || true)
  case $said in *"REFUSED: ${bad#*:}"*) echo "${bad%%:*}.json: refused" ;; *) echo "${bad%%:*}.json was accepted: $said"; exit 1 ;; esac
done
cat "$W/log"
