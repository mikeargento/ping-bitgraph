#!/bin/bash
# A rehearsal on one computer: the same programs over the loopback network, with no enclave and no attestation.
set -euo pipefail
cd "$(dirname "$0")"
W=$(mktemp -d) PIDS=()
trap 'kill "${PIDS[@]}" 2>/dev/null; wait 2>/dev/null; rm -rf "$W"' EXIT
go build -o "$W/" ./cmd/...
K=$("$W/host" keygen -out "$W/k")
echo "{\"same-zone\":{\"key\":\"$K\",\"dial\":\"tcp:127.0.0.1:17101\"}}" > "$W/chips.json"
echo "{\"same-zone\":{\"key\":\"$K\",\"dial\":\"tcp:127.0.0.1:17001\"}}" > "$W/direct.json"
up() { "$W/$@" 2>> "$W/log" & PIDS+=($!); }
up host responder -listen tcp:127.0.0.1:17001 -key "$W/k"
up host relay -listen tcp:127.0.0.1:17101 -dial tcp:127.0.0.1:17001
up enclave -plain -control tcp:127.0.0.1:17000
sleep 0.5
"$W/host" run -control tcp:127.0.0.1:17000 -chips "$W/chips.json" -target same-zone -n 2 -out "$W/runs/through the relay" > /dev/null
"$W/host" baseline -chips "$W/direct.json" -target same-zone -out "$W/runs/direct" > /dev/null
"$W/host" report "$W"/runs/*/*.json
f=$(ls "$W/runs/through the relay"/run-*[0-9].json | head -1)
"$W/host" check -chip "$K" "$f"
# The same enclave, already running, tests a chip whose key was made only now. Each result is about its own chip.
K2=$("$W/host" keygen -out "$W/k2")
up host responder -listen tcp:127.0.0.1:17002 -key "$W/k2"
sleep 0.5
g=$("$W/host" run -control tcp:127.0.0.1:17000 -chip "$K2" -dial tcp:127.0.0.1:17002 -rounds 500 -out "$W/runs/a later chip")
said=$("$W/host" check -chip "$K2" "$g")
case $said in *"500 valid answers of 500"*"at most"*) echo "a chip made after the enclave started: ${said##*$'\n'}" ;; *) echo "the later chip was not timed: $said"; exit 1 ;; esac
refused() { # what it is, what must be said, then the command
  local what=$1 want=$2 said; shift 2
  said=$("$@" 2>&1 || true)
  case $said in *"$want"*) echo "$what: refused" ;; *) echo "$what was accepted: $said"; exit 1 ;; esac
}
refused "a result held up as another chip's" "REFUSED: the result is about another chip" "$W/host" check -chip "$K2" "$f"
# Landmarks first: two more machines with keys of their own, timed before the chip, all in one BitGraph.
L1=$("$W/host" keygen -out "$W/l1") L2=$("$W/host" keygen -out "$W/l2")
up host responder -listen tcp:127.0.0.1:17003 -key "$W/l1"
up host responder -listen tcp:127.0.0.1:17004 -key "$W/l2"
sleep 0.5
cat > "$W/landmarks.json" <<JSON
[{"name": "north", "key": "$L1", "dial": "tcp:127.0.0.1:17003", "place": "this computer"},
 {"name": "south", "key": "$L2", "dial": "tcp:127.0.0.1:17004", "place": "this computer"},
 {"name": "nobody", "key": "$K2", "dial": "tcp:127.0.0.1:1"}]
JSON
m=$("$W/host" run -control tcp:127.0.0.1:17000 -chips "$W/chips.json" -target same-zone -landmarks "$W/landmarks.json" -landmark-rounds 300 -rounds 500 -out "$W/runs/landmarks first")
said=$("$W/host" check -chip "$K" -landmarks "$W/landmarks.json" "$m")
case $said in *"north (this computer): fastest round"*"south (this computer): fastest round"*"nobody: no distance"*"So the chip was at most"*"from north"*) echo "$said" | grep -E "^Landmarks|^ +(south|nobody|each)|^So the chip" ;; *) echo "the landmarks were not timed: $said"; exit 1 ;; esac
echo "[{\"name\": \"itself\", \"key\": \"$K\", \"dial\": \"tcp:127.0.0.1:17101\"}]" > "$W/itself.json"
"$W/host" report -landmarks "$W/landmarks.json" "$W/runs/landmarks first"/*.json | grep -A5 "^| Test | Count | Landmark"
refused "a chip named as its own landmark" "named twice, or is the chip" "$W/host" run -control tcp:127.0.0.1:17000 -chips "$W/chips.json" -target same-zone -landmarks "$W/itself.json" -out "$W/none"
refused "a key that needs no secret" "needs no secret" "$W/host" run -control tcp:127.0.0.1:17000 -chip 0100000000000000000000000000000000000000000000000000000000000000 -dial tcp:127.0.0.1:17002 -out "$W/none"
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
