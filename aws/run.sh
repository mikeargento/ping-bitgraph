#!/bin/bash
# Runs the whole experiment on the three machines of stack.yaml, from this computer, and brings the results back.
#   aws/run.sh PARENT_PUBLIC_IP SAME_ZONE_PRIVATE_IP OTHER_ZONE_PRIVATE_IP
# CHIP=root@ADDRESS adds a fourth machine, outside AWS, with ports 22 and 7001 open.
set -euo pipefail
cd "$(dirname "$0")/.."
PARENT=$1 SAME=$2 OTHER=$3 KEY=keys/ssh ROUNDS=${ROUNDS:-5000} SESSIONS=${SESSIONS:-3} CHIP=${CHIP:-}
OUT=runs/aws-$(date -u +%Y%m%dT%H%M%SZ)
OPTS=(-i "$KEY" -o BatchMode=yes -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=keys/known_hosts -o ConnectTimeout=15)
JUMP="ssh ${OPTS[*]} -W %h:%p ec2-user@$PARENT"
parent() { ssh "${OPTS[@]}" "ec2-user@$PARENT" "$@"; }
far() { local ip=$1; shift; ssh "${OPTS[@]}" -o ProxyCommand="$JUMP" "ec2-user@$ip" "$@"; }
chip() { ssh "${OPTS[@]}" "$CHIP" "$@"; }
FAR="same-zone other-zone${CHIP:+ confidential-vm}"

echo "== build"
mkdir -p bin/linux "$OUT"
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags="-s -w -buildid=" -o bin/linux/ ./cmd/...
parent 'for i in $(seq 50); do [ -e ready ] && exit 0; sleep 1; done; echo "the parent is still installing; run this again"; exit 1'

echo "== enclave image: one program, with no chip's key in it. It is built and started before any chip below has a key"
# A program that is running cannot be written over, so what an earlier run left behind is stopped first.
parent 'pkill -x host || true; sleep 0.3'
for ip in "$SAME" "$OTHER"; do far "$ip" 'pkill -x host || true; sleep 0.3'; done
scp -q "${OPTS[@]}" bin/linux/host bin/linux/enclave Dockerfile "ec2-user@$PARENT:"
# The program's mode and time reach the image, so both are set: with them fixed, every build of the same program gives
# the same fingerprint.
parent 'chmod 755 enclave && touch -d @0 enclave && docker build --no-cache -q -t ping-timing . && nitro-cli build-enclave --docker-uri ping-timing:latest --output-file ping.eif' > "$OUT/image.txt"
PCR0=$(grep -o '"PCR0": *"[0-9a-f]*"' "$OUT/image.txt" | grep -o '[0-9a-f]\{96\}')
parent 'nitro-cli terminate-enclave --all >/dev/null 2>&1; rm -rf runs; nitro-cli run-enclave --eif-path ping.eif --cpu-count 2 --memory 512 --enclave-cid 16' > "$OUT/enclave.txt"

echo "== responders: each makes a new long-term key, which never leaves it"
start='rm -f responder.key; ./host keygen -out responder.key > responder.pub; cat responder.pub'
for ip in "$SAME" "$OTHER"; do scp -q "${OPTS[@]}" -o ProxyCommand="$JUMP" bin/linux/host "ec2-user@$ip:"; done
KP=$(parent "$start") KS=$(far "$SAME" "$start") KO=$(far "$OTHER" "$start")

KC='' DIR=''
if [ -n "$CHIP" ]; then
  # Its system disk is read-only, so find somewhere that takes a file and lets it run.
  DIR=$(chip 'for d in "$HOME" /var/lib /home /mnt/* /data /user-data /var/tmp /tmp /run /dev/shm; do t="$d/ping-timing"; mkdir -p "$t" 2>/dev/null || continue; printf "#!/bin/sh\nexit 0\n" > "$t/x" 2>/dev/null && chmod +x "$t/x" && "$t/x" 2>/dev/null && echo "$t" && exit 0; done; echo "nowhere to run" >&2; exit 1')
  chip "pkill -x host; rm -f $DIR/host; cat > $DIR/host && chmod +x $DIR/host" < bin/linux/host
  KC=$(chip "cd $DIR && $start")
fi

echo "== the chips: two lists kept on the parent, one through the relays and one direct"
target() { printf '"%s":{"key":"%s","dial":"%s"}' "$@"; }
config() {
  printf '{%s,%s,%s' "$(target parent "$KP" "$1")" "$(target same-zone "$KS" "$2")" "$(target other-zone "$KO" "$3")"
  [ -z "$CHIP" ] || printf ',%s' "$(target confidential-vm "$KC" "$4")"
  printf '}\n'
}
config vsock:3:7100 vsock:3:7101 vsock:3:7102 vsock:3:7103 | parent 'cat > chips.json'
config tcp:127.0.0.1:7001 "tcp:$SAME:7001" "tcp:$OTHER:7001" "tcp:${CHIP#*@}:7001" | parent 'cat > direct.json'

# mode FLAGS FAR_FLAGS: restart everything outside the enclave, spinning or waiting, honest or not.
bg() { echo "nohup ./host $* < /dev/null > /dev/null 2>&1 &"; }
mode() {
  far "$SAME" "pkill -x host; sleep 0.3; $(bg responder -listen tcp:0.0.0.0:7001 "$2")"
  far "$OTHER" "pkill -x host; sleep 0.3; $(bg responder -listen tcp:0.0.0.0:7001 "$2")"
  parent "pkill -x host; sleep 0.3; $(bg responder -listen vsock:any:7100 "$2") $(bg relay -listen vsock:any:7101 -dial "tcp:$SAME:7001" "$1") $(bg relay -listen vsock:any:7102 -dial "tcp:$OTHER:7001" "$1") ${CHIP:+$(bg relay -listen vsock:any:7103 -dial "tcp:${CHIP#*@}:7001" "$1")} sleep 0.7"
  [ -z "$CHIP" ] || chip "cd $DIR; pkill -x host; sleep 0.3; $(bg responder -listen tcp:0.0.0.0:7001 "$2")"
}

for spin in "" "-spin"; do
  echo "== four paths, ${spin:-waiting}"
  mode "$spin" "$spin"
  for t in parent $FAR; do parent "./host run -out runs/paths -target $t -rounds $ROUNDS -n $SESSIONS $spin"; done
  for t in $FAR; do parent "./host baseline -out runs/paths -chips direct.json -target $t -rounds $ROUNDS -n $SESSIONS $spin"; done
done
for d in 1ms 5ms; do
  echo "== the relay holds answers back $d"
  mode "-spin -delay $d" -spin
  parent "./host run -target same-zone -rounds 500 -spin -out 'runs/relay adds $d'"
done
for c in challenge answer replay early; do
  echo "== the relay cheats: $c"
  mode "-cheat $c" ""
  parent "./host run -target same-zone -rounds 500 -out 'runs/relay cheats, $c'"
done
echo "== landmarks first: the parent and the other zone, then the chip in the same zone, all in one BitGraph"
mode -spin -spin
mark() { printf '{"name":"%s","key":"%s","dial":"%s","place":"%s"}' "$@"; }
printf '[%s,%s]\n' "$(mark parent "$KP" vsock:3:7100 "the enclave's own machine")" "$(mark other-zone "$KO" vsock:3:7102 "another zone of the region")" | parent 'cat > landmarks.json'
parent "./host run -target same-zone -landmarks landmarks.json -landmark-rounds 1000 -rounds $ROUNDS -n 3 -spin -out 'runs/landmarks first'"
echo "== a relay changes one landmark's challenges: that landmark gives nothing, and the rest stands"
parent "$(bg relay -listen vsock:any:7104 -dial "tcp:$OTHER:7001" -cheat challenge) sleep 0.7"
printf '[%s,%s]\n' "$(mark parent "$KP" vsock:3:7100 "the enclave's own machine")" "$(mark other-zone "$KO" vsock:3:7104 "another zone of the region")" | parent 'cat > landmarks-cheat.json'
parent "./host run -target same-zone -landmarks landmarks-cheat.json -landmark-rounds 500 -rounds 500 -spin -out 'runs/landmark relay cheats'"
parent 'cat landmarks.json' > "$OUT/landmarks.json"

echo "== a responder with the wrong key"
mode "" ""
far "$SAME" "pkill -x host; sleep 0.3; rm -f wrong.key; ./host keygen -out wrong.key > /dev/null; $(bg responder -listen tcp:0.0.0.0:7001 -key wrong.key)"
parent "./host run -target same-zone -rounds 500 -out 'runs/wrong key'"

echo "== results"
scp -q -r "${OPTS[@]}" "ec2-user@$PARENT:runs" "$OUT/results"
go run ./cmd/host report -pcr0 "$PCR0" -landmarks "$OUT/landmarks.json" "$OUT"/results/*/*.json | tee "$OUT/report.md"
echo "== one BitGraph, with landmarks"
go run ./cmd/host check -pcr0 "$PCR0" -chip "$KS" -landmarks "$OUT/landmarks.json" "$(ls "$OUT"/results/"landmarks first"/run-same-zone-*[0-9].json | head -1)"
echo "== one BitGraph"
go run ./cmd/host check -pcr0 "$PCR0" -chip "$KS" "$(ls "$OUT"/results/paths/run-same-zone-*[0-9].json | head -1)"
