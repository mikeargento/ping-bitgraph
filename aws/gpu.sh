#!/bin/bash
# Times a real NVIDIA GPU from the enclave, from this computer. The GPU is a confidential GPU VM rented elsewhere (the
# DBLV experiments used Verda's "1x RTX PRO 6000 CC" with the image "Ubuntu 24.04 + CUDA 13.4 Open + CC"), reached as
# root with keys/ssh. The enclave is on the parent of stack.yaml, in the AWS region nearest the GPU.
#
#   aws/gpu.sh prepare GPU_ADDRESS                    once. Then restart the GPU VM from its provider's console.
#   aws/gpu.sh certificates GPU_ADDRESS               after a restart: reads the GPU's own certificates. Then restart again.
#   aws/gpu.sh run PARENT_ADDRESS GPU_ADDRESS PCR0    after a restart: one test, and its receipt
#
# In confidential mode the GPU takes only the first driver after a start, so each of the last two needs a fresh start
# of the VM, from the console: a reboot from inside does not come back. A stopped VM is still billed: delete it, and
# its disk, when done.
#
# The GPU's side is the DBLV experiments' own, github.com/Bill-Foster-Illinois/dblv-blackwell, at the commit this code
# was written against: its patched driver, its relay and its runner. Nothing of it runs on this computer.
#
# Run on 2026-12-25 against an RTX PRO 6000 Blackwell on Verda with driver 595.112.07. There the experiments'
# sentry/build.sh stopped on its last program, a comparison tool that this driver's header does not fit, which ended
# prepare-vm.sh early: the runner, the shared-memory module and the file that holds NVIDIA's driver back were then
# made by hand, as the last lines of prepare-vm.sh do.
set -euo pipefail
cd "$(dirname "$0")/.."
COMMIT=43e657b0376283b62b6e778e1af1a480e5392741 KEY=keys/ssh
CHIP=${CHIP:-GB202} CHANNEL=${CHANNEL:-8} ROUNDS=${ROUNDS:-2000}
OPTS=(-i "$KEY" -o BatchMode=yes -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=keys/known_hosts -o ConnectTimeout=15
      -o ControlMaster=auto -o ControlPath=keys/.ssh-%r@%h -o ControlPersist=120)
verb=${1:?usage: aws/gpu.sh prepare|certificates|run ...}; shift
gpu() { ssh "${OPTS[@]}" "root@$GPU" "$@"; }
parent() { ssh "${OPTS[@]}" "ec2-user@$PARENT" "$@"; }
build_host() { mkdir -p bin/linux; GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags="-s -w -buildid=" -o bin/linux/ ./cmd/...; }

case "$verb" in
prepare)
  GPU=$1
  build_host
  scp -q "${OPTS[@]}" bin/linux/host "root@$GPU:/root/host"
  gpu "set -e
    [ -d /root/dblv-blackwell ] || git clone -q https://github.com/Bill-Foster-Illinois/dblv-blackwell /root/dblv-blackwell
    cd /root/dblv-blackwell && git fetch -q && git checkout -q $COMMIT && git rev-parse HEAD
    scripts/gpu/prepare-vm.sh > /root/prepare.log 2>&1 || { tail -30 /root/prepare.log; exit 1; }
    tail -3 /root/prepare.log; ls /root/dblv-build/nvidia-profiles/$CHIP"
  echo "Prepared. Now restart the VM from the provider's console (on Verda: Shutdown, then Start)."
  ;;

certificates)
  # The driver runs its own session and logs it. Shows, before anything depends on it, that this code reads the GPU's
  # own two certificates and that they lead to the root the enclave was built with.
  GPU=$1
  OUT=runs/gpu-certificates-$(date -u +%Y%m%dT%H%M%SZ); mkdir -p "$OUT"
  gpu '/root/dblv-blackwell/scripts/gpu/session1-capture.sh | tail -5; cp "$(ls -d /root/dblv-runs/session1-* | tail -1)/capture.txt" /root/capture.txt'
  scp -q "${OPTS[@]}" "root@$GPU:/root/capture.txt" "$OUT/capture.txt"
  scp -q -r "${OPTS[@]}" "root@$GPU:/root/dblv-build/nvidia-profiles/$CHIP" "$OUT/profile"
  go run ./cmd/host try-capture -gpu "$OUT/profile" "$OUT/capture.txt"
  echo "The capture holds the GPU's certificates: keep $OUT to yourself. Now restart the VM from the console."
  ;;

run)
  PARENT=$1 GPU=$2 PCR0=$3
  OUT=runs/gpu-$(date -u +%Y%m%dT%H%M%SZ); mkdir -p "$OUT"
  build_host
  echo "== the profile of the GPU's family, from the GPU VM to the parent"
  scp -q -r "${OPTS[@]}" "root@$GPU:/root/dblv-build/nvidia-profiles/$CHIP" "$OUT/profile"
  parent 'pkill -x host || true; rm -rf gpu-profile runs/gpu'
  scp -q -r "${OPTS[@]}" "$OUT/profile" "ec2-user@$PARENT:gpu-profile"
  scp -q "${OPTS[@]}" bin/linux/host "ec2-user@$PARENT:"
  scp -q "${OPTS[@]}" bin/linux/host "root@$GPU:/root/host"

  echo "== relays: the enclave's two streams, from the parent to the GPU VM"
  # CHEAT=guess|replay|same-iv makes the relay on the GPU VM a host that is not honest about what its GPU said.
  # GATE_CHANNEL=N has the GPU's runner run its rounds on another of its channels than the one the timer seals for.
  # On the GPU VM: the session's stream to the relay program, and the rounds' stream to the runner's UDP port.
  gpu "pkill -x host || true; sleep 0.3
    nohup /root/host relay -listen tcp:0.0.0.0:7301 -dial tcp:127.0.0.1:2324 < /dev/null > /root/relay-session.log 2>&1 &
    nohup /root/host relay -listen tcp:0.0.0.0:7302 -udp 127.0.0.1:2325 -spin ${CHEAT:+-cheat $CHEAT} < /dev/null > /root/relay-rounds.log 2>&1 &
    sleep 0.5"
  parent "nohup ./host relay -listen vsock:any:7111 -dial tcp:$GPU:7301 < /dev/null > relay-session.log 2>&1 &
    nohup ./host relay -listen vsock:any:7112 -dial tcp:$GPU:7302 -spin < /dev/null > relay-rounds.log 2>&1 &
    sleep 0.5
    for port in 7301 7302; do timeout 5 bash -c \"exec 3<>/dev/tcp/$GPU/\$port\" || { echo \"the parent cannot reach the GPU VM on port \$port\"; exit 1; }; done
    nitro-cli describe-enclaves | grep -q RUNNING || { echo 'no enclave is running on the parent: run aws/run.sh first'; exit 1; }"
  echo "   both ports reached. Nothing has touched the GPU yet."
  # LANDMARKS=OTHER_ZONE_ADDRESS times two landmarks first, as aws/run.sh left them: the parent's own responder, and
  # the other zone's through a relay. Few rounds each, because the GPU gives up if its session starts seconds late.
  marks=""
  if [ -n "${LANDMARKS:-}" ]; then
    parent "nohup ./host responder -listen vsock:any:7100 -spin < /dev/null > /dev/null 2>&1 &
      nohup ./host relay -listen vsock:any:7102 -dial tcp:$LANDMARKS:7001 -spin < /dev/null > /dev/null 2>&1 &
      sleep 0.5; test -s landmarks.json"
    scp -q "${OPTS[@]}" "ec2-user@$PARENT:landmarks.json" "$OUT/landmarks.json"
    marks="-landmarks landmarks.json -landmark-rounds ${LANDMARK_ROUNDS:-200}"
  fi

  echo "== the GPU's relay program and the patched driver; the enclave's test starts the moment the driver waits"
  gpu 'set -e; . /root/dblv-blackwell/scripts/gpu/common.sh
    out=/root/ping-runs/$(date +%H%M%S); mkdir -p "$out"; ln -sfn "$out" /root/ping-runs/latest
    dmesg -C; modprobe ecdsa_generic; modprobe ecdh
    nohup "$top/spdm-relay/spdm_relayd" --device < /dev/null > "$out/relayd.log" 2>&1 &
    nohup "$top/spdm-relay/load.sh" "$driver" --relay --capture --gate-test < /dev/null > "$out/load.log" 2>&1 &
    for _ in $(seq 1 60000); do [ -e /dev/nvidia-spdm-relay ] && break; sleep 0.01; done
    [ -e /dev/nvidia-spdm-relay ] && echo "the driver waits for a session"'
  # On Verda's image the GPU gives up if its session starts 3 to 5 seconds late.
  parent "./host run -gpu gpu-profile -session vsock:3:7111 -dial vsock:3:7112 -channel $CHANNEL -rounds $ROUNDS -timeout ${TIMEOUT:-1000} -spin $marks -out runs/gpu" > "$OUT/run.txt" 2>&1 &
  asked=$!

  echo "== once the GPU has started: ready state, clocks, and the runner for the rounds"
  gpu 'set -e; . /root/dblv-blackwell/scripts/gpu/common.sh; out=/root/ping-runs/latest
    timeout 120 nvidia-smi --query-gpu=name --format=csv,noheader
    nvidia-smi conf-compute -srs 1 > /dev/null; nvidia-smi conf-compute -grs
    nvidia-smi -lgc "$GPU_CLOCK,$GPU_CLOCK" | tail -1; nvidia-smi -lmc "$MEM_CLOCK,$MEM_CLOCK" | tail -1
    dmesg | grep "keyed without" | cut -c1-200 || true
    timeout 300 "$gate/dblv_gate" --mode doorbell --strict --channel-index '"${GATE_CHANNEL:-0}"' --no-barrier --cpu 3 --link-cpu 5 \
        --live 2325 --busy-poll --out "$out/live.csv" > "$out/live-host.log" 2>&1 || true
    grep -E "rounds run|doorbell to encrypted|error" "$out/live-host.log" || tail -3 "$out/live-host.log"
    echo "faults in the kernel log: $(dmesg | grep -i "xid\|fault" | grep -vc defaulting)"' || true
  wait $asked || true
  cat "$OUT/run.txt"

  echo "== the result and its receipt"
  scp -q -r "${OPTS[@]}" "ec2-user@$PARENT:runs/gpu" "$OUT/results"
  gpu 'tail -4 /root/ping-runs/latest/relayd.log' > "$OUT/relayd.txt" 2>&1 || true
  for f in "$OUT"/results/run-gpu-*[0-9].json; do go run ./cmd/host check -pcr0 "$PCR0" ${LANDMARKS:+-landmarks "$OUT/landmarks.json"} "$f"; done
  echo "The results hold the GPU's certificates. Decide before publishing them."
  ;;
*) echo "usage: aws/gpu.sh prepare|certificates|run ..." >&2; exit 2 ;;
esac
