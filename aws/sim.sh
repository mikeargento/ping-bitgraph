#!/bin/bash
# Tries the timer's code against the DBLV experiments' own mock GPU, relay and simulated GPU, on the Ubuntu machine of
# stack.yaml, from this computer.
#   aws/sim.sh SIM_PUBLIC_IP
# It clones github.com/Bill-Foster-Illinois/dblv-blackwell at the commit this code was written against, builds it there
# as its own guide says, runs its own tests of the parts used, and then aws/sim-tests.sh. The first build takes 10 to
# 30 minutes. Nothing of it is built or run on this computer.
set -euo pipefail
cd "$(dirname "$0")/.."
SIM=$1 KEY=keys/ssh COMMIT=43e657b0376283b62b6e778e1af1a480e5392741
OUT=runs/sim-$(date -u +%Y%m%dT%H%M%SZ)
OPTS=(-i "$KEY" -o BatchMode=yes -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=keys/known_hosts -o ConnectTimeout=15)
sim() { ssh "${OPTS[@]}" "ubuntu@$SIM" "$@"; }

echo "== build the timer's tools for Linux"
mkdir -p bin/linux "$OUT"
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags="-s -w -buildid=" -o bin/linux/ ./cmd/...
sim 'pkill -x host || true'
scp -q "${OPTS[@]}" bin/linux/host aws/sim-tests.sh "ubuntu@$SIM:"

echo "== the DBLV experiments, at commit ${COMMIT:0:7}"
sim "set -e
  [ -d dblv-blackwell ] || git clone -q https://github.com/Bill-Foster-Illinois/dblv-blackwell
  cd dblv-blackwell && git fetch -q && git checkout -q $COMMIT && git rev-parse HEAD
  sudo scripts/setup-ubuntu.sh > ~/setup.log 2>&1 || { tail -20 ~/setup.log; exit 1; }
  sentry/build.sh > ~/build-sentry.log 2>&1 || { tail -30 ~/build-sentry.log; exit 1; }
  spdm-relay/build.sh > ~/build-relay.log 2>&1 || { tail -30 ~/build-relay.log; exit 1; }
  echo built"

echo "== their simulated GPU, for UDP"
sim 'set -e
  top=~/dblv-blackwell sg=~/dblv-blackwell/semaphore-gate work=~/dblv-build/sim-live-udp
  mkdir -p "$work/include/linux/sched"
  for header in uvm_global.h uvm_common.h uvm_hal.h uvm_push.h uvm_test.h uvm_va_space.h uvm_mem.h uvm_rm_mem.h uvm_types.h \
                uvm_ioctl.h uvm_channel.h uvm_conf_computing.h linux/delay.h linux/ktime.h linux/mutex.h linux/random.h \
                linux/sched/signal.h linux/uaccess.h; do echo "#include \"uvm_stubs.h\"" > "$work/include/$header"; done
  gcc -O2 -g -Wall -Wextra -Werror -Wno-unused-function -Wno-unused-variable -D__KERNEL__ -DSIM_LIVE \
      -I"$work/include" -I"$sg/sim" -I"$sg" -I"$top/sentry" -o "$work/sim_live" "$sg/uvm_dblv_gate_test.c" "$sg/sim/sim_gpu.c" \
      "$sg/sim/sim_live.c" "$sg/live_link.c" "$top/sentry/nv_keys.c" -lcrypto -lpthread
  echo built'

echo "== their own tests of the parts the timer stands in for"
sim 'cd dblv-blackwell && sentry/run_nv_tests.sh | tail -1 && sentry/run_profile_tests.sh | tail -1 && spdm-relay/run_relay_tests.sh | tail -1 && bash semaphore-gate/sim/run_live.sh 200 | tail -1' | tee "$OUT/theirs.txt"

echo "== the timer's code against them"
sim 'chmod +x host sim-tests.sh && ./sim-tests.sh' | tee "$OUT/ours.txt" || true
scp -q -r "${OPTS[@]}" "ubuntu@$SIM:ping-sim-logs" "$OUT/logs" || true
tail -1 "$OUT/ours.txt"
