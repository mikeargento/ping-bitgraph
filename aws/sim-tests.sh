#!/usr/bin/env bash
# Runs on an Ubuntu 24.04 machine, after aws/sim.sh has built the DBLV experiments there: the timer's code (./host)
# against their mock GPU, their relay with NVIDIA's driver code in it, and their simulated GPU.
#   sim-tests.sh
# Every scenario prints ok or FAIL. The last line says how many failed.
set -uo pipefail
build="$HOME/dblv-build" host="$HOME/host" logs="$HOME/ping-sim-logs"
gpu="$build/sentry/mock_gpu" harness="$build/relay/relay_harness" relayd="$build/relay/spdm_relayd"
profiles="$build/test-profiles" sim="$build/sim-live-udp/sim_live"
for f in "$gpu" "$harness" "$relayd" "$sim" "$host" "$profiles/blackwell/l1.der"; do
  [ -e "$f" ] || { echo "error: $f is missing; run aws/sim.sh" >&2; exit 2; }
done
mkdir -p "$logs"
cd "$build/spdm-emu/libspdm/unit_test/sample_key" || exit 2   # DMTF's sample certificates and keys
failures=0 number=0
ok()  { echo "    ok    $1"; }
bad() { echo "    FAIL  $1"; failures=$((failures + 1)); }

# scenario NAME -- MOCK GPU OPTIONS -- MIDDLE PROGRAM AND OPTIONS (or nothing) -- TIMER OPTIONS
# The mock GPU listens on 2325 when a relay stands in front of it on 2324, and on 2324 itself when none does.
scenario() {
  local name="$1"; shift; shift
  local gpu_args=() middle=()
  while [ $# -gt 0 ] && [ "$1" != "--" ]; do gpu_args+=("$1"); shift; done; shift
  while [ $# -gt 0 ] && [ "$1" != "--" ]; do middle+=("$1"); shift; done; shift
  number=$((number + 1)); echo "$number. $name"
  log="$logs/gpu-$number.log" mid="$logs/relay-$number.log" out="$logs/timer-$number.log"
  local port=2324; [ ${#middle[@]} -gt 0 ] && port=2325
  timeout 60 "$gpu" --port "$port" "${gpu_args[@]}" > "$log" 2>&1 & local gpu_pid=$!
  local mid_pid=
  if [ ${#middle[@]} -gt 0 ]; then timeout 50 "${middle[@]}" > "$mid" 2>&1 & mid_pid=$!; fi
  sleep 0.7
  timeout 40 "$host" try-session -dial tcp:127.0.0.1:2324 "$@" > "$out" 2>&1; code=$?
  [ -n "$mid_pid" ] && wait "$mid_pid" 2> /dev/null
  wait "$gpu_pid" 2> /dev/null
}
pass()   { [ "$code" -eq 0 ] && grep -q "^PASS$" "$out" && ok "the timer completes: $(grep -m1 '^connected' "$out")" || bad "the timer should complete (exit $code): $(tail -2 "$out" | head -1)"; }
refuse() { [ "$code" -ne 0 ] && grep -q "$1" "$out" && ! grep -q "keys the timer can now derive" "$out" && ok "the timer refuses: $(grep -m1 'connect failed' "$out")" || bad "the timer should refuse with \"$1\" (exit $code): $(tail -2 "$out" | head -1)"; }
same_keys() {
  local ours theirs; ours="$(grep fingerprint "$out")"; theirs="$(grep fingerprint "$log")"
  [ "$(echo "$ours" | wc -l)" -eq 4 ] && [ "$ours" = "$theirs" ] && ok "the timer and the mock GPU derive the same four keys" || bad "the timer and the mock GPU derive different keys"
}
value() { grep "$2" "$1" | grep -o "check value [0-9a-f]\{16\}" | head -1; }
same_value() { # WHAT, the timer's line, the relay's line
  local a b; a="$(value "$out" "$2")"; b="$(value "$mid" "$3")"
  [ -n "$a" ] && [ "$a" = "$b" ] && ok "$1: $a on both sides" || bad "$1: the timer has \"$a\" and the driver's side \"$b\""
}
in_mid() { grep -q "$1" "$mid" && ok "$2" || bad "$2 (the relay's log lacks \"$1\")"; }

echo "== the session, against the mock GPU alone"
scenario "DMTF's responder with its sample certificates, SPDM 1.1" -- --spdm 1.1 --no-mutual-auth -- -- -root ecp384/ca.cert.der
pass; same_keys
scenario "the mock GPU in a Blackwell's shape, with the profile's three certificates" -- --gpu "$profiles/blackwell/gpu" -- -- -gpu "$profiles/blackwell"
pass; same_keys
scenario "a profile with another root" -- --gpu "$profiles/blackwell/gpu" -- -- -gpu "$profiles/other-root"
refuse "not signed by the one before"
scenario "a profile with another chip certificate" -- --gpu "$profiles/blackwell/gpu" -- -- -gpu "$profiles/wrong-l3"
refuse "not signed by the one before"
scenario "a GPU whose leaf another identity certificate signed" -- --gpu "$profiles/gpu-broken" -- -- -gpu "$profiles/blackwell"
refuse "not signed by the one before"
scenario "a GPU that sends its leaf alone" -- --gpu "$profiles/gpu-short" -- -- -gpu "$profiles/blackwell"
refuse "connect failed"
# Two the timer may take or refuse, depending on what DMTF's responder does with a requester that offers no proof of
# its own and only SPDM 1.1. Either way, a session that opens must agree on its keys.
either() { if [ "$code" -eq 0 ]; then ok "taken: $(grep -m1 '^connected' "$out")"; same_keys; else ok "refused: $(grep -m1 'connect failed' "$out")"; fi; }
scenario "a mock GPU set to ask the host to prove who it is, as a Hopper does" -- --spdm 1.1 -- -- -root ecp384/ca.cert.der
either
scenario "a mock GPU set for SPDM 1.2" -- --spdm 1.2 --no-mutual-auth -- -- -root ecp384/ca.cert.der
either
for fault in bad-version bad-size bad-type too-long flip-bit; do
  scenario "a faulty frame: $fault" -- --spdm 1.1 --no-mutual-auth --fault "$fault" -- -- -root ecp384/ca.cert.der
  refuse "connect failed"
done
scenario "a GPU whose CT exponent is 30" -- --spdm 1.1 --no-mutual-auth --ct-exponent 30 -- -- -root ecp384/ca.cert.der
[ "$code" -eq 0 ] && ok "taken: the timer, like the driver's own check of a real GPU, does not insist on 31" || ok "refused: $(grep -m1 'connect failed' "$out")"

echo "== the session and the hand-over, through the relay with NVIDIA's driver code in it"
with_driver=("$harness" --mock 127.0.0.1:2325 --listen 2324)
scenario "the timer gives the host every key but channel 8's" -- --spdm 1.1 --no-mutual-auth -- "${with_driver[@]}" -- -root ecp384/ca.cert.der -withhold 8
pass; same_keys
in_mid "the driver's relay returned status 0x0" "the driver goes on starting the GPU"
same_value "the key package" "the host was given a key package" "gave the host a key package"
same_value "the key cpu_gsp_locked_rpc" "the key cpu_gsp_locked_rpc" "the key cpu_gsp_locked_rpc"
in_mid "the key it took is all zeros, as it should be" "the driver has no export master key"
in_mid "copy-engine channel 8 got the filler in place of its host-to-GPU key" "channel 8 gets the filler"
in_mid "the package keyed 9 copy-engine channels" "the package keys channels 0 to 8, and no more"
echo "    the withheld key: the timer's is $(value "$out" 'withheld:'), and the driver holds in its place $(value "$mid" 'host-to-GPU key for the withheld channel')"
scenario "the timer gives the host no key" -- --spdm 1.1 --no-mutual-auth -- "${with_driver[@]}" -- -root ecp384/ca.cert.der -no-key
pass
in_mid "the driver's relay returned status 0x1b" "the driver gives up on the GPU"
scenario "the same through the relay program alone, in a Blackwell's shape" -- --gpu "$profiles/blackwell/gpu" -- "$relayd" --mock 127.0.0.1:2325 --listen 2324 -- -gpu "$profiles/blackwell" -withhold 8
pass; same_keys

echo "== the rounds, against the simulated GPU, over UDP through the timer's own relay"
head -c 32 /dev/urandom > "$logs/key"
rounds() { # NAME, the simulator's channel, the timer's channel, how many rounds, then the simulator's options
  local name="$1" theirs="$2" ours="$3" n="$4"; shift 4
  number=$((number + 1)); echo "$number. $name"
  local port=$((20000 + RANDOM % 20000))
  log="$logs/sim-$number.log" out="$logs/rounds-$number.log"
  timeout 120 "$sim" "$logs/key" "$theirs" --port "$port" "$@" > "$log" 2>&1 & local sim_pid=$!
  "$host" relay -listen tcp:127.0.0.1:$((port + 1)) -udp 127.0.0.1:"$port" > "$logs/udp-$number.log" 2>&1 & local relay_pid=$!
  sleep 0.7
  timeout 100 "$host" try-rounds -key "$logs/key" -channel "$ours" -dial tcp:127.0.0.1:$((port + 1)) -rounds "$n" > "$out" 2>&1; code=$?
  wait "$sim_pid" 2> /dev/null; sim_code=$?
  kill "$relay_pid" 2> /dev/null; wait "$relay_pid" 2> /dev/null
}
rounds "2,000 rounds on channel 8" 8 8 2000
[ "$code" -eq 0 ] && grep -q "answers that check: 2000" "$out" && ok "every answer checks; $(grep 'fastest round' "$out")" || bad "the timer's run failed (exit $code): $(tail -3 "$out" | tr '\n' ' ')"
[ "$sim_code" -eq 0 ] && ok "the simulated GPU's host ran every round on the timer's nonce, none flagged" || bad "the host's run failed (exit $sim_code): $(grep '^sim_live:' "$log" | tail -2 | tr '\n' ' ')"
rounds "the timer seals with another channel's key" 8 7 5 --timeout-ms 300
[ "$code" -ne 0 ] && grep -q "answers that check: 0" "$out" && ok "no answer checks: the GPU could not open the nonce" || bad "the timer should have failed (exit $code)"

echo
[ "$failures" -eq 0 ] && echo "all scenarios passed" || echo "$failures scenarios FAILED"
exit $((failures != 0))
