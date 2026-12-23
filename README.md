# Ping timing

How tightly can a program inside an AWS Nitro enclave time a round trip to another machine? A signal cannot beat light,
so the fastest round trip puts a ceiling on how far away the other machine is.

This is a measurement, not a product. It shares no code with the BitGraph enclave and does not use a TOT.

## The parts

| Part | Where it runs | Trusted |
|---|---|---|
| `cmd/enclave` | Inside the enclave. Draws the challenges, runs the stopwatch, checks the answers, signs the results | Yes, by its fingerprint (PCR0) |
| `host relay` | On the parent instance, between vsock and the network | No |
| `host responder` | On another machine, standing in for the chip | For its key only |
| `host baseline` | On the parent instance: the same measurement with no enclave | Only for comparison |

Go's standard library does all the cryptography. There are no other dependencies.

## The protocol

**Setup, not timed.** Both ends make a fresh X25519 key. The responder signs both keys, both nonces and its own long-term
key with that long-term Ed25519 key, whose public half is part of the enclave's measured image. HKDF-SHA256 gives the
session key. The relay sees the public halves only.

**Each round.**
1. The enclave draws a new 32-byte challenge from the kernel's generator, mixed with bytes from the Nitro hardware.
2. It reads its monotonic clock and sends the challenge.
3. The responder returns HMAC-SHA256(session key, session id || round number || challenge).
4. The enclave reads its clock as the answer arrives, then checks it.

One round at a time, 40 bytes each way, TCP_NODELAY, no garbage collection and no allocation while the clock runs.
Every round is recorded with its time: valid, timed out, or wrong. An answer that arrives after its round has timed out is
thrown away while the next round's clock keeps running, so it can only make that round longer.

**At the end.** The responder signs a hash of every challenge it saw and the answer it gave. The enclave compares that
hash with its own, signs all the rounds, and has the Nitro hardware attest the signature key and the results' SHA-256.

## What the numbers mean

- Distance = fastest valid round × 150 km per millisecond. Nothing is subtracted for time spent in software, so the real
  distance can only be smaller.
- The distance is to whatever holds the session key. That is the chip only if the key cannot leave the chip.
- A session counts only if the responder's signed transcript matches. A session whose challenges were altered gives no
  distance, even for its good rounds.
- The stopwatch is compared with AWS's attested clock over each session. A slow stopwatch would make distances too small.

Two ways of waiting are measured. "Wait" sleeps until the answer arrives. "Spin" asks again and again, which costs a
whole processor and leaves out the time it takes to wake up.

## Tests

`go test ./...` takes about six seconds and `./local.sh` rehearses the programs on one computer.

| Case | What must happen |
|---|---|
| Wrong long-term key | No session |
| Wrong session key | Every round refused |
| Altered challenge, altered answer, replayed answer | Exactly those rounds refused |
| The relay guesses an answer before asking | Refused, however quick |
| The relay holds answers back 0, 1, 3 and 10 ms | The fastest round grows each time and is never below the delay |
| Every answer too late | All timeouts, none counted later |
| The relay's view | No session key, no challenge twice |
| 5,000 rounds | No allocations |
| A real attestation, then the same one damaged | Accepted, then refused |

vsock and the Nitro calls exist only on an enclave host, so the first run there is their first test.

## Running it on AWS

`aws/stack.yaml` makes three machines in a network of their own. Each deletes itself after four hours. `aws/run.sh`
builds the image, runs every measurement and the hostile cases, and writes `runs/aws-…/report.md`. Deleting the stack
removes everything.
