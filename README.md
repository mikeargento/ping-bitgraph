# Ping timing

How tightly can a program inside an AWS Nitro enclave time a round trip to another machine? A signal cannot beat light,
so the fastest round trip puts a ceiling on how far away the other machine is.

One test makes one receipt, inside one enclave:

1. **Count N.** A TOT is drawn: a random number with no input from the request. It is signed and kept hidden.
2. **The stopwatch.** The chip the request names is challenged thousands of times, and every challenge is made from the
   TOT. The fastest round is kept.
3. **Count N+1.** The chip and its time are bound, naming the TOT, and signed. The Nitro hardware attests it.
4. **The receipt.** Only now is anything released: the TOT, the bind and every round.

This is an experiment with an enclave and a line of counts of its own. It shares no code, key or ledger with the BitGraph
enclave.

## The parts

| Part | Where it runs | Trusted |
|---|---|---|
| `cmd/enclave` | Inside the enclave. Draws the TOT, runs the stopwatch, checks the answers, binds and signs | Yes, by its fingerprint (PCR0) |
| `host relay` | On the parent instance, between vsock and the network | No |
| `host responder` | On another machine, standing in for the chip | For its key only |
| `host baseline` | On the parent instance: the same measurement with no enclave | Only for comparison |

Go's standard library does all the cryptography. There are no other dependencies.

## The protocol

**Setup, not timed.** Both ends make a fresh X25519 key. The responder signs both keys, both nonces and its own long-term
key with that long-term Ed25519 key, whose public half is part of the enclave's measured image. HKDF-SHA256 gives the
session key. The relay sees the public halves only.

**Each round.**
1. The enclave makes the next challenge: HMAC-SHA256(the TOT's random number, session id || round number).
2. It reads its monotonic clock and sends the challenge.
3. The responder returns HMAC-SHA256(session key, session id || round number || challenge).
4. The enclave reads its clock as the answer arrives, then checks it.

One round at a time, 40 bytes each way, TCP_NODELAY, no garbage collection and no allocation while the clock runs.
Every round is recorded with its time: valid, timed out, or wrong. An answer that arrives after its round has timed out is
thrown away while the next round's clock keeps running, so it can only make that round longer.

**At the end.** The responder signs a hash of every challenge it saw, and the enclave compares that hash with its own.

## The receipt

Two records, the TOT and the bind, each signed twice over the same bytes, with Ed25519 and ML-DSA-87. The TOT names the
bind before it, so the receipts of one run make one line. Three attestations: one names the TOT's hash before the first
round, one is made after the last, and one names the bind and the ML-DSA-87 key.

`host check` needs only the receipt. Besides the signatures and attestations it makes every challenge again from the
released TOT and checks that those are the ones the chip signed for. So the answers cannot be older than the TOT, and the
TOT was hidden until they were all in.

A test that fails after its TOT is drawn is bound as well, with the reason and no distance. No count goes missing.

A TOT is open here for as long as the rounds take, a few seconds. The BitGraph enclave binds in the same step.

## What the numbers mean

- Distance = fastest valid round × 150 km per millisecond. Nothing is subtracted for time spent in software, so the real
  distance can only be smaller.
- The distance is to whatever holds the session key. That is the chip only if the key cannot leave the chip.
- A session counts only if the responder signed exactly the challenges it was sent. A session whose challenges were altered gives no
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
| The relay's view | No session key, no TOT, no challenge twice |
| A receipt changed in any field, or mixed from two | Refused |
| A receipt signed with the right keys that does not agree with itself | Refused |
| A bad request | Turned away before a count is taken |
| 5,000 rounds | No allocations |
| A real attestation, then the same one damaged | Accepted, then refused |

vsock and the Nitro calls exist only on an enclave host, so `aws/run.sh` is their test.

## Running it on AWS

`aws/stack.yaml` makes three machines in a network of their own. Each deletes itself after four hours. `aws/run.sh`
builds the image, runs every measurement and the hostile cases, and writes `runs/aws-…/report.md`. Deleting the stack
removes everything.

## The image that has run

On 2026-12-23 commit 9758ebf ran in AWS Oregon and made 25 receipts, counts 1 to 50. `image/config.json` is the target
list that was in the image, and its fingerprint is

`PCR0 c4b6357bf44505aa9b164ab9abf44cf1071d1feef0c5c54d0a0b47ca18075f6a91a7805457cdc1646232fff73844ee85`

Go stamps the commit into a program, so rebuild from a clean checkout of 9758ebf with Go 1.27.5. The enclave program's
SHA-256 is `e2debaca969bf286f080333475e880975eb3e96c763b77cf8b9c50b81102b507`.

One of its receipts is `internal/receipt/testdata/receipt.json`: counts 27 and 28, 5,000 rounds, fastest 272.4 µs, so the
stand-in for the chip was at most 40.9 km from the enclave. `go test ./internal/receipt` checks it up to the AWS root.

## License

Copyright (c) 2026 Argento Computing Inc. All rights reserved. See `LICENSE`.
