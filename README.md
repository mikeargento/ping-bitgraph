# Ping timing

How tightly can a program inside an AWS Nitro enclave time a round trip to another machine? A signal cannot beat light,
so the fastest round trip puts a ceiling on how far away the other machine is.

One test makes one BitGraph, inside one enclave:

1. **Count N.** A TOT is drawn: a random number with no input from the request. It is signed and kept hidden.
2. **The stopwatch.** The chip the request names is challenged thousands of times, and every challenge is made from the
   TOT. The fastest round is kept.
3. **Count N+1.** The chip, its time and every round are written down as one small file, and the file's SHA-256 is bound
   to the TOT and signed. The Nitro hardware attests it.
4. **The receipt.** Only now is anything released: the file and its BitGraph.

The receipt is a BitGraph receipt, `bitgraph-tot-v3`, field for field as the BitGraph enclave makes them. This enclave is
another image with keys and a line of counts of its own, so its fingerprint (PCR0) is another. It shares no code, key or
ledger with the BitGraph enclave.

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

## The two files

| File | What it is |
|---|---|
| `NAME.json` | The result: the chip's key, the fastest round, the distance, every round, the chip's signature |
| `NAME.json.bitgraph.json` | Its BitGraph |

**The BitGraph** is made as the BitGraph enclave makes one. The TOT is 32 bytes from the Nitro hardware alone. Both records
are signed by Ed25519 and ML-DSA-87 over the same canonical JSON, and the attestation names the signed body's hash and the
ML-DSA-87 key's. Each receipt names the hash of the one before it. If any step fails, nothing is released and the count does
not move.

**The result** carries two more attestations, one naming the TOT before the first round and one after the last.

Any checker of `bitgraph-tot-v3` receipts can check the pair once it is told to accept this image's fingerprint. It is not
one of BitGraph's published images, so without that it says no. With the npm package `@mikeargento/bitgraph-verify`:
`verifyAttested({ proof, bytes, pcr0: [FINGERPRINT] })`.

`host check` does the same in Go and then reads the result. It makes every challenge again from the released TOT and checks
that those are the ones the chip signed for. So the answers cannot be older than the TOT, and the TOT was hidden until they
were all in.

A test that fails after its TOT is drawn is bound as well, with the reason and no distance. Dropping it would leave a gap in
the counts.

A TOT is hidden here for as long as the rounds take, a few seconds. No other count is taken in that time.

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

`go test ./...` takes about six seconds and `./local.sh` rehearses the programs on one computer. The tests stand in for the
Nitro hardware with a root certificate of their own (`internal/nsm/nsmtest`), which nothing else accepts. Set
`BITGRAPH_VERIFY` to the folder of the npm package `@mikeargento/bitgraph-verify` to run the published checker as well.

| Case | What must happen |
|---|---|
| Wrong long-term key | No session |
| Wrong session key | Every round refused |
| Altered challenge, altered answer, replayed answer | Exactly those rounds refused |
| The relay guesses an answer before asking | Refused, however quick |
| The relay holds answers back 0, 1, 3 and 10 ms | The fastest round grows each time and is never below the delay |
| Every answer too late | All timeouts, none counted later |
| The relay's view | No session key, no TOT, no challenge twice |
| A receipt or a result changed anywhere, or mixed from two | Refused |
| A result with a sound BitGraph that does not agree with itself or its TOT | Refused |
| A receipt from other hardware, another image or no enclave | Refused |
| BitGraph's published checker, given the fingerprint, then not | Accepted, then refused |
| A step fails | Nothing released, no count taken |
| A bad request | Turned away before a count is taken |
| 5,000 rounds | No allocations |
| A real attestation, then the same one damaged | Accepted, then refused |

vsock and the Nitro calls exist only on an enclave host, so `aws/run.sh` is their test.

## Running it on AWS

`aws/stack.yaml` makes three machines in a network of their own. Each deletes itself after four hours. `aws/run.sh`
builds the image, runs every measurement and the hostile cases, and writes `runs/aws-…/report.md`. Deleting the stack
removes everything.

## The image that has run

On 2026-12-23 commit 591e243 ran in AWS Oregon and made 25 receipts, counts 1 to 50, with the fingerprint

`PCR0 dcf788a3458043459483ca8cdcd9fba884225280a108d10cd2b0d10ac9420e48f1a66b9d164f0ded0604c419369e6671`

`internal/result/testdata/ping.json` is one of them, with its receipt beside it, and `go test` checks the two up to AWS's
root certificate. `image/config.json` is the target list that image held. The image was built with Go 1.27.5, Docker 25.0.14
and Nitro CLI 1.5.4.

## License

Copyright (c) 2026 Argento Computing Inc. All rights reserved. See `LICENSE`.
