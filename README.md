# Ping timing

The page, with real receipts checked in the reader's browser: https://bitgraph.ing/ping

How tightly can a program inside an AWS Nitro enclave time a round trip to another machine? A signal cannot beat light,
so the fastest round trip puts a ceiling on how far away the other machine is.

One test makes one BitGraph, inside one enclave:

1. **Count N.** A TOT is drawn: a random number with no input from the request. It is signed and kept hidden.
2. **Where the enclave is.** If the request names landmarks, machines at known places that each hold a key, each is
   timed first. The fastest round to each says how far the enclave can be from it at most.
3. **The stopwatch.** The chip the request names, by its public key, is challenged thousands of times, and every
   challenge is made from the TOT and from what the landmarks showed. The fastest round is kept.
4. **Count N+1.** The chip, its time, the landmarks and every round are written down as one small file, and the file's
   SHA-256 is bound to the TOT and signed. The Nitro hardware attests it.
5. **The receipt.** Only now is anything released: the file and its BitGraph.

The receipt is a BitGraph receipt, `bitgraph-tot-v3`, field for field as the BitGraph enclave makes them. This enclave is
another image with keys and a line of counts of its own, so its fingerprint (PCR0) is another. It shares no code, key or
ledger with the BitGraph enclave.

## One image for any chip

The image is one program. It holds no chip's key and no list of chips, so its fingerprint does not change when a chip is
added, and one published image can test a chip that did not exist when it was built.

A request says five things: the chip's public key, where to reach it, how many rounds, how long to wait for each, and
whether to spin. It may add landmarks. One that says anything more is not read. The key is written into the result file that is bound, so a
receipt is about that key and no other. The address is not written down: whatever sits on the way is untrusted, and only
the key counts.

Whoever reads a receipt compares its key with the key of the chip they care about (`host check -chip KEY`). A name for a
chip is kept by whoever asks, on their own computer, and never reaches the enclave.

A key that needs no secret is refused before a count is taken. A few Ed25519 public keys can be answered for by anybody,
and a receipt about one of them would measure nothing.

## Landmarks: where the enclave is

A chip's distance from the enclave says little until it is known where the enclave is. So a request may name up to
eight landmarks, each by its public key and an address, and how many rounds each gets. A landmark is an ordinary
machine at a known place, holding an Ed25519 key and answering as a stand-in does (`host responder`).

Inside one test, after the TOT is drawn and before anything is bound:

1. Each landmark is timed in the request's order. Its challenges are made from the TOT and its place in the request,
   and it signs for the ones it saw.
2. The chip is timed. Its challenges are made from the TOT and a SHA-256 of everything the landmarks showed. For a GPU
   the same goes for the 32 bytes it signs. So the chip's part cannot have begun before the landmarks' part ended.
3. All of it is bound as one file, with one receipt.

What a reader gets:

- **The enclave was at most so far from each landmark.** Several landmarks give an area the enclave must be in.
- **The chip was at most so far from each landmark:** the enclave's distance from the landmark and the chip's distance
  from the enclave, added.
- Whatever carries the messages can only add delay. That makes an area larger and never wrong.

A landmark that cannot be reached, holds another key or had its challenges changed on the way is written down with
the reason and gives no distance. The test goes on. A chip cannot be its own landmark, and none is named twice.

The enclave is told keys and addresses, and writes down keys. Where a key is, is the claim of whoever publishes a list
of landmarks: `[{"name", "key", "dial", "place"}]`. `host run -landmarks FILE` reads one to ask, and `host check` and
`host report` read one to call each landmark by its name. A reader trusts the list for the places and nothing else.

Every receipt also carries AWS's own word on where the enclave is: the region named in the attestation's certificates,
which `host check` prints. It rests on AWS. The landmarks rest on the list. They are two sources.

## Two kinds of chip

**A stand-in with a key.** An ordinary machine holding an Ed25519 key answers the pings. It shows what the enclave and
the receipt do. It proves nothing about a chip.

**An NVIDIA GPU.** Tried on 2026-12-24 against the DBLV experiments' own programs (`aws/sim.sh`): their mock GPU,
which is DMTF's responder set up as NVIDIA's driver requires, their relay with NVIDIA's driver code in it, and their
simulated GPU. Then, on 2026-12-25, run against a real one: an RTX PRO 6000 Blackwell Server Edition in confidential
mode, in a rented VM in Finland, timed from enclaves in AWS Stockholm and AWS Oregon ("A real GPU", below). The enclave
takes the timer's place in the DBLV experiments
(github.com/Bill-Foster-Illinois/dblv-blackwell), whose GPU side is used as it is:

1. **The session.** The enclave runs NVIDIA's start-up session (SPDM 1.1) with the GPU itself, through a relay in the
   GPU's host. It checks the GPU's certificates up to NVIDIA's root, whose hash is part of the image, and the GPU's
   signature over the exchange. The 32 bytes the enclave puts in the exchange are made from the hidden TOT, so the
   GPU's signature covers them.
2. **The keys.** From the session's secret the enclave derives NVIDIA's keys as the driver would, and gives the host
   every key the driver needs but one: the host-to-GPU key of the channel the rounds run on.
3. **The rounds.** For each round the host names the counter value its channel is at. The enclave seals 16 bytes, made
   from the TOT, with the key it kept, and times the GPU's answer, which comes back sealed with the channel's other
   key. The host cannot open a nonce, so it cannot answer one without the GPU.

The result names the GPU by the SHA-256 of its first certificate and holds its certificates, the exchange and its
signature. With those and the released TOT a reader checks the certificates up to NVIDIA's root again and sees that the
GPU signed after the TOT was drawn. The rounds rest on the enclave's word, as its attestation carries it.

Blackwell only. The image holds the hash of one root, NVIDIA's "Device Identity CA" (`result.NvidiaRoots`), read from
the public source of NVIDIA's driver. Go's parser reads that root and all sixteen family and chip certificates in the
driver's release 620.85.02, and each chain of three checks. A real GPU's own two certificates were read on 2026-12-25
and led to that root.

| Package | What it is |
|---|---|
| `internal/nvkeys` | NVIDIA's key schedule, and the key package |
| `internal/nvlink` | NVIDIA's framing of each message, and the link to the relay |
| `internal/spdm` | The session, from the requester's side, on Go's standard library |
| `internal/nvping` | The timed rounds |
| `internal/spdm/gputest` | A stand-in GPU and host, for tests only |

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
key with that long-term Ed25519 key, whose public half is the key the request named. HKDF-SHA256 gives the session key. The relay sees the public halves only.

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
| `NAME.json` | The result, `bitgraph-ping/3`: the chip's key, the fastest round, the distance, every round, the chip's signature, and the same for each landmark |
| `NAME.json.bitgraph.json` | Its BitGraph |

**The BitGraph** is made as the BitGraph enclave makes one. The TOT is 32 bytes from the Nitro hardware alone. Both records
are signed by Ed25519 and ML-DSA-87 over the same canonical JSON, and the attestation names the signed body's hash and the
ML-DSA-87 key's. Each receipt names the hash of the one before it. If any step fails, nothing is released and the count does
not move.

**The result** carries two more attestations, one naming the TOT before the first round and one after the last.

Any checker of `bitgraph-tot-v3` receipts can check the pair once it is told to accept this image's fingerprint. It is not
one of BitGraph's published images, so without that it says no. With the npm package `@mikeargento/bitgraph-verify`:
`verifyAttested({ proof, bytes, pcr0: [FINGERPRINT] })`.

`host check` does the same in Go and then reads the result. It makes every challenge again from the released TOT, and from
the landmarks if there are any, and checks that those are the ones the chip and each landmark signed for. So the answers cannot be older than the TOT, and the TOT was hidden until they
were all in.

A test that fails after its TOT is drawn is bound as well, with the reason and no distance. Dropping it would leave a gap in
the counts.

A TOT is hidden here for as long as the rounds take, a few seconds. No other count is taken in that time.

## What the numbers mean

- Distance = fastest valid round × 150 km per millisecond. Nothing is subtracted for time spent in software, so the real
  distance can only be smaller.
- The distance is to whatever holds the secret half of the key in the result. That is the chip only if the key cannot
  leave the chip, and only if the key is that chip's.
- A session counts only if the responder signed exactly the challenges it was sent. A session whose challenges were altered gives no
  distance, even for its good rounds.
- A landmark's distance is to whatever holds its key, as a chip's is. Where that is, is the list's claim.
- A chip's distance from a landmark is two distances added, so it is never too small, and it is larger than the truth
  unless the three are in a line.
- The stopwatch is compared with AWS's attested clock over each session. A slow stopwatch would make distances too small.

Two ways of waiting are measured. "Wait" sleeps until the answer arrives. "Spin" asks again and again, which costs a
whole processor and leaves out the time it takes to wake up.

## Tests

`go test ./...` takes about ten seconds and `./local.sh` rehearses the programs on one computer. The tests stand in for the
Nitro hardware with a root certificate of their own (`internal/nsm/nsmtest`), which nothing else accepts. Set
`BITGRAPH_VERIFY` to the folder of the npm package `@mikeargento/bitgraph-verify` to run the published checker as well.

| Case | What must happen |
|---|---|
| Wrong long-term key | No session |
| Chips whose keys were made after the line of counts began | Each tested, each result about its own key |
| A key that needs no secret, a key of the wrong length, a request that says more than it should | Turned away before a count is taken |
| A result of this format that names its chip by a word, or one of a format not known | Refused |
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
| A real attestation's region | Read from AWS's certificates: `us-west-2` |
| Landmarks, then the chip | One receipt with each distance; every part has challenges of its own |
| A landmark that is not there, or holds another key | Written down with the reason, no distance, and the chip is still timed |
| A request with nine landmarks, one named twice, the chip as its own landmark, or a landmark key that needs no secret | Turned away before a count is taken |
| A result with a landmark left out, added, moved, from another test, or with one time, status or reason changed | Refused: the chip's challenges no longer follow from it |
| A GPU's result with a landmark left out | Refused: the exchange the GPU signed no longer follows from it |
| A GPU not as NVIDIA's driver requires, with other certificates, or signing with another key | No session |
| A relay that changes any byte of the session | No session, or the GPU's own chain and secret |
| A host that answers for the GPU, repeats an answer, runs another channel or names an IV twice | No valid round |
| A GPU's result that names another GPU, another session or another TOT's exchange | Refused |

vsock and the Nitro calls exist only on an enclave host, so `aws/run.sh` is their test.

## Running it on AWS

`aws/stack.yaml` makes four machines in a network of their own: a parent that holds the enclave, two that stand in for
chips, and an Ubuntu machine for the DBLV experiments' programs. Each deletes itself after four hours. Deleting the stack
removes everything.

| Script | What it does |
|---|---|
| `aws/run.sh` | Builds the image and starts the enclave, and only then has each stand-in make its key. Runs every measurement and the hostile cases with stand-ins, then tests with two of the machines as landmarks, and writes `runs/aws-…/report.md` |
| `aws/sim.sh` | Builds the DBLV experiments on the Ubuntu machine as their own guide says, runs their own tests, and then `aws/sim-tests.sh`: this code against their mock GPU, their relay with NVIDIA's driver code in it, and their simulated GPU |
| `aws/gpu.sh` | Times a real GPU on a rented confidential GPU VM, with landmarks first if asked, or with a host that cheats (`CHEAT=`, `GATE_CHANNEL=`). Run on 2026-12-25 and 2026-12-26 |

## Timing a real GPU

What it takes, as `aws/gpu.sh` has it. The GPU's side is the DBLV experiments' own: their patched driver, their relay
program and their runner, on a confidential GPU VM such as the one they rented. The enclave is on a parent in the AWS
region nearest the GPU.

1. **Prepare**, once: build the experiments' GPU side on the VM for the driver release installed there, and hold
   NVIDIA's own driver back. Then restart the VM from the provider's console.
2. **Certificates**, after a restart: the driver runs its own session and logs it, and `host try-capture` reads the
   GPU's two certificates out of the log and checks them up to the root the enclave is built with. Then restart again.
3. **Run**, after a restart. In confidential mode a GPU takes only the first driver after a start, and gives up if its
   session starts a few seconds late, so the order matters:
   - Relays first. On the parent, two from the enclave's vsock to the GPU VM. On the GPU VM, one to the experiments'
     relay program for the session, and one to their runner's UDP port for the rounds.
   - The experiments' relay program, then the patched driver. The moment the driver waits for a session, the enclave
     is asked for the test: it draws its TOT, runs the session, and hands over the keys but one.
   - The GPU starts. Its host sets it ready and starts the runner, and the enclave's rounds begin.
   - The result and its receipt come back from the parent, and `host check` reads them.

Each round crosses the network between the enclave and the GPU, so the distance a receipt shows is at least that far.

## A real GPU

On 2026-12-25 (UTC) the image below timed an RTX PRO 6000 Blackwell Server Edition in confidential mode, in a VM rented
in Finland with NVIDIA's driver 595.112.07. The GPU's side was the DBLV experiments' own programs at their commit
43e657b.

| Enclave | Rounds valid | Fastest round | The GPU was at most |
|---|---|---|---|
| AWS Oregon | 300 of 300 | 160.2 ms | 24,025 km from the enclave |
| AWS Stockholm | 2,000 of 2,000 | 9.43 ms | 1,415 km from the enclave |
| AWS Stockholm, two landmarks first | 2,000 of 2,000 | 9.58 ms | 1,438 km from the enclave |

In each test the GPU signed an exchange that held 32 bytes made from the hidden TOT, its certificates led to NVIDIA's
root, the experiments' relay logged that the host took the key package with one key withheld, and every answer came
back sealed with the key the host never had. `host check` accepted each result and its receipt, and read the region
from AWS's certificates: `us-west-2`, then `eu-north-1`.

- **The distances are the network's.** By the experiments' own runner the GPU answered in 2.3 microseconds at best. The
  rest of a round is the path between the enclave and the GPU's machine: 9.7 ms from Stockholm by `ping`. A tight
  distance needs the enclave near the chip.
- **With landmarks first,** one receipt held the enclave's distance from two landmarks and the GPU's from the enclave,
  and the 32 bytes the GPU signed were made from the TOT and from what the landmarks showed. The landmarks were two of
  the experiment's own machines, so they say nothing about a place. The run shows the mechanism with a real GPU.
- **The session holds across a network,** from Oregon too, at 170 ms a round trip.
- **One fault was found, outside the enclave.** The first test's rounds never started: the relay on the GPU's machine
  gave up because the GPU's runner starts some seconds after the session. The relay now waits. The image is the same.
### A host that is not honest, on the real GPU

On 2026-12-26 (UTC) the same image, from AWS Stockholm, timed the same kind of GPU in the same place again: first an
honest test, then four with a host that cheats. The GPU and its runner were the real ones each time. The cheat sat in
the relay on the GPU's own machine (`host relay -udp … -cheat`), which is outside the enclave, or in how the runner
was started. Each test began from a fresh start of the VM.

| The host | Rounds valid | What the receipt says |
|---|---|---|
| Honest | 300 of 300 | Fastest round 8.62 ms, at most 1,293 km |
| Puts an answer of its own in place of each of the GPU's (`-cheat guess`) | 0 of 100 | No distance |
| Answers each round with the GPU's answer to the round before (`-cheat replay`) | 1 of 100 | Round 1 alone, which was honest |
| Names the counter value of the round before, from round 2 on (`-cheat same-iv`) | 1 of 30 | Round 1 alone. The enclave sealed nothing for a value it had sealed for |
| Runs the rounds on the next channel of the driver's pool, whose key it holds (`--channel-index 1`) | 0 of 30 | No distance: no answer to round 1 |

- In all five the session opened with the GPU itself, its certificates led to NVIDIA's root, and the host took the key
  package with channel 8's key withheld. The ten counts are one line, 35 to 44, with none missing: a test that shows a
  cheat takes its two counts like any other.
- **With its own answers,** the GPU's runner logged all 100 rounds answered and none flagged. None of what reached the
  enclave opened with the key the host never had.
- **On the other channel,** the runner logged no answer for round 1, and the kernel log of the GPU's machine showed
  NVIDIA's error 71 on a channel and then 154, "Node Reboot Required". The nonce was sealed for channel 8.
- `host check` accepted each result with its receipt. The first cheat's result, edited to say 100 of 100, was refused.

The results hold that GPU's certificates and are not in this repository.

## Images

**The image that times landmarks first** ran in AWS Oregon and AWS Stockholm on 2026-12-25, from commit 157069f, and
has the fingerprint

`PCR0 8632a53c9882a60afd36c184aff5ada3eea188440b0c5f29cd57c391f94b469bba3b7a778e59ba0a421308dba0e72875`

It is the one program `cmd/enclave`, whose SHA-256 is
`9310d0cab5afdefcd4b282520304e611b705445dda63b16405135a98b6e90201`. It was built on each region's parent, as below, and
came to this fingerprint both times. With stand-ins for chips it made 29 receipts in Oregon, counts 1 to 58, and 17 in
Stockholm, counts 1 to 34, with none missing: the measurements, the hostile relays, tests with two landmarks first, and
a relay that changed one landmark's challenges, which cost that landmark its distance and nothing else.
`internal/result/testdata/ping-landmarks.json` is one of Oregon's, with its receipt beside it, and `go test` checks the
two up to AWS's root certificate. It is the image that timed the real GPU.

**The image for any chip, before landmarks,** ran in AWS Oregon on 2026-12-24, from commit 361b20c, and has the fingerprint

`PCR0 a3d7b9c10fffcbf7f600c9ce6fc94e96cee2e734f9951a0edf104c931f2e7e3fcf25ad9e288077d5190cf5b4cc011bde`

It is the one program `cmd/enclave`, whose SHA-256 is
`60b07d58124980d2863459339cd5824b555234baa9b916f768e6afb00d17a596`. With stand-ins for chips it made 325 receipts in
one line, counts 1 to 650, with none missing: the measurements and hostile cases of `aws/run.sh`, then 300 short tests
one after another. `internal/result/testdata/ping3.json` is one of them, with its receipt beside it, and `go test`
checks the two up to AWS's root certificate.

**Rebuilding one.** For the image for any chip, the program built on macOS and the program built on Ubuntu 24.04 were
the same, byte for byte, and an image built from each had its fingerprint. The image that times landmarks first was
built twice from one program, on a parent in each region, and had one fingerprint.

```bash
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -buildvcs=false -ldflags="-s -w -buildid=" -o enclave ./cmd/enclave
sha256sum enclave
```

```bash
chmod 755 enclave && touch -d @0 enclave && docker build --no-cache -t ping-timing . && nitro-cli build-enclave --docker-uri ping-timing:latest --output-file ping.eif
```

The first needs Go 1.27.5 and nothing else. The second needs the `Dockerfile` here beside the program, Docker and the
Nitro CLI: these were Docker 25.0.14 and Nitro CLI 1.5.4 on Amazon Linux 2023. The Nitro CLI adds AWS's kernel and
init to the image, so another release of it may give another fingerprint. The program's mode and time reach the image,
which is why both are set first.

**A test image for the GPU path** was built with the `dblvtest` tag and the root of a stand-in GPU (`cmd/mockgpu`), and
ran in the same place on the same day: a session, the hand-over of the keys and the rounds, inside the enclave, with
68 receipts in one line. Every honest test checked, and a host that answered for the GPU or ran another channel got no
valid round. It has another fingerprint and is not published.

**An image that held its chips' keys** ran in AWS Oregon on 2026-12-23, from commit 591e243, and made 25 receipts, counts
1 to 50, with the fingerprint

`PCR0 dcf788a3458043459483ca8cdcd9fba884225280a108d10cd2b0d10ac9420e48f1a66b9d164f0ded0604c419369e6671`

Its results are `bitgraph-ping/2`: they name each chip by a word as well as by its key. `host check` still reads them.
`internal/result/testdata/ping.json` is one, with its receipt beside it, and `go test` checks the two up to AWS's root
certificate. `image/config.json` is the list of chips that image held. It was built with Go 1.27.5, Docker 25.0.14 and
Nitro CLI 1.5.4.

## License

Copyright (c) 2026 Argento Computing Inc. All rights reserved. See `LICENSE`.
