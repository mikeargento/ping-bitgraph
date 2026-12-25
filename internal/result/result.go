// Package result times a chip and writes down what happened as one small file. The file is what a BitGraph is made of: its
// SHA-256 is bound at the count right after the TOT that every challenge in it was made from.
package result

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"time"

	"pingtiming/internal/bitgraph"
	"pingtiming/internal/ping"
	"pingtiming/internal/sock"
)

// Version names the file's format. Files of the format before it are still read: those name their chip by a word as
// well as by its key, and came from an image that held its chips' keys inside it.
const (
	Version      = "bitgraph-ping/3"
	versionNamed = "bitgraph-ping/2"
)

func strict(b []byte, into any) error {
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	return d.Decode(into)
}

// Request asks for one test of one chip. The chip is its key: whoever holds the secret half is what gets timed. The
// address is only where to knock, since whatever sits on the way is untrusted, and it is not written down.
type Request struct {
	Chip      string `json:"chip"` // the chip's Ed25519 public key, in hex
	Dial      string `json:"dial"` // tcp:IP:PORT or vsock:CID:PORT
	Rounds    int    `json:"rounds"`
	TimeoutMS int    `json:"timeoutMs"`
	Spin      bool   `json:"spin"`

	// Landmarks are timed first, each for LandmarkRounds rounds, to show where the enclave is. See landmarks.go.
	Landmarks      []LandmarkRequest `json:"landmarks,omitempty"`
	LandmarkRounds int               `json:"landmarkRounds,omitempty"`

	// GPU asks for an NVIDIA GPU to be timed, in place of a stand-in that holds a key. Chip is then empty, or names the
	// one GPU that may answer, and Dial is where the GPU's host runs the rounds.
	GPU *GPURequest `json:"gpu,omitempty"`
}

// ParseRequest reads a request and refuses one that says anything more.
func ParseRequest(b []byte) (req Request, err error) { return req, strict(b, &req) }

// Answer is what the enclave hands back: a file and its BitGraph, or why there is none.
type Answer struct {
	File    []byte            `json:"file,omitempty"`
	Receipt *bitgraph.Receipt `json:"receipt,omitempty"`
	Error   string            `json:"error,omitempty"`
}

// Result is the file: which chip, how far away it can be at most, and every round as it happened, failures included.
type Result struct {
	Version   string `json:"version"`
	Target    string `json:"target,omitempty"` // only in files of the format before this one
	Chip      string `json:"chip"`             // the chip's public key, as the request gave it; for a GPU, the SHA-256 of its first certificate
	Rounds    int    `json:"rounds"`
	Valid     int    `json:"validRounds"`
	FastestNS int64  `json:"fastestNs"` // the quickest valid round; 0 when the test gives no distance
	FarthestM int64  `json:"farthestM"` // light's distance in half that time, rounded up
	Problem   string `json:"problem,omitempty"`

	Mode          string  `json:"mode"` // "spin" or "wait"
	TimeoutMS     int     `json:"timeoutMs"`
	ClockSource   string  `json:"clockSource"`
	SessionID     string  `json:"sessionId,omitempty"`
	Status        string  `json:"status"` // one letter for each round
	NS            []int64 `json:"ns"`     // one time for each round
	Late          int     `json:"late"`
	Transcript    string  `json:"transcript,omitempty"` // the hash of every challenge, all made from the TOT's random number
	TranscriptSig string  `json:"transcriptSig,omitempty"`
	TranscriptOK  bool    `json:"transcriptOk,omitempty"`

	GPU *GPUResult `json:"gpu,omitempty"` // for an NVIDIA GPU: its certificates and the exchange it signed

	// The landmarks, timed before the chip, in the request's order. The chip's challenges were made from the TOT's
	// number and from all of this.
	Landmarks []Landmark `json:"landmarks,omitempty"`

	// The stopwatch beside AWS's attested clock: the same stretch of time, read both ways. A slow stopwatch would make
	// every distance too small. One attestation was made once the TOT was drawn, the other after the last round.
	ClockCheckNS   int64  `json:"clockCheckNs,omitempty"`
	AttestDrawnB64 []byte `json:"attestDrawnB64,omitempty"`
	AttestDoneB64  []byte `json:"attestDoneB64,omitempty"`
}

// What the two attestations are about. A receipt's own attestation carries 64 bytes, so neither can pass for one.
func drawnData(tot [32]byte) []byte { return tot[:] }
func doneData(tot [32]byte) []byte  { return append([]byte("done "), tot[:]...) }

// Farthest is how far light goes in half of ns nanoseconds, in meters, rounded up.
func Farthest(ns int64) int64 { return (ns*KMPerMS + 999) / 1000 }

// sums is what a file says about its rounds. For a stand-in, unless it signed the very challenges it was sent, there
// is no distance. A GPU's rounds each stand alone: an answer that opens to its nonce came from the GPU.
func (r *Result) sums() (valid int, ns, meters int64) {
	return legSums(r.Status, r.NS, r.GPU != nil || r.TranscriptOK)
}

// Test runs one test of one chip and makes one BitGraph of it. A test that fails is bound too, with the reason and no
// distance, so it cannot be dropped without leaving a gap in the counts.
//
// roots are the NVIDIA roots a GPU's certificates may lead to. The enclave passes the ones it was built with.
func Test(l *bitgraph.Line, roots [][32]byte, req Request) (file []byte, receipt *bitgraph.Receipt, err error) {
	if req.GPU != nil {
		return testGPU(l, roots, req)
	}
	// Everything a request can get wrong is refused here, before a TOT is drawn.
	chip, err := hex.DecodeString(req.Chip)
	if err != nil {
		return nil, nil, errors.New("the chip's key must be in hex")
	}
	if err := ping.CheckKey(chip); err != nil {
		return nil, nil, err
	}
	addr, err := sock.Parse(req.Dial)
	if err != nil {
		return nil, nil, err
	}
	if req.Rounds < 1 || req.Rounds > ping.MaxRounds || req.TimeoutMS < 1 || req.TimeoutMS > 10_000 {
		return nil, nil, errors.New("rounds or timeout out of range")
	}
	marks, err := readLandmarks(req, chip)
	if err != nil {
		return nil, nil, err
	}

	return l.Make(func(tot bitgraph.Hidden) ([]byte, error) {
		r := Result{
			Version: Version, Chip: hex.EncodeToString(chip), Rounds: req.Rounds,
			Mode: "wait", TimeoutMS: req.TimeoutMS, ClockSource: clockSource(), NS: []int64{},
		}
		if req.Spin {
			r.Mode = "spin"
		}
		var err error
		if r.AttestDrawnB64, err = tot.Attest(drawnData(tot.Hash)); err != nil {
			return nil, err
		}
		start := sock.Now()
		r.Landmarks = measureLandmarks(marks, tot.Nonce, req)
		r.Problem = r.measure(addr, chip, chipSecret(tot.Nonce, r.Landmarks), req)
		if r.AttestDoneB64, err = tot.Attest(doneData(tot.Hash)); err != nil {
			return nil, err
		}
		if r.AttestDoneB64 != nil {
			r.ClockCheckNS = sock.Now() - start
		}
		r.Valid, r.FastestNS, r.FarthestM = r.sums()
		return json.Marshal(r)
	})
}

func (r *Result) measure(addr sock.Addr, pinned []byte, secret [32]byte, req Request) (problem string) {
	s, problem := probeKey(addr, pinned, secret, req.Rounds, time.Duration(req.TimeoutMS)*time.Millisecond, req.Spin)
	if s == nil {
		return problem
	}
	r.SessionID, r.Status, r.NS, r.Late = hex.EncodeToString(s.ID[:]), string(s.Status), s.NS, s.Late
	r.Transcript, r.TranscriptSig, r.TranscriptOK = hex.EncodeToString(s.Transcript), hex.EncodeToString(s.TranscriptSig), s.TranscriptOK
	return problem
}

func clockSource() string {
	b, err := os.ReadFile("/sys/devices/system/clocksource/clocksource0/current_clocksource")
	if err != nil {
		return "unknown"
	}
	return strings.TrimSpace(string(b))
}
