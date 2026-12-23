// Package result times a chip and writes down what happened as one small file. The file is what a BitGraph is made of: its
// SHA-256 is bound at the count right after the TOT that every challenge in it was made from.
package result

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"pingtiming/internal/bitgraph"
	"pingtiming/internal/ping"
	"pingtiming/internal/sock"
)

// Version names the file's format.
const Version = "bitgraph-ping/2"

// Target is one chip: the key it must prove, and where to reach it. The key is what counts. The address is only a hint,
// since whatever sits on the way is untrusted.
type Target struct {
	Key  string `json:"key"`
	Dial string `json:"dial"`
}

// Config is the list of targets. In the enclave it is part of the measured image.
type Config map[string]Target

func LoadConfig(path string) (Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var c Config
	if err := strict(b, &c); err != nil {
		return nil, err
	}
	for name, t := range c {
		if k, err := hex.DecodeString(t.Key); err != nil || len(k) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("target %s: bad key", name)
		}
		if _, err := sock.Parse(t.Dial); err != nil {
			return nil, fmt.Errorf("target %s: %w", name, err)
		}
	}
	return c, nil
}

func strict(b []byte, into any) error {
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	return d.Decode(into)
}

// Request asks for one test. It names the chip.
type Request struct {
	Target    string `json:"target"`
	Rounds    int    `json:"rounds"`
	TimeoutMS int    `json:"timeoutMs"`
	Spin      bool   `json:"spin"`
}

// Answer is what the enclave hands back: a file and its BitGraph, or why there is none.
type Answer struct {
	File    []byte            `json:"file,omitempty"`
	Receipt *bitgraph.Receipt `json:"receipt,omitempty"`
	Error   string            `json:"error,omitempty"`
}

// Result is the file: which chip, how far away it can be at most, and every round as it happened, failures included.
type Result struct {
	Version   string `json:"version"`
	Target    string `json:"target"`
	Chip      string `json:"chip"` // the chip's public key
	Rounds    int    `json:"rounds"`
	Valid     int    `json:"validRounds"`
	FastestNS int64  `json:"fastestNs"` // the quickest valid round; 0 when the test gives no distance
	FarthestM int64  `json:"farthestM"` // light's distance in half that time, rounded up
	Problem   string `json:"problem,omitempty"`

	Mode          string  `json:"mode"` // "spin" or "wait"
	TimeoutMS     int     `json:"timeoutMs"`
	ClockSource   string  `json:"clockSource"`
	SessionID     string  `json:"sessionId"`
	Status        string  `json:"status"` // one letter for each round
	NS            []int64 `json:"ns"`     // one time for each round
	Late          int     `json:"late"`
	Transcript    string  `json:"transcript"` // the hash of every challenge, all made from the TOT's random number
	TranscriptSig string  `json:"transcriptSig"`
	TranscriptOK  bool    `json:"transcriptOk"`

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

// sums is what a file says about its rounds. Unless the chip signed the very challenges it was sent, there is no distance.
func (r *Result) sums() (valid int, ns, meters int64) {
	for i := range r.Status {
		if r.Status[i] == ping.OK {
			if valid++; ns == 0 || r.NS[i] < ns {
				ns = r.NS[i]
			}
		}
	}
	if !r.TranscriptOK {
		ns = 0
	}
	return valid, ns, Farthest(ns)
}

// Test runs one test of one chip and makes one BitGraph of it. A test that fails is bound too, with the reason and no
// distance, so it cannot be dropped without leaving a gap in the counts.
func Test(l *bitgraph.Line, cfg Config, req Request) (file []byte, receipt *bitgraph.Receipt, err error) {
	// Everything a request can get wrong is refused here, before a TOT is drawn.
	target, ok := cfg[req.Target]
	if !ok {
		return nil, nil, fmt.Errorf("no target named %q", req.Target)
	}
	addr, err := sock.Parse(target.Dial)
	if err != nil {
		return nil, nil, err
	}
	pinned, err := hex.DecodeString(target.Key)
	if err != nil {
		return nil, nil, err
	}
	if req.Rounds < 1 || req.Rounds > ping.MaxRounds || req.TimeoutMS < 1 || req.TimeoutMS > 10_000 {
		return nil, nil, errors.New("rounds or timeout out of range")
	}

	return l.Make(func(tot bitgraph.Hidden) ([]byte, error) {
		r := Result{
			Version: Version, Target: req.Target, Chip: target.Key, Rounds: req.Rounds,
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
		r.Problem = r.measure(addr, pinned, tot.Nonce, req)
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
	c, err := sock.Dial(addr, req.Spin)
	if err != nil {
		return "cannot connect: " + err.Error()
	}
	defer c.Close()
	s, err := ping.Probe(c, ping.Config{Pinned: pinned, Rounds: req.Rounds, Timeout: time.Duration(req.TimeoutMS) * time.Millisecond, Secret: secret})
	if err != nil {
		return err.Error()
	}
	r.SessionID, r.Status, r.NS, r.Late = hex.EncodeToString(s.ID[:]), string(s.Status), s.NS, s.Late
	r.Transcript, r.TranscriptSig, r.TranscriptOK = hex.EncodeToString(s.Transcript), hex.EncodeToString(s.TranscriptSig), s.TranscriptOK
	return s.Problem
}

func clockSource() string {
	b, err := os.ReadFile("/sys/devices/system/clocksource/clocksource0/current_clocksource")
	if err != nil {
		return "unknown"
	}
	return strings.TrimSpace(string(b))
}
