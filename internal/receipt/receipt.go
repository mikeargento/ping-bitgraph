// Package receipt keeps one line of counts and makes one receipt for each test of a chip.
//
// A test takes two counts. At the first, a TOT is drawn: a random number with no input from the request, signed, and kept
// hidden. Every challenge the chip is sent is made from it. When the last round is over, the chip and its fastest round
// are bound at the next count. Only then does anything leave: the TOT, the bind and every round, as one receipt.
package receipt

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"pingtiming/internal/nsm"
	"pingtiming/internal/ping"
	"pingtiming/internal/sock"
)

// Version names the receipt. It is inside every signed record.
const Version = "bitgraph-ping/1"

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
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(&c); err != nil {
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

// Request asks for one test. It names the chip.
type Request struct {
	Target    string `json:"target"`
	Rounds    int    `json:"rounds"`
	TimeoutMS int    `json:"timeoutMs"`
	Spin      bool   `json:"spin"`
}

// TOT is the record at the first count. Nothing in it comes from the request.
type TOT struct {
	Version string `json:"version"`
	Record  string `json:"record"` // "tot"
	Epoch   string `json:"epoch"`  // SHA-256 of the line's two public keys
	Count   uint64 `json:"count"`
	Prev    string `json:"prev"` // SHA-256 of the bind before this one, empty for the first
	Random  string `json:"random"`
}

// Bind is the record at the next count: which chip, and how far away it can be at most.
type Bind struct {
	Version   string `json:"version"`
	Record    string `json:"record"` // "bind"
	Epoch     string `json:"epoch"`
	Count     uint64 `json:"count"`
	TOT       string `json:"totSha256"`
	Where     string `json:"where"` // "enclave", or "parent" for the comparison run outside one
	Target    string `json:"target"`
	Chip      string `json:"chip"` // the chip's public key
	Asked     int    `json:"rounds"`
	Valid     int    `json:"validRounds"`
	FastestNS int64  `json:"fastestNs"` // the quickest valid round; 0 when the test gives no distance
	FarthestM int64  `json:"farthestM"` // light's distance in half that time, rounded up
	Problem   string `json:"problem,omitempty"`
	Rounds    string `json:"roundsSha256"`
}

// Rounds is every round as it happened, failures included: one letter in Status and one time in NS for each.
type Rounds struct {
	Mode          string  `json:"mode"` // "spin" or "wait"
	TimeoutMS     int     `json:"timeoutMs"`
	ClockSource   string  `json:"clockSource"`
	SessionID     string  `json:"sessionId"`
	Status        string  `json:"status"`
	NS            []int64 `json:"ns"`
	Late          int     `json:"late"`
	Transcript    string  `json:"transcript"` // the hash of every challenge, made from the TOT's random number
	TranscriptSig string  `json:"transcriptSig"`
	TranscriptOK  bool    `json:"transcriptOk"`

	// The stopwatch beside AWS's attested clock: the same stretch of time, read both ways. A slow stopwatch would make
	// every distance too small.
	ClockCheckNS int64  `json:"clockCheckNs,omitempty"`
	AttestDrawn  string `json:"attestDrawnSha256,omitempty"`
	AttestDone   string `json:"attestDoneSha256,omitempty"`
}

// Signatures are two over the same bytes.
type Signatures struct {
	Ed25519 []byte `json:"ed25519"`
	MLDSA87 []byte `json:"mlDsa87"`
}

// Receipt is everything one test releases. The records are signed as compact JSON, in the order of fields they came in.
type Receipt struct {
	TOT         json.RawMessage `json:"tot"`
	TOTSigs     Signatures      `json:"totSignatures"`
	Bind        json.RawMessage `json:"bind"`
	BindSigs    Signatures      `json:"bindSignatures"`
	Rounds      json.RawMessage `json:"rounds"`
	Ed25519Key  []byte          `json:"ed25519Key"`
	MLDSA87Key  []byte          `json:"mlDsa87Key"`
	AttestDrawn []byte          `json:"attestDrawn,omitempty"` // made once the TOT was drawn; user_data is its SHA-256
	AttestDone  []byte          `json:"attestDone,omitempty"`  // made after the last round
	Attestation []byte          `json:"attestation,omitempty"` // user_data is the bind's SHA-256, then the ML-DSA-87 key's
	Note        string          `json:"note,omitempty"`        // added outside, unsigned: which test this was
}

// Line is one run of the program: two keys made at the start, and counts from 1. Both end with it.
type Line struct {
	attested bool
	ed       ed25519.PrivateKey
	ml       *mldsa.PrivateKey
	mlKey    []byte
	epoch    string
	count    uint64 // the last count taken
	prev     string
}

// NewLine makes a line's keys. Attested is true inside an enclave.
func NewLine(attested bool) (*Line, error) {
	l := &Line{attested: attested}
	edSeed, err := l.draw("ed25519 key")
	if err != nil {
		return nil, err
	}
	mlSeed, err := l.draw("ml-dsa-87 key")
	if err != nil {
		return nil, err
	}
	l.ed = ed25519.NewKeyFromSeed(edSeed[:])
	if l.ml, err = mldsa.NewPrivateKey(mldsa.MLDSA87(), mlSeed[:]); err != nil {
		return nil, err
	}
	l.mlKey = l.ml.PublicKey().Bytes()
	l.epoch = epochOf(l.edKey(), l.mlKey)
	return l, nil
}

func (l *Line) edKey() []byte { return l.ed.Public().(ed25519.PublicKey) }

func epochOf(ed, ml []byte) string {
	return hexSum(append(append([]byte(Version+" epoch\x00"), ed...), ml...))
}

// draw makes 32 random bytes from the kernel and, in an enclave, the Nitro hardware together.
func (l *Line) draw(what string) ([32]byte, error) {
	b := append([]byte(Version+" "+what), 0)
	var kernel [32]byte
	rand.Read(kernel[:])
	b = append(b, kernel[:]...)
	if l.attested {
		hw, err := nsm.Random()
		if err != nil {
			return [32]byte{}, err
		}
		b = append(b, hw...)
	}
	return sha256.Sum256(b), nil
}

func signedBytes(record []byte) []byte { return append([]byte(Version+"\x00"), record...) }

func (l *Line) sign(record []byte) (Signatures, error) {
	m := signedBytes(record)
	ml, err := l.ml.Sign(rand.Reader, m, &mldsa.Options{})
	return Signatures{ed25519.Sign(l.ed, m), ml}, err
}

func hexSum(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

func clockSource() string {
	b, err := os.ReadFile("/sys/devices/system/clocksource/clocksource0/current_clocksource")
	if err != nil {
		return "unknown"
	}
	return strings.TrimSpace(string(b))
}

// Farthest is how far light goes in half of ns nanoseconds, in meters, rounded up.
func Farthest(ns int64) int64 { return (ns*KMPerMS + 999) / 1000 }

func fastest(r *Rounds) (valid int, ns int64) {
	for i := range r.Status {
		if r.Status[i] == ping.OK {
			if valid++; ns == 0 || r.NS[i] < ns {
				ns = r.NS[i]
			}
		}
	}
	return valid, ns
}

func drawnData(tot []byte) []byte { s := sha256.Sum256(tot); return s[:] }
func doneData(tot []byte) []byte  { return append([]byte("done "), drawnData(tot)...) }
func bindData(bind, mlKey []byte) []byte {
	b, k := sha256.Sum256(bind), sha256.Sum256(mlKey)
	return append(b[:], k[:]...)
}

// Test runs one test of one chip. A test that fails after its TOT is drawn is bound too, with the reason and no distance,
// so every count is accounted for. One test runs at a time: nothing else can take a count while a TOT is hidden.
func (l *Line) Test(cfg Config, req Request) (*Receipt, error) {
	target, ok := cfg[req.Target]
	if !ok {
		return nil, fmt.Errorf("no target named %q", req.Target)
	}
	addr, err := sock.Parse(target.Dial)
	if err != nil {
		return nil, err
	}
	pinned, err := hex.DecodeString(target.Key)
	if err != nil {
		return nil, err
	}
	if req.Rounds < 1 || req.Rounds > ping.MaxRounds || req.TimeoutMS < 1 || req.TimeoutMS > 10_000 {
		return nil, errors.New("rounds or timeout out of range")
	}

	// Count N: the TOT. Only its hash is given to the attestation, and even that stays here until the end.
	random, err := l.draw("tot")
	if err != nil {
		return nil, err
	}
	l.count++
	out := &Receipt{Ed25519Key: l.edKey(), MLDSA87Key: l.mlKey}
	if out.TOT, err = json.Marshal(TOT{Version, "tot", l.epoch, l.count, l.prev, hex.EncodeToString(random[:])}); err != nil {
		return nil, err
	}
	if out.TOTSigs, err = l.sign(out.TOT); err != nil {
		return nil, err
	}
	var clock0 int64
	if l.attested {
		if out.AttestDrawn, err = nsm.Attest(drawnData(out.TOT), l.edKey()); err != nil {
			return nil, err
		}
		clock0 = sock.Now()
	}

	// The stopwatch.
	r := Rounds{Mode: "wait", TimeoutMS: req.TimeoutMS, ClockSource: clockSource()}
	if req.Spin {
		r.Mode = "spin"
	}
	problem := l.measure(addr, pinned, random, req, &r)
	if l.attested {
		if out.AttestDone, err = nsm.Attest(doneData(out.TOT), l.edKey()); err != nil {
			return nil, err
		}
		r.ClockCheckNS = sock.Now() - clock0
		r.AttestDrawn, r.AttestDone = hexSum(out.AttestDrawn), hexSum(out.AttestDone)
	}
	if out.Rounds, err = json.Marshal(r); err != nil {
		return nil, err
	}

	// Count N+1: the chip and its time.
	l.count++
	b := Bind{
		Version: Version, Record: "bind", Epoch: l.epoch, Count: l.count, TOT: hexSum(out.TOT), Where: "parent",
		Target: req.Target, Chip: target.Key, Asked: req.Rounds, Problem: problem, Rounds: hexSum(out.Rounds),
	}
	if l.attested {
		b.Where = "enclave"
	}
	b.Valid, b.FastestNS, b.FarthestM = distance(&r)
	if out.Bind, err = json.Marshal(b); err != nil {
		return nil, err
	}
	if out.BindSigs, err = l.sign(out.Bind); err != nil {
		return nil, err
	}
	l.prev = hexSum(out.Bind)
	if l.attested {
		if out.Attestation, err = nsm.Attest(bindData(out.Bind, l.mlKey), l.edKey()); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// distance is what a bind says about its rounds. Unless the chip signed the very challenges it was sent, there is none.
func distance(r *Rounds) (valid int, ns, meters int64) {
	valid, ns = fastest(r)
	if !r.TranscriptOK {
		ns = 0
	}
	return valid, ns, Farthest(ns)
}

func (l *Line) measure(addr sock.Addr, pinned []byte, secret [32]byte, req Request, r *Rounds) (problem string) {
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
