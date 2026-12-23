// Package result runs one session, writes down every round, and signs it.
package result

import (
	"bytes"
	"crypto/ed25519"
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

// Target is one responder: the key it must prove, and where to reach it. The key is what counts. The address is only a
// hint, since whatever sits on the way is untrusted.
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

// Request asks for one session.
type Request struct {
	Target    string `json:"target"`
	Rounds    int    `json:"rounds"`
	TimeoutMS int    `json:"timeoutMs"`
	Spin      bool   `json:"spin"`
}

// Result is what gets signed. Status has one letter per round and NS one time per round, failures included.
type Result struct {
	Version       string  `json:"version"`
	Where         string  `json:"where"` // "enclave" or "parent"
	Target        string  `json:"target"`
	Mode          string  `json:"mode"` // "spin" or "wait"
	Rounds        int     `json:"rounds"`
	TimeoutMS     int     `json:"timeoutMs"`
	ResponderKey  string  `json:"responderKey"`
	ProberKey     string  `json:"proberKey"`
	ClockSource   string  `json:"clockSource"`
	SessionID     string  `json:"sessionId"`
	Status        string  `json:"status"`
	NS            []int64 `json:"ns"`
	Late          int     `json:"late"`
	Transcript    string  `json:"transcript"`
	TranscriptSig string  `json:"transcriptSig"`
	TranscriptOK  bool    `json:"transcriptOk"`
	Problem       string  `json:"problem,omitempty"`

	// The stopwatch beside AWS's attested clock: the same stretch of time, read both ways. A slow stopwatch would make
	// every distance too small.
	ClockCheckNS int64  `json:"clockCheckNs,omitempty"`
	AttestStart  string `json:"attestStartSha256,omitempty"`
	AttestEnd    string `json:"attestEndSha256,omitempty"`
}

// Envelope carries the exact signed bytes.
type Envelope struct {
	Body         []byte `json:"body"`
	Sig          []byte `json:"sig"`
	AttestStart  []byte `json:"attestStart,omitempty"`
	AttestEnd    []byte `json:"attestEnd,omitempty"`
	AttestResult []byte `json:"attestResult,omitempty"` // user_data is the SHA-256 of Body, public_key the prober's key
	Note         string `json:"note,omitempty"`         // added outside, unsigned: which test this was
}

// Prober signs results. Attested is true inside an enclave.
type Prober struct {
	Key      ed25519.PrivateKey
	Attested bool
}

func (p *Prober) where() string {
	if p.Attested {
		return "enclave"
	}
	return "parent"
}

func clockSource() string {
	b, err := os.ReadFile("/sys/devices/system/clocksource/clocksource0/current_clocksource")
	if err != nil {
		return "unknown"
	}
	return strings.TrimSpace(string(b))
}

func hexSum(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

// Run does one session and returns it signed. A session that fails is signed too, with the reason in it.
func (p *Prober) Run(cfg Config, req Request) (*Envelope, error) {
	t, ok := cfg[req.Target]
	if !ok {
		return nil, fmt.Errorf("no target named %q", req.Target)
	}
	addr, err := sock.Parse(t.Dial)
	if err != nil {
		return nil, err
	}
	pinned, err := hex.DecodeString(t.Key)
	if err != nil {
		return nil, err
	}
	pub := p.Key.Public().(ed25519.PublicKey)
	r := Result{
		Version: ping.Version, Where: p.where(), Target: req.Target, Mode: "wait", Rounds: req.Rounds, TimeoutMS: req.TimeoutMS,
		ResponderKey: t.Key, ProberKey: hex.EncodeToString(pub), ClockSource: clockSource(),
	}
	if req.Spin {
		r.Mode = "spin"
	}
	env := &Envelope{}
	pc := ping.Config{Pinned: pinned, Rounds: req.Rounds, Timeout: time.Duration(req.TimeoutMS) * time.Millisecond}
	var clock0 int64
	if p.Attested {
		if pc.Extra, err = nsm.Random(); err != nil {
			return nil, err
		}
		if env.AttestStart, err = nsm.Attest([]byte("start"), pub); err != nil {
			return nil, err
		}
		clock0 = sock.Now()
	}

	c, err := sock.Dial(addr, req.Spin)
	if err != nil {
		r.Problem = "cannot connect: " + err.Error()
	} else {
		s, err := ping.Probe(c, pc)
		c.Close()
		if err != nil {
			r.Problem = err.Error()
		} else {
			r.SessionID, r.Status, r.NS, r.Late = hex.EncodeToString(s.ID[:]), string(s.Status), s.NS, s.Late
			r.Transcript, r.TranscriptSig = hex.EncodeToString(s.Transcript), hex.EncodeToString(s.TranscriptSig)
			r.TranscriptOK, r.Problem = s.TranscriptOK, s.Problem
		}
	}

	if p.Attested {
		if env.AttestEnd, err = nsm.Attest([]byte("end"), pub); err != nil {
			return nil, err
		}
		r.ClockCheckNS = sock.Now() - clock0
		r.AttestStart, r.AttestEnd = hexSum(env.AttestStart), hexSum(env.AttestEnd)
	}
	if env.Body, err = json.Marshal(r); err != nil {
		return nil, err
	}
	env.Sig = ed25519.Sign(p.Key, signedBytes(env.Body))
	if p.Attested {
		sum := sha256.Sum256(env.Body)
		if env.AttestResult, err = nsm.Attest(sum[:], pub); err != nil {
			return nil, err
		}
	}
	return env, nil
}

func signedBytes(body []byte) []byte {
	sum := sha256.Sum256(body)
	return append([]byte(ping.Version+" result\x00"), sum[:]...)
}

// Checked is a result whose signatures hold.
type Checked struct {
	Result
	Note      string
	PCR0      string        // empty when it was not made in an enclave
	ClockSkew time.Duration // the stopwatch minus AWS's clock over the session
	ClockSpan time.Duration
}

// Check verifies everything in an envelope that can be verified afterwards.
func Check(env *Envelope) (*Checked, error) {
	c := &Checked{Note: env.Note}
	if err := json.Unmarshal(env.Body, &c.Result); err != nil {
		return nil, err
	}
	if c.Version != ping.Version {
		return nil, fmt.Errorf("unknown version %q", c.Version)
	}
	pub, err := hex.DecodeString(c.ProberKey)
	if err != nil || len(pub) != ed25519.PublicKeySize || !ed25519.Verify(pub, signedBytes(env.Body), env.Sig) {
		return nil, errors.New("the result's signature is wrong")
	}
	if len(c.NS) != len(c.Status) || (len(c.NS) != 0 && len(c.NS) != c.Rounds) {
		return nil, errors.New("rounds are missing")
	}
	if c.TranscriptOK {
		var id [32]byte
		idb, _ := hex.DecodeString(c.SessionID)
		copy(id[:], idb)
		key, _ := hex.DecodeString(c.ResponderKey)
		sum, _ := hex.DecodeString(c.Transcript)
		sig, _ := hex.DecodeString(c.TranscriptSig)
		if !ping.CheckTranscript(key, id, uint32(c.Rounds), sum, sig) {
			return nil, errors.New("the responder's signature is wrong")
		}
	}
	if c.Where != "enclave" {
		return c, nil
	}
	sum := sha256.Sum256(env.Body)
	end, err := attested(env.AttestResult, sum[:], pub)
	if err != nil {
		return nil, fmt.Errorf("attestation of the result: %w", err)
	}
	c.PCR0 = end.PCR0
	a, err := attested(env.AttestStart, []byte("start"), pub)
	if err != nil {
		return nil, fmt.Errorf("first clock reading: %w", err)
	}
	b, err := attested(env.AttestEnd, []byte("end"), pub)
	if err != nil {
		return nil, fmt.Errorf("second clock reading: %w", err)
	}
	if hexSum(env.AttestStart) != c.AttestStart || hexSum(env.AttestEnd) != c.AttestEnd || a.PCR0 != end.PCR0 || b.PCR0 != end.PCR0 {
		return nil, errors.New("the clock readings belong to another result")
	}
	c.ClockSpan = b.Time.Sub(a.Time)
	c.ClockSkew = time.Duration(c.ClockCheckNS) - c.ClockSpan
	return c, nil
}

func attested(doc, userData, pub []byte) (*nsm.Document, error) {
	d, err := nsm.Verify(doc)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(d.UserData, userData) || !bytes.Equal(d.PublicKey, pub) {
		return nil, errors.New("it attests something else")
	}
	return d, nil
}
