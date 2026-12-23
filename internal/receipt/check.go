package receipt

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"pingtiming/internal/nsm"
	"pingtiming/internal/ping"
)

// Checked is a receipt that holds.
type Checked struct {
	TOT    TOT
	Bind   Bind
	Rounds Rounds
	Hash   string // the bind's SHA-256, which the next TOT names
	Note   string
	PCR0   string    // the enclave image; empty when it was not made in one
	Drawn  time.Time // by AWS's attested clock: the TOT existed by then
	Bound  time.Time // by AWS's attested clock: the bind existed by then

	ClockSkew time.Duration // the stopwatch minus AWS's clock over the session
	ClockSpan time.Duration
}

// record reads one signed record and checks both its signatures. Spacing added since is taken back out first.
func (r *Receipt) record(raw json.RawMessage, sigs Signatures, name string, into any) ([]byte, error) {
	var b bytes.Buffer
	if err := json.Compact(&b, raw); err != nil {
		return nil, err
	}
	m := signedBytes(b.Bytes())
	if len(r.Ed25519Key) != ed25519.PublicKeySize || !ed25519.Verify(r.Ed25519Key, m, sigs.Ed25519) {
		return nil, fmt.Errorf("the %s's Ed25519 signature is wrong", name)
	}
	ml, err := mldsa.NewPublicKey(mldsa.MLDSA87(), r.MLDSA87Key)
	if err != nil || mldsa.Verify(ml, m, sigs.MLDSA87, &mldsa.Options{}) != nil {
		return nil, fmt.Errorf("the %s's ML-DSA-87 signature is wrong", name)
	}
	return b.Bytes(), json.Unmarshal(b.Bytes(), into)
}

// Check verifies a receipt on its own, needing nothing but the receipt. It does not decide which enclave image to trust:
// compare PCR0 for that.
func Check(r *Receipt) (*Checked, error) {
	c := &Checked{Note: r.Note}
	tot, err := r.record(r.TOT, r.TOTSigs, "TOT", &c.TOT)
	if err != nil {
		return nil, err
	}
	bind, err := r.record(r.Bind, r.BindSigs, "bind", &c.Bind)
	if err != nil {
		return nil, err
	}
	t, b := &c.TOT, &c.Bind
	epoch := epochOf(r.Ed25519Key, r.MLDSA87Key)
	switch {
	case t.Version != Version || b.Version != Version || t.Record != "tot" || b.Record != "bind":
		return nil, errors.New("not a TOT and its bind")
	case t.Epoch != epoch || b.Epoch != epoch:
		return nil, errors.New("the records belong to another epoch")
	case b.TOT != hexSum(tot):
		return nil, errors.New("the bind names another TOT")
	case t.Count == 0 || b.Count != t.Count+1:
		return nil, errors.New("the two counts are not next to each other")
	}

	var rounds bytes.Buffer
	if err := json.Compact(&rounds, r.Rounds); err != nil {
		return nil, err
	}
	if hexSum(rounds.Bytes()) != b.Rounds {
		return nil, errors.New("the rounds are not the ones that were bound")
	}
	if err := json.Unmarshal(rounds.Bytes(), &c.Rounds); err != nil {
		return nil, err
	}
	m := &c.Rounds
	if len(m.NS) != len(m.Status) || (len(m.NS) != 0 && len(m.NS) != b.Asked) || b.Asked < 1 || b.Asked > ping.MaxRounds {
		return nil, errors.New("rounds are missing")
	}
	if valid, ns, meters := distance(m); b.Valid != valid || b.FastestNS != ns || b.FarthestM != meters {
		return nil, errors.New("the bound time is not the fastest round's")
	}
	if m.TranscriptOK {
		random, ok1 := hex32(t.Random)
		id, ok2 := hex32(m.SessionID)
		chip, ok3 := hex32(b.Chip)
		sum, _ := hex.DecodeString(m.Transcript)
		sig, _ := hex.DecodeString(m.TranscriptSig)
		if !ok1 || !ok2 || !ok3 || len(m.NS) == 0 {
			return nil, errors.New("the session is incomplete")
		}
		if !bytes.Equal(ping.Transcript(random, id, uint32(b.Asked)), sum) {
			return nil, errors.New("the challenges were not made from this TOT")
		}
		if !ping.CheckTranscript(chip[:], id, uint32(b.Asked), sum, sig) {
			return nil, errors.New("the chip did not sign these challenges")
		}
	}

	c.Hash = hexSum(bind)
	if b.Where != "enclave" {
		return c, nil
	}
	drawn, err := r.attested(r.AttestDrawn, drawnData(tot))
	if err != nil {
		return nil, fmt.Errorf("attestation of the TOT: %w", err)
	}
	done, err := r.attested(r.AttestDone, doneData(tot))
	if err != nil {
		return nil, fmt.Errorf("attestation after the last round: %w", err)
	}
	end, err := r.attested(r.Attestation, bindData(bind, r.MLDSA87Key))
	if err != nil {
		return nil, fmt.Errorf("attestation of the bind: %w", err)
	}
	if hexSum(r.AttestDrawn) != m.AttestDrawn || hexSum(r.AttestDone) != m.AttestDone || drawn.PCR0 != end.PCR0 || done.PCR0 != end.PCR0 {
		return nil, errors.New("the attestations do not belong together")
	}
	if done.Time.Before(drawn.Time) || end.Time.Before(done.Time) {
		return nil, errors.New("the attested times are out of order")
	}
	c.PCR0, c.Drawn, c.Bound = end.PCR0, drawn.Time, end.Time
	c.ClockSpan = done.Time.Sub(drawn.Time)
	c.ClockSkew = time.Duration(m.ClockCheckNS) - c.ClockSpan
	// AWS's clock is read to the millisecond, a call to it takes a few, and no real clock is off by one part in a thousand.
	if c.ClockSkew < -(10*time.Millisecond + c.ClockSpan/1000) {
		return nil, errors.New("the stopwatch ran slow against AWS's clock")
	}
	return c, nil
}

func (r *Receipt) attested(doc, userData []byte) (*nsm.Document, error) {
	d, err := nsm.Verify(doc)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(d.UserData, userData) || !bytes.Equal(d.PublicKey, r.Ed25519Key) {
		return nil, errors.New("it attests something else")
	}
	return d, nil
}

func hex32(s string) (out [32]byte, ok bool) {
	b, err := hex.DecodeString(s)
	return out, err == nil && copy(out[:], b) == 32 && len(b) == 32
}

// Follows says whether next is the receipt right after c on the same line.
func (c *Checked) Follows(next *Checked) bool {
	return next.TOT.Epoch == c.TOT.Epoch && next.TOT.Prev == c.Hash && next.TOT.Count == c.Bind.Count+1
}
