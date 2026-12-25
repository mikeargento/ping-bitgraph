package result

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"pingtiming/internal/bitgraph"
	"pingtiming/internal/ping"
)

// Checked is a result file whose BitGraph holds, and which agrees with itself and with its TOT.
type Checked struct {
	*bitgraph.Checked
	Result

	Drawn     time.Time     // by AWS's attested clock: the TOT existed by then
	ClockSkew time.Duration // the stopwatch minus AWS's clock over the rounds
	ClockSpan time.Duration
}

// Check verifies a file and its receipt, needing nothing else. roots are the NVIDIA roots a GPU's certificates may
// lead to: NvidiaRoots, for any reader but a test.
func Check(file, receipt []byte, rules bitgraph.Rules, roots [][32]byte) (*Checked, error) {
	b, err := bitgraph.Check(receipt, file, rules)
	if err != nil {
		return nil, err
	}
	c := &Checked{Checked: b}
	r := &c.Result
	if err := strict(file, r); err != nil {
		return nil, err
	}
	if r.Version != Version && r.Version != versionNamed || (r.Version == Version) != (r.Target == "") {
		return nil, errors.New("not a ping result")
	}
	if len(r.NS) != len(r.Status) || (len(r.NS) != 0 && len(r.NS) != r.Rounds) || r.Rounds < 1 || r.Rounds > ping.MaxRounds {
		return nil, errors.New("rounds are missing")
	}
	if valid, ns, meters := r.sums(); r.Valid != valid || r.FastestNS != ns || r.FarthestM != meters {
		return nil, errors.New("the time given is not the fastest round's")
	}
	// The landmarks come first, and the chip's challenges were made from what they showed.
	if r.Version != Version && len(r.Landmarks) != 0 {
		return nil, errors.New("not a ping result")
	}
	if err := checkLandmarks(r.Landmarks, c.Nonce); err != nil {
		return nil, err
	}
	if seenAsLandmark(r.Landmarks, r.Chip) {
		return nil, errors.New("the chip is named as its own landmark")
	}
	secret := chipSecret(c.Nonce, r.Landmarks)
	if r.GPU != nil {
		if err := r.checkGPU(c, secret, roots); err != nil {
			return nil, err
		}
	} else if r.TranscriptOK {
		id, ok1 := hex32(r.SessionID)
		chip, ok2 := hex32(r.Chip)
		sum, _ := hex.DecodeString(r.Transcript)
		sig, _ := hex.DecodeString(r.TranscriptSig)
		if !ok1 || !ok2 || len(r.NS) == 0 {
			return nil, errors.New("the session is incomplete")
		}
		if !bytes.Equal(ping.Transcript(secret, id, uint32(r.Rounds)), sum) {
			return nil, errors.New("the challenges were not made from this TOT and these landmarks")
		}
		if !ping.CheckTranscript(chip[:], id, uint32(r.Rounds), sum, sig) {
			return nil, errors.New("the chip did not sign these challenges")
		}
	}
	if c.PCR0 == "" {
		return c, nil
	}

	drawn, err := rules.Attested(r.AttestDrawnB64, drawnData(c.TOTHash))
	if err != nil {
		return nil, fmt.Errorf("attestation of the TOT: %w", err)
	}
	done, err := rules.Attested(r.AttestDoneB64, doneData(c.TOTHash))
	if err != nil {
		return nil, fmt.Errorf("attestation after the last round: %w", err)
	}
	if drawn.PCR0 != c.PCR0 || done.PCR0 != c.PCR0 {
		return nil, errors.New("the attestations come from different images")
	}
	if done.Time.Before(drawn.Time) || c.Time.Before(done.Time) {
		return nil, errors.New("the attested times are out of order")
	}
	c.Drawn, c.ClockSpan = drawn.Time, done.Time.Sub(drawn.Time)
	c.ClockSkew = time.Duration(r.ClockCheckNS) - c.ClockSpan
	// AWS's clock is read to the millisecond, a call to it takes a few, and no real clock is off by one part in a thousand.
	if c.ClockSkew < -(10*time.Millisecond + c.ClockSpan/1000) {
		return nil, errors.New("the stopwatch ran slow against AWS's clock")
	}
	return c, nil
}

func seenAsLandmark(landmarks []Landmark, chip string) bool {
	for _, l := range landmarks {
		if l.Key == chip {
			return true
		}
	}
	return false
}

func hex32(s string) (out [32]byte, ok bool) {
	b, err := hex.DecodeString(s)
	return out, err == nil && copy(out[:], b) == 32 && len(b) == 32
}
