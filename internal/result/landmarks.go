package result

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"pingtiming/internal/ping"
	"pingtiming/internal/sock"
)

// A landmark is a machine at a known place that holds a key. A test can time several before it times the chip: each
// shows that the enclave was at most so far from that key, and together they show where the enclave was. Whatever
// carries the messages can only add delay, which makes the area larger and never wrong.
//
// Where a key is, the enclave does not know and does not say. That is for a published list of landmarks.

// MaxLandmarks is the most one test may name.
const MaxLandmarks = 8

// LandmarkRequest names one landmark by its key, and says where to reach it.
type LandmarkRequest struct {
	Key  string `json:"key"`  // its Ed25519 public key, in hex
	Dial string `json:"dial"` // tcp:IP:PORT or vsock:CID:PORT
}

// Landmark is what a result holds about one: its key, how far away it can have been at most, and every round.
type Landmark struct {
	Key       string `json:"key"`
	Rounds    int    `json:"rounds"`
	Valid     int    `json:"validRounds"`
	FastestNS int64  `json:"fastestNs"` // the quickest valid round; 0 when this landmark gives no distance
	FarthestM int64  `json:"farthestM"`
	Problem   string `json:"problem,omitempty"`

	SessionID     string  `json:"sessionId,omitempty"`
	Status        string  `json:"status"`
	NS            []int64 `json:"ns"`
	Late          int     `json:"late"`
	Transcript    string  `json:"transcript,omitempty"`
	TranscriptSig string  `json:"transcriptSig,omitempty"`
	TranscriptOK  bool    `json:"transcriptOk,omitempty"`
}

// label starts everything a secret is made from here. It names the format, so no secret passes for another's.
func label(s string) []byte { return append([]byte(Version+" "+s), 0) }

// landmarkSecret is what landmark i's challenges are made from: the TOT's number and the landmark's place in the
// request. While the number is hidden nobody can make them. Once it is released anyone can.
func landmarkSecret(tot [32]byte, i int) [32]byte {
	m := hmac.New(sha256.New, tot[:])
	m.Write(label("landmark"))
	m.Write(binary.BigEndian.AppendUint32(nil, uint32(i)))
	return [32]byte(m.Sum(nil))
}

// chipSecret is what the chip's challenges are made from. With no landmarks it is the TOT's number. With landmarks it
// is made from that number and from everything the landmarks showed, so the chip's part of a test cannot have begun
// before the landmarks' part ended.
func chipSecret(tot [32]byte, landmarks []Landmark) [32]byte {
	if len(landmarks) == 0 {
		return tot
	}
	digest := landmarksDigest(landmarks)
	m := hmac.New(sha256.New, tot[:])
	m.Write(label("chip after landmarks"))
	m.Write(digest[:])
	return [32]byte(m.Sum(nil))
}

// landmarksDigest is a SHA-256 over what every landmark showed, in a fixed layout, so that a reader in any language
// makes the same bytes: for each landmark its key, its rounds, its session, its transcript and signature, whether the
// transcript held, and every round's status and time. Numbers are big-endian. Each text is preceded by its length.
func landmarksDigest(landmarks []Landmark) [32]byte {
	h := sha256.New()
	u32 := func(n int) { h.Write(binary.BigEndian.AppendUint32(nil, uint32(n))) }
	text := func(s string) { u32(len(s)); h.Write([]byte(s)) }
	h.Write(label("landmarks"))
	u32(len(landmarks))
	for _, l := range landmarks {
		text(l.Key)
		u32(l.Rounds)
		text(l.SessionID)
		text(l.Transcript)
		text(l.TranscriptSig)
		ok := 0
		if l.TranscriptOK {
			ok = 1
		}
		u32(ok)
		text(l.Status)
		u32(len(l.NS))
		for _, ns := range l.NS {
			h.Write(binary.BigEndian.AppendUint64(nil, uint64(ns)))
		}
		u32(l.Late)
		text(l.Problem)
	}
	return [32]byte(h.Sum(nil))
}

// legSums is what a session's rounds say: how many were valid, the fastest of them, and light's distance in half that
// time. Unless the other end signed the very challenges it was sent, there is no distance.
func legSums(status string, ns []int64, transcriptOK bool) (valid int, fastest, meters int64) {
	for i := range status {
		if status[i] == ping.OK {
			if valid++; fastest == 0 || ns[i] < fastest {
				fastest = ns[i]
			}
		}
	}
	if !transcriptOK {
		fastest = 0
	}
	return valid, fastest, Farthest(fastest)
}

// landmark is a request's landmark, read and found fit.
type landmark struct {
	key  []byte
	addr sock.Addr
}

// readLandmarks refuses what a request can get wrong about its landmarks, before a TOT is drawn. chip is the chip's
// own key, if it is named by one: a chip cannot be its own landmark.
func readLandmarks(req Request, chip []byte) ([]landmark, error) {
	if len(req.Landmarks) == 0 {
		if req.LandmarkRounds != 0 {
			return nil, errors.New("rounds for landmarks, and no landmarks")
		}
		return nil, nil
	}
	if len(req.Landmarks) > MaxLandmarks {
		return nil, fmt.Errorf("at most %d landmarks", MaxLandmarks)
	}
	if req.LandmarkRounds < 1 || req.LandmarkRounds > ping.MaxRounds {
		return nil, errors.New("landmark rounds out of range")
	}
	out := make([]landmark, len(req.Landmarks))
	seen := map[string]bool{hex.EncodeToString(chip): true}
	for i, l := range req.Landmarks {
		key, err := hex.DecodeString(l.Key)
		if err != nil {
			return nil, errors.New("a landmark's key must be in hex")
		}
		if err := ping.CheckKey(key); err != nil {
			return nil, fmt.Errorf("landmark %d: %w", i+1, err)
		}
		if seen[hex.EncodeToString(key)] {
			return nil, fmt.Errorf("landmark %d is named twice, or is the chip", i+1)
		}
		seen[hex.EncodeToString(key)] = true
		addr, err := sock.Parse(l.Dial)
		if err != nil {
			return nil, err
		}
		out[i] = landmark{key, addr}
	}
	return out, nil
}

// probeKey times one machine that holds a key: a connection, a signed handshake, the rounds, and its signature over
// the challenges it saw.
func probeKey(addr sock.Addr, key []byte, secret [32]byte, rounds int, timeout time.Duration, spin bool) (s *ping.Session, problem string) {
	c, err := sock.Dial(addr, spin)
	if err != nil {
		return nil, "cannot connect: " + err.Error()
	}
	defer c.Close()
	s, err = ping.Probe(c, ping.Config{Pinned: key, Rounds: rounds, Timeout: timeout, Secret: secret})
	if err != nil {
		return nil, err.Error()
	}
	return s, s.Problem
}

// measureLandmarks times every landmark, in the request's order. One that fails is written down with the reason and
// no distance, and the rest go on.
func measureLandmarks(marks []landmark, tot [32]byte, req Request) []Landmark {
	out := make([]Landmark, len(marks))
	for i, m := range marks {
		l := Landmark{Key: hex.EncodeToString(m.key), Rounds: req.LandmarkRounds, NS: []int64{}}
		s, problem := probeKey(m.addr, m.key, landmarkSecret(tot, i), req.LandmarkRounds, time.Duration(req.TimeoutMS)*time.Millisecond, req.Spin)
		// What a reader hashes is what the file says, so the reason is made text a file can hold as it is.
		l.Problem = strings.ToValidUTF8(problem, "?")
		if s != nil {
			l.SessionID, l.Status, l.NS, l.Late = hex.EncodeToString(s.ID[:]), string(s.Status), s.NS, s.Late
			l.Transcript, l.TranscriptSig, l.TranscriptOK = hex.EncodeToString(s.Transcript), hex.EncodeToString(s.TranscriptSig), s.TranscriptOK
		}
		l.Valid, l.FastestNS, l.FarthestM = legSums(l.Status, l.NS, l.TranscriptOK)
		out[i] = l
	}
	return out
}

// checkLandmarks is what a reader checks of each landmark, as of a stand-in chip: its rounds agree with what the file
// says of them, its challenges were made from this TOT, and the landmark signed for them.
func checkLandmarks(landmarks []Landmark, tot [32]byte) error {
	if len(landmarks) > MaxLandmarks {
		return errors.New("too many landmarks")
	}
	seen := map[string]bool{}
	for i, l := range landmarks {
		fail := func(why string) error { return fmt.Errorf("landmark %d: %s", i+1, why) }
		key, ok := hex32(l.Key)
		if !ok || seen[l.Key] || ping.CheckKey(key[:]) != nil {
			return fail("its key is not a key, or is there twice")
		}
		seen[l.Key] = true
		if len(l.NS) != len(l.Status) || (len(l.NS) != 0 && len(l.NS) != l.Rounds) || l.Rounds < 1 || l.Rounds > ping.MaxRounds {
			return fail("rounds are missing")
		}
		if valid, ns, meters := legSums(l.Status, l.NS, l.TranscriptOK); l.Valid != valid || l.FastestNS != ns || l.FarthestM != meters {
			return fail("the time given is not the fastest round's")
		}
		if !l.TranscriptOK {
			continue
		}
		id, ok := hex32(l.SessionID)
		sum, _ := hex.DecodeString(l.Transcript)
		sig, _ := hex.DecodeString(l.TranscriptSig)
		if !ok || len(l.NS) == 0 {
			return fail("the session is incomplete")
		}
		if !hmac.Equal(ping.Transcript(landmarkSecret(tot, i), id, uint32(l.Rounds)), sum) {
			return fail("the challenges were not made from this TOT")
		}
		if !ping.CheckTranscript(key[:], id, uint32(l.Rounds), sum, sig) {
			return fail("the landmark did not sign these challenges")
		}
	}
	return nil
}
