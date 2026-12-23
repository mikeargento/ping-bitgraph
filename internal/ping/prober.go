package ping

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"runtime"
	"runtime/debug"
	"time"

	"pingtiming/internal/sock"
)

// Status is how one round ended.
type Status = byte

const (
	OK       Status = 'k' // the right answer came back in time
	Timeout  Status = 't' // nothing came back in time
	Bad      Status = 'b' // something came back, and it was not the answer
	NotRun   Status = '-' // the connection was lost before this round
	maxRound        = 1 << 20
)

// Config is one session's settings.
type Config struct {
	Pinned  ed25519.PublicKey // the only responder key accepted
	Rounds  int
	Timeout time.Duration // per round

	// Extra is mixed into every challenge beside the kernel's randomness. In the enclave it comes from the Nitro
	// hardware. It is drawn for this session, never released, and is not a TOT.
	Extra []byte
}

// Session is everything the prober measured. NS[i] is round i's time, whatever its status.
type Session struct {
	ID            [32]byte
	Status        []byte
	NS            []int64
	Late          int // answers that arrived after their round had timed out, and were thrown away
	Transcript    []byte
	TranscriptSig []byte
	TranscriptOK  bool   // the responder signed exactly the challenges sent and the answers expected
	Problem       string // why the session or its transcript failed, if it did
}

var ErrHandshake = errors.New("the responder did not prove it holds the pinned key")

// Probe runs one session on c.
func Probe(c *sock.Conn, cfg Config) (*Session, error) {
	if cfg.Rounds < 1 || cfg.Rounds > maxRound || cfg.Timeout <= 0 {
		return nil, errors.New("rounds or timeout out of range")
	}
	s, err := handshake(c, cfg.Pinned)
	if err != nil {
		return nil, err
	}
	res := &Session{ID: s.id, Status: bytes.Repeat([]byte{NotRun}, cfg.Rounds), NS: make([]int64, cfg.Rounds)}
	r := newRunner(c, s, cfg)

	// No garbage collection while rounds are timed, and no moving between threads.
	runtime.GC()
	defer debug.SetGCPercent(debug.SetGCPercent(-1))
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := c.SetWait(cfg.Timeout); err != nil {
		return nil, err
	}
	for i := range cfg.Rounds {
		if err := r.round(uint32(i), res); err != nil {
			res.Problem = fmt.Sprintf("connection lost in round %d: %v", i, err)
			return res, nil
		}
	}
	r.finish(cfg.Pinned, res)
	return res, nil
}

func handshake(c *sock.Conn, pinned ed25519.PublicKey) (session, error) {
	var none session
	if len(pinned) != ed25519.PublicKeySize {
		return none, errors.New("no pinned key")
	}
	const setup = 10 * time.Second
	if err := c.SetWait(setup); err != nil {
		return none, err
	}
	eph, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return none, err
	}
	var hello [helloLen]byte
	copy(hello[:4], helloMagic)
	copy(hello[4:36], eph.PublicKey().Bytes())
	rand.Read(hello[36:])
	if err := c.Write(hello[:]); err != nil {
		return none, err
	}
	var reply [helloReplyLen]byte
	if err := c.ReadFull(reply[:], setup); err != nil {
		return none, err
	}
	hs := handshakeBytes(hello[:], reply[:])
	if !bytes.Equal(reply[64:96], pinned) || !ed25519.Verify(pinned, hs, reply[96:]) {
		return none, ErrHandshake
	}
	return deriveSession(eph, reply[:32], hs)
}

// runner holds every buffer a round needs, so a round allocates nothing.
type runner struct {
	c       *sock.Conn
	id      [32]byte
	ans     *answerer
	tr      *transcript
	timeout int64

	seed      [32 + 32 + 4]byte // extra, kernel randomness, round number
	challenge [32]byte
	out       [FrameLen]byte
	in        [FrameLen]byte
	have      int // bytes of in already read
}

func newRunner(c *sock.Conn, s session, cfg Config) *runner {
	r := &runner{c: c, id: s.id, ans: newAnswerer(s), tr: newTranscript(s), timeout: int64(cfg.Timeout)}
	extra := sha256.Sum256(cfg.Extra)
	copy(r.seed[:32], extra[:])
	return r
}

// round runs one round. It returns an error only when the connection is gone.
func (r *runner) round(n uint32, res *Session) error {
	// A new challenge. It exists nowhere but in this memory until the write below.
	rand.Read(r.seed[32:64])
	r.seed[64], r.seed[65], r.seed[66], r.seed[67] = byte(n>>24), byte(n>>16), byte(n>>8), byte(n)
	r.challenge = sha256.Sum256(r.seed[:])
	putFrame(r.out[:], typeChallenge, n, r.challenge[:])

	var t1 int64
	status := Timeout
	t0 := sock.Now()
	deadline := t0 + r.timeout
	if err := r.c.Write(r.out[:]); err != nil {
		return err
	}
	for {
		err := r.c.ReadUpTo(r.in[:], &r.have, deadline)
		t1 = sock.Now()
		if err == sock.ErrTimeout {
			break
		}
		if err != nil {
			return err
		}
		r.have = 0
		// An answer to a round that already timed out is thrown away while this round's clock keeps running, so it can
		// only add time. Anything else that is not this round's answer ends the round as bad.
		if got := frameRound(r.in[:]); r.in[0] == typeAnswer && got < n && res.Status[got] == Timeout {
			res.Late++
			continue
		}
		status = Bad
		break
	}
	// The clock has stopped. Now check.
	want := r.ans.answer(n, r.challenge[:])
	if status == Bad && r.in[0] == typeAnswer && frameRound(r.in[:]) == n && subtle.ConstantTimeCompare(r.in[8:], want) == 1 {
		status = OK
	}
	r.tr.add(n, r.challenge[:], want)
	res.Status[n], res.NS[n] = status, t1-t0
	return nil
}

// finish asks the responder to sign what it saw and compares that with what was sent.
func (r *runner) finish(pinned ed25519.PublicKey, res *Session) {
	const setup = 10 * time.Second
	res.Transcript = r.tr.sum()
	r.c.SetWait(setup)
	putFrame(r.out[:], typeEnd, uint32(len(res.NS)), nil)
	if err := r.c.Write(r.out[:]); err != nil {
		res.Problem = "no signed transcript: " + err.Error()
		return
	}
	for {
		if err := r.c.ReadUpTo(r.in[:], &r.have, sock.Now()+int64(setup)); err != nil {
			res.Problem = "no signed transcript: " + err.Error()
			return
		}
		r.have = 0
		if r.in[0] == typeAnswer {
			res.Late++
			continue
		}
		break
	}
	sig := make([]byte, 64)
	if err := r.c.ReadFull(sig, setup); err != nil {
		res.Problem = "no signed transcript: " + err.Error()
		return
	}
	res.TranscriptSig = sig
	count := uint32(len(res.NS))
	switch {
	case r.in[0] != typeSigned || frameRound(r.in[:]) != count:
		res.Problem = "the responder answered a different number of challenges"
	case !bytes.Equal(r.in[8:], res.Transcript):
		res.Problem = "the responder saw different challenges from the ones sent"
	case !CheckTranscript(pinned, r.id, count, res.Transcript, sig):
		res.Problem = "the transcript is not signed by the pinned key"
	default:
		res.TranscriptOK = true
	}
}
