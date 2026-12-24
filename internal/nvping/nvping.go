// Package nvping times an NVIDIA GPU: the timer's end of the rounds in which a sealed number goes out and the GPU
// sends the same number back, sealed again.
//
// The rounds and their messages are those of sentry/dblv_live.c and semaphore-gate/live_proto.h in
// github.com/Bill-Foster-Illinois/dblv-blackwell (MIT, see NOTICE). The GPU's host runs the other end. For each round
// it names the counter value (IV) its GPU channel is at. The timer seals 16 bytes for that IV with the channel's
// host-to-GPU key, which the host was never given, starts its clock and sends them. The GPU opens them and seals them
// again with the channel's other key, and the clock stops when that answer arrives. Only then is it checked.
//
// The host is untrusted, and so is everything on the way. It can delay, drop or change messages. None of that makes
// a round look faster than it was, and a round it answers without the GPU does not check.
//
// Here the 16 bytes of every round are made from a TOT's hidden random number, so no answer can be older than the TOT.
package nvping

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"runtime"
	"runtime/debug"
	"time"

	"pingtiming/internal/nvkeys"
	"pingtiming/internal/ping"
	"pingtiming/internal/sock"
)

// Version names the rounds. It is inside every nonce.
const Version = "bitgraph-ping-nvidia/1"

// A message is 112 bytes, little-endian:
//
//	0    magic "DLV1"     4   type      8   round, from 1      12  HELLO: rounds. ANSWER: flags
//	16   IV, 12 bytes     28  16 sealed bytes                  44  tag, 16 bytes
//	60   the host's port interval, unused here                 64  six of the host's own time stamps, unused here
const (
	MessageSize = 112
	magic       = 0x31564c44
	typeHello   = 1 // timer: the run's length. The host answers with the same.
	typeReady   = 2 // host: round k is queued; seal its nonce for this IV
	typeNonce   = 3 // timer: the sealed nonce. The clock starts.
	typeAnswer  = 4 // host: the GPU's answer. The clock stops.
	typeBye     = 5 // host: the run is over
	offType     = 4
	offRound    = 8
	offValue    = 12
	offIV       = 16
	offSealed   = 28
	offTag      = 44
	NonceSize   = 16
)

// MaxRounds bounds one run.
const MaxRounds = ping.MaxRounds

// Config is one run's settings.
type Config struct {
	Keys    nvkeys.Channel // the withheld channel's two keys
	Rounds  int
	Timeout time.Duration // for each round's answer, and for the host to post each round
	Gap     time.Duration // how long a queued round waits before its nonce is sent; the GPU's test must be watching by then
	Secret  [32]byte      // the TOT's random number
	Session [32]byte      // what ties the nonces to one session: SessionTag of the exchange the GPU signed
	Start   time.Duration // how long to wait for the host's runner to come up; ten seconds if zero
}

// Run is everything measured. NS[i] is round i's time, whatever its status. A round the run never reached is NotRun.
type Run struct {
	Status  []byte
	NS      []int64
	Problem string // why the run ended early, if it did
}

// Nonce is round's 16 bytes: HMAC-SHA256(the TOT's number, the session and the round), cut to 16. While the number is
// hidden none can be guessed, even from all the ones before. Once it is released anyone can make them again.
func Nonce(secret, session [32]byte, round uint32) (out [NonceSize]byte) {
	m := hmac.New(sha256.New, secret[:])
	m.Write(append([]byte(Version+" nonce"), 0))
	m.Write(session[:])
	m.Write(binary.BigEndian.AppendUint32(nil, round))
	copy(out[:], m.Sum(nil))
	return out
}

// Random is the 32 bytes the timer puts in its key exchange with the GPU, made from the TOT's hidden number. The GPU
// signs the exchange, so its signature covers them: once the number is released, anyone can see that the GPU signed
// after the TOT was drawn, for a session with whoever held it.
func Random(secret [32]byte) (out [32]byte) {
	m := hmac.New(sha256.New, secret[:])
	m.Write(append([]byte(Version+" key exchange"), 0))
	copy(out[:], m.Sum(nil))
	return out
}

// SessionTag names one session: a hash of the exchange and of the GPU's signature over it.
func SessionTag(exchange, signature []byte) [32]byte {
	h := sha256.New()
	h.Write(append([]byte(Version+" session"), 0))
	h.Write(binary.BigEndian.AppendUint32(nil, uint32(len(exchange))))
	h.Write(exchange)
	h.Write(signature)
	return [32]byte(h.Sum(nil))
}

// after says whether iv comes after last in a channel's order: the rotation count in bytes 4 to 11, then the counter
// in bytes 0 to 3. Two nonces sealed under one key and IV would give away their difference, and with it the means to
// forge, so the timer seals only for an IV after the last.
func after(iv, last []byte) bool {
	rotation, lastRotation := binary.LittleEndian.Uint64(iv[4:]), binary.LittleEndian.Uint64(last[4:])
	counter, lastCounter := binary.LittleEndian.Uint32(iv), binary.LittleEndian.Uint32(last)
	return rotation > lastRotation || (rotation == lastRotation && counter > lastCounter)
}

func newGCM(key nvkeys.Key) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// runner holds every buffer a round needs, so a round allocates nothing while its clock runs.
type runner struct {
	c       *sock.Conn
	out, in [MessageSize]byte
	have    int
}

func (r *runner) send(kind, round, value uint32) error {
	le := binary.LittleEndian
	le.PutUint32(r.out[0:], magic)
	le.PutUint32(r.out[offType:], kind)
	le.PutUint32(r.out[offRound:], round)
	le.PutUint32(r.out[offValue:], value)
	return r.c.Write(r.out[:])
}

var errBye = errors.New("the host ended the run")

// receive waits for the message of one kind and round, and returns the moment it arrived. Anything else that comes
// first is passed over, such as an answer to an earlier round.
func (r *runner) receive(kind, round uint32, deadline int64) (int64, error) {
	le := binary.LittleEndian
	for {
		err := r.c.ReadUpTo(r.in[:], &r.have, deadline)
		at := sock.Now()
		if err != nil {
			return at, err
		}
		r.have = 0
		if le.Uint32(r.in[0:]) != magic {
			continue
		}
		switch got := le.Uint32(r.in[offType:]); {
		case got == typeBye:
			return at, errBye
		case got == kind && le.Uint32(r.in[offRound:]) == round:
			return at, nil
		}
	}
}

// Probe runs the rounds on c. It returns an error only when the run could not begin.
func Probe(c *sock.Conn, cfg Config) (*Run, error) {
	if cfg.Rounds < 1 || cfg.Rounds > MaxRounds || cfg.Timeout <= 0 {
		return nil, errors.New("rounds or timeout out of range")
	}
	seal, err := newGCM(cfg.Keys.HostToGPU)
	if err != nil {
		return nil, err
	}
	open, err := newGCM(cfg.Keys.GPUToHost)
	if err != nil {
		return nil, err
	}
	setup := cfg.Start
	if setup <= 0 {
		setup = 10 * time.Second
	}
	if err := c.SetWait(500 * time.Millisecond); err != nil {
		return nil, err
	}
	r := &runner{c: c}
	// HELLO, until the host's runner answers.
	for begun := sock.Now(); ; {
		if err := r.send(typeHello, 0, uint32(cfg.Rounds)); err != nil {
			return nil, err
		}
		if _, err := r.receive(typeHello, 0, sock.Now()+int64(500*time.Millisecond)); err == nil {
			break
		} else if err != sock.ErrTimeout || sock.Now()-begun > int64(setup) {
			return nil, fmt.Errorf("no answer from the GPU's host: %w", err)
		}
	}

	res := &Run{Status: make([]byte, cfg.Rounds), NS: make([]int64, cfg.Rounds)}
	for i := range res.Status {
		res.Status[i] = ping.NotRun
	}
	// No garbage collection while rounds are timed, and no moving between threads.
	runtime.GC()
	defer debug.SetGCPercent(debug.SetGCPercent(-1))
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := c.SetWait(cfg.Timeout); err != nil {
		return nil, err
	}

	var last, iv [12]byte
	var sealed [NonceSize + 16]byte
	var plain [NonceSize]byte
	timeout := int64(cfg.Timeout)
	for i := range cfg.Rounds {
		k := uint32(i + 1)
		// The host has queued the round and names the IV its channel is at.
		if _, err := r.receive(typeReady, k, sock.Now()+timeout); err != nil {
			res.Problem = fmt.Sprintf("the host never posted round %d: %v", k, err)
			break
		}
		copy(iv[:], r.in[offIV:])
		if i > 0 && !after(iv[:], last[:]) {
			res.Problem = fmt.Sprintf("round %d: the host asked for a nonce sealed for an IV not after the last one", k)
			break
		}
		last = iv
		// A new nonce. It exists nowhere but in this memory, and sealed, until the GPU opens it.
		nonce := Nonce(cfg.Secret, cfg.Session, k)
		seal.Seal(sealed[:0], iv[:], nonce[:], nil)
		copy(r.out[offIV:], iv[:])
		copy(r.out[offSealed:], sealed[:])
		for begun := sock.Now(); sock.Now()-begun < int64(cfg.Gap); {
		}

		t0 := sock.Now()
		if err := r.send(typeNonce, k, 0); err != nil {
			res.Problem = fmt.Sprintf("round %d: cannot send the nonce: %v", k, err)
			break
		}
		t1, err := r.receive(typeAnswer, k, t0+timeout)
		// The clock has stopped. Now check.
		res.NS[i] = t1 - t0
		if err == sock.ErrTimeout {
			res.Status[i] = ping.Timeout
			res.Problem = fmt.Sprintf("round %d: no answer", k)
			break
		}
		if err != nil {
			res.Problem = fmt.Sprintf("round %d: %v", k, err)
			break
		}
		res.Status[i] = ping.Bad
		if binary.LittleEndian.Uint32(r.in[offValue:]) == 0 {
			if _, err := open.Open(plain[:0], r.in[offIV:offIV+12], r.in[offSealed:offSealed+NonceSize+16], nil); err == nil &&
				subtle.ConstantTimeCompare(plain[:], nonce[:]) == 1 {
				res.Status[i] = ping.OK
			}
		}
	}
	return res, nil
}
