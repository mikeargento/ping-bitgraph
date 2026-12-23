package ping

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"runtime"
	"time"

	"pingtiming/internal/sock"
)

// Responder answers challenges. It is the stand-in for the chip.
type Responder struct {
	Key ed25519.PrivateKey // long-term; the prober knows the public half beforehand

	// BreakSessionKey makes every answer wrong. Tests only.
	BreakSessionKey bool
}

// Serve runs one session on c and returns how many challenges it answered.
func (r *Responder) Serve(c *sock.Conn) (uint32, error) {
	const setup = 10 * time.Second
	if err := c.SetWait(setup); err != nil {
		return 0, err
	}
	var hello [helloLen]byte
	if err := c.ReadFull(hello[:], setup); err != nil {
		return 0, err
	}
	if string(hello[:4]) != helloMagic {
		return 0, errors.New("not a ping-timing hello")
	}
	eph, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return 0, err
	}
	var reply [helloReplyLen]byte
	copy(reply[:32], eph.PublicKey().Bytes())
	rand.Read(reply[32:64])
	copy(reply[64:96], r.Key.Public().(ed25519.PublicKey))
	hs := handshakeBytes(hello[:], reply[:])
	copy(reply[96:], ed25519.Sign(r.Key, hs))
	s, err := deriveSession(eph, hello[4:36], hs)
	if err != nil {
		return 0, err
	}
	if r.BreakSessionKey {
		s.key[0] ^= 1
	}
	ans, tr := newAnswerer(s), newTranscript(s)
	if err := c.Write(reply[:]); err != nil {
		return 0, err
	}

	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	const idle = 60 * time.Second
	if err := c.SetWait(idle); err != nil {
		return 0, err
	}
	var in, out [FrameLen]byte
	var count uint32
	for {
		if err := c.ReadFull(in[:], idle); err != nil {
			return count, err
		}
		round := frameRound(in[:])
		switch in[0] {
		case typeChallenge:
			mac := ans.answer(round, in[8:])
			putFrame(out[:], typeAnswer, round, mac)
			if err := c.Write(out[:]); err != nil {
				return count, err
			}
			// Kept until the answer has gone, so the record never slows the round it records.
			tr.add(round, in[8:], mac)
			count++
		case typeEnd:
			sum := tr.sum()
			var end [endReplyLen]byte
			putFrame(end[:FrameLen], typeSigned, count, sum)
			copy(end[FrameLen:], ed25519.Sign(r.Key, transcriptSigBytes(s.id, count, sum)))
			return count, c.Write(end[:])
		default:
			return count, fmt.Errorf("unknown message %#x", in[0])
		}
	}
}
