// Package ping is the protocol: a signed handshake, then timed rounds, one at a time, then a signature over everything
// the responder saw.
//
// The prober (the enclave) measures. The responder stands in for the chip. Whatever carries the bytes between them is
// untrusted: it can delay, drop or change them, and none of that can make a round look faster than it was.
package ping

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"hash"
)

// Version names the protocol. It is inside every signature and every derived key.
const Version = "bitgraph-ping-timing/2"

// Every message has a fixed length, so nothing is parsed while the clock runs.
const (
	helloLen      = 4 + 32 + 32       // magic, prober's X25519 key, prober's nonce
	helloReplyLen = 32 + 32 + 32 + 64 // responder's X25519 key, nonce, long-term key, signature
	FrameLen      = 1 + 3 + 4 + 32    // type, zeros, round number, challenge or answer
	endReplyLen   = FrameLen + 64     // an 'S' frame carrying the transcript hash, then the signature
	macInputLen   = 32 + 4 + 32       // session id, round number, challenge
	helloMagic    = "BGP1"
	typeChallenge = 'C'
	typeAnswer    = 'A'
	typeEnd       = 'E'
	typeSigned    = 'S'
)

// Exported for a relay that has to find the frames, as the hostile one in the tests does.
const (
	HelloLen      = helloLen
	HelloReplyLen = helloReplyLen
	EndReplyLen   = endReplyLen
)

func label(s string) []byte { return append([]byte(Version+" "+s), 0) }

// handshakeBytes is what the responder signs: both fresh keys, both nonces and its own long-term key.
func handshakeBytes(hello, reply []byte) []byte {
	b := label("handshake")
	b = append(b, hello[4:]...)
	return append(b, reply[:96]...)
}

// session holds what both ends derive from one handshake.
type session struct {
	id  [32]byte
	key [32]byte
}

func deriveSession(priv *ecdh.PrivateKey, peer []byte, transcript []byte) (session, error) {
	var s session
	pub, err := ecdh.X25519().NewPublicKey(peer)
	if err != nil {
		return s, err
	}
	shared, err := priv.ECDH(pub)
	if err != nil {
		return s, err
	}
	salt := sha256.Sum256(transcript)
	k, err := hkdf.Key(sha256.New, shared, salt[:], string(label("session key")), 32)
	if err != nil {
		return s, err
	}
	copy(s.key[:], k)
	s.id = sha256.Sum256(append(label("session id"), transcript...))
	return s, nil
}

// answerer computes HMAC-SHA256(session key, session id || round number || challenge) without allocating.
type answerer struct {
	mac hash.Hash
	in  [macInputLen]byte
	out [32]byte
}

func newAnswerer(s session) *answerer {
	a := &answerer{mac: hmac.New(sha256.New, s.key[:])}
	copy(a.in[:32], s.id[:])
	// The first answer sets up the hash's saved state. Doing that here keeps it out of round 0.
	a.answer(0, make([]byte, 32))
	a.answer(0, make([]byte, 32))
	return a
}

func (a *answerer) answer(round uint32, challenge []byte) []byte {
	binary.BigEndian.PutUint32(a.in[32:36], round)
	copy(a.in[36:], challenge)
	a.mac.Reset()
	a.mac.Write(a.in[:])
	return a.mac.Sum(a.out[:0])
}

// challenger makes a session's challenges from the TOT's hidden random number, without allocating. While the number is
// hidden no challenge can be guessed, even from all the ones before it. Once it is released anyone can make them again.
type challenger struct {
	mac hash.Hash
	in  []byte // label, session id, round number
	out [32]byte
}

func newChallenger(secret, id [32]byte) *challenger {
	c := &challenger{mac: hmac.New(sha256.New, secret[:]), in: append(label("challenge"), id[:]...)}
	c.in = append(c.in, 0, 0, 0, 0)
	c.next(0)
	c.next(0)
	return c
}

func (c *challenger) next(round uint32) []byte {
	binary.BigEndian.PutUint32(c.in[len(c.in)-4:], round)
	c.mac.Reset()
	c.mac.Write(c.in)
	return c.mac.Sum(c.out[:0])
}

// Transcript makes a session's challenges again from the released random number and hashes them as both ends did.
func Transcript(secret, sessionID [32]byte, count uint32) []byte {
	c, t := newChallenger(secret, sessionID), newTranscript(session{id: sessionID})
	for n := range count {
		t.add(n, c.next(n))
	}
	return t.sum()
}

// transcript is a running hash of every challenge. Each end keeps its own.
type transcript struct {
	h   hash.Hash
	buf [4 + 32]byte
}

func newTranscript(s session) *transcript {
	t := &transcript{h: sha256.New()}
	t.h.Write(label("transcript"))
	t.h.Write(s.id[:])
	return t
}

func (t *transcript) add(round uint32, challenge []byte) {
	binary.BigEndian.PutUint32(t.buf[:4], round)
	copy(t.buf[4:], challenge)
	t.h.Write(t.buf[:])
}

func (t *transcript) sum() []byte { return t.h.Sum(nil) }

func transcriptSigBytes(id [32]byte, count uint32, sum []byte) []byte {
	b := append(label("transcript signature"), id[:]...)
	b = binary.BigEndian.AppendUint32(b, count)
	return append(b, sum...)
}

func putFrame(f []byte, typ byte, round uint32, body []byte) {
	f[0], f[1], f[2], f[3] = typ, 0, 0, 0
	binary.BigEndian.PutUint32(f[4:8], round)
	copy(f[8:FrameLen], body)
}

func frameRound(f []byte) uint32 { return binary.BigEndian.Uint32(f[4:8]) }

// CheckTranscript verifies the responder's signature over its transcript.
func CheckTranscript(pinned ed25519.PublicKey, sessionID [32]byte, count uint32, sum, sig []byte) bool {
	return len(pinned) == ed25519.PublicKeySize && ed25519.Verify(pinned, transcriptSigBytes(sessionID, count, sum), sig)
}
