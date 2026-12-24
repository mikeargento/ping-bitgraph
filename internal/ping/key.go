package ping

import (
	"crypto/ed25519"
	"encoding/binary"
	"errors"
)

// CheckKey refuses a public key that anyone could answer for. Whoever asks for a test names the chip's key, so the key
// is checked before anything is drawn or counted.
//
// A handful of Ed25519 public keys need no secret: the points of small order. For one of them, the signature below
// passes for about one message in eight or more, whoever wrote it. A real key passes for none. So it is tried on many
// messages, and a key for which it ever passes is turned away.
func CheckKey(pub []byte) error {
	if len(pub) != ed25519.PublicKeySize {
		return errors.New("the chip's key must be 32 bytes")
	}
	var empty [ed25519.SignatureSize]byte
	empty[0] = 1 // the neutral point, and a zero scalar: the signature of nobody
	msg := append(label("key check"), 0, 0, 0, 0)
	for i := range uint32(keyCheckTries) {
		binary.BigEndian.PutUint32(msg[len(msg)-4:], i)
		if ed25519.Verify(pub, msg, empty[:]) {
			return errors.New("the chip's key is one that needs no secret")
		}
	}
	return nil
}

// A key of order eight slips past one try in 7 of 8, and past all of these once in about 10^30.
const keyCheckTries = 512
