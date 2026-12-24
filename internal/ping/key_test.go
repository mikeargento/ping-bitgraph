package ping_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"testing"

	"pingtiming/internal/ping"
)

// The eight points of small order, as bytes. A signature for any of them can be written with no secret.
var needNoSecret = []string{
	"0100000000000000000000000000000000000000000000000000000000000000",
	"ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
	"0000000000000000000000000000000000000000000000000000000000000000",
	"0000000000000000000000000000000000000000000000000000000000000080",
	"26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
	"26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
	"c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
	"c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
}

func TestCheckKey(t *testing.T) {
	for _, s := range needNoSecret {
		key, _ := hex.DecodeString(s)
		if ping.CheckKey(key) == nil {
			t.Errorf("%s: accepted", s)
		}
	}
	for range 20 {
		pub, _, _ := ed25519.GenerateKey(rand.Reader)
		if err := ping.CheckKey(pub); err != nil {
			t.Fatalf("%x: %v", pub, err)
		}
	}
	if ping.CheckKey(nil) == nil || ping.CheckKey(make([]byte, 31)) == nil || ping.CheckKey(make([]byte, 33)) == nil {
		t.Error("a key of the wrong length was accepted")
	}
}

// Why such a key is refused: with one for its long-term key, a responder that holds no secret at all gets a session.
func TestNoSecretKeyWouldPass(t *testing.T) {
	key, _ := hex.DecodeString(needNoSecret[0])
	sig := make([]byte, ed25519.SignatureSize)
	sig[0] = 1
	if !ed25519.Verify(key, []byte("anything at all"), sig) {
		t.Fatal("the signature of nobody did not pass")
	}
}
