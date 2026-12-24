package nvkeys

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"testing"
)

// expandByHand is HKDF-Expand's first block written out, HMAC(key, label || 0x01), with no HKDF library.
func expandByHand(key Key, label string) (out Key) {
	m := hmac.New(sha256.New, key[:])
	m.Write([]byte(label))
	m.Write([]byte{1})
	copy(out[:], m.Sum(nil))
	return out
}

func master(t *testing.T) Key {
	t.Helper()
	b, _ := hex.DecodeString("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
	return Key(b)
}

// Every key is one HMAC over the driver's own label, with no closing zero.
func TestSchedule(t *testing.T) {
	m := master(t)
	if Labelled(m, "cpu_gsp_locked_rpc") != expandByHand(m, "cpu_gsp_locked_rpc") {
		t.Fatal("a labelled key")
	}
	seed, chain := expandByHand(m, "ce_channel"), NewChain(m)
	seen := map[Key]bool{}
	for n := range 64 {
		got := chain.Next()
		if got.HostToGPU != expandByHand(seed, "update_key1") || got.GPUToHost != expandByHand(seed, "update_key2") {
			t.Fatalf("channel %d", n)
		}
		if seen[got.HostToGPU] || seen[got.GPUToHost] || got.HostToGPU == got.GPUToHost {
			t.Fatalf("channel %d repeats a key", n)
		}
		seen[got.HostToGPU], seen[got.GPUToHost] = true, true
		seed = expandByHand(seed, "update_keyseeed")
	}
	if _, err := ExportMasterKey(make([]byte, 31)); err == nil {
		t.Fatal("a short secret was taken")
	}
	long := append(m[:], 9, 9, 9)
	if k, err := ExportMasterKey(long); err != nil || k != m {
		t.Fatal("the first 32 bytes of the secret")
	}
}

// A package holds what the host needs, at the places the driver reads, and not the one key.
func TestPackage(t *testing.T) {
	m := master(t)
	for _, w := range []uint32{0, 1, 8, 31} {
		pkg, withheld, err := Package(m, w)
		if err != nil || len(pkg) != PackageSize || PackageSize != 3152 {
			t.Fatal(err, len(pkg))
		}
		if string(pkg[:8]) != "DBLVKEY1" || binary.LittleEndian.Uint32(pkg[8:]) != w || binary.LittleEndian.Uint32(pkg[12:]) != 14 {
			t.Fatalf("w %d: header", w)
		}
		chain := NewChain(m)
		for n := uint32(0); n < w; n++ {
			pair := chain.Next()
			at := 1104 + int(n)*64
			if !bytes.Equal(pkg[at:at+32], pair.HostToGPU[:]) || !bytes.Equal(pkg[at+32:at+64], pair.GPUToHost[:]) {
				t.Fatalf("w %d: channel %d", w, n)
			}
		}
		want := chain.Next()
		if withheld != want || !bytes.Equal(pkg[48:80], want.GPUToHost[:]) {
			t.Fatalf("w %d: the withheld channel", w)
		}
		after := chain.Next() // made from the seed the package must hold
		seed := Key(pkg[16:48])
		if expandByHand(seed, "update_key1") != after.HostToGPU {
			t.Fatalf("w %d: the seed after", w)
		}
		// The one key is nowhere in the package, and neither is anything it follows from.
		for _, secret := range [][]byte{withheld.HostToGPU[:], m[:], seedOf(m, w)} {
			if bytes.Contains(pkg, secret) {
				t.Fatalf("w %d: the package gives away a secret", w)
			}
		}
		// Channels from w on have no entry.
		if !bytes.Equal(pkg[1104+int(w)*64:], make([]byte, PackageSize-1104-int(w)*64)) {
			t.Fatalf("w %d: keys past the withheld channel", w)
		}
		for i, label := range Labels {
			at := 80 + i*64
			key := expandByHand(m, label)
			if string(bytes.TrimRight(pkg[at:at+32], "\x00")) != label || !bytes.Equal(pkg[at+32:at+64], key[:]) {
				t.Fatalf("w %d: label %s", w, label)
			}
		}
		if !bytes.Equal(pkg[80+14*64:1104], make([]byte, 2*64)) {
			t.Fatalf("w %d: unused label entries", w)
		}
	}
	if _, _, err := Package(m, 32); err == nil {
		t.Fatal("channel 32 was taken")
	}
}

// seedOf is the seed channel w's keys are made from, which the package must not hold.
func seedOf(m Key, w uint32) []byte {
	seed := expandByHand(m, "ce_channel")
	for range w {
		seed = expandByHand(seed, "update_keyseeed")
	}
	return seed[:]
}
