package nsm

import (
	"os"
	"testing"
)

// The test document is a real one, made by a running Nitro enclave.
func TestRealAttestation(t *testing.T) {
	doc, err := os.ReadFile("testdata/attestation.bin")
	if err != nil {
		t.Fatal(err)
	}
	d, err := Verify(doc, RootSHA256)
	if err != nil {
		t.Fatal(err)
	}
	if len(d.PCR0) != 96 || d.Time.Year() != 2026 || len(d.UserData) == 0 {
		t.Fatalf("read it wrong: %+v", d)
	}
	for _, i := range []int{len(doc) / 4, len(doc) / 2, len(doc) - 10} {
		bad := append([]byte(nil), doc...)
		bad[i] ^= 1
		if _, err := Verify(bad, RootSHA256); err == nil {
			t.Errorf("a changed byte at %d was accepted", i)
		}
	}
	for n := range len(doc) {
		if _, err := Verify(doc[:n], RootSHA256); err == nil {
			t.Fatalf("cut to %d bytes, it was accepted", n)
		}
	}
}
