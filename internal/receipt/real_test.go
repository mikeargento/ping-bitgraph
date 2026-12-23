package receipt

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// The image of commit 9758ebf with image/config.json in it.
const realPCR0 = "c4b6357bf44505aa9b164ab9abf44cf1071d1feef0c5c54d0a0b47ca18075f6a91a7805457cdc1646232fff73844ee85"

// A receipt a real enclave made on 2026-12-23, checked against its attestations up to the AWS root.
func TestRealReceipt(t *testing.T) {
	b, err := os.ReadFile("testdata/receipt.json")
	if err != nil {
		t.Fatal(err)
	}
	load := func() *Receipt {
		var r Receipt
		if err := json.Unmarshal(b, &r); err != nil {
			t.Fatal(err)
		}
		return &r
	}
	c := must(t, load())
	if c.PCR0 != realPCR0 || c.Bind.Where != "enclave" || c.TOT.Count != 27 || c.Bind.Count != 28 || c.Bind.Valid != 5000 || c.Bind.FarthestM != 40859 {
		t.Fatalf("%s %+v", c.PCR0, c.Bind)
	}
	for name, change := range map[string]func(*Receipt){
		"no attestation of the bind":           func(r *Receipt) { r.Attestation = nil },
		"the TOT's attestation for the bind's": func(r *Receipt) { r.Attestation = r.AttestDrawn },
		"the bind's attestation for the TOT's": func(r *Receipt) { r.AttestDrawn = r.Attestation },
		"one bit of an attestation":            func(r *Receipt) { r.Attestation[len(r.Attestation)-1] ^= 1 },
	} {
		r := load()
		change(r)
		if _, err := Check(r); err == nil || !strings.Contains(err.Error(), "attestation") {
			t.Errorf("%s: %v", name, err)
		}
	}
}
