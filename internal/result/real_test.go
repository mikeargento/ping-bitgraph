package result

import (
	"bytes"
	"os"
	"testing"

	"pingtiming/internal/bitgraph"
)

// realPCR0 is the fingerprint of the image that made testdata/ping.json, at AWS on 2026-12-23.
const realPCR0 = "dcf788a3458043459483ca8cdcd9fba884225280a108d10cd2b0d10ac9420e48f1a66b9d164f0ded0604c419369e6671"

// A receipt from real hardware, checked up to AWS's own root certificate.
func TestRealReceipt(t *testing.T) {
	read := func(name string) []byte {
		b, err := os.ReadFile("testdata/" + name)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	file, receipt := read("ping.json"), read("ping.json.bitgraph.json")
	rules := bitgraph.Rules{PCR0: realPCR0}
	c, err := Check(file, receipt, rules, nil)
	if err != nil {
		t.Fatal(err)
	}
	if c.Count != 25 || c.Valid != 5000 || c.FastestNS != 271540 || c.FarthestM != 40731 || c.PCR0 != realPCR0 {
		t.Errorf("count %d, %d valid, %d ns, %d m, image %s", c.Count, c.Valid, c.FastestNS, c.FarthestM, c.PCR0)
	}

	closer := bytes.Replace(file, []byte(`"farthestM":40731`), []byte(`"farthestM":1000`), 1)
	moved := bytes.Replace(receipt, []byte(`"counter": "26"`), []byte(`"counter": "28"`), 1)
	if bytes.Equal(closer, file) || bytes.Equal(moved, receipt) {
		t.Fatal("nothing was changed")
	}
	other := bitgraph.Rules{PCR0: "00" + realPCR0[2:]}
	for name, x := range map[string]struct {
		file, receipt []byte
		rules         bitgraph.Rules
	}{"closer": {closer, receipt, rules}, "another count": {file, moved, rules}, "another image": {file, receipt, other}} {
		if _, err := Check(x.file, x.receipt, x.rules, nil); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
