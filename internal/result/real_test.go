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
	if c.Count != 25 || c.Valid != 5000 || c.FastestNS != 271540 || c.FarthestM != 40731 || c.PCR0 != realPCR0 || c.Region != "us-west-2" {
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

// anyChipPCR0 is the fingerprint of the image for any chip, which made testdata/ping3.json at AWS on 2026-12-24.
const anyChipPCR0 = "a3d7b9c10fffcbf7f600c9ce6fc94e96cee2e734f9951a0edf104c931f2e7e3fcf25ad9e288077d5190cf5b4cc011bde"

// A receipt of the format in use, from real hardware: the chip is named by its key alone.
func TestRealReceiptOfAnyChip(t *testing.T) {
	read := func(name string) []byte {
		b, err := os.ReadFile("testdata/" + name)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	file, receipt := read("ping3.json"), read("ping3.json.bitgraph.json")
	c, err := Check(file, receipt, bitgraph.Rules{PCR0: anyChipPCR0}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if c.Version != Version || c.Target != "" || c.Region != "us-west-2" || c.Count != 25 || c.Valid != 5000 || c.FastestNS != 154623 || c.FarthestM != 23194 ||
		c.Chip != "36c68faf0a323d8f58e5f14faef1f59cfadbdc019b5884806182b06094310585" {
		t.Errorf("%s, count %d, %d valid, %d ns, %d m, chip %s", c.Version, c.Count, c.Valid, c.FastestNS, c.FarthestM, c.Chip)
	}
	// The image that held its chips' keys did not make it, and it is about no other chip.
	if _, err := Check(file, receipt, bitgraph.Rules{PCR0: realPCR0}, nil); err == nil {
		t.Error("taken for the earlier image's")
	}
	other := bytes.Replace(file, []byte(c.Chip), []byte("388f024efe51fac13c6053d2170248c6f9934fc0101d707a67a56d2c74af11a5"), 1)
	if _, err := Check(other, receipt, bitgraph.Rules{PCR0: anyChipPCR0}, nil); err == nil || bytes.Equal(other, file) {
		t.Error("another chip's key was accepted")
	}
}

// landmarksPCR0 is the fingerprint of the image that times landmarks first. It made testdata/ping-landmarks.json at
// AWS on 2026-12-25, and timed a real GPU the same night.
const landmarksPCR0 = "8632a53c9882a60afd36c184aff5ada3eea188440b0c5f29cd57c391f94b469bba3b7a778e59ba0a421308dba0e72875"

// A receipt from real hardware with two landmarks before the chip: each distance, and the chip's challenges made from
// the TOT and from what the landmarks showed.
func TestRealReceiptWithLandmarks(t *testing.T) {
	read := func(name string) []byte {
		b, err := os.ReadFile("testdata/" + name)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	file, receipt := read("ping-landmarks.json"), read("ping-landmarks.json.bitgraph.json")
	rules := bitgraph.Rules{PCR0: landmarksPCR0}
	c, err := Check(file, receipt, rules, nil)
	if err != nil {
		t.Fatal(err)
	}
	if c.Count != 49 || c.Region != "us-west-2" || c.Valid != 5000 || c.FastestNS != 328956 || c.FarthestM != 49344 || len(c.Landmarks) != 2 ||
		c.Chip != "7c6219285a1e957d915c245fb7e2e13d68f862b7012b074d4041f4eb03fbcd9b" {
		t.Fatalf("count %d, %s, %d valid, %d ns, %d m, %d landmarks", c.Count, c.Region, c.Valid, c.FastestNS, c.FarthestM, len(c.Landmarks))
	}
	for i, want := range []Landmark{
		{Key: "942d4b4a1559e6a4956a68889e5a80e7af44d45826ce32b57814e099560b8881", Valid: 1000, FastestNS: 94546, FarthestM: 14182},
		{Key: "114102c2fad4b4a508475bc91f4a3c84079ced58525ade3b8f26419e0092ca32", Valid: 1000, FastestNS: 655712, FarthestM: 98357},
	} {
		if l := c.Landmarks[i]; l.Key != want.Key || l.Valid != want.Valid || l.FastestNS != want.FastestNS || l.FarthestM != want.FarthestM || !l.TranscriptOK {
			t.Errorf("landmark %d: %s, %d valid, %d ns, %d m", i+1, l.Key, l.Valid, l.FastestNS, l.FarthestM)
		}
	}
	// A landmark said to be nearer, and the same file with no landmarks: neither is this receipt's file.
	nearer := bytes.Replace(file, []byte(`"farthestM":98357`), []byte(`"farthestM":1000`), 1)
	if _, err := Check(nearer, receipt, rules, nil); err == nil || bytes.Equal(nearer, file) {
		t.Error("a nearer landmark was accepted")
	}
	if _, err := Check(file, receipt, bitgraph.Rules{PCR0: anyChipPCR0}, nil); err == nil {
		t.Error("taken for the earlier image's")
	}
}
