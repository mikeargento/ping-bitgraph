package bitgraph

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"pingtiming/internal/nsm/nsmtest"
)

func line(t *testing.T, hw Hardware) *Line {
	t.Helper()
	l, err := NewLine(hw)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func bind(t *testing.T, l *Line, file string) *Receipt {
	t.Helper()
	_, r, err := l.Make(func(Hidden) ([]byte, error) { return []byte(file), nil })
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func text(t *testing.T, r *Receipt) []byte {
	t.Helper()
	b, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestLine(t *testing.T) {
	hw := nsmtest.New("image")
	rules := Rules{Root: hw.RootSHA256()}
	rules.PCR0, _ = hw.PCR0()
	l := line(t, hw)
	var seen []*Checked
	for i := range 3 {
		r := bind(t, l, "a file")
		c, err := Check(text(t, r), []byte("a file"), rules)
		if err != nil {
			t.Fatal(err)
		}
		if c.Count != uint64(2*i+1) || c.PCR0 != rules.PCR0 || (r.Commit.PrevB64 == "") != (i == 0) {
			t.Fatalf("%+v", c)
		}
		if seen = append(seen, c); i > 0 && (!seen[i-1].Follows(c) || c.Follows(seen[i-1]) || seen[i-1].Nonce == c.Nonce) {
			t.Fatal("the line does not hold together")
		}
	}
	if seen[0].Follows(seen[2]) {
		t.Fatal("a gap was not noticed")
	}
}

// If any step fails, nothing is released and the count does not move.
func TestFailureTakesNoCount(t *testing.T) {
	hw := nsmtest.New("image")
	l := line(t, hw)
	bind(t, l, "one")
	broken := errors.New("broken")
	for _, fail := range []func() (*Receipt, error){
		func() (*Receipt, error) {
			_, r, err := l.Make(func(Hidden) ([]byte, error) { return []byte("two"), broken })
			return r, err
		},
		func() (*Receipt, error) {
			hw.Fail = broken
			defer func() { hw.Fail = nil }()
			_, r, err := l.Make(func(Hidden) ([]byte, error) { return []byte("two"), nil })
			return r, err
		},
	} {
		if r, err := fail(); r != nil || !errors.Is(err, broken) {
			t.Fatalf("%v %v", r, err)
		}
	}
	if r := bind(t, l, "two"); r.Commit.SlotCounter != "3" || r.Commit.Counter != "4" {
		t.Fatal(r.Commit)
	}
}

// Someone holding receipts cannot change one, or make one out of two.
func TestChangedReceiptsAreRefused(t *testing.T) {
	hw := nsmtest.New("image")
	l := line(t, hw)
	good, other, stranger := bind(t, l, "a file"), bind(t, l, "a file"), bind(t, line(t, hw), "a file")
	plain := bind(t, line(t, nil), "a file")
	elsewhere := bind(t, line(t, nsmtest.New("image")), "a file") // the same image, but not on hardware this test trusts
	hw2 := *hw
	hw2.Image[0] ^= 1
	image := bind(t, line(t, &hw2), "a file")
	rules := Rules{Root: hw.RootSHA256()}
	rules.PCR0, _ = hw.PCR0()

	cases := []struct {
		name, want string
		do         func(r *Receipt)
	}{
		{"untouched", "", func(r *Receipt) {}},
		{"another file", "receipt's Ed25519", func(r *Receipt) { r.Artifact.DigestB64 = hash64([]byte("another file")) }},
		{"another count", "TOT's Ed25519", func(r *Receipt) { r.TOT.Counter, r.Commit.SlotCounter, r.Commit.Counter = "7", "7", "8" }},
		{"another nonce", "TOT's Ed25519", func(r *Receipt) { r.TOT.NonceB64, r.Commit.NonceB64 = other.TOT.NonceB64, other.TOT.NonceB64 }},
		{"another TOT of the line", "names another TOT", func(r *Receipt) { r.TOT = other.TOT }},
		{"another line's keys", "Ed25519 signature is wrong", func(r *Receipt) {
			r.Signer.PublicKeyB64, r.Signer.MLDSAPublicKeyB64 = stranger.Signer.PublicKeyB64, stranger.Signer.MLDSAPublicKeyB64
		}},
		{"another post-quantum key", "ML-DSA-87 signature is wrong", func(r *Receipt) { r.Signer.MLDSAPublicKeyB64 = stranger.Signer.MLDSAPublicKeyB64 }},
		{"no post-quantum signature", "ML-DSA-87 signature is wrong", func(r *Receipt) { r.Signer.MLDSASignatureB64 = "" }},
		{"no post-quantum signature on the TOT", "TOT's ML-DSA-87", func(r *Receipt) { r.TOT.MLDSASignatureB64 = "" }},
		{"not atomic", "not a bitgraph-tot-v3", func(r *Receipt) { r.Commit.Atomic = false }},
		{"another receipt's attestation", "attests something else", func(r *Receipt) { r.Environment = other.Environment }},
		{"no attestation", "Ed25519", func(r *Receipt) { r.Environment.Attestation = nil }},
		{"made with no hardware", "not made in an enclave", func(r *Receipt) { *r = *plain }},
		{"made on hardware that is not trusted", "root certificate", func(r *Receipt) { *r = *elsewhere }},
		{"made by another image", "another image", func(r *Receipt) { *r = *image }},
	}
	for _, k := range cases {
		t.Run(k.name, func(t *testing.T) {
			r := *good
			k.do(&r)
			_, err := Check(text(t, &r), []byte("a file"), rules)
			if (k.want == "") != (err == nil) || (err != nil && !strings.Contains(err.Error(), k.want)) {
				t.Fatalf("got %v, want %q", err, k.want)
			}
		})
	}
	if _, err := Check(text(t, good), []byte("another file"), rules); err == nil || !strings.Contains(err.Error(), "another file") {
		t.Fatal(err)
	}
	if _, err := Check(text(t, good), []byte("a file"), Rules{}); err == nil {
		t.Fatal("test hardware passed for AWS's")
	}
	for _, edit := range [][2]string{{`"version": "bitgraph/1"`, `"version": "bitgraph/1", "note": "extra"`}, {`"counter": "2"`, `"COUNTER": "2"`}} {
		s := strings.Replace(string(text(t, good)), edit[0], edit[1], 1)
		if _, err := Check([]byte(s), []byte("a file"), rules); err == nil || !strings.Contains(err.Error(), "does not have") {
			t.Fatalf("%s: %v", edit[1], err)
		}
	}
}
