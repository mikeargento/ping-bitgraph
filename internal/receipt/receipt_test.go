package receipt

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"pingtiming/internal/ping"
	"pingtiming/internal/sock"
)

// chips starts a responder for "chip" and one holding another key for "impostor".
func chips(t *testing.T) Config {
	t.Helper()
	cfg := Config{}
	for _, name := range []string{"chip", "impostor"} {
		pub, priv, _ := ed25519.GenerateKey(rand.Reader)
		if name == "impostor" {
			_, priv, _ = ed25519.GenerateKey(rand.Reader)
		}
		l, err := sock.Listen(sock.Addr{IP: [4]byte{127, 0, 0, 1}})
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			for {
				c, err := l.Accept(false)
				if err != nil {
					return
				}
				(&ping.Responder{Key: priv}).Serve(c)
				c.Close()
			}
		}()
		cfg[name] = Target{hex.EncodeToString(pub), fmt.Sprintf("tcp:127.0.0.1:%d", l.Port())}
	}
	return cfg
}

func test(t *testing.T, l *Line, cfg Config, name string) *Receipt {
	t.Helper()
	r, err := l.Test(cfg, Request{Target: name, Rounds: 200, TimeoutMS: 1000})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func line(t *testing.T) *Line {
	t.Helper()
	l, err := NewLine(false)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func must(t *testing.T, r *Receipt) *Checked {
	t.Helper()
	c, err := Check(r)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestReceipt(t *testing.T) {
	cfg, l := chips(t), line(t)
	first, failed, last := must(t, test(t, l, cfg, "chip")), must(t, test(t, l, cfg, "impostor")), must(t, test(t, l, cfg, "chip"))
	if first.TOT.Count != 1 || first.Bind.Count != 2 || first.TOT.Prev != "" || first.Bind.Valid != 200 || first.Bind.FastestNS <= 0 {
		t.Fatalf("%+v %+v", first.TOT, first.Bind)
	}
	if want := (first.Bind.FastestNS*150 + 999) / 1000; first.Bind.FarthestM != want {
		t.Fatalf("%d m, want %d", first.Bind.FarthestM, want)
	}
	// A test that fails takes its two counts and says why, with no distance.
	if failed.Bind.Count != 4 || failed.Bind.FastestNS != 0 || failed.Bind.FarthestM != 0 || !strings.Contains(failed.Bind.Problem, "pinned key") {
		t.Fatalf("%+v", failed.Bind)
	}
	if !first.Follows(failed) || !failed.Follows(last) || first.Follows(last) {
		t.Fatal("the line does not hold together")
	}
	if first.TOT.Random == last.TOT.Random || first.Rounds.Transcript == last.Rounds.Transcript {
		t.Fatal("two tests shared a random number")
	}
}

// A bad request is turned away before a TOT is drawn, so it takes no count.
func TestBadRequestTakesNoCount(t *testing.T) {
	cfg, l := chips(t), line(t)
	for _, q := range []Request{{"nobody", 10, 100, false}, {"chip", 0, 100, false}, {"chip", 10, 0, false}, {"chip", ping.MaxRounds + 1, 100, false}} {
		if r, err := l.Test(cfg, q); err == nil || r != nil {
			t.Fatalf("%+v got a receipt", q)
		}
	}
	if c := must(t, test(t, l, cfg, "chip")); c.TOT.Count != 1 {
		t.Fatal(c.TOT.Count)
	}
}

// Spacing is not part of what is signed, so a receipt that was pretty-printed still holds.
func TestSpacingDoesNotMatter(t *testing.T) {
	r := test(t, line(t), chips(t), "chip")
	b, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	var again Receipt
	if err := json.Unmarshal(b, &again); err != nil {
		t.Fatal(err)
	}
	must(t, &again)
}

// change edits one field of a record.
func change(t *testing.T, raw json.RawMessage, from, to string) json.RawMessage {
	t.Helper()
	if n := strings.Count(string(raw), from); n < 1 {
		t.Fatalf("%q is not in the record", from)
	}
	return json.RawMessage(strings.Replace(string(raw), from, to, 1))
}

// Someone holding a receipt cannot change it.
func TestChangedReceiptsAreRefused(t *testing.T) {
	cfg, l := chips(t), line(t)
	good, other, stranger := test(t, l, cfg, "chip"), test(t, l, cfg, "chip"), test(t, line(t), cfg, "chip")
	c := must(t, good)
	cases := []struct {
		name, want string
		do         func(r *Receipt)
	}{
		{"closer", "bind's Ed25519", func(r *Receipt) {
			r.Bind = change(t, r.Bind, fmt.Sprintf(`"farthestM":%d`, c.Bind.FarthestM), `"farthestM":1`)
		}},
		{"another chip", "bind's Ed25519", func(r *Receipt) { r.Bind = change(t, r.Bind, c.Bind.Chip, cfg["impostor"].Key) }},
		{"another count", "TOT's Ed25519", func(r *Receipt) { r.TOT = change(t, r.TOT, `"count":1`, `"count":3`) }},
		{"another random number", "TOT's Ed25519", func(r *Receipt) { r.TOT = change(t, r.TOT, c.TOT.Random[:8], "00000000") }},
		{"a faster round", "not the ones that were bound", func(r *Receipt) {
			r.Rounds = change(t, r.Rounds, fmt.Sprintf(`"ns":[%d`, c.Rounds.NS[0]), `"ns":[1`)
		}},
		{"another TOT of the line", "names another TOT", func(r *Receipt) { r.TOT, r.TOTSigs = other.TOT, other.TOTSigs }},
		{"another test's rounds", "not the ones that were bound", func(r *Receipt) { r.Rounds = other.Rounds }},
		{"another line's keys", "Ed25519 signature is wrong", func(r *Receipt) { r.Ed25519Key, r.MLDSA87Key = stranger.Ed25519Key, stranger.MLDSA87Key }},
		{"another post-quantum key", "ML-DSA-87 signature is wrong", func(r *Receipt) { r.MLDSA87Key = stranger.MLDSA87Key }},
		{"no post-quantum signature", "ML-DSA-87 signature is wrong", func(r *Receipt) { r.BindSigs.MLDSA87 = nil }},
		{"the TOT's signatures on the bind", "Ed25519 signature is wrong", func(r *Receipt) { r.BindSigs = r.TOTSigs }},
	}
	for _, k := range cases {
		t.Run(k.name, func(t *testing.T) {
			r := *good
			k.do(&r)
			if _, err := Check(&r); err == nil || !strings.Contains(err.Error(), k.want) {
				t.Fatalf("got %v, want %q", err, k.want)
			}
		})
	}
	must(t, good)
}

// Even with the line's own keys, a receipt has to agree with itself. These are signed again after the change.
func TestSignedNonsenseIsRefused(t *testing.T) {
	cfg, l := chips(t), line(t)
	good := test(t, l, cfg, "chip")
	resign := func(r *Receipt, edit func(*TOT, *Bind, *Rounds)) {
		var a TOT
		var b Bind
		var m Rounds
		json.Unmarshal(r.TOT, &a)
		json.Unmarshal(r.Bind, &b)
		json.Unmarshal(r.Rounds, &m)
		before := a
		edit(&a, &b, &m)
		r.TOT, _ = json.Marshal(a)
		if a != before {
			b.TOT = hexSum(r.TOT)
		}
		r.Rounds, _ = json.Marshal(m)
		b.Rounds = hexSum(r.Rounds)
		r.Bind, _ = json.Marshal(b)
		r.TOTSigs, _ = l.sign(r.TOT)
		r.BindSigs, _ = l.sign(r.Bind)
	}
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	cases := []struct {
		name, want string
		edit       func(*TOT, *Bind, *Rounds)
	}{
		{"untouched", "", func(*TOT, *Bind, *Rounds) {}},
		{"a gap between the counts", "next to each other", func(_ *TOT, b *Bind, _ *Rounds) { b.Count += 2 }},
		{"a time no round had", "not the fastest", func(_ *TOT, b *Bind, _ *Rounds) { b.FastestNS-- }},
		{"a distance the time does not give", "not the fastest", func(_ *TOT, b *Bind, _ *Rounds) { b.FarthestM-- }},
		{"a round dropped", "rounds are missing", func(_ *TOT, _ *Bind, m *Rounds) { m.NS, m.Status = m.NS[1:], m.Status[1:] }},
		{"a TOT the pings were not made from", "not made from this TOT", func(a *TOT, _ *Bind, _ *Rounds) { a.Random = strings.Repeat("ab", 32) }},
		{"a chip that signed nothing", "did not sign", func(_ *TOT, b *Bind, _ *Rounds) { b.Chip = hex.EncodeToString(other.Public().(ed25519.PublicKey)) }},
		{"an enclave with no attestation", "attestation of the TOT", func(_ *TOT, b *Bind, _ *Rounds) { b.Where = "enclave" }},
	}
	for _, k := range cases {
		t.Run(k.name, func(t *testing.T) {
			r := *good
			resign(&r, k.edit)
			_, err := Check(&r)
			if k.want == "" {
				if err != nil {
					t.Fatal(err)
				}
			} else if err == nil || !strings.Contains(err.Error(), k.want) {
				t.Fatalf("got %v, want %q", err, k.want)
			}
		})
	}
}
