package result

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"pingtiming/internal/bitgraph"
	"pingtiming/internal/nsm/nsmtest"
	"pingtiming/internal/ping"
	"pingtiming/internal/sock"
)

// chip is a key and where to knock for it: what a request says about a chip.
type chip struct{ Key, Dial string }

// chips starts a responder for "chip" and one holding another key for "impostor". Nothing answers for "nowhere".
func chips(t *testing.T) map[string]chip {
	t.Helper()
	nobody, _, _ := ed25519.GenerateKey(rand.Reader)
	cfg := map[string]chip{"nowhere": {hex.EncodeToString(nobody), "tcp:127.0.0.1:1"}}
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
		cfg[name] = chip{hex.EncodeToString(pub), fmt.Sprintf("tcp:127.0.0.1:%d", l.Port())}
	}
	return cfg
}

// bench is a stand-in enclave and what a checker needs to know about it.
type bench struct {
	hw    *nsmtest.Module
	line  *bitgraph.Line
	rules bitgraph.Rules
}

func newBench(t *testing.T) *bench {
	t.Helper()
	hw := nsmtest.New("ping")
	l, err := bitgraph.NewLine(hw)
	if err != nil {
		t.Fatal(err)
	}
	pcr0, _ := hw.PCR0()
	return &bench{hw, l, bitgraph.Rules{PCR0: pcr0, Root: hw.RootSHA256()}}
}

func marshal(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func (b *bench) test(t *testing.T, cfg map[string]chip, name string) (file, receipt []byte) {
	t.Helper()
	file, r, err := Test(b.line, nil, Request{Chip: cfg[name].Key, Dial: cfg[name].Dial, Rounds: 200, TimeoutMS: 1000})
	if err != nil {
		t.Fatal(err)
	}
	return file, marshal(t, r)
}

func (b *bench) must(t *testing.T, file, receipt []byte) *Checked {
	t.Helper()
	c, err := Check(file, receipt, b.rules, nil)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestResult(t *testing.T) {
	cfg, b := chips(t), newBench(t)
	var c []*Checked
	for _, name := range []string{"chip", "impostor", "nowhere", "chip"} {
		file, receipt := b.test(t, cfg, name)
		c = append(c, b.must(t, file, receipt))
	}
	first := c[0]
	if first.Count != 1 || first.Valid != 200 || first.FastestNS <= 0 || first.FarthestM != (first.FastestNS*150+999)/1000 || first.Drawn.After(first.Time) {
		t.Fatalf("%+v", first.Result)
	}
	// A test that fails takes its two counts and says why, with no distance.
	for i, why := range map[int]string{1: "the chip's key", 2: "cannot connect"} {
		if f := c[i]; f.Count != uint64(2*i+1) || f.FastestNS != 0 || f.FarthestM != 0 || !strings.Contains(f.Problem, why) {
			t.Fatalf("%+v", f.Result)
		}
	}
	for i := range c[1:] {
		if !c[i].Follows(c[i+1].Checked) {
			t.Fatal("the line does not hold together")
		}
	}
	if c[0].Nonce == c[3].Nonce || c[0].Transcript == c[3].Transcript {
		t.Fatal("two tests shared a random number")
	}
	// Each file names the key its request gave, and nothing else about the chip.
	for i, name := range []string{"chip", "impostor", "nowhere", "chip"} {
		if c[i].Chip != cfg[name].Key || c[i].Target != "" || c[i].Version != Version {
			t.Fatalf("%+v", c[i].Result)
		}
	}
}

// One line of counts serves chips whose keys did not exist when it began: nothing about a chip is in the enclave.
func TestAnyChip(t *testing.T) {
	b := newBench(t)
	var last *Checked
	for range 3 {
		cfg := chips(t)
		file, receipt := b.test(t, cfg, "chip")
		c := b.must(t, file, receipt)
		if c.Chip != cfg["chip"].Key || c.Valid != 200 || c.FarthestM == 0 || (last != nil && (!last.Follows(c.Checked) || last.Chip == c.Chip)) {
			t.Fatalf("%+v", c.Result)
		}
		last = c
	}
}

// A bad request is turned away before a TOT is drawn, so it takes no count.
func TestBadRequestTakesNoCount(t *testing.T) {
	cfg, b := chips(t), newBench(t)
	good := Request{Chip: cfg["chip"].Key, Dial: cfg["chip"].Dial, Rounds: 10, TimeoutMS: 100}
	for name, edit := range map[string]func(*Request){
		"no key":                     func(q *Request) { q.Chip = "" },
		"a key that is not hex":      func(q *Request) { q.Chip = strings.Repeat("zz", 32) },
		"a short key":                func(q *Request) { q.Chip = q.Chip[:62] },
		"a key that needs no secret": func(q *Request) { q.Chip = "01" + strings.Repeat("00", 31) },
		"all zeros for a key":        func(q *Request) { q.Chip = strings.Repeat("00", 32) },
		"no address":                 func(q *Request) { q.Dial = "" },
		"an address of no kind":      func(q *Request) { q.Dial = "same-zone" },
		"no rounds":                  func(q *Request) { q.Rounds = 0 },
		"too many rounds":            func(q *Request) { q.Rounds = ping.MaxRounds + 1 },
		"no time to answer":          func(q *Request) { q.TimeoutMS = 0 },
	} {
		q := good
		edit(&q)
		if _, r, err := Test(b.line, nil, q); err == nil || r != nil {
			t.Errorf("%s: got a receipt", name)
		}
	}
	// A request says five things. One that says more, such as a name for the chip, is not read at all.
	for _, line := range []string{`{"target":"chip","rounds":10,"timeoutMs":100}`, `{"chip":"` + good.Chip + `","dial":"` + good.Dial + `","rounds":10,"timeoutMs":100,"note":"x"}`} {
		if _, err := ParseRequest([]byte(line)); err == nil {
			t.Errorf("%s: read", line)
		}
	}
	if q, err := ParseRequest(marshal(t, good)); err != nil || !reflect.DeepEqual(q, good) {
		t.Fatal(q, err)
	}
	file, receipt := b.test(t, cfg, "chip")
	if c := b.must(t, file, receipt); c.Count != 1 {
		t.Fatal(c.Count)
	}
}

// Someone holding a result cannot change it: the BitGraph is for the file as it was.
func TestChangedFileIsRefused(t *testing.T) {
	cfg, b := chips(t), newBench(t)
	file, receipt := b.test(t, cfg, "chip")
	otherFile, otherReceipt := b.test(t, cfg, "chip")
	c := b.must(t, file, receipt)
	for name, x := range map[string][2]string{
		"closer":         {fmt.Sprintf(`"farthestM":%d`, c.FarthestM), `"farthestM":1`},
		"a faster round": {fmt.Sprintf(`"ns":[%d`, c.NS[0]), `"ns":[1`},
		"another chip":   {c.Chip, cfg["impostor"].Key},
		"one space more": {`{"version"`, `{ "version"`},
	} {
		s := strings.Replace(string(file), x[0], x[1], 1)
		if _, err := Check([]byte(s), receipt, b.rules, nil); s == string(file) || err == nil || !strings.Contains(err.Error(), "another file") {
			t.Errorf("%s: %v", name, err)
		}
	}
	for _, x := range [][2][]byte{{file, otherReceipt}, {otherFile, receipt}} {
		if _, err := Check(x[0], x[1], b.rules, nil); err == nil {
			t.Error("two tests were mixed")
		}
	}
}

// Even from the right enclave, a file has to agree with itself and with its TOT. Each of these gets a BitGraph that holds.
func TestBoundNonsenseIsRefused(t *testing.T) {
	cfg, b := chips(t), newBench(t)
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	old, _ := b.test(t, cfg, "chip")
	var before Result
	json.Unmarshal(old, &before)
	hash := func(s string) [32]byte { return sha256.Sum256([]byte(s)) }
	cases := []struct {
		name, want string
		edit       func(*Result, bitgraph.Hidden)
	}{
		{"untouched", "", func(*Result, bitgraph.Hidden) {}},
		{"a time no round had", "not the fastest", func(r *Result, _ bitgraph.Hidden) { r.FastestNS-- }},
		{"a distance the time does not give", "not the fastest", func(r *Result, _ bitgraph.Hidden) { r.FarthestM-- }},
		{"a round dropped", "rounds are missing", func(r *Result, _ bitgraph.Hidden) { r.NS, r.Status = r.NS[1:], r.Status[1:] }},
		{"rounds from before the TOT", "not made from this TOT", func(r *Result, _ bitgraph.Hidden) {
			a, z := r.AttestDrawnB64, r.AttestDoneB64
			*r = before
			r.AttestDrawnB64, r.AttestDoneB64 = a, z
		}},
		{"a chip that signed nothing", "did not sign", func(r *Result, _ bitgraph.Hidden) { r.Chip = hex.EncodeToString(other.Public().(ed25519.PublicKey)) }},
		{"no attestation of the TOT", "attestation of the TOT", func(r *Result, _ bitgraph.Hidden) { r.AttestDrawnB64 = nil }},
		{"the two attestations swapped", "attestation of the TOT", func(r *Result, _ bitgraph.Hidden) {
			r.AttestDrawnB64, r.AttestDoneB64 = r.AttestDoneB64, r.AttestDrawnB64
		}},
		{"an attestation of another TOT", "attests something else", func(r *Result, h bitgraph.Hidden) { r.AttestDrawnB64, _ = h.Attest(drawnData(hash("another"))) }},
		{"attestations out of order", "out of order", func(r *Result, h bitgraph.Hidden) {
			for range 5 {
				time.Sleep(time.Millisecond)
			}
			r.AttestDrawnB64, _ = h.Attest(drawnData(h.Hash))
		}},
		{"a slow stopwatch", "ran slow", func(r *Result, _ bitgraph.Hidden) { r.ClockCheckNS -= 60_000_000 }},
		{"a distance the chip never signed for", "not the fastest", func(r *Result, _ bitgraph.Hidden) { r.TranscriptOK = false }},
		{"a name for the chip", "not a ping result", func(r *Result, _ bitgraph.Hidden) { r.Target = "chip" }},
		{"the format before, with no name", "not a ping result", func(r *Result, _ bitgraph.Hidden) { r.Version = versionNamed }},
		{"a format not known", "not a ping result", func(r *Result, _ bitgraph.Hidden) { r.Version = "bitgraph-ping/4" }},
	}
	for _, k := range cases {
		t.Run(k.name, func(t *testing.T) {
			// The same steps as Test, with one thing wrong just before the file is bound.
			file, receipt, err := b.line.Make(func(h bitgraph.Hidden) ([]byte, error) {
				addr, _ := sock.Parse(cfg["chip"].Dial)
				key, _ := hex.DecodeString(cfg["chip"].Key)
				req := Request{Rounds: 200, TimeoutMS: 1000}
				r := Result{Version: Version, Chip: cfg["chip"].Key, Rounds: 200, Mode: "wait", TimeoutMS: 1000}
				r.AttestDrawnB64, _ = h.Attest(drawnData(h.Hash))
				start := sock.Now()
				r.Problem = r.measure(addr, key, h.Nonce, req)
				r.AttestDoneB64, _ = h.Attest(doneData(h.Hash))
				r.ClockCheckNS = sock.Now() - start
				r.Valid, r.FastestNS, r.FarthestM = r.sums()
				k.edit(&r, h)
				return json.Marshal(r)
			})
			if err != nil {
				t.Fatal(err)
			}
			_, err = Check(file, marshal(t, receipt), b.rules, nil)
			if (k.want == "") != (err == nil) || (err != nil && !strings.Contains(err.Error(), k.want)) {
				t.Fatalf("got %v, want %q", err, k.want)
			}
		})
	}
}

// BitGraph's published checker has to accept what this makes, given the image's fingerprint, and refuse it without.
// BITGRAPH_VERIFY is the folder of the npm package @mikeargento/bitgraph-verify.
func TestPublishedChecker(t *testing.T) {
	pkg := os.Getenv("BITGRAPH_VERIFY")
	if pkg == "" {
		t.Skip("BITGRAPH_VERIFY is not set")
	}
	cfg, b := chips(t), newBench(t)
	dir := t.TempDir()
	write := func(name string, content []byte) {
		if err := os.WriteFile(filepath.Join(dir, name), content, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for i, name := range []string{"chip", "impostor", "chip"} {
		file, receipt := b.test(t, cfg, name)
		write(fmt.Sprintf("%d.json", i), file)
		write(fmt.Sprintf("%d.json.bitgraph.json", i), receipt)
	}
	write("root.der", b.hw.Root)
	out, err := exec.Command("node", "testdata/published.mjs", pkg, dir, b.rules.PCR0).CombinedOutput()
	t.Logf("%s", out)
	if err != nil {
		t.Fatal(err)
	}
}
