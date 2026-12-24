package nvping_test

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"strings"
	"sync"
	"testing"
	"time"

	"pingtiming/internal/nvkeys"
	"pingtiming/internal/nvlink"
	"pingtiming/internal/nvping"
	"pingtiming/internal/ping"
	"pingtiming/internal/sock"
	"pingtiming/internal/spdm"
	"pingtiming/internal/spdm/gputest"
)

const withheldChannel = 8

var now = time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)

// bench is a GPU with an open session, the package its host was given, and the one key the host was not.
type bench struct {
	gpu  *gputest.GPU
	pkg  []byte
	keys nvkeys.Channel
	cfg  nvping.Config
}

func newBench(t *testing.T) *bench {
	t.Helper()
	g := gputest.New(now, gputest.Faults{})
	c := spdm.Config{Profile: g.Profile, Roots: [][32]byte{g.Root}, Now: now, Rand: rand.Reader}
	s, err := spdm.Connect(g, spdm.Framer{Frame: nvlink.Frame, Open: nvlink.Open}, c)
	if err != nil {
		t.Fatal(err)
	}
	export, _ := s.ExportMasterSecret()
	master, _ := nvkeys.ExportMasterKey(export)
	pkg, keys, err := nvkeys.Package(master, withheldChannel)
	if err != nil {
		t.Fatal(err)
	}
	b := &bench{gpu: g, pkg: pkg, keys: keys}
	b.cfg = nvping.Config{Keys: keys, Rounds: 200, Timeout: time.Second}
	rand.Read(b.cfg.Secret[:])
	rand.Read(b.cfg.Session[:])
	return b
}

// run starts a host and probes it over a loopback connection.
func (b *bench) run(t *testing.T, h *gputest.Host, cfg nvping.Config) *nvping.Run {
	t.Helper()
	h.GPU = b.gpu
	l, err := sock.Listen(sock.Addr{IP: [4]byte{127, 0, 0, 1}})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	var served sync.WaitGroup
	served.Add(1)
	go func() {
		defer served.Done()
		if c, err := l.Accept(false); err == nil {
			h.Serve(c)
			c.Close()
		}
	}()
	c, err := sock.Dial(sock.Addr{IP: [4]byte{127, 0, 0, 1}, Port: uint32(l.Port())}, false)
	if err != nil {
		t.Fatal(err)
	}
	defer served.Wait()
	defer c.Close()
	r, err := nvping.Probe(c, cfg)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func count(r *nvping.Run, want byte) int { return bytes.Count(r.Status, []byte{want}) }

func fastest(r *nvping.Run) time.Duration {
	best := int64(1 << 62)
	for i, s := range r.Status {
		if s == ping.OK {
			best = min(best, r.NS[i])
		}
	}
	return time.Duration(best)
}

// An honest host and a real session: every round checks, and the GPU opened every nonce on the withheld channel.
func TestRounds(t *testing.T) {
	b := newBench(t)
	r := b.run(t, &gputest.Host{Channel: withheldChannel}, b.cfg)
	if count(r, ping.OK) != 200 || r.Problem != "" || b.gpu.Opened != 200 || b.gpu.NotOpened != 0 || fastest(r) <= 0 {
		t.Fatalf("%d valid, %q, the GPU opened %d", count(r, ping.OK), r.Problem, b.gpu.Opened)
	}
}

// Holding an answer back only ever adds to a round.
func TestDelayOnlyAdds(t *testing.T) {
	b := newBench(t)
	cfg := b.cfg
	cfg.Rounds = 20
	last := time.Duration(0)
	for _, d := range []time.Duration{0, time.Millisecond, 3 * time.Millisecond, 10 * time.Millisecond} {
		r := b.run(t, &gputest.Host{Channel: withheldChannel, Delay: d}, cfg)
		if got := fastest(r); count(r, ping.OK) != 20 || got < d || got < last {
			t.Fatalf("held back %v: fastest %v, after %v", d, got, last)
		} else {
			last = got
		}
	}
}

// A host that does not pass the nonce to the GPU, or not on the withheld channel, gets no valid round.
func TestCheats(t *testing.T) {
	for name, k := range map[string]struct {
		host    gputest.Host
		valid   int
		problem string
	}{
		"answers with bytes of its own":      {gputest.Host{Channel: withheldChannel, Cheat: "guess"}, 0, ""},
		"answers with the round before":      {gputest.Host{Channel: withheldChannel, Cheat: "replay"}, 1, ""},
		"says the GPU failed":                {gputest.Host{Channel: withheldChannel, Cheat: "flagged"}, 0, ""},
		"says so of a true answer":           {gputest.Host{Channel: withheldChannel, Cheat: "flagged-right"}, 0, ""},
		"runs the rounds on another channel": {gputest.Host{Channel: withheldChannel + 1}, 0, ""},
		"runs them on an earlier channel":    {gputest.Host{Channel: withheldChannel - 1}, 0, ""},
		"names an IV twice":                  {gputest.Host{Channel: withheldChannel, Cheat: "same-iv"}, 1, "not after the last"},
		"stops answering":                    {gputest.Host{Channel: withheldChannel, Cheat: "silent"}, 2, "round 3: no answer"},
	} {
		t.Run(name, func(t *testing.T) {
			b := newBench(t)
			cfg := b.cfg
			cfg.Rounds, cfg.Timeout = 10, 300*time.Millisecond
			r := b.run(t, &k.host, cfg)
			if count(r, ping.OK) != k.valid || !strings.Contains(r.Problem, k.problem) || (k.problem == "") != (r.Problem == "") {
				t.Fatalf("%d valid of %s, %q", count(r, ping.OK), r.Status, r.Problem)
			}
		})
	}
}

// What the host holds and sees is not enough to answer: no key in its package opens a nonce, no nonce goes out twice,
// and none can be made from the others without the TOT's number.
func TestHostCannotAnswerAlone(t *testing.T) {
	b := newBench(t)
	var sealed [][]byte
	h := &gputest.Host{Channel: withheldChannel, Tap: func(m []byte, toHost bool) {
		if toHost && m[4] == 3 {
			sealed = append(sealed, bytes.Clone(m[16:60])) // IV, 16 sealed bytes, tag
		}
	}}
	cfg := b.cfg
	cfg.Rounds = 50
	if r := b.run(t, h, cfg); count(r, ping.OK) != 50 {
		t.Fatal(r.Problem)
	}
	seen := map[string]bool{}
	for k, s := range sealed {
		// Every 32 bytes of the package, tried as the key.
		for at := 0; at+32 <= len(b.pkg); at++ {
			block, _ := aes.NewCipher(b.pkg[at : at+32])
			aead, _ := cipher.NewGCM(block)
			if _, err := aead.Open(nil, s[:12], s[12:], nil); err == nil {
				t.Fatalf("the package's bytes at %d open round %d's nonce", at, k+1)
			}
		}
		if seen[string(s[12:28])] {
			t.Fatal("a sealed nonce went out twice")
		}
		seen[string(s[12:28])] = true
		// The timer's own key does open it, to the nonce the TOT's number gives for that round.
		block, _ := aes.NewCipher(b.keys.HostToGPU[:])
		aead, _ := cipher.NewGCM(block)
		want := nvping.Nonce(cfg.Secret, cfg.Session, uint32(k+1))
		if plain, err := aead.Open(nil, s[:12], s[12:], nil); err != nil || !bytes.Equal(plain, want[:]) {
			t.Fatalf("round %d's nonce is not the one made from the TOT", k+1)
		}
	}
	other := cfg.Secret
	other[0] ^= 1
	if nvping.Nonce(other, cfg.Session, 1) == nvping.Nonce(cfg.Secret, cfg.Session, 1) ||
		nvping.Nonce(cfg.Secret, cfg.Session, 1) == nvping.Nonce(cfg.Secret, cfg.Session, 2) {
		t.Fatal("nonces do not depend on the TOT's number and the round")
	}
}

// Bad settings are turned away before anything is sent.
func TestSettings(t *testing.T) {
	for _, cfg := range []nvping.Config{{Rounds: 0, Timeout: time.Second}, {Rounds: nvping.MaxRounds + 1, Timeout: time.Second}, {Rounds: 1}} {
		if _, err := nvping.Probe(nil, cfg); err == nil {
			t.Errorf("%+v: begun", cfg)
		}
	}
}
