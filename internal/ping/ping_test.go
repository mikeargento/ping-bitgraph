package ping_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"pingtiming/internal/ping"
	"pingtiming/internal/relay"
	"pingtiming/internal/sock"
)

var secret = sha256.Sum256([]byte("a hidden random number"))

var local = sock.Addr{IP: [4]byte{127, 0, 0, 1}}

// path is a responder with a relay in front of it. The prober dials the relay.
type path struct {
	pinned ed25519.PublicKey
	addr   sock.Addr
	spin   bool
}

func build(t *testing.T, spin bool, r ping.Responder, o relay.Options) path {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if r.Key == nil {
		r.Key = priv
	}
	serve := func(handle func(*sock.Conn)) sock.Addr {
		l, err := sock.Listen(local)
		if err != nil {
			t.Fatal(err)
		}
		a := local
		a.Port = uint32(l.Port())
		go func() {
			defer l.Close()
			if c, err := l.Accept(spin); err == nil {
				handle(c)
				c.Close()
			}
		}()
		return a
	}
	far := serve(func(c *sock.Conn) { r.Serve(c) })
	o.Spin = spin
	near := serve(func(c *sock.Conn) {
		f, err := sock.Dial(far, spin)
		if err != nil {
			return
		}
		relay.Carry(c, f, o)
		f.Close()
	})
	return path{pub, near, spin}
}

func (p path) dial(t *testing.T) *sock.Conn {
	t.Helper()
	c, err := sock.Dial(p.addr, p.spin)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func (p path) probe(t *testing.T, rounds int, timeout time.Duration) (*ping.Session, error) {
	t.Helper()
	return ping.Probe(p.dial(t), ping.Config{Pinned: p.pinned, Rounds: rounds, Timeout: timeout, Secret: secret})
}

func count(s *ping.Session, want ping.Status) int { return bytes.Count(s.Status, []byte{want}) }

// fastest is the quickest valid round.
func fastest(s *ping.Session) time.Duration {
	best := int64(1 << 62)
	for i, st := range s.Status {
		if st == ping.OK {
			best = min(best, s.NS[i])
		}
	}
	return time.Duration(best)
}

func bothWays(t *testing.T, f func(t *testing.T, spin bool)) {
	t.Run("wait", func(t *testing.T) { f(t, false) })
	t.Run("spin", func(t *testing.T) { f(t, true) })
}

func TestHonest(t *testing.T) {
	bothWays(t, func(t *testing.T, spin bool) {
		s, err := build(t, spin, ping.Responder{}, relay.Options{}).probe(t, 2000, time.Second)
		if err != nil {
			t.Fatal(err)
		}
		if count(s, ping.OK) != 2000 || !s.TranscriptOK || s.Late != 0 || s.Problem != "" {
			t.Fatalf("%d of 2000 valid, transcript %v, late %d, %q", count(s, ping.OK), s.TranscriptOK, s.Late, s.Problem)
		}
		// The released random number gives back the very challenges the responder signed, and no other number does.
		if !bytes.Equal(ping.Transcript(secret, s.ID, 2000), s.Transcript) || bytes.Equal(ping.Transcript([32]byte{1}, s.ID, 2000), s.Transcript) {
			t.Fatal("the challenges do not come from the random number")
		}
	})
}

func TestWrongLongTermKey(t *testing.T) {
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	bothWays(t, func(t *testing.T, spin bool) {
		s, err := build(t, spin, ping.Responder{Key: other}, relay.Options{}).probe(t, 10, time.Second)
		if !errors.Is(err, ping.ErrHandshake) || s != nil {
			t.Fatalf("a responder with another key got a session: %v", err)
		}
	})
}

func TestWrongSessionKey(t *testing.T) {
	bothWays(t, func(t *testing.T, spin bool) {
		s, err := build(t, spin, ping.Responder{BreakSessionKey: true}, relay.Options{}).probe(t, 200, time.Second)
		if err != nil {
			t.Fatal(err)
		}
		// The responder signs the challenges it saw, and it did see them. It is its answers that are all refused.
		if count(s, ping.Bad) != 200 || !s.TranscriptOK {
			t.Fatalf("%d of 200 refused, transcript %v", count(s, ping.Bad), s.TranscriptOK)
		}
	})
}

// A cheating relay tampers with every tenth round. Exactly those rounds must fail.
func TestCheatingRelay(t *testing.T) {
	for _, cheat := range relay.Cheats {
		t.Run(cheat, func(t *testing.T) {
			bothWays(t, func(t *testing.T, spin bool) {
				s, err := build(t, spin, ping.Responder{}, relay.Options{Cheat: cheat}).probe(t, 500, time.Second)
				if err != nil {
					t.Fatal(err)
				}
				for i, st := range s.Status {
					want := ping.OK
					if i%relay.Every == relay.Every-1 {
						want = ping.Bad
					}
					if st != want {
						t.Fatalf("round %d ended %q, want %q", i, st, want)
					}
				}
				// Only a changed challenge reaches the responder, so only that one breaks the transcript.
				if s.TranscriptOK != (cheat != "challenge") {
					t.Fatalf("transcript %v, %q", s.TranscriptOK, s.Problem)
				}
			})
		})
	}
}

// Holding answers back can only add time: every valid round takes at least the delay.
func TestDelayOnlyAdds(t *testing.T) {
	bothWays(t, func(t *testing.T, spin bool) {
		before := time.Duration(0)
		for _, d := range []time.Duration{0, time.Millisecond, 3 * time.Millisecond, 10 * time.Millisecond} {
			s, err := build(t, spin, ping.Responder{}, relay.Options{Delay: d}).probe(t, 150, time.Second)
			if err != nil {
				t.Fatal(err)
			}
			got := fastest(s)
			if count(s, ping.OK) != 150 || got < d || got <= before {
				t.Fatalf("delay %v: %d valid, fastest %v, before it %v", d, count(s, ping.OK), got, before)
			}
			t.Logf("delay %v: fastest round %v", d, got)
			before = got
		}
	})
}

// Answers that come after their round has timed out are recorded as timeouts and never count for a later round.
func TestTimeoutsAreRecorded(t *testing.T) {
	bothWays(t, func(t *testing.T, spin bool) {
		s, err := build(t, spin, ping.Responder{}, relay.Options{Delay: 25 * time.Millisecond}).probe(t, 20, 10*time.Millisecond)
		if err != nil {
			t.Fatal(err)
		}
		if count(s, ping.Timeout) != 20 || s.Late == 0 {
			t.Fatalf("status %s, late %d", s.Status, s.Late)
		}
		for i, ns := range s.NS {
			if ns < int64(10*time.Millisecond) {
				t.Fatalf("round %d timed out after only %v", i, time.Duration(ns))
			}
		}
		if !s.TranscriptOK {
			t.Fatal(s.Problem)
		}
	})
}

// A relay sees every byte. The session key is not among them, and no challenge appears twice.
func TestWhatTheRelaySees(t *testing.T) {
	var mu sync.Mutex
	var seen []byte
	tap := func(b []byte) { mu.Lock(); seen = append(seen, b...); mu.Unlock() }
	p := build(t, false, ping.Responder{}, relay.Options{Tap: tap})
	key, err := ping.SessionKey(p.dial(t), p.pinned)
	if err != nil {
		t.Fatal(err)
	}
	if mu.Lock(); len(seen) != ping.HelloLen+ping.HelloReplyLen || bytes.Contains(seen, key[:]) {
		t.Fatal("the relay saw something other than the handshake, or saw the key")
	}
	seen = nil
	mu.Unlock()

	const rounds = 1000
	p = build(t, false, ping.Responder{}, relay.Options{Tap: tap})
	if _, err := p.probe(t, rounds, time.Second); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	var asked []string
	for at := ping.HelloLen + ping.HelloReplyLen; at+ping.FrameLen <= len(seen); at += ping.FrameLen {
		if f := seen[at : at+ping.FrameLen]; f[0] == 'C' {
			asked = append(asked, string(f[8:]))
		}
	}
	if bytes.Contains(seen, secret[:]) {
		t.Fatal("the relay saw the random number")
	}
	slices.Sort(asked)
	if len(asked) != rounds || len(slices.Compact(asked)) != rounds {
		t.Fatalf("%d challenges, some of them twice", len(asked))
	}
}

func TestRoundsAllocateNothing(t *testing.T) {
	bothWays(t, func(t *testing.T, spin bool) {
		const rounds = 5000
		p := build(t, spin, ping.Responder{}, relay.Options{})
		allocs, s, err := ping.RoundAllocs(p.dial(t), p.pinned, rounds)
		if err != nil || count(s, ping.OK) != rounds {
			t.Fatal(err, count(s, ping.OK))
		}
		// The count takes in the test's own relay and responder and the runtime's housekeeping, so a handful is allowed.
		// One allocation a round would be 5,000.
		t.Logf("%d allocations in %d rounds", allocs, rounds)
		if allocs > 50 {
			t.Fatalf("%d allocations in %d rounds", allocs, rounds)
		}
	})
}
