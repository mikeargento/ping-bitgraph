package spdm_test

import (
	"bytes"
	"crypto/rand"
	"errors"
	"strings"
	"testing"
	"time"

	"pingtiming/internal/nvlink"
	"pingtiming/internal/spdm"
	"pingtiming/internal/spdm/gputest"
)

var framer = spdm.Framer{Frame: nvlink.Frame, Open: nvlink.Open}
var now = time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)

func config(g *gputest.GPU) spdm.Config {
	c := spdm.Config{Profile: g.Profile, Roots: [][32]byte{g.Root}, Now: now, Rand: rand.Reader}
	rand.Read(c.Random[:])
	return c
}

// The session opens, in seven frames each way as on a real GPU, and both ends hold the same export secret.
func TestSession(t *testing.T) {
	g := gputest.New(now, gputest.Faults{})
	cfg := config(g)
	s, err := spdm.Connect(g, framer, cfg)
	if err != nil {
		t.Fatal(err)
	}
	export, err := s.ExportMasterSecret()
	if err != nil || len(export) != 48 || !bytes.Equal(export, g.Export()) {
		t.Fatalf("the two ends disagree on the export secret: %x and %x, %v", export, g.Export(), err)
	}
	if _, err := s.ExportMasterSecret(); err == nil {
		t.Fatal("the export secret could be taken twice")
	}
	if len(g.Chain) < 1500 || g.Frames != 7 || s.ID != 0x1234ffff || s.SecuredVersion != 0x1100 || len(s.GPUCerts) != 2 || !bytes.Equal(s.Chain, g.Chain) {
		t.Fatalf("%d frames, session %08x, secured version %04x, %d certificates", g.Frames, s.ID, s.SecuredVersion, len(s.GPUCerts))
	}
	// The requester's 32 bytes are in what the GPU signed, and a reader can check that with the result alone.
	leaf := s.GPUCerts[len(s.GPUCerts)-1]
	if !bytes.Contains(s.Exchange, cfg.Random[:]) || !spdm.CheckSigned(s.Chain, s.Exchange, s.Signature, leaf) {
		t.Fatal("the recorded exchange does not check")
	}
	for name, x := range map[string][3][]byte{
		"another chain":     {flip(s.Chain, 60), s.Exchange, s.Signature},
		"another random":    {s.Chain, flip(s.Exchange, bytes.Index(s.Exchange, cfg.Random[:])), s.Signature},
		"another signature": {s.Chain, s.Exchange, flip(s.Signature, 5)},
		"half an exchange":  {s.Chain, s.Exchange[:20], s.Signature},
	} {
		if spdm.CheckSigned(x[0], x[1], x[2], leaf) {
			t.Errorf("%s: checked", name)
		}
	}
	// Two sessions never share a secret.
	g2 := gputest.New(now, gputest.Faults{})
	s2, err := spdm.Connect(g2, framer, config(g2))
	if err != nil {
		t.Fatal(err)
	}
	if e2, _ := s2.ExportMasterSecret(); bytes.Equal(e2, export) {
		t.Fatal("two sessions with one secret")
	}
}

func flip(b []byte, at int) []byte {
	c := bytes.Clone(b)
	c[at] ^= 1
	return c
}

// A GPU that is not as NVIDIA's driver requires, or is not NVIDIA's, gets no session.
func TestRefused(t *testing.T) {
	for name, k := range map[string]struct {
		f    gputest.Faults
		want string
	}{
		"no SPDM 1.1":                     {gputest.Faults{NoVersion11: true}, "does not offer SPDM 1.1"},
		"a capability missing":            {gputest.Faults{Caps: 0x73F2 &^ 0x40}, "capabilities"},
		"a handshake in the clear":        {gputest.Faults{Caps: 0x73F2 | 0x8000}, "capabilities"},
		"another hash":                    {gputest.Faults{Hash: 1}, "hash"},
		"asks the host to prove itself":   {gputest.Faults{MutualAuth: true}, "prove who it is"},
		"signs with another key":          {gputest.Faults{BadSignature: true}, "signature"},
		"a wrong proof of the secret":     {gputest.Faults{BadProof: true}, "proof"},
		"an error to the version request": {gputest.Faults{ErrorAt: 0x84}, "error"},
		"an error to the key exchange":    {gputest.Faults{ErrorAt: 0xE4}, "error"},
		"an error to a certificate block": {gputest.Faults{ErrorAt: 0x82}, "error"},
		"FINISH answered outside":         {gputest.Faults{FinishInClear: true}, "outside the session"},
		"a certificate that may not sign": {gputest.Faults{LeafNotCA: true}, "not signed by the one before"},
		"a certificate that has run out":  {gputest.Faults{Expired: true}, "not valid at"},
		"certificates from another root":  {gputest.Faults{OtherRoot: true}, "not signed by the one before"},
		"a critical extension not known":  {gputest.Faults{Critical: true}, "critical extension"},
	} {
		g := gputest.New(now, k.f)
		s, err := spdm.Connect(g, framer, config(g))
		if s != nil || !errors.Is(err, spdm.ErrRefused) || !strings.Contains(err.Error(), k.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A GPU that names no secured-message version is still a GPU.
	g := gputest.New(now, gputest.Faults{NoOpaque: true})
	if s, err := spdm.Connect(g, framer, config(g)); err != nil || s.SecuredVersion != 0 {
		t.Errorf("no opaque data: %v", err)
	}
}

// The timer decides which roots it takes. The request's profile cannot bring its own.
func TestRoots(t *testing.T) {
	g, other := gputest.New(now, gputest.Faults{}), gputest.New(now, gputest.Faults{})
	for name, edit := range map[string]func(*spdm.Config){
		"no roots":                    func(c *spdm.Config) { c.Roots = nil },
		"another root pinned":         func(c *spdm.Config) { c.Roots = [][32]byte{other.Root} },
		"another profile":             func(c *spdm.Config) { c.Profile = other.Profile; c.Roots = [][32]byte{other.Root} },
		"another root in the profile": func(c *spdm.Config) { c.Profile.Root = other.Profile.Root },
		"an intermediate missing":     func(c *spdm.Config) { c.Profile.Intermediates = c.Profile.Intermediates[:1] },
		"intermediates swapped": func(c *spdm.Config) {
			c.Profile.Intermediates = [][]byte{c.Profile.Intermediates[1], c.Profile.Intermediates[0]}
		},
		"before the certificates begin": func(c *spdm.Config) { c.Now = now.Add(-2 * time.Hour) },
		"after they end":                func(c *spdm.Config) { c.Now = now.Add(48 * time.Hour) },
	} {
		c := config(g)
		edit(&c)
		if s, err := spdm.Connect(g, framer, c); s != nil || !errors.Is(err, spdm.ErrRefused) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// meddler stands between the timer and the GPU, as a host's relay does, and changes one byte of one frame.
type meddler struct {
	g           *gputest.GPU
	frame, at   int
	answer      bool
	n           int
	changed     bool
	frameLength int
}

func (m *meddler) Exchange(frame []byte) ([]byte, error) {
	m.n++
	if m.n == m.frame && !m.answer {
		m.frameLength = len(frame)
		if m.at < len(frame) {
			frame, m.changed = flip(frame, m.at), true
		}
	}
	answer, err := m.g.Exchange(frame)
	if err == nil && m.n == m.frame && m.answer {
		m.frameLength = len(answer)
		if m.at < len(answer) {
			answer, m.changed = flip(answer, m.at), true
		}
	}
	return answer, err
}

// Whatever a relay changes, in either direction, there is no session: every byte of every message is under the GPU's
// signature or one of the two proofs. The one exception is in fetching the certificates, where a few bytes decide only
// how the chain is cut into blocks. The chain itself is hashed whole, so even then the timer ends up holding the GPU's
// own chain and the GPU's own secret, or nothing.
func TestRelayCannotChangeAnything(t *testing.T) {
	opened := 0
	g := gputest.New(now, gputest.Faults{})
	for frame := 1; frame <= 7; frame++ {
		for _, answer := range []bool{false, true} {
			for at := 12; ; at++ { // past the frame's own header, which the framing checks
				g.Restart()
				m := &meddler{g: g, frame: frame, at: at, answer: answer}
				s, err := spdm.Connect(m, framer, config(g))
				if !m.changed {
					if at == 12 {
						t.Fatalf("frame %d was never seen", frame)
					}
					break
				}
				if err != nil {
					continue
				}
				export, _ := s.ExportMasterSecret()
				if fetching := frame == 4 || frame == 5; !fetching || !bytes.Equal(export, g.Export()) || !bytes.Equal(s.Chain, g.Chain) {
					t.Errorf("frame %d, answer %v, byte %d of %d: a session opened", frame, answer, at, m.frameLength)
				}
				opened++
			}
		}
	}
	t.Logf("%d changes went through, all while fetching certificates, none changing what the timer holds", opened)
}
