package result

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"pingtiming/internal/bitgraph"
	"pingtiming/internal/nvkeys"
	"pingtiming/internal/sock"
	"pingtiming/internal/spdm/gputest"
)

// rig is a stand-in GPU with its host: a relay for the session and a runner for the rounds, each on a loopback port.
type rig struct {
	gpu   *gputest.GPU
	relay *gputest.Relay
	host  *gputest.Host
	roots [][32]byte
	req   Request
	done  sync.WaitGroup
}

func newRig(t *testing.T, f gputest.Faults, host gputest.Host) *rig {
	t.Helper()
	g := gputest.New(time.Now(), f)
	host.GPU = g
	x := &rig{gpu: g, relay: &gputest.Relay{GPU: g}, host: &host, roots: [][32]byte{g.Root}}
	listen := func(serve func(*sock.Conn) error) string {
		l, err := sock.Listen(sock.Addr{IP: [4]byte{127, 0, 0, 1}})
		if err != nil {
			t.Fatal(err)
		}
		x.done.Add(1)
		go func() {
			defer x.done.Done()
			defer l.Close()
			if c, err := l.Accept(false); err == nil {
				serve(c)
				c.Close()
			}
		}()
		return fmt.Sprintf("tcp:127.0.0.1:%d", l.Port())
	}
	x.req = Request{Rounds: 100, TimeoutMS: 500, GPU: &GPURequest{
		Root: g.Profile.Root, Intermediates: g.Profile.Intermediates, Channel: 8,
	}}
	x.req.GPU.Session = listen(x.relay.Serve)
	x.req.Dial = listen(host.Serve)
	return x
}

func (x *rig) test(t *testing.T, b *bench) (file, receipt []byte) {
	t.Helper()
	file, r, err := Test(b.line, x.roots, x.req)
	if err != nil {
		t.Fatal(err)
	}
	return file, marshal(t, r)
}

// One test of a GPU: a session, the host's keys but one, the rounds, and one BitGraph that a reader can check.
func TestGPU(t *testing.T) {
	b, x := newBench(t), newRig(t, gputest.Faults{}, gputest.Host{Channel: 8})
	file, receipt := x.test(t, b)
	c, err := Check(file, receipt, b.rules, x.roots)
	if err != nil {
		t.Fatal(err)
	}
	if c.Count != 1 || c.Valid != 100 || c.FarthestM == 0 || c.Problem != "" || len(c.Chip) != 64 || c.GPU.Channel != 8 {
		t.Fatalf("%d valid, %q", c.Valid, c.Problem)
	}
	if x.gpu.Opened != 100 || len(x.relay.Package) != nvkeys.PackageSize || x.relay.NoKey {
		t.Fatalf("the GPU opened %d nonces, and its host was given %d bytes", x.gpu.Opened, len(x.relay.Package))
	}
	// The host was given neither the session's secret nor the one key.
	if bytes.Contains(x.relay.Package, x.gpu.Export()[:32]) || bytes.Contains(x.relay.Package, hostToGPU(x.gpu, 8)) {
		t.Fatal("the host was given a secret")
	}
	// Nothing in the file is a secret either.
	for _, secret := range [][]byte{x.gpu.Export(), x.gpu.Export()[:32], hostToGPU(x.gpu, 8)} {
		var r Result
		json.Unmarshal(file, &r)
		if bytes.Contains(r.GPU.Exchange, secret) || bytes.Contains(r.GPU.Chain, secret) {
			t.Fatal("the result holds a secret")
		}
	}
	// A reader who trusts other roots, or none, does not take it.
	other := gputest.New(time.Now(), gputest.Faults{})
	for name, roots := range map[string][][32]byte{"no roots": nil, "another root": {other.Root}} {
		if _, err := Check(file, receipt, b.rules, roots); err == nil || !strings.Contains(err.Error(), "root") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func hostToGPU(g *gputest.GPU, channel uint32) []byte { k := g.Channel(channel).HostToGPU; return k[:] }

// A test that fails after its TOT is drawn is bound, with the reason and no distance, and the host is given no key.
func TestGPUFailuresAreBound(t *testing.T) {
	for name, k := range map[string]struct {
		faults gputest.Faults
		host   gputest.Host
		edit   func(*rig)
		why    string
		noKey  bool
	}{
		"a GPU that signs with another key":    {faults: gputest.Faults{BadSignature: true}, why: "signature", noKey: true},
		"certificates from another root":       {faults: gputest.Faults{OtherRoot: true}, why: "not signed by the one before", noKey: true},
		"a Hopper's question":                  {faults: gputest.Faults{MutualAuth: true}, why: "prove who it is", noKey: true},
		"another GPU than the one named":       {edit: func(x *rig) { x.req.Chip = strings.Repeat("ab", 32) }, why: "another GPU answered", noKey: true},
		"a driver that does not take its keys": {edit: func(x *rig) { x.relay.Refuse = true }, why: "did not take its keys"},
		"a host that answers for the GPU":      {host: gputest.Host{Cheat: "guess"}},
		"rounds on another channel":            {host: gputest.Host{Channel: 9}},
	} {
		t.Run(name, func(t *testing.T) {
			b := newBench(t)
			if k.host.Channel == 0 {
				k.host.Channel = 8
			}
			x := newRig(t, k.faults, k.host)
			if k.edit != nil {
				k.edit(x)
			}
			x.req.Rounds = 5
			if k.why != "" { // the rounds never begin, so nothing will dial the runner
				x.req.Dial = "tcp:127.0.0.1:1"
			}
			file, receipt := x.test(t, b)
			c, err := Check(file, receipt, b.rules, x.roots)
			if err != nil {
				t.Fatal(err)
			}
			if c.Count != 1 || c.Valid != 0 || c.FastestNS != 0 || c.FarthestM != 0 || !strings.Contains(c.Problem, k.why) || x.relay.NoKey != k.noKey {
				t.Fatalf("%d valid, %d m, %q, told no key %v", c.Valid, c.FarthestM, c.Problem, x.relay.NoKey)
			}
			if k.noKey && (len(c.GPU.Chain) != 0 || len(c.GPU.Exchange) != 0) {
				t.Fatal("a session that failed left its exchange in the file")
			}
		})
	}
}

// A request that cannot be right is turned away before a TOT is drawn, so it takes no count.
func TestBadGPURequestTakesNoCount(t *testing.T) {
	b, x := newBench(t), newRig(t, gputest.Faults{}, gputest.Host{Channel: 8})
	other := gputest.New(time.Now(), gputest.Faults{})
	for name, edit := range map[string]func(*Request, *[][32]byte){
		"a root the enclave was not built with": func(q *Request, _ *[][32]byte) { q.GPU.Root = other.Profile.Root },
		"an enclave built with no root":         func(_ *Request, roots *[][32]byte) { *roots = nil },
		"channel 32":                            func(q *Request, _ *[][32]byte) { q.GPU.Channel = 32 },
		"five intermediates":                    func(q *Request, _ *[][32]byte) { q.GPU.Intermediates = make([][]byte, 5) },
		"an empty intermediate":                 func(q *Request, _ *[][32]byte) { q.GPU.Intermediates = [][]byte{nil} },
		"no relay":                              func(q *Request, _ *[][32]byte) { q.GPU.Session = "" },
		"no runner":                             func(q *Request, _ *[][32]byte) { q.Dial = "" },
		"a chip named by a key":                 func(q *Request, _ *[][32]byte) { q.Chip = "not a hash" },
		"a chip named in capitals":              func(q *Request, _ *[][32]byte) { q.Chip = strings.Repeat("AB", 32) },
		"no rounds":                             func(q *Request, _ *[][32]byte) { q.Rounds = 0 },
	} {
		q, roots := x.req, x.roots
		gpu := *x.req.GPU
		q.GPU = &gpu
		edit(&q, &roots)
		if _, r, err := Test(b.line, roots, q); err == nil || r != nil {
			t.Errorf("%s: got a receipt", name)
		}
	}
	file, receipt := x.test(t, b)
	if c, err := Check(file, receipt, b.rules, x.roots); err != nil || c.Count != 1 {
		t.Fatal(err)
	}
}

// Even from the right enclave, a GPU's file has to agree with itself and with its TOT. Each of these gets a BitGraph
// that holds.
func TestBoundGPUNonsenseIsRefused(t *testing.T) {
	b := newBench(t)
	// Another test's file, from the same enclave, to borrow from.
	old := newRig(t, gputest.Faults{}, gputest.Host{Channel: 8})
	oldFile, _ := old.test(t, b)
	var before Result
	json.Unmarshal(oldFile, &before)
	for _, k := range []struct {
		name, want string
		edit       func(*Result)
	}{
		{"untouched", "", func(*Result) {}},
		{"another GPU's name", "names another GPU", func(r *Result) { r.Chip = before.Chip }},
		{"a session from before the TOT", "not made from this TOT", func(r *Result) {
			r.GPU, r.Chip, r.SessionID = before.GPU, before.Chip, before.SessionID
		}},
		{"another test's signature", "did not sign", func(r *Result) { r.GPU.Signature = before.GPU.Signature }},
		{"another GPU's certificates", "the GPU's certificates", func(r *Result) { r.GPU.Chain, r.Chip = before.GPU.Chain, before.Chip }},
		{"rounds of another session", "another session", func(r *Result) { r.SessionID = before.SessionID }},
		{"no session, and rounds all the same", "without a session", func(r *Result) {
			r.GPU.Chain, r.GPU.Exchange, r.GPU.Signature, r.SessionID = nil, nil, nil, ""
		}},
		{"a stand-in's proof beside a GPU's", "not a GPU's result", func(r *Result) { r.TranscriptOK = true }},
		{"a time no round had", "not the fastest", func(r *Result) { r.FastestNS-- }},
		{"a round dropped", "rounds are missing", func(r *Result) { r.NS, r.Status = r.NS[1:], r.Status[1:] }},
		{"a channel that does not exist", "not a GPU's result", func(r *Result) { r.GPU.Channel = 32 }},
	} {
		t.Run(k.name, func(t *testing.T) {
			x := newRig(t, gputest.Faults{}, gputest.Host{Channel: 8})
			x.roots = append(x.roots, old.roots...)
			// The same steps as testGPU, with one thing wrong just before the file is bound.
			file, receipt, err := b.line.Make(func(h bitgraph.Hidden) ([]byte, error) {
				session, _ := sock.Parse(x.req.GPU.Session)
				rounds, _ := sock.Parse(x.req.Dial)
				r := Result{Version: Version, Rounds: 100, Mode: "wait", TimeoutMS: 500, NS: []int64{},
					GPU: &GPUResult{Root: x.req.GPU.Root, Intermediates: x.req.GPU.Intermediates, Channel: 8}}
				r.AttestDrawnB64, _ = h.Attest(drawnData(h.Hash))
				start := sock.Now()
				r.Problem = r.measureGPU(session, rounds, x.roots, h.Nonce, x.req)
				r.AttestDoneB64, _ = h.Attest(doneData(h.Hash))
				r.ClockCheckNS = sock.Now() - start
				r.Valid, r.FastestNS, r.FarthestM = r.sums()
				if r.Valid != 100 {
					t.Fatalf("the honest test did not run: %q", r.Problem)
				}
				k.edit(&r)
				return json.Marshal(r)
			})
			if err != nil {
				t.Fatal(err)
			}
			_, err = Check(file, marshal(t, receipt), b.rules, x.roots)
			if (k.want == "") != (err == nil) || (err != nil && !strings.Contains(err.Error(), k.want)) {
				t.Fatalf("got %v, want %q", err, k.want)
			}
		})
	}
}

// The image is built with NVIDIA's root and no other. A stand-in's root is not among them, so nothing made for these
// tests passes for a GPU outside them.
func TestNvidiaRoots(t *testing.T) {
	if len(NvidiaRoots) != 1 || fmt.Sprintf("%x", NvidiaRoots[0]) != "102bf659d5419614c9d8e6aecebc80454eb26b1df6a769ac720b9a690b167b48" {
		t.Fatalf("%x", NvidiaRoots)
	}
	b, x := newBench(t), newRig(t, gputest.Faults{}, gputest.Host{Channel: 8})
	if _, r, err := Test(b.line, NvidiaRoots, x.req); err == nil || r != nil {
		t.Fatal("a stand-in GPU was taken for NVIDIA's")
	}
	file, receipt := x.test(t, b)
	if _, err := Check(file, receipt, b.rules, NvidiaRoots); err == nil {
		t.Fatal("a stand-in GPU's result was taken for NVIDIA's")
	}
}
