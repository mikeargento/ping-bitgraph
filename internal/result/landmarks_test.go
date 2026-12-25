package result

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"pingtiming/internal/bitgraph"
	"pingtiming/internal/sock"
	"pingtiming/internal/spdm/gputest"
)

// marked is a request for the chip of one set of responders, with the chips of two more sets as landmarks.
func marked(t *testing.T) (req Request, timed chip, marks []chip) {
	t.Helper()
	a, b, c := chips(t), chips(t), chips(t)
	timed, marks = a["chip"], []chip{b["chip"], c["chip"]}
	req = Request{Chip: timed.Key, Dial: timed.Dial, Rounds: 200, TimeoutMS: 1000, LandmarkRounds: 100}
	for _, m := range marks {
		req.Landmarks = append(req.Landmarks, LandmarkRequest{Key: m.Key, Dial: m.Dial})
	}
	return req, timed, marks
}

// One test, one BitGraph: every landmark's distance, then the chip's, all after one TOT.
func TestLandmarks(t *testing.T) {
	b := newBench(t)
	req, timed, marks := marked(t)
	// Two more that give nothing: one that is not there, and one that holds another key.
	other := chips(t)
	req.Landmarks = append(req.Landmarks,
		LandmarkRequest{Key: other["nowhere"].Key, Dial: other["nowhere"].Dial},
		LandmarkRequest{Key: other["impostor"].Key, Dial: other["impostor"].Dial})
	file, r, err := Test(b.line, nil, req)
	if err != nil {
		t.Fatal(err)
	}
	c := b.must(t, file, marshal(t, r))
	if c.Count != 1 || c.Chip != timed.Key || c.Valid != 200 || c.FarthestM == 0 || len(c.Landmarks) != 4 {
		t.Fatalf("%+v", c.Result)
	}
	for i, l := range c.Landmarks[:2] {
		if l.Key != marks[i].Key || l.Rounds != 100 || l.Valid != 100 || l.FastestNS <= 0 || l.FarthestM != Farthest(l.FastestNS) || !l.TranscriptOK || l.Problem != "" {
			t.Fatalf("landmark %d: %+v", i+1, l)
		}
	}
	// A landmark that fails says why and gives no distance, and the chip is timed all the same.
	for i, why := range map[int]string{2: "cannot connect", 3: "the chip's key"} {
		if l := c.Landmarks[i]; l.FastestNS != 0 || l.FarthestM != 0 || l.Valid != 0 || !strings.Contains(l.Problem, why) {
			t.Fatalf("landmark %d: %+v", i+1, l)
		}
	}
	// Each part has challenges of its own: no session's transcript is another's.
	seen := map[string]bool{c.Transcript: true}
	for _, l := range c.Landmarks[:2] {
		if seen[l.Transcript] {
			t.Fatal("two parts of one test shared their challenges")
		}
		seen[l.Transcript] = true
	}
	// The chip's challenges come from the TOT and the landmarks. Without the landmarks they would be others.
	if chipSecret(c.Nonce, c.Landmarks) == c.Nonce || chipSecret(c.Nonce, c.Landmarks) == chipSecret(c.Nonce, c.Landmarks[:1]) ||
		landmarkSecret(c.Nonce, 0) == landmarkSecret(c.Nonce, 1) || landmarkSecret(c.Nonce, 0) == c.Nonce {
		t.Fatal("the secrets of a test's parts are not all different")
	}
	if chipSecret(c.Nonce, nil) != c.Nonce {
		t.Fatal("with no landmarks the chip's challenges are made from the TOT's number alone")
	}
}

// A request that gets its landmarks wrong is turned away before a TOT is drawn.
func TestBadLandmarksTakeNoCount(t *testing.T) {
	b := newBench(t)
	good, timed, marks := marked(t)
	for name, edit := range map[string]func(*Request){
		"nine landmarks": func(q *Request) {
			for len(q.Landmarks) < 9 {
				extra := chips(t)["chip"]
				q.Landmarks = append(q.Landmarks, LandmarkRequest{Key: extra.Key, Dial: extra.Dial})
			}
		},
		"the chip as its own landmark": func(q *Request) { q.Landmarks[1] = LandmarkRequest{Key: timed.Key, Dial: timed.Dial} },
		"a landmark named twice":       func(q *Request) { q.Landmarks[1] = q.Landmarks[0] },
		"a key that needs no secret":   func(q *Request) { q.Landmarks[0].Key = "01" + strings.Repeat("00", 31) },
		"a key that is not hex":        func(q *Request) { q.Landmarks[0].Key = "landmark" },
		"a landmark with no address":   func(q *Request) { q.Landmarks[1].Dial = "" },
		"no rounds for the landmarks":  func(q *Request) { q.LandmarkRounds = 0 },
		"rounds, and no landmarks":     func(q *Request) { q.Landmarks = nil },
	} {
		q := good
		q.Landmarks = slices.Clone(good.Landmarks)
		edit(&q)
		if _, r, err := Test(b.line, nil, q); err == nil || r != nil {
			t.Errorf("%s: got a receipt", name)
		}
	}
	file, r, err := Test(b.line, nil, good)
	if err != nil {
		t.Fatal(err)
	}
	if c := b.must(t, file, marshal(t, r)); c.Count != 1 || len(c.Landmarks) != len(marks) {
		t.Fatal(c.Count)
	}
}

// Even from the right enclave, what a file says of its landmarks has to agree with itself, with its TOT, and with the
// chip's part, which was made from it. Each of these gets a BitGraph that holds.
func TestBoundLandmarkNonsenseIsRefused(t *testing.T) {
	b := newBench(t)
	req, _, _ := marked(t)
	oldFile, _, err := Test(b.line, nil, req)
	if err != nil {
		t.Fatal(err)
	}
	var before Result
	json.Unmarshal(oldFile, &before)
	slowest := func(l *Landmark) int { // a round that is not the fastest, so the sums do not change with it
		for i, ns := range l.NS {
			if ns != l.FastestNS {
				return i
			}
		}
		return 0
	}
	for _, k := range []struct {
		name, want string
		edit       func(*Result)
	}{
		{"untouched", "", func(*Result) {}},
		{"a landmark closer than its fastest round", "landmark 1: the time given is not the fastest", func(r *Result) { r.Landmarks[0].FarthestM-- }},
		{"a landmark's round dropped", "landmark 2: rounds are missing", func(r *Result) {
			r.Landmarks[1].NS, r.Landmarks[1].Status = r.Landmarks[1].NS[1:], r.Landmarks[1].Status[1:]
		}},
		{"a landmark from another test", "landmark 1: the challenges were not made from this TOT", func(r *Result) { r.Landmarks[0] = before.Landmarks[0] }},
		{"the landmarks in another order", "landmark 1: the challenges were not made from this TOT", func(r *Result) {
			r.Landmarks[0], r.Landmarks[1] = r.Landmarks[1], r.Landmarks[0]
		}},
		{"another key on a landmark's rounds", "landmark 2: the landmark did not sign", func(r *Result) { r.Landmarks[1].Key = before.Chip }},
		{"a landmark there twice", "landmark 2: its key is not a key, or is there twice", func(r *Result) { r.Landmarks[1].Key = r.Landmarks[0].Key }},
		{"the chip as its own landmark", "its own landmark", func(r *Result) { r.Chip = r.Landmarks[0].Key }},
		// What ties the two parts together: the chip's challenges were made from all the landmarks showed.
		{"a landmark left out", "not made from this TOT and these landmarks", func(r *Result) { r.Landmarks = r.Landmarks[:1] }},
		{"no landmarks at all", "not made from this TOT and these landmarks", func(r *Result) { r.Landmarks = nil }},
		{"one time of one landmark's round changed", "not made from this TOT and these landmarks", func(r *Result) {
			l := &r.Landmarks[0]
			l.NS[slowest(l)] += 1000
		}},
		{"a landmark's rounds said to have failed", "not made from this TOT and these landmarks", func(r *Result) {
			l := &r.Landmarks[1]
			l.TranscriptOK, l.FastestNS, l.FarthestM = false, 0, 0
		}},
		{"another key on a landmark that never answered", "not made from this TOT and these landmarks", func(r *Result) {
			r.Landmarks[2].Key = before.Chip
		}},
		{"another reason on a landmark that never answered", "not made from this TOT and these landmarks", func(r *Result) {
			r.Landmarks[2].Problem = "it was asleep"
		}},
		{"a late answer said of a landmark", "not made from this TOT and these landmarks", func(r *Result) { r.Landmarks[0].Late++ }},
		{"a valid round of a landmark said to be wrong", "not made from this TOT and these landmarks", func(r *Result) {
			l := &r.Landmarks[0]
			status := []byte(l.Status)
			status[slowest(l)] = 'b'
			l.Status, l.Valid = string(status), l.Valid-1
		}},
		{"a session said of a landmark that never answered", "not made from this TOT and these landmarks", func(r *Result) {
			r.Landmarks[2].SessionID = before.SessionID
		}},
		{"a transcript said of a landmark that never answered", "not made from this TOT and these landmarks", func(r *Result) {
			r.Landmarks[2].Transcript = before.Transcript
		}},
		{"a signature said of a landmark that never answered", "not made from this TOT and these landmarks", func(r *Result) {
			r.Landmarks[2].TranscriptSig = before.TranscriptSig
		}},
		{"other rounds said of a landmark that never answered", "not made from this TOT and these landmarks", func(r *Result) {
			r.Landmarks[2].Rounds = 7
		}},
		{"a ninth landmark", "too many landmarks", func(r *Result) {
			for len(r.Landmarks) < 9 {
				r.Landmarks = append(r.Landmarks, r.Landmarks[0])
			}
		}},
		{"landmarks in a file of the format before", "not a ping result", func(r *Result) { r.Version, r.Target = versionNamed, "chip" }},
	} {
		t.Run(k.name, func(t *testing.T) {
			req, _, _ := marked(t)
			// A third landmark that is not there: it gives no distance, and what is said of it still counts.
			nowhere := chips(t)["nowhere"]
			req.Landmarks = append(req.Landmarks, LandmarkRequest{Key: nowhere.Key, Dial: nowhere.Dial})
			// The same steps as Test, with one thing wrong just before the file is bound.
			file, receipt, err := b.line.Make(func(h bitgraph.Hidden) ([]byte, error) {
				key, _ := hex32(req.Chip)
				addr, _ := sock.Parse(req.Dial)
				marks, err := readLandmarks(req, key[:])
				if err != nil {
					return nil, err
				}
				r := Result{Version: Version, Chip: req.Chip, Rounds: req.Rounds, Mode: "wait", TimeoutMS: req.TimeoutMS}
				r.AttestDrawnB64, _ = h.Attest(drawnData(h.Hash))
				start := sock.Now()
				r.Landmarks = measureLandmarks(marks, h.Nonce, req)
				r.Problem = r.measure(addr, key[:], chipSecret(h.Nonce, r.Landmarks), req)
				r.AttestDoneB64, _ = h.Attest(doneData(h.Hash))
				r.ClockCheckNS = sock.Now() - start
				r.Valid, r.FastestNS, r.FarthestM = r.sums()
				if r.Valid != req.Rounds || r.Landmarks[0].Valid != 100 || r.Landmarks[1].Valid != 100 || r.Landmarks[2].Valid != 0 {
					t.Fatalf("the honest test did not run: %q", r.Problem)
				}
				k.edit(&r)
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

// A GPU after landmarks: the 32 bytes the GPU signs, and every nonce, are made from the TOT and what the landmarks showed.
func TestGPUAfterLandmarks(t *testing.T) {
	b, x := newBench(t), newRig(t, gputest.Faults{}, gputest.Host{Channel: 8})
	marks := []chip{chips(t)["chip"], chips(t)["chip"]}
	for _, m := range marks {
		x.req.Landmarks = append(x.req.Landmarks, LandmarkRequest{Key: m.Key, Dial: m.Dial})
	}
	x.req.LandmarkRounds = 50
	file, receipt := x.test(t, b)
	c, err := Check(file, receipt, b.rules, x.roots)
	if err != nil {
		t.Fatal(err)
	}
	if c.Valid != 100 || len(c.Landmarks) != 2 || c.Landmarks[0].Valid != 50 || c.Landmarks[1].FarthestM == 0 || x.gpu.Opened != 100 {
		t.Fatalf("%d valid, landmarks %+v", c.Valid, c.Landmarks)
	}

	// The same test with a landmark's record changed before the bind: the GPU's signed exchange no longer follows from it.
	y := newRig(t, gputest.Faults{}, gputest.Host{Channel: 8})
	y.req.Landmarks, y.req.LandmarkRounds = x.req.Landmarks, 50
	file2, receipt2, err := b.line.Make(func(h bitgraph.Hidden) ([]byte, error) {
		session, _ := sock.Parse(y.req.GPU.Session)
		rounds, _ := sock.Parse(y.req.Dial)
		marks, _ := readLandmarks(y.req, nil)
		r := Result{Version: Version, Rounds: 100, Mode: "wait", TimeoutMS: 500, NS: []int64{},
			GPU: &GPUResult{Root: y.req.GPU.Root, Intermediates: y.req.GPU.Intermediates, Channel: 8}}
		r.AttestDrawnB64, _ = h.Attest(drawnData(h.Hash))
		start := sock.Now()
		r.Landmarks = measureLandmarks(marks, h.Nonce, y.req)
		r.Problem = r.measureGPU(session, rounds, y.roots, chipSecret(h.Nonce, r.Landmarks), y.req)
		r.AttestDoneB64, _ = h.Attest(doneData(h.Hash))
		r.ClockCheckNS = sock.Now() - start
		r.Valid, r.FastestNS, r.FarthestM = r.sums()
		if r.Valid != 100 {
			t.Fatalf("the honest test did not run: %q", r.Problem)
		}
		r.Landmarks = r.Landmarks[:1]
		return json.Marshal(r)
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Check(file2, marshal(t, receipt2), b.rules, y.roots); err == nil || !strings.Contains(err.Error(), "not made from this TOT") {
		t.Fatalf("a GPU's result with a landmark left out: %v", err)
	}
}

// PING_FIXTURES is a folder to write one test with landmarks into, with what a checker in another language needs to
// check it: the result, its receipt, the stand-in hardware's root and the image's fingerprint. The result holds two
// landmarks that answer and one that is not there.
func TestLandmarkFixture(t *testing.T) {
	dir := os.Getenv("PING_FIXTURES")
	if dir == "" {
		t.Skip("PING_FIXTURES is not set")
	}
	b := newBench(t)
	req, _, _ := marked(t)
	nowhere := chips(t)["nowhere"]
	req.Landmarks = append(req.Landmarks, LandmarkRequest{Key: nowhere.Key, Dial: nowhere.Dial})
	file, r, err := Test(b.line, nil, req)
	if err != nil {
		t.Fatal(err)
	}
	receipt := marshal(t, r)
	b.must(t, file, receipt)
	for name, content := range map[string][]byte{
		"landmarks.json": file, "landmarks.json.bitgraph.json": receipt, "root.der": b.hw.Root, "pcr0.txt": []byte(b.rules.PCR0),
	} {
		if err := os.WriteFile(filepath.Join(dir, name), content, 0o644); err != nil {
			t.Fatal(err)
		}
	}
}
