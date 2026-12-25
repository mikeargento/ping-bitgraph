package result

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"pingtiming/internal/bitgraph"
	"pingtiming/internal/nvkeys"
	"pingtiming/internal/nvlink"
	"pingtiming/internal/nvping"
	"pingtiming/internal/ping"
	"pingtiming/internal/sock"
	"pingtiming/internal/spdm"
)

// NvidiaRoots are the SHA-256 hashes of the NVIDIA root certificates a GPU's own certificates may lead to. They are
// part of the measured image: a request brings the certificates, and cannot bring a root of its own.
//
// The one here is "NVIDIA Device Identity CA", a P-384 certificate of 527 bytes, valid from 2021-11-05. It is the
// certificate NVIDIA's driver puts first in every GPU's chain, for Hopper, Blackwell and Rubin alike. Anyone can read
// it out of the driver's public source, github.com/NVIDIA/open-gpu-kernel-modules, where it is the PEM packed in
// src/nvidia/generated/g_bindata_spdmGetBinArchiveL1Certificate_IMPL.c. It was the same in releases 595.58.03,
// 620.85.02 and 621.73.07. Only its hash is kept here.
var NvidiaRoots = [][32]byte{
	hash32("102bf659d5419614c9d8e6aecebc80454eb26b1df6a769ac720b9a690b167b48"),
}

func hash32(s string) [32]byte {
	h, ok := hex32(s)
	if !ok {
		panic("result: a root's hash must be 64 hex characters")
	}
	return h
}

// GPURequest is what a request says about an NVIDIA GPU: the certificates NVIDIA's driver puts in front of the ones
// the GPU sends, where the relay in the GPU's host is, and which channel's key to keep from the host.
type GPURequest struct {
	Root          []byte   `json:"root"`          // NVIDIA's root certificate, in DER
	Intermediates [][]byte `json:"intermediates"` // the family's certificate and the chip's provisioner certificate
	Session       string   `json:"session"`       // where the start-up session's relay listens
	Channel       uint32   `json:"channel"`       // the copy-engine channel the rounds run on, by its place in the seed chain
}

// GPUResult is what a result holds about the GPU: enough for a reader to check its certificates up to NVIDIA's root
// again, and to see that the GPU signed an exchange that holds 32 bytes made from the TOT.
type GPUResult struct {
	Root           []byte   `json:"root"`
	Intermediates  [][]byte `json:"intermediates"`
	Chain          []byte   `json:"chain"`     // the GPU's certificate chain, as it sent it
	Exchange       []byte   `json:"exchange"`  // every message up to the GPU's signature
	Signature      []byte   `json:"signature"` // the GPU's signature over the exchange and the hash of its chain
	Channel        uint32   `json:"channel"`
	SecuredVersion uint16   `json:"securedVersion"`
}

var framer = spdm.Framer{Frame: nvlink.Frame, Open: nvlink.Open}

const (
	sessionPatience = 10 * time.Second  // for each answer of the start-up session
	startPatience   = 180 * time.Second // for the GPU to start and its host's runner to come up, once it has its keys
	roundGap        = 100 * time.Microsecond
	maxCert         = 8192
)

func chipOf(firstCert []byte) string { h := sha256.Sum256(firstCert); return hex.EncodeToString(h[:]) }

// testGPU runs one test of one GPU and makes one BitGraph of it. As with a stand-in, a test that fails after its TOT
// is drawn is bound too.
func testGPU(l *bitgraph.Line, roots [][32]byte, req Request) ([]byte, *bitgraph.Receipt, error) {
	// Everything a request can get wrong is refused here, before a TOT is drawn.
	g := req.GPU
	if req.Chip != "" {
		if _, ok := hex32(req.Chip); !ok || req.Chip != strings.ToLower(req.Chip) {
			return nil, nil, errors.New("a GPU is named by the SHA-256 of its first certificate, in lowercase hex")
		}
	}
	pinned := false
	for _, r := range roots {
		pinned = pinned || sha256.Sum256(g.Root) == r
	}
	if !pinned {
		return nil, nil, errors.New("the root certificate is not one this enclave was built with")
	}
	if len(g.Root) > maxCert || len(g.Intermediates) > 4 || g.Channel >= nvkeys.MaxChannels {
		return nil, nil, errors.New("the GPU's certificates or channel are out of range")
	}
	for _, c := range g.Intermediates {
		if len(c) == 0 || len(c) > maxCert {
			return nil, nil, errors.New("the GPU's certificates or channel are out of range")
		}
	}
	session, err := sock.Parse(g.Session)
	if err != nil {
		return nil, nil, err
	}
	rounds, err := sock.Parse(req.Dial)
	if err != nil {
		return nil, nil, err
	}
	if req.Rounds < 1 || req.Rounds > ping.MaxRounds || req.TimeoutMS < 1 || req.TimeoutMS > 10_000 {
		return nil, nil, errors.New("rounds or timeout out of range")
	}
	marks, err := readLandmarks(req, nil)
	if err != nil {
		return nil, nil, err
	}

	return l.Make(func(tot bitgraph.Hidden) ([]byte, error) {
		r := Result{
			Version: Version, Chip: req.Chip, Rounds: req.Rounds,
			Mode: "wait", TimeoutMS: req.TimeoutMS, ClockSource: clockSource(), NS: []int64{},
			GPU: &GPUResult{Root: g.Root, Intermediates: g.Intermediates, Channel: g.Channel},
		}
		if req.Spin {
			r.Mode = "spin"
		}
		var err error
		if r.AttestDrawnB64, err = tot.Attest(drawnData(tot.Hash)); err != nil {
			return nil, err
		}
		start := sock.Now()
		r.Landmarks = measureLandmarks(marks, tot.Nonce, req)
		r.Problem = r.measureGPU(session, rounds, roots, chipSecret(tot.Nonce, r.Landmarks), req)
		if r.AttestDoneB64, err = tot.Attest(doneData(tot.Hash)); err != nil {
			return nil, err
		}
		if r.AttestDoneB64 != nil {
			r.ClockCheckNS = sock.Now() - start
		}
		r.Valid, r.FastestNS, r.FarthestM = r.sums()
		return json.Marshal(r)
	})
}

// measureGPU opens the session, hands the host its keys but one, and runs the rounds.
func (r *Result) measureGPU(session, rounds sock.Addr, roots [][32]byte, secret [32]byte, req Request) (problem string) {
	keys, problem := r.openSession(session, roots, secret, req)
	if problem != "" {
		return problem
	}
	c, err := sock.Dial(rounds, req.Spin)
	if err != nil {
		return "cannot reach the GPU's host for the rounds: " + err.Error()
	}
	defer c.Close()
	tag := nvping.SessionTag(r.GPU.Exchange, r.GPU.Signature)
	run, err := nvping.Probe(c, nvping.Config{
		Keys: keys, Rounds: req.Rounds, Timeout: time.Duration(req.TimeoutMS) * time.Millisecond,
		Gap: roundGap, Secret: secret, Session: tag, Start: startPatience,
	})
	if err != nil {
		return err.Error()
	}
	r.Status, r.NS = string(run.Status), run.NS
	return run.Problem
}

// openSession is the start-up session with the GPU and the hand-over of the key package. It returns the one channel's
// keys, which stay here.
func (r *Result) openSession(addr sock.Addr, roots [][32]byte, secret [32]byte, req Request) (keys nvkeys.Channel, problem string) {
	c, err := sock.Dial(addr, false)
	if err != nil {
		return keys, "cannot reach the relay in the GPU's host: " + err.Error()
	}
	defer c.Close()
	if err := c.SetWait(time.Second); err != nil {
		return keys, err.Error()
	}
	link := nvlink.Link{S: c, Timeout: sessionPatience}
	// Whatever goes wrong from here on, the host's driver is told it gets no key, so that it does not wait.
	refuse := func(why string) (nvkeys.Channel, string) {
		link.GiveNothing()
		return nvkeys.Channel{}, why
	}
	g := req.GPU
	s, err := spdm.Connect(link, framer, spdm.Config{
		Profile: spdm.Profile{Root: g.Root, Intermediates: g.Intermediates},
		Roots:   roots, Now: time.Now(), Random: nvping.Random(secret), Rand: rand.Reader,
	})
	if err != nil {
		return refuse(err.Error())
	}
	r.GPU.Chain, r.GPU.Exchange, r.GPU.Signature, r.GPU.SecuredVersion = s.Chain, s.Exchange, s.Signature, s.SecuredVersion
	chip := chipOf(s.GPUCerts[0].Raw)
	if req.Chip != "" && req.Chip != chip {
		r.GPU.Chain, r.GPU.Exchange, r.GPU.Signature = nil, nil, nil
		return refuse("another GPU answered: " + chip)
	}
	r.Chip = chip
	tag := nvping.SessionTag(s.Exchange, s.Signature)
	r.SessionID = hex.EncodeToString(tag[:])
	export, err := s.ExportMasterSecret()
	if err != nil {
		return refuse(err.Error())
	}
	master, err := nvkeys.ExportMasterKey(export)
	if err != nil {
		return refuse(err.Error())
	}
	pkg, keys, err := nvkeys.Package(master, g.Channel)
	if err != nil {
		return refuse(err.Error())
	}
	if err := link.GivePackage(pkg); err != nil {
		return nvkeys.Channel{}, "the host's driver did not take its keys: " + err.Error()
	}
	return keys, ""
}

// checkGPU is what a reader checks of a GPU's result, beyond what every result must show: that its certificates lead
// to one of NVIDIA's roots, that the GPU signed the exchange, and that the exchange holds the 32 bytes the TOT gives,
// with the landmarks if there were any. The rounds themselves rest on the enclave's word, as its attestation carries
// it: only the enclave held the key.
func (r *Result) checkGPU(c *Checked, secret [32]byte, roots [][32]byte) error {
	g := r.GPU
	if r.Version != Version || r.TranscriptOK || r.Transcript != "" || r.TranscriptSig != "" || r.Late != 0 || g.Channel >= nvkeys.MaxChannels {
		return errors.New("not a GPU's result")
	}
	if len(g.Chain) == 0 {
		// No session, so no round can have counted.
		if strings.ContainsRune(r.Status, rune(ping.OK)) || len(g.Exchange) != 0 || len(g.Signature) != 0 || r.SessionID != "" {
			return errors.New("rounds are counted without a session")
		}
		return nil
	}
	// With no enclave there is no attested time, and such a result is only for comparison.
	var at time.Time
	if c.PCR0 != "" {
		at = c.Time
	}
	certs, err := spdm.CheckChain(g.Chain, spdm.Profile{Root: g.Root, Intermediates: g.Intermediates}, roots, at)
	if err != nil {
		return fmt.Errorf("the GPU's certificates: %w", err)
	}
	if r.Chip != chipOf(certs[0].Raw) {
		return errors.New("the result names another GPU than its certificates")
	}
	if !spdm.CheckSigned(g.Chain, g.Exchange, g.Signature, certs[len(certs)-1]) {
		return errors.New("the GPU did not sign this exchange")
	}
	if random, ok := spdm.RequesterRandom(g.Exchange); !ok || random != nvping.Random(secret) {
		return errors.New("the exchange the GPU signed was not made from this TOT")
	}
	if tag := nvping.SessionTag(g.Exchange, g.Signature); r.SessionID != hex.EncodeToString(tag[:]) {
		return errors.New("the rounds belong to another session")
	}
	return nil
}
