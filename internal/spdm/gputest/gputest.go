// Package gputest stands in for an NVIDIA GPU in tests: the responder's side of the start-up session, shaped as
// NVIDIA's driver requires a GPU to be, with certificates and keys made for the purpose that nothing else accepts.
//
// It is written apart from package spdm on purpose. It keeps its own transcript and works its key schedule out with
// HMAC alone, so that the two agree only if both follow the specification.
package gputest

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"time"

	"pingtiming/internal/nvkeys"
	"pingtiming/internal/nvlink"
	"pingtiming/internal/spdm"
)

// Faults are ways a stand-in can be wrong. The zero value is a GPU as the driver requires one.
type Faults struct {
	Caps          uint32 // its capability flags, if not 0
	NoVersion11   bool   // offers SPDM 1.0 and 1.2 only
	Hash          uint32 // the hash it selects, if not 0
	MutualAuth    bool   // asks the host to prove who it is, as a Hopper GPU does
	BadSignature  bool   // signs with a key that is not its certificate's
	BadProof      bool   // sends a wrong proof of the session secret
	NoOpaque      bool   // names no secured-message version
	ErrorAt       byte   // answers this request code with an SPDM error
	FinishInClear bool   // answers FINISH outside the session
	LeafNotCA     bool   // its first certificate may not sign certificates, yet signs its second
	Expired       bool   // its last certificate ran out yesterday
	OtherRoot     bool   // its certificates lead to a root other than the profile's
	Critical      bool   // its first certificate has a critical extension nobody knows
}

// GPU is one stand-in. It is an spdm.Transport: a frame in, the frame it answers with out.
type GPU struct {
	Profile spdm.Profile
	Root    [32]byte // the SHA-256 of the profile's root, for a timer's list of roots
	Chain   []byte   // its certificate chain as it sends it
	Frames  int      // how many frames it has answered
	faults  Faults
	key     *ecdsa.PrivateKey

	a, k      []byte // its own transcript
	handshake []byte
	reqSecret []byte
	rspSecret []byte
	sessionID uint32
	export    []byte
	channels  []nvkeys.Channel // every channel's keys, once the session is open
	answerIV  uint32
	Opened    int // nonces it opened
	NotOpened int // nonces that did not open under their channel's key
}

var le = binary.LittleEndian

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

// New makes a stand-in whose certificates are valid at now.
func New(now time.Time, f Faults) *GPU {
	g := &GPU{faults: f}
	serial := int64(1)
	issue := func(name string, ca bool, parent *x509.Certificate, parentKey *ecdsa.PrivateKey, notAfter time.Time) (*x509.Certificate, *ecdsa.PrivateKey) {
		key := must(ecdsa.GenerateKey(elliptic.P384(), rand.Reader))
		t := &x509.Certificate{
			SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "TEST ONLY " + name},
			NotBefore: now.Add(-time.Hour), NotAfter: notAfter,
			IsCA: ca, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature,
		}
		if ca {
			t.KeyUsage |= x509.KeyUsageCertSign
		}
		if name == "device" {
			// Filler, so that the chain is as long as a real GPU's and takes two blocks to fetch.
			t.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 99999, 1}, Value: make([]byte, 600), Critical: f.Critical}}
		}
		serial++
		if parent == nil {
			parent, parentKey = t, key
		}
		der := must(x509.CreateCertificate(rand.Reader, t, parent, &key.PublicKey, parentKey))
		return must(x509.ParseCertificate(der)), key
	}
	later := now.Add(24 * time.Hour)
	root, rootKey := issue("root", true, nil, nil, later)
	family, familyKey := issue("family", true, root, rootKey, later)
	chip, chipKey := issue("provisioner", true, family, familyKey, later)
	g.Profile = spdm.Profile{Root: root.Raw, Intermediates: [][]byte{family.Raw, chip.Raw}}
	g.Root = sha256.Sum256(root.Raw)
	if f.OtherRoot {
		other, otherKey := issue("another root", true, nil, nil, later)
		chip, chipKey = issue("another provisioner", true, other, otherKey, later)
	}
	device, deviceKey := issue("device", !f.LeafNotCA, chip, chipKey, later)
	last := later
	if f.Expired {
		last = now.Add(-time.Minute)
	}
	leaf, leafKey := issue("attestation", false, device, deviceKey, last)
	g.key = leafKey
	if f.BadSignature {
		g.key = must(ecdsa.GenerateKey(elliptic.P384(), rand.Reader))
	}

	// As the GB202 does: the root-hash field holds the hash of the GPU's first certificate.
	first := sha512.Sum384(device.Raw)
	g.Chain = le.AppendUint16(nil, uint16(4+48+len(device.Raw)+len(leaf.Raw)))
	g.Chain = append(g.Chain, 0, 0)
	g.Chain = append(append(append(g.Chain, first[:]...), device.Raw...), leaf.Raw...)
	return g
}

func hash(parts ...[]byte) []byte {
	h := sha512.New384()
	for _, p := range parts {
		h.Write(p)
	}
	return h.Sum(nil)
}

func hmac384(key []byte, parts ...[]byte) []byte {
	m := hmac.New(sha512.New384, key)
	for _, p := range parts {
		m.Write(p)
	}
	return m.Sum(nil)
}

// expand is HKDF-Expand's first block, HMAC(secret, info || 1), cut to length: enough for every key here.
func expand(secret []byte, length int, label string, context []byte) []byte {
	info := le.AppendUint16(nil, uint16(length))
	info = append(append(info, "spdm1.1 "+label...), context...)
	return hmac384(secret, info, []byte{1})[:length]
}

func gcm(key []byte) cipher.AEAD { return must(cipher.NewGCM(must(aes.NewCipher(key)))) }

func spdmError(version, code byte) []byte { return []byte{version, 0x7F, code, 0} }

// Exchange answers one frame.
func (g *GPU) Exchange(frame []byte) ([]byte, error) {
	g.Frames++
	kind, msg, err := nvlink.Open(frame)
	if err != nil {
		return nil, err
	}
	var rsp []byte
	out := uint32(nvlink.Plain)
	switch {
	case kind == nvlink.Secured:
		rsp, out = g.finish(msg)
	case kind != nvlink.Plain || len(msg) < 4:
		return nil, errors.New("gputest: not a message")
	case msg[1] == g.faults.ErrorAt:
		rsp = spdmError(msg[0], 0x01)
	default:
		rsp = g.plain(msg)
	}
	return nvlink.Frame(out, rsp)
}

func (g *GPU) plain(req []byte) []byte {
	switch req[1] {
	case 0x84: // GET_VERSION
		rsp := []byte{0x10, 0x04, 0, 0, 0, 2, 0x00, 0x10, 0x00, 0x11}
		if g.faults.NoVersion11 {
			rsp[9] = 0x12
		}
		g.a = append(append([]byte{}, req...), rsp...)
		return rsp
	case 0xE1: // GET_CAPABILITIES
		rsp := []byte{0x11, 0x61, 0, 0, 0, 31, 0, 0, 0, 0, 0, 0}
		caps := uint32(0x73F2)
		if g.faults.Caps != 0 {
			caps = g.faults.Caps
		}
		le.PutUint32(rsp[8:], caps)
		g.a = append(append(g.a, req...), rsp...)
		return rsp
	case 0xE3: // NEGOTIATE_ALGORITHMS
		rsp := make([]byte, 36, 48)
		rsp[0], rsp[1], rsp[2], rsp[6] = 0x11, 0x63, 3, 1
		le.PutUint16(rsp[4:], 48)
		le.PutUint32(rsp[8:], 4)     // measurements hashed with SHA-384
		le.PutUint32(rsp[12:], 0x80) // ECDSA P-384
		le.PutUint32(rsp[16:], 2)    // SHA-384
		if g.faults.Hash != 0 {
			le.PutUint32(rsp[16:], g.faults.Hash)
		}
		rsp = append(rsp, 2, 0x20, 0x10, 0, 3, 0x20, 2, 0, 5, 0x20, 1, 0)
		g.a = append(append(g.a, req...), rsp...)
		return rsp
	case 0x82: // GET_CERTIFICATE
		offset, length := int(le.Uint16(req[4:])), int(le.Uint16(req[6:]))
		if offset >= len(g.Chain) {
			return spdmError(0x11, 0x01)
		}
		portion := min(length, len(g.Chain)-offset)
		rsp := []byte{0x11, 0x02, 0, 0, 0, 0, 0, 0}
		le.PutUint16(rsp[4:], uint16(portion))
		le.PutUint16(rsp[6:], uint16(len(g.Chain)-offset-portion))
		return append(rsp, g.Chain[offset:offset+portion]...)
	case 0xE4: // KEY_EXCHANGE
		return g.keyExchange(req)
	}
	return spdmError(req[0], 0x07)
}

func (g *GPU) keyExchange(req []byte) []byte {
	if len(req) < 8+32+96+2 {
		return spdmError(0x11, 0x01)
	}
	own := must(ecdh.P384().GenerateKey(rand.Reader))
	theirs, err := ecdh.P384().NewPublicKey(append([]byte{4}, req[40:136]...))
	if err != nil {
		return spdmError(0x11, 0x01)
	}
	rsp := []byte{0x11, 0x64, 0, 0, 0x34, 0x12, 0, 0}
	if g.faults.MutualAuth {
		rsp[6] = 1
	}
	nonce := make([]byte, 32)
	rand.Read(nonce)
	rsp = append(append(rsp, nonce...), own.PublicKey().Bytes()[1:]...)
	opaque := []byte{0x46, 0x54, 0x4d, 0x44, 1, 1, 0, 0, 0, 0, 4, 0, 1, 0, 0x00, 0x11}
	if g.faults.NoOpaque {
		opaque = nil
	}
	rsp = append(le.AppendUint16(rsp, uint16(len(opaque))), opaque...)

	ct := hash(g.Chain)
	g.k = append(append([]byte{}, req...), rsp...)
	r, s := must2(ecdsa.Sign(rand.Reader, g.key, hash(g.a, ct, g.k)))
	signature := append(r.FillBytes(make([]byte, 48)), s.FillBytes(make([]byte, 48))...)
	g.k = append(g.k, signature...)

	shared := must(own.ECDH(theirs))
	g.handshake = hmac384(make([]byte, 48), shared) // HKDF-Extract: the salt is the key
	th1 := hash(g.a, ct, g.k)
	g.reqSecret = expand(g.handshake, 48, "req hs data", th1)
	g.rspSecret = expand(g.handshake, 48, "rsp hs data", th1)
	proof := hmac384(expand(g.rspSecret, 48, "finished", nil), th1)
	if g.faults.BadProof {
		proof[0] ^= 1
	}
	g.k = append(g.k, proof...)
	g.sessionID = 0x1234<<16 | uint32(le.Uint16(req[4:]))
	return append(append(rsp, signature...), proof...)
}

func must2[A, B any](a A, b B, err error) (A, B) {
	if err != nil {
		panic(err)
	}
	return a, b
}

// finish opens a secured FINISH, checks the requester's proof, and answers inside the session.
func (g *GPU) finish(secured []byte) ([]byte, uint32) {
	fail := func() ([]byte, uint32) { return spdmError(0x11, 0x06), nvlink.Plain }
	if g.reqSecret == nil || len(secured) < 6+2+16 || le.Uint32(secured) != g.sessionID || int(le.Uint16(secured[4:])) != len(secured)-6 {
		return fail()
	}
	plain, err := gcm(expand(g.reqSecret, 32, "key", nil)).Open(nil, expand(g.reqSecret, 12, "iv", nil), secured[6:], secured[:6])
	if err != nil || len(plain) != 2+4+48 || int(le.Uint16(plain)) != 4+48 {
		return fail()
	}
	fin := plain[2:]
	ct := hash(g.Chain)
	want := hmac384(expand(g.reqSecret, 48, "finished", nil), hash(g.a, ct, g.k, fin[:4]))
	if fin[0] != 0x11 || fin[1] != 0xE5 || !hmac.Equal(want, fin[4:]) {
		return fail()
	}
	rsp := []byte{0x11, 0x65, 0, 0}
	th2 := hash(g.a, ct, g.k, fin, rsp)
	salt := expand(g.handshake, 48, "derived", nil)
	master := hmac384(salt, make([]byte, 48)) // HKDF-Extract of 48 zero bytes, salted
	g.export = expand(master, 48, "exp master", th2)

	// What the firmware does with the session: every copy-engine channel's keys, from NVIDIA's schedule.
	chain := nvkeys.NewChain(must(nvkeys.ExportMasterKey(g.export)))
	for range nvkeys.MaxChannels {
		g.channels = append(g.channels, chain.Next())
	}
	if g.faults.FinishInClear {
		return rsp, nvlink.Plain
	}
	header := le.AppendUint16(le.AppendUint32(nil, g.sessionID), uint16(2+len(rsp)+16))
	body := append(le.AppendUint16(nil, uint16(len(rsp))), rsp...)
	out := gcm(expand(g.rspSecret, 32, "key", nil)).Seal(append([]byte{}, header...), expand(g.rspSecret, 12, "iv", nil), body, header)
	return out, nvlink.Secured
}

// Restart forgets the session, as a GPU does when its driver is loaded again. Its certificates stay.
func (g *GPU) Restart() {
	*g = GPU{Profile: g.Profile, Root: g.Root, Chain: g.Chain, faults: g.faults, key: g.key}
}

// Export is the session's export secret as the stand-in derived it, for a test to compare. A real GPU never gives it up.
func (g *GPU) Export() []byte { return g.export }

// Answer is what the GPU's copy engine does with one sealed nonce on a channel: it opens it with the channel's
// host-to-GPU key and seals the same 16 bytes again with the channel's GPU-to-host key, under an IV of its own that
// it never uses twice. A nonce that does not open is failed, as the GPU fails it.
func (g *GPU) Answer(channel uint32, iv [12]byte, sealed, tag [16]byte) (answerIV [12]byte, answer, answerTag [16]byte, err error) {
	if int(channel) >= len(g.channels) {
		return answerIV, answer, answerTag, errors.New("gputest: no session, or no such channel")
	}
	keys := g.channels[channel]
	plain, err := gcm(keys.HostToGPU[:]).Open(nil, iv[:], append(sealed[:], tag[:]...), nil)
	if err != nil {
		g.NotOpened++
		return answerIV, answer, answerTag, fmt.Errorf("gputest: the nonce did not open on channel %d", channel)
	}
	g.Opened++
	g.answerIV++
	le.PutUint32(answerIV[:], g.answerIV)
	out := gcm(keys.GPUToHost[:]).Seal(nil, answerIV[:], plain, nil)
	copy(answer[:], out[:16])
	copy(answerTag[:], out[16:])
	return answerIV, answer, answerTag, nil
}

// Channel gives a channel's keys as the GPU holds them, for a test that plays a host who somehow got one.
func (g *GPU) Channel(n uint32) nvkeys.Channel { return g.channels[n] }

// Saved is a stand-in's certificates and key, so that one made by one program can be played by another.
type Saved struct {
	Root          []byte
	Intermediates [][]byte
	Chain         []byte
	Key           []byte // the key of its last certificate, as x509.MarshalECPrivateKey gives it
}

// Save gives what Load needs to play this stand-in again.
func (g *GPU) Save() Saved {
	return Saved{Root: g.Profile.Root, Intermediates: g.Profile.Intermediates, Chain: g.Chain, Key: must(x509.MarshalECPrivateKey(g.key))}
}

// Load plays a saved stand-in.
func Load(s Saved) (*GPU, error) {
	key, err := x509.ParseECPrivateKey(s.Key)
	if err != nil {
		return nil, err
	}
	return &GPU{Profile: spdm.Profile{Root: s.Root, Intermediates: s.Intermediates}, Root: sha256.Sum256(s.Root), Chain: s.Chain, key: key}, nil
}
