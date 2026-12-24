// Package spdm opens NVIDIA's start-up session with a GPU, from the timer's side: an SPDM 1.1 requester with the
// settings NVIDIA's driver uses, and nothing more.
//
// It does what sentry/sentry_spdm.c of github.com/Bill-Foster-Illinois/dblv-blackwell does with DMTF's libspdm 3.5.0
// (see NOTICE), written out with Go's standard library: version, capabilities, algorithms, the GPU's certificates, key
// exchange and finish. Unlike the driver, it checks the GPU's certificates itself, up to a root it was built with.
//
// Whoever carries the messages is untrusted. The GPU signs the whole exchange with the key in its certificate, both
// ends prove they derived the same secrets, and the session's export secret exists nowhere but in the GPU and here.
//
// Blackwell only. A Hopper GPU also asks the host to prove who it is, with a key that is public, and that is refused.
package spdm

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	"time"
)

// Transport carries one frame to the GPU and brings back the frame it answers with. nvlink.Link is one.
type Transport interface {
	Exchange(frame []byte) ([]byte, error)
}

// Framer puts a message in the transport's frame and takes one out. nvlink's Frame and Open are one.
type Framer struct {
	Frame func(kind uint32, payload []byte) ([]byte, error)
	Open  func(frame []byte) (kind uint32, payload []byte, err error)
}

// The frame kinds a session uses, as nvlink numbers them.
const (
	framePlain   = 0
	frameSecured = 1
)

// Message codes, and what this requester offers: exactly what NVIDIA's driver offers (spdmContextInit_IMPL).
const (
	version11 = 0x11

	getVersion, rspVersion           = 0x84, 0x04
	getCapabilities, rspCapabilities = 0xE1, 0x61
	negotiateAlgorithms, rspAlgs     = 0xE3, 0x63
	getCertificate, rspCertificate   = 0x82, 0x02
	keyExchange, rspKeyExchange      = 0xE4, 0x64
	finish, rspFinish                = 0xE5, 0x65
	rspError                         = 0x7F

	ctExponent = 31 // the requester does not time the responder

	// CERT, ENCRYPT, MAC, KEY_EX, ENCAP, HBEAT, KEY_UPD.
	requesterCaps = 0x0002 | 0x0040 | 0x0080 | 0x0200 | 0x1000 | 0x2000 | 0x4000
	// What the driver requires of a GPU, exactly (spdmCheckConnection_GH100): CERT, MEAS with signature, MEAS_FRESH,
	// ENCRYPT, MAC, MUT_AUTH, KEY_EX, ENCAP, HBEAT, KEY_UPD. Not among them: a handshake in the clear.
	responderCaps = 0x0002 | 0x0010 | 0x0020 | 0x0040 | 0x0080 | 0x0100 | 0x0200 | 0x1000 | 0x2000 | 0x4000
	capsMask11    = 0x0001FFFF // the capability bits SPDM 1.1 defines

	measurementDMTF  = 0x01
	measHashSHA384   = 0x00000004
	asymECDSAP384    = 0x00000080
	hashSHA384       = 0x00000002
	dheSecp384r1     = 0x0010
	aeadAES256GCM    = 0x0002
	keyScheduleHMAC  = 0x0001
	algDHE           = 2
	algAEAD          = 3
	algReqBaseAsym   = 4
	algKeySchedule   = 5
	certBlock        = 0x400  // how much of the chain is asked for at a time
	maxChain         = 0x1000 // the driver's own limit on a certificate chain
	maxOpaque        = 1024
	hashSize         = 48
	pointSize        = 96 // a P-384 point, or a signature: two 48-byte numbers
	reqSessionID     = 0xFFFF
	aeadTag          = 16
	finishSize       = 4 + hashSize
	chainHeaderSize  = 4 + hashSize // length, reserved, and the root-hash field
	maxGPUCerts      = 4
	maxIntermediates = 4
)

// Profile is what a timer is told about one family of GPU: the certificates NVIDIA's driver puts in front of the ones
// the GPU sends. Root is checked against the roots the timer was built with. The rest are checked by signature alone.
type Profile struct {
	Root          []byte   // NVIDIA's root, in DER
	Intermediates [][]byte // then the family's certificate and the chip's provisioner certificate, in DER
}

// Config is one session's settings.
type Config struct {
	Profile Profile
	Roots   [][32]byte // SHA-256 of each root certificate that may end a GPU's chain
	Now     time.Time  // every certificate must be valid then; the zero time checks no dates, and is for readers only
	// Random is the 32 bytes the requester puts in the key exchange. The GPU's signature covers them, so a caller
	// that makes them from a value nobody else knows yet can later show that the GPU signed after that value existed.
	Random [32]byte
	Rand   io.Reader // for the key exchange's own secret; crypto/rand in every use but a test
}

// Session is an open session and what was learned on the way.
type Session struct {
	ID              uint32
	HeartbeatPeriod byte
	SecuredVersion  uint16 // the secured-message version the GPU chose, or 0 if it named none

	Chain     []byte              // the GPU's certificate chain as it sent it: header, root-hash field, certificates
	GPUCerts  []*x509.Certificate // the certificates in it, in order; the last signed the exchange
	Exchange  []byte              // every message up to the GPU's signature: what the signature is over, less the chain's hash
	Signature []byte              // the GPU's signature

	export []byte
}

// ErrRefused wraps every failure that is the other end's doing: a GPU, or whatever stands where one should.
var ErrRefused = errors.New("spdm")

func refuse(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrRefused, fmt.Sprintf(format, a...))
}

// Connect opens a session. It returns once both ends have proved the same secrets.
func Connect(t Transport, f Framer, cfg Config) (*Session, error) {
	c := &conn{t: t, f: f}
	if err := c.negotiate(); err != nil {
		return nil, err
	}
	s := &Session{}
	var err error
	if s.Chain, err = c.certificates(); err != nil {
		return nil, err
	}
	if s.GPUCerts, err = CheckChain(s.Chain, cfg.Profile, cfg.Roots, cfg.Now); err != nil {
		return nil, err
	}
	leaf, ok := s.GPUCerts[len(s.GPUCerts)-1].PublicKey.(*ecdsa.PublicKey)
	if !ok || leaf.Curve != elliptic.P384() {
		return nil, refuse("the GPU's own certificate does not hold a P-384 key")
	}
	if err := c.exchange(s, leaf, cfg); err != nil {
		return nil, err
	}
	return s, nil
}

// ExportMasterSecret hands over the session's export secret, once. Everything NVIDIA's driver would derive comes from it.
func (s *Session) ExportMasterSecret() ([]byte, error) {
	if s.export == nil {
		return nil, errors.New("the export master secret was already taken")
	}
	secret := s.export
	s.export = nil
	return secret, nil
}

// conn is a session being opened: the transport, and message A, which every later hash starts with.
type conn struct {
	t Transport
	f Framer
	a []byte // GET_VERSION to ALGORITHMS, requests and responses
}

// roundTrip sends one plain message and returns the answer, which must be of the kind expected.
func (c *conn) roundTrip(request []byte, want byte, min int) ([]byte, error) {
	frame, err := c.f.Frame(framePlain, request)
	if err != nil {
		return nil, err
	}
	answer, err := c.t.Exchange(frame)
	if err != nil {
		return nil, err
	}
	kind, rsp, err := c.f.Open(answer)
	if err != nil {
		return nil, refuse("%v", err)
	}
	if kind != framePlain {
		return nil, refuse("a secured frame before any session")
	}
	return checkResponse(rsp, request[0], want, min)
}

func checkResponse(rsp []byte, version, want byte, min int) ([]byte, error) {
	if len(rsp) < 4 {
		return nil, refuse("an answer of %d bytes", len(rsp))
	}
	if rsp[0] != version {
		return nil, refuse("an answer in SPDM version 0x%02x to a request in 0x%02x", rsp[0], version)
	}
	if rsp[1] == rspError {
		return nil, refuse("the GPU answered request 0x%02x with error 0x%02x", want|0x80, rsp[2])
	}
	if rsp[1] != want {
		return nil, refuse("answer 0x%02x where 0x%02x was due", rsp[1], want)
	}
	if len(rsp) < min {
		return nil, refuse("answer 0x%02x is %d bytes, too short", want, len(rsp))
	}
	return rsp, nil
}

var le = binary.LittleEndian

// negotiate is GET_VERSION, GET_CAPABILITIES and NEGOTIATE_ALGORITHMS. What comes back must be what NVIDIA's driver
// accepts.
func (c *conn) negotiate() error {
	req := []byte{0x10, getVersion, 0, 0}
	rsp, err := c.roundTrip(req, rspVersion, 6)
	if err != nil {
		return err
	}
	count := int(rsp[5])
	if count == 0 || len(rsp) < 6+2*count {
		return refuse("a version list of %d entries in %d bytes", count, len(rsp))
	}
	rsp = rsp[:6+2*count]
	offered := false
	for i := range count {
		offered = offered || rsp[6+2*i+1] == version11
	}
	if !offered {
		return refuse("the GPU does not offer SPDM 1.1")
	}
	c.a = append(append(c.a, req...), rsp...)

	req = make([]byte, 12)
	req[0], req[1], req[5] = version11, getCapabilities, ctExponent
	le.PutUint32(req[8:], requesterCaps)
	if rsp, err = c.roundTrip(req, rspCapabilities, 12); err != nil {
		return err
	}
	rsp = rsp[:12]
	if caps := le.Uint32(rsp[8:]) & capsMask11; caps != responderCaps {
		return refuse("responder capabilities 0x%08x, where NVIDIA's driver requires 0x%08x", caps, uint32(responderCaps))
	}
	c.a = append(append(c.a, req...), rsp...)

	req = make([]byte, 32, 44)
	req[0], req[1], req[2] = version11, negotiateAlgorithms, 3
	le.PutUint16(req[4:], 44)
	req[6] = measurementDMTF
	le.PutUint32(req[8:], asymECDSAP384)
	le.PutUint32(req[12:], hashSHA384)
	for _, table := range [][2]uint16{{algDHE, dheSecp384r1}, {algAEAD, aeadAES256GCM}, {algKeySchedule, keyScheduleHMAC}} {
		req = append(req, byte(table[0]), 0x20)
		req = le.AppendUint16(req, table[1])
	}
	if rsp, err = c.roundTrip(req, rspAlgs, 36); err != nil {
		return err
	}
	size, err := checkAlgorithms(rsp)
	if err != nil {
		return err
	}
	c.a = append(append(c.a, req...), rsp[:size]...)
	return nil
}

// checkAlgorithms reads an ALGORITHMS answer and returns its length. Each choice must be the one thing offered.
func checkAlgorithms(rsp []byte) (int, error) {
	if rsp[6] != measurementDMTF || le.Uint32(rsp[8:]) != measHashSHA384 {
		return 0, refuse("measurements not as DMTF's with SHA-384")
	}
	if le.Uint32(rsp[12:]) != asymECDSAP384 || le.Uint32(rsp[16:]) != hashSHA384 {
		return 0, refuse("signature 0x%x and hash 0x%x, where ECDSA P-384 and SHA-384 were offered", le.Uint32(rsp[12:]), le.Uint32(rsp[16:]))
	}
	if rsp[32] != 0 || rsp[33] != 0 {
		return 0, refuse("extended algorithms, which were not offered")
	}
	chosen := map[byte]uint16{}
	at := 36
	for range int(rsp[2]) {
		if len(rsp) < at+4 {
			return 0, refuse("the algorithm tables run past the answer")
		}
		kind, shape := rsp[at], rsp[at+1]
		if _, twice := chosen[kind]; twice || shape != 0x20 {
			return 0, refuse("algorithm table %d is repeated or of a shape not known", kind)
		}
		chosen[kind] = le.Uint16(rsp[at+2:])
		at += 4
	}
	if int(le.Uint16(rsp[4:])) != at {
		return 0, refuse("the algorithms answer says it is %d bytes and holds %d", le.Uint16(rsp[4:]), at)
	}
	if chosen[algDHE] != dheSecp384r1 || chosen[algAEAD] != aeadAES256GCM || chosen[algKeySchedule] != keyScheduleHMAC {
		return 0, refuse("key exchange 0x%x, cipher 0x%x and key schedule 0x%x, where secp384r1, AES-256-GCM and HMAC were offered",
			chosen[algDHE], chosen[algAEAD], chosen[algKeySchedule])
	}
	for kind := range chosen {
		if kind != algDHE && kind != algAEAD && kind != algKeySchedule && kind != algReqBaseAsym {
			return 0, refuse("algorithm table %d, which was not offered", kind)
		}
	}
	return at, nil
}

// certificates is GET_CERTIFICATE for slot 0, a block at a time.
func (c *conn) certificates() ([]byte, error) {
	var chain []byte
	total, left := 0, 0
	for {
		want := certBlock
		if len(chain) > 0 {
			want = min(want, left)
		}
		req := []byte{version11, getCertificate, 0, 0, 0, 0, 0, 0}
		le.PutUint16(req[4:], uint16(len(chain)))
		le.PutUint16(req[6:], uint16(want))
		rsp, err := c.roundTrip(req, rspCertificate, 8)
		if err != nil {
			return nil, err
		}
		portion, remainder := int(le.Uint16(rsp[4:])), int(le.Uint16(rsp[6:]))
		if rsp[2]&0x0f != 0 || portion == 0 || portion > want || len(rsp) < 8+portion {
			return nil, refuse("a certificate block of %d bytes, where up to %d were asked for", portion, want)
		}
		if len(chain) == 0 {
			total = portion + remainder
		}
		chain = append(chain, rsp[8:8+portion]...)
		if len(chain)+remainder != total || total > maxChain {
			return nil, refuse("the certificate chain's length changed, or is over %d bytes", maxChain)
		}
		if left = remainder; left == 0 {
			return chain, nil
		}
	}
}

// CheckChain checks a GPU's certificate chain as NVIDIA's driver assembles it: the profile's root, its intermediates,
// then the certificates the GPU sent, each signed by the one before and each but the last allowed to sign certificates.
// The root must be one of roots. Every certificate must be valid at now; a reader with no trusted time passes the zero
// time, and no dates are checked. It returns the GPU's own certificates.
//
// The chain's root-hash field is not relied on: the signatures decide.
func CheckChain(chain []byte, p Profile, roots [][32]byte, now time.Time) ([]*x509.Certificate, error) {
	if len(chain) <= chainHeaderSize || int(le.Uint16(chain)) != len(chain) {
		return nil, refuse("the certificate chain's length field does not match its %d bytes", len(chain))
	}
	pinned := false
	for _, r := range roots {
		pinned = pinned || sha256.Sum256(p.Root) == r
	}
	if !pinned {
		return nil, refuse("the root certificate is not one this timer was built with")
	}
	if len(p.Intermediates) > maxIntermediates {
		return nil, refuse("too many intermediate certificates")
	}
	var gpu [][]byte
	for rest := chain[chainHeaderSize:]; len(rest) > 0; {
		n := derLength(rest)
		if n == 0 || n > len(rest) || len(gpu) == maxGPUCerts {
			return nil, refuse("after %d certificates, %d bytes of the chain are not a certificate", len(gpu), len(rest))
		}
		gpu, rest = append(gpu, rest[:n]), rest[n:]
	}

	all := append(append([][]byte{p.Root}, p.Intermediates...), gpu...)
	certs := make([]*x509.Certificate, len(all))
	for i, der := range all {
		cert, err := x509.ParseCertificate(der)
		if err != nil || len(cert.Raw) != len(der) {
			return nil, refuse("certificate %d of the chain cannot be read: %v", i, err)
		}
		if len(cert.UnhandledCriticalExtensions) > 0 {
			return nil, refuse("certificate %d of the chain has a critical extension that is not understood", i)
		}
		if !now.IsZero() && (now.Before(cert.NotBefore) || now.After(cert.NotAfter)) {
			return nil, refuse("certificate %d of the chain is not valid at %s", i, now.UTC().Format(time.RFC3339))
		}
		signer := cert // the root signs itself
		if i > 0 {
			signer = certs[i-1]
		}
		// CheckSignatureFrom also requires that the signer may sign certificates.
		if err := cert.CheckSignatureFrom(signer); err != nil {
			return nil, refuse("certificate %d of the chain is not signed by the one before it: %v", i, err)
		}
		certs[i] = cert
	}
	return certs[len(certs)-len(gpu):], nil
}

// derLength is the length of the DER sequence at the start of b, header included, or 0.
func derLength(b []byte) int {
	if len(b) < 2 || b[0] != 0x30 {
		return 0
	}
	if b[1] < 0x80 {
		return 2 + int(b[1])
	}
	count := int(b[1] & 0x7f)
	if count == 0 || count > 3 || len(b) < 2+count {
		return 0
	}
	n := 0
	for _, x := range b[2 : 2+count] {
		n = n<<8 | int(x)
	}
	return 2 + count + n
}

// opaqueVersions is the requester's opaque data in a key exchange, in SPDM 1.1's form: the secured-message versions
// it can use, 1.0, 1.1 and 1.2, as libspdm lists them.
var opaqueVersions = []byte{
	0x46, 0x54, 0x4d, 0x44, 1, 1, 0, 0, // "DMTF", version 1, one element
	0, 0, 9, 0, // DMTF's own element, no vendor, nine bytes
	1, 1, 3, 0x00, 0x10, 0x00, 0x11, 0x00, 0x12, // supported versions: three
	0, 0, 0, // padding to a multiple of four
}

// selectedVersion reads the GPU's choice of secured-message version from its opaque data, or 0 if it sent none. The
// choice is DMTF's own element among however many the data holds: no vendor, version 1, kind 0, then the version.
func selectedVersion(opaque []byte) (uint16, error) {
	if len(opaque) == 0 {
		return 0, nil
	}
	if len(opaque) < 8 || !bytes.Equal(opaque[:5], opaqueVersions[:5]) {
		return 0, refuse("the GPU's opaque data is not in SPDM 1.1's form")
	}
	rest := opaque[8:]
	for range int(opaque[5]) {
		if len(rest) < 2 || len(rest) < 4+int(rest[1]) {
			break
		}
		id, vendor := rest[0], int(rest[1])
		size := int(le.Uint16(rest[2+vendor:]))
		whole := (4 + vendor + size + 3) &^ 3 // each element is padded to a multiple of four
		data := rest[4+vendor:]
		if len(data) < size {
			break
		}
		if id == 0 && vendor == 0 && size == 4 && data[0] == 1 && data[1] == 0 {
			v := le.Uint16(data[2:])
			if major := v >> 8; major != 0x10 && major != 0x11 && major != 0x12 {
				return 0, refuse("secured-message version 0x%04x, which was not offered", v)
			}
			return v, nil
		}
		if len(rest) < whole {
			break
		}
		rest = rest[whole:]
	}
	return 0, refuse("the GPU's opaque data holds no choice of secured-message version")
}

// binConcat is the info of every HKDF-Expand in SPDM's key schedule: a length, "spdm1.1 ", a label, and a hash or nothing.
func binConcat(length int, label string, context []byte) string {
	b := le.AppendUint16(nil, uint16(length))
	b = append(b, "spdm1.1 "+label...)
	return string(append(b, context...))
}

func expand(secret []byte, length int, label string, context []byte) []byte {
	out, err := hkdf.Expand(sha512.New384, secret, binConcat(length, label, context), length)
	if err != nil {
		panic(err) // only for a length HKDF cannot give
	}
	return out
}

func mac(key, message []byte) []byte {
	m := hmac.New(sha512.New384, key)
	m.Write(message)
	return m.Sum(nil)
}

func digest(parts ...[]byte) []byte {
	h := sha512.New384()
	for _, p := range parts {
		h.Write(p)
	}
	return h.Sum(nil)
}

// seal and open are a secured message as NVIDIA shapes one: the session id and a length in the clear, then the
// message's own length and the message, encrypted, then the tag. No sequence number is sent and no padding. Both ends
// count messages into the nonce all the same; each direction carries one message during the handshake, so the count is 0.
func seal(key, iv []byte, session uint32, message []byte) ([]byte, error) {
	aead, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	header := le.AppendUint32(nil, session)
	header = le.AppendUint16(header, uint16(2+len(message)+aeadTag))
	plain := append(le.AppendUint16(nil, uint16(len(message))), message...)
	return aead.Seal(bytes.Clone(header), iv, plain, header), nil
}

func open(key, iv []byte, session uint32, secured []byte) ([]byte, error) {
	aead, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	if len(secured) < 6+2+aeadTag || le.Uint32(secured) != session || int(le.Uint16(secured[4:])) != len(secured)-6 {
		return nil, refuse("a secured message for another session, or of the wrong length")
	}
	plain, err := aead.Open(nil, iv, secured[6:], secured[:6])
	if err != nil {
		return nil, refuse("the secured message does not open")
	}
	if n := int(le.Uint16(plain)); n > len(plain)-2 {
		return nil, refuse("the secured message's length does not match")
	} else {
		return plain[2 : 2+n], nil
	}
}

func newGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// exchange is KEY_EXCHANGE and FINISH.
func (c *conn) exchange(s *Session, leaf *ecdsa.PublicKey, cfg Config) error {
	own, err := ecdh.P384().GenerateKey(cfg.Rand)
	if err != nil {
		return err
	}
	req := []byte{version11, keyExchange, 0, 0, 0, 0, 0, 0} // no measurement summary, slot 0, no policy
	le.PutUint16(req[4:], reqSessionID)
	req = append(req, cfg.Random[:]...)
	req = append(req, own.PublicKey().Bytes()[1:]...) // X and Y, without the leading 4
	req = le.AppendUint16(req, uint16(len(opaqueVersions)))
	req = append(req, opaqueVersions...)

	const fixed = 8 + 32 + pointSize // up to the opaque data's length
	rsp, err := c.roundTrip(req, rspKeyExchange, fixed+2+pointSize+hashSize)
	if err != nil {
		return err
	}
	if rsp[6]&7 != 0 {
		return refuse("the GPU asks the host to prove who it is, which a Blackwell GPU does not")
	}
	opaqueLen := int(le.Uint16(rsp[fixed:]))
	signed := fixed + 2 + opaqueLen // where the signature starts
	if opaqueLen > maxOpaque || len(rsp) < signed+pointSize+hashSize {
		return refuse("the key exchange answer is %d bytes, too short for what it says it holds", len(rsp))
	}
	if s.SecuredVersion, err = selectedVersion(rsp[fixed+2 : signed]); err != nil {
		return err
	}
	signature, verify := rsp[signed:signed+pointSize], rsp[signed+pointSize:signed+pointSize+hashSize]

	// The GPU signs everything so far: message A, the hash of its certificate chain, this request and its answer up
	// to the signature. Nothing in the exchange can have been changed on the way.
	ct := digest(s.Chain)
	k := append(bytes.Clone(req), rsp[:signed]...)
	r, sig := new(big.Int).SetBytes(signature[:48]), new(big.Int).SetBytes(signature[48:])
	if !ecdsa.Verify(leaf, digest(c.a, ct, k), r, sig) {
		return refuse("the GPU's signature over the exchange does not check against its certificate")
	}
	s.Exchange = append(bytes.Clone(c.a), k...)
	s.Signature = bytes.Clone(signature)
	k = append(k, signature...)

	theirs, err := ecdh.P384().NewPublicKey(append([]byte{4}, rsp[40:40+pointSize]...))
	if err != nil {
		return refuse("the GPU's key exchange value is not a point on the curve")
	}
	shared, err := own.ECDH(theirs)
	if err != nil {
		return refuse("the key exchange failed: %v", err)
	}
	zeros := make([]byte, hashSize)
	handshake, err := hkdf.Extract(sha512.New384, shared, zeros)
	if err != nil {
		return err
	}
	th1 := digest(c.a, ct, k)
	reqSecret, rspSecret := expand(handshake, hashSize, "req hs data", th1), expand(handshake, hashSize, "rsp hs data", th1)
	reqFinished, rspFinished := expand(reqSecret, hashSize, "finished", nil), expand(rspSecret, hashSize, "finished", nil)

	// The GPU proves it derived the same secret.
	if subtle.ConstantTimeCompare(mac(rspFinished, th1), verify) != 1 {
		return refuse("the GPU's proof of the session secret does not check")
	}
	k = append(k, verify...)

	// FINISH carries this end's proof, and goes inside the session.
	s.ID = uint32(le.Uint16(rsp[4:]))<<16 | reqSessionID
	s.HeartbeatPeriod = rsp[2]
	fin := []byte{version11, finish, 0, 0}
	fin = append(fin, mac(reqFinished, digest(c.a, ct, k, fin))...)
	secured, err := seal(expand(reqSecret, 32, "key", nil), expand(reqSecret, 12, "iv", nil), s.ID, fin)
	if err != nil {
		return err
	}
	frame, err := c.f.Frame(frameSecured, secured)
	if err != nil {
		return err
	}
	answer, err := c.t.Exchange(frame)
	if err != nil {
		return err
	}
	kind, payload, err := c.f.Open(answer)
	if err != nil {
		return refuse("%v", err)
	}
	if kind != frameSecured {
		return refuse("the answer to FINISH came outside the session")
	}
	finRsp, err := open(expand(rspSecret, 32, "key", nil), expand(rspSecret, 12, "iv", nil), s.ID, payload)
	if err != nil {
		return err
	}
	if finRsp, err = checkResponse(finRsp, version11, rspFinish, 4); err != nil {
		return err
	}

	// The session is open. Its export secret is all that is kept.
	th2 := digest(c.a, ct, k, fin, finRsp[:4])
	salt := expand(handshake, hashSize, "derived", nil)
	master, err := hkdf.Extract(sha512.New384, zeros, salt)
	if err != nil {
		return err
	}
	s.export = expand(master, hashSize, "exp master", th2)
	return nil
}

// CheckSigned checks, with nothing but what a result file holds, that the GPU whose certificate ends chain signed the
// exchange. It is what a reader of a result does: Connect has already done it.
func CheckSigned(chain, exchange, signature []byte, leaf *x509.Certificate) bool {
	key, ok := leaf.PublicKey.(*ecdsa.PublicKey)
	if !ok || key.Curve != elliptic.P384() || len(signature) != pointSize {
		return false
	}
	signed := signedDigest(chain, exchange)
	if signed == nil {
		return false
	}
	r, s := new(big.Int).SetBytes(signature[:48]), new(big.Int).SetBytes(signature[48:])
	return ecdsa.Verify(key, signed, r, s)
}

// RequesterRandom reads the requester's 32 bytes out of a recorded exchange.
func RequesterRandom(exchange []byte) (random [32]byte, ok bool) {
	a := lengthOfA(exchange)
	if a == 0 || len(exchange) < a+8+32 || exchange[a+1] != keyExchange {
		return random, false
	}
	return [32]byte(exchange[a+8 : a+8+32]), true
}

// signedDigest is the hash the GPU signs: message A, the hash of the chain, then the key exchange. exchange is A and
// the key exchange messages together, and A's length is fixed by what it holds.
func signedDigest(chain, exchange []byte) []byte {
	a := lengthOfA(exchange)
	if a == 0 {
		return nil
	}
	return digest(exchange[:a], digest(chain), exchange[a:])
}

// lengthOfA finds where message A ends in a recorded exchange: after GET_VERSION and its answer, GET_CAPABILITIES and
// its answer, and NEGOTIATE_ALGORITHMS and its answer.
func lengthOfA(exchange []byte) int {
	if len(exchange) < 4+6 {
		return 0
	}
	at := 4 + 6 + 2*int(exchange[9]) // GET_VERSION, VERSION
	at += 12 + 12                    // GET_CAPABILITIES, CAPABILITIES
	if len(exchange) < at+6 {
		return 0
	}
	at += int(le.Uint16(exchange[at+4:])) // NEGOTIATE_ALGORITHMS
	if len(exchange) < at+6 {
		return 0
	}
	at += int(le.Uint16(exchange[at+4:])) // ALGORITHMS
	if at > len(exchange) {
		return 0
	}
	return at
}
