// Package bitgraph makes and checks BitGraph receipts of the format bitgraph-tot-v3, field for field and byte for byte
// as the BitGraph enclave makes them.
//
// One receipt is one action. At count N a TOT is drawn: a random number from the hardware, signed in a record of its own.
// At count N+1 a file's SHA-256 is bound to it. Both records are signed by Ed25519 and by ML-DSA-87 over the same bytes,
// and the hardware attests the second. If any step fails, nothing is released and the count does not move.
package bitgraph

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"strconv"
)

const (
	version    = "bitgraph/1"
	totVersion = "bitgraph/slot/3"
	chainID    = "bitgraph:main" // the format's one name for an epoch's one line of counts
	nitro      = "aws-nitro"

	measured = "measured-tee"
	stub     = "stub"           // the format's word for a receipt made with no hardware
	noPCR0   = "not-an-enclave" // what such a receipt gives as its measurement
)

// Receipt is one BitGraph.
type Receipt struct {
	Version     string      `json:"version"`
	Artifact    Artifact    `json:"artifact"`
	Commit      Commit      `json:"commit"`
	Signer      Signer      `json:"signer"`
	Environment Environment `json:"environment"`
	TOT         TOT         `json:"slotAllocation"`
}

type Artifact struct {
	HashAlg   string `json:"hashAlg"`
	DigestB64 string `json:"digestB64"`
}

type Commit struct {
	NonceB64    string `json:"nonceB64"`
	Counter     string `json:"counter"`
	SlotCounter string `json:"slotCounter"`
	SlotHashB64 string `json:"slotHashB64"`
	EpochID     string `json:"epochId"`
	Atomic      bool   `json:"atomic"`
	PrevB64     string `json:"prevB64,omitempty"` // the hash of the receipt before this one
	ChainID     string `json:"chainId"`
}

type Signer struct {
	PublicKeyB64      string `json:"publicKeyB64"`
	SignatureB64      string `json:"signatureB64"`
	MLDSAPublicKeyB64 string `json:"mldsaPublicKeyB64"`
	MLDSASignatureB64 string `json:"mldsaSignatureB64"`
}

type Environment struct {
	Enforcement string       `json:"enforcement"`
	Measurement string       `json:"measurement"`
	Attestation *Attestation `json:"attestation,omitempty"`
}

type Attestation struct {
	Format    string `json:"format"`
	ReportB64 string `json:"reportB64"`
}

// TOT is the record at the first count. Its two signatures are over everything else in it.
type TOT struct {
	Version           string `json:"version"`
	NonceB64          string `json:"nonceB64"`
	Counter           string `json:"counter"`
	EpochID           string `json:"epochId"`
	PublicKeyB64      string `json:"publicKeyB64"`
	MLDSAKeyHashB64   string `json:"mldsaKeyHashB64"`
	ChainID           string `json:"chainId"`
	SignatureB64      string `json:"signatureB64,omitempty"`
	MLDSASignatureB64 string `json:"mldsaSignatureB64,omitempty"`
}

func (t TOT) body() []byte {
	t.SignatureB64, t.MLDSASignatureB64 = "", ""
	return canonical(t)
}

// Hash is the SHA-256 of the TOT's record, which the bind names.
func (t TOT) Hash() [32]byte { return sha256.Sum256(t.body()) }

// body is what the receipt's two signatures are over.
func (r *Receipt) body() []byte {
	b := struct {
		Version           string   `json:"version"`
		Artifact          Artifact `json:"artifact"`
		Commit            Commit   `json:"commit"`
		PublicKeyB64      string   `json:"publicKeyB64"`
		Enforcement       string   `json:"enforcement"`
		Measurement       string   `json:"measurement"`
		AttestationFormat string   `json:"attestationFormat,omitempty"`
		MLDSAKeyHashB64   string   `json:"mldsaKeyHashB64"`
	}{r.Version, r.Artifact, r.Commit, r.Signer.PublicKeyB64, r.Environment.Enforcement, r.Environment.Measurement, "", r.TOT.MLDSAKeyHashB64}
	if r.Environment.Attestation != nil {
		b.AttestationFormat = r.Environment.Attestation.Format
	}
	return canonical(b)
}

// userData is what the hardware attests: the signed body's hash, then the ML-DSA-87 key's.
func (r *Receipt) userData(mlKeyHash [32]byte) []byte {
	b := sha256.Sum256(r.body())
	return append(b[:], mlKeyHash[:]...)
}

// canonical is JSON with sorted keys and no spaces. Every string in a receipt is plain ASCII, so there is one way to
// write it.
func canonical(v any) []byte {
	first, err := json.Marshal(v)
	if err != nil {
		panic(err) // only strings, booleans and structs of them are ever passed
	}
	var m any
	if err := json.Unmarshal(first, &m); err != nil {
		panic(err)
	}
	var out bytes.Buffer
	e := json.NewEncoder(&out)
	e.SetEscapeHTML(false)
	if err := e.Encode(m); err != nil {
		panic(err)
	}
	return bytes.TrimSuffix(out.Bytes(), []byte("\n"))
}

func b64(b []byte) string    { return base64.StdEncoding.EncodeToString(b) }
func hash64(b []byte) string { s := sha256.Sum256(b); return b64(s[:]) }

// Hardware is the Nitro Security Module.
type Hardware interface {
	Random() ([]byte, error) // 32 bytes
	Attest(userData []byte) ([]byte, error)
	PCR0() (string, error)
}

// Line is one epoch: two keys made at the start, and counts from 1. Both end with it. It does one thing at a time.
type Line struct {
	hw          Hardware // nil outside an enclave
	ed          ed25519.PrivateKey
	ml          *mldsa.PrivateKey
	edKey       string
	mlKey       string
	mlKeyHash   [32]byte
	epoch       string
	enforcement string
	measurement string
	count       uint64 // the last count taken
	prev        string
}

// NewLine makes a line's keys and its name. With no hardware its receipts say so.
func NewLine(hw Hardware) (*Line, error) {
	l := &Line{hw: hw, enforcement: stub, measurement: noPCR0}
	edSeed, err := l.seed()
	if err != nil {
		return nil, err
	}
	mlSeed, err := l.seed()
	if err != nil {
		return nil, err
	}
	l.ed = ed25519.NewKeyFromSeed(edSeed)
	if l.ml, err = mldsa.NewPrivateKey(mldsa.MLDSA87(), mlSeed); err != nil {
		return nil, err
	}
	ml := l.ml.PublicKey().Bytes()
	l.edKey, l.mlKey, l.mlKeyHash = b64(l.ed.Public().(ed25519.PublicKey)), b64(ml), sha256.Sum256(ml)
	if hw != nil {
		l.enforcement = measured
		if l.measurement, err = hw.PCR0(); err != nil {
			return nil, err
		}
	}
	start, err := l.random()
	if err != nil {
		return nil, err
	}
	l.epoch = hash64([]byte(l.edKey + ":" + b64(start)))
	return l, nil
}

// random is 32 bytes from the hardware alone, or from the kernel when there is none.
func (l *Line) random() ([]byte, error) {
	if l.hw != nil {
		return l.hw.Random()
	}
	b := make([]byte, 32)
	rand.Read(b)
	return b, nil
}

// seed hashes the hardware's randomness and the kernel's together, so a key never rests on either alone.
func (l *Line) seed() ([]byte, error) {
	b, err := l.random()
	if err != nil {
		return nil, err
	}
	kernel := make([]byte, 32)
	rand.Read(kernel)
	s := sha256.Sum256(append(b[:len(b):len(b)], kernel...))
	return s[:], nil
}

func (l *Line) sign(m []byte) (ed, ml string, err error) {
	s, err := l.ml.Sign(rand.Reader, m, &mldsa.Options{})
	return b64(ed25519.Sign(l.ed, m)), b64(s), err
}

// Hidden is what a file may be made from while its TOT is still unknown to everyone outside.
type Hidden struct {
	Nonce [32]byte
	Hash  [32]byte // of the TOT's record
	hw    Hardware
}

// Attest asks the hardware for a document of its own. Outside an enclave there is none.
func (h Hidden) Attest(userData []byte) ([]byte, error) {
	if h.hw == nil {
		return nil, nil
	}
	return h.hw.Attest(userData)
}

// Make draws a TOT, has make build a file while the TOT is hidden, and binds that file at the next count. Nothing else can
// take a count in between, and the TOT leaves only inside the receipt.
func (l *Line) Make(file func(Hidden) ([]byte, error)) ([]byte, *Receipt, error) {
	// Count N.
	nonce, err := l.random()
	if err != nil {
		return nil, nil, err
	}
	n, next := strconv.FormatUint(l.count+1, 10), strconv.FormatUint(l.count+2, 10)
	tot := TOT{
		Version: totVersion, NonceB64: b64(nonce), Counter: n, EpochID: l.epoch, PublicKeyB64: l.edKey,
		MLDSAKeyHashB64: b64(l.mlKeyHash[:]), ChainID: chainID,
	}
	if tot.SignatureB64, tot.MLDSASignatureB64, err = l.sign(tot.body()); err != nil {
		return nil, nil, err
	}
	h := Hidden{Nonce: [32]byte(nonce), Hash: tot.Hash(), hw: l.hw}
	b, err := file(h)
	if err != nil {
		return nil, nil, err
	}

	// Count N+1.
	r := &Receipt{
		Version:  version,
		Artifact: Artifact{"sha256", hash64(b)},
		Commit: Commit{
			NonceB64: tot.NonceB64, Counter: next, SlotCounter: n, SlotHashB64: b64(h.Hash[:]), EpochID: l.epoch,
			Atomic: true, PrevB64: l.prev, ChainID: chainID,
		},
		Signer:      Signer{PublicKeyB64: l.edKey, MLDSAPublicKeyB64: l.mlKey},
		Environment: Environment{Enforcement: l.enforcement, Measurement: l.measurement},
		TOT:         tot,
	}
	if l.hw != nil {
		r.Environment.Attestation = &Attestation{Format: nitro}
		doc, err := l.hw.Attest(r.userData(l.mlKeyHash))
		if err != nil {
			return nil, nil, err
		}
		r.Environment.Attestation.ReportB64 = b64(doc)
	}
	if r.Signer.SignatureB64, r.Signer.MLDSASignatureB64, err = l.sign(r.body()); err != nil {
		return nil, nil, err
	}
	l.count += 2
	l.prev = hash64(canonical(r))
	return b, r, nil
}
