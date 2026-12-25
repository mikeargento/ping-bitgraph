package bitgraph

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"time"

	"pingtiming/internal/nsm"
)

// Rules is what a checker brings with it.
type Rules struct {
	PCR0 string // the enclave image to accept; empty accepts any, so read Checked.PCR0
	Root string // SHA-256 of the certificate to trust in place of AWS's, for tests only
}

// Checked is a receipt that holds.
type Checked struct {
	Epoch   string
	Count   uint64 // the TOT's; the file is bound at the next one
	Nonce   [32]byte
	TOTHash [32]byte
	PCR0    string    // the enclave image; empty when it was not made in one
	Time    time.Time // when the hardware attested it, by AWS's clock
	Region  string    // the AWS region the attestation's certificates name, such as "us-west-2"

	prev, hash string
}

// Check verifies a receipt against its file.
func Check(receipt, file []byte, rules Rules) (*Checked, error) {
	var r Receipt
	var raw any
	if err := json.Unmarshal(receipt, &r); err != nil {
		return nil, err
	}
	if err := json.Unmarshal(receipt, &raw); err != nil {
		return nil, err
	}
	// Exactly the format's fields and no others, or what is shown could differ from what was signed.
	if !bytes.Equal(canonical(raw), canonical(r)) {
		return nil, errors.New("the receipt has a field the format does not have, or lacks one")
	}
	t, m, s := r.TOT, r.Commit, r.Signer
	if r.Version != version || t.Version != totVersion || r.Artifact.HashAlg != "sha256" || !m.Atomic || m.ChainID != chainID || t.ChainID != chainID {
		return nil, errors.New("not a bitgraph-tot-v3 receipt")
	}
	for _, x := range []string{r.Artifact.DigestB64, m.NonceB64, m.SlotHashB64, m.EpochID, s.PublicKeyB64, t.MLDSAKeyHashB64} {
		if _, err := unb64(x, 32); err != nil {
			return nil, err
		}
	}
	if m.PrevB64 != "" {
		if _, err := unb64(m.PrevB64, 32); err != nil {
			return nil, err
		}
	}
	c := &Checked{Epoch: m.EpochID, TOTHash: t.Hash(), prev: m.PrevB64, hash: hash64(canonical(r))}
	nonce, _ := unb64(m.NonceB64, 32)
	c.Nonce = [32]byte(nonce)

	ed, _ := unb64(s.PublicKeyB64, ed25519.PublicKeySize)
	mlRaw, err := unb64(s.MLDSAPublicKeyB64, mldsa.MLDSA87().PublicKeySize())
	if err != nil {
		return nil, err
	}
	ml, err := mldsa.NewPublicKey(mldsa.MLDSA87(), mlRaw)
	if err != nil {
		return nil, err
	}
	for _, x := range []struct {
		name, ed, ml string
		body         []byte
	}{{"TOT", t.SignatureB64, t.MLDSASignatureB64, t.body()}, {"receipt", s.SignatureB64, s.MLDSASignatureB64, r.body()}} {
		if sig, err := unb64(x.ed, ed25519.SignatureSize); err != nil || !ed25519.Verify(ed, x.body, sig) {
			return nil, fmt.Errorf("the %s's Ed25519 signature is wrong", x.name)
		}
		if sig, err := unb64(x.ml, mldsa.MLDSA87().SignatureSize()); err != nil || mldsa.Verify(ml, x.body, sig, &mldsa.Options{}) != nil {
			return nil, fmt.Errorf("the %s's ML-DSA-87 signature is wrong", x.name)
		}
	}

	if m.SlotHashB64 != b64(c.TOTHash[:]) || m.NonceB64 != t.NonceB64 || m.EpochID != t.EpochID || m.SlotCounter != t.Counter ||
		s.PublicKeyB64 != t.PublicKeyB64 || t.MLDSAKeyHashB64 != hash64(mlRaw) {
		return nil, errors.New("the receipt names another TOT")
	}
	n, err1 := strconv.ParseUint(t.Counter, 10, 63)
	next, err2 := strconv.ParseUint(m.Counter, 10, 63)
	if err1 != nil || err2 != nil || strconv.FormatUint(n, 10) != t.Counter || strconv.FormatUint(next, 10) != m.Counter || n == 0 || next != n+1 {
		return nil, errors.New("the two counts are not next to each other")
	}
	c.Count = n
	if r.Artifact.DigestB64 != hash64(file) {
		return nil, errors.New("the receipt is for another file")
	}

	e := r.Environment
	if e.Enforcement == stub && e.Measurement == noPCR0 && e.Attestation == nil {
		if rules.PCR0 != "" {
			return nil, errors.New("not made in an enclave")
		}
		return c, nil
	}
	if e.Enforcement != measured || e.Attestation == nil || e.Attestation.Format != nitro {
		return nil, errors.New("it has no attestation")
	}
	doc, err := unb64(e.Attestation.ReportB64, -1)
	if err != nil {
		return nil, err
	}
	d, err := rules.Attested(doc, r.userData(sha256.Sum256(mlRaw)))
	if err != nil {
		return nil, fmt.Errorf("attestation: %w", err)
	}
	if d.PCR0 != e.Measurement {
		return nil, errors.New("attestation: the receipt names another image")
	}
	c.PCR0, c.Time, c.Region = d.PCR0, d.Time, d.Region
	return c, nil
}

// Attested checks one attestation up to the root, that it is about userData, and that an accepted image asked for it.
func (rules Rules) Attested(doc, userData []byte) (*nsm.Document, error) {
	root := rules.Root
	if root == "" {
		root = nsm.RootSHA256
	}
	d, err := nsm.Verify(doc, root)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(d.UserData, userData) {
		return nil, errors.New("it attests something else")
	}
	if rules.PCR0 != "" && d.PCR0 != rules.PCR0 {
		return nil, fmt.Errorf("made by another image, %s", d.PCR0)
	}
	return d, nil
}

// unb64 reads standard base64 written the one standard way. A size of -1 takes any.
func unb64(s string, size int) ([]byte, error) {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil || b64(b) != s || (size >= 0 && len(b) != size) {
		return nil, errors.New("malformed base64 in the receipt")
	}
	return b, nil
}

// Follows says whether next is the receipt right after c on the same line.
func (c *Checked) Follows(next *Checked) bool {
	return next.Epoch == c.Epoch && next.prev == c.hash && next.Count == c.Count+2
}
