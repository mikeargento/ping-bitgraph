// Package nsm asks the Nitro Security Module for randomness and attestations, and checks attestations afterwards.
package nsm

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"time"
)

// RootSHA256 is the SHA-256 of the AWS Nitro Enclaves root certificate, as AWS publishes it.
const RootSHA256 = "641a0321a3e244efe456463195d606317ed7cdcc3c1756e09893f3c68f79bb5b"

func reply(req []byte, name string) (map[any]any, error) {
	raw, err := ask(req)
	if err != nil {
		return nil, err
	}
	v, err := decode(raw)
	if err != nil {
		return nil, err
	}
	m, _ := v.(map[any]any)
	inner, ok := m[name].(map[any]any)
	if !ok {
		return nil, fmt.Errorf("the NSM did not answer %s: %v", name, v)
	}
	return inner, nil
}

// Module is the enclave's own security module.
type Module struct{}

// Random returns 32 bytes from the Nitro hardware.
func (Module) Random() ([]byte, error) {
	m, err := reply(text("GetRandom"), "GetRandom")
	if err != nil {
		return nil, err
	}
	b, _ := m["random"].([]byte)
	if len(b) < 32 {
		return nil, errors.New("the NSM returned too few random bytes")
	}
	return b[:32], nil
}

// Attest returns an attestation document carrying userData.
func (Module) Attest(userData []byte) ([]byte, error) {
	req := append(mapping(1), text("Attestation")...)
	req = append(req, mapping(1)...)
	req = append(append(req, text("user_data")...), blob(userData)...)
	m, err := reply(req, "Attestation")
	if err != nil {
		return nil, err
	}
	doc, _ := m["document"].([]byte)
	if len(doc) == 0 {
		return nil, errors.New("the NSM returned no document")
	}
	return doc, nil
}

// PCR0 is this enclave's own fingerprint, read from an attestation of its own.
func (m Module) PCR0() (string, error) {
	doc, err := m.Attest([]byte("pcr0"))
	if err != nil {
		return "", err
	}
	d, err := Verify(doc, RootSHA256)
	if err != nil {
		return "", err
	}
	return d.PCR0, nil
}

// Document is the part of an attestation this experiment uses.
type Document struct {
	Time     time.Time
	PCR0     string
	UserData []byte
	Region   string // the AWS region its certificates name, such as "us-west-2"; empty if they name none
}

// region reads the AWS region out of a verified chain of certificates. The certificate AWS's root signs is a region's
// own, named "<id>.<region>.aws.nitro-enclaves", so the region rests on the same root as the rest of the attestation.
func region(chain []*x509.Certificate) string {
	if len(chain) < 3 {
		return ""
	}
	name, ok := strings.CutSuffix(chain[len(chain)-2].Subject.CommonName, ".aws.nitro-enclaves")
	if !ok {
		return ""
	}
	name = name[strings.LastIndex(name, ".")+1:]
	for _, c := range name {
		if !(c >= 'a' && c <= 'z') && !(c >= '0' && c <= '9') && c != '-' {
			return ""
		}
	}
	return name
}

// Verify checks an attestation's signature and its certificates, at the time it names, up to the root certificate whose
// SHA-256 is given: RootSHA256, except in tests.
func Verify(doc []byte, root string) (*Document, error) {
	v, err := decode(doc)
	if err != nil {
		return nil, err
	}
	cose, _ := v.([]any)
	if len(cose) != 4 {
		return nil, errors.New("not a COSE_Sign1 message")
	}
	protected, ok1 := cose[0].([]byte)
	payload, ok2 := cose[2].([]byte)
	sig, ok3 := cose[3].([]byte)
	if !ok1 || !ok2 || !ok3 || len(sig) != 96 {
		return nil, errors.New("not a COSE_Sign1 message")
	}
	ph, err := decode(protected)
	if err != nil {
		return nil, err
	}
	if m, _ := ph.(map[any]any); m[uint64(1)] != int64(-35) {
		return nil, errors.New("not signed with ECDSA P-384")
	}
	pv, err := decode(payload)
	if err != nil {
		return nil, err
	}
	p, _ := pv.(map[any]any)
	ms, ok := p["timestamp"].(uint64)
	if !ok {
		return nil, errors.New("the attestation has no time")
	}
	out := &Document{Time: time.UnixMilli(int64(ms)).UTC()}

	leafDER, _ := p["certificate"].([]byte)
	leaf, err := x509.ParseCertificate(leafDER)
	if err != nil {
		return nil, err
	}
	bundle, _ := p["cabundle"].([]any)
	if len(bundle) == 0 {
		return nil, errors.New("the attestation has no certificates")
	}
	roots, between := x509.NewCertPool(), x509.NewCertPool()
	for i, x := range bundle {
		der, _ := x.([]byte)
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, err
		}
		if i > 0 {
			between.AddCert(cert)
			continue
		}
		if sum := sha256.Sum256(der); hex.EncodeToString(sum[:]) != root {
			return nil, errors.New("its root certificate is not the AWS Nitro root")
		}
		roots.AddCert(cert)
	}
	chains, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: between, CurrentTime: out.Time, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}})
	if err != nil {
		return nil, err
	}
	out.Region = region(chains[0])
	key, ok := leaf.PublicKey.(*ecdsa.PublicKey)
	if !ok {
		return nil, errors.New("the certificate's key is not ECDSA")
	}
	signed := append(array(4), text("Signature1")...)
	signed = append(signed, blob(protected)...)
	signed = append(signed, blob(nil)...)
	signed = append(signed, blob(payload)...)
	sum := sha512.Sum384(signed)
	if !ecdsa.Verify(key, sum[:], new(big.Int).SetBytes(sig[:48]), new(big.Int).SetBytes(sig[48:])) {
		return nil, errors.New("the attestation's signature is wrong")
	}
	pcrs, _ := p["pcrs"].(map[any]any)
	pcr0, _ := pcrs[uint64(0)].([]byte)
	out.PCR0 = hex.EncodeToString(pcr0)
	out.UserData, _ = p["user_data"].([]byte)
	return out, nil
}
