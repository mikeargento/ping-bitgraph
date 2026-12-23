// Package nsmtest is a stand-in for the Nitro hardware, for tests on a computer that has none. Its documents have the
// shape of real ones and lead to a root certificate of its own, which nothing accepts unless a test says so.
package nsmtest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/hex"
	"math/big"
	"time"
)

// Module implements bitgraph.Hardware.
type Module struct {
	Image   [48]byte // its PCR0
	Root    []byte   // DER
	leafDER []byte
	leaf    *ecdsa.PrivateKey
	Fail    error // when set, every call to Attest returns it
}

// New makes a module with keys of its own, running the image that name stands for.
func New(name string) *Module {
	m := &Module{Image: sha512.Sum384([]byte(name))}
	rootKey := must(ecdsa.GenerateKey(elliptic.P384(), rand.Reader))
	m.leaf = must(ecdsa.GenerateKey(elliptic.P384(), rand.Reader))
	from := time.Now().Add(-time.Hour)
	root := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "TEST root, not AWS"}, NotBefore: from, NotAfter: from.AddDate(1, 0, 0),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, SignatureAlgorithm: x509.ECDSAWithSHA384,
	}
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "TEST enclave, not AWS"}, NotBefore: from, NotAfter: from.AddDate(0, 0, 1),
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature, SignatureAlgorithm: x509.ECDSAWithSHA384,
	}
	m.Root = must(x509.CreateCertificate(rand.Reader, root, root, &rootKey.PublicKey, rootKey))
	m.leafDER = must(x509.CreateCertificate(rand.Reader, leaf, root, &m.leaf.PublicKey, rootKey))
	return m
}

// RootSHA256 is what a test gives a checker in place of the AWS root's.
func (m *Module) RootSHA256() string { s := sha256.Sum256(m.Root); return hex.EncodeToString(s[:]) }

func (m *Module) PCR0() (string, error) { return hex.EncodeToString(m.Image[:]), nil }

func (m *Module) Random() ([]byte, error) {
	b := make([]byte, 32)
	rand.Read(b)
	return b, nil
}

func (m *Module) Attest(userData []byte) ([]byte, error) {
	if m.Fail != nil {
		return nil, m.Fail
	}
	payload := join(head(5, 7),
		text("module_id"), text("test"),
		text("digest"), text("SHA384"),
		text("timestamp"), head(0, uint64(time.Now().UnixMilli())),
		text("pcrs"), head(5, 1), head(0, 0), blob(m.Image[:]),
		text("certificate"), blob(m.leafDER),
		text("cabundle"), head(4, 1), blob(m.Root),
		text("user_data"), blob(userData))
	protected := join(head(5, 1), head(0, 1), head(1, 34)) // ES384
	sum := sha512.Sum384(join(head(4, 4), text("Signature1"), blob(protected), blob(nil), blob(payload)))
	r, s, err := ecdsa.Sign(rand.Reader, m.leaf, sum[:])
	if err != nil {
		return nil, err
	}
	sig := make([]byte, 96)
	r.FillBytes(sig[:48])
	s.FillBytes(sig[48:])
	return join(head(4, 4), blob(protected), head(5, 0), blob(payload), blob(sig)), nil
}

func head(major byte, n uint64) []byte {
	switch {
	case n < 24:
		return []byte{major<<5 | byte(n)}
	case n < 1<<8:
		return []byte{major<<5 | 24, byte(n)}
	case n < 1<<16:
		return binary.BigEndian.AppendUint16([]byte{major<<5 | 25}, uint16(n))
	}
	return binary.BigEndian.AppendUint64([]byte{major<<5 | 27}, n)
}

func text(s string) []byte { return append(head(3, uint64(len(s))), s...) }
func blob(b []byte) []byte { return append(head(2, uint64(len(b))), b...) }

func join(parts ...[]byte) (out []byte) {
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}
