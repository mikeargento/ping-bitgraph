// Package nvkeys is the key schedule NVIDIA's driver runs after its SPDM session with a GPU, and the key package a
// timer hands the host in place of the session's secret: every key the driver needs but one.
//
// It follows sentry/nv_keys.c and sentry/nv_key_package.h of github.com/Bill-Foster-Illinois/dblv-blackwell (MIT,
// see NOTICE), which were written from NVIDIA's open driver, release 620.85.02. What a GPU's own firmware derives is
// not open source and is taken to match the driver, since the two must agree for the driver to work.
//
// Blackwell only. Every key is 32 bytes and comes from HKDF-Expand with SHA-256.
package nvkeys

import (
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/binary"
	"errors"
)

// KeySize is the size of every key here.
const KeySize = 32

// Key is one key.
type Key = [KeySize]byte

// The driver's labels for a channel's keys (cc_keystore.h). The third "e" in "keyseeed" is the driver's.
const (
	labelFirstSeed = "ce_channel"
	labelNextSeed  = "update_keyseeed"
	labelHostToGPU = "update_key1"
	labelGPUToHost = "update_key2"
)

// expand is HKDF-Expand(key, label), 32 bytes. The driver passes the label without a closing zero.
func expand(key Key, label string) (out Key) {
	b, err := hkdf.Expand(sha256.New, key[:], label, KeySize)
	if err != nil {
		panic(err) // only for a length HKDF cannot give, and 32 is not one
	}
	copy(out[:], b)
	return out
}

// ExportMasterKey is what the driver keeps of an SPDM session: the first 32 bytes of its export master secret.
func ExportMasterKey(secret []byte) (key Key, err error) {
	if len(secret) < KeySize {
		return key, errors.New("the export master secret is too short")
	}
	copy(key[:], secret)
	return key, nil
}

// Labelled is a key the driver names by a label, such as "cpu_gsp_locked_rpc".
func Labelled(master Key, label string) Key { return expand(master, label) }

// Channel is the pair of keys of one copy-engine channel.
type Channel struct {
	HostToGPU Key // the host seals, the GPU opens
	GPUToHost Key // the GPU seals, the host opens
}

// Chain is the driver's seed chain. Each new copy-engine channel takes a key pair from the seed, and the seed moves
// on. Whoever holds a seed can make every later seed and pair, and no earlier one.
type Chain struct {
	seed Key
	next uint32 // the place in the chain of the channel Next will key
}

// NewChain starts the chain at channel 0.
func NewChain(master Key) *Chain { return &Chain{seed: expand(master, labelFirstSeed)} }

// Next gives the next channel's keys and moves the seed on.
func (c *Chain) Next() Channel {
	now := c.seed
	c.seed = expand(now, labelNextSeed)
	c.next++
	return Channel{HostToGPU: expand(now, labelHostToGPU), GPUToHost: expand(now, labelGPUToHost)}
}

// Labels are the keys the driver derives by name on Blackwell, for its traffic with the GSP and SEC2, in releases 580
// to 620. A package holds a key for each. The last is new in release 620: the driver halts the GPU without it.
var Labels = []string{
	"gsp_cpu_locked_rpc",
	"cpu_gsp_locked_rpc",
	"gsp_cpu_dma",
	"cpu_gsp_dma",
	"gsp_cpu_replayable_fault",
	"gsp_cpu_non_replayable_fault",
	"cpu_gsp_nvle_p2p_wrapping",
	"cpu_sec2_data_user",
	"cpu_sec2_hmac_user",
	"cpu_sec2_data_kernel",
	"cpu_sec2_hmac_kernel",
	"cpu_sec2_data_scrubber",
	"cpu_sec2_hmac_scrubber",
	"cpu_sec2_data_heartbeat",
}

// The key package's layout, little-endian (nv_key_package.h):
//
//	0      magic, "DBLVKEY1"
//	8      W, the withheld channel's place in the seed chain, from 0
//	12     the number of labelled keys
//	16     the seed for channel W + 1
//	48     channel W's GPU-to-host key
//	80     labelled keys: a label of up to 31 characters, zero-padded to 32 bytes, then its key
//	1104   key pairs of channels 0 to W - 1: host-to-GPU key, then GPU-to-host key
const (
	PackageSize    = offChannels + MaxChannels*2*KeySize
	MaxChannels    = 32 // W is at most 31
	packageMagic   = "DBLVKEY1"
	maxLabels      = 16
	labelSize      = 32
	offWithheld    = 8
	offLabelCount  = 12
	offSeedAfter   = 16
	offWithheldD2H = 48
	offLabels      = 80
	offChannels    = offLabels + maxLabels*(labelSize+KeySize)
)

// Package builds what the host's driver is given in place of the export master key: the labelled keys, the pairs of
// the channels before channel w, channel w's GPU-to-host key, and the seed for channel w + 1. It does not hold channel
// w's host-to-GPU key, nor any seed that key follows from. That key is returned apart, for the timer alone: without it
// the host cannot open a nonce sealed for channel w, so it cannot answer one without the GPU.
func Package(master Key, w uint32) (pkg []byte, withheld Channel, err error) {
	if w >= MaxChannels {
		return nil, withheld, errors.New("the withheld channel must be 0 to 31")
	}
	pkg = make([]byte, PackageSize)
	copy(pkg, packageMagic)
	binary.LittleEndian.PutUint32(pkg[offWithheld:], w)
	binary.LittleEndian.PutUint32(pkg[offLabelCount:], uint32(len(Labels)))
	for i, label := range Labels {
		entry := pkg[offLabels+i*(labelSize+KeySize):]
		key := Labelled(master, label)
		copy(entry[:labelSize-1], label)
		copy(entry[labelSize:], key[:])
	}
	chain := NewChain(master)
	for n := uint32(0); n < w; n++ {
		pair := chain.Next()
		entry := pkg[offChannels+int(n)*2*KeySize:]
		copy(entry, pair.HostToGPU[:])
		copy(entry[KeySize:], pair.GPUToHost[:])
	}
	withheld = chain.Next() // the seed has now moved on to channel w + 1's
	copy(pkg[offWithheldD2H:], withheld.GPUToHost[:])
	copy(pkg[offSeedAfter:], chain.seed[:])
	return pkg, withheld, nil
}
