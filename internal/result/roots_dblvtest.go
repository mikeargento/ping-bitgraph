//go:build dblvtest

package result

// This file is compiled only with the dblvtest tag, for trying the GPU path against a stand-in GPU (cmd/mockgpu) on
// real hardware. It adds one more root, given at build time:
//
//	go build -tags dblvtest -ldflags "-X pingtiming/internal/result.testRoot=HASH" ./cmd/...
//
// An image built this way has another fingerprint than the published one and is never published. TEST ONLY.
var testRoot string

// TestBuild says so in the enclave's log.
const TestBuild = true

func init() { NvidiaRoots = append(NvidiaRoots, hash32(testRoot)) }
