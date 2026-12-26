package relay

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"
)

// The rounds' messages with a GPU's runner, as internal/nvping lays them out: 112 bytes, little-endian.
const (
	gpuMessageSize = 112
	gpuMagic       = 0x31564c44 // "DLV1"
	gpuReady       = 2          // host: round k is queued; seal its nonce for this IV
	gpuAnswer      = 4          // host: the GPU's answer
	gpuType        = 4
	gpuRound       = 8
	gpuValue       = 12 // in an answer: the GPU's flags
	gpuIV          = 16
	gpuSealed      = 28
	gpuTag         = 44
)

// HostCheats lists the ways a relay on a GPU's own machine can stand in for a host that is not honest, for the command
// line. The stand-in GPU of the tests has the same three; these are for a real GPU, whose runner is honest.
var HostCheats = []string{"guess", "replay", "same-iv"}

// HostCheat gives what a dishonest host does to each message on its way from the GPU's runner to the timer, or nil for
// an honest one. Each call gives a new one, for one run: it remembers the round before.
//
//	"guess"    puts 16 bytes of its own, an IV and a tag in place of the GPU's answer, and says the GPU did not fail
//	"replay"   answers each round with the GPU's answer to the round before
//	"same-iv"  names the IV of the round before, from round 2 on
func HostCheat(name string) (func(message []byte), error) {
	switch name {
	case "":
		return nil, nil
	case "guess":
		return func(m []byte) {
			if kind(m) == gpuAnswer {
				binary.LittleEndian.PutUint32(m[gpuValue:], 0)
				rand.Read(m[gpuIV : gpuTag+16])
			}
		}, nil
	case "replay":
		var before []byte
		return func(m []byte) {
			if kind(m) != gpuAnswer {
				return
			}
			honest := append([]byte{}, m...)
			if before != nil {
				round := binary.LittleEndian.Uint32(m[gpuRound:])
				copy(m, before)
				binary.LittleEndian.PutUint32(m[gpuRound:], round)
			}
			before = honest
		}, nil
	case "same-iv":
		var before []byte
		return func(m []byte) {
			if kind(m) != gpuReady {
				return
			}
			honest := append([]byte{}, m[gpuIV:gpuSealed]...)
			if before != nil && binary.LittleEndian.Uint32(m[gpuRound:]) > 1 {
				copy(m[gpuIV:gpuSealed], before)
			}
			before = honest
		}, nil
	}
	return nil, fmt.Errorf("unknown cheat %q; choose one of %v", name, HostCheats)
}

// kind is a message's type, or 0 for anything that is not one of the rounds' messages.
func kind(m []byte) uint32 {
	if len(m) != gpuMessageSize || binary.LittleEndian.Uint32(m[0:]) != gpuMagic {
		return 0
	}
	return binary.LittleEndian.Uint32(m[gpuType:])
}
