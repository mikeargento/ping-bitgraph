package relay

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func message(kind, round uint32, fill byte) []byte {
	m := bytes.Repeat([]byte{fill}, gpuMessageSize)
	binary.LittleEndian.PutUint32(m[0:], gpuMagic)
	binary.LittleEndian.PutUint32(m[gpuType:], kind)
	binary.LittleEndian.PutUint32(m[gpuRound:], round)
	binary.LittleEndian.PutUint32(m[gpuValue:], 0)
	return m
}

// Each cheat changes the messages it is for and no others, and an unknown name is refused.
func TestHostCheat(t *testing.T) {
	if turn, err := HostCheat(""); turn != nil || err != nil {
		t.Fatal("an honest host changes nothing")
	}
	if _, err := HostCheat("gues"); err == nil {
		t.Fatal("a name that is no cheat was taken")
	}
	body := func(m []byte) []byte { return m[gpuIV : gpuTag+16] }

	guess, _ := HostCheat("guess")
	ready, answer := message(gpuReady, 1, 7), message(gpuAnswer, 1, 7)
	binary.LittleEndian.PutUint32(answer[gpuValue:], 1)
	guess(ready)
	guess(answer)
	if !bytes.Equal(ready, message(gpuReady, 1, 7)) {
		t.Fatal("guess changed a ready")
	}
	if bytes.Equal(body(answer), body(message(gpuAnswer, 1, 7))) || binary.LittleEndian.Uint32(answer[gpuValue:]) != 0 {
		t.Fatal("guess left the GPU's answer, or its flag")
	}

	replay, _ := HostCheat("replay")
	one, two, three := message(gpuAnswer, 1, 1), message(gpuAnswer, 2, 2), message(gpuAnswer, 3, 3)
	replay(one)
	replay(two)
	replay(three)
	if !bytes.Equal(one, message(gpuAnswer, 1, 1)) {
		t.Fatal("replay changed the first answer")
	}
	if !bytes.Equal(body(two), body(message(gpuAnswer, 1, 1))) || binary.LittleEndian.Uint32(two[gpuRound:]) != 2 {
		t.Fatal("replay: round 2 should carry round 1's answer under its own number")
	}
	if !bytes.Equal(body(three), body(message(gpuAnswer, 2, 2))) || binary.LittleEndian.Uint32(three[gpuRound:]) != 3 {
		t.Fatal("replay: round 3 should carry round 2's answer under its own number")
	}

	same, _ := HostCheat("same-iv")
	r1, r2, r3, a := message(gpuReady, 1, 1), message(gpuReady, 2, 2), message(gpuReady, 3, 3), message(gpuAnswer, 2, 9)
	same(r1)
	same(r2)
	same(a)
	same(r3)
	iv := func(m []byte) []byte { return m[gpuIV:gpuSealed] }
	if !bytes.Equal(r1, message(gpuReady, 1, 1)) || !bytes.Equal(a, message(gpuAnswer, 2, 9)) {
		t.Fatal("same-iv changed the first ready, or an answer")
	}
	if !bytes.Equal(iv(r2), iv(message(gpuReady, 1, 1))) || !bytes.Equal(iv(r3), iv(message(gpuReady, 2, 2))) {
		t.Fatal("same-iv: each ready after the first should name the IV of the round before")
	}
	if !bytes.Equal(r2[gpuSealed:], message(gpuReady, 2, 2)[gpuSealed:]) {
		t.Fatal("same-iv changed more than the IV")
	}
}
