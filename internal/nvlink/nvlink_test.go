package nvlink

import (
	"bytes"
	"encoding/hex"
	"errors"
	"testing"
	"time"
)

func TestFrame(t *testing.T) {
	f, err := Frame(Secured, []byte{0xaa, 0xbb, 0xcc})
	if err != nil || hex.EncodeToString(f) != "010000000300000010000000aabbcc" {
		t.Fatalf("%x %v", f, err)
	}
	kind, payload, err := Open(f)
	if err != nil || kind != Secured || !bytes.Equal(payload, []byte{0xaa, 0xbb, 0xcc}) {
		t.Fatal(kind, payload, err)
	}
	full, err := Frame(Plain, make([]byte, MaxPayload))
	if err != nil || len(full) != 0x1200 {
		t.Fatal(len(full), err)
	}
	if _, _, err := Open(full); err != nil {
		t.Fatal(err)
	}
	for name, bad := range map[string][]byte{
		"short":            f[:11],
		"one byte missing": f[:len(f)-1],
		"one byte more":    append(bytes.Clone(f), 0),
		"another version":  append([]byte{1, 0, 0, 0, 3, 0, 0, 0, 0x11, 0, 0, 0}, 1, 2, 3),
		"another type":     append([]byte{3, 0, 0, 0, 3, 0, 0, 0, 0x10, 0, 0, 0}, 1, 2, 3),
		"no payload":       {0, 0, 0, 0, 0, 0, 0, 0, 0x10, 0, 0, 0},
		"too long":         append(bytes.Clone(full), 0),
	} {
		if _, _, err := Open(bad); err == nil {
			t.Errorf("%s: opened", name)
		}
	}
	if _, err := Frame(Plain, nil); err == nil {
		t.Error("an empty frame was made")
	}
	if _, err := Frame(Plain, make([]byte, MaxPayload+1)); err == nil {
		t.Error("a frame longer than the buffer was made")
	}
}

// pipe is a stream whose far end is a script: what the timer writes is kept, and what it reads was put there first.
type pipe struct{ in, out bytes.Buffer }

func (p *pipe) Write(b []byte) error { p.out.Write(b); return nil }
func (p *pipe) ReadFull(b []byte, _ time.Duration) error {
	if p.in.Len() < len(b) {
		return errors.New("timeout")
	}
	p.in.Read(b)
	return nil
}

func TestLink(t *testing.T) {
	p := &pipe{}
	l := Link{p, time.Second}
	p.in.Write([]byte{2, 0, 0, 0, 0xee, 0xff})
	answer, err := l.Exchange([]byte{1, 2, 3})
	if err != nil || !bytes.Equal(answer, []byte{0xee, 0xff}) || hex.EncodeToString(p.out.Bytes()) != "03000000010203" {
		t.Fatalf("%x %x %v", answer, p.out.Bytes(), err)
	}

	p.out.Reset()
	p.in.Write([]byte{1, 0, 0, 3, 0})
	pkg := bytes.Repeat([]byte{7}, 3152)
	if err := l.GivePackage(pkg); err != nil || !bytes.Equal(p.out.Bytes(), append([]byte{0x50, 0x0c, 0, 4}, pkg...)) {
		t.Fatalf("%x %v", p.out.Bytes()[:8], err)
	}
	p.out.Reset()
	p.in.Write([]byte{1, 0, 0, 3, 0})
	if err := l.GiveNothing(); err != nil || !bytes.Equal(p.out.Bytes(), []byte{0, 0, 0, 2}) {
		t.Fatalf("%x %v", p.out.Bytes(), err)
	}

	for name, script := range map[string][]byte{
		"the driver refused":      {1, 0, 0, 3, 1},
		"a frame for a result":    {1, 0, 0, 0, 0},
		"a result of two bytes":   {2, 0, 0, 3, 0, 0},
		"nothing":                 {},
		"half a record":           {5, 0, 0, 3, 0},
		"more than a GPU's frame": {0x01, 0x12, 0, 3},
	} {
		p.in.Reset()
		p.in.Write(script)
		if err := l.GivePackage(pkg); err == nil {
			t.Errorf("%s: taken as a yes", name)
		}
	}
	for name, script := range map[string][]byte{
		"a result for a frame": {1, 0, 0, 3, 0},
		"an empty frame":       {0, 0, 0, 0},
		"nothing":              {},
	} {
		p.in.Reset()
		p.in.Write(script)
		if _, err := l.Exchange([]byte{1}); err == nil {
			t.Errorf("%s: taken as an answer", name)
		}
	}
}
