// Package nvlink is how a timer's SPDM messages reach a GPU: NVIDIA's framing of each message, and the link that
// carries a frame to a relay in the GPU's host and brings the GPU's answer back.
//
// It follows sentry/nv_framing.c, sentry/nv_link.c and sentry/transport_nv.c of
// github.com/Bill-Foster-Illinois/dblv-blackwell (MIT, see NOTICE). The framing is the driver's own, from NVIDIA's open
// driver, release 620.85.02.
//
// A frame is a 12-byte header and a payload, all little-endian:
//
//	bytes 0-3    type      0 plain SPDM, 1 secured SPDM, 2 secured application message
//	bytes 4-7    size      of the payload, in bytes
//	bytes 8-11   version   0x10
//
// The driver shares a buffer of 0x1200 bytes with the GPU, so no frame is longer. The relay needs no key and learns
// none. Whatever it does to a frame, the session's own checks decide.
package nvlink

import (
	"encoding/binary"
	"errors"
	"fmt"
	"time"
)

// The kinds of frame.
const (
	Plain       = 0
	Secured     = 1
	Application = 2
)

const (
	HeaderSize   = 12
	frameVersion = 0x10
	MaxFrame     = 0x1200
	MaxPayload   = MaxFrame - HeaderSize
)

// Frame puts a payload in NVIDIA's frame.
func Frame(kind uint32, payload []byte) ([]byte, error) {
	if len(payload) == 0 || len(payload) > MaxPayload || kind > Application {
		return nil, errors.New("a frame's payload must be 1 to 4,596 bytes")
	}
	f := make([]byte, HeaderSize, HeaderSize+len(payload))
	binary.LittleEndian.PutUint32(f[0:], kind)
	binary.LittleEndian.PutUint32(f[4:], uint32(len(payload)))
	binary.LittleEndian.PutUint32(f[8:], frameVersion)
	return append(f, payload...), nil
}

// Open reads a frame. The header must account for every byte received, no more and no fewer.
func Open(frame []byte) (kind uint32, payload []byte, err error) {
	if len(frame) < HeaderSize || len(frame) > MaxFrame {
		return 0, nil, errors.New("not a frame")
	}
	kind = binary.LittleEndian.Uint32(frame[0:])
	size := binary.LittleEndian.Uint32(frame[4:])
	if binary.LittleEndian.Uint32(frame[8:]) != frameVersion || kind > Application {
		return 0, nil, errors.New("a frame of a version or type not known")
	}
	if uint64(size) != uint64(len(frame)-HeaderSize) || size == 0 {
		return 0, nil, errors.New("a frame's size does not match its bytes")
	}
	return kind, frame[HeaderSize:], nil
}

// The kinds of record on the link. Each record is a 4-byte little-endian word and then its bytes: the low 24 bits of
// the word are the number of bytes, and the top 8 say what they are.
const (
	recFrame      = 0 // a frame for the GPU, or the GPU's answer
	recHostKey    = 1 // timer to relay: the end, with the key the host is to have
	recNoKey      = 2 // timer to relay: the end, and the host gets no key
	recResult     = 3 // relay to timer: one byte, 0 if the host's driver took it
	recKeyPackage = 4 // timer to relay: the end, with a key package
)

// Stream is the connection to the relay. *sock.Conn is one.
type Stream interface {
	Write(b []byte) error
	ReadFull(b []byte, timeout time.Duration) error
}

// Link carries records over a stream. A GPU that stops answering must not hang the timer, so every read has a limit.
type Link struct {
	S       Stream
	Timeout time.Duration
}

func (l Link) send(kind byte, data []byte) error {
	if len(data) > MaxFrame {
		return errors.New("a record longer than the GPU's buffer")
	}
	word := []byte{byte(len(data)), byte(len(data) >> 8), byte(len(data) >> 16), kind}
	return l.S.Write(append(word, data...))
}

func (l Link) receive() (kind byte, data []byte, err error) {
	var word [4]byte
	if err := l.S.ReadFull(word[:], l.Timeout); err != nil {
		return 0, nil, err
	}
	size := int(word[0]) | int(word[1])<<8 | int(word[2])<<16
	if size > MaxFrame {
		return 0, nil, errors.New("the relay sent more than a GPU's buffer holds")
	}
	data = make([]byte, size)
	if size > 0 {
		if err := l.S.ReadFull(data, l.Timeout); err != nil {
			return 0, nil, err
		}
	}
	return word[3], data, nil
}

// Exchange sends one frame to the GPU and returns the frame it leaves in answer.
func (l Link) Exchange(frame []byte) ([]byte, error) {
	if err := l.send(recFrame, frame); err != nil {
		return nil, err
	}
	kind, answer, err := l.receive()
	if err != nil {
		return nil, err
	}
	if kind != recFrame || len(answer) == 0 {
		return nil, fmt.Errorf("the relay answered a frame with a record of kind %d", kind)
	}
	return answer, nil
}

// GivePackage is the timer's last word: the key package for the host's driver. It returns once the relay says the
// driver took it.
func (l Link) GivePackage(pkg []byte) error { return l.lastWord(recKeyPackage, pkg) }

// GiveNothing ends the session and tells the host it gets no key, so its driver gives up on the GPU.
func (l Link) GiveNothing() error { return l.lastWord(recNoKey, nil) }

func (l Link) lastWord(kind byte, data []byte) error {
	if err := l.send(kind, data); err != nil {
		return err
	}
	got, answer, err := l.receive()
	if err != nil {
		return err
	}
	if got != recResult || len(answer) != 1 || answer[0] != 0 {
		return errors.New("the relay did not confirm that the host's driver took it")
	}
	return nil
}
