package gputest

import (
	"crypto/rand"
	"errors"
	"time"

	"pingtiming/internal/sock"
)

// Host plays a GPU's host in the timed rounds: the runner that queues each round, names its IV, hands the sealed
// nonce to the GPU and sends the GPU's answer back. Its messages are those of semaphore-gate/live_proto.h.
type Host struct {
	GPU     *GPU
	Channel uint32        // the channel the rounds run on
	Delay   time.Duration // each answer is held back this long
	// Cheat is one way of not being honest:
	//   "guess"    answers with 16 bytes of its own, sealed with the channel's GPU-to-host key, which a host holds
	//   "replay"   answers each round with the answer to the round before
	//   "same-iv"  names the IV of the round before, from round 2 on
	//   "silent"   never answers round 3
	//   "flagged"  says the GPU failed every round
	//   "flagged-right"  passes on the GPU's true answer, and says the GPU failed
	Cheat string
	Tap   func(message []byte, toHost bool) // sees every message
}

const messageSize = 112

func (h *Host) message(kind, round, value uint32) []byte {
	m := make([]byte, messageSize)
	le.PutUint32(m[0:], 0x31564c44)
	le.PutUint32(m[4:], kind)
	le.PutUint32(m[8:], round)
	le.PutUint32(m[12:], value)
	return m
}

func (h *Host) write(c *sock.Conn, m []byte) error {
	if h.Tap != nil {
		h.Tap(m, false)
	}
	return c.Write(m)
}

func (h *Host) read(c *sock.Conn) ([]byte, error) {
	m := make([]byte, messageSize)
	if err := c.ReadFull(m, 5*time.Second); err != nil {
		return nil, err
	}
	if h.Tap != nil {
		h.Tap(m, true)
	}
	return m, nil
}

// Serve runs one run of rounds on c.
func (h *Host) Serve(c *sock.Conn) error {
	c.SetWait(100 * time.Millisecond)
	hello, err := h.read(c)
	if err != nil {
		return err
	}
	if le.Uint32(hello[4:]) != 1 {
		return errors.New("gputest: the run did not begin with HELLO")
	}
	rounds := le.Uint32(hello[12:])
	if err := h.write(c, h.message(1, 0, rounds)); err != nil {
		return err
	}
	var before []byte // the answer to the round before
	for k := uint32(1); k <= rounds; k++ {
		ready := h.message(2, k, 0)
		counter := k
		if h.Cheat == "same-iv" && k > 1 {
			counter = k - 1
		}
		le.PutUint32(ready[16:], 100+counter) // the channel's IV: a counter that only goes up
		if err := h.write(c, ready); err != nil {
			return err
		}
		nonce, err := h.read(c)
		if err != nil {
			return err
		}
		if le.Uint32(nonce[4:]) != 3 || le.Uint32(nonce[8:]) != k {
			return errors.New("gputest: a nonce for another round")
		}
		if h.Cheat == "silent" && k == 3 {
			time.Sleep(time.Second)
			return nil
		}
		answer := h.message(4, k, 0)
		switch h.Cheat {
		case "guess":
			var guess [16]byte
			rand.Read(guess[:])
			iv := [12]byte{byte(k), 0xee}
			out := gcm(h.GPU.channels[h.Channel].GPUToHost[:]).Seal(nil, iv[:], guess[:], nil)
			copy(answer[16:], iv[:])
			copy(answer[28:], out)
		case "flagged":
			le.PutUint32(answer[12:], 1)
		default:
			iv, sealed, tag, err := h.GPU.Answer(h.Channel, [12]byte(nonce[16:28]), [16]byte(nonce[28:44]), [16]byte(nonce[44:60]))
			if err != nil || h.Cheat == "flagged-right" {
				le.PutUint32(answer[12:], 1) // the GPU failed the nonce, and an honest host says so
			}
			copy(answer[16:], iv[:])
			copy(answer[28:], sealed[:])
			copy(answer[44:], tag[:])
		}
		if h.Cheat == "replay" && before != nil {
			honest := answer
			answer = append([]byte{}, before...)
			le.PutUint32(answer[8:], k)
			before = honest
		} else {
			before = answer
		}
		time.Sleep(h.Delay)
		if err := h.write(c, answer); err != nil {
			return err
		}
	}
	return h.write(c, h.message(5, 0, 0))
}

// Relay plays the relay in the GPU's host during the start-up session: it passes each frame to the GPU and the
// answer back, and at the end takes the timer's last word for the driver.
type Relay struct {
	GPU     *GPU
	Refuse  bool   // the driver does not take what it is given
	Package []byte // the key package the timer gave, if it gave one
	NoKey   bool   // the timer said the host gets no key
}

// Serve carries one session on c.
func (r *Relay) Serve(c *sock.Conn) error {
	c.SetWait(100 * time.Millisecond)
	for {
		var word [4]byte
		if err := c.ReadFull(word[:], 5*time.Second); err != nil {
			return err
		}
		data := make([]byte, int(word[0])|int(word[1])<<8|int(word[2])<<16)
		if len(data) > 0 {
			if err := c.ReadFull(data, 5*time.Second); err != nil {
				return err
			}
		}
		send := func(kind byte, b []byte) error {
			return c.Write(append([]byte{byte(len(b)), byte(len(b) >> 8), byte(len(b) >> 16), kind}, b...))
		}
		switch word[3] {
		case 0:
			answer, err := r.GPU.Exchange(data)
			if err != nil {
				return err
			}
			if err := send(0, answer); err != nil {
				return err
			}
		case 2, 4:
			r.NoKey, r.Package = word[3] == 2, data
			took := byte(0)
			if r.Refuse {
				took = 1
			}
			return send(3, []byte{took})
		default:
			return errors.New("gputest: a record of a kind not known")
		}
	}
}
