// Package relay carries bytes between the enclave's vsock and the network. It is untrusted: it holds no key, and the
// protocol has to stay sound whatever it does. The Cheat modes exist to show that.
package relay

import (
	"errors"
	"fmt"
	"time"

	"pingtiming/internal/ping"
	"pingtiming/internal/sock"
)

// Options says how one connection is carried.
type Options struct {
	Spin  bool
	Delay time.Duration // held back before each answer is passed on
	Cheat string        // "", "challenge", "answer", "replay", "early"
	Tap   func([]byte)  // sees every byte carried, in both directions
}

// Every is how often a cheating relay cheats: one round in this many.
const Every = 10

// Cheats lists the modes, for the command line.
var Cheats = []string{"challenge", "answer", "replay", "early"}

// Carry joins near (the prober's side) and far (the responder's side) until either closes.
func Carry(near, far *sock.Conn, o Options) error {
	if o.Cheat != "" {
		return cheat(near, far, o)
	}
	if o.Spin {
		return carrySpin(near, far, o)
	}
	done := make(chan error, 2)
	pump := func(from, to *sock.Conn, delay time.Duration) {
		buf := make([]byte, 4096)
		for {
			n, err := from.ReadSome(buf)
			if err == nil && n > 0 {
				err = pass(to, buf[:n], delay, o.Tap)
			}
			if err != nil {
				near.Shutdown()
				far.Shutdown()
				done <- err
				return
			}
		}
	}
	go pump(near, far, 0)
	go pump(far, near, o.Delay)
	err := <-done
	<-done
	return ended(err)
}

// carrySpin watches both sides from one thread that never sleeps.
func carrySpin(near, far *sock.Conn, o Options) error {
	buf := make([]byte, 4096)
	for {
		n, err := near.ReadSome(buf)
		if err == nil && n > 0 {
			err = pass(far, buf[:n], 0, o.Tap)
		}
		if err != nil {
			return ended(err)
		}
		n, err = far.ReadSome(buf)
		if err == nil && n > 0 {
			err = pass(near, buf[:n], o.Delay, o.Tap)
		}
		if err != nil {
			return ended(err)
		}
	}
}

func pass(to *sock.Conn, b []byte, delay time.Duration, tap func([]byte)) error {
	if tap != nil {
		tap(b)
	}
	if delay > 0 {
		for until := sock.Now() + int64(delay); sock.Now() < until; {
		}
	}
	return to.Write(b)
}

func ended(err error) error {
	if errors.Is(err, sock.ErrClosed) {
		return nil
	}
	return err
}

// cheat follows the messages one by one and tampers with every tenth round.
func cheat(near, far *sock.Conn, o Options) error {
	const limit = 60 * time.Second
	near.SetWait(limit)
	far.SetWait(limit)
	move := func(from, to *sock.Conn, n int) error {
		b := make([]byte, n)
		if err := from.ReadFull(b, limit); err != nil {
			return err
		}
		return to.Write(b)
	}
	if err := move(near, far, ping.HelloLen); err != nil {
		return ended(err)
	}
	if err := move(far, near, ping.HelloReplyLen); err != nil {
		return ended(err)
	}
	ask, ans, last := make([]byte, ping.FrameLen), make([]byte, ping.FrameLen), make([]byte, ping.FrameLen)
	for i := 0; ; i++ {
		if err := near.ReadFull(ask, limit); err != nil {
			return ended(err)
		}
		if ask[0] == 'E' {
			if err := far.Write(ask); err != nil {
				return ended(err)
			}
			return ended(move(far, near, ping.EndReplyLen))
		}
		now := i%Every == Every-1
		if now && o.Cheat == "challenge" {
			ask[8] ^= 1
		}
		if now && o.Cheat == "early" {
			// Answer at once, with a guess, before the chip has even been asked. It is quicker than any honest answer.
			guess := append([]byte{'A', 0, 0, 0}, ask[4:]...)
			if err := near.Write(guess); err != nil {
				return ended(err)
			}
		}
		if err := far.Write(ask); err != nil {
			return ended(err)
		}
		if err := far.ReadFull(ans, limit); err != nil {
			return ended(err)
		}
		if now && o.Cheat == "early" {
			continue // the real answer is not sent as well
		}
		send := append([]byte(nil), ans...)
		if now && o.Cheat == "answer" {
			send[8] ^= 1
		}
		if now && o.Cheat == "replay" {
			copy(send[8:], last[8:]) // the last round's answer, wearing this round's number
		}
		copy(last, ans)
		if err := near.Write(send); err != nil {
			return ended(err)
		}
	}
}

// CheckCheat refuses a mode that does not exist, so a typing slip never passes as an honest relay.
func CheckCheat(s string) error {
	if s == "" {
		return nil
	}
	for _, c := range Cheats {
		if s == c {
			return nil
		}
	}
	return fmt.Errorf("unknown cheat %q; choose one of %v", s, Cheats)
}
