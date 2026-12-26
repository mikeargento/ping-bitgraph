package relay

import (
	"syscall"
	"time"

	"pingtiming/internal/sock"
)

// Datagrams joins near, a stream of messages that are all size bytes long, and a UDP peer: each message read from the
// stream goes out as one datagram, and each datagram of that size that comes back goes into the stream. It is how
// the enclave, which has only a stream to its parent, reaches a GPU host's runner that speaks UDP.
//
// With spin, one thread watches both sides and never sleeps, as Carry does. Like every relay here it is untrusted and
// holds no key. It returns when the stream ends.
//
// Nobody may be listening on the UDP side yet: a GPU's runner starts some seconds after the GPU does, and the timer
// asks again until it answers. So a datagram that is refused is dropped, and the relay goes on.
//
// turn, if given, may change each message from the UDP side before it goes into the stream. It is how a test plays a
// host that is not honest about what its GPU said.
func Datagrams(near *sock.Conn, peer sock.Addr, size int, spin bool, turn func([]byte)) error {
	far, err := sock.DialUDP(peer, spin)
	if err != nil {
		return err
	}
	defer far.Close()
	out, in := make([]byte, size), make([]byte, 65536)
	if spin {
		have := 0
		for {
			n, err := near.ReadSome(out[have:])
			if err != nil {
				return ended(err)
			}
			if have += n; have == size {
				if err := far.Write(out); err != nil && !refused(err) {
					return err
				}
				have = 0
			}
			if n, err = far.ReadSome(in); err != nil && !refused(err) {
				return err
			}
			if n == size {
				if turn != nil {
					turn(in[:n])
				}
				if err := near.Write(in[:n]); err != nil {
					return ended(err)
				}
			}
		}
	}
	if err := near.SetWait(100 * time.Millisecond); err != nil {
		return err
	}
	if err := far.SetWait(100 * time.Millisecond); err != nil {
		return err
	}
	done := make(chan struct{})
	go func() {
		for {
			select {
			case <-done:
				return
			default:
			}
			n, err := far.ReadSome(in)
			if refused(err) {
				continue
			}
			if err != nil {
				return
			}
			if n == size {
				if turn != nil {
					turn(in[:n])
				}
				if near.Write(in[:n]) != nil {
					return
				}
			}
		}
	}()
	defer close(done)
	for {
		have := 0
		for have < size {
			err := near.ReadUpTo(out, &have, sock.Now()+int64(time.Second))
			if err != nil && err != sock.ErrTimeout {
				return ended(err)
			}
		}
		if err := far.Write(out); err != nil && !refused(err) {
			return err
		}
	}
}

// refused says a UDP socket was told that nobody listens on the other port. The next datagram may find somebody.
func refused(err error) bool { return err == syscall.ECONNREFUSED }
