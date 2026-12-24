package relay

import (
	"net"
	"time"

	"pingtiming/internal/sock"
)

// Datagrams joins near, a stream of messages that are all size bytes long, and a UDP peer: each message read from the
// stream goes out as one datagram, and each datagram of that size that comes back goes into the stream. It is how
// the enclave, which has only a stream to its parent, reaches a GPU host's runner that speaks UDP.
//
// Like every relay here it is untrusted and holds no key. It returns when the stream ends.
func Datagrams(near *sock.Conn, peer string, size int) error {
	conn, err := net.Dial("udp4", peer)
	if err != nil {
		return err
	}
	defer conn.Close()
	if err := near.SetWait(100 * time.Millisecond); err != nil {
		return err
	}
	go func() {
		in := make([]byte, 65536)
		for {
			n, err := conn.Read(in)
			if err != nil {
				return // the stream's end closed the socket
			}
			if n == size && near.Write(in[:n]) != nil {
				return
			}
		}
	}()
	out := make([]byte, size)
	for {
		have := 0
		for have < size {
			err := near.ReadUpTo(out, &have, sock.Now()+int64(time.Second))
			if err != nil && err != sock.ErrTimeout {
				return ended(err)
			}
		}
		if _, err := conn.Write(out); err != nil {
			return err
		}
	}
}
