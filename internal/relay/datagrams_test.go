package relay

import (
	"bytes"
	"net"
	"testing"
	"time"

	"pingtiming/internal/sock"
)

// Messages cross from the stream to UDP and back whole, one datagram each, and a datagram of another size is dropped.
func TestDatagrams(t *testing.T) {
	t.Run("wait", func(t *testing.T) { datagrams(t, false) })
	t.Run("spin", func(t *testing.T) { datagrams(t, true) })
}

func datagrams(t *testing.T, spin bool) {
	const size = 112
	udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	go func() { // the far end: answers each message with a short datagram, then the message with its first byte changed
		buf := make([]byte, 2048)
		for {
			n, from, err := udp.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if n != size {
				t.Errorf("a datagram of %d bytes", n)
			}
			udp.WriteToUDP(buf[:10], from)
			buf[0]++
			udp.WriteToUDP(buf[:n], from)
		}
	}()
	l, err := sock.Listen(sock.Addr{IP: [4]byte{127, 0, 0, 1}})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		if near, err := l.Accept(spin); err == nil {
			peer := sock.Addr{IP: [4]byte{127, 0, 0, 1}, Port: uint32(udp.LocalAddr().(*net.UDPAddr).Port)}
			Datagrams(near, peer, size, spin, nil)
			near.Close()
		}
	}()
	c, err := sock.Dial(sock.Addr{IP: [4]byte{127, 0, 0, 1}, Port: uint32(l.Port())}, false)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetWait(100 * time.Millisecond)
	// Two messages written as one burst, and one written in two halves: the stream has no message boundaries of its own.
	a, b, d := bytes.Repeat([]byte{1}, size), bytes.Repeat([]byte{2}, size), bytes.Repeat([]byte{3}, size)
	c.Write(append(bytes.Clone(a), b...))
	c.Write(d[:50])
	time.Sleep(20 * time.Millisecond)
	c.Write(d[50:])
	for _, want := range [][]byte{a, b, d} {
		got := make([]byte, size)
		if err := c.ReadFull(got, 2*time.Second); err != nil {
			t.Fatal(err)
		}
		want = bytes.Clone(want)
		want[0]++
		if !bytes.Equal(got, want) {
			t.Fatalf("got %x…, want %x…", got[:4], want[:4])
		}
	}
}

// The far end may start late, as a GPU's runner does. Messages sent while nobody listens are lost, the relay stays up,
// and the first one sent after the far end starts gets its answer.
func TestDatagramsToNobodyYet(t *testing.T) {
	t.Run("wait", func(t *testing.T) { nobodyYet(t, false) })
	t.Run("spin", func(t *testing.T) { nobodyYet(t, true) })
}

func nobodyYet(t *testing.T, spin bool) {
	const size = 112
	// A port that is free now, and taken again later.
	hold, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	port := hold.LocalAddr().(*net.UDPAddr).Port
	hold.Close()

	l, err := sock.Listen(sock.Addr{IP: [4]byte{127, 0, 0, 1}})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	ended := make(chan error, 1)
	go func() {
		near, err := l.Accept(spin)
		if err != nil {
			ended <- err
			return
		}
		ended <- Datagrams(near, sock.Addr{IP: [4]byte{127, 0, 0, 1}, Port: uint32(port)}, size, spin, nil)
		near.Close()
	}()
	c, err := sock.Dial(sock.Addr{IP: [4]byte{127, 0, 0, 1}, Port: uint32(l.Port())}, false)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetWait(100 * time.Millisecond)
	msg := bytes.Repeat([]byte{7}, size)
	for i := 0; i < 5; i++ { // nobody is there: each is refused
		if err := c.Write(msg); err != nil {
			t.Fatal(err)
		}
		time.Sleep(20 * time.Millisecond)
	}
	select {
	case err := <-ended:
		t.Fatalf("the relay gave up while nobody listened: %v", err)
	default:
	}
	udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
	if err != nil {
		t.Skip("the port was taken by another program")
	}
	defer udp.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := udp.ReadFromUDP(buf)
			if err != nil {
				return
			}
			buf[0] = 9
			udp.WriteToUDP(buf[:n], from)
		}
	}()
	got := make([]byte, size)
	for try := 0; ; try++ {
		if err := c.Write(msg); err != nil {
			t.Fatal(err)
		}
		have := 0
		if err := c.ReadUpTo(got, &have, sock.Now()+int64(200*time.Millisecond)); err == nil {
			break
		}
		if try == 20 {
			t.Fatal("no answer after the far end started")
		}
	}
	if got[0] != 9 || got[1] != 7 {
		t.Fatalf("answer %x", got[:4])
	}
}
