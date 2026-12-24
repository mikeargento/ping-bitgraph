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
			Datagrams(near, peer, size, spin)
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
