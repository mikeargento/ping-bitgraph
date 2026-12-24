// Package sock is the thinnest socket layer the timed path can use: raw file descriptors, no goroutines, no buffers of
// its own, nothing allocated after the connection is made.
//
// Two ways to wait for an answer. Spin asks the kernel again and again, which keeps the thread on its CPU and leaves
// out the time a sleeping thread takes to wake. Wait sleeps in the kernel, as an ordinary program does.
package sock

import (
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"syscall"
	"time"
)

var (
	ErrTimeout = errors.New("timed out")
	ErrClosed  = errors.New("connection closed")
)

const (
	CIDAny  = 0xffffffff
	CIDHost = 3 // the parent instance, as an enclave sees it
)

// Now reads the monotonic clock, in nanoseconds since the program started.
func Now() int64 { return int64(time.Since(start)) }

var start = time.Now()

// Addr is "tcp:10.0.0.5:7001" or "vsock:3:7101". "vsock:any:7101" listens on every CID.
type Addr struct {
	Vsock bool
	IP    [4]byte
	CID   uint32
	Port  uint32
}

func Parse(s string) (Addr, error) {
	p := strings.Split(s, ":")
	if len(p) != 3 {
		return Addr{}, fmt.Errorf("address %q: want tcp:IP:PORT or vsock:CID:PORT", s)
	}
	port, err := strconv.ParseUint(p[2], 10, 32)
	if err != nil {
		return Addr{}, fmt.Errorf("address %q: bad port", s)
	}
	switch p[0] {
	case "tcp":
		ip := net.ParseIP(p[1]).To4()
		if ip == nil || port > 65535 {
			return Addr{}, fmt.Errorf("address %q: want an IPv4 address and a port", s)
		}
		return Addr{IP: [4]byte(ip), Port: uint32(port)}, nil
	case "vsock":
		if p[1] == "any" {
			return Addr{Vsock: true, CID: CIDAny, Port: uint32(port)}, nil
		}
		cid, err := strconv.ParseUint(p[1], 10, 32)
		if err != nil {
			return Addr{}, fmt.Errorf("address %q: bad CID", s)
		}
		return Addr{Vsock: true, CID: uint32(cid), Port: uint32(port)}, nil
	}
	return Addr{}, fmt.Errorf("address %q: unknown network", s)
}

// DialUDP makes a UDP socket whose every datagram goes to a and comes from it. A read returns one whole datagram.
func DialUDP(a Addr, spin bool) (*Conn, error) {
	if a.Vsock {
		return nil, errors.New("UDP goes to an IPv4 address")
	}
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM, 0)
	if err != nil {
		return nil, err
	}
	if err := syscall.Connect(fd, &syscall.SockaddrInet4{Port: int(a.Port), Addr: a.IP}); err != nil {
		syscall.Close(fd)
		return nil, err
	}
	return newConn(fd, spin, false)
}

// Conn is one connected stream, or one UDP socket from DialUDP.
type Conn struct {
	fd   int
	spin bool
}

// Dial connects. Every read is spin or wait from then on.
func Dial(a Addr, spin bool) (*Conn, error) {
	for {
		fd, err := connect(a)
		if err == syscall.EINTR {
			continue // a signal cut it short, which says nothing about the other end; start again with a new socket
		}
		if err != nil {
			return nil, err
		}
		return newConn(fd, spin, !a.Vsock)
	}
}

func connect(a Addr) (int, error) {
	if a.Vsock {
		return vsockDial(a)
	}
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM, 0)
	if err != nil {
		return -1, err
	}
	if err := syscall.Connect(fd, &syscall.SockaddrInet4{Port: int(a.Port), Addr: a.IP}); err != nil {
		syscall.Close(fd)
		return -1, err
	}
	return fd, nil
}

func newConn(fd int, spin, tcp bool) (*Conn, error) {
	if tcp {
		if err := syscall.SetsockoptInt(fd, syscall.IPPROTO_TCP, syscall.TCP_NODELAY, 1); err != nil {
			syscall.Close(fd)
			return nil, err
		}
	}
	if err := syscall.SetNonblock(fd, spin); err != nil {
		syscall.Close(fd)
		return nil, err
	}
	return &Conn{fd: fd, spin: spin}, nil
}

// SetWait bounds how long one kernel sleep may last in wait mode. It does nothing in spin mode, where the caller's
// deadline is checked on every pass.
func (c *Conn) SetWait(d time.Duration) error {
	if c.spin {
		return nil
	}
	tv := syscall.NsecToTimeval(int64(d))
	return syscall.SetsockoptTimeval(c.fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv)
}

func (c *Conn) Close() error { return syscall.Close(c.fd) }

// Shutdown ends both directions without giving up the descriptor, so a reader in another thread wakes up.
func (c *Conn) Shutdown() { syscall.Shutdown(c.fd, syscall.SHUT_RDWR) }

// Write sends all of b.
func (c *Conn) Write(b []byte) error {
	for len(b) > 0 {
		n, err := syscall.Write(c.fd, b)
		if n > 0 {
			b = b[n:]
			continue
		}
		if err == syscall.EAGAIN || err == syscall.EINTR {
			continue
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// ReadSome reads whatever is there. It returns 0 and no error when nothing is.
func (c *Conn) ReadSome(b []byte) (int, error) {
	n, err := syscall.Read(c.fd, b)
	if n > 0 {
		return n, nil
	}
	if err == syscall.EAGAIN || err == syscall.EINTR {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	return 0, ErrClosed
}

// ReadUpTo fills b from *have to its end, or stops at the deadline (a Now value). What arrived stays counted in *have,
// so a frame cut by the deadline is finished by the next call instead of being lost.
func (c *Conn) ReadUpTo(b []byte, have *int, deadline int64) error {
	for *have < len(b) {
		n, err := c.ReadSome(b[*have:])
		if err != nil {
			return err
		}
		*have += n
		if n == 0 && Now() >= deadline {
			return ErrTimeout
		}
	}
	return nil
}

// ReadFull fills b or fails.
func (c *Conn) ReadFull(b []byte, timeout time.Duration) error {
	have := 0
	return c.ReadUpTo(b, &have, Now()+int64(timeout))
}

// Listener accepts connections one at a time.
type Listener struct {
	fd    int
	vsock bool
}

func Listen(a Addr) (*Listener, error) {
	if a.Vsock {
		fd, err := vsockListen(a)
		if err != nil {
			return nil, err
		}
		return &Listener{fd: fd, vsock: true}, nil
	}
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM, 0)
	if err != nil {
		return nil, err
	}
	syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1)
	if err = syscall.Bind(fd, &syscall.SockaddrInet4{Port: int(a.Port), Addr: a.IP}); err == nil {
		err = syscall.Listen(fd, 16)
	}
	if err != nil {
		syscall.Close(fd)
		return nil, err
	}
	return &Listener{fd: fd}, nil
}

// Port is the TCP port in use, for tests that listen on port 0.
func (l *Listener) Port() int {
	sa, err := syscall.Getsockname(l.fd)
	if err != nil {
		return 0
	}
	if in, ok := sa.(*syscall.SockaddrInet4); ok {
		return in.Port
	}
	return 0
}

func (l *Listener) Accept(spin bool) (*Conn, error) {
	for {
		var fd int
		var err error
		if l.vsock {
			fd, err = vsockAccept(l.fd)
		} else {
			fd, _, err = syscall.Accept(l.fd)
		}
		if err == syscall.EINTR || err == syscall.ECONNABORTED {
			continue
		}
		if err != nil {
			return nil, err
		}
		return newConn(fd, spin, !l.vsock)
	}
}

func (l *Listener) Close() error { return syscall.Close(l.fd) }
