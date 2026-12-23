package sock

import (
	"syscall"
	"unsafe"
)

const afVsock = 40

// sockaddrVM is struct sockaddr_vm from linux/vm_sockets.h.
type sockaddrVM struct {
	family    uint16
	reserved1 uint16
	port      uint32
	cid       uint32
	flags     uint8
	zero      [3]uint8
}

func vsockAddr(a Addr) *sockaddrVM { return &sockaddrVM{family: afVsock, port: a.Port, cid: a.CID} }

func vsockDial(a Addr) (int, error) {
	fd, err := syscall.Socket(afVsock, syscall.SOCK_STREAM, 0)
	if err != nil {
		return -1, err
	}
	sa := vsockAddr(a)
	if _, _, e := syscall.Syscall(syscall.SYS_CONNECT, uintptr(fd), uintptr(unsafe.Pointer(sa)), unsafe.Sizeof(*sa)); e != 0 {
		syscall.Close(fd)
		return -1, e
	}
	return fd, nil
}

func vsockListen(a Addr) (int, error) {
	fd, err := syscall.Socket(afVsock, syscall.SOCK_STREAM, 0)
	if err != nil {
		return -1, err
	}
	sa := vsockAddr(a)
	if _, _, e := syscall.Syscall(syscall.SYS_BIND, uintptr(fd), uintptr(unsafe.Pointer(sa)), unsafe.Sizeof(*sa)); e != 0 {
		syscall.Close(fd)
		return -1, e
	}
	if err := syscall.Listen(fd, 16); err != nil {
		syscall.Close(fd)
		return -1, err
	}
	return fd, nil
}

// vsockAccept calls accept4 directly: the standard library's Accept refuses address families it does not know.
func vsockAccept(fd int) (int, error) {
	n, _, e := syscall.Syscall6(syscall.SYS_ACCEPT4, uintptr(fd), 0, 0, syscall.SOCK_CLOEXEC, 0, 0)
	if e != 0 {
		return -1, e
	}
	return int(n), nil
}
