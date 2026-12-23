//go:build !linux

package sock

import "errors"

var errNoVsock = errors.New("vsock exists on Linux only; use tcp here")

func vsockDial(Addr) (int, error)   { return -1, errNoVsock }
func vsockListen(Addr) (int, error) { return -1, errNoVsock }
func vsockAccept(int) (int, error)  { return -1, errNoVsock }
