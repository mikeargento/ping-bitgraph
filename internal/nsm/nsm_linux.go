package nsm

import (
	"os"
	"runtime"
	"syscall"
	"unsafe"
)

type iovec struct{ addr, len uint64 }

type message struct{ request, response iovec }

// _IOWR(0x0A, 0, struct nsm_raw), the module's one call.
const ioctlRaw = 0xC0200A00

func ask(req []byte) ([]byte, error) {
	f, err := os.OpenFile("/dev/nsm", os.O_RDWR, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	res := make([]byte, 0x3000)
	m := message{
		request:  iovec{uint64(uintptr(unsafe.Pointer(&req[0]))), uint64(len(req))},
		response: iovec{uint64(uintptr(unsafe.Pointer(&res[0]))), uint64(len(res))},
	}
	_, _, e := syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), ioctlRaw, uintptr(unsafe.Pointer(&m)))
	runtime.KeepAlive(req)
	runtime.KeepAlive(res)
	if e != 0 {
		return nil, e
	}
	return res[:m.response.len], nil
}
