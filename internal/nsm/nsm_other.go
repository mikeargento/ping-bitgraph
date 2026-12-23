//go:build !linux

package nsm

import "errors"

func ask([]byte) ([]byte, error) {
	return nil, errors.New("the Nitro Security Module exists only in an enclave")
}
