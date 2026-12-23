package nsm

import (
	"encoding/binary"
	"errors"
)

// The little CBOR this needs: enough to ask the Nitro Security Module two questions and read its answers.

func head(major byte, n uint64) []byte {
	switch {
	case n < 24:
		return []byte{major<<5 | byte(n)}
	case n < 1<<8:
		return []byte{major<<5 | 24, byte(n)}
	case n < 1<<16:
		return binary.BigEndian.AppendUint16([]byte{major<<5 | 25}, uint16(n))
	case n < 1<<32:
		return binary.BigEndian.AppendUint32([]byte{major<<5 | 26}, uint32(n))
	}
	return binary.BigEndian.AppendUint64([]byte{major<<5 | 27}, n)
}

func text(s string) []byte { return append(head(3, uint64(len(s))), s...) }
func blob(b []byte) []byte { return append(head(2, uint64(len(b))), b...) }
func array(n int) []byte   { return head(4, uint64(n)) }
func mapping(n int) []byte { return head(5, uint64(n)) }

var errCBOR = errors.New("malformed CBOR")

type decoder struct {
	b     []byte
	depth int
}

func decode(b []byte) (any, error) {
	d := &decoder{b: b}
	v, err := d.value()
	if err == nil && len(d.b) != 0 {
		err = errCBOR
	}
	return v, err
}

func (d *decoder) take(n uint64) ([]byte, error) {
	if n > uint64(len(d.b)) {
		return nil, errCBOR
	}
	v := d.b[:n]
	d.b = d.b[n:]
	return v, nil
}

const indefinite = ^uint64(0)

func (d *decoder) head() (byte, uint64, error) {
	b, err := d.take(1)
	if err != nil {
		return 0, 0, err
	}
	major, low := b[0]>>5, b[0]&31
	if low < 24 {
		return major, uint64(low), nil
	}
	if low == 31 && (major == 4 || major == 5 || major == 7) {
		return major, indefinite, nil
	}
	if low > 27 {
		return 0, 0, errCBOR
	}
	raw, err := d.take(1 << (low - 24))
	if err != nil {
		return 0, 0, err
	}
	var n uint64
	for _, x := range raw {
		n = n<<8 | uint64(x)
	}
	return major, n, nil
}

type stop struct{}

func (d *decoder) value() (any, error) {
	if d.depth++; d.depth > 16 {
		return nil, errCBOR
	}
	defer func() { d.depth-- }()
	major, n, err := d.head()
	if err != nil {
		return nil, err
	}
	switch major {
	case 0:
		return n, nil
	case 1:
		return -1 - int64(n), nil
	case 2:
		return d.take(n)
	case 3:
		b, err := d.take(n)
		return string(b), err
	case 4:
		var list []any
		for i := uint64(0); i < n; i++ {
			v, err := d.value()
			if err != nil {
				return nil, err
			}
			if _, end := v.(stop); end {
				if n != indefinite {
					return nil, errCBOR
				}
				break
			}
			list = append(list, v)
		}
		return list, nil
	case 5:
		m := map[any]any{}
		for i := uint64(0); i < n; i++ {
			k, err := d.value()
			if err != nil {
				return nil, err
			}
			if _, end := k.(stop); end {
				if n != indefinite {
					return nil, errCBOR
				}
				break
			}
			v, err := d.value()
			if err != nil {
				return nil, err
			}
			switch k.(type) {
			case string, uint64, int64:
			default:
				return nil, errCBOR
			}
			if _, twice := m[k]; twice {
				return nil, errCBOR
			}
			m[k] = v
		}
		return m, nil
	case 6:
		return d.value()
	}
	switch n {
	case 20:
		return false, nil
	case 21:
		return true, nil
	case 22, 23:
		return nil, nil
	case indefinite:
		return stop{}, nil
	}
	return nil, errCBOR
}
