package ping

import (
	"crypto/ed25519"
	"runtime"
	"time"

	"pingtiming/internal/sock"
)

// SessionKey runs the handshake alone and gives back the key, so a test can look for it in what a relay saw.
func SessionKey(c *sock.Conn, pinned ed25519.PublicKey) ([32]byte, error) {
	s, err := handshake(c, pinned)
	return s.key, err
}

// RoundAllocs counts the allocations the whole process makes while rounds run on a live connection. It reads the counter
// itself because testing.AllocsPerRun allows one processor only, which starves threads that spin.
func RoundAllocs(c *sock.Conn, pinned ed25519.PublicKey, rounds int) (uint64, *Session, error) {
	s, err := handshake(c, pinned)
	if err != nil {
		return 0, nil, err
	}
	cfg := Config{Pinned: pinned, Rounds: rounds, Timeout: time.Second}
	res := &Session{ID: s.id, Status: make([]byte, rounds), NS: make([]int64, rounds)}
	r := newRunner(c, s, cfg)
	c.SetWait(cfg.Timeout)
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	for n := range rounds {
		if err := r.round(uint32(n), res); err != nil {
			return 0, res, err
		}
	}
	runtime.ReadMemStats(&after)
	return after.Mallocs - before.Mallocs, res, nil
}
