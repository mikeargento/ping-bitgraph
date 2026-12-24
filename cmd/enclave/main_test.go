package main

import (
	"encoding/binary"
	"encoding/json"
	"testing"
	"time"

	"pingtiming/internal/bitgraph"
	"pingtiming/internal/result"
	"pingtiming/internal/sock"
)

// A request that comes late and in pieces is still read, and answered. The connection here never sleeps in a read, so
// most reads return nothing: as a read cut short by a signal does.
func TestRequestInPieces(t *testing.T) {
	line, err := bitgraph.NewLine(nil)
	if err != nil {
		t.Fatal(err)
	}
	l, err := sock.Listen(sock.Addr{IP: [4]byte{127, 0, 0, 1}})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	served := make(chan error, 1)
	go func() {
		c, err := l.Accept(true)
		if err != nil {
			served <- err
			return
		}
		defer c.Close()
		served <- serve(c, line)
	}()
	c, err := sock.Dial(sock.Addr{IP: [4]byte{127, 0, 0, 1}, Port: uint32(l.Port())}, false)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	request := []byte(`{"chip":"00","dial":"tcp:127.0.0.1:1","rounds":1,"timeoutMs":1}` + "\n")
	time.Sleep(50 * time.Millisecond)
	c.Write(request[:20])
	time.Sleep(50 * time.Millisecond)
	c.Write(request[20:])

	c.SetWait(time.Second)
	var size [4]byte
	if err := c.ReadFull(size[:], 5*time.Second); err != nil {
		t.Fatalf("no answer: %v", err)
	}
	body := make([]byte, binary.BigEndian.Uint32(size[:]))
	if err := c.ReadFull(body, 5*time.Second); err != nil {
		t.Fatal(err)
	}
	var answer result.Answer
	if err := json.Unmarshal(body, &answer); err != nil || answer.Error == "" || answer.Receipt != nil {
		t.Fatalf("%s: %v", body, err) // the request names no real key, so the answer is a refusal
	}
	if err := <-served; err != nil {
		t.Fatal(err)
	}
}
