// Command enclave is the whole program inside the enclave. It waits for a request on its control port. Then, in one
// piece: it draws a hidden TOT at one count, times the chip the request names with challenges made from that TOT, binds
// the chip and its fastest round at the next count, and hands back one receipt.
//
// Whoever sends the request chooses the target's name, how many rounds and how long to wait for each. They cannot
// choose the key a target must prove: that is in the measured image.
package main

import (
	"bufio"
	"encoding/binary"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"time"

	"pingtiming/internal/receipt"
	"pingtiming/internal/sock"
)

func main() {
	control := flag.String("control", "vsock:any:7000", "where requests arrive")
	config := flag.String("config", "/config.json", "targets and their pinned keys")
	plain := flag.Bool("plain", false, "run outside an enclave, without attestation, for local tests")
	flag.Parse()

	cfg, err := receipt.LoadConfig(*config)
	check(err)
	// The keys and the count live in this memory only and end with it.
	line, err := receipt.NewLine(!*plain)
	check(err)

	addr, err := sock.Parse(*control)
	check(err)
	l, err := sock.Listen(addr)
	check(err)
	log.Printf("ready on %s", *control)
	for {
		c, err := l.Accept(false)
		check(err)
		if err := serve(c, line, cfg); err != nil {
			log.Print(err)
		}
		c.Close()
	}
}

func serve(c *sock.Conn, l *receipt.Line, cfg receipt.Config) error {
	c.SetWait(10 * time.Second)
	line, err := bufio.NewReaderSize(reader{c}, 1024).ReadSlice('\n')
	if err != nil {
		return err
	}
	var req receipt.Request
	var out any
	if err := json.Unmarshal(line, &req); err != nil {
		out = map[string]string{"error": err.Error()}
	} else if r, err := l.Test(cfg, req); err != nil {
		out = map[string]string{"error": err.Error()}
	} else {
		out = r
	}
	b, err := json.Marshal(out)
	if err != nil {
		return err
	}
	return c.Write(append(binary.BigEndian.AppendUint32(nil, uint32(len(b))), b...))
}

type reader struct{ c *sock.Conn }

func (r reader) Read(b []byte) (int, error) {
	n, err := r.c.ReadSome(b)
	if n == 0 && err == nil {
		err = sock.ErrTimeout
	}
	return n, err
}

func check(err error) {
	if err != nil {
		log.Fatal(fmt.Errorf("enclave: %w", err))
	}
}
