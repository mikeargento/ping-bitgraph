// Command enclave is the whole program inside the enclave. It waits for a request on its control port, times one
// session against one pinned responder, and hands back a signed result.
//
// Whoever sends the request chooses the target's name, how many rounds and how long to wait for each. They cannot
// choose the key a target must prove: that is in the measured image.
package main

import (
	"bufio"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"time"

	"pingtiming/internal/nsm"
	"pingtiming/internal/result"
	"pingtiming/internal/sock"
)

func main() {
	control := flag.String("control", "vsock:any:7000", "where requests arrive")
	config := flag.String("config", "/config.json", "targets and their pinned keys")
	plain := flag.Bool("plain", false, "run outside an enclave, without attestation, for local tests")
	flag.Parse()

	cfg, err := result.LoadConfig(*config)
	check(err)
	// The signing key lives in this memory only. Its seed draws on the kernel and the Nitro hardware together.
	seed := make([]byte, 32, 64)
	rand.Read(seed)
	if !*plain {
		hw, err := nsm.Random()
		check(err)
		seed = append(seed, hw...)
	}
	mixed := sha256.Sum256(seed)
	p := &result.Prober{Key: ed25519.NewKeyFromSeed(mixed[:]), Attested: !*plain}

	addr, err := sock.Parse(*control)
	check(err)
	l, err := sock.Listen(addr)
	check(err)
	log.Printf("ready on %s", *control)
	for {
		c, err := l.Accept(false)
		check(err)
		if err := serve(c, p, cfg); err != nil {
			log.Print(err)
		}
		c.Close()
	}
}

func serve(c *sock.Conn, p *result.Prober, cfg result.Config) error {
	c.SetWait(10 * time.Second)
	line, err := bufio.NewReaderSize(reader{c}, 1024).ReadSlice('\n')
	if err != nil {
		return err
	}
	var req result.Request
	var out any
	if err := json.Unmarshal(line, &req); err != nil {
		out = map[string]string{"error": err.Error()}
	} else if env, err := p.Run(cfg, req); err != nil {
		out = map[string]string{"error": err.Error()}
	} else {
		out = env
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
