// Command enclave is the whole program inside the enclave. It waits for a request on its control port. Then, in one
// piece: it draws a hidden TOT at one count, times the chip the request names with challenges made from that TOT, writes
// the result down as a file, binds that file at the next count, and hands back the file and its BitGraph.
//
// The image holds no chip's key, so one image tests any chip. Whoever sends the request names the chip by its public
// key, and says where to reach it, how many rounds and how long to wait for each. The key is written into the file that
// is bound, so a receipt is about that key and no other.
package main

import (
	"bufio"
	"encoding/binary"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"time"

	"pingtiming/internal/bitgraph"
	"pingtiming/internal/nsm"
	"pingtiming/internal/result"
	"pingtiming/internal/sock"
)

func main() {
	control := flag.String("control", "vsock:any:7000", "where requests arrive")
	plain := flag.Bool("plain", false, "run outside an enclave, without attestation, for local tests")
	flag.Parse()

	// The keys and the count live in this memory only and end with it.
	var hw bitgraph.Hardware = nsm.Module{}
	if *plain {
		hw = nil
	}
	line, err := bitgraph.NewLine(hw)
	check(err)

	addr, err := sock.Parse(*control)
	check(err)
	l, err := sock.Listen(addr)
	check(err)
	if result.TestBuild {
		log.Printf("TEST BUILD: this image also trusts a stand-in GPU's root. It is not the published image.")
	}
	log.Printf("ready on %s", *control)
	for {
		c, err := l.Accept(false)
		check(err)
		if err := serve(c, line); err != nil {
			log.Print(err)
		}
		c.Close()
	}
}

func serve(c *sock.Conn, l *bitgraph.Line) error {
	c.SetWait(10 * time.Second)
	// A request is one line. A GPU's carries three certificates, so it can be a few thousand bytes, and no more than this.
	line, err := bufio.NewReaderSize(reader{c}, 64<<10).ReadSlice('\n')
	if err != nil {
		return err
	}
	var out result.Answer
	if req, err := result.ParseRequest(line); err != nil {
		out.Error = err.Error()
	} else if out.File, out.Receipt, err = result.Test(l, result.NvidiaRoots, req); err != nil {
		out.Error = err.Error()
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
