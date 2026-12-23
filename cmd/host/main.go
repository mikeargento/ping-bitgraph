// Command host is everything outside the enclave: the responder, the relay, the baseline and the report.
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"

	"pingtiming/internal/ping"
	"pingtiming/internal/receipt"
	"pingtiming/internal/relay"
	"pingtiming/internal/sock"
)

const usage = `host keygen    -out FILE                          make a responder's long-term key; prints the public half
host responder -listen ADDR -key FILE [-spin]
host relay     -listen ADDR -dial ADDR [-spin] [-delay 2ms] [-cheat challenge|answer|replay|early]
host run       -control ADDR -target NAME        ask the enclave to test a chip; writes a receipt
host baseline  -config FILE -target NAME         the same measurement from here, with no enclave
host check     [-pcr0 HEX] RECEIPT.json          check one receipt and say what it shows
host report    [-pcr0 HEX] RECEIPT.json ...
Addresses are tcp:IP:PORT or vsock:CID:PORT.`

func main() {
	log.SetFlags(log.Ltime)
	if len(os.Args) < 2 {
		log.Fatal(usage)
	}
	commands := map[string]func([]string) error{
		"keygen": keygen, "responder": responder, "relay": relayCmd, "run": run, "baseline": baseline, "report": report, "check": checkCmd,
	}
	f, ok := commands[os.Args[1]]
	if !ok {
		log.Fatal(usage)
	}
	if err := f(os.Args[2:]); err != nil {
		log.Fatal(err)
	}
}

func keygen(args []string) error {
	fs := flag.NewFlagSet("keygen", flag.ExitOnError)
	out := fs.String("out", "responder.key", "")
	fs.Parse(args)
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(*out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write([]byte(hex.EncodeToString(priv.Seed()))); err != nil {
		return err
	}
	fmt.Println(hex.EncodeToString(pub))
	return f.Close()
}

func listen(s string) (*sock.Listener, error) {
	a, err := sock.Parse(s)
	if err != nil {
		return nil, err
	}
	return sock.Listen(a)
}

func responder(args []string) error {
	fs := flag.NewFlagSet("responder", flag.ExitOnError)
	at, keyFile, spin := fs.String("listen", "tcp:0.0.0.0:7001", ""), fs.String("key", "responder.key", ""), fs.Bool("spin", false, "")
	fs.Parse(args)
	b, err := os.ReadFile(*keyFile)
	if err != nil {
		return err
	}
	seed, err := hex.DecodeString(strings.TrimSpace(string(b)))
	if err != nil || len(seed) != ed25519.SeedSize {
		return errors.New("bad key file")
	}
	r := ping.Responder{Key: ed25519.NewKeyFromSeed(seed)}
	l, err := listen(*at)
	if err != nil {
		return err
	}
	log.Printf("responder on %s", *at)
	for {
		c, err := l.Accept(*spin)
		if err != nil {
			return err
		}
		n, err := r.Serve(c)
		c.Close()
		log.Printf("answered %d, %v", n, err)
	}
}

func relayCmd(args []string) error {
	fs := flag.NewFlagSet("relay", flag.ExitOnError)
	at, dial := fs.String("listen", "", ""), fs.String("dial", "", "")
	spin, delay, cheat := fs.Bool("spin", false, ""), fs.Duration("delay", 0, ""), fs.String("cheat", "", "")
	fs.Parse(args)
	if err := relay.CheckCheat(*cheat); err != nil {
		return err
	}
	to, err := sock.Parse(*dial)
	if err != nil {
		return err
	}
	l, err := listen(*at)
	if err != nil {
		return err
	}
	log.Printf("relay %s to %s, spin %v, delay %v, cheat %q", *at, *dial, *spin, *delay, *cheat)
	for {
		near, err := l.Accept(*spin)
		if err != nil {
			return err
		}
		far, err := sock.Dial(to, *spin)
		if err != nil {
			log.Print(err)
			near.Close()
			continue
		}
		if err := relay.Carry(near, far, relay.Options{Spin: *spin, Delay: *delay, Cheat: *cheat}); err != nil {
			log.Print(err)
		}
		near.Close()
		far.Close()
	}
}

type runFlags struct {
	*flag.FlagSet
	req    receipt.Request
	n      *int
	out    *string
	note   *string
	target *string
}

func newRunFlags(name string) *runFlags {
	f := &runFlags{FlagSet: flag.NewFlagSet(name, flag.ExitOnError)}
	f.target = f.String("target", "", "")
	f.IntVar(&f.req.Rounds, "rounds", 5000, "")
	f.IntVar(&f.req.TimeoutMS, "timeout", 100, "milliseconds per round")
	f.BoolVar(&f.req.Spin, "spin", false, "")
	f.n = f.Int("n", 1, "sessions")
	f.out = f.String("out", "runs", "folder")
	f.note = f.String("note", "", "which test this is")
	return f
}

func (f *runFlags) sessions(one func(receipt.Request) (*receipt.Receipt, error)) error {
	f.req.Target = *f.target
	if err := os.MkdirAll(*f.out, 0o755); err != nil {
		return err
	}
	for range *f.n {
		r, err := one(f.req)
		if err != nil {
			return err
		}
		r.Note = *f.note
		b, err := json.Marshal(r)
		if err != nil {
			return err
		}
		path := filepath.Join(*f.out, fmt.Sprintf("%s-%s-%d.json", f.Name(), f.req.Target, time.Now().UnixNano()))
		if err := os.WriteFile(path, b, 0o644); err != nil {
			return err
		}
		fmt.Println(path)
	}
	return nil
}

func run(args []string) error {
	f := newRunFlags("run")
	control := f.String("control", "vsock:16:7000", "")
	f.Parse(args)
	addr, err := sock.Parse(*control)
	if err != nil {
		return err
	}
	return f.sessions(func(req receipt.Request) (*receipt.Receipt, error) {
		c, err := sock.Dial(addr, false)
		if err != nil {
			return nil, err
		}
		defer c.Close()
		b, _ := json.Marshal(req)
		if err := c.Write(append(b, '\n')); err != nil {
			return nil, err
		}
		limit := time.Minute + time.Duration(req.Rounds*req.TimeoutMS*2)*time.Millisecond
		c.SetWait(time.Second)
		var size [4]byte
		if err := c.ReadFull(size[:], limit); err != nil {
			return nil, err
		}
		n := binary.BigEndian.Uint32(size[:])
		if n > 64<<20 {
			return nil, errors.New("the enclave's answer is too long")
		}
		b = make([]byte, n)
		if err := c.ReadFull(b, limit); err != nil {
			return nil, err
		}
		var out struct {
			receipt.Receipt
			Error string `json:"error"`
		}
		if err := json.Unmarshal(b, &out); err != nil {
			return nil, err
		}
		if out.Error != "" {
			return nil, errors.New(out.Error)
		}
		return &out.Receipt, nil
	})
}

func baseline(args []string) error {
	f := newRunFlags("baseline")
	config := f.String("config", "direct.json", "")
	f.Parse(args)
	cfg, err := receipt.LoadConfig(*config)
	if err != nil {
		return err
	}
	line, err := receipt.NewLine(false)
	if err != nil {
		return err
	}
	return f.sessions(func(req receipt.Request) (*receipt.Receipt, error) { return line.Test(cfg, req) })
}
