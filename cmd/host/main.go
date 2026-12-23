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

	"pingtiming/internal/bitgraph"
	"pingtiming/internal/ping"
	"pingtiming/internal/relay"
	"pingtiming/internal/result"
	"pingtiming/internal/sock"
)

const usage = `host keygen    -out FILE                          make a responder's long-term key; prints the public half
host responder -listen ADDR -key FILE [-spin]
host relay     -listen ADDR -dial ADDR [-spin] [-delay 2ms] [-cheat challenge|answer|replay|early]
host run       -control ADDR -target NAME        ask the enclave to test a chip; writes a result and its receipt
host baseline  -config FILE -target NAME         the same measurement from here, with no enclave
host check     [-pcr0 HEX] RESULT.json           check one result with its receipt and say what they show
host report    [-pcr0 HEX] RESULT.json ...
A result's receipt sits beside it as RESULT.json.bitgraph.json. A report names each test by the folder it is in.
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
	req result.Request
	n   *int
	out *string
}

func newRunFlags(name string) *runFlags {
	f := &runFlags{FlagSet: flag.NewFlagSet(name, flag.ExitOnError)}
	f.StringVar(&f.req.Target, "target", "", "")
	f.IntVar(&f.req.Rounds, "rounds", 5000, "")
	f.IntVar(&f.req.TimeoutMS, "timeout", 100, "milliseconds per round")
	f.BoolVar(&f.req.Spin, "spin", false, "")
	f.n = f.Int("n", 1, "sessions")
	f.out = f.String("out", "runs", "folder, named for the test")
	return f
}

// receiptPath is where a file's BitGraph is kept: beside it, under its whole name.
func receiptPath(path string) string { return path + ".bitgraph.json" }

func (f *runFlags) sessions(one func(result.Request) ([]byte, *bitgraph.Receipt, error)) error {
	if err := os.MkdirAll(*f.out, 0o755); err != nil {
		return err
	}
	for range *f.n {
		file, receipt, err := one(f.req)
		if err != nil {
			return err
		}
		b, err := json.MarshalIndent(receipt, "", "  ")
		if err != nil {
			return err
		}
		path := filepath.Join(*f.out, fmt.Sprintf("%s-%s-%d.json", f.Name(), f.req.Target, time.Now().UnixNano()))
		if err := errors.Join(os.WriteFile(path, file, 0o644), os.WriteFile(receiptPath(path), b, 0o644)); err != nil {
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
	return f.sessions(func(req result.Request) ([]byte, *bitgraph.Receipt, error) {
		out, err := ask(addr, req)
		if err == nil && out.Error != "" {
			err = errors.New(out.Error)
		}
		return out.File, out.Receipt, err
	})
}

func ask(addr sock.Addr, req result.Request) (out result.Answer, err error) {
	c, err := sock.Dial(addr, false)
	if err != nil {
		return out, err
	}
	defer c.Close()
	b, _ := json.Marshal(req)
	if err := c.Write(append(b, '\n')); err != nil {
		return out, err
	}
	limit := time.Minute + time.Duration(req.Rounds*req.TimeoutMS*2)*time.Millisecond
	c.SetWait(time.Second)
	var size [4]byte
	if err := c.ReadFull(size[:], limit); err != nil {
		return out, err
	}
	n := binary.BigEndian.Uint32(size[:])
	if n > 64<<20 {
		return out, errors.New("the enclave's answer is too long")
	}
	b = make([]byte, n)
	if err := c.ReadFull(b, limit); err != nil {
		return out, err
	}
	return out, json.Unmarshal(b, &out)
}

func baseline(args []string) error {
	f := newRunFlags("baseline")
	config := f.String("config", "direct.json", "")
	f.Parse(args)
	cfg, err := result.LoadConfig(*config)
	if err != nil {
		return err
	}
	line, err := bitgraph.NewLine(nil)
	if err != nil {
		return err
	}
	return f.sessions(func(req result.Request) ([]byte, *bitgraph.Receipt, error) { return result.Test(line, cfg, req) })
}
