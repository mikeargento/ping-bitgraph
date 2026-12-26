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
	"pingtiming/internal/nvping"
	"pingtiming/internal/ping"
	"pingtiming/internal/relay"
	"pingtiming/internal/result"
	"pingtiming/internal/sock"
)

const usage = `host keygen    -out FILE                          make a responder's long-term key; prints the public half
host responder -listen ADDR -key FILE [-spin]
host relay     -listen ADDR -dial ADDR [-spin] [-delay 2ms] [-cheat challenge|answer|replay|early]
host relay     -listen ADDR -udp IP:PORT         carry a GPU's timed rounds to its host's runner, as datagrams
host run       -control ADDR CHIP                ask the enclave to test a chip; writes a result and its receipt
host baseline  CHIP                              the same measurement from here, with no enclave
host check     [-pcr0 HEX] [-chip KEY] RESULT.json   check one result with its receipt and say what they show
host report    [-pcr0 HEX] RESULT.json ...
host try-session, host try-rounds                TEST ONLY: the timer's code against the DBLV experiments' mock GPU
host try-capture -gpu FOLDER CAPTURE.txt         reads a GPU's certificates out of a session its driver logged, and checks them
Either takes -landmarks FILE [-landmark-rounds N]: landmarks are timed first, and show where the enclave is. The file
is a list kept here or published: [{"name": "NAME", "key": "KEY", "dial": "ADDR", "place": "WHERE IT IS"}]. The enclave
is sent each key and address. check and report take the same file, to call each landmark by its name.
CHIP is -chip KEY -dial ADDR, or -chips FILE -target NAME for a chip listed in a file kept here:
{"NAME": {"key": "KEY", "dial": "ADDR"}}. The enclave is sent the key and the address, never the name.
For an NVIDIA GPU, CHIP is -gpu FOLDER -session ADDR -dial ADDR [-channel N] [-chip HASH]: the folder holds NVIDIA's
l1.der, l2.der and l3.der for the GPU's family, the session address is the relay in the GPU's host, and the dial
address is where its rounds are run. -chip then names the one GPU that may answer.
A result's receipt sits beside it as RESULT.json.bitgraph.json. A report names each test by the folder it is in, and each
chip by the name in its file's name. Addresses are tcp:IP:PORT or vsock:CID:PORT.`

func main() {
	log.SetFlags(log.Ltime)
	if len(os.Args) < 2 {
		log.Fatal(usage)
	}
	commands := map[string]func([]string) error{
		"keygen": keygen, "responder": responder, "relay": relayCmd, "run": run, "baseline": baseline, "report": report, "check": checkCmd,
		"try-session": trySession, "try-rounds": tryRounds, "try-capture": tryCapture,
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
	udp := fs.String("udp", "", "a GPU host's runner, for the timed rounds")
	fs.Parse(args)
	if *udp != "" {
		l, err := listen(*at)
		if err != nil {
			return err
		}
		peer, err := sock.Parse("tcp:" + *udp)
		if err != nil {
			return err
		}
		if _, err := relay.HostCheat(*cheat); err != nil {
			return err
		}
		log.Printf("relay %s to udp %s, spin %v, cheat %q", *at, *udp, *spin, *cheat)
		for {
			near, err := l.Accept(*spin)
			if err != nil {
				return err
			}
			turn, _ := relay.HostCheat(*cheat) // a new one for each run: it remembers the round before
			if err := relay.Datagrams(near, peer, nvping.MessageSize, *spin, turn); err != nil {
				log.Print(err)
			}
			near.Close()
		}
	}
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
	req           result.Request
	gpu, session  *string
	channel       *uint
	landmarks     *string
	chips, target *string
	n             *int
	out           *string
}

func newRunFlags(name, chips string) *runFlags {
	f := &runFlags{FlagSet: flag.NewFlagSet(name, flag.ExitOnError)}
	f.StringVar(&f.req.Chip, "chip", "", "the chip's public key, in hex")
	f.StringVar(&f.req.Dial, "dial", "", "where to reach it")
	f.gpu = f.String("gpu", "", "for an NVIDIA GPU: the folder of its family's certificates")
	f.session = f.String("session", "", "for an NVIDIA GPU: the relay in its host")
	f.channel = f.Uint("channel", 8, "for an NVIDIA GPU: the channel whose key the host is not given")
	f.landmarks = f.String("landmarks", "", "a list of landmarks to time first: where the enclave is")
	f.IntVar(&f.req.LandmarkRounds, "landmark-rounds", 0, "rounds for each landmark; 500 if there are landmarks")
	f.chips = f.String("chips", chips, "a list of chips kept on this computer")
	f.target = f.String("target", "", "a chip's name in that list")
	f.IntVar(&f.req.Rounds, "rounds", 5000, "")
	f.IntVar(&f.req.TimeoutMS, "timeout", 100, "milliseconds per round")
	f.BoolVar(&f.req.Spin, "spin", false, "")
	f.n = f.Int("n", 1, "sessions")
	f.out = f.String("out", "runs", "folder, named for the test")
	return f
}

// mark is one line of a list of landmarks: a key, where to reach it, and what a reader may call it. The place is the
// list's own claim. The enclave is told the key and the address and nothing else.
type mark struct {
	Name, Key, Dial, Place string
}

func loadLandmarks(path string) ([]mark, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var marks []mark
	if err := json.Unmarshal(b, &marks); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return marks, nil
}

// receiptPath is where a file's BitGraph is kept: beside it, under its whole name.
func receiptPath(path string) string { return path + ".bitgraph.json" }

// chip fills in the request's key and address from the list, when the chip was given by name.
func (f *runFlags) chip() error {
	if *f.landmarks != "" {
		marks, err := loadLandmarks(*f.landmarks)
		if err != nil {
			return err
		}
		for _, m := range marks {
			f.req.Landmarks = append(f.req.Landmarks, result.LandmarkRequest{Key: m.Key, Dial: m.Dial})
		}
		if f.req.LandmarkRounds == 0 {
			f.req.LandmarkRounds = 500
		}
	}
	if *f.gpu != "" {
		g := &result.GPURequest{Session: *f.session, Channel: uint32(*f.channel)}
		for i, name := range []string{"l1.der", "l2.der", "l3.der"} {
			der, err := os.ReadFile(filepath.Join(*f.gpu, name))
			if err != nil {
				return err
			}
			if i == 0 {
				g.Root = der
			} else {
				g.Intermediates = append(g.Intermediates, der)
			}
		}
		f.req.GPU, *f.target = g, "gpu"
		return nil
	}
	if *f.target == "" {
		if len(f.req.Chip) < 8 {
			return errors.New("which chip? -chip KEY -dial ADDR, or -chips FILE -target NAME")
		}
		*f.target = f.req.Chip[:8]
		return nil
	}
	if f.req.Chip != "" || f.req.Dial != "" {
		return errors.New("a chip is given by -target or by -chip and -dial, not both")
	}
	b, err := os.ReadFile(*f.chips)
	if err != nil {
		return err
	}
	var list map[string]struct{ Key, Dial string }
	if err := json.Unmarshal(b, &list); err != nil {
		return fmt.Errorf("%s: %w", *f.chips, err)
	}
	c, ok := list[*f.target]
	if !ok {
		return fmt.Errorf("%s lists no chip named %q", *f.chips, *f.target)
	}
	f.req.Chip, f.req.Dial = c.Key, c.Dial
	return nil
}

func (f *runFlags) sessions(one func(result.Request) ([]byte, *bitgraph.Receipt, error)) error {
	if err := f.chip(); err != nil {
		return err
	}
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
		path := filepath.Join(*f.out, fmt.Sprintf("%s-%s-%d.json", f.Name(), *f.target, time.Now().UnixNano()))
		if err := errors.Join(os.WriteFile(path, file, 0o644), os.WriteFile(receiptPath(path), b, 0o644)); err != nil {
			return err
		}
		fmt.Println(path)
	}
	return nil
}

func run(args []string) error {
	f := newRunFlags("run", "chips.json")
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
	limit := time.Minute + time.Duration((req.Rounds+len(req.Landmarks)*req.LandmarkRounds)*req.TimeoutMS*2)*time.Millisecond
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
	f := newRunFlags("baseline", "direct.json")
	f.Parse(args)
	line, err := bitgraph.NewLine(nil)
	if err != nil {
		return err
	}
	return f.sessions(func(req result.Request) ([]byte, *bitgraph.Receipt, error) {
		return result.Test(line, result.NvidiaRoots, req)
	})
}
