package main

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"pingtiming/internal/nvkeys"
	"pingtiming/internal/nvlink"
	"pingtiming/internal/nvping"
	"pingtiming/internal/ping"
	"pingtiming/internal/result"
	"pingtiming/internal/sock"
	"pingtiming/internal/spdm"
)

// The two commands here are for trying the timer's code against the DBLV experiments' own programs, with no enclave:
// their mock GPU and relay for the session, and their simulated GPU for the rounds. They trust whatever root they are
// handed and can write a session's key to a file, which the enclave never does. TEST ONLY.

// checkValue prints as the DBLV programs print one: the first eight bytes of a SHA-256.
func checkValue(b []byte) string { h := sha256.Sum256(b); return fmt.Sprintf("%x", h[:8]) }

func fingerprint(name string, key nvkeys.Key) {
	fmt.Printf("  %-28s fingerprint %s\n", name, checkValue(key[:]))
}

// trySession opens a session through -dial, prints the fingerprints the mock GPU prints of the same keys, and gives
// its last word as asked.
func trySession(args []string) error {
	fs := flag.NewFlagSet("try-session", flag.ExitOnError)
	dial := fs.String("dial", "tcp:127.0.0.1:2324", "the mock GPU, or a relay in front of one")
	gpu := fs.String("gpu", "", "a profile folder: l1.der, l2.der, l3.der")
	root := fs.String("root", "", "in place of -gpu: one root certificate, for a GPU that sends its whole chain")
	withhold := fs.Int("withhold", -1, "give the host a key package that withholds this channel's key")
	noKey := fs.Bool("no-key", false, "tell the host it gets no key")
	keyOut := fs.String("key-out", "", "TEST ONLY: write the session's export master key here")
	fs.Parse(args)

	var profile spdm.Profile
	var err error
	if *gpu != "" {
		for i, name := range []string{"l1.der", "l2.der", "l3.der"} {
			der, err := os.ReadFile(filepath.Join(*gpu, name))
			if err != nil {
				return err
			}
			if i == 0 {
				profile.Root = der
			} else {
				profile.Intermediates = append(profile.Intermediates, der)
			}
		}
	} else if profile.Root, err = os.ReadFile(*root); err != nil {
		return errors.New("which certificates? -gpu FOLDER or -root FILE")
	}
	fmt.Println("TEST ONLY: trusting the root certificate handed in, whose SHA-256 is", fmt.Sprintf("%x", sha256.Sum256(profile.Root)))

	addr, err := sock.Parse(*dial)
	if err != nil {
		return err
	}
	c, err := sock.Dial(addr, false)
	if err != nil {
		return err
	}
	defer c.Close()
	c.SetWait(time.Second)
	link := nvlink.Link{S: c, Timeout: 10 * time.Second}
	cfg := spdm.Config{Profile: profile, Roots: [][32]byte{sha256.Sum256(profile.Root)}, Now: time.Now(), Rand: rand.Reader}
	rand.Read(cfg.Random[:])
	s, err := spdm.Connect(link, spdm.Framer{Frame: nvlink.Frame, Open: nvlink.Open}, cfg)
	if err != nil {
		fmt.Println("connect failed:", err)
		if *withhold >= 0 || *noKey {
			link.GiveNothing()
		}
		return errors.New("FAIL")
	}
	fmt.Printf("connected: SPDM 1.1, session 0x%08x, secured messages 0x%04x, certificate chain of %d bytes, %d certificates from the GPU\n",
		s.ID, s.SecuredVersion, len(s.Chain), len(s.GPUCerts))
	export, _ := s.ExportMasterSecret()
	master, err := nvkeys.ExportMasterKey(export)
	if err != nil {
		return err
	}
	fmt.Println("keys the timer can now derive:")
	fingerprint("Lce02_h2d_kernel", nvkeys.Labelled(master, "Lce02_h2d_kernel"))
	fingerprint("Lce02_d2h_kernel", nvkeys.Labelled(master, "Lce02_d2h_kernel"))
	first := nvkeys.NewChain(master).Next()
	fingerprint("first channel, host to GPU", first.HostToGPU)
	fingerprint("first channel, GPU to host", first.GPUToHost)
	if *keyOut != "" {
		if err := os.WriteFile(*keyOut, master[:], 0o600); err != nil {
			return err
		}
		fmt.Println("TEST ONLY: the export master key written to", *keyOut)
	}
	switch {
	case *withhold >= 0:
		pkg, kept, err := nvkeys.Package(master, uint32(*withhold))
		if err != nil {
			return err
		}
		if err := link.GivePackage(pkg); err != nil {
			fmt.Println("hand-over failed:", err)
			return errors.New("FAIL")
		}
		label := nvkeys.Labelled(master, "cpu_gsp_locked_rpc")
		fmt.Println("the host was given a key package, check value", checkValue(pkg))
		fmt.Println("  in it, the key cpu_gsp_locked_rpc, check value", checkValue(label[:]))
		fmt.Printf("  withheld: the host-to-GPU key of copy-engine channel %d, check value %s\n", *withhold, checkValue(kept.HostToGPU[:]))
	case *noKey:
		if err := link.GiveNothing(); err != nil {
			fmt.Println("hand-over failed:", err)
			return errors.New("FAIL")
		}
		fmt.Println("the host was told it gets no key")
	}
	fmt.Println("PASS")
	return nil
}

// tryRounds runs timed rounds with the keys of one channel of a key file, as sentry/dblv_live does.
func tryRounds(args []string) error {
	fs := flag.NewFlagSet("try-rounds", flag.ExitOnError)
	dial := fs.String("dial", "", "a relay to the host's runner (host relay -udp)")
	keyFile := fs.String("key", "", "TEST ONLY: a 32-byte export master key")
	channel := fs.Uint("channel", 8, "the channel's place in the seed chain")
	rounds := fs.Int("rounds", 2000, "")
	timeout := fs.Duration("timeout", time.Second, "")
	spin := fs.Bool("spin", false, "")
	fs.Parse(args)
	b, err := os.ReadFile(*keyFile)
	if err != nil || len(b) != nvkeys.KeySize || *channel >= nvkeys.MaxChannels {
		return errors.New("a 32-byte key file and a channel from 0 to 31, please")
	}
	chain := nvkeys.NewChain(nvkeys.Key(b))
	var keys nvkeys.Channel
	for range *channel + 1 {
		keys = chain.Next()
	}
	addr, err := sock.Parse(*dial)
	if err != nil {
		return err
	}
	c, err := sock.Dial(addr, *spin)
	if err != nil {
		return err
	}
	defer c.Close()
	cfg := nvping.Config{Keys: keys, Rounds: *rounds, Timeout: *timeout, Gap: 20 * time.Microsecond}
	rand.Read(cfg.Secret[:])
	rand.Read(cfg.Session[:])
	run, err := nvping.Probe(c, cfg)
	if err != nil {
		return err
	}
	good, best := 0, int64(0)
	for i, s := range run.Status {
		if s == ping.OK {
			if good++; best == 0 || run.NS[i] < best {
				best = run.NS[i]
			}
		}
	}
	fmt.Printf("rounds asked: %d\nanswers that check: %d\n", *rounds, good)
	if good > 0 {
		fmt.Printf("fastest round: %s\n", us(time.Duration(best)))
	}
	if run.Problem != "" {
		fmt.Println("the run ended early:", run.Problem)
	}
	if good != *rounds {
		return errors.New("FAIL")
	}
	fmt.Println("PASS")
	return nil
}

// tryCapture reads a session the driver ran itself and logged (spdm-relay's capture file: "> SIZE HEX" for a frame to
// the GPU, "< SIZE HEX" for its answer), puts the GPU's certificate chain back together from the answers, and checks
// it as the enclave would, against the roots the enclave is built with.
func tryCapture(args []string) error {
	fs := flag.NewFlagSet("try-capture", flag.ExitOnError)
	gpu := fs.String("gpu", "", "the profile folder: l1.der, l2.der, l3.der")
	fs.Parse(args)
	if fs.NArg() != 1 || *gpu == "" {
		return errors.New("host try-capture -gpu FOLDER CAPTURE.txt")
	}
	var profile spdm.Profile
	for i, name := range []string{"l1.der", "l2.der", "l3.der"} {
		der, err := os.ReadFile(filepath.Join(*gpu, name))
		if err != nil {
			return err
		}
		if i == 0 {
			profile.Root = der
		} else {
			profile.Intermediates = append(profile.Intermediates, der)
		}
	}
	text, err := os.ReadFile(fs.Arg(0))
	if err != nil {
		return err
	}
	chain, frames, err := chainFromCapture(string(text))
	if err != nil {
		return err
	}
	fmt.Printf("the capture holds %d frames; the GPU's certificate chain is %d bytes\n", frames, len(chain))
	certs, err := spdm.CheckChain(chain, profile, result.NvidiaRoots, time.Now())
	if err != nil {
		fmt.Println("FAIL:", err)
		return errors.New("FAIL")
	}
	for i, c := range certs {
		fmt.Printf("  the GPU's certificate %d: %q, %d bytes, may sign certificates: %v\n", i+1, c.Subject.CommonName, len(c.Raw), c.IsCA)
	}
	first := sha256.Sum256(certs[0].Raw)
	fmt.Printf("they lead to NVIDIA's root through the profile's two. The GPU's name in a result would be %x\nPASS\n", first)
	return nil
}

// chainFromCapture joins the certificate blocks of a captured session.
func chainFromCapture(text string) (chain []byte, frames int, err error) {
	for _, line := range strings.Split(text, "\n") {
		parts := strings.Fields(line)
		if len(parts) != 3 || (parts[0] != "<" && parts[0] != ">") {
			continue
		}
		frame, err := hex.DecodeString(parts[2])
		if err != nil {
			return nil, 0, fmt.Errorf("the capture has a line that is not hex")
		}
		frames++
		kind, msg, err := nvlink.Open(frame)
		if parts[0] != "<" || err != nil || kind != nvlink.Plain || len(msg) < 8 || msg[1] != 0x02 {
			continue // not a CERTIFICATE answer
		}
		portion := int(msg[4]) | int(msg[5])<<8
		if len(msg) < 8+portion {
			return nil, 0, errors.New("a certificate block is cut short")
		}
		chain = append(chain, msg[8:8+portion]...)
	}
	if len(chain) == 0 {
		return nil, 0, errors.New("the capture holds no certificates")
	}
	return chain, frames, nil
}
