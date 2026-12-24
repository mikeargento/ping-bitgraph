// Command mockgpu stands in for an NVIDIA GPU and its host, for trying the enclave's GPU path on real hardware with no
// GPU: it answers the start-up session as a GPU would, takes the key package as a driver would, and then runs the
// timed rounds on the channel whose key it was not given.
//
// Its certificates are made for the purpose and lead to a root of its own. Only an enclave built with the dblvtest tag
// and that root's hash takes them, and such an image is never published. TEST ONLY.
//
//	mockgpu make FOLDER                                   certificates and a key; prints the root's SHA-256
//	mockgpu serve FOLDER -session ADDR -rounds ADDR [-channel N] [-cheat NAME] [-delay D]
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"time"

	"pingtiming/internal/sock"
	"pingtiming/internal/spdm/gputest"
)

func main() {
	log.SetFlags(log.Ltime)
	if len(os.Args) < 3 {
		log.Fatal("mockgpu make FOLDER | mockgpu serve FOLDER -session ADDR -rounds ADDR")
	}
	folder := os.Args[2]
	state := filepath.Join(folder, "mockgpu.json")
	switch os.Args[1] {
	case "make":
		g := gputest.New(time.Now(), gputest.Faults{})
		check(os.MkdirAll(folder, 0o700))
		check(os.WriteFile(filepath.Join(folder, "l1.der"), g.Profile.Root, 0o644))
		check(os.WriteFile(filepath.Join(folder, "l2.der"), g.Profile.Intermediates[0], 0o644))
		check(os.WriteFile(filepath.Join(folder, "l3.der"), g.Profile.Intermediates[1], 0o644))
		b, err := json.Marshal(g.Save())
		check(err)
		check(os.WriteFile(state, b, 0o600))
		fmt.Printf("%x\n", g.Root)
	case "serve":
		fs := flag.NewFlagSet("serve", flag.ExitOnError)
		session, rounds := fs.String("session", "tcp:127.0.0.1:7201", ""), fs.String("rounds", "tcp:127.0.0.1:7202", "")
		channel, cheat, delay := fs.Uint("channel", 8, ""), fs.String("cheat", "", ""), fs.Duration("delay", 0, "")
		fs.Parse(os.Args[3:])
		b, err := os.ReadFile(state)
		check(err)
		var saved gputest.Saved
		check(json.Unmarshal(b, &saved))
		g, err := gputest.Load(saved)
		check(err)
		listen := func(s string) *sock.Listener {
			a, err := sock.Parse(s)
			check(err)
			l, err := sock.Listen(a)
			check(err)
			return l
		}
		ls, lr := listen(*session), listen(*rounds)
		log.Printf("TEST ONLY: a stand-in GPU, session on %s, rounds on %s, channel %d", *session, *rounds, *channel)
		for {
			// One test at a time: a session, as when a driver loads, and then that session's rounds.
			c, err := ls.Accept(false)
			check(err)
			g.Restart()
			relay := &gputest.Relay{GPU: g}
			err = relay.Serve(c)
			c.Close()
			log.Printf("session: %v; key package of %d bytes; told no key: %v", err, len(relay.Package), relay.NoKey)
			if err != nil || relay.NoKey {
				continue
			}
			c, err = lr.Accept(false)
			check(err)
			err = (&gputest.Host{GPU: g, Channel: uint32(*channel), Cheat: *cheat, Delay: *delay}).Serve(c)
			c.Close()
			log.Printf("rounds: %v; the GPU opened %d nonces and failed %d", err, g.Opened, g.NotOpened)
		}
	default:
		log.Fatal("mockgpu make FOLDER | mockgpu serve FOLDER ...")
	}
}

func check(err error) {
	if err != nil {
		log.Fatal(err)
	}
}
