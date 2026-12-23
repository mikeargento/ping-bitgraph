package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"sort"
	"time"

	"pingtiming/internal/result"
)

type group struct{ mode, where, target, note string }

// order puts the four measurements where a reader looks for them: enclave first, then the baseline.
func (g group) name() string {
	from := "Enclave to "
	if g.where == "parent" {
		from = "Parent to "
	}
	s := from + g.target
	if g.note != "" {
		s += " (" + g.note + ")"
	}
	return s
}

func report(args []string) error {
	fs := flag.NewFlagSet("report", flag.ExitOnError)
	pcr0 := fs.String("pcr0", "", "the image's fingerprint; enclave results from any other image are refused")
	fs.Parse(args)
	groups := map[group][]*result.Checked{}
	var refused []string
	var skew, span time.Duration
	for _, path := range fs.Args() {
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		var env result.Envelope
		if err := json.Unmarshal(b, &env); err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		c, err := result.Check(&env)
		if err == nil && c.Where == "enclave" && *pcr0 != "" && c.PCR0 != *pcr0 {
			err = fmt.Errorf("made by another image, %s", c.PCR0)
		}
		if err != nil {
			refused = append(refused, fmt.Sprintf("%s: %v", path, err))
			continue
		}
		if c.ClockSpan > span {
			skew, span = c.ClockSkew, c.ClockSpan
		}
		g := group{c.Mode, c.Where, c.Target, c.Note}
		groups[g] = append(groups[g], c)
	}
	keys := make([]group, 0, len(groups))
	for g := range groups {
		keys = append(keys, g)
	}
	sort.Slice(keys, func(i, j int) bool {
		a, b := keys[i], keys[j]
		if a.mode != b.mode {
			return a.mode < b.mode
		}
		if a.note != b.note {
			return a.note < b.note
		}
		if a.where != b.where {
			return a.where < b.where
		}
		return a.target > b.target
	})

	fmt.Println("| Path | Waiting | Rounds | Min | Median | p99 | Timeouts | Wrong answers | Not run | Fastest round, as a distance |")
	fmt.Println("|---|---|---|---|---|---|---|---|---|---|")
	stats := map[group]result.Stats{}
	for _, g := range keys {
		s := result.Of(groups[g])
		stats[g] = s
		far := fmt.Sprintf("%.1f km", s.MaxKM())
		if s.OK == 0 {
			far = "none: no valid round"
		}
		for _, r := range groups[g] {
			if !r.TranscriptOK {
				far = "none: " + r.Problem
			}
		}
		fmt.Printf("| %s | %s | %d | %s | %s | %s | %d | %d | %d | %s |\n",
			g.name(), g.mode, s.Asked, us(s.Min), us(s.Median), us(s.P99), s.Timeouts, s.Bad, s.NotRun, far)
	}
	fmt.Println("\n| What the enclave adds | Waiting | To the fastest round | To the median | As distance |")
	fmt.Println("|---|---|---|---|---|")
	for _, g := range keys {
		base, ok := stats[group{g.mode, "parent", g.target, g.note}]
		if g.where != "enclave" || !ok || base.OK == 0 || stats[g].OK == 0 {
			continue
		}
		s := stats[g]
		fmt.Printf("| To %s | %s | %s | %s | %.1f km |\n", g.target, g.mode, us(s.Min-base.Min), us(s.Median-base.Median), s.MaxKM()-base.MaxKM())
	}
	if span > 0 {
		fmt.Printf("\nClock check: over %.3f s by AWS's attested clock, the stopwatch read %+d ms more.\n", span.Seconds(), skew.Milliseconds())
	}
	for _, r := range refused {
		fmt.Println("REFUSED", r)
	}
	if len(refused) > 0 {
		os.Exit(1)
	}
	return nil
}

func us(d time.Duration) string { return fmt.Sprintf("%.1f µs", float64(d)/1e3) }
