package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"sort"
	"time"

	"pingtiming/internal/receipt"
)

type group struct{ mode, where, target, note string }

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
	pcr0 := fs.String("pcr0", "", "the image's fingerprint; enclave receipts from any other image are refused")
	fs.Parse(args)
	groups := map[group][]*receipt.Checked{}
	var refused []string
	var skew, span time.Duration
	var line []*receipt.Checked
	for _, path := range fs.Args() {
		c, err := read(path, *pcr0)
		if err != nil {
			refused = append(refused, fmt.Sprintf("%s: %v", path, err))
			continue
		}
		if c.ClockSpan > span {
			skew, span = c.ClockSkew, c.ClockSpan
		}
		if c.Bind.Where == "enclave" {
			line = append(line, c)
		}
		g := group{c.Rounds.Mode, c.Bind.Where, c.Bind.Target, c.Note}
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
	stats := map[group]receipt.Stats{}
	for _, g := range keys {
		s := receipt.Of(groups[g])
		stats[g] = s
		far := fmt.Sprintf("%.1f km", s.MaxKM())
		if s.OK == 0 {
			far = "none: no valid round"
		}
		for _, r := range groups[g] {
			if !r.Rounds.TranscriptOK {
				far = "none: " + r.Bind.Problem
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
	if len(line) > 0 {
		sort.Slice(line, func(i, j int) bool { return line[i].TOT.Count < line[j].TOT.Count })
		first, last, whole := line[0], line[len(line)-1], true
		for i := range line[1:] {
			whole = whole && line[i].Follows(line[i+1])
		}
		if whole {
			fmt.Printf("\nThe line: %d receipts, counts %d to %d, each naming the one before it. None is missing.\n", len(line), first.TOT.Count, last.Bind.Count)
		} else {
			fmt.Printf("\nThe line: %d receipts that do not all follow one another.\n", len(line))
		}
	}
	for _, r := range refused {
		fmt.Println("REFUSED", r)
	}
	if len(refused) > 0 {
		os.Exit(1)
	}
	return nil
}

func read(path, pcr0 string) (*receipt.Checked, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var r receipt.Receipt
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, err
	}
	c, err := receipt.Check(&r)
	if err == nil && c.Bind.Where == "enclave" && pcr0 != "" && c.PCR0 != pcr0 {
		return nil, fmt.Errorf("made by another image, %s", c.PCR0)
	}
	return c, err
}

// checkCmd says what one receipt shows, in words.
func checkCmd(args []string) error {
	fs := flag.NewFlagSet("check", flag.ExitOnError)
	pcr0 := fs.String("pcr0", "", "the image's fingerprint")
	fs.Parse(args)
	if fs.NArg() != 1 {
		return errors.New("one receipt, please")
	}
	c, err := read(fs.Arg(0), *pcr0)
	if err != nil {
		return fmt.Errorf("REFUSED: %w", err)
	}
	const clock = "15:04:05.000 UTC"
	fmt.Printf("Count %-6d TOT drawn, hidden        %s\n", c.TOT.Count, c.TOT.Random)
	if c.Bind.Where == "enclave" {
		fmt.Printf("             attested by AWS at        %s\n", c.Drawn.Format(clock))
	}
	if c.Rounds.TranscriptOK {
		fmt.Printf("Stopwatch    %d challenges, all made from this TOT and signed for by the chip\n", c.Bind.Asked)
	}
	fmt.Printf("             %d valid answers of %d\n", c.Bind.Valid, c.Bind.Asked)
	fmt.Printf("Count %-6d chip and time bound      %s\n", c.Bind.Count, c.Bind.Chip)
	if c.Bind.Where == "enclave" {
		fmt.Printf("             attested by AWS at        %s\n", c.Bound.Format(clock))
		fmt.Printf("             by the enclave image      %s\n", c.PCR0)
	} else {
		fmt.Println("             not made in an enclave")
	}
	if c.Bind.FastestNS == 0 {
		fmt.Printf("No distance. %s\n", c.Bind.Problem)
		return nil
	}
	fmt.Printf("Fastest round %s, so the chip was at most %.1f km away.\n", us(time.Duration(c.Bind.FastestNS)), float64(c.Bind.FarthestM)/1000)
	return nil
}

func us(d time.Duration) string { return fmt.Sprintf("%.1f µs", float64(d)/1e3) }
