package main

import (
	"errors"
	"flag"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"pingtiming/internal/bitgraph"
	"pingtiming/internal/result"
)

type group struct {
	test, mode string
	enclave    bool
	target     string
}

func (g group) name() string {
	if g.enclave {
		return "Enclave to " + g.target
	}
	return "Parent to " + g.target
}

func report(args []string) error {
	fs := flag.NewFlagSet("report", flag.ExitOnError)
	pcr0 := fs.String("pcr0", "", "the image's fingerprint; results from any other image are refused; those made with no enclave are only for comparison")
	fs.Parse(args)
	groups := map[group][]*result.Checked{}
	var refused []string
	var skew, span time.Duration
	var line []*result.Checked
	for _, path := range fs.Args() {
		if strings.HasSuffix(path, receiptPath("")) {
			continue // read with its file
		}
		c, err := read(path, *pcr0, true)
		if err != nil {
			refused = append(refused, fmt.Sprintf("%s: %v", path, err))
			continue
		}
		if c.ClockSpan > span {
			skew, span = c.ClockSkew, c.ClockSpan
		}
		if c.PCR0 != "" {
			line = append(line, c)
		}
		g := group{filepath.Base(filepath.Dir(path)), c.Mode, c.PCR0 != "", chipName(path, c)}
		groups[g] = append(groups[g], c)
	}
	keys := make([]group, 0, len(groups))
	for g := range groups {
		keys = append(keys, g)
	}
	sort.Slice(keys, func(i, j int) bool {
		a, b := keys[i], keys[j]
		if a.test != b.test {
			return a.test < b.test
		}
		if a.mode != b.mode {
			return a.mode < b.mode
		}
		if a.enclave != b.enclave {
			return a.enclave
		}
		return a.target > b.target
	})

	fmt.Println("| Test | Path | Waiting | Rounds | Min | Median | p99 | Timeouts | Wrong answers | Not run | Fastest round, as a distance |")
	fmt.Println("|---|---|---|---|---|---|---|---|---|---|---|")
	stats := map[group]result.Stats{}
	for _, g := range keys {
		s := result.Of(groups[g])
		stats[g] = s
		far := fmt.Sprintf("%.1f km", s.MaxKM())
		if s.OK == 0 {
			far = "none: no valid round"
		}
		for _, r := range groups[g] {
			// A stand-in's session counts only if it signed for its challenges. A GPU's rounds each stand alone.
			if (r.GPU == nil && !r.TranscriptOK) || (r.GPU != nil && r.Valid == 0 && r.Problem != "") {
				far = "none: " + r.Problem
			}
		}
		fmt.Printf("| %s | %s | %s | %d | %s | %s | %s | %d | %d | %d | %s |\n",
			g.test, g.name(), g.mode, s.Asked, us(s.Min), us(s.Median), us(s.P99), s.Timeouts, s.Bad, s.NotRun, far)
	}
	fmt.Println("\n| What the enclave adds | Waiting | To the fastest round | To the median | As distance |")
	fmt.Println("|---|---|---|---|---|")
	for _, g := range keys {
		base, ok := stats[group{g.test, g.mode, false, g.target}]
		if !g.enclave || !ok || base.OK == 0 || stats[g].OK == 0 {
			continue
		}
		s := stats[g]
		fmt.Printf("| To %s | %s | %s | %s | %.1f km |\n", g.target, g.mode, us(s.Min-base.Min), us(s.Median-base.Median), s.MaxKM()-base.MaxKM())
	}
	if span > 0 {
		fmt.Printf("\nClock check: over %.3f s by AWS's attested clock, the stopwatch read %+d ms more.\n", span.Seconds(), skew.Milliseconds())
	}
	if len(line) > 0 {
		sort.Slice(line, func(i, j int) bool { return line[i].Count < line[j].Count })
		first, last, whole := line[0], line[len(line)-1], true
		for i := range line[1:] {
			whole = whole && line[i].Follows(line[i+1].Checked)
		}
		if whole {
			fmt.Printf("\nThe line: %d BitGraphs, counts %d to %d, each naming the one before it. None is missing.\n", len(line), first.Count, last.Count+1)
		} else {
			fmt.Printf("\nThe line: %d BitGraphs that do not all follow one another.\n", len(line))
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

// chipName is what a report calls a result's chip: the name this program put in the file's name when it saved it
// (run-NAME-TIME.json), or failing that the start of the chip's key. The file itself holds only the key.
func chipName(path string, c *result.Checked) string {
	name := strings.TrimSuffix(filepath.Base(path), ".json")
	first, last := strings.Index(name, "-"), strings.LastIndex(name, "-")
	if first < last {
		return name[first+1 : last]
	}
	return c.Chip[:min(8, len(c.Chip))]
}

// read checks a result against the receipt beside it. A comparison made with no enclave has no image to be held to.
func read(path, pcr0 string, comparisons bool) (*result.Checked, error) {
	file, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	receipt, err := os.ReadFile(receiptPath(path))
	if err != nil {
		return nil, err
	}
	c, err := result.Check(file, receipt, bitgraph.Rules{}, result.NvidiaRoots)
	if err == nil && pcr0 != "" && c.PCR0 != pcr0 && !(comparisons && c.PCR0 == "") {
		return nil, fmt.Errorf("made by another image, %q", c.PCR0)
	}
	return c, err
}

// checkCmd says what one result and its receipt show, in words.
func checkCmd(args []string) error {
	fs := flag.NewFlagSet("check", flag.ExitOnError)
	pcr0 := fs.String("pcr0", "", "the image's fingerprint")
	chip := fs.String("chip", "", "the public key of the chip the result must be about")
	fs.Parse(args)
	if fs.NArg() != 1 {
		return errors.New("one result, please")
	}
	c, err := read(fs.Arg(0), *pcr0, false)
	if err == nil && *chip != "" && !strings.EqualFold(*chip, c.Chip) {
		err = fmt.Errorf("the result is about another chip, %s", c.Chip)
	}
	if err != nil {
		return fmt.Errorf("REFUSED: %w", err)
	}
	const clock = "15:04:05.000 UTC"
	fmt.Printf("Count %-6d TOT drawn, hidden        %x\n", c.Count, c.Nonce)
	if c.PCR0 != "" {
		fmt.Printf("             attested by AWS at        %s\n", c.Drawn.Format(clock))
	}
	if c.GPU != nil && len(c.GPU.Chain) > 0 {
		fmt.Println("Session      opened with the GPU itself: it signed an exchange that holds 32 bytes made from this TOT")
		fmt.Printf("             its certificates lead to NVIDIA's root; the host was given every key but channel %d's\n", c.GPU.Channel)
		fmt.Printf("Stopwatch    %d nonces, all made from this TOT and sealed with the key the host never had\n", c.Rounds)
	} else if c.TranscriptOK {
		fmt.Printf("Stopwatch    %d challenges, all made from this TOT and signed for by the chip\n", c.Rounds)
	}
	fmt.Printf("             %d valid answers of %d\n", c.Valid, c.Rounds)
	fmt.Printf("Count %-6d chip and times bound     %s\n", c.Count+1, c.Chip)
	if c.PCR0 != "" {
		fmt.Printf("             attested by AWS at        %s\n", c.Time.Format(clock))
		fmt.Printf("             by the enclave image      %s\n", c.PCR0)
	} else {
		fmt.Println("             not made in an enclave")
	}
	if c.FastestNS == 0 {
		fmt.Printf("No distance. %s\n", c.Problem)
		return nil
	}
	fmt.Printf("Fastest round %s, so the chip was at most %.1f km away.\n", us(time.Duration(c.FastestNS)), math.Ceil(float64(c.FarthestM)/100)/10)
	return nil
}

func us(d time.Duration) string { return fmt.Sprintf("%.1f µs", float64(d)/1e3) }
