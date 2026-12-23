package receipt

import (
	"math"
	"slices"
	"time"
)

// KMPerMS turns a round trip into a distance: light in vacuum covers 299.8 km in a millisecond, there and back is half
// that, rounded up. Nothing is subtracted for the time spent in software, so the distance can only be too large.
const KMPerMS = 150

// Stats sums up the valid rounds and counts the others.
type Stats struct {
	Asked, OK, Timeouts, Bad, NotRun, Late int
	Min, Median, P99                       time.Duration
}

// MaxKM is the furthest the responder's key can have been, by the fastest valid round.
func (s Stats) MaxKM() float64 { return float64(s.Min) / 1e6 * KMPerMS }

// Of pools several sessions.
func Of(rs []*Checked) Stats {
	var s Stats
	var ns []int64
	for _, r := range rs {
		s.Asked += r.Bind.Asked
		s.Late += r.Rounds.Late
		s.NotRun += r.Bind.Asked - len(r.Rounds.Status)
		for i := range r.Rounds.Status {
			switch r.Rounds.Status[i] {
			case 'k':
				s.OK++
				ns = append(ns, r.Rounds.NS[i])
			case 't':
				s.Timeouts++
			case 'b':
				s.Bad++
			default:
				s.NotRun++
			}
		}
	}
	if len(ns) == 0 {
		return s
	}
	slices.Sort(ns)
	s.Min, s.Median, s.P99 = time.Duration(ns[0]), time.Duration(rank(ns, 0.50)), time.Duration(rank(ns, 0.99))
	return s
}

// rank is the nearest-rank percentile: a time that was really measured, never an average of two.
func rank(sorted []int64, p float64) int64 {
	return sorted[max(int(math.Ceil(p*float64(len(sorted))))-1, 0)]
}
