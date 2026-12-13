package server

// RGT-555 review (LOW-3): how well can a caller tell a decoy from a missing
// name (allowed namespace) or from a plain denial (denied namespace) by the
// time the answer takes? A measurement, not a pass/fail test: it runs only
// with RGT_TIMING=1 (RGT_TIMING_N requests per case, default 5000, strictly
// interleaved) and logs the median of each side and the accuracy of the best
// single-threshold guess from one sample (50% = no information).

import (
	"os"
	"sort"
	"strconv"
	"testing"
	"time"
)

func bestGuessAccuracy(a, b []time.Duration) float64 {
	type s struct {
		d time.Duration
		a bool
	}
	all := make([]s, 0, len(a)+len(b))
	for _, d := range a {
		all = append(all, s{d, true})
	}
	for _, d := range b {
		all = append(all, s{d, false})
	}
	sort.Slice(all, func(i, j int) bool { return all[i].d < all[j].d })
	// Threshold between sorted samples: below = "a", above = "b" (or the
	// reverse; take the better direction).
	below := 0 // a-samples below the threshold
	bAbove := len(b)
	best := 0.0
	for i := 0; i <= len(all); i++ {
		acc := (float64(below)/float64(len(a)) + float64(bAbove)/float64(len(b))) / 2
		if acc < 0.5 {
			acc = 1 - acc
		}
		if acc > best {
			best = acc
		}
		if i < len(all) {
			if all[i].a {
				below++
			} else {
				bAbove--
			}
		}
	}
	return best
}

func median(d []time.Duration) time.Duration {
	c := append([]time.Duration(nil), d...)
	sort.Slice(c, func(i, j int) bool { return c[i] < c[j] })
	return c[len(c)/2]
}

func TestHoneytokenTimingMeasurement(t *testing.T) {
	if os.Getenv("RGT_TIMING") == "" {
		t.Skip("measurement only: set RGT_TIMING=1")
	}
	n := 5000
	if s := os.Getenv("RGT_TIMING_N"); s != "" {
		n, _ = strconv.Atoi(s)
	}
	e := newEnv(t, envOpts{policy: honeyPolicy, rateLimit: 1_000_000})
	for _, ns := range []string{"locked", "open"} {
		if err := e.stack.Vault.AddHoneytoken(t.Context(), ns, "decoy"); err != nil {
			t.Fatal(err)
		}
	}
	for _, rt := range honeyRoutes() {
		if rt.name == "set" || rt.name == "use" {
			continue
		}
		for _, c := range []struct{ label, ns, plain string }{
			{"allowed ns: decoy vs missing name", "open", "missing"},
			{"denied ns:  decoy vs plain denial", "locked", "plain"},
		} {
			var dd, pp []time.Duration
			for i := 0; i < n; i++ {
				s := time.Now()
				rt.call(e, c.ns, "decoy")
				dd = append(dd, time.Since(s))
				s = time.Now()
				rt.call(e, c.ns, c.plain)
				pp = append(pp, time.Since(s))
			}
			t.Logf("%-12s %-36s decoy %v  plain %v  best single-shot guess %.1f%%",
				rt.name, c.label, median(dd), median(pp), 100*bestGuessAccuracy(dd, pp))
		}
	}
}
