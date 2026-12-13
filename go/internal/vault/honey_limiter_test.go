package vault

import (
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestHoneyLimiterCapAndPowersOfTwo(t *testing.T) {
	l := newHoneyLimiter()
	now := time.Unix(1_900_000_000, 0)
	l.now = func() time.Time { return now }
	var written []uint64
	for i := 0; i < 1000; i++ {
		if n, ok := l.admit("mallory", "aws.admin.full"); ok {
			written = append(written, n)
		}
	}
	// 1..32, then 64, 128, 256, 512.
	if len(written) != HoneyAuditPerAgent+4 || written[HoneyAuditPerAgent] != 64 || written[len(written)-1] != 512 {
		t.Fatalf("written = %v", written)
	}
	if n, ok := l.admit("bob", "aws.admin.full"); n != 1 || !ok {
		t.Fatal("per-agent budget")
	}
	now = now.Add(HoneyAuditWindow)
	if n, ok := l.admit("mallory", "aws.admin.full"); n != 1 || !ok {
		t.Fatalf("window reset: %d %v", n, ok)
	}
}

func TestHoneyLimiterBounded(t *testing.T) {
	l := newHoneyLimiter()
	now := time.Unix(1_900_000_000, 0)
	l.now = func() time.Time { return now }
	for i := 0; i < honeyMaxAgents+500; i++ {
		l.admit("agent-"+strconv.Itoa(i), "aws.admin.full")
	}
	if len(l.m) > honeyMaxAgents+honeyOverflowBuckets || len(l.names) > honeyMaxAgents+honeyOverflowBuckets {
		t.Fatalf("limiter grew to %d agents, %d (agent, name) pairs", len(l.m), len(l.names))
	}
	// The 500 agents past the limit spread over several overflow buckets
	// (RGT-520), none of them holding them all.
	var inOverflow uint64
	buckets := 0
	for k, w := range l.m {
		if strings.HasPrefix(k, honeyOverflowKey) {
			inOverflow += w.n
			buckets++
		}
	}
	if inOverflow != 500 || buckets < 20 {
		t.Fatalf("overflow: %d probes in %d buckets, want 500 in at least 20", inOverflow, buckets)
	}
	now = now.Add(HoneyAuditWindow)
	if n, ok := l.admit("fresh", "aws.admin.full"); n != 1 || !ok || l.m["fresh"] == nil {
		t.Fatal("expired entries not reclaimed")
	}
}

func TestClipHoneyName(t *testing.T) {
	if ClipHoneyName("short") != "short" {
		t.Fatal("short")
	}
	c := ClipHoneyName(strings.Repeat(" ", 200_000) + "aws.admin.full")
	if len(c) > HoneyNameClip+32 || !strings.HasSuffix(c, "(+199886 bytes)") {
		t.Fatalf("clip = %q", c)
	}
	e := ClipHoneyName(strings.Repeat("é", 100))
	if strings.ContainsRune(e, '�') || !strings.HasSuffix(e, "(+72 bytes)") {
		t.Fatalf("rune clip = %q", e)
	}
}

// RGT-520: the audit budget is per agent, but the FIRST probe of each
// (agent, honey name) in a window always gets a row, so 1,000 probes of one
// trap cannot swallow the first probe of another.
func TestHoneyLimiterFirstProbePerAgentAndName(t *testing.T) {
	l := newHoneyLimiter()
	now := time.Unix(1_900_000_000, 0)
	l.now = func() time.Time { return now }
	for i := 0; i < 1000; i++ {
		l.admit("mallory", "aws.admin.full")
	}
	if n, ok := l.admit("mallory", "iam.root.assume"); !ok || n != 1001 {
		t.Fatalf("first probe of a second trap after a flood: count %d, row %v", n, ok)
	}
	// ... but only the first: the next probes of it follow the agent's budget.
	if n, ok := l.admit("mallory", "iam.root.assume"); ok {
		t.Fatalf("second probe of the second trap got a row (count %d)", n)
	}
	// A new window gives every (agent, name) its first row again.
	now = now.Add(HoneyAuditWindow)
	for _, name := range []string{"aws.admin.full", "iam.root.assume"} {
		if _, ok := l.admit("mallory", name); !ok {
			t.Fatalf("new window: no row for the first probe of %s", name)
		}
	}
	// And another agent's flood does not use up this agent's guarantee.
	if _, ok := l.admit("eve", "iam.root.assume"); !ok {
		t.Fatal("eve's first probe got no row")
	}
}

// RGT-520: when the tables are full, a new agent's first probe is not always
// lost: the overflow is spread over several buckets, and a probe that lands in
// a bucket nobody has used still gets its row.
func TestHoneyLimiterOverflowSpreads(t *testing.T) {
	l := newHoneyLimiter()
	now := time.Unix(1_900_000_000, 0)
	l.now = func() time.Time { return now }
	for i := 0; i < honeyMaxAgents; i++ {
		l.admit("agent-"+strconv.Itoa(i), "aws.admin.full")
	}
	rows := 0
	for i := 0; i < 500; i++ {
		if _, ok := l.admit("late-"+strconv.Itoa(i), "aws.admin.full"); ok {
			rows++
		}
	}
	// One shared bucket would give 1 + 31 rows (its budget); spread buckets
	// give each bucket its first row and budget.
	if rows < 200 {
		t.Fatalf("%d of 500 late agents got a row, want many more than a single shared bucket gives", rows)
	}
}
