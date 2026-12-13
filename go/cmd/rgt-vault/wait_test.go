package main

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"
)

func TestResolveWait(t *testing.T) {
	cases := []struct {
		name    string
		flag    time.Duration
		set     bool
		env     string
		want    time.Duration
		wantErr string
	}{
		{name: "default is longer than the server's default approval timeout (2m)", want: defaultApprovalWait},
		{name: "flag wins over env", flag: 5 * time.Minute, set: true, env: "1m", want: 5 * time.Minute},
		{name: "env", env: "45s", want: 45 * time.Second},
		{name: "blank env is the default", env: "  ", want: defaultApprovalWait},
		{name: "zero flag", set: true, wantErr: "--timeout must be a positive duration"},
		{name: "negative flag", flag: -time.Second, set: true, wantErr: "--timeout must be a positive duration"},
		{name: "bad env", env: "soon", wantErr: "RGT_VAULT_TIMEOUT"},
		{name: "zero env", env: "0s", wantErr: "RGT_VAULT_TIMEOUT"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := resolveWait(tc.flag, tc.set, tc.env)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("err = %v, want %q", err, tc.wantErr)
				}
				return
			}
			if err != nil || got != tc.want {
				t.Fatalf("got %v, %v; want %v", got, err, tc.want)
			}
		})
	}
	if defaultApprovalWait <= 120*time.Second {
		t.Fatalf("default wait %v must exceed the server's default approval timeout of 2m", defaultApprovalWait)
	}
}

// waitFor replaces the quick-command 30 s with the approval-aware wait, and a
// --timeout flag on the command line is what it reads.
func TestWaitForSetsClientTimeout(t *testing.T) {
	t.Setenv(timeoutEnv, "")
	newCmd := func() (*cobra.Command, *time.Duration) {
		var d time.Duration
		cmd := &cobra.Command{Use: "x"}
		addWaitFlag(cmd, &d)
		return cmd, &d
	}
	c := &cli{client: newHTTPClient(nil)}
	if c.client.Timeout != 30*time.Second {
		t.Fatalf("quick commands keep 30 s, got %v", c.client.Timeout)
	}
	cmd, d := newCmd()
	stop, err := c.waitFor(cmd, *d)
	if err != nil {
		t.Fatal(err)
	}
	stop()
	if c.client.Timeout != defaultApprovalWait {
		t.Fatalf("default wait = %v, want %v", c.client.Timeout, defaultApprovalWait)
	}
	cmd, d = newCmd()
	if err := cmd.ParseFlags([]string{"--timeout", "7m"}); err != nil {
		t.Fatal(err)
	}
	stop, err = c.waitFor(cmd, *d)
	if err != nil {
		t.Fatal(err)
	}
	stop()
	if c.client.Timeout != 7*time.Minute {
		t.Fatalf("flag wait = %v", c.client.Timeout)
	}
}

// A server that answers after 700 ms: a 200 ms --timeout fails with the wait
// named and the way to change it; a longer one succeeds. This is the shape of
// the real bug: an approval that takes longer than the client's patience.
func TestUseTimeoutFlagAndEnv(t *testing.T) {
	isolateEnv(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(700 * time.Millisecond)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true,"result":{"hello":"slow"}}`))
	}))
	defer srv.Close()
	base := []string{"--host", srv.URL, "--token", "t", "use", "k", "--action", "echo", "--purpose", "p"}

	code, _, stderr := runCLI(t, "", append(base, "--timeout", "200ms")...)
	if code != 1 || !strings.Contains(stderr, "no answer within 200ms") || !strings.Contains(stderr, "--timeout") {
		t.Fatalf("short --timeout: exit %d err %q", code, stderr)
	}
	t.Setenv(timeoutEnv, "200ms")
	code, _, stderr = runCLI(t, "", base...)
	if code != 1 || !strings.Contains(stderr, "no answer within 200ms") {
		t.Fatalf("short env: exit %d err %q", code, stderr)
	}
	// The flag beats the environment.
	code, out, stderr := runCLI(t, "", append(base, "--timeout", "5s")...)
	if code != 0 || !strings.Contains(out, `"hello": "slow"`) {
		t.Fatalf("long --timeout: exit %d out %q err %q", code, out, stderr)
	}
	// An unusable value is refused before anything is sent.
	code, _, stderr = runCLI(t, "", append(base, "--timeout", "0s")...)
	if code != 1 || !strings.Contains(stderr, "positive duration") {
		t.Fatalf("zero --timeout: exit %d err %q", code, stderr)
	}
}

// Every command that can wait on approval has the flag; quick ones do not.
func TestWaitFlagOnApprovalCommands(t *testing.T) {
	root := newRootCmd(strings.NewReader(""), &strings.Builder{})
	for _, name := range []string{"use", "get", "set", "revoke", "rotate"} {
		c, _, err := root.Find([]string{name})
		if err != nil || c.Flags().Lookup("timeout") == nil {
			t.Errorf("%s has no --timeout flag (err %v)", name, err)
		}
	}
	for _, name := range []string{"list", "audit", "status"} {
		if c, _, err := root.Find([]string{name}); err == nil && c.Flags().Lookup("timeout") != nil {
			t.Errorf("%s should keep the quick 30 s", name)
		}
	}
}

// requests approve|deny --latest is for a person at a terminal: it shows the one
// pending request and acts on THAT id only after y; without a terminal, with no
// request, with several, or with any answer but y it changes nothing.
func TestRequestsLatest(t *testing.T) {
	s := startRealStack(t, stackOpts{approval: true})
	if code, _, e := s.agent(t, "v\n", "set", "k", "--namespace", "prod", "--purpose", "setup"); code != 0 {
		t.Fatalf("set: %d %s", code, e)
	}
	// No terminal: refused before anything is read or sent.
	(&fakeTerminal{isTerm: false}).install(t)
	code, _, stderr := s.operator(t, "", "requests", "approve", "--latest")
	if code != 1 || !strings.Contains(stderr, "needs a terminal") {
		t.Fatalf("no terminal: exit %d err %q", code, stderr)
	}
	ft := &fakeTerminal{isTerm: true}
	ft.install(t)
	code, _, stderr = s.operator(t, "", "requests", "approve", "--latest")
	if code != 1 || !strings.Contains(stderr, "no pending request") {
		t.Fatalf("none pending: exit %d err %q", code, stderr)
	}
	code, _, stderr = s.operator(t, "", "requests", "approve")
	if code != 1 || !strings.Contains(stderr, "request id") {
		t.Fatalf("neither id nor --latest: exit %d err %q", code, stderr)
	}
	code, _, stderr = s.operator(t, "", "requests", "approve", "abc", "--latest")
	if code != 1 || !strings.Contains(stderr, "not both") {
		t.Fatalf("id and --latest: exit %d err %q", code, stderr)
	}

	// Two pending requests: refuse, list them, ask nothing, change nothing.
	wait1 := startUse(t, s, "prod", "k")
	pendingID(t, s)
	wait2 := startUse(t, s, "prod", "k")
	deadline := time.Now().Add(15 * time.Second)
	for {
		_, out, _ := s.operator(t, "", "requests", "list")
		if strings.Count(out, "\n") >= 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("second request never appeared")
		}
		time.Sleep(20 * time.Millisecond)
	}
	code, out, stderr := s.operator(t, "", "requests", "approve", "--latest")
	if code != 1 || !strings.Contains(stderr, "exactly one pending request but there are 2") || strings.Count(out, "\n") != 2 || len(ft.asked) != 0 {
		t.Fatalf("two pending: exit %d out %q err %q asked %q", code, out, stderr, ft.asked)
	}
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		id := strings.Split(line, "\t")[0]
		if code, _, e := s.operator(t, "", "requests", "deny", id, "--reason", "test"); code != 0 {
			t.Fatalf("deny %s: %d %s", id, code, e)
		}
	}
	wait1()
	wait2()

	// One pending request, answer "n" (and an empty answer): shown, not approved.
	wait := startUse(t, s, "prod", "k")
	id := pendingID(t, s)[0]
	for _, ans := range []string{"n", ""} {
		ft.lines = []string{ans}
		code, out, stderr = s.operator(t, "", "requests", "approve", "--latest")
		if code != 1 || out != "" || !strings.Contains(stderr, "not confirmed") ||
			!strings.Contains(stderr, "agent:        bot") || !strings.Contains(stderr, "prod/k") || !strings.Contains(stderr, "waiting:") ||
			// RGT-543: echo sends nothing, so the prompt names the action it runs and shows no destination.
			!strings.Contains(stderr, "runs:         echo") || strings.Contains(stderr, "destination:") || !strings.Contains(stderr, id) {
			t.Fatalf("answer %q: exit %d out %q err %q", ans, code, out, stderr)
		}
	}
	if _, lst, _ := s.operator(t, "", "requests", "list"); !strings.Contains(lst, id) {
		t.Fatal("the request was changed by a refused confirmation")
	}
	// "y": approved, and it is the id that was shown.
	ft.lines = []string{"y"}
	code, out, stderr = s.operator(t, "", "requests", "approve", "--latest")
	if code != 0 || out != "Request "+id+" approved.\n" || !strings.Contains(stderr, "Approve this request? [y/N]") {
		t.Fatalf("approve --latest: exit %d out %q err %q", code, out, stderr)
	}
	if ucode, uout, uerr := wait(); ucode != 0 {
		t.Fatalf("use after --latest approval: %d %q %q", ucode, uout, uerr)
	}

	// The swap: the request that was shown goes away (its client gave up, here:
	// the operator denies it) and another arrives before the answer. The answer
	// "y" applies to the request that was shown, never to the newcomer.
	waitA := startUse(t, s, "prod", "k")
	idA := pendingID(t, s)[0]
	var waitB func() (int, string, string)
	ft.lines = []string{"y"}
	ft.onLine = func() {
		if c, _, e := s.operator(t, "", "requests", "deny", idA, "--reason", "gone"); c != 0 {
			t.Errorf("deny A: %d %s", c, e)
		}
		waitA()
		waitB = startUse(t, s, "prod", "k")
		for {
			if f := pendingID(t, s); f[0] != idA {
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
	code, _, stderr = s.operator(t, "", "requests", "approve", "--latest")
	ft.onLine = nil
	if code != 1 || !strings.Contains(stderr, idA) {
		t.Fatalf("swap: exit %d err %q", code, stderr)
	}
	idB := pendingID(t, s)[0]
	if idB == idA {
		t.Fatal("B is not pending")
	}
	// B is still waiting: --latest approved nothing. Deny it by the same route, with a "y".
	ft.lines = []string{"yes"}
	code, out, _ = s.operator(t, "", "requests", "deny", "--latest", "--reason", "not now")
	if code != 0 || !strings.Contains(out, "denied.") {
		t.Fatalf("deny --latest: exit %d out %q", code, out)
	}
	if ucode, _, uerr := waitB(); ucode == 0 || !strings.Contains(uerr, "not now") {
		t.Fatalf("use after deny: %d %q", ucode, uerr)
	}
}

// readLineVisible takes exactly one line from the input and leaves the rest.
func TestReadLineVisible(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	_, _ = w.WriteString("yes\r\n123456\n")
	w.Close()
	var out strings.Builder
	got, err := readLineVisible(context.Background(), r, &out, "Approve? ")
	if err != nil || got != "yes" || out.String() != "Approve? " {
		t.Fatalf("got %q, %v, prompt %q", got, err, out.String())
	}
	rest, _ := io.ReadAll(r)
	if string(rest) != "123456\n" {
		t.Fatalf("the next prompt would read %q", rest)
	}
}

// Ctrl-C (a cancelled context) ends a call that is waiting for the server at
// once, with exit code 130 and a message that says the request may be pending.
func TestCancelStopsAWaitingCall(t *testing.T) {
	isolateEnv(t)
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		case <-time.After(10 * time.Second):
		}
	}))
	defer srv.Close()
	defer close(release)
	for _, args := range [][]string{
		{"use", "k", "--action", "echo", "--purpose", "p"},
		{"list"},
		{"requests", "list"},
	} {
		ctx, cancel := context.WithCancel(context.Background())
		go func() { time.Sleep(200 * time.Millisecond); cancel() }()
		var out, errb bytes.Buffer
		start := time.Now()
		code := runContext(ctx, append([]string{"--host", srv.URL, "--token", "t"}, args...), strings.NewReader(""), &out, &errb)
		if el := time.Since(start); code != 130 || el > 3*time.Second ||
			!strings.Contains(errb.String(), "cancelled; the request may already have been decided") {
			t.Errorf("%v: exit %d after %v, stderr %q", args, code, el, errb.String())
		}
	}
}
