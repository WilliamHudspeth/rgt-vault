package mcp

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// pendingBackend parks every request until its client goes away (like an
// approval nobody decides) and counts started / aborted requests.
type pendingBackend struct {
	ts               *httptest.Server
	started, aborted atomic.Int32
}

func newPendingBackend(t *testing.T) *pendingBackend {
	t.Helper()
	pb := &pendingBackend{}
	pb.ts = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body) // lets the server notice a closed connection
		pb.started.Add(1)
		select {
		case <-r.Context().Done():
			pb.aborted.Add(1)
		case <-time.After(30 * time.Second):
		}
	}))
	t.Cleanup(pb.ts.Close)
	return pb
}

type pipeClient struct {
	in    *io.PipeWriter
	lines chan string
	done  chan error
}

func startServe(t *testing.T, s *Server) *pipeClient {
	t.Helper()
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	c := &pipeClient{in: inW, lines: make(chan string, 64), done: make(chan error, 1)}
	go func() {
		err := s.Serve(inR, outW)
		_ = outW.Close()
		c.done <- err
	}()
	go func() {
		sc := bufio.NewScanner(outR)
		for sc.Scan() {
			c.lines <- sc.Text()
		}
		close(c.lines)
	}()
	t.Cleanup(func() { _ = inW.Close() })
	return c
}

func (c *pipeClient) send(t *testing.T, format string, a ...any) {
	t.Helper()
	if _, err := fmt.Fprintf(c.in, format+"\n", a...); err != nil {
		t.Fatal(err)
	}
}

func (c *pipeClient) next(t *testing.T, within time.Duration) string {
	t.Helper()
	select {
	case l, ok := <-c.lines:
		if !ok {
			t.Fatal("output closed")
		}
		return l
	case <-time.After(within):
		t.Fatal("no response in time")
	}
	return ""
}

const slowCall = `{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":"execute_secret","arguments":{"namespace":"n","name":"k","action":"echo"}}}`

func pendingServer(pb *pendingBackend) *Server {
	s := NewServer(pb.ts.URL, "tok")
	s.SetLogger(log.New(io.Discard, "", 0))
	s.SetApprovalWait(60 * time.Second)
	return s
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for i := 0; i < 400; i++ {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

// MED-2: a call parked on an approval does not block the session.
func TestServe_PendingCallDoesNotBlockOthers(t *testing.T) {
	pb := newPendingBackend(t)
	c := startServe(t, pendingServer(pb))
	c.send(t, slowCall, 1)
	waitFor(t, "the call to reach the backend", func() bool { return pb.started.Load() == 1 })

	c.send(t, `{"jsonrpc":"2.0","id":2,"method":"ping"}`)
	if l := c.next(t, 2*time.Second); !strings.Contains(l, `"id":2`) {
		t.Fatalf("ping answer = %s", l)
	}
	c.send(t, `{"jsonrpc":"2.0","id":3,"method":"tools/list"}`)
	if l := c.next(t, 2*time.Second); !strings.Contains(l, `"id":3`) || !strings.Contains(l, "execute_secret") {
		t.Fatalf("tools/list answer = %s", l)
	}
}

// EOF cancels what is still waiting, after the short grace, and Serve returns.
func TestServe_EOFReturnsPromptlyAndCancelsTheCall(t *testing.T) {
	pb := newPendingBackend(t)
	c := startServe(t, pendingServer(pb))
	c.send(t, slowCall, 1)
	waitFor(t, "the call to reach the backend", func() bool { return pb.started.Load() == 1 })

	start := time.Now()
	_ = c.in.Close()
	select {
	case err := <-c.done:
		if err != nil {
			t.Fatalf("Serve = %v", err)
		}
	case <-time.After(shutdownGrace + 3*time.Second):
		t.Fatal("Serve did not return after EOF with a pending approval (the wait was 60s)")
	}
	if d := time.Since(start); d > shutdownGrace+2*time.Second {
		t.Errorf("EOF took %v", d)
	}
	waitFor(t, "the backend request to be aborted", func() bool { return pb.aborted.Load() == 1 })
}

// notifications/cancelled cancels the HTTP call and sends no response.
func TestServe_CancelledNotificationCancelsTheBackendCall(t *testing.T) {
	pb := newPendingBackend(t)
	c := startServe(t, pendingServer(pb))
	c.send(t, slowCall, 7)
	waitFor(t, "the call to reach the backend", func() bool { return pb.started.Load() == 1 })

	c.send(t, `{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":7,"reason":"user"}}`)
	waitFor(t, "the backend request to be aborted", func() bool { return pb.aborted.Load() == 1 })
	c.send(t, `{"jsonrpc":"2.0","id":8,"method":"ping"}`)
	if l := c.next(t, 2*time.Second); !strings.Contains(l, `"id":8`) {
		t.Fatalf("a cancelled call must send no response; next line = %s", l)
	}
	// Garbage in a cancel notification is ignored.
	c.send(t, `{"jsonrpc":"2.0","method":"notifications/cancelled","params":"x"}`)
	c.send(t, `{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":99}}`)
	c.send(t, `{"jsonrpc":"2.0","id":9,"method":"ping"}`)
	if l := c.next(t, 2*time.Second); !strings.Contains(l, `"id":9`) {
		t.Fatalf("ping after bad cancels = %s", l)
	}
}

// The number of calls in flight is bounded.
func TestServe_InFlightCallsAreBounded(t *testing.T) {
	pb := newPendingBackend(t)
	c := startServe(t, pendingServer(pb))
	for i := 1; i <= maxInFlightCalls; i++ {
		c.send(t, slowCall, i)
	}
	waitFor(t, "all calls to start", func() bool { return int(pb.started.Load()) == maxInFlightCalls })
	c.send(t, slowCall, 100)
	l := c.next(t, 2*time.Second)
	var resp struct {
		ID     int `json:"id"`
		Result struct {
			IsError bool `json:"isError"`
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
		} `json:"result"`
	}
	if err := json.Unmarshal([]byte(l), &resp); err != nil || resp.ID != 100 || !resp.Result.IsError || !strings.Contains(resp.Result.Content[0].Text, "too many tool calls") {
		t.Fatalf("overflow answer = %s (%v)", l, err)
	}
	if int(pb.started.Load()) != maxInFlightCalls {
		t.Errorf("the refused call reached the backend")
	}
	// A duplicate id in flight is refused too.
	c.send(t, slowCall, 1)
	if l := c.next(t, 2*time.Second); !strings.Contains(l, "already in flight") {
		t.Fatalf("duplicate id answer = %s", l)
	}
}

// A scripted client may pipe its requests and close stdin at once: quick
// calls still get their answers.
func TestServe_QuickCallAnsweredAfterEOF(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"namespace":"n","secrets":[]}`)
	}))
	defer ts.Close()
	s := NewServer(ts.URL, "tok")
	var out strings.Builder
	in := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"list_secrets","arguments":{"namespace":"n"}}}` + "\n"
	if err := s.Serve(strings.NewReader(in), &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), `"id":1`) || !strings.Contains(out.String(), `"isError":false`) {
		t.Fatalf("out = %q", out.String())
	}
}

const quickCall = `{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":"list_secrets","arguments":{"namespace":"n"}}}`

func quickServer(t *testing.T) *Server {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"namespace":"n","secrets":[]}`)
	}))
	t.Cleanup(ts.Close)
	s := NewServer(ts.URL, "tok")
	s.SetLogger(log.New(io.Discard, "", 0))
	return s
}

// A finished call releases its slot and its id: more than maxInFlightCalls
// sequential calls work and an id can be reused once its call is done.
func TestServe_SlotsAndIDsAreReleased(t *testing.T) {
	c := startServe(t, quickServer(t))
	for i := 0; i < 3*maxInFlightCalls; i++ {
		id := i%2 + 1 // ids 1 and 2 are reused over and over
		c.send(t, quickCall, id)
		l := c.next(t, 3*time.Second)
		if !strings.Contains(l, fmt.Sprintf(`"id":%d,`, id)) || !strings.Contains(l, `"isError":false`) {
			t.Fatalf("call %d: %s", i, l)
		}
	}
}

// Many callers write responses at once: every line arrives whole.
func TestSession_WritesAreSerialised(t *testing.T) {
	var buf lockFreeBuf
	ss := &session{s: NewServer("http://x", "t"), out: &buf, failed: make(chan struct{})}
	const writers, each = 32, 50
	done := make(chan struct{})
	for w := 0; w < writers; w++ {
		go func(w int) {
			for i := 0; i < each; i++ {
				ss.write(callResult(json.RawMessage(fmt.Sprint(w*1000+i)), strings.Repeat("x", 200), false))
			}
			done <- struct{}{}
		}(w)
	}
	for w := 0; w < writers; w++ {
		<-done
	}
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != writers*each {
		t.Fatalf("%d lines, want %d", len(lines), writers*each)
	}
	for _, l := range lines {
		var v map[string]any
		if json.Unmarshal([]byte(l), &v) != nil {
			t.Fatalf("interleaved line: %q", l)
		}
	}
}

// lockFreeBuf is a strings.Builder: it is NOT safe for concurrent use, so
// the test passes only when session.write really serialises.
type lockFreeBuf struct{ strings.Builder }

type brokenWriter struct{}

func (brokenWriter) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

// A broken stdout with stdin still open must end Serve at once.
func TestServe_BrokenOutputReturnsWithoutInput(t *testing.T) {
	pb := newPendingBackend(t)
	inR, inW := io.Pipe()
	t.Cleanup(func() { _ = inW.Close() })
	done := make(chan error, 1)
	go func() { done <- pendingServer(pb).Serve(inR, brokenWriter{}) }()
	fmt.Fprintln(inW, `{"jsonrpc":"2.0","id":1,"method":"ping"}`) // the answer cannot be written
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("Serve returned nil after a write error")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Serve hangs on a broken stdout while stdin is open")
	}
}

type panicTransport struct{}

func (panicTransport) RoundTrip(*http.Request) (*http.Response, error) { panic("boom") }

// A panic in a tool call gives an internal error, keeps the process and frees the slot.
func TestServe_PanicInACallIsContained(t *testing.T) {
	s := quickServer(t)
	s.SetTransport(panicTransport{})
	c := startServe(t, s)
	for i := 1; i <= 2*maxInFlightCalls; i++ { // would exhaust the slots if they leaked
		c.send(t, quickCall, i)
		l := c.next(t, 3*time.Second)
		if !strings.Contains(l, `"code":-32603`) || strings.Contains(l, "boom") {
			t.Fatalf("call %d: %s", i, l)
		}
	}
	c.send(t, `{"jsonrpc":"2.0","id":99,"method":"ping"}`)
	if l := c.next(t, 2*time.Second); !strings.Contains(l, `"id":99`) {
		t.Fatalf("ping = %s", l)
	}
}
