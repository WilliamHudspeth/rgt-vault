package servecmd

import (
	"bufio"
	"encoding/json"
	"io"
	"log"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/WilliamHudspeth/rgt-vault/go/internal/auth"
)

// Throw-away values planted in requests. None of them may reach any log sink.
const (
	plantBearer = "tok_PLANTED_BEARER_0001"
	plantQuery  = "tok_PLANTED_QUERY_0002"
	plantBody   = "tok_PLANTED_BODY_0003"
	plantTOTP   = "135790"
	plantMaster = "mk_PLANTED_MASTER_KEY_0004"
)

func do(t *testing.T, method, url, token string, body string) int {
	t.Helper()
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, url, rd)
	if err != nil {
		t.Fatal(err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	return resp.StatusCode
}

// hostileTraffic sends requests carrying credentials in every place a request
// can carry one, plus a log-forging path.
func hostileTraffic(t *testing.T, r *tlsRun) {
	t.Helper()
	base := "http://" + r.addr
	// The path IS logged (method, path, status), so credentials a client puts in
	// it reach the Redactor for real: key=value pairs, a Bearer scheme and a
	// bare vault-format token (generated, not a literal).
	do(t, "GET", base+"/v1/probe/secret="+plantQuery+"/totp_code="+plantTOTP+"/master_key="+plantMaster, r.token, "")
	do(t, "GET", base+"/v1/probe/Bearer%20"+plantBearer, r.token, "")
	do(t, "GET", base+"/v1/probe/sid="+plantGenerated(t), r.token, "") // a bare token after "=" (a bare path segment is deliberately not scrubbed: paths stay readable)
	do(t, "GET", base+"/v1/secrets?namespace=x&secret="+plantQuery+"&totp_code="+plantTOTP+"&master_key="+plantMaster, plantBearer, "")
	do(t, "GET", base+"/healthz?token="+plantQuery, plantBearer, "")
	do(t, "POST", base+"/v1/secrets", r.token, `{"namespace":"x","name":"n","value":"`+plantBody+`","totp_code":"`+plantTOTP+`","master_key":"`+plantMaster+`"}`)
	do(t, "POST", base+"/v1/capabilities/execute", r.token, `{"capability":"nope\n2099-01-01 FORGED level=ERROR msg=pwned `+plantBody+`","agent":"a"}`)
	// A newline and an ANSI escape in the path: must not forge a line.
	do(t, "GET", base+"/v1/x%0Atime=2099-01-01T00:00:00Z%20level=ERROR%20msg=FORGED%1b%5b31m", r.token, "")
}

var (
	genOnce  sync.Once
	genToken string
)

// plantGenerated returns a vault-format bearer token minted for this run.
func plantGenerated(t *testing.T) string {
	t.Helper()
	genOnce.Do(func() {
		tok, err := auth.GenerateToken()
		if err != nil {
			t.Fatal(err)
		}
		genToken = tok
	})
	return genToken
}

func assertNoPlanted(t *testing.T, where, text string) {
	t.Helper()
	for _, p := range []string{plantBearer, plantQuery, plantBody, plantTOTP, plantMaster, plantGenerated(t)} {
		if strings.Contains(text, p) {
			t.Errorf("%s leaks %q:\n%s", where, p, text)
		}
	}
}

// A hardened log file: 0600, JSON lines, no credential in the file or on
// stderr, and a forging attempt stays inside one encoded record.
func TestLogFileHoldsNoCredentialsAndCannotBeForged(t *testing.T) {
	logPath := filepath.Join(secureDir(t), "logs", "rgt-vault.log")
	r := startTLS(t, "--port", "0", "--log-file", logPath)
	hostileTraffic(t, r)
	r.stop()

	raw, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	assertNoPlanted(t, "log file", string(raw))
	assertNoPlanted(t, "stderr", r.logs.String())
	assertNoPlanted(t, "stdout banner", r.out.String())

	if runtime.GOOS != "windows" {
		fi, err := os.Stat(logPath)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Errorf("log file mode %04o, want 0600", fi.Mode().Perm())
		}
	}

	sawRequest, sawStartup := false, false
	sc := bufio.NewScanner(strings.NewReader(string(raw)))
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		line := sc.Text()
		var rec map[string]any
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("log line is not one JSON object: %q (%v)", line, err)
		}
		for _, k := range []string{"time", "level", "msg"} {
			if _, ok := rec[k]; !ok {
				t.Errorf("record without %q: %s", k, line)
			}
		}
		if strings.ContainsAny(line, "\x1b\r") {
			t.Errorf("raw control character in %q", line)
		}
		if rec["msg"] == "http_request" {
			sawRequest = true
		}
		if m, _ := rec["msg"].(string); strings.HasPrefix(m, "Starting HTTP server") {
			sawStartup = true
		}
		// A forged line would be a record of its own with msg=FORGED / pwned.
		if m, _ := rec["msg"].(string); m == "FORGED" || strings.HasPrefix(m, "pwned") || rec["time"] == "2099-01-01T00:00:00Z" {
			t.Errorf("forged record: %s", line)
		}
	}
	if !sawRequest || !sawStartup {
		t.Errorf("file lacks request (%v) or startup (%v) records:\n%s", sawRequest, sawStartup, raw)
	}
	// The same startup line is on stderr, readable.
	if !strings.Contains(r.logs.String(), "Starting HTTP server on") {
		t.Errorf("stderr lost its startup line:\n%s", r.logs)
	}
}

// Without --log-file nothing is written anywhere but the log output, and the
// planted values are scrubbed there too.
func TestStderrLogHoldsNoCredentials(t *testing.T) {
	r := startTLS(t, "--port", "0")
	hostileTraffic(t, r)
	r.stop()
	assertNoPlanted(t, "stderr", r.logs.String())
	// Every line is one record: the forging attempt (newline + "time=... level=ERROR
	// msg=FORGED" in a path) stays inside the quoted, encoded http_path.
	for _, line := range strings.Split(strings.TrimSpace(r.logs.String()), "\n") {
		if !strings.HasPrefix(line, "time=") {
			t.Errorf("stderr line is not one record: %q", line)
		}
	}
}

// --log-level filters both sinks; a bad level is a usage error.
func TestLogLevel(t *testing.T) {
	logPath := filepath.Join(secureDir(t), "l.log")
	r := startTLS(t, "--port", "0", "--log-file", logPath, "--log-level", "warn")
	do(t, "GET", "http://"+r.addr+"/healthz", "", "")
	r.stop()
	raw, _ := os.ReadFile(logPath)
	for _, sink := range []string{string(raw), r.logs.String()} {
		if strings.Contains(sink, "level=INFO") || strings.Contains(sink, `"level":"INFO"`) {
			t.Errorf("--log-level warn still logs INFO:\n%s", sink)
		}
	}
	if !strings.Contains(r.logs.String(), "level=WARN") {
		t.Errorf("warnings missing at --log-level warn:\n%s", r.logs)
	}
	if err := failTLS(t, "--port", "0", "--log-level", "loud"); !strings.Contains(err.Error(), "log-level") {
		t.Errorf("bad level: %v", err)
	}
}

// A log path that is a symlink is refused (no symlink following), and nothing
// is written through it.
func TestLogFileSymlinkRefused(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks need privileges on Windows")
	}
	dir := secureDir(t)
	victim := filepath.Join(dir, "victim")
	if err := os.WriteFile(victim, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "rgt.log")
	if err := os.Symlink(victim, link); err != nil {
		t.Fatal(err)
	}
	err := failTLS(t, "--port", "0", "--log-file", link)
	if err == nil || !strings.Contains(err.Error(), "log") {
		t.Errorf("symlinked log file accepted: %v", err)
	}
	if b, _ := os.ReadFile(victim); string(b) != "keep" {
		t.Errorf("a symlink was followed: %q", b)
	}
}

// Run puts the previous default logger back, so one process (or test) is not
// left logging into a closed file.
func TestRunRestoresDefaultLogger(t *testing.T) {
	before := slog.Default()
	logPath := filepath.Join(secureDir(t), "r.log")
	r := startTLS(t, "--port", "0", "--log-file", logPath)
	if slog.Default() == before {
		t.Error("the hardened logger was not installed as the default while serving")
	}
	r.stop()
	if slog.Default() != before {
		t.Error("the previous default logger was not restored")
	}
}

// The log package's own output and flags come back too (slog.SetDefault
// redirects them and does not undo it): a leaked redirect would send every later
// log.Printf of the process into a closed file.
func TestRunRestoresLogPackageOutput(t *testing.T) {
	prevOut, prevFlags := log.Writer(), log.Flags()
	r := startTLS(t, "--port", "0", "--log-file", filepath.Join(secureDir(t), "o.log"))
	if log.Writer() == prevOut {
		t.Error("log package not redirected while serving: stray log.Printf would bypass the Redactor")
	}
	r.stop()
	if log.Writer() != prevOut || log.Flags() != prevFlags {
		t.Errorf("log package output/flags not restored: %v %v", log.Writer(), log.Flags())
	}
}

// Many requests while the file is reopened repeatedly: no race, no lost file.
func TestLogFileConcurrentRequestsAndReopen(t *testing.T) {
	logPath := filepath.Join(secureDir(t), "c.log")
	r := startTLS(t, "--port", "0", "--log-file", logPath)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 25; j++ {
				resp, err := http.Get("http://" + r.addr + "/healthz")
				if err == nil {
					resp.Body.Close()
				}
			}
		}()
	}
	reopenLogFile(t, logPath) // SIGHUP where available
	wg.Wait()
	r.stop()
	raw, err := os.ReadFile(logPath)
	if err != nil || !strings.Contains(string(raw), "http_request") {
		t.Fatalf("log file empty after concurrent traffic: %v\n%s", err, raw)
	}
}

// secureDir is a fresh directory with mode 0700: the log directory check
// refuses group-writable directories (t.TempDir() is 0775 under a umask of 002).
func secureDir(t *testing.T) string {
	t.Helper()
	d := t.TempDir()
	if err := os.Chmod(d, 0o700); err != nil {
		t.Fatal(err)
	}
	return d
}
