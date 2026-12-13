package main

import (
	"strings"
	"testing"
)

// RGT-543: the list and the --latest prompt show the action a secret is used
// with and the validated host:port, as the server computed them, and nothing
// else of the URL. Server text is neutralised for the terminal.
func TestRequestsListShowsActionAndDestination(t *testing.T) {
	var out strings.Builder
	c := &cli{stdout: &out}
	err := c.runRequestsListTo([]pendingRequest{
		{ID: "r1", Agent: "bot", Namespace: "prod", SecretName: "k", Action: "read", Purpose: "p", UseAction: "http_get_with_auth", Destination: "api.example.com:443"},
		{ID: "r2", Agent: "bot", Namespace: "prod", SecretName: "k", Action: "read", Purpose: "p", UseAction: "echo"},
		{ID: "r3", Agent: "bot", Namespace: "prod", SecretName: "k", Action: "read", Purpose: "p"},
		{ID: "r4", Agent: "bot", Namespace: "prod", SecretName: "k", Action: "read", Purpose: "p", UseAction: "http_get_with_auth", Destination: "evil\x1b[2J.example:1", Decoy: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimRight(out.String(), "\n"), "\n")
	if len(lines) != 4 {
		t.Fatalf("list output:\n%s", out.String())
	}
	if !strings.HasSuffix(lines[0], "\thttp_get_with_auth -> api.example.com:443") {
		t.Errorf("line 1: %q", lines[0])
	}
	if strings.Contains(lines[1], "->") || strings.Count(lines[1], "\t") != 6 {
		t.Errorf("line 2 (an action that sends nothing keeps the old shape): %q", lines[1])
	}
	if strings.Contains(lines[2], "->") || strings.Count(lines[2], "\t") != 6 {
		t.Errorf("line 3 (plain lease, the old shape): %q", lines[2])
	}
	// The terminal never sees the escape; the decoy marker stays last.
	if strings.Contains(lines[3], "\x1b") || !strings.HasSuffix(lines[3], "\tDECOY") {
		t.Errorf("line 4: %q", lines[3])
	}
}

func TestRequestsLatestPromptShowsDestination(t *testing.T) {
	isolateEnv(t)
	cases := []struct {
		name, entry string
		want, not   []string
	}{
		{"http action",
			`"use_action":"http_get_with_auth","destination":"api.example.com:8443"`,
			[]string{"  action:       read\n", "  runs:         http_get_with_auth\n", "  destination:  api.example.com:8443 (host and port only"}, nil},
		{"refused url",
			`"use_action":"http_get_with_auth","destination":"<invalid>"`,
			[]string{"  runs:         http_get_with_auth\n", "  destination:  <invalid> (the URL cannot be used: the action will be refused)"}, nil},
		{"unknown destination", `"use_action":"newaction","destination":"<unknown>"`,
			[]string{"  runs:         newaction\n", "  destination:  <unknown> (this action does not report where it sends the secret"}, nil},
		{"non-http action", `"use_action":"echo"`, []string{"  runs:         echo\n"}, []string{"destination:"}},
		{"plain lease", ``, []string{"  action:       read\n"}, []string{"destination:", "runs:"}},
		{"hostile text", `"use_action":"a\u001b[2Jb","destination":"x\u001b]0;pwn\u0007.example:1"`, nil, []string{"\x1b", "\x07"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			body := `{"requests":[{"request_id":"r1","agent":"bot","namespace":"prod","secret_name":"k","purpose":"p","action":"read","require_2fa":false,"created_at":1700000000`
			if tc.entry != "" {
				body += "," + tc.entry
			}
			body += `}]}`
			srv, _ := recordingServer(t, 200, body)
			ft := &fakeTerminal{isTerm: true, lines: []string{"n"}}
			ft.install(t)
			code, _, stderr := runCLI(t, "", "--host", srv.URL, "--token", cliToken, "requests", "approve", "--latest")
			if code != 1 || !strings.Contains(stderr, "not confirmed") {
				t.Fatalf("exit %d err %q", code, stderr)
			}
			for _, w := range tc.want {
				if !strings.Contains(stderr, w) {
					t.Errorf("prompt lacks %q:\n%s", w, stderr)
				}
			}
			for _, n := range tc.not {
				if strings.Contains(stderr, n) {
					t.Errorf("prompt has %q:\n%s", n, stderr)
				}
			}
		})
	}
}
