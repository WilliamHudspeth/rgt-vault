package main

import (
	"strings"
	"testing"
)

func TestInitHelpScopesMatchMinted(t *testing.T) {
	cmd := newInitCmd(nil, nil)
	long := cmd.Long
	// operatorScopes are the scopes init actually mints.
	want := "scopes agent, operator, audit"
	if !strings.Contains(long, want) {
		t.Fatalf("init help text missing %q\n%s", want, long)
	}
	if strings.Contains(long, "scopes agent, lease, audit, operator") {
		t.Fatalf("init help text still claims lease scope")
	}
}
