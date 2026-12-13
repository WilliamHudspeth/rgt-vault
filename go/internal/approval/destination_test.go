package approval

import (
	"context"
	"strings"
	"testing"
	"time"
)

// RGT-543: the request carries the action and the validated destination, and
// only a plain action name and a plain host:port can reach an operator.
func TestRequestCarriesUseActionAndDestination(t *testing.T) {
	r := NewRequest("a", "ns", "k", "p", WithUseAction("http_get_with_auth"), WithDestination("api.example.com:443"))
	if r.Action != "read" || r.UseAction != "http_get_with_auth" || r.Destination != "api.example.com:443" {
		t.Fatalf("request = %+v", r)
	}
	if r := NewRequest("a", "ns", "k", "p"); r.UseAction != "" || r.Destination != "" {
		t.Fatalf("a plain request has no action or destination: %+v", r)
	}
	if got := NewRequest("a", "ns", "k", "p", WithDestination(DestinationUnknown)).Destination; got != DestinationUnknown {
		t.Errorf("the unknown marker became %q", got)
	}
	for _, ok := range []string{"api.example.com:443", "[2606:4700:4700::1111]:8443", "10.0.0.1:80", "xn--bcher-kva.example:443"} {
		if got := NewRequest("a", "ns", "k", "p", WithDestination(ok)).Destination; got != ok {
			t.Errorf("%q became %q", ok, got)
		}
	}
	bad := []string{
		"evil.example/path?token=x:443", "a b:443", "host\x1b[2J:443", "host\r\nforged:443", "user@host:443",
		"host‮:443", "h\x00:1", "https://host:443", "host:443#frag", strings.Repeat("a", 300) + ":443",
	}
	for _, s := range bad {
		if got := NewRequest("a", "ns", "k", "p", WithDestination(s)).Destination; got != DestinationInvalid {
			t.Errorf("destination %q = %q, want %q", s, got, DestinationInvalid)
		}
	}
	for _, s := range []string{"a b", "act\x1b[2J", "act\nforged", "x/y", strings.Repeat("a", 65), "é"} {
		if got := NewRequest("a", "ns", "k", "p", WithUseAction(s)).UseAction; got != DestinationInvalid {
			t.Errorf("use action %q = %q, want %q", s, got, DestinationInvalid)
		}
	}
}

// A Request built without the options (a library caller, a test) is cleaned
// when it is parked: the broker is the choke point.
func TestSubmitCleansUseActionAndDestination(t *testing.T) {
	b := NewBroker(WithTimeout(5 * time.Second))
	req := Request{Agent: "a", Namespace: "ns", SecretName: "k", Purpose: "p", Action: "read",
		UseAction: "x\x1b[2J", Destination: "h\r\nforged:1"}
	tk, err := b.Submit(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = b.Deny(tk.ID(), "done", "op"); tk.Wait(context.Background()) }()
	got := b.List()[0]
	if got.UseAction != DestinationInvalid || got.Destination != DestinationInvalid {
		t.Fatalf("listed request = %+v", got)
	}
}
