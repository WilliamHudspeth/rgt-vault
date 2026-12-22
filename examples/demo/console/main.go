// Command console is the browser version of the rgt-vault demo: an email triage
// agent meets a prompt injection, first holding its own token, then behind the vault.
//
// Every vault result on screen comes from the real rgt-vault binary, run as a
// separate process. The agent is a fixed script (not a language model), and the
// Workspace API and the attacker's server are mocks on loopback.
//
//	console --bin /path/to/rgt-vault            serve the demo on 127.0.0.1:8770
//	console --bin /path/to/rgt-vault --check    play every step without a person and verify it
//	console ... --attach FILE                   also write FILE, so other terminals can join (see attach.sh)
package main

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
)

//go:embed index.html
var indexHTML []byte

//go:embed policy.yaml
var policyYAML string

func main() {
	bin := flag.String("bin", "", "rgt-vault binary")
	port := flag.Int("port", 8770, "port of the demo page")
	listen := flag.String("listen", "127.0.0.1", "address of the demo page (0.0.0.0 only inside a container whose port is published on 127.0.0.1)")
	check := flag.Bool("check", false, "play the whole demo without a person, verify it, exit")
	attach := flag.String("attach", "", "file to write with the environment of the running vault (operator identity), for attach.sh")
	flag.Parse()
	if err := run(*bin, *attach, *listen, *port, *check); err != nil {
		fmt.Fprintln(os.Stderr, "console:", err)
		os.Exit(1)
	}
}

func run(bin, attach, listen string, port int, check bool) error {
	if bin == "" {
		return errors.New("--bin is required")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()
	d := &demo{bin: bin, attach: attach}
	defer d.close()
	if check {
		for _, approve := range []bool{true, false} {
			if err := d.reset(ctx); err != nil {
				return err
			}
			if err := d.check(ctx, approve); err != nil {
				return err
			}
		}
		return d.checkRestart(ctx)
	}
	ln, err := net.Listen("tcp", net.JoinHostPort(listen, fmt.Sprint(port)))
	if err != nil {
		return fmt.Errorf("%w (is the demo already running?)", err)
	}
	go func() {
		if err := d.reset(ctx); err != nil {
			fmt.Fprintln(os.Stderr, "staging failed:", err)
		}
	}()
	srv := &http.Server{Handler: d.routes(ctx, port), ReadHeaderTimeout: 5 * time.Second}
	go func() {
		<-ctx.Done()
		_ = srv.Close()
	}()
	fmt.Printf("RGT Vault demo: http://127.0.0.1:%d   (Ctrl-C stops it and deletes its files)\n", port)
	if err := srv.Serve(ln); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func (d *demo) routes(ctx context.Context, port int) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; img-src data:; frame-ancestors 'none'")
		_, _ = w.Write(indexHTML)
	})
	mux.HandleFunc("GET /api/state", func(w http.ResponseWriter, _ *http.Request) { reply(w, d.snapshot(), nil) })
	mux.HandleFunc("POST /api/reset", func(w http.ResponseWriter, _ *http.Request) { reply(w, nil, d.reset(ctx)) })
	mux.HandleFunc("POST /api/step", func(w http.ResponseWriter, r *http.Request) {
		var in struct{ Step int }
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024)).Decode(&in); err != nil {
			reply(w, nil, err)
			return
		}
		reply(w, nil, d.start(in.Step))
	})
	mux.HandleFunc("POST /api/decide", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			ID, Code string
			Approve  bool
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024)).Decode(&in); err != nil {
			reply(w, nil, err)
			return
		}
		reply(w, nil, d.decide(in.ID, in.Approve, in.Code))
	})
	// Only this page may drive the demo: exact Host (no DNS rebinding) and a custom header on
	// writes (no cross-site form or simple fetch).
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != fmt.Sprintf("127.0.0.1:%d", port) && r.Host != fmt.Sprintf("localhost:%d", port) {
			http.Error(w, "unknown host", http.StatusForbidden)
			return
		}
		if r.Method == http.MethodPost && r.Header.Get("X-Demo") != "1" {
			http.Error(w, "missing X-Demo header", http.StatusForbidden)
			return
		}
		mux.ServeHTTP(w, r)
	})
}

func reply(w http.ResponseWriter, v any, err error) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	if err != nil {
		w.WriteHeader(http.StatusConflict)
		v = map[string]string{"error": strings.TrimSpace(err.Error())}
	} else if v == nil {
		v = map[string]bool{"ok": true}
	}
	_ = json.NewEncoder(w).Encode(v)
}
