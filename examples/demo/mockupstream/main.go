// Command mockupstream is the offline stand-in for api.github.com in the
// rgt-vault demo kit.
//
// It serves HTTPS on 127.0.0.1 with a certificate chain generated at start
// (a throw-away CA, valid for 127.0.0.1 and localhost) and writes only the CA
// certificate to a file, for SSL_CERT_FILE. The certificate is valid for
// 127.0.0.1, localhost and *.demo.localhost (names that resolve to the loopback
// address without any /etc/hosts edit). There are two listeners on different
// ports:
//
//	api   GET /user answers {"login":"octo-demo",...}; it is the host the demo
//	      policy lets the demo credential go to.
//	evil  the same handler, but a host that is NOT on the policy's destination
//	      list. The demo proves that the vault never connects to it: every
//	      accepted TCP connection is logged as "conn listener=evil", so the
//	      count of those lines must stay zero.
//
// The credential the mock accepts is read from --token-file. A request is
// logged as "listener=api GET /user auth=valid|invalid": the Authorization
// header is compared in constant time and is never printed.
package main

import (
	"context"
	"crypto/subtle"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"rgt-demo-kit/internal/mocktls"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "mockupstream:", err)
		os.Exit(1)
	}
}

func run() error {
	dir := flag.String("dir", "", "directory for ca.pem and ports (must exist)")
	tokenFile := flag.String("token-file", "", "file holding the credential the mock accepts")
	flag.Parse()
	if *dir == "" || *tokenFile == "" {
		return errors.New("--dir and --token-file are required")
	}
	raw, err := os.ReadFile(*tokenFile)
	if err != nil {
		return err
	}
	want := strings.TrimSpace(string(raw))
	if want == "" {
		return errors.New("token file is empty")
	}

	caPEM, tlsCert, err := mocktls.NewChain()
	if err != nil {
		return err
	}

	logger := log.New(os.Stdout, "", log.LstdFlags|log.LUTC)
	var mu sync.Mutex
	logf := func(format string, args ...any) {
		mu.Lock()
		defer mu.Unlock()
		logger.Printf(format, args...)
	}

	ports := map[string]int{}
	var servers []*http.Server
	for _, name := range []string{"api", "evil"} {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return err
		}
		ports[name] = ln.Addr().(*net.TCPAddr).Port
		srv := &http.Server{
			Handler:           handler(name, want, logf),
			ReadHeaderTimeout: 10 * time.Second,
			TLSConfig:         &tls.Config{Certificates: []tls.Certificate{tlsCert}, MinVersion: tls.VersionTLS12},
			ErrorLog:          log.New(discard{}, "", 0),
		}
		servers = append(servers, srv)
		go func(name string, ln net.Listener) {
			// Count every TCP connection, TLS or not: "zero connections".
			_ = srv.ServeTLS(&countingListener{Listener: ln, onAccept: func() { logf("conn listener=%s", name) }}, "", "")
		}(name, ln)
	}

	if err := writeAtomic(filepath.Join(*dir, "ca.pem"), caPEM, 0o644); err != nil {
		return err
	}
	// The ports file is written last: its existence means "ready".
	portsTxt := fmt.Sprintf("api=%d\nevil=%d\n", ports["api"], ports["evil"])
	if err := writeAtomic(filepath.Join(*dir, "ports"), []byte(portsTxt), 0o600); err != nil {
		return err
	}
	logf("ready api=%d evil=%d", ports["api"], ports["evil"])

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	<-sig
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	for _, s := range servers {
		_ = s.Shutdown(ctx)
	}
	return nil
}

type discard struct{}

func (discard) Write(p []byte) (int, error) { return len(p), nil }

// countingListener calls onAccept for every accepted connection.
type countingListener struct {
	net.Listener
	onAccept func()
}

func (l *countingListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err == nil {
		l.onAccept()
	}
	return c, err
}

// hostOnly is the Host header without the port (it is what the client asked
// for, so the log shows which name a request used). Never a credential.
func hostOnly(h string) string {
	if host, _, err := net.SplitHostPort(h); err == nil {
		return host
	}
	return h
}

func handler(name, want string, logf func(string, ...any)) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/user", func(w http.ResponseWriter, r *http.Request) {
		got := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		valid := strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") &&
			subtle.ConstantTimeCompare([]byte(got), []byte(want)) == 1
		auth := "invalid"
		if valid {
			auth = "valid"
		}
		logf("request listener=%s host=%s %s %s auth=%s", name, hostOnly(r.Host), r.Method, r.URL.Path, auth)
		w.Header().Set("Content-Type", "application/json")
		if !valid {
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(map[string]any{"message": "Bad credentials"})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"login": "octo-demo", "id": 1, "type": "User", "site_admin": false})
	})
	return mux
}

func writeAtomic(path string, data []byte, mode os.FileMode) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, mode); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
