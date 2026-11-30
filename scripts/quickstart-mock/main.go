// Command quickstart-mock is the throwaway HTTPS upstream used by
// scripts/quickstart-check.sh. It stands in for "your API" in the quickstart:
// it listens on 127.0.0.1 with a self-signed certificate, answers GET /zen
// with 200 when the request carries "Authorization: Bearer <EXPECT_TOKEN>"
// and 401 otherwise, and never echoes the token back.
//
// It is stdlib-only and lives outside the go/ module on purpose; run it with
//
//	go run scripts/quickstart-mock/main.go -cert-out CERT.pem -addr-out ADDR.txt
//
// It writes the certificate (PEM, to trust via SSL_CERT_FILE) and the
// "127.0.0.1:PORT" it listens on, then serves until it is killed.
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"time"
)

func main() {
	certOut := flag.String("cert-out", "", "write the self-signed certificate (PEM) here")
	addrOut := flag.String("addr-out", "", "write the listen address (127.0.0.1:PORT) here")
	expect := flag.String("expect-token", os.Getenv("QS_EXPECT_TOKEN"), "bearer token the mock accepts (env QS_EXPECT_TOKEN)")
	flag.Parse()
	if *certOut == "" || *addrOut == "" || *expect == "" {
		log.Fatal("need -cert-out, -addr-out and -expect-token (or QS_EXPECT_TOKEN)")
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		log.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "quickstart-mock"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:              []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		log.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := os.WriteFile(*certOut, certPEM, 0o600); err != nil {
		log.Fatal(err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		log.Fatal(err)
	}
	if err := os.WriteFile(*addrOut, []byte(ln.Addr().String()), 0o600); err != nil {
		log.Fatal(err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/zen", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Header.Get("Authorization") != "Bearer "+*expect {
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": "bad or missing bearer token"})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "zen": "Keep it logically awesome."})
	})
	srv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		TLSConfig: &tls.Config{
			MinVersion:   tls.VersionTLS12,
			Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		},
	}
	fmt.Fprintln(os.Stderr, "quickstart-mock listening on", ln.Addr())
	log.Fatal(srv.ServeTLS(ln, "", ""))
}
