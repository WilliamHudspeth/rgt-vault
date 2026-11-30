// Command demotool holds the two small helpers of the rgt-vault demo kit that
// no shell can do portably:
//
//	demotool totp --secret-file F [--at UNIXTIME]   print the current 6-digit TOTP code
//	demotool freeport                               print a free loopback TCP port
//	demotool resolves NAME                          exit 0 if NAME resolves to a loopback address
//	demotool body                                   read `rgt-vault use` JSON on stdin, print status and body only
//
// The TOTP code is RFC 6238 (HMAC-SHA1, 30 s, 6 digits), the parameters
// `rgt-vault enroll-2fa` uses. It exists so the non-interactive run needs no
// oathtool; a person running the demo uses an authenticator app instead.
package main

import (
	"crypto/hmac"
	"crypto/sha1" //nolint:gosec // RFC 6238 default; this is a test helper
	"encoding/base32"
	"encoding/binary"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"time"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: demotool totp --secret-file F [--at UNIXTIME] | freeport")
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "totp":
		err = totp(os.Args[2:])
	case "freeport":
		err = freeport()
	case "resolves":
		err = resolves(os.Args[2:])
	case "body":
		err = body(os.Stdin, os.Stdout)
	default:
		err = fmt.Errorf("unknown command %q", os.Args[1])
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "demotool:", err)
		os.Exit(1)
	}
}

func freeport() error {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	defer ln.Close()
	fmt.Println(ln.Addr().(*net.TCPAddr).Port)
	return nil
}

func totp(args []string) error {
	fs := flag.NewFlagSet("totp", flag.ContinueOnError)
	file := fs.String("secret-file", "", "file with the base32 secret written by enroll-2fa")
	at := fs.Int64("at", 0, "unix time (default: now)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *file == "" {
		return fmt.Errorf("--secret-file is required")
	}
	raw, err := os.ReadFile(*file)
	if err != nil {
		return err
	}
	clean := strings.ToUpper(strings.NewReplacer(" ", "", "\n", "", "\r", "", "=", "").Replace(string(raw)))
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(clean)
	if err != nil {
		return fmt.Errorf("secret is not base32: %w", err)
	}
	now := *at
	if now == 0 {
		now = time.Now().Unix()
	}
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(now/30))
	mac := hmac.New(sha1.New, key)
	mac.Write(msg[:])
	sum := mac.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	code := (binary.BigEndian.Uint32(sum[off:off+4]) & 0x7fffffff) % 1_000_000
	fmt.Printf("%06d\n", code)
	return nil
}

// resolves exits 0 only when NAME resolves, with this program's resolver (the
// one the server uses), to loopback addresses only.
func resolves(args []string) error {
	if len(args) != 1 {
		return fmt.Errorf("usage: demotool resolves NAME")
	}
	addrs, err := net.LookupHost(args[0])
	if err != nil || len(addrs) == 0 {
		return fmt.Errorf("%s does not resolve", args[0])
	}
	for _, a := range addrs {
		if ip := net.ParseIP(a); ip == nil || !ip.IsLoopback() {
			return fmt.Errorf("%s resolves to %s, which is not loopback", args[0], a)
		}
	}
	return nil
}

// body turns the JSON `rgt-vault use` prints for an HTTP action into
// "HTTP <status>  <body_text>" so one line fits on a projector (the
// headers are omitted). Anything else is copied unchanged.
func body(in io.Reader, out io.Writer) error {
	raw, err := io.ReadAll(io.LimitReader(in, 16<<20))
	if err != nil {
		return err
	}
	var r struct {
		Status   *int    `json:"status"`
		BodyText *string `json:"body_text"`
	}
	if json.Unmarshal(raw, &r) != nil || r.Status == nil || r.BodyText == nil {
		_, err = out.Write(raw)
		return err
	}
	_, err = fmt.Fprintf(out, "HTTP %d  %s\n", *r.Status, strings.TrimSpace(*r.BodyText))
	return err
}
