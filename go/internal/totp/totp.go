// Package totp ports python/totp.py: RFC 6238 time-based one-time passwords
// (HMAC-SHA1/SHA256/SHA512, 30 s period, 6 digits by default) with a
// +/-1-step verification window, a replay-guarded verifier, base32 secret
// generation and otpauth:// provisioning URIs. Stdlib only.
//
// Differences from the Python code, all in the fail-closed direction
// (documented in the PR):
//   - codes must be ASCII digits (Python's str.isdigit also admits Unicode
//     digits, after which compare_digest raises TypeError);
//   - an empty decoded secret is rejected (Python happily HMACs with an empty
//     key); invalid digits/period/algorithm are errors instead of ValueError /
//     ZeroDivisionError / KeyError at call time;
//   - negative time-step counters (timestamps before 1970-01-01T00:00:30Z)
//     never match (Python raises struct.error).
package totp

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // RFC 6238 default algorithm; HMAC-SHA1 is not weakened by SHA-1 collisions
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/WilliamHudspeth/rgt-vault/go/internal/logging"
	"github.com/WilliamHudspeth/rgt-vault/go/internal/memwipe"
	"github.com/WilliamHudspeth/rgt-vault/go/internal/secfile"
)

// Defaults, identical to python/totp.py.
const (
	DefaultDigits    = 6
	DefaultPeriod    = 30
	DefaultAlgorithm = "SHA1"
	DefaultWindow    = 1
	DefaultIssuer    = "rgt-vault"
	// DefaultSecretLength is the RFC 4226 recommended key size for SHA-1.
	DefaultSecretLength = 20
)

const maxDigits = 10

// params holds the per-call TOTP parameters.
type params struct {
	digits    int
	period    int
	algorithm string
	window    int
	issuer    string
	stateFile string
	// lockTimeout bounds the wait for the state lock; now is the clock the
	// cold-start guard reads (tests).
	lockTimeout time.Duration
	now         func() time.Time
	enrolledAt  time.Time
}

func defaults() params {
	return params{digits: DefaultDigits, period: DefaultPeriod, algorithm: DefaultAlgorithm, window: DefaultWindow, issuer: DefaultIssuer,
		lockTimeout: DefaultStateLockTimeout, now: time.Now}
}

// Option customises Generate, Verify, NewReplayGuardedVerifier or
// ProvisioningURI.
type Option func(*params)

// WithDigits sets the code length (1..10, default 6).
func WithDigits(n int) Option { return func(p *params) { p.digits = n } }

// WithPeriod sets the time step in seconds (> 0, default 30).
func WithPeriod(seconds int) Option { return func(p *params) { p.period = seconds } }

// WithAlgorithm sets "SHA1" (default), "SHA256" or "SHA512".
func WithAlgorithm(name string) Option { return func(p *params) { p.algorithm = name } }

// WithWindow sets the number of +/- steps of clock skew tolerated when
// verifying (default 1; 0 disables skew tolerance).
func WithWindow(steps int) Option { return func(p *params) { p.window = steps } }

// WithIssuer sets the issuer label used by ProvisioningURI (default "rgt-vault").
func WithIssuer(issuer string) Option { return func(p *params) { p.issuer = issuer } }

// DefaultStateLockTimeout is how long a verifier waits for the state lock
// before it refuses the code (WithStateLockTimeout).
const DefaultStateLockTimeout = 5 * time.Second

// WithStateLockTimeout sets how long VerifyResult waits for the state file's
// lock held by another process before it refuses the code as unavailable
// (default DefaultStateLockTimeout; values <= 0 keep the default). Raise it on
// a slow or network filesystem.
func WithStateLockTimeout(d time.Duration) Option {
	return func(p *params) {
		if d > 0 {
			p.lockTimeout = d
		}
	}
}

// WithClock sets the clock the verifier reads when it starts without a state
// file (the cold-start guard). Tests use it; Verify and VerifyResult always
// read the real time.
func WithClock(now func() time.Time) Option {
	return func(p *params) {
		if now != nil {
			p.now = now
		}
	}
}

// WithEnrolledAt tells the verifier when the secret was created (the secret
// file's modification time). It only matters for the cold-start guard of a
// missing state file: no code can have been used for a secret younger than the
// verification window, so such a secret starts without the wait.
func WithEnrolledAt(t time.Time) Option { return func(p *params) { p.enrolledAt = t } }

// WithStateFile makes a ReplayGuardedVerifier remember the last accepted time
// step across restarts and across processes (RGT-510, RFC 6238 section 5.2):
// the step is written (temp file, fsync, rename, directory fsync, mode 0600)
// before a code is accepted, loaded at construction, and re-read under an OS
// file lock (path + ".lock") before every acceptance, so neither a restart
// nor a second process on the same state file can accept a code twice. The
// file also carries a fingerprint of the secret: state of a replaced secret is
// ignored.
//
// A state file that is MISSING when the verifier starts (first start, or it
// was deleted) cannot tell which codes were used, so the verifier refuses
// every code of the current time step and the window around it (about 90 s)
// and logs a warning (unless WithEnrolledAt says the secret is younger than the
// window); the cold-start step is then persisted, so later restarts are not
// affected.
//
// The state is one counter, not a list of used codes: every code of a step at
// or below it is a replay, which covers the whole verification window and its
// skew, so there is nothing to expire and nothing that can grow. If the state
// is unreadable (corrupt, a symlink, readable by group or others, over 256
// bytes), cannot be written, or the lock cannot be taken, codes are refused
// as ResultUnavailable (fail closed, and not a bad attempt). A counter ahead of the clock (the clock was set back, or the
// file was edited) refuses codes until time catches up.
func WithStateFile(path string) Option { return func(p *params) { p.stateFile = path } }

func resolve(opts []Option) (params, error) {
	p := defaults()
	for _, o := range opts {
		o(&p)
	}
	if p.digits < 1 || p.digits > maxDigits {
		return p, fmt.Errorf("totp: digits must be between 1 and %d, got %d", maxDigits, p.digits)
	}
	if p.period < 1 {
		return p, fmt.Errorf("totp: period must be > 0, got %d", p.period)
	}
	if p.window < 0 {
		return p, fmt.Errorf("totp: window must be >= 0, got %d", p.window)
	}
	if _, ok := hashFor(p.algorithm); !ok {
		return p, fmt.Errorf("totp: unsupported algorithm %q (want SHA1, SHA256 or SHA512)", p.algorithm)
	}
	return p, nil
}

func hashFor(algorithm string) (func() hash.Hash, bool) {
	switch algorithm {
	case "SHA1":
		return sha1.New, true
	case "SHA256":
		return sha256.New, true
	case "SHA512":
		return sha512.New, true
	}
	return nil, false
}

var b32 = base32.StdEncoding

// GenerateSecret returns a fresh base32 TOTP secret (no padding) from
// length random bytes (use DefaultSecretLength).
func GenerateSecret(length int) (string, error) {
	if length < 1 {
		return "", fmt.Errorf("totp: secret length must be > 0")
	}
	raw := make([]byte, length)
	if _, err := rand.Read(raw); err != nil {
		return "", fmt.Errorf("totp: random secret: %w", err)
	}
	return strings.TrimRight(b32.EncodeToString(raw), "="), nil
}

// DecodeSecret decodes a base32 secret the way authenticator apps present
// it: surrounding whitespace and inner spaces ignored, case-insensitive,
// padding optional. Embedded newlines, other non-alphabet characters and an
// empty result are errors.
func DecodeSecret(secret string) ([]byte, error) {
	// The []byte copy is the one this function makes itself; it is wiped.
	// The caller's string stays as it is (a string cannot be wiped).
	b := []byte(secret)
	defer memwipe.Wipe(b)
	return DecodeSecretBytes(b)
}

// observeDecodeScratch is a test seam: DecodeSecretBytes calls it last, after
// the wipes, with its working copies. Nil in production.
var observeDecodeScratch func(bufs ...[]byte)

// DecodeSecretBytes is DecodeSecret for a secret held as bytes, so that the
// caller can wipe its buffer afterwards (RGT-515). It does not modify secret,
// and it wipes every working copy it makes; only the decoded key is returned.
func DecodeSecretBytes(secret []byte) ([]byte, error) {
	// Each step makes a copy: all of them are wiped before returning.
	squeezed := bytes.ReplaceAll(bytes.TrimSpace(secret), []byte(" "), nil)
	upper := bytes.ToUpper(squeezed)
	padded := upper // append may move it to a new buffer: both are wiped
	defer func() {
		memwipe.WipeAll(squeezed, upper, padded)
		if observeDecodeScratch != nil {
			observeDecodeScratch(squeezed, upper, padded)
		}
	}()
	if bytes.ContainsAny(upper, "\r\n") {
		return nil, fmt.Errorf("totp: invalid base32 secret")
	}
	if pad := (-len(upper)) % 8; pad != 0 {
		padded = append(upper, bytes.Repeat([]byte("="), (8+pad)%8)...)
	}
	key := make([]byte, b32.DecodedLen(len(padded)))
	n, err := b32.Decode(key, padded)
	if err != nil || n == 0 {
		memwipe.Wipe(key)
		return nil, fmt.Errorf("totp: invalid base32 secret")
	}
	return key[:n], nil
}

// HOTP computes the RFC 4226 code for key at counter, zero-padded to digits.
func HOTP(key []byte, counter uint64, digits int, algorithm string) (string, error) {
	newHash, ok := hashFor(algorithm)
	if !ok {
		return "", fmt.Errorf("totp: unsupported algorithm %q", algorithm)
	}
	if digits < 1 || digits > maxDigits {
		return "", fmt.Errorf("totp: digits must be between 1 and %d", maxDigits)
	}
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], counter)
	mac := hmac.New(newHash, key)
	mac.Write(msg[:])
	h := mac.Sum(nil)
	offset := h[len(h)-1] & 0x0f
	code := binary.BigEndian.Uint32(h[offset:offset+4]) & 0x7fffffff
	mod := uint64(1)
	for i := 0; i < digits; i++ {
		mod *= 10
	}
	return fmt.Sprintf("%0*d", digits, uint64(code)%mod), nil
}

// stepAt is int(timestamp // period): floor division, so times before the
// epoch round down.
func stepAt(t time.Time, period int) int64 {
	sec := t.Unix()
	p := int64(period)
	q := sec / p
	if sec%p != 0 && sec < 0 {
		q--
	}
	return q
}

// Generate returns the TOTP code for secret at t.
func Generate(secret string, t time.Time, opts ...Option) (string, error) {
	p, err := resolve(opts)
	if err != nil {
		return "", err
	}
	key, err := DecodeSecret(secret)
	if err != nil {
		return "", err
	}
	step := stepAt(t, p.period)
	if step < 0 {
		return "", fmt.Errorf("totp: time before the epoch has no counter")
	}
	return HOTP(key, uint64(step), p.digits, p.algorithm)
}

// normalizeCode trims surrounding whitespace and requires ASCII digits.
func normalizeCode(code string) (string, bool) {
	code = strings.TrimSpace(code)
	if code == "" {
		return "", false
	}
	for i := 0; i < len(code); i++ {
		if code[i] < '0' || code[i] > '9' {
			return "", false
		}
	}
	return code, true
}

// Verify reports whether code is valid for secret at t, allowing +/-window
// steps of skew (default 1). Any malformed input returns false. The code is
// compared in constant time against every candidate in the window.
func Verify(secret, code string, t time.Time, opts ...Option) bool {
	code, ok := normalizeCode(code)
	if !ok {
		return false
	}
	p, err := resolve(opts)
	if err != nil {
		return false
	}
	key, err := DecodeSecret(secret)
	if err != nil {
		return false
	}
	step := stepAt(t, p.period)
	match := 0
	for off := -p.window; off <= p.window; off++ {
		c := step + int64(off)
		if c < 0 {
			continue
		}
		cand, err := HOTP(key, uint64(c), p.digits, p.algorithm)
		if err != nil {
			return false
		}
		match |= subtle.ConstantTimeCompare([]byte(cand), []byte(code))
	}
	return match == 1
}

// Result is the outcome of a replay-guarded verification. Telling a
// replayed code from a wrong one lets the caller audit and notify a reuse
// (ASVS 2.8.4 / RGT-312) instead of treating it as an ordinary typo.
type Result int

const (
	// ResultInvalid: the code is malformed or matches no step in the window.
	ResultInvalid Result = iota
	// ResultOK: the code was valid and its step is now consumed.
	ResultOK
	// ResultReplay: the code matches a step in the window that was already
	// consumed (or is older than the last accepted step): a reuse.
	ResultReplay
	// ResultUnavailable: the code looks genuine but the replay state could
	// not be read, written or locked, so it was refused (fail closed). It is
	// the server's problem, not a wrong code: callers must not count it as a
	// bad attempt.
	ResultUnavailable
)

// String returns "ok", "invalid" or "replay".
func (r Result) String() string {
	switch r {
	case ResultOK:
		return "ok"
	case ResultReplay:
		return "replay"
	case ResultUnavailable:
		return "unavailable"
	}
	return "invalid"
}

// ReplayGuardedVerifier verifies TOTP codes and accepts each time step at
// most once: it remembers the counter of the last accepted code and rejects
// any code whose counter is <= that, so one observed code cannot approve
// several requests inside the ~90 s validity window. State is in memory
// unless WithStateFile is given (then it survives restarts and is shared by
// processes on the same file). Safe for concurrent use.
type ReplayGuardedVerifier struct {
	key []byte
	p   params

	mu          sync.Mutex
	lastCounter int64
}

// NewReplayGuardedVerifier validates the secret and options up front.
func NewReplayGuardedVerifier(secret string, opts ...Option) (*ReplayGuardedVerifier, error) {
	b := []byte(secret)
	defer memwipe.Wipe(b)
	return NewReplayGuardedVerifierBytes(b, opts...)
}

// NewReplayGuardedVerifierBytes is NewReplayGuardedVerifier for a secret held
// as bytes (the contents of the secret file), so that the caller can wipe its
// buffer as soon as this returns. The verifier decodes the key into its own
// buffer; secret is neither retained nor modified.
func NewReplayGuardedVerifierBytes(secret []byte, opts ...Option) (*ReplayGuardedVerifier, error) {
	p, err := resolve(opts)
	if err != nil {
		return nil, err
	}
	key, err := DecodeSecretBytes(secret)
	if err != nil {
		return nil, err
	}
	v := &ReplayGuardedVerifier{key: key, p: p, lastCounter: -1}
	if p.stateFile != "" {
		if err := v.loadState(); err != nil {
			return nil, err
		}
	}
	return v, nil
}

// keyFingerprint ties the state file to this secret.
func (v *ReplayGuardedVerifier) keyFingerprint() string {
	sum := sha256.Sum256(v.key)
	return hex.EncodeToString(sum[:4])
}

// maxStateBytes bounds the state file: "v1 <8 hex> <int64>\n" is under 40.
const maxStateBytes = 256

func (v *ReplayGuardedVerifier) lockPath() string { return v.p.stateFile + ".lock" }

// Errors about the state file carry no "totp:" prefix: the log redactor reads
// "word: word" as a credential key and mangles the line.

// lockState takes the cross-process lock of the state file.
func (v *ReplayGuardedVerifier) lockState() (func(), error) {
	unlock, err := secfile.TryLock(v.lockPath(), v.p.lockTimeout)
	if err != nil {
		return nil, fmt.Errorf("lock the TOTP state file: %w", err)
	}
	return unlock, nil
}

// readState returns the persisted counter for this secret and whether the
// state file existed: (-1, false) for no file, (-1, true) for a file of
// another secret. It refuses a state file that is not a plain private file,
// because a planted state file could lock every code out or (through a link)
// be written elsewhere.
func (v *ReplayGuardedVerifier) readState() (counter int64, found bool, err error) {
	path := v.p.stateFile
	li, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return -1, false, nil
	}
	if err != nil {
		return -1, false, fmt.Errorf("read the TOTP state file: %w", err)
	}
	if !li.Mode().IsRegular() {
		return -1, false, fmt.Errorf("TOTP state file %s is not a regular file (a symlink or directory?); remove it", path)
	}
	if runtime.GOOS != "windows" && li.Mode().Perm()&0o077 != 0 {
		return -1, false, fmt.Errorf("TOTP state file %s has mode %04o: it must not be accessible by group or others (chmod 600)", path, li.Mode().Perm())
	}
	// Windows: nobody but you, SYSTEM and the administrators may change or
	// delete it or its ACL (a no-op elsewhere; the mode check above is the
	// Unix equivalent).
	if err := secfile.CheckWriteProtectedFile(path); err != nil {
		return -1, false, fmt.Errorf("TOTP state file: %w", err)
	}
	f, err := os.Open(path)
	if err != nil {
		return -1, false, fmt.Errorf("read the TOTP state file: %w", err)
	}
	defer f.Close()
	if fi, err := f.Stat(); err != nil || !os.SameFile(li, fi) {
		return -1, false, fmt.Errorf("TOTP state file %s changed while it was being read", path)
	}
	b, err := io.ReadAll(io.LimitReader(f, maxStateBytes+1))
	if err != nil {
		return -1, false, fmt.Errorf("read the TOTP state file: %w", err)
	}
	corrupt := fmt.Errorf("TOTP state file %s is corrupt or unreadable and every code is refused until it is fixed; "+
		"re-enrol with `rgt-vault enroll-2fa` rather than deleting it (after a deletion the server refuses every code "+
		"for about 90 seconds after its next start)", path)
	if len(b) > maxStateBytes {
		return -1, false, corrupt
	}
	fields := strings.Fields(string(b))
	if len(fields) != 3 || fields[0] != "v1" {
		return -1, false, corrupt
	}
	n, perr := strconv.ParseInt(fields[2], 10, 64)
	if perr != nil || n < -1 {
		return -1, false, corrupt
	}
	if fields[1] != v.keyFingerprint() {
		return -1, true, nil
	}
	return n, true, nil
}

// loadState reads the persisted step (if any), removes temp files a killed
// process left behind and proves the state file is writable by writing it
// back, all under the state lock. A MISSING file is a cold start: which codes
// were used is unknown, so the current step and the window around it are
// treated as used (about 90 s of refused codes) and a warning says so.
func (v *ReplayGuardedVerifier) loadState() error {
	unlock, err := v.lockState()
	if err != nil {
		return err
	}
	defer unlock()
	n, found, err := v.readState()
	if err != nil {
		return err
	}
	now := v.p.now()
	age := now.Sub(v.p.enrolledAt)
	if !v.p.enrolledAt.IsZero() && age < 0 {
		// A creation time in the future (clock skew, a file copied with its
		// timestamp, the clock set back) proves nothing: the guard applies.
		logging.For("totp").Warn("the TOTP secret file's time is in the future; ignoring it for the cold-start guard",
			slog.String("state", filepath.Base(v.p.stateFile)))
	}
	young := !v.p.enrolledAt.IsZero() && age >= 0 &&
		age < time.Duration((v.p.window+1)*v.p.period)*time.Second
	if !found && !young {
		n = stepAt(now, v.p.period) + int64(v.p.window)
		logging.For("totp").Warn("no TOTP state file: refusing every code of the current time step and its window "+
			"(about 90 seconds), because the codes used before are unknown",
			slog.String("state", filepath.Base(v.p.stateFile)))
	}
	v.removeStaleTemps()
	if err := v.persist(n); err != nil {
		return err
	}
	v.lastCounter = n
	return nil
}

// removeStaleTemps deletes the temp files of writes that a kill -9 or a power
// cut interrupted (the caller holds the state lock, so no live write owns one).
func (v *ReplayGuardedVerifier) removeStaleTemps() {
	dir, base := filepath.Split(v.p.stateFile)
	for _, pat := range []string{"." + base + ".tmp-*", ".totp-state-*"} {
		old, _ := filepath.Glob(filepath.Join(dir, pat))
		for _, f := range old {
			_ = os.Remove(f)
		}
	}
}

// persist writes the step durably: a private temp file in the same directory
// (fsynced), a rename over the state file, and an fsync of the directory so
// the rename survives a power cut. The caller holds the state lock.
func (v *ReplayGuardedVerifier) persist(counter int64) error {
	if v.p.stateFile == "" {
		return nil
	}
	dir, base := filepath.Split(v.p.stateFile)
	if dir == "" {
		dir = "."
	}
	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return fmt.Errorf("write the TOTP state file: %w", err)
	}
	name := filepath.Join(dir, "."+base+".tmp-"+hex.EncodeToString(rnd[:]))
	tmp, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("write the TOTP state file: %w", err)
	}
	_, werr := fmt.Fprintf(tmp, "v1 %s %d\n", v.keyFingerprint(), counter)
	if werr == nil {
		werr = tmp.Sync()
	}
	if cerr := tmp.Close(); werr == nil {
		werr = cerr
	}
	if werr == nil {
		// Windows: an owner+SYSTEM ACL instead of the directory's inherited
		// one (mode 0600 again on Unix).
		werr = secfile.TightenFile(name)
	}
	if werr != nil {
		_ = os.Remove(name)
		return fmt.Errorf("write the TOTP state file: %w", werr)
	}
	if err := os.Rename(name, v.p.stateFile); err != nil {
		_ = os.Remove(name)
		return fmt.Errorf("write the TOTP state file: %w", err)
	}
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync() // best effort; not supported on every OS
		_ = d.Close()
	}
	return nil
}

// Verify checks code against the current time. It has the signature the
// approval broker expects (func(code string) bool) as a method value.
func (v *ReplayGuardedVerifier) Verify(code string) bool { return v.VerifyAt(code, time.Now()) }

// VerifyAt checks code against time t and, on success, consumes its step.
func (v *ReplayGuardedVerifier) VerifyAt(code string, t time.Time) bool {
	return v.VerifyResultAt(code, t) == ResultOK
}

// VerifyResult is Verify returning the distinguishing Result.
func (v *ReplayGuardedVerifier) VerifyResult(code string) Result {
	return v.VerifyResultAt(code, time.Now())
}

// VerifyResultAt checks code against time t. On ResultOK the step is
// consumed; ResultReplay means the code is genuine for a step that was
// already used (or is older than the last accepted step) and is refused.
func (v *ReplayGuardedVerifier) VerifyResultAt(code string, t time.Time) Result {
	code, ok := normalizeCode(code)
	if !ok {
		return ResultInvalid
	}
	base := stepAt(t, v.p.period)
	v.mu.Lock()
	defer v.mu.Unlock()
	var hits []int64
	for off := -v.p.window; off <= v.p.window; off++ {
		c := base + int64(off)
		if c < 0 {
			continue
		}
		cand, err := HOTP(v.key, uint64(c), v.p.digits, v.p.algorithm)
		if err != nil {
			return ResultInvalid
		}
		// Every candidate is compared, in constant time, whether or not its
		// step was already consumed: no early exit on a secret-dependent
		// branch.
		if subtle.ConstantTimeCompare([]byte(cand), []byte(code)) == 1 {
			hits = append(hits, c)
		}
	}
	if len(hits) == 0 {
		return ResultInvalid
	}
	if v.p.stateFile != "" {
		// A genuine code: decide under the cross-process lock, against the
		// newest state on disk (another process may have accepted a step
		// since this one last looked).
		unlock, err := v.lockState()
		if err != nil {
			return v.failClosed(err)
		}
		defer unlock()
		disk, _, err := v.readState()
		if err != nil {
			return v.failClosed(err)
		}
		if disk > v.lastCounter {
			v.lastCounter = disk
		}
	}
	matched := int64(-1)
	for _, c := range hits {
		if c > v.lastCounter {
			matched = c
			break
		}
	}
	if matched < 0 {
		return ResultReplay
	}
	// Persist BEFORE accepting: if the step cannot be recorded, the code is
	// refused rather than risk a replay after a restart.
	if err := v.persist(matched); err != nil {
		return v.failClosed(err)
	}
	v.lastCounter = matched
	return ResultOK
}

func (v *ReplayGuardedVerifier) failClosed(err error) Result {
	logging.For("totp").Error("refusing the TOTP code (fail closed): the replay state cannot be used", slog.String("error", err.Error()))
	return ResultUnavailable
}

// pyQuote mirrors urllib.parse.quote(s) with its default safe="/":
// letters, digits and "_.-~/" stay literal, every other UTF-8 byte becomes
// %XX with upper-case hex.
func pyQuote(s string) string {
	const hex = "0123456789ABCDEF"
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9',
			c == '_', c == '.', c == '-', c == '~', c == '/':
			b.WriteByte(c)
		default:
			b.WriteByte('%')
			b.WriteByte(hex[c>>4])
			b.WriteByte(hex[c&0x0f])
		}
	}
	return b.String()
}

// ProvisioningURI builds the otpauth:// URI for QR enrolment, byte-identical
// to python/totp.py:
//
//	otpauth://totp/<issuer>:<account>?secret=<secret>&issuer=<issuer>&algorithm=<alg>&digits=<n>&period=<s>
//
// issuer and account are percent-encoded like Python's urllib.parse.quote
// (the label colon stays literal); secret is inserted as given.
func ProvisioningURI(secret, accountName string, opts ...Option) (string, error) {
	p, err := resolve(opts)
	if err != nil {
		return "", err
	}
	iss := pyQuote(p.issuer)
	return "otpauth://totp/" + iss + ":" + pyQuote(accountName) +
		"?secret=" + secret + "&issuer=" + iss + "&algorithm=" + p.algorithm +
		"&digits=" + strconv.Itoa(p.digits) + "&period=" + strconv.Itoa(p.period), nil
}
