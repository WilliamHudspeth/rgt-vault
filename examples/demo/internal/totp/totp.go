// Package totp computes RFC 6238 codes (HMAC-SHA1, 30 s, 6 digits), the
// parameters `rgt-vault enroll-2fa` uses. It plays the operator's phone.
package totp

import (
	"crypto/hmac"
	"crypto/sha1" //nolint:gosec // RFC 6238 default; this is a demo helper
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"strings"
)

// At returns the code for a base32 secret at a unix time.
func At(secret string, unix int64) (string, error) {
	clean := strings.ToUpper(strings.NewReplacer(" ", "", "\n", "", "\r", "", "=", "").Replace(secret))
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(clean)
	if err != nil {
		return "", fmt.Errorf("secret is not base32: %w", err)
	}
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(unix/30))
	mac := hmac.New(sha1.New, key)
	mac.Write(msg[:])
	sum := mac.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	return fmt.Sprintf("%06d", (binary.BigEndian.Uint32(sum[off:off+4])&0x7fffffff)%1_000_000), nil
}
