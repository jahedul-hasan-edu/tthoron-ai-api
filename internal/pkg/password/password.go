// Package password checks, hashes and verifies passwords (Argon2id).
package password

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	_ "embed"
	"encoding/base64"
	"fmt"
	"strings"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
	"golang.org/x/text/unicode/norm"

	"tthoron/backend/internal/pkg/apperr"
)

const (
	MinLen = 8
	MaxLen = 128
)

// OWASP's minimum for Argon2id: 19 MiB, 2 passes, 1 lane. A hash carries its own settings, so raising these
// keeps existing passwords working.
const (
	memory  = 19 * 1024 // KiB
	passes  = 2
	lanes   = 1
	saltLen = 16
	keyLen  = 32
)

// slots bounds the memory that concurrent hashing takes (19 MiB each).
var slots = make(chan struct{}, 4)

//go:embed common.txt
var commonList string

var common = func() map[string]bool {
	m := map[string]bool{}
	for _, p := range strings.Fields(commonList) {
		m[p] = true
	}
	return m
}()

// Check refuses a new password that is too short, too long or among the first an attacker tries. There are no
// rules about capitals, digits or symbols: length matters more.
func Check(pw string) error {
	pw = norm.NFKC.String(pw)
	switch n := utf8.RuneCountInString(pw); {
	case n < MinLen:
		return apperr.New(apperr.Validation, fmt.Sprintf("Use a password of at least %d characters.", MinLen))
	case n > MaxLen:
		return apperr.New(apperr.Validation, fmt.Sprintf("Use a password of at most %d characters.", MaxLen))
	}
	if low := strings.ToLower(pw); common[low] || run(low) {
		return apperr.New(apperr.Validation, "That password is too easy to guess. Choose another one.")
	}
	return nil
}

// run reports one repeated character, or characters in order such as 12345678 or hgfedcba.
func run(s string) bool {
	r := []rune(s)
	step := r[1] - r[0]
	for i := 1; i < len(r); i++ {
		if r[i]-r[i-1] != step {
			return false
		}
	}
	return step >= -1 && step <= 1
}

func key(ctx context.Context, pw string, salt []byte, t, m uint32, p uint8, n uint32) ([]byte, error) {
	select {
	case slots <- struct{}{}:
		defer func() { <-slots }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	// NFKC: phones and computers can encode the same letters (Bangla ড়, accents) differently.
	return argon2.IDKey([]byte(norm.NFKC.String(pw)), salt, t, m, p, n), nil
}

// Hash returns the password's hash in the standard $argon2id$ text form.
func Hash(ctx context.Context, pw string) (string, error) {
	salt := make([]byte, saltLen)
	_, _ = rand.Read(salt)
	k, err := key(ctx, pw, salt, passes, memory, lanes, keyLen)
	if err != nil {
		return "", err
	}
	b64 := base64.RawStdEncoding.EncodeToString
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s", argon2.Version, memory, passes, lanes, b64(salt), b64(k)), nil
}

// Verify reports whether pw matches hash. With an empty hash (no such account, or no password) it does the same
// work and reports false, so that the time taken doesn't show which accounts exist.
func Verify(ctx context.Context, hash, pw string) (bool, error) {
	if hash == "" {
		_, err := key(ctx, pw, make([]byte, saltLen), passes, memory, lanes, keyLen)
		return false, err
	}
	var v int
	var m, t uint32
	var p uint8
	f := strings.Split(hash, "$") // "", argon2id, v=, m=…, salt, key
	if len(f) != 6 || f[1] != "argon2id" {
		return false, fmt.Errorf("password: unknown hash format")
	}
	if _, err := fmt.Sscanf(f[2], "v=%d", &v); err != nil || v != argon2.Version {
		return false, fmt.Errorf("password: unsupported argon2 version")
	}
	if _, err := fmt.Sscanf(f[3], "m=%d,t=%d,p=%d", &m, &t, &p); err != nil || t < 1 || p < 1 {
		return false, fmt.Errorf("password: bad hash settings")
	}
	salt, err1 := base64.RawStdEncoding.DecodeString(f[4])
	want, err2 := base64.RawStdEncoding.DecodeString(f[5])
	if err1 != nil || err2 != nil || len(want) == 0 {
		return false, fmt.Errorf("password: bad hash encoding")
	}
	got, err := key(ctx, pw, salt, t, m, p, uint32(len(want)))
	if err != nil {
		return false, err
	}
	return subtle.ConstantTimeCompare(got, want) == 1, nil
}
