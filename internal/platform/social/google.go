package social

import (
	"context"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// Google checks Google ID tokens: signature, audience, issuer and expiry.
// https://developers.google.com/identity/gsi/web/guides/verify-google-id-token
type Google struct {
	clientIDs []string
	keysURL   string
	hc        *http.Client

	mu      sync.Mutex
	keys    map[string]*rsa.PublicKey
	expires time.Time // when Google says to fetch the keys again
	fetched time.Time
}

func NewGoogle(clientIDs []string) *Google {
	return &Google{clientIDs: clientIDs, keysURL: "https://www.googleapis.com/oauth2/v3/certs", hc: client()}
}

func (g *Google) Verify(ctx context.Context, token string) (Identity, error) {
	var c struct {
		jwt.RegisteredClaims
		Email         string `json:"email"`
		EmailVerified any    `json:"email_verified"` // Google's docs show both true and "true"
		HostedDomain  string `json:"hd"`
		Name          string `json:"name"`
	}
	var keyErr error
	_, err := jwt.ParseWithClaims(token, &c, func(t *jwt.Token) (any, error) {
		kid, _ := t.Header["kid"].(string)
		k, err := g.key(ctx, kid)
		if err != nil {
			keyErr = err
			return nil, err
		}
		if k == nil {
			return nil, errors.New("unknown key")
		}
		return k, nil
	}, jwt.WithValidMethods([]string{"RS256"}), jwt.WithAudience(g.clientIDs...), jwt.WithExpirationRequired(), jwt.WithLeeway(time.Minute))
	switch {
	case keyErr != nil:
		return Identity{}, fmt.Errorf("google keys: %w", keyErr)
	case err != nil:
		return Identity{}, fmt.Errorf("%w: %v", ErrInvalid, err)
	case c.Issuer != "https://accounts.google.com" && c.Issuer != "accounts.google.com":
		return Identity{}, fmt.Errorf("%w: wrong issuer", ErrInvalid)
	case c.Subject == "":
		return Identity{}, fmt.Errorf("%w: no subject", ErrInvalid)
	}
	id := Identity{Subject: c.Subject, Name: c.Name, Email: c.Email}
	// Google runs Gmail and Workspace mailboxes. Any other address was verified once, and may have a new owner since.
	verified := c.EmailVerified == true || c.EmailVerified == "true"
	id.EmailProven = verified && (c.HostedDomain != "" || strings.HasSuffix(strings.ToLower(c.Email), "@gmail.com"))
	return id, nil
}

// key returns Google's public key with this ID, or nil if Google has none.
func (g *Google) key(ctx context.Context, kid string) (*rsa.PublicKey, error) {
	g.mu.Lock()
	k, now := g.keys[kid], time.Now()
	fresh, recent := now.Before(g.expires), now.Sub(g.fetched) < time.Minute
	g.mu.Unlock()
	if fresh && (k != nil || recent) { // recent: made-up key IDs must not send every request on to Google
		return k, nil
	}
	keys, maxAge, err := g.fetch(ctx)
	if err != nil {
		if k != nil {
			return k, nil // Google can't be reached; the key was good a moment ago
		}
		return nil, err
	}
	g.mu.Lock()
	g.keys, g.fetched, g.expires = keys, now, now.Add(maxAge)
	g.mu.Unlock()
	return keys[kid], nil
}

var maxAgeRE = regexp.MustCompile(`max-age=(\d{1,9})`)

func (g *Google) fetch(ctx context.Context) (map[string]*rsa.PublicKey, time.Duration, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, g.keysURL, nil)
	if err != nil {
		return nil, 0, err
	}
	resp, err := g.hc.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, 0, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	var set struct {
		Keys []struct{ Kid, Kty, N, E string }
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&set); err != nil {
		return nil, 0, err
	}
	keys := map[string]*rsa.PublicKey{}
	for _, k := range set.Keys {
		n, err1 := base64.RawURLEncoding.DecodeString(k.N)
		e, err2 := base64.RawURLEncoding.DecodeString(k.E)
		if k.Kty != "RSA" || err1 != nil || err2 != nil || len(n) < 256 || len(e) == 0 || len(e) > 4 {
			continue
		}
		keys[k.Kid] = &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}
	}
	if len(keys) == 0 {
		return nil, 0, errors.New("no usable keys in the answer")
	}
	maxAge := time.Hour
	if m := maxAgeRE.FindStringSubmatch(resp.Header.Get("Cache-Control")); m != nil {
		s, _ := strconv.Atoi(m[1])
		maxAge = min(max(time.Duration(s)*time.Second, time.Minute), 24*time.Hour)
	}
	return keys, maxAge, nil
}
