package social

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const webID, androidID = "1-web.apps.googleusercontent.com", "1-android.apps.googleusercontent.com"

// fakeGoogle publishes keys the way Google does.
type fakeGoogle struct {
	keys   map[string]*rsa.PrivateKey
	maxAge int
	down   atomic.Bool
	calls  atomic.Int32
}

func newFakeGoogle(t *testing.T) (*fakeGoogle, *Google) {
	f := &fakeGoogle{keys: map[string]*rsa.PrivateKey{"k1": newKey(t)}, maxAge: 3600}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		f.calls.Add(1)
		if f.down.Load() {
			http.Error(w, "down", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Cache-Control", fmt.Sprintf("public, max-age=%d, must-revalidate", f.maxAge))
		b64 := base64.RawURLEncoding.EncodeToString
		var out []string
		for kid, k := range f.keys {
			out = append(out, fmt.Sprintf(`{"kid":%q,"kty":"RSA","alg":"RS256","use":"sig","n":%q,"e":%q}`, kid, b64(k.N.Bytes()), b64(big.NewInt(int64(k.E)).Bytes())))
		}
		fmt.Fprintf(w, `{"keys":[%s]}`, strings.Join(out, ","))
	}))
	t.Cleanup(srv.Close)
	g := NewGoogle([]string{webID, androidID})
	g.keysURL = srv.URL
	return f, g
}

func newKey(t *testing.T) *rsa.PrivateKey {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func claims(change jwt.MapClaims) jwt.MapClaims {
	c := jwt.MapClaims{"iss": "https://accounts.google.com", "aud": webID, "sub": "g-1", "email": "Rahim@Gmail.com", "email_verified": true,
		"name": "Rahim", "iat": time.Now().Unix(), "exp": time.Now().Add(time.Hour).Unix()}
	maps.Copy(c, change)
	return c
}

func signed(t *testing.T, m jwt.SigningMethod, kid string, key any, c jwt.MapClaims) string {
	t.Helper()
	tok := jwt.NewWithClaims(m, c)
	tok.Header["kid"] = kid
	s, err := tok.SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestGoogleTokens(t *testing.T) {
	f, g := newFakeGoogle(t)
	ctx := context.Background()
	rs := func(change jwt.MapClaims) string {
		return signed(t, jwt.SigningMethodRS256, "k1", f.keys["k1"], claims(change))
	}

	for name, c := range map[string]struct {
		change jwt.MapClaims
		proven bool
	}{
		"gmail":                   {nil, true},
		"android client, old iss": {jwt.MapClaims{"aud": androidID, "iss": "accounts.google.com"}, true},
		"verified given as text":  {jwt.MapClaims{"email_verified": "true"}, true},
		"workspace":               {jwt.MapClaims{"email": "a@firm.example", "hd": "firm.example"}, true},
		"other address":           {jwt.MapClaims{"email": "a@yahoo.example"}, false},
		"looks like gmail":        {jwt.MapClaims{"email": "a@notgmail.com"}, false},
		"gmail not verified":      {jwt.MapClaims{"email_verified": false}, false},
		"workspace not verified":  {jwt.MapClaims{"email": "a@firm.example", "hd": "firm.example", "email_verified": "false"}, false},
		"expired within a minute": {jwt.MapClaims{"exp": time.Now().Add(-30 * time.Second).Unix()}, true},
		"no email":                {jwt.MapClaims{"email": "", "email_verified": nil}, false},
	} {
		id, err := g.Verify(ctx, rs(c.change))
		if err != nil || id.Subject != "g-1" || id.Name != "Rahim" || id.EmailProven != c.proven {
			t.Errorf("%s: %+v, %v, want proven %v", name, id, err, c.proven)
		}
	}

	pub, _ := jwt.NewWithClaims(jwt.SigningMethodNone, claims(nil)).SignedString(jwt.UnsafeAllowNoneSignatureType)
	good := rs(nil)
	for name, tok := range map[string]string{
		"another app's token": rs(jwt.MapClaims{"aud": "2-other.apps.googleusercontent.com"}),
		"no audience":         rs(jwt.MapClaims{"aud": nil}),
		"another issuer":      rs(jwt.MapClaims{"iss": "https://evil.example"}),
		"expired":             rs(jwt.MapClaims{"exp": time.Now().Add(-2 * time.Minute).Unix()}),
		"no expiry":           rs(jwt.MapClaims{"exp": nil}),
		"no subject":          rs(jwt.MapClaims{"sub": ""}),
		"signed by someone":   signed(t, jwt.SigningMethodRS256, "k1", newKey(t), claims(nil)),
		"unknown key":         signed(t, jwt.SigningMethodRS256, "k9", newKey(t), claims(nil)),
		"public key as HMAC":  signed(t, jwt.SigningMethodHS256, "k1", f.keys["k1"].N.Bytes(), claims(nil)),
		"not signed":          pub,
		"changed":             good[:len(good)-6] + "AAAAAA",
		"not a token":         "hello",
	} {
		if id, err := g.Verify(ctx, tok); !errors.Is(err, ErrInvalid) || id != (Identity{}) {
			t.Errorf("%s: %+v, %v, want ErrInvalid", name, id, err)
		}
	}
	if n := f.calls.Load(); n != 1 {
		t.Errorf("the keys were fetched %d times, want 1", n)
	}
}

func TestGoogleKeysRotate(t *testing.T) {
	f, g := newFakeGoogle(t)
	ctx := context.Background()
	verify := func(kid string) error {
		_, err := g.Verify(ctx, signed(t, jwt.SigningMethodRS256, kid, f.keys[kid], claims(nil)))
		return err
	}
	f.down.Store(true)
	if err := verify("k1"); err == nil || errors.Is(err, ErrInvalid) {
		t.Errorf("Google down, no keys yet: %v, want an error that isn't ErrInvalid", err)
	}
	f.down.Store(false)
	if err := verify("k1"); err != nil {
		t.Fatal(err)
	}
	f.keys["k2"] = newKey(t)
	if err := verify("k2"); !errors.Is(err, ErrInvalid) {
		t.Errorf("a new key within a minute of fetching: %v", err)
	}
	g.fetched = time.Now().Add(-2 * time.Minute)
	if err := verify("k2"); err != nil {
		t.Errorf("a new key later: %v", err)
	}
	g.expires = time.Now().Add(-time.Second)
	f.down.Store(true)
	if err := verify("k1"); err != nil {
		t.Errorf("Google down, key known: %v", err)
	}
	f.down.Store(false)
	delete(f.keys, "k2")
	if _, err := g.key(ctx, "k1"); err != nil {
		t.Error(err)
	}
	if k, err := g.key(ctx, "k2"); k != nil || err != nil {
		t.Errorf("a withdrawn key is still used: %v %v", k, err)
	}
}

func TestFacebookTokens(t *testing.T) {
	const appID, secret, token = "138483919580948", "s3cret", "EAAB-user-token"
	var debug, me string
	status := http.StatusOK
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if r.URL.Path == "/debug_token" {
			if q.Get("input_token") != token || q.Get("access_token") != appID+"|"+secret {
				t.Errorf("debug_token called with %v", q)
			}
			w.WriteHeader(status)
			fmt.Fprint(w, debug)
			return
		}
		m := hmac.New(sha256.New, []byte(secret))
		m.Write([]byte(token))
		if r.URL.Path != "/me" || q.Get("access_token") != token || q.Get("appsecret_proof") != hex.EncodeToString(m.Sum(nil)) {
			t.Errorf("%s called with %v", r.URL.Path, q)
		}
		fmt.Fprint(w, me)
	}))
	f := NewFacebook(appID, secret)
	f.base = srv.URL
	ok := func(app, user, typ string, valid bool) string {
		return fmt.Sprintf(`{"data":{"app_id":%s,"type":%q,"is_valid":%v,"user_id":%s,"expires_at":1893456000}}`, app, typ, valid, user)
	}
	person := `{"id":"10159012345678901","name":"Karim","email":"karim@example.com"}`
	for name, c := range map[string]struct {
		debug, me string
		status    int
		want      Identity
		invalid   bool // else any other error
	}{
		"good":              {ok(`"`+appID+`"`, `"10159012345678901"`, "USER", true), person, 200, Identity{Subject: "10159012345678901", Name: "Karim", Email: "karim@example.com"}, false},
		"numbers":           {ok(appID, `10159012345678901`, "USER", true), person, 200, Identity{Subject: "10159012345678901", Name: "Karim", Email: "karim@example.com"}, false},
		"no email":          {ok(`"`+appID+`"`, `"7"`, "USER", true), `{"id":"7","name":"K"}`, 200, Identity{Subject: "7", Name: "K"}, false},
		"not valid":         {ok(`"`+appID+`"`, `"7"`, "USER", false), "", 200, Identity{}, true},
		"garbage":           {`{"data":{"error":{"code":190,"message":"Invalid OAuth access token."},"is_valid":false,"scopes":[]}}`, "", 200, Identity{}, true},
		"another app":       {ok(`"999"`, `"7"`, "USER", true), "", 200, Identity{}, true},
		"another app, 400":  {`{"error":{"message":"(#100) x","type":"OAuthException","code":100}}`, "", 400, Identity{}, true},
		"page token":        {ok(`"`+appID+`"`, `"7"`, "PAGE", true), "", 200, Identity{}, true},
		"app token":         {`{"data":{"app_id":"` + appID + `","type":"USER","is_valid":true}}`, "", 200, Identity{}, true},
		"different people":  {ok(`"`+appID+`"`, `"7"`, "USER", true), `{"id":"8","name":"K"}`, 200, Identity{}, true},
		"our secret is bad": {`{"error":{"message":"Invalid ` + secret + `","type":"OAuthException","code":190}}`, "", 400, Identity{}, false},
		"not JSON":          {`<html>`, "", 200, Identity{}, false},
	} {
		debug, me, status = c.debug, c.me, c.status
		id, err := f.Verify(context.Background(), token)
		if id != c.want || (err == nil) != (c.want.Subject != "") || errors.Is(err, ErrInvalid) != c.invalid {
			t.Errorf("%s: %+v, %v", name, id, err)
		}
		if err != nil && (strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), token)) {
			t.Errorf("%s: the error holds a secret: %v", name, err)
		}
	}
	srv.Close()
	if _, err := f.Verify(context.Background(), token); err == nil || errors.Is(err, ErrInvalid) || strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), token) {
		t.Errorf("Facebook unreachable: %v", err)
	}
}
