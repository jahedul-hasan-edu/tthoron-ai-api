package password

import (
	"context"
	"encoding/base64"
	"strings"
	"sync"
	"testing"
)

var b64 = base64.RawStdEncoding.EncodeToString

func TestCheck(t *testing.T) {
	for pw, ok := range map[string]bool{
		"":            false,
		"short7!":     false,
		"PassWord123": false, // common, whatever the capitals
		"12345678":    false,
		"zyxwvuts":    false,
		"kkkkkkkkkk":  false,
		"আমারসোনারবাংলা":               true,
		"correct horse battery":        true,
		"mango-river":                  true,
		strings.Repeat("ab", 64):       true,
		strings.Repeat("ab", 64) + "c": false,
	} {
		if err := Check(pw); (err == nil) != ok {
			t.Errorf("Check(%q) = %v, want ok %v", pw, err, ok)
		}
	}
}

func TestHashAndVerify(t *testing.T) {
	ctx := context.Background()
	h, err := Hash(ctx, "mango-river")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(h, "$argon2id$v=19$m=19456,t=2,p=1$") || strings.Contains(h, "mango") {
		t.Fatalf("hash = %s", h)
	}
	if h2, _ := Hash(ctx, "mango-river"); h2 == h {
		t.Error("two hashes of one password are equal: no salt")
	}
	// Other settings than today's are read from the hash.
	k, _ := key(ctx, "mango-river", []byte("0123456789abcdef"), 1, 64, 1, 16)
	small := "$argon2id$v=19$m=64,t=1,p=1$MDEyMzQ1Njc4OWFiY2RlZg$" + b64(k)
	for _, c := range []struct {
		hash, pw string
		want     bool
	}{{h, "mango-river", true}, {h, "Mango-river", false}, {h, "", false}, {small, "mango-river", true}, {small, "x", false}, {"", "", false}, {"", "mango-river", false}} {
		if got, err := Verify(ctx, c.hash, c.pw); err != nil || got != c.want {
			t.Errorf("Verify(%q, %q) = %v, %v, want %v", c.hash, c.pw, got, err, c.want)
		}
	}
	for _, bad := range []string{"plain", "$2a$10$abc", "$argon2id$v=18$m=64,t=1,p=1$AAAA$AAAA", "$argon2id$v=19$m=64,t=0,p=1$AAAA$AAAA", "$argon2id$v=19$m=64,t=1,p=1$AAAA$"} {
		if ok, err := Verify(ctx, bad, "x"); ok || err == nil {
			t.Errorf("Verify accepted the malformed hash %q", bad)
		}
	}
	// The same letters typed as one code point or two are one password.
	h, _ = Hash(ctx, "বাড\u09bc\u09bfর গল্প")
	if ok, _ := Verify(ctx, h, "বা\u09dcির গল্প"); !ok {
		t.Error("equal Bangla text in another encoding was refused")
	}
}

func TestHashingIsBounded(t *testing.T) {
	var wg sync.WaitGroup
	for range 12 {
		wg.Go(func() {
			if _, err := Hash(context.Background(), "mango-river"); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	for range cap(slots) {
		slots <- struct{}{}
	}
	defer func() {
		for range cap(slots) {
			<-slots
		}
	}()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Hash(ctx, "mango-river"); err == nil {
		t.Error("a cancelled request still waited for its turn")
	}
}
