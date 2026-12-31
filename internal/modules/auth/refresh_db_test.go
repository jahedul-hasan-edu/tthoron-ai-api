package auth

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"database/sql"
	"log/slog"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/pressly/goose/v3"

	"tthoron/backend/internal/config"
	"tthoron/backend/internal/modules/credit"
	"tthoron/backend/internal/modules/user"
	"tthoron/backend/internal/pkg/apperr"
	"tthoron/backend/internal/platform/db"
	"tthoron/backend/internal/platform/redisx"
)

// refreshEnv is two copies of the auth service on one database, as on AWS Lambda.
type refreshEnv struct {
	a, b *Service
	conn *sql.DB
}

func newRefreshEnv(t *testing.T) refreshEnv {
	t.Helper()
	dsn, conn := newDatabase(t)
	if err := goose.Up(conn, "."); err != nil {
		t.Fatal(err)
	}
	var cfg config.Config
	cfg.Env, cfg.DB.DSN, cfg.DB.MaxConns, cfg.DB.Pooler = "local", dsn, 2, config.PoolerTransaction
	cfg.JWT.KID, cfg.JWT.Priv = "k1", ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, 32))
	cfg.OTPPepper = bytes.Repeat([]byte{2}, 32)
	log := slog.New(slog.DiscardHandler)
	start := func() *Service {
		d, err := db.Open(context.Background(), cfg, log)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(d.Close)
		return New(cfg, d, redisx.NewPostgres(d.Pool, log), Channels{}, nil, user.New(d, credit.New(d), nil), log)
	}
	return refreshEnv{start(), start(), conn}
}

func (e refreshEnv) signIn(t *testing.T) Tokens {
	t.Helper()
	ctx := context.Background()
	ch, err := e.a.SendOTP(ctx, "127.0.0.1", SendReq{Channel: "email", Destination: uuid.NewString() + "@example.com"})
	if err != nil {
		t.Fatal(err)
	}
	tok, err := e.b.VerifyOTP(ctx, "127.0.0.1", "test", VerifyReq{ChallengeID: ch.ChallengeID, Code: ch.DevCode})
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

func (e refreshEnv) refresh(t *testing.T, s *Service, refresh string, want apperr.Code) Tokens {
	t.Helper()
	tok, err := s.Refresh(context.Background(), "127.0.0.1", "test", refresh)
	if got := codeOf(err); got != want {
		t.Fatalf("refresh: %q (%v), want %q", got, err, want)
	}
	return tok
}

// age makes every rotation look d seconds older.
func (e refreshEnv) age(t *testing.T, seconds int) {
	t.Helper()
	if _, err := e.conn.Exec(`UPDATE app.sessions SET revoked_at = revoked_at - make_interval(secs => $1) WHERE revoked_at IS NOT NULL`, seconds); err != nil {
		t.Fatal(err)
	}
}

func verify(s *Service, token string) apperr.Code {
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest("GET", "/", nil)
	_, err := s.Verify(c, token)
	return codeOf(err)
}

func codeOf(err error) apperr.Code {
	if err == nil {
		return ""
	}
	if e, ok := apperr.As(err); ok {
		return e.Code
	}
	return apperr.Internal
}

func TestRefreshRepeatedAtOnceGivesTheSameSession(t *testing.T) {
	e := newRefreshEnv(t)
	first := e.signIn(t)
	const n = 8
	got := make([]Tokens, n)
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() {
			s := []*Service{e.a, e.b}[i%2]
			tok, err := s.Refresh(context.Background(), "127.0.0.1", "test", first.RefreshToken)
			if err != nil {
				t.Errorf("tab %d: %v", i, err)
			}
			got[i] = tok
		})
	}
	wg.Wait()
	for i, tok := range got {
		if tok.RefreshToken != got[0].RefreshToken || tok.RefreshToken == first.RefreshToken {
			t.Errorf("tab %d got another refresh token than tab 0, or the old one", i)
		}
		if c := verify(e.a, tok.AccessToken); c != "" {
			t.Errorf("tab %d: its access token gives %s", i, c)
		}
	}
	var rows, live int
	if err := e.conn.QueryRow(`SELECT count(*), count(*) FILTER (WHERE revoked_at IS NULL) FROM app.sessions`).Scan(&rows, &live); err != nil {
		t.Fatal(err)
	}
	if rows != 2 || live != 1 {
		t.Errorf("%d session rows, %d live, want 2 and 1", rows, live)
	}
	// The shared session carries on.
	e.refresh(t, e.b, got[0].RefreshToken, "")
}

func TestRefreshReuseEndsTheSessionForGood(t *testing.T) {
	e := newRefreshEnv(t)
	other := e.signIn(t)
	first := e.signIn(t)
	second := e.refresh(t, e.a, first.RefreshToken, "")
	e.age(t, 9)
	e.refresh(t, e.a, first.RefreshToken, "") // still within the grace period
	e.age(t, 2)
	e.refresh(t, e.a, first.RefreshToken, apperr.AuthReuse)
	if c := verify(e.b, second.AccessToken); c != apperr.AuthInvalid {
		t.Errorf("the access token still works after reuse: %q", c)
	}
	e.refresh(t, e.b, second.RefreshToken, apperr.AuthReuse) // the revocation was kept
	if c := verify(e.a, other.AccessToken); c != "" {
		t.Errorf("another session was ended too: %s", c)
	}
	e.refresh(t, e.a, other.RefreshToken, "")
}

func TestRefreshGraceNeedsAnUnusedLiveReplacement(t *testing.T) {
	e := newRefreshEnv(t)
	t.Run("already used", func(t *testing.T) {
		first := e.signIn(t)
		second := e.refresh(t, e.a, first.RefreshToken, "")
		third := e.refresh(t, e.a, second.RefreshToken, "")
		e.refresh(t, e.a, first.RefreshToken, apperr.AuthReuse)
		e.refresh(t, e.a, third.RefreshToken, apperr.AuthReuse)
	})
	t.Run("signed out", func(t *testing.T) {
		first := e.signIn(t)
		second := e.refresh(t, e.a, first.RefreshToken, "")
		c, _ := gin.CreateTestContext(httptest.NewRecorder())
		c.Request = httptest.NewRequest("GET", "/", nil)
		p, err := e.a.Verify(c, second.AccessToken)
		if err != nil {
			t.Fatal(err)
		}
		if err := e.a.Logout(context.Background(), p); err != nil {
			t.Fatal(err)
		}
		e.refresh(t, e.b, first.RefreshToken, apperr.AuthReuse)
		e.refresh(t, e.b, second.RefreshToken, apperr.AuthReuse)
	})
}

// No database: changing the key keeps access tokens signed with the previous one working.
func TestPreviousJWTKeyIsAccepted(t *testing.T) {
	service := func(seed byte, prev ...byte) *Service {
		var cfg config.Config
		cfg.JWT.KID, cfg.JWT.Priv = "k1", ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seed}, 32))
		for _, p := range prev {
			cfg.JWT.PreviousPubs = append(cfg.JWT.PreviousPubs, ed25519.NewKeyFromSeed(bytes.Repeat([]byte{p}, 32)).Public().(ed25519.PublicKey))
		}
		return New(cfg, nil, redisx.NewMemory(), Channels{}, nil, nil, slog.New(slog.DiscardHandler))
	}
	token := func(s *Service) string {
		tok, err := s.sign("r", uuid.New(), uuid.New(), uuid.New(), "standard", uuid.New())
		if err != nil {
			t.Fatal(err)
		}
		return tok.AccessToken
	}
	old, rotated := service(1), service(2, 1)
	for _, c := range []struct {
		name  string
		s     *Service
		token string
		want  apperr.Code
	}{
		{"new key", rotated, token(rotated), ""},
		{"previous key", rotated, token(old), ""},
		{"unknown key", rotated, token(service(3)), apperr.AuthInvalid},
		{"previous key not configured", service(2), token(old), apperr.AuthInvalid},
	} {
		if got := verify(c.s, c.token); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}
