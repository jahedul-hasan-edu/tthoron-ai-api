package auth

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"database/sql"
	"log/slog"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"

	"tthoron/backend/internal/config"
	"tthoron/backend/internal/modules/credit"
	"tthoron/backend/internal/modules/user"
	"tthoron/backend/internal/platform/db"
	"tthoron/backend/internal/platform/redisx"
	"tthoron/backend/migrations"
)

// newDatabase makes an empty database and drops it after the test. Set TEST_DB_DSN to a server where
// the user may create databases:
//
//	TEST_DB_DSN=postgres://… go test ./internal/modules/auth
func newDatabase(t *testing.T) (dsn string, conn *sql.DB) {
	t.Helper()
	base := os.Getenv("TEST_DB_DSN")
	if base == "" {
		t.Skip("TEST_DB_DSN not set")
	}
	ctx := context.Background()
	server, err := pgx.Connect(ctx, base)
	if err != nil {
		t.Fatal(err)
	}
	name := "tthoron_auth_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	if _, err := server.Exec(ctx, "CREATE DATABASE "+name); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := server.Exec(ctx, "DROP DATABASE "+name+" WITH (FORCE)"); err != nil {
			t.Errorf("drop test database %s: %v", name, err)
		}
		_ = server.Close(ctx)
	})
	u, err := url.Parse(base)
	if err != nil {
		t.Fatal(err)
	}
	u.Path = "/" + name
	cc, err := pgx.ParseConfig(u.String())
	if err != nil {
		t.Fatal(err)
	}
	conn = stdlib.OpenDB(*cc)
	t.Cleanup(func() { _ = conn.Close() })
	goose.SetBaseFS(migrations.FS)
	goose.SetLogger(goose.NopLogger())
	if err := goose.SetDialect("postgres"); err != nil {
		t.Fatal(err)
	}
	return u.String(), conn
}

func TestWhatsAppAndSMSShareAnAccount(t *testing.T) {
	dsn, conn := newDatabase(t)
	if err := goose.Up(conn, "."); err != nil {
		t.Fatal(err)
	}
	var cfg config.Config
	cfg.Env, cfg.DB.DSN, cfg.DB.MaxConns = "local", dsn, 2
	cfg.JWT.KID, cfg.JWT.Priv = "k1", ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, 32))
	cfg.OTPPepper = bytes.Repeat([]byte{2}, 32)
	log := slog.New(slog.DiscardHandler)
	ctx := context.Background()
	d, err := db.Open(ctx, cfg, log)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(d.Close)
	s := New(cfg, d, redisx.NewMemory(), Channels{}, nil, user.New(d, credit.New(d), nil), log)

	signIn := func(channel, dest string) (isNew bool) {
		t.Helper()
		ch, err := s.SendOTP(ctx, "127.0.0.1", SendReq{Channel: channel, Destination: dest})
		if err != nil {
			t.Fatal(err)
		}
		tok, err := s.VerifyOTP(ctx, "127.0.0.1", "test", VerifyReq{ChallengeID: ch.ChallengeID, Code: ch.DevCode})
		if err != nil {
			t.Fatal(err)
		}
		return tok.IsNewUser
	}

	for _, c := range []struct{ first, second, number string }{
		{"whatsapp", "sms", "+8801700000001"},
		{"sms", "whatsapp", "+8801700000002"},
	} {
		if !signIn(c.first, c.number) {
			t.Errorf("first sign-in by %s: not a new user", c.first)
		}
		if signIn(c.second, c.number) {
			t.Errorf("%s after %s made a second account", c.second, c.first)
		}
		var byPhone, byEmail int
		if err := conn.QueryRow(`SELECT count(*) FILTER (WHERE phone_e164 = $1 AND email IS NULL), count(*) FILTER (WHERE email = $1)
			FROM app.users`, c.number).Scan(&byPhone, &byEmail); err != nil {
			t.Fatal(err)
		}
		if byPhone != 1 || byEmail != 0 {
			t.Errorf("%s then %s: %d accounts by phone and %d by email, want 1 and 0", c.first, c.second, byPhone, byEmail)
		}
	}
}

// Migration 0013 repairs accounts that WhatsApp sign-in saved with the phone number as email.
func TestWhatsAppPhoneRepair(t *testing.T) {
	_, conn := newDatabase(t)
	if err := goose.UpTo(conn, ".", 12); err != nil {
		t.Fatal(err)
	}
	type contact struct{ email, phone string }
	rows := []struct {
		name          string
		before, after contact
	}{
		{"saved wrongly", contact{email: "+8801700000001"}, contact{phone: "+8801700000001"}},
		{"saved wrongly, number taken", contact{email: "+8801700000002"}, contact{email: "+8801700000002"}},
		{"owner of the taken number", contact{phone: "+8801700000002"}, contact{phone: "+8801700000002"}},
		{"real address", contact{email: "+8801700000003@example.com"}, contact{email: "+8801700000003@example.com"}},
	}
	for _, r := range rows {
		if _, err := conn.Exec(`INSERT INTO app.users (id, display_name, email, phone_e164) VALUES ($1, $2, NULLIF($3, ''), NULLIF($4, ''))`,
			uuid.New(), r.name, r.before.email, r.before.phone); err != nil {
			t.Fatal(err)
		}
	}
	if err := goose.UpTo(conn, ".", 13); err != nil {
		t.Fatal(err)
	}
	for _, r := range rows {
		var got contact
		if err := conn.QueryRow(`SELECT COALESCE(email::text, ''), COALESCE(phone_e164, '') FROM app.users WHERE display_name = $1`, r.name).
			Scan(&got.email, &got.phone); err != nil {
			t.Fatal(err)
		}
		if got != r.after {
			t.Errorf("%s: %+v, want %+v", r.name, got, r.after)
		}
	}
}
