package admin

import (
	"context"
	"crypto/ed25519"
	"errors"
	"log/slog"
	"os"
	"strings"
	"testing"

	"github.com/google/uuid"

	"tthoron/backend/internal/config"
	"tthoron/backend/internal/platform/db"
	"tthoron/backend/internal/platform/mailer"
	"tthoron/backend/internal/platform/redisx"
)

type outbox struct {
	sent []mailer.Message
	err  error
}

func (o *outbox) Send(_ context.Context, m mailer.Message) error {
	o.sent = append(o.sent, m)
	return o.err
}

// An invitation is emailed with a link to the console; failing to send it only shows in the result.
func TestInvitationEmail(t *testing.T) {
	dsn := os.Getenv("ADMIN_TEST_DSN")
	if dsn == "" {
		t.Skip("ADMIN_TEST_DSN not set")
	}
	var cfg config.Config
	cfg.DB.DSN, cfg.DB.MaxConns = dsn, 2
	cfg.Admin.Priv = ed25519.NewKeyFromSeed(make([]byte, 32))
	cfg.Admin.TOTPKey = make([]byte, 32)
	cfg.Admin.ConsoleOrigins = []string{"https://console.example.com", "https://old.example.com"}
	d, err := db.Open(context.Background(), cfg, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	box := &outbox{}
	s := New(cfg, d, redisx.NewMemory(), nil, box, nil, nil, nil, slog.New(slog.DiscardHandler))
	rollback := errors.New("rollback")
	err = d.WithTx(context.Background(), func(ctx context.Context) error {
		out, err := s.actions["admins.create"].Exec(ctx, &Actor{ID: uuid.New()}, mustJSON(AdminP{Email: " New@Example.com ", DisplayName: "New", Roles: []string{"support"}}), "test")
		if err != nil {
			t.Fatal(err)
		}
		inv := s.actions["admins.create"].after(ctx, out).(invitation)
		if !inv.EmailSent || inv.AdminID == uuid.Nil || inv.SetupURL != "https://console.example.com/setup" || len(box.sent) != 1 {
			t.Fatalf("%+v, %d emails", inv, len(box.sent))
		}
		m := box.sent[0]
		if m.To != "new@example.com" || !strings.Contains(m.Text, inv.SetupURL) || !strings.Contains(m.HTML, `href="`+inv.SetupURL+`"`) {
			t.Errorf("email = %+v", m)
		}
		box.err = errors.New("no")
		if inv := s.invite(ctx, invitation{AdminID: inv.AdminID}).(invitation); inv.EmailSent {
			t.Error("a failed email counts as sent")
		}
		return rollback
	})
	if !errors.Is(err, rollback) {
		t.Fatal(err)
	}
}
