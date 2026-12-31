package auth

import (
	"context"
	"fmt"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"tthoron/backend/internal/pkg/apperr"
	"tthoron/backend/internal/pkg/principal"
	"tthoron/backend/internal/platform/mailer"
)

const goodPassword, otherPassword = "mango-river-boat", "green-hill-station"

func newEmail() string { return uuid.NewString() + "@example.com" }

// code asks for a code for one purpose. Every call comes from another address, clear of the per-IP limit.
func code(t *testing.T, s *Service, p Purpose, channel, dest string) SendResp {
	t.Helper()
	r, err := s.SendOTP(context.Background(), uuid.NewString(), SendReq{Channel: channel, Destination: dest, Purpose: p})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func signUp(t *testing.T, s *Service, channel, dest, pw string) (Tokens, error) {
	t.Helper()
	c := code(t, s, PurposeSignUp, channel, dest)
	return s.SignUp(context.Background(), "127.0.0.1", "test", SignUpReq{ChallengeID: c.ChallengeID, Code: c.DevCode, Password: pw, DisplayName: strings.Repeat("আ", 70)})
}

func reset(t *testing.T, s *Service, channel, dest, pw string) (Tokens, error) {
	t.Helper()
	c := code(t, s, PurposeReset, channel, dest)
	return s.ResetPassword(context.Background(), "127.0.0.1", "test", ResetReq{ChallengeID: c.ChallengeID, Code: c.DevCode, Password: pw})
}

func login(s *Service, id, pw string) (Tokens, error) {
	return s.Login(context.Background(), "127.0.0.1", "test", LoginReq{Identifier: id, Password: pw})
}

func who(t *testing.T, s *Service, token string) principal.Principal {
	t.Helper()
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest("GET", "/", nil)
	p, err := s.Verify(c, token)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func want(t *testing.T, what string, err error, code apperr.Code) {
	t.Helper()
	if got := codeOf(err); got != code {
		t.Errorf("%s: %q (%v), want %q", what, got, err, code)
	}
}

type outbox struct {
	mu   sync.Mutex
	sent []mailer.Message
}

func (o *outbox) Send(_ context.Context, m mailer.Message) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.sent = append(o.sent, m)
	return nil
}

func (o *outbox) notices(to string) (n int) {
	o.mu.Lock()
	defer o.mu.Unlock()
	for _, m := range o.sent {
		if m.To == to && strings.Contains(m.Subject, "password was changed") {
			n++
		}
	}
	return n
}

func TestPasswordFlows(t *testing.T) {
	e := newRefreshEnv(t)
	mail := &outbox{}
	e.a.ch.Mail, e.b.ch.Mail = mail, mail
	ctx := context.Background()

	t.Run("sign up and log in", func(t *testing.T) {
		email := newEmail()
		_, err := login(e.a, email, goodPassword)
		want(t, "log in before sign-up", err, apperr.PasswordInvalid)
		tok, err := signUp(t, e.a, "email", email, goodPassword)
		want(t, "sign up", err, "")
		if !tok.IsNewUser {
			t.Error("sign-up: not a new user")
		}
		me := who(t, e.b, tok.AccessToken).UserID
		in, err := login(e.b, " "+strings.ToUpper(email)+" ", goodPassword)
		want(t, "log in", err, "")
		if in.IsNewUser || who(t, e.a, in.AccessToken).UserID != me {
			t.Error("log in: another account")
		}
		_, err = login(e.a, email, otherPassword)
		want(t, "wrong password", err, apperr.PasswordInvalid)
		_, err = signUp(t, e.a, "email", email, otherPassword)
		want(t, "sign up again", err, apperr.Conflict)
		_, err = login(e.a, email, goodPassword)
		want(t, "the first password still works", err, "")
		var name, hash string
		if err := e.conn.QueryRow(`SELECT display_name, hash FROM app.users JOIN app.user_passwords ON user_id = id WHERE email = $1`, email).Scan(&name, &hash); err != nil {
			t.Fatal(err)
		}
		if name != strings.Repeat("আ", 60) || !strings.HasPrefix(hash, "$argon2id$") {
			t.Errorf("stored name %q, hash %q", name, hash)
		}
		if n := mail.notices(email); n != 0 {
			t.Errorf("%d notices for a new account, want 0", n)
		}
	})

	t.Run("phone", func(t *testing.T) {
		_, err := signUp(t, e.a, "whatsapp", "01712345678", goodPassword)
		want(t, "sign up by WhatsApp", err, "")
		for _, id := range []string{"01712345678", "+8801712345678", "01712-345678"} {
			_, err = login(e.a, id, goodPassword)
			want(t, "log in as "+id, err, "")
		}
		_, err = login(e.a, "12345", goodPassword)
		want(t, "bad number", err, apperr.Validation)
		_, err = login(e.a, " ", goodPassword)
		want(t, "no identifier", err, apperr.Validation)
	})

	t.Run("account that used codes", func(t *testing.T) {
		email := newEmail()
		c := code(t, e.a, PurposeSignIn, "email", email)
		first, err := e.a.VerifyOTP(ctx, "127.0.0.1", "test", VerifyReq{ChallengeID: c.ChallengeID, Code: c.DevCode})
		want(t, "sign in by code", err, "")
		p := who(t, e.a, first.AccessToken)
		want(t, "change without a password", e.a.ChangePassword(ctx, p, "", goodPassword), apperr.ConflictState)
		_, err = login(e.a, email, "")
		want(t, "log in without a password", err, apperr.PasswordInvalid)
		tok, err := signUp(t, e.a, "email", email, goodPassword)
		want(t, "sign up", err, "")
		if tok.IsNewUser || who(t, e.a, tok.AccessToken).UserID != p.UserID {
			t.Error("sign-up made a second account")
		}
		if n := mail.notices(email); n != 1 {
			t.Errorf("%d notices, want 1", n)
		}
		_, err = login(e.a, email, goodPassword)
		want(t, "log in", err, "")
	})

	t.Run("reset ends every session", func(t *testing.T) {
		email := newEmail()
		old, err := signUp(t, e.a, "email", email, goodPassword)
		want(t, "sign up", err, "")
		now, err := reset(t, e.b, "email", email, otherPassword)
		want(t, "reset", err, "")
		if c := verify(e.a, old.AccessToken); c != apperr.AuthInvalid {
			t.Errorf("the old access token still works: %q", c)
		}
		e.refresh(t, e.a, old.RefreshToken, apperr.AuthReuse)
		if c := verify(e.a, now.AccessToken); c != "" {
			t.Errorf("the new session doesn't work: %s", c)
		}
		e.refresh(t, e.a, now.RefreshToken, "")
		_, err = login(e.a, email, goodPassword)
		want(t, "old password", err, apperr.PasswordInvalid)
		_, err = login(e.a, email, otherPassword)
		want(t, "new password", err, "")
		if n := mail.notices(email); n != 1 {
			t.Errorf("%d notices, want 1", n)
		}
		stranger := newEmail()
		_, err = reset(t, e.a, "email", stranger, goodPassword)
		want(t, "reset without an account", err, apperr.NotFound)
		var n int
		if err := e.conn.QueryRow(`SELECT count(*) FROM app.users WHERE email = $1`, stranger).Scan(&n); err != nil || n != 0 {
			t.Errorf("a refused reset made an account: %d %v", n, err)
		}
	})

	t.Run("change keeps only this session", func(t *testing.T) {
		email := newEmail()
		here, err := signUp(t, e.a, "email", email, goodPassword)
		want(t, "sign up", err, "")
		there, err := login(e.b, email, goodPassword)
		want(t, "log in elsewhere", err, "")
		p := who(t, e.a, here.AccessToken)
		want(t, "wrong current password", e.a.ChangePassword(ctx, p, otherPassword, otherPassword), apperr.PasswordInvalid)
		want(t, "same password", e.a.ChangePassword(ctx, p, goodPassword, goodPassword), apperr.Validation)
		want(t, "weak password", e.a.ChangePassword(ctx, p, goodPassword, "password123"), apperr.Validation)
		want(t, "change", e.a.ChangePassword(ctx, p, goodPassword, otherPassword), "")
		if c := verify(e.b, here.AccessToken); c != "" {
			t.Errorf("this session ended: %s", c)
		}
		e.refresh(t, e.b, here.RefreshToken, "")
		if c := verify(e.b, there.AccessToken); c != apperr.AuthInvalid {
			t.Errorf("the other session still works: %q", c)
		}
		e.refresh(t, e.b, there.RefreshToken, apperr.AuthReuse)
		_, err = login(e.a, email, otherPassword)
		want(t, "new password", err, "")
		if n := mail.notices(email); n != 1 {
			t.Errorf("%d notices, want 1", n)
		}
	})

	t.Run("a code works for one purpose, and a refused password keeps it", func(t *testing.T) {
		email := newEmail()
		_, err := signUp(t, e.a, "email", email, goodPassword)
		want(t, "sign up", err, "")
		in := code(t, e.a, PurposeSignIn, "email", email)
		_, err = e.a.ResetPassword(ctx, "127.0.0.1", "test", ResetReq{ChallengeID: in.ChallengeID, Code: in.DevCode, Password: otherPassword})
		want(t, "reset with a sign-in code", err, apperr.OTPInvalid)
		_, _, err = e.a.CheckOTP(ctx, PurposeAdmin, in.ChallengeID, in.DevCode)
		want(t, "admin sign-in with a customer's code", err, apperr.OTPInvalid)
		_, err = e.a.VerifyOTP(ctx, "127.0.0.1", "test", VerifyReq{ChallengeID: in.ChallengeID, Code: in.DevCode})
		want(t, "the code still signs in", err, "")

		r := code(t, e.a, PurposeReset, "email", email)
		_, err = e.a.VerifyOTP(ctx, "127.0.0.1", "test", VerifyReq{ChallengeID: r.ChallengeID, Code: r.DevCode})
		want(t, "sign in with a reset code", err, apperr.OTPInvalid)
		req := ResetReq{ChallengeID: r.ChallengeID, Code: r.DevCode, Password: "12345678"}
		_, err = e.a.ResetPassword(ctx, "127.0.0.1", "test", req)
		want(t, "weak password", err, apperr.Validation)
		req.Password = otherPassword
		_, err = e.a.ResetPassword(ctx, "127.0.0.1", "test", req)
		want(t, "same code, better password", err, "")
		_, err = e.a.ResetPassword(ctx, "127.0.0.1", "test", req)
		want(t, "the code again", err, apperr.OTPInvalid)
	})

	t.Run("suspended", func(t *testing.T) {
		email := newEmail()
		_, err := signUp(t, e.a, "email", email, goodPassword)
		want(t, "sign up", err, "")
		if _, err := e.conn.Exec(`UPDATE app.users SET status = 'suspended' WHERE email = $1`, email); err != nil {
			t.Fatal(err)
		}
		_, err = login(e.a, email, otherPassword)
		want(t, "wrong password doesn't reveal it", err, apperr.PasswordInvalid)
		_, err = login(e.a, email, goodPassword)
		want(t, "log in", err, apperr.Suspended)
		_, err = reset(t, e.a, "email", email, otherPassword)
		want(t, "reset", err, apperr.Suspended)
		if _, err := e.conn.Exec(`UPDATE app.users SET status = 'active' WHERE email = $1`, email); err != nil {
			t.Fatal(err)
		}
		_, err = login(e.a, email, goodPassword)
		want(t, "the refused reset changed nothing", err, "")
	})

	t.Run("attempts are limited per account", func(t *testing.T) {
		email := newEmail()
		_, err := signUp(t, e.a, "email", email, goodPassword)
		want(t, "sign up", err, "")
		limited := false
		for range 2*loginPerAccount + 1 { // the 15-minute window may turn over once
			if _, err := e.a.Login(ctx, uuid.NewString(), "test", LoginReq{Identifier: email, Password: "wrong"}); codeOf(err) == apperr.RateLimited {
				limited = true
				break
			}
		}
		if !limited {
			t.Error("wrong passwords were never limited")
		}
		c := code(t, e.a, PurposeSignIn, "email", email)
		_, err = e.a.VerifyOTP(ctx, "127.0.0.1", "test", VerifyReq{ChallengeID: c.ChallengeID, Code: c.DevCode})
		want(t, "a code still signs in", err, "")
	})
}

// Whatever runs at the same moment as a reset, only the session that the reset opened may be left.
func TestResetLeavesNoOtherSession(t *testing.T) {
	e := newRefreshEnv(t)
	for round := range 12 {
		email := newEmail()
		stolen, err := signUp(t, e.a, "email", email, goodPassword)
		want(t, "sign up", err, "")
		c := code(t, e.a, PurposeReset, "email", email)
		var wg sync.WaitGroup
		var mine Tokens
		done := make(chan struct{})
		wg.Go(func() {
			defer close(done)
			var err error
			mine, err = e.b.ResetPassword(context.Background(), "127.0.0.1", "test", ResetReq{ChallengeID: c.ChallengeID, Code: c.DevCode, Password: otherPassword})
			want(t, fmt.Sprintf("round %d: reset", round), err, "")
		})
		wg.Go(func() { // the thief keeps renewing
			tok := stolen
			for left := 5; left > 0; { // stop a few renewals after the reset, so that a survivor is counted below
				select {
				case <-done:
					left--
				default:
				}
				next, err := e.a.Refresh(context.Background(), "203.0.113.9", "thief", tok.RefreshToken)
				if err != nil {
					want(t, "thief's renewal", err, apperr.AuthReuse)
					return
				}
				tok = next
			}
		})
		wg.Go(func() { // and logs in with the old password
			for range 3 {
				if _, err := e.a.Login(context.Background(), "203.0.113.9", "thief", LoginReq{Identifier: email, Password: goodPassword}); err != nil {
					want(t, "thief's login", err, apperr.PasswordInvalid)
				}
			}
		})
		wg.Wait()
		var live int
		if err := e.conn.QueryRow(`SELECT count(DISTINCT s.family_id) FROM app.sessions s JOIN app.users u ON u.id = s.user_id
			WHERE u.email = $1 AND s.revoked_at IS NULL`, email).Scan(&live); err != nil {
			t.Fatal(err)
		}
		if live != 1 {
			t.Errorf("round %d: %d live sessions after the reset, want 1", round, live)
		}
		e.refresh(t, e.a, mine.RefreshToken, "")
	}
}
