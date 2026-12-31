package auth

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/google/uuid"

	"tthoron/backend/internal/pkg/apperr"
	"tthoron/backend/internal/platform/social"
)

// people is a provider that knows some tokens.
type people map[string]social.Identity

func (p people) Verify(_ context.Context, token string) (social.Identity, error) {
	if token == "outage" {
		return social.Identity{}, errors.New("HTTP 500")
	}
	id, ok := p[token]
	if !ok {
		return id, fmt.Errorf("%w: test", social.ErrInvalid)
	}
	return id, nil
}

var lastIP atomic.Uint32

func newIP() string { // clear of the per-IP limits
	n := lastIP.Add(1)
	return fmt.Sprintf("10.0.%d.%d", n>>8&255, n&255)
}

type socialEnv struct {
	refreshEnv
	google, facebook people
}

func newSocialEnv(t *testing.T) socialEnv {
	e := socialEnv{newRefreshEnv(t), people{}, people{}}
	e.a.social = map[string]social.Verifier{"google": e.google, "facebook": e.facebook}
	e.b.social = e.a.social
	return e
}

func (e socialEnv) in(s *Service, provider, token string) (Tokens, *EmailCheck, error) {
	return s.SocialSignIn(context.Background(), newIP(), "test", SocialReq{Provider: provider, Token: token})
}

// direct is a sign-in that must not ask for a code.
func (e socialEnv) direct(t *testing.T, provider, token string) Tokens {
	t.Helper()
	tok, check, err := e.in(e.a, provider, token)
	if err != nil || check != nil {
		t.Fatalf("%s sign-in: check %v, error %v", provider, check, err)
	}
	return tok
}

func (e socialEnv) count(t *testing.T, sql string, args ...any) (n int) {
	t.Helper()
	if err := e.conn.QueryRow(sql, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestSocialFlows(t *testing.T) {
	e := newSocialEnv(t)
	ctx := context.Background()
	confirm := func(c *EmailCheck, code string) (Tokens, error) {
		return e.b.SocialConfirm(ctx, newIP(), "test", SocialConfirmReq{ChallengeID: c.ChallengeID, Code: code})
	}

	t.Run("a Gmail address needs no code", func(t *testing.T) {
		mail := "g" + uuid.NewString() + "@gmail.com"
		e.google["new"] = social.Identity{Subject: "g-new", Name: " Rahim ", Email: strings.ToUpper(mail), EmailProven: true}
		first := e.direct(t, "google", "new")
		p := who(t, e.b, first.AccessToken)
		if !first.IsNewUser || e.count(t, `SELECT count(*) FROM app.users WHERE id = $1 AND email = $2 AND display_name = 'Rahim'`, p.UserID, mail) != 1 {
			t.Error("the new account is wrong")
		}
		// The ID decides, not the email: it is the same person after changing the address.
		e.google["new"] = social.Identity{Subject: "g-new", Email: "other@gmail.com", EmailProven: true}
		again := e.direct(t, "google", "new")
		if again.IsNewUser || who(t, e.b, again.AccessToken).UserID != p.UserID {
			t.Error("the second sign-in opened another account")
		}

		// It joins the account that already uses the address, and that keeps its password.
		mail = "g" + uuid.NewString() + "@gmail.com"
		had, err := signUp(t, e.a, "email", mail, goodPassword)
		want(t, "sign up", err, "")
		e.google["had"] = social.Identity{Subject: "g-had", Email: mail, EmailProven: true}
		joined := e.direct(t, "google", "had")
		if joined.IsNewUser || who(t, e.b, joined.AccessToken).UserID != who(t, e.b, had.AccessToken).UserID {
			t.Error("Google didn't join the account with this address")
		}
		_, err = login(e.a, mail, goodPassword)
		want(t, "password after linking", err, "")
	})

	t.Run("another address needs a code", func(t *testing.T) {
		mail := newEmail()
		victim, err := signUp(t, e.a, "email", mail, goodPassword)
		want(t, "sign up", err, "")
		owner := who(t, e.a, victim.AccessToken).UserID
		// Someone puts that address on their own Facebook account.
		e.facebook["thief"] = social.Identity{Subject: "f-thief", Name: "Thief", Email: mail}
		tok, check, err := e.in(e.a, "facebook", "thief")
		if err != nil || check == nil || tok != (Tokens{}) || check.Email != mail {
			t.Fatalf("no code was asked for: %+v %+v %v", tok, check, err)
		}
		wrong := "000000"
		if check.DevCode == wrong {
			wrong = "000001"
		}
		_, err = confirm(check, wrong)
		want(t, "wrong code", err, apperr.OTPInvalid)
		_, err = e.a.VerifyOTP(ctx, newIP(), "test", VerifyReq{ChallengeID: check.ChallengeID, Code: check.DevCode})
		want(t, "as a sign-in code", err, apperr.OTPInvalid)
		if n := e.count(t, `SELECT count(*) FROM app.user_identities WHERE subject = 'f-thief'`); n != 0 {
			t.Error("linked without a code")
		}
		// Going on without the address gives them an account of their own.
		tok, check, err = e.a.SocialSignIn(ctx, newIP(), "test", SocialReq{Provider: "facebook", Token: "thief", WithoutEmail: true})
		if err != nil || check != nil || !tok.IsNewUser || who(t, e.a, tok.AccessToken).UserID == owner {
			t.Errorf("without the address: %+v %+v %v", tok, check, err)
		}
		if n := e.count(t, `SELECT count(*) FROM app.users WHERE id = $1 AND email IS NULL AND phone_e164 IS NULL AND display_name = 'Thief'`, who(t, e.a, tok.AccessToken).UserID); n != 1 {
			t.Error("the account without an address is wrong")
		}
		// From now on Facebook signs in to that account and asks nothing.
		if e.direct(t, "facebook", "thief").IsNewUser {
			t.Error("a second account")
		}

		// The owner can prove the address, and joins their account.
		e.facebook["owner"] = social.Identity{Subject: "f-owner", Email: mail}
		_, check, err = e.in(e.a, "facebook", "owner")
		want(t, "owner", err, "")
		tok, err = confirm(check, check.DevCode)
		want(t, "owner's code", err, "")
		if tok.IsNewUser || who(t, e.a, tok.AccessToken).UserID != owner {
			t.Error("the owner didn't join their account")
		}
		_, err = confirm(check, check.DevCode)
		want(t, "the code again", err, apperr.OTPInvalid)

		// An address without an account gets the same answer, then a new account with it.
		mail = newEmail()
		e.facebook["fresh"] = social.Identity{Subject: "f-fresh", Email: mail}
		_, check, err = e.in(e.a, "facebook", "fresh")
		want(t, "fresh", err, "")
		if n := e.count(t, `SELECT count(*) FROM app.users WHERE email = $1`, mail); n != 0 {
			t.Error("an account was made before the code")
		}
		tok, err = confirm(check, check.DevCode)
		want(t, "fresh code", err, "")
		if !tok.IsNewUser || e.count(t, `SELECT count(*) FROM app.users WHERE email = $1`, mail) != 1 {
			t.Error("no new account with the address")
		}
	})

	t.Run("refused", func(t *testing.T) {
		_, _, err := e.in(e.a, "google", "forged")
		want(t, "bad token", err, apperr.SocialInvalid)
		_, _, err = e.in(e.a, "google", "outage")
		want(t, "Google down", err, apperr.ProviderDown)
		_, _, err = e.in(e.a, "google", "")
		want(t, "no token", err, apperr.Validation)
		_, _, err = e.in(e.a, "apple", "x")
		want(t, "unknown provider", err, apperr.Validation)
		off := *e.a
		off.social = nil
		_, _, err = e.in(&off, "google", "new")
		want(t, "not configured", err, apperr.Validation)

		e.facebook["bad"] = social.Identity{Subject: "f-bad", Name: "B"}
		p := who(t, e.a, e.direct(t, "facebook", "bad").AccessToken)
		if _, err := e.conn.Exec(`UPDATE app.users SET status = 'suspended' WHERE id = $1`, p.UserID); err != nil {
			t.Fatal(err)
		}
		_, _, err = e.in(e.a, "facebook", "bad")
		want(t, "suspended", err, apperr.Suspended)
	})

	t.Run("adding a contact, then unlinking", func(t *testing.T) {
		e.facebook["bare"] = social.Identity{Subject: "f-bare", Name: "Bare"}
		here, there := e.direct(t, "facebook", "bare"), e.direct(t, "facebook", "bare")
		p := who(t, e.a, here.AccessToken)
		want(t, "remove the only way in", e.a.Unlink(ctx, p, "facebook"), apperr.ConflictState)
		want(t, "remove one that isn't linked", e.a.Unlink(ctx, p, "google"), apperr.NotFound)

		taken, mail := newEmail(), newEmail()
		_, err := signUp(t, e.a, "email", taken, goodPassword)
		want(t, "sign up", err, "")
		ask := func(who string, dest string) SendResp {
			t.Helper()
			c, err := e.a.SendContactCode(ctx, newIP(), p, SendReq{Channel: "email", Destination: dest})
			want(t, who, err, "")
			return c
		}
		c := ask("code to a taken address", taken)
		want(t, "a taken address", e.b.AddContact(ctx, p, c.ChallengeID, c.DevCode), apperr.Conflict)
		c = ask("code", mail)
		other := p
		other.UserID = uuid.New()
		want(t, "someone else's code", e.b.AddContact(ctx, other, c.ChallengeID, c.DevCode), apperr.OTPInvalid)
		want(t, "add", e.b.AddContact(ctx, p, c.ChallengeID, c.DevCode), "")
		_, err = e.a.SendContactCode(ctx, newIP(), p, SendReq{Channel: "email", Destination: newEmail()})
		want(t, "replace it", err, apperr.ConflictState)
		_, err = e.a.SendContactCode(ctx, newIP(), p, SendReq{Channel: "pigeon", Destination: mail})
		want(t, "unknown channel", err, apperr.Validation)
		c, err = e.a.SendContactCode(ctx, newIP(), p, SendReq{Channel: "whatsapp", Destination: "01812345678"})
		want(t, "phone code", err, "")
		want(t, "add a phone too", e.b.AddContact(ctx, p, c.ChallengeID, c.DevCode), "")
		// The address now signs in to the same account, and can set its first password.
		tok, err := reset(t, e.a, "email", mail, goodPassword)
		want(t, "first password", err, "")
		if who(t, e.a, tok.AccessToken).UserID != p.UserID {
			t.Error("the address belongs to another account")
		}

		// That reset ended both sessions. Unlink from a new one: the others end again.
		if c := verify(e.a, there.AccessToken); c != apperr.AuthInvalid {
			t.Errorf("a session survived the reset: %q", c)
		}
		there = e.direct(t, "facebook", "bare")
		p = who(t, e.a, tok.AccessToken)
		want(t, "unlink", e.a.Unlink(ctx, p, "facebook"), "")
		if a, b := verify(e.b, tok.AccessToken), verify(e.b, there.AccessToken); a != "" || b != apperr.AuthInvalid {
			t.Errorf("after unlinking: this session %q, the other %q", a, b)
		}
		if again := e.direct(t, "facebook", "bare"); !again.IsNewUser {
			t.Error("the removed Facebook account still signs in")
		}
	})
}

// Requests at the same moment must not make two accounts for one person, or leave a session behind an unlink.
func TestSocialRaces(t *testing.T) {
	e := newSocialEnv(t)
	for round := range 8 {
		for _, id := range []social.Identity{{Name: "No address"}, {Email: fmt.Sprintf("race%d@gmail.com", round), EmailProven: true}} {
			id.Subject = uuid.NewString()
			e.google["race"] = id
			users := make([]uuid.UUID, 6)
			var isNew atomic.Int32
			var wg sync.WaitGroup
			for i := range users {
				wg.Go(func() {
					s := e.a
					if i%2 == 1 {
						s = e.b
					}
					tok, check, err := e.in(s, "google", "race")
					if err != nil || check != nil {
						t.Errorf("round %d: %v %v", round, check, err)
						return
					}
					if tok.IsNewUser {
						isNew.Add(1)
					}
					users[i] = who(t, s, tok.AccessToken).UserID
				})
			}
			wg.Wait()
			for _, u := range users {
				if u != users[0] {
					t.Fatalf("round %d: several accounts for one person: %v", round, users)
				}
			}
			if isNew.Load() != 1 {
				t.Errorf("round %d: %d sign-ins say that they made the account", round, isNew.Load())
			}
		}

		// Unlink while the same Google account signs in, now without its address: that must end up in a new account.
		p := who(t, e.a, e.direct(t, "google", "race").AccessToken)
		e.google["race"] = social.Identity{Subject: e.google["race"].Subject}
		var wg sync.WaitGroup
		wg.Go(func() { want(t, "unlink", e.a.Unlink(context.Background(), p, "google"), "") })
		wg.Go(func() {
			for range 4 {
				if _, _, err := e.in(e.b, "google", "race"); err != nil && codeOf(err) != apperr.Conflict {
					t.Errorf("round %d: %v", round, err)
				}
			}
		})
		wg.Wait()
		others := e.count(t, `SELECT count(*) FROM app.sessions WHERE user_id = $1 AND revoked_at IS NULL AND family_id <> $2`, p.UserID, p.SessionID)
		if others != 0 {
			t.Errorf("round %d: %d sessions survived the unlink", round, others)
		}
	}
}
