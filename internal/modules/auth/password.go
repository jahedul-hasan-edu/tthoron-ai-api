package auth

import (
	"context"
	"strings"
	"time"

	"github.com/google/uuid"

	"tthoron/backend/internal/pkg/apperr"
	"tthoron/backend/internal/pkg/password"
	"tthoron/backend/internal/pkg/principal"
	"tthoron/backend/internal/platform/mailer"
)

// Passwords are optional: an account can have one, sign in with codes, or both. Setting one always needs proof:
// a code sent to the account's email or phone (sign-up, reset), or the current password (change).

const (
	loginPerAccount = 10 // password attempts per account per 15 minutes; signing in with a code still works
	loginPerIP      = 100
)

type SignUpReq struct {
	ChallengeID string `json:"challenge_id"`
	Code        string `json:"code"`
	Password    string `json:"password"`
	DisplayName string `json:"display_name,omitempty"`
	DeviceID    string `json:"device_id"`
}

// SignUp creates an account with a password. An account that so far only used codes gets the password instead.
func (s *Service) SignUp(ctx context.Context, ip, ua string, req SignUpReq) (Tokens, error) {
	channel, dest, hash, err := s.proveAndHash(ctx, PurposeSignUp, req.ChallengeID, req.Code, req.Password)
	if err != nil {
		return Tokens{}, err
	}
	var out Tokens
	var u account
	var found bool
	err = s.db.WithTx(ctx, func(ctx context.Context) (err error) {
		if u, found, err = s.findAccount(ctx, channel, dest); err != nil {
			return err
		}
		if !found {
			if u, err = s.createAccount(ctx, channel, dest, req.DisplayName); err != nil {
				return err
			}
		}
		res := s.db.Conn(ctx).Exec(`INSERT INTO app.user_passwords (user_id, hash) VALUES (?, ?) ON CONFLICT DO NOTHING`, u.ID, hash)
		if res.Error != nil {
			return res.Error
		}
		if res.RowsAffected == 0 {
			// Not a leak: the caller has just proved that the address is theirs.
			return apperr.New(apperr.Conflict, "You already have an account. Log in, or reset your password.", map[string]any{"reason": "account_exists"})
		}
		out, err = s.newSession(ctx, u, req.DeviceID, ip, ua)
		return err
	})
	if err != nil {
		return Tokens{}, err
	}
	out.IsNewUser = !found
	if found {
		s.notifyPassword(ctx, u)
	}
	return out, nil
}

type LoginReq struct {
	Identifier string `json:"identifier"` // email or mobile number
	Password   string `json:"password"`
	DeviceID   string `json:"device_id"`
}

// Login signs in with a password. A wrong password, an unknown account and an account without a password
// give the same answer in the same time.
func (s *Service) Login(ctx context.Context, ip, ua string, req LoginReq) (Tokens, error) {
	channel, wrong := "sms", apperr.New(apperr.PasswordInvalid, "That number or password isn't right.")
	if strings.Contains(req.Identifier, "@") {
		channel, wrong = "email", apperr.New(apperr.PasswordInvalid, "That email or password isn't right.")
	}
	if strings.TrimSpace(req.Identifier) == "" {
		return Tokens{}, apperr.New(apperr.Validation, "enter your email address or mobile number")
	}
	dest, err := normalize(channel, req.Identifier)
	if err != nil {
		return Tokens{}, err
	}
	if err := s.limit(ctx, "pw:ip:"+ip, loginPerIP, time.Hour); err != nil {
		return Tokens{}, err
	}
	if err := s.limit(ctx, "pw:acct:"+dest, loginPerAccount, 15*time.Minute); err != nil {
		return Tokens{}, err
	}
	var row struct {
		ID   uuid.UUID
		Hash string
	}
	if err := s.db.Conn(ctx).Raw(`SELECT u.id, p.hash FROM app.users u JOIN app.user_passwords p ON p.user_id = u.id
		WHERE u.`+contactColumn(channel)+` = ? AND u.deleted_at IS NULL`, dest).Scan(&row).Error; err != nil {
		return Tokens{}, err
	}
	ok, err := password.Verify(ctx, row.Hash, req.Password)
	if err != nil {
		return Tokens{}, err
	}
	if !ok {
		return Tokens{}, wrong
	}
	var out Tokens
	err = s.db.WithTx(ctx, func(ctx context.Context) error {
		u, err := s.lockAccount(ctx, row.ID, "SHARE")
		if err != nil {
			return err
		}
		// Checking the password took a moment: it must still be the account's password.
		hash, err := s.passwordHash(ctx, u.ID)
		if err != nil {
			return err
		}
		if hash != row.Hash {
			return wrong
		}
		out, err = s.newSession(ctx, u, req.DeviceID, ip, ua)
		return err
	})
	if err != nil {
		return Tokens{}, err
	}
	return out, nil
}

type ResetReq struct {
	ChallengeID string `json:"challenge_id"`
	Code        string `json:"code"`
	Password    string `json:"password"`
	DeviceID    string `json:"device_id"`
}

// ResetPassword sets a password with a code instead of the current one, ends every session of the account and
// signs in here. An account that so far only used codes gets its first password this way.
func (s *Service) ResetPassword(ctx context.Context, ip, ua string, req ResetReq) (Tokens, error) {
	channel, dest, hash, err := s.proveAndHash(ctx, PurposeReset, req.ChallengeID, req.Code, req.Password)
	if err != nil {
		return Tokens{}, err
	}
	var out Tokens
	var u account
	var ended []uuid.UUID
	err = s.db.WithTx(ctx, func(ctx context.Context) (err error) {
		var found bool
		if u, found, err = s.findAccount(ctx, channel, dest); err != nil {
			return err
		}
		if !found {
			return apperr.New(apperr.NotFound, "There's no account here yet. Sign up instead.", map[string]any{"reason": "no_account"})
		}
		if err := s.db.Conn(ctx).Exec(`INSERT INTO app.user_passwords (user_id, hash) VALUES (?, ?)
			ON CONFLICT (user_id) DO UPDATE SET hash = excluded.hash, changed_at = now()`, u.ID, hash).Error; err != nil {
			return err
		}
		if ended, err = s.endSessions(ctx, u.ID, uuid.Nil); err != nil {
			return err
		}
		out, err = s.newSession(ctx, u, req.DeviceID, ip, ua)
		return err
	})
	if err != nil {
		return Tokens{}, err
	}
	s.denySessions(ctx, ended)
	s.notifyPassword(ctx, u)
	return out, nil
}

// ChangePassword replaces the password of a signed-in user and ends the account's other sessions.
func (s *Service) ChangePassword(ctx context.Context, p principal.Principal, current, next string) error {
	if err := password.Check(next); err != nil {
		return err
	}
	if err := s.limit(ctx, "pw:change:"+p.UserID.String(), loginPerAccount, 15*time.Minute); err != nil {
		return err
	}
	old, err := s.passwordHash(ctx, p.UserID)
	if err != nil {
		return err
	}
	if old == "" {
		return apperr.New(apperr.ConflictState, "You don't have a password yet. Set one with a code.", map[string]any{"reason": "no_password"})
	}
	ok, err := password.Verify(ctx, old, current)
	if err != nil {
		return err
	}
	if !ok {
		return apperr.New(apperr.PasswordInvalid, "Your current password isn't right.")
	}
	if same, err := password.Verify(ctx, old, next); err != nil {
		return err
	} else if same {
		return apperr.New(apperr.Validation, "Choose a password that's different from the current one.")
	}
	hash, err := password.Hash(ctx, next)
	if err != nil {
		return err
	}
	var u account
	var ended []uuid.UUID
	err = s.db.WithTx(ctx, func(ctx context.Context) (err error) {
		if u, err = s.lockAccount(ctx, p.UserID, "NO KEY UPDATE"); err != nil {
			return err
		}
		res := s.db.Conn(ctx).Exec(`UPDATE app.user_passwords SET hash = ?, changed_at = now() WHERE user_id = ? AND hash = ?`, hash, u.ID, old)
		if res.Error != nil {
			return res.Error
		}
		if res.RowsAffected == 0 {
			return apperr.New(apperr.Conflict, "Your password was just changed somewhere else. Try again.")
		}
		ended, err = s.endSessions(ctx, u.ID, p.SessionID)
		return err
	})
	if err != nil {
		return err
	}
	s.denySessions(ctx, ended)
	s.notifyPassword(ctx, u)
	return nil
}

// proveAndHash checks the new password first, so that a refused one doesn't use up the code.
func (s *Service) proveAndHash(ctx context.Context, purpose Purpose, challengeID, code, pw string) (channel, dest, hash string, err error) {
	if err = password.Check(pw); err != nil {
		return
	}
	if channel, dest, err = s.CheckOTP(ctx, purpose, challengeID, code); err != nil {
		return
	}
	hash, err = password.Hash(ctx, pw)
	return
}

// passwordHash returns the account's hash, or "" when it has no password.
func (s *Service) passwordHash(ctx context.Context, userID uuid.UUID) (string, error) {
	var h string
	err := s.db.Conn(ctx).Raw(`SELECT hash FROM app.user_passwords WHERE user_id = ?`, userID).Scan(&h).Error
	return h, err
}

func (s *Service) limit(ctx context.Context, key string, n int, window time.Duration) error {
	ok, ttl, err := s.rdb.Allow(ctx, key, n, window)
	if err != nil {
		return apperr.Wrap(err, "rate limit")
	}
	if !ok {
		return apperr.New(apperr.RateLimited, "Too many attempts. Try again later, or use a code instead.", map[string]any{"retry_after_s": int(ttl.Seconds()) + 1})
	}
	return nil
}

// endSessions revokes the account's sessions except one family. The caller must hold the account's lock (which
// Refresh and Login take too), so that no session being renewed or opened at the same moment is missed, and
// must call denySessions after the transaction.
func (s *Service) endSessions(ctx context.Context, userID, except uuid.UUID) ([]uuid.UUID, error) {
	var rows []struct{ FamilyID uuid.UUID }
	err := s.db.Conn(ctx).Raw(`UPDATE app.sessions SET revoked_at = now()
		WHERE user_id = ? AND revoked_at IS NULL AND family_id <> ? RETURNING family_id`, userID, except).Scan(&rows).Error
	fams := make([]uuid.UUID, len(rows))
	for i, r := range rows {
		fams[i] = r.FamilyID
	}
	return fams, err
}

// denySessions stops the access tokens of ended sessions at once. The sessions are over either way.
func (s *Service) denySessions(ctx context.Context, families []uuid.UUID) {
	ctx = context.WithoutCancel(ctx)
	for _, f := range families {
		if err := s.rdb.Deny(ctx, f.String(), accessTTL); err != nil {
			s.log.Error("deny ended session", "family_id", f, "err", err)
		}
	}
}

// notifyPassword tells the owner by email, in case it wasn't them. It never fails the request.
func (s *Service) notifyPassword(ctx context.Context, u account) {
	s.log.Info("password set", "user_id", u.ID)
	if s.ch.Mail == nil || u.Email == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if err := s.ch.Mail.Send(ctx, mailer.PasswordChangedMessage(*u.Email, "account", uuid.NewString())); err != nil {
		s.log.Error("password notice failed", "user_id", u.ID, "err", err)
	}
}
