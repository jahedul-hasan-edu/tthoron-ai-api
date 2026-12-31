package auth

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/google/uuid"

	"tthoron/backend/internal/pkg/apperr"
	"tthoron/backend/internal/pkg/principal"
	"tthoron/backend/internal/platform/db"
	"tthoron/backend/internal/platform/social"
)

// Sign-in with Google and Facebook. An account is found by the provider's ID for the person. The email only matters
// the first time, and only once it is proven: by the provider that runs the mailbox (Gmail), or by a code. Otherwise
// someone could put another person's address on a Facebook account and get into, or squat on, their account here.

var providerNames = map[string]string{"google": "Google", "facebook": "Facebook"}

type SocialReq struct {
	Provider     string `json:"provider"` // google | facebook
	Token        string `json:"token"`    // Google: the ID token; Facebook: the user access token
	DeviceID     string `json:"device_id"`
	WithoutEmail bool   `json:"without_email"` // the person can't open the mailbox: go on without its address
}

// EmailCheck asks for the code that was sent to the address the provider gave.
type EmailCheck struct {
	SendResp
	Email string `json:"email"`
}

type identity struct{ Provider, Subject, Name string }

// SocialSignIn signs in with a provider's token. When the email still needs proof it returns an EmailCheck instead of
// tokens, whether or not an account uses that address, so that the answer doesn't tell.
func (s *Service) SocialSignIn(ctx context.Context, ip, ua string, req SocialReq) (Tokens, *EmailCheck, error) {
	name, ok := providerNames[req.Provider]
	if !ok {
		return Tokens{}, nil, apperr.New(apperr.Validation, "provider must be google or facebook")
	}
	v := s.social[req.Provider]
	if v == nil {
		return Tokens{}, nil, apperr.New(apperr.Validation, name+" sign-in isn't available.")
	}
	if req.Token == "" || len(req.Token) > 8192 {
		return Tokens{}, nil, apperr.New(apperr.Validation, "token is required")
	}
	if err := s.limit(ctx, "social:ip:"+ip, loginPerIP, time.Hour); err != nil {
		return Tokens{}, nil, err
	}
	who, err := v.Verify(ctx, req.Token)
	if errors.Is(err, social.ErrInvalid) {
		s.log.Info("social sign-in refused", "provider", req.Provider, "err", err)
		return Tokens{}, nil, apperr.New(apperr.SocialInvalid, name+" didn't confirm this sign-in. Try again.")
	} else if err != nil {
		s.log.Error("social sign-in failed", "provider", req.Provider, "err", err)
		return Tokens{}, nil, apperr.New(apperr.ProviderDown, name+" sign-in isn't working right now. Try again in a moment, or use a code instead.")
	}
	id := identity{req.Provider, who.Subject, who.Name}
	email := ""
	if !req.WithoutEmail && who.Email != "" {
		email, _ = normalize("email", who.Email) // an unusable address counts as none
	}
	if email != "" && !who.EmailProven {
		_, known, err := s.identityOwner(ctx, id)
		if err != nil {
			return Tokens{}, nil, err
		}
		if !known {
			ch, err := s.SendOTP(ctx, ip, SendReq{Channel: "email", Destination: email, Purpose: PurposeSocial,
				extra: map[string]string{"provider": id.Provider, "subject": id.Subject, "name": id.Name}})
			return Tokens{}, &EmailCheck{ch, email}, err
		}
	}
	t, err := s.signInAs(ctx, ip, ua, id, email, req.DeviceID)
	return t, nil, err
}

type SocialConfirmReq struct {
	ChallengeID string `json:"challenge_id"`
	Code        string `json:"code"`
	DeviceID    string `json:"device_id"`
}

// SocialConfirm finishes a sign-in that had to prove its email.
func (s *Service) SocialConfirm(ctx context.Context, ip, ua string, req SocialConfirmReq) (Tokens, error) {
	h, err := s.checkCode(ctx, PurposeSocial, req.ChallengeID, req.Code)
	if err != nil {
		return Tokens{}, err
	}
	return s.signInAs(ctx, ip, ua, identity{h["provider"], h["subject"], h["name"]}, h["dest"], req.DeviceID)
}

// signInAs signs in the account of a verified identity. On the first sign-in the identity joins the account that
// uses provenEmail, or gets a new account ("" = one without an email).
func (s *Service) signInAs(ctx context.Context, ip, ua string, id identity, provenEmail, device string) (out Tokens, err error) {
	for try := range 2 {
		linked := uuid.Nil
		err = s.db.WithTx(ctx, func(ctx context.Context) error {
			u, known, err := s.identityAccount(ctx, id)
			if err != nil {
				return err
			}
			isNew := false
			if !known {
				if provenEmail != "" {
					if u, known, err = s.findAccount(ctx, "email", provenEmail); err != nil {
						return err
					}
				}
				if isNew = !known; isNew {
					channel := ""
					if provenEmail != "" {
						channel = "email"
					}
					if u, err = s.createAccount(ctx, channel, provenEmail, id.Name); err != nil {
						return err
					}
				}
				if err := s.db.Conn(ctx).Exec(`INSERT INTO app.user_identities (provider, subject, user_id) VALUES (?, ?, ?)`, id.Provider, id.Subject, u.ID).Error; err != nil {
					if db.IsUnique(err, "") {
						return errRaced
					}
					return err
				}
				linked = u.ID
			}
			out, err = s.newSession(ctx, u, device, ip, ua)
			out.IsNewUser = isNew
			return err
		})
		if err == nil && linked != uuid.Nil {
			s.log.Info("social account linked", "provider", id.Provider, "user_id", linked, "new_user", out.IsNewUser)
		}
		// A double tap: the other request has just made the account, so the second try finds it.
		if e, ok := apperr.As(err); try > 0 || !ok || e.Code != apperr.Conflict {
			break
		}
	}
	if err != nil {
		return Tokens{}, err
	}
	return out, nil
}

var errRaced = apperr.New(apperr.Conflict, "This sign-in is already in progress. Try again.")

func (s *Service) identityOwner(ctx context.Context, id identity) (owner uuid.UUID, known bool, err error) {
	var row struct{ UserID uuid.UUID }
	res := s.db.Conn(ctx).Raw(`SELECT user_id FROM app.user_identities WHERE provider = ? AND subject = ?`, id.Provider, id.Subject).Scan(&row)
	return row.UserID, res.RowsAffected > 0, res.Error
}

// identityAccount returns the account that the identity signs in to, locked for opening a session.
func (s *Service) identityAccount(ctx context.Context, id identity) (u account, known bool, err error) {
	owner, known, err := s.identityOwner(ctx, id)
	if err != nil || !known {
		return u, false, err
	}
	if u, err = s.lockAccount(ctx, owner, "SHARE"); err != nil {
		return u, false, err
	}
	// The lock may have waited for a request that unlinked this identity.
	if again, still, err := s.identityOwner(ctx, id); err != nil {
		return u, false, err
	} else if !still || again != owner {
		return u, false, errRaced
	}
	return u, true, nil
}

// Unlink removes a provider from the user's account and ends the account's other sessions, which may have been
// opened with it. The last way to sign in can't be removed.
func (s *Service) Unlink(ctx context.Context, p principal.Principal, provider string) error {
	var ended []uuid.UUID
	err := s.db.WithTx(ctx, func(ctx context.Context) error {
		u, err := s.lockAccount(ctx, p.UserID, "NO KEY UPDATE")
		if err != nil {
			return err
		}
		res := s.db.Conn(ctx).Exec(`DELETE FROM app.user_identities WHERE user_id = ? AND provider = ?`, u.ID, provider)
		if res.Error != nil {
			return res.Error
		}
		if res.RowsAffected == 0 {
			return apperr.New(apperr.NotFound, "not found")
		}
		var canSignIn bool
		if err := s.db.Conn(ctx).Raw(`SELECT email IS NOT NULL OR phone_e164 IS NOT NULL
			OR EXISTS (SELECT 1 FROM app.user_identities i WHERE i.user_id = u.id) FROM app.users u WHERE id = ?`, u.ID).Row().Scan(&canSignIn); err != nil {
			return err
		}
		if !canSignIn {
			return apperr.New(apperr.ConflictState, "Add an email address or phone number first, or you couldn't sign in again.", map[string]any{"reason": "last_sign_in"})
		}
		ended, err = s.endSessions(ctx, u.ID, p.SessionID)
		return err
	})
	if err != nil {
		return err
	}
	s.log.Info("social account unlinked", "provider", provider, "user_id", p.UserID)
	s.denySessions(ctx, ended)
	return nil
}

// ── Adding an email or phone number to an account that lacks one ──────────

// contactPurpose ties a code to the user who asked for it.
func contactPurpose(user uuid.UUID) Purpose { return Purpose("contact:" + user.String()) }

func errHasContact(channel string) error {
	what := "a phone number"
	if channel == "email" {
		what = "an email address"
	}
	return apperr.New(apperr.ConflictState, "Your account already has "+what+".", map[string]any{"reason": "contact_exists"})
}

func (s *Service) SendContactCode(ctx context.Context, ip string, p principal.Principal, req SendReq) (SendResp, error) {
	if !slices.Contains(channelOrder, req.Channel) {
		return SendResp{}, apperr.New(apperr.Validation, "channel must be email, sms or whatsapp")
	}
	var has bool
	if err := s.db.Conn(ctx).Raw(`SELECT `+contactColumn(req.Channel)+` IS NOT NULL FROM app.users WHERE id = ?`, p.UserID).Row().Scan(&has); err != nil {
		return SendResp{}, err
	}
	if has {
		return SendResp{}, errHasContact(req.Channel)
	}
	req.Purpose = contactPurpose(p.UserID)
	return s.SendOTP(ctx, ip, req)
}

// AddContact stores the email or phone number that the code went to. It never replaces one: with a stolen session,
// that would be enough to take the account over.
func (s *Service) AddContact(ctx context.Context, p principal.Principal, challengeID, code string) error {
	channel, dest, err := s.CheckOTP(ctx, contactPurpose(p.UserID), challengeID, code)
	if err != nil {
		return err
	}
	col := contactColumn(channel)
	res := s.db.Conn(ctx).Exec(`UPDATE app.users SET `+col+` = ?, updated_at = now() WHERE id = ? AND `+col+` IS NULL AND deleted_at IS NULL`, dest, p.UserID)
	if db.IsUnique(res.Error, "") {
		return apperr.New(apperr.Conflict, "Another account already uses this. Sign in to that account instead.", map[string]any{"reason": "contact_taken"})
	}
	if res.Error == nil && res.RowsAffected == 0 {
		return errHasContact(channel)
	}
	return res.Error
}
