// Package auth implements sign-in by code, password, Google or Facebook, EdDSA access tokens, and rotating refresh
// tokens (01 §4.1).
//
// In local/dev a code is logged and returned as dev_code, so the web client can sign in without a gateway.
// Step-up and Play Integrity are later backlog items.
package auth

import (
	"cmp"
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"math/big"
	"net/mail"
	"regexp"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"

	"tthoron/backend/internal/config"
	"tthoron/backend/internal/pkg/apperr"
	"tthoron/backend/internal/pkg/ids"
	"tthoron/backend/internal/pkg/principal"
	"tthoron/backend/internal/platform/db"
	"tthoron/backend/internal/platform/mailer"
	"tthoron/backend/internal/platform/phone"
	"tthoron/backend/internal/platform/redisx"
	"tthoron/backend/internal/platform/social"
)

const (
	accessTTL      = 15 * time.Minute
	refreshSliding = 30 * 24 * time.Hour
	refreshAbs     = 90 * 24 * time.Hour
	refreshGrace   = 10 * time.Second // a repeated renewal this soon is a second tab or a lost reply, not theft
	otpTTL         = 5 * time.Minute
	otpMaxAttempts = 5
)

// Bootstrapper creates the per-user resources on first sign-in (personal workspace, wallet).
type Bootstrapper interface {
	Bootstrap(ctx context.Context, userID uuid.UUID, displayName string) (workspaceID uuid.UUID, err error)
}

type Service struct {
	cfg    config.Config
	db     *db.DB
	rdb    redisx.Store
	ch     Channels
	boot   Bootstrapper
	log    *slog.Logger
	social map[string]social.Verifier // "google" and "facebook"; missing = that sign-in is off
	pubs   jwt.VerificationKeySet     // the current key, then the previous ones
}

// Channels are the configured OTP delivery adapters; nil means that channel is not configured.
// In local/dev every channel works without an adapter (the code comes back as dev_code).
type Channels struct {
	Mail     mailer.Mailer
	SMS      phone.Sender
	WhatsApp phone.Sender
}

func New(cfg config.Config, d *db.DB, r redisx.Store, ch Channels, soc map[string]social.Verifier, boot Bootstrapper, log *slog.Logger) *Service {
	pubs := jwt.VerificationKeySet{Keys: []jwt.VerificationKey{cfg.JWT.Priv.Public().(ed25519.PublicKey)}}
	for _, k := range cfg.JWT.PreviousPubs {
		pubs.Keys = append(pubs.Keys, k)
	}
	return &Service{cfg: cfg, db: d, rdb: r, ch: ch, social: soc, boot: boot, log: log, pubs: pubs}
}

// ── OTP ───────────────────────────────────────────────────────────────────

// Purpose is what a code was sent for. A code works only for that, so a sign-in code read over someone's
// shoulder or phished from them can't reset a password.
type Purpose string

const (
	PurposeSignIn Purpose = ""
	PurposeSignUp Purpose = "signup"
	PurposeReset  Purpose = "reset"
	PurposeAdmin  Purpose = "admin"
	PurposeSocial Purpose = "social"
)

type SendReq struct {
	Channel     string  `json:"channel"` // email | sms | whatsapp
	Destination string  `json:"destination"`
	Purpose     Purpose `json:"-"` // set by the route

	extra map[string]string // kept with the code, for checkCode
}
type SendResp struct {
	ChallengeID string `json:"challenge_id"`
	ExpiresIn   int    `json:"expires_in"`
	DevCode     string `json:"dev_code,omitempty"` // local/dev only
}

var bdPhone = regexp.MustCompile(`^\+8801[3-9]\d{8}$`)

// Bootstrap creates a new user's personal workspace and wallet, for users created by an admin.
// Call it in the same transaction as the users insert.
func (s *Service) Bootstrap(ctx context.Context, userID uuid.UUID, name string) (uuid.UUID, error) {
	return s.boot.Bootstrap(ctx, userID, name)
}

// Normalize validates and canonicalises a sign-in contact: channel "email" (lower-cased address)
// or "sms" (Bangladeshi mobile in E.164). Admin user management uses it too.
func Normalize(channel, dest string) (string, error) { return normalize(channel, dest) }

func normalize(channel, dest string) (string, error) {
	dest = strings.TrimSpace(dest)
	switch channel {
	case "email":
		a, err := mail.ParseAddress(dest)
		if err != nil || len(a.Address) > 254 {
			return "", apperr.New(apperr.Validation, "enter a valid email address")
		}
		return strings.ToLower(a.Address), nil
	case "sms", "whatsapp":
		d := strings.ReplaceAll(strings.ReplaceAll(dest, " ", ""), "-", "")
		if strings.HasPrefix(d, "01") {
			d = "+88" + d
		}
		if !bdPhone.MatchString(d) { // +880 only at launch: toll-fraud guard
			return "", apperr.New(apperr.Validation, "enter a Bangladeshi mobile number (+8801…)")
		}
		return d, nil
	}
	return "", apperr.New(apperr.Validation, "channel must be email, sms or whatsapp")
}

// LimitCodes counts one code for a destination and an IP address, and refuses it if there were too many. SendOTP
// does this itself; call it when no code is sent but the answer mustn't tell.
func (s *Service) LimitCodes(ctx context.Context, ip, dest string) error {
	for _, lim := range []struct {
		key string
		n   int
		w   time.Duration
	}{{"otp:dest:" + dest, 3, 10 * time.Minute}, {"otp:ip:" + ip, 20, time.Hour}} {
		ok, ttl, err := s.rdb.Allow(ctx, lim.key, lim.n, lim.w)
		if err != nil {
			return apperr.Wrap(err, "rate limit")
		}
		if !ok {
			return apperr.New(apperr.RateLimited, "Too many codes requested. Try again later.",
				map[string]any{"retry_after_s": int(ttl.Seconds())})
		}
	}
	return nil
}

func (s *Service) SendOTP(ctx context.Context, ip string, req SendReq) (SendResp, error) {
	dest, err := normalize(req.Channel, req.Destination)
	if err != nil {
		return SendResp{}, err
	}
	if !s.channelOn(req.Channel) {
		return SendResp{}, apperr.New(apperr.Validation, channelLabel(req.Channel)+" sign-in isn't available right now. "+s.tryOther(req.Channel),
			map[string]any{"alternatives": s.alternatives(req.Channel)})
	}
	if err := s.LimitCodes(ctx, ip, dest); err != nil {
		return SendResp{}, err
	}
	if req.Channel != "email" && !s.cfg.IsLocal() {
		// Global daily cap on paid phone messages: bounds the bill if the per-number/IP limits are farmed.
		ok, _, err := s.rdb.Allow(ctx, "otp:phone:day", s.cfg.Phone.DailyLimit, 24*time.Hour)
		if err != nil {
			return SendResp{}, apperr.Wrap(err, "rate limit")
		}
		if !ok {
			s.log.Error("OTP_PHONE_DAILY_LIMIT reached: SMS/WhatsApp codes paused until the window resets", "limit", s.cfg.Phone.DailyLimit)
			return SendResp{}, apperr.New(apperr.ProviderDown, "Phone sign-in is busy right now. "+s.tryOther(req.Channel),
				map[string]any{"alternatives": s.alternatives(req.Channel)})
		}
	}
	code := sixDigits()
	cid := uuid.NewString()
	key := "otpc:" + cid
	h := map[string]string{"dest": dest, "channel": req.Channel, "purpose": string(req.Purpose), "mac": s.mac(cid, code), "attempts": "0"}
	maps.Copy(h, req.extra)
	if err := s.rdb.PutHash(ctx, key, h, otpTTL); err != nil {
		return SendResp{}, apperr.Wrap(err, "store otp")
	}

	if err := s.deliver(ctx, req.Purpose, req.Channel, dest, code, cid); err != nil {
		if !s.cfg.IsLocal() {
			_ = s.rdb.Del(context.WithoutCancel(ctx), key)
			return SendResp{}, s.deliveryError(req.Channel, cid, err)
		}
		// Local/dev: a real provider was configured but failed; keep going with dev delivery.
		s.log.Warn("otp delivery failed (local: falling back to dev_code)", "channel", req.Channel, "challenge_id", cid, "err", err)
	}

	resp := SendResp{ChallengeID: cid, ExpiresIn: int(otpTTL.Seconds())}
	if s.cfg.IsLocal() {
		// Dev delivery adapter: no SMS/email gateway in local. Logged without the destination.
		s.log.Info("otp issued (dev delivery)", "channel", req.Channel, "challenge_id", cid, "code", code)
		resp.DevCode = code
	}
	return resp, nil
}

func (s *Service) mac(cid, code string) string {
	m := hmac.New(sha256.New, s.cfg.OTPPepper)
	m.Write([]byte(cid + ":" + code))
	return hex.EncodeToString(m.Sum(nil))
}

func sixDigits() string {
	n, _ := rand.Int(rand.Reader, big.NewInt(1_000_000))
	return fmt.Sprintf("%06d", n.Int64())
}

type VerifyReq struct {
	ChallengeID string `json:"challenge_id"`
	Code        string `json:"code"`
	DeviceID    string `json:"device_id"`
	DisplayName string `json:"display_name,omitempty"`
}

type Tokens struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	ExpiresIn    int    `json:"expires_in"`
	IsNewUser    bool   `json:"is_new_user"`
}

// CheckOTP verifies and consumes a challenge sent for purpose, returning its channel and destination.
// Shared by user sign-in and admin sign-in (which never creates users).
func (s *Service) CheckOTP(ctx context.Context, purpose Purpose, challengeID, code string) (channel, dest string, err error) {
	h, err := s.checkCode(ctx, purpose, challengeID, code)
	return h["channel"], h["dest"], err
}

// checkCode is CheckOTP returning everything kept with the code.
func (s *Service) checkCode(ctx context.Context, purpose Purpose, challengeID, code string) (map[string]string, error) {
	key := "otpc:" + challengeID
	h, err := s.rdb.GetHash(ctx, key)
	if err != nil {
		return nil, apperr.Wrap(err, "load otp")
	}
	if len(h) == 0 || Purpose(h["purpose"]) != purpose {
		return nil, apperr.New(apperr.OTPInvalid, "Code expired. Request a new one.")
	}
	attempts, _ := s.rdb.IncrHash(ctx, key, "attempts")
	if attempts > otpMaxAttempts {
		s.rdb.Del(ctx, key)
		return nil, apperr.New(apperr.OTPLocked, "Too many attempts. Request a new code.")
	}
	if subtle.ConstantTimeCompare([]byte(h["mac"]), []byte(s.mac(challengeID, strings.TrimSpace(code)))) != 1 {
		return nil, apperr.New(apperr.OTPInvalid, "That code isn't right.",
			map[string]any{"attempts_left": otpMaxAttempts - attempts})
	}
	s.rdb.Del(ctx, key) // single use
	return h, nil
}

// contactColumn is the app.users column that holds a channel's destination. SMS and WhatsApp both
// reach a phone number, so they sign in to the same account.
func contactColumn(channel string) string {
	if channel == "email" {
		return "email"
	}
	return "phone_e164"
}

// VerifyOTP signs in with a code, creating the account on the first sign-in.
func (s *Service) VerifyOTP(ctx context.Context, ip, ua string, req VerifyReq) (Tokens, error) {
	channel, dest, err := s.CheckOTP(ctx, PurposeSignIn, req.ChallengeID, req.Code)
	if err != nil {
		return Tokens{}, err
	}
	var out Tokens
	err = s.db.WithTx(ctx, func(ctx context.Context) error {
		u, found, err := s.findAccount(ctx, channel, dest)
		if err != nil {
			return err
		}
		if !found {
			if u, err = s.createAccount(ctx, channel, dest, req.DisplayName); err != nil {
				return err
			}
		}
		out, err = s.newSession(ctx, u, req.DeviceID, ip, ua)
		out.IsNewUser = !found
		return err
	})
	if err != nil {
		return Tokens{}, err
	}
	return out, nil
}

type account struct {
	ID       uuid.UUID
	RiskTier string
	Status   string
	Email    *string
}

// findAccount returns the account that a proven contact signs in to, locked for this transaction.
func (s *Service) findAccount(ctx context.Context, channel, dest string) (u account, found bool, err error) {
	res := s.db.Conn(ctx).Raw(`SELECT id, risk_tier, status, email::text AS email FROM app.users
		WHERE `+contactColumn(channel)+` = ? AND deleted_at IS NULL FOR NO KEY UPDATE`, dest).Scan(&u)
	return u, res.RowsAffected > 0, res.Error
}

// lockAccount locks an account by ID: "SHARE" to open or renew a session, "NO KEY UPDATE" to end sessions. The two
// wait for each other. Lock the account before its session rows, or two requests could deadlock.
func (s *Service) lockAccount(ctx context.Context, id uuid.UUID, mode string) (u account, err error) {
	res := s.db.Conn(ctx).Raw(`SELECT id, risk_tier, status, email::text AS email FROM app.users WHERE id = ? FOR `+mode, id).Scan(&u)
	if res.Error == nil && (res.RowsAffected == 0 || u.Status == "deleted") {
		return u, apperr.New(apperr.AuthInvalid, "account unavailable")
	}
	return u, res.Error
}

// createAccount makes an account with a proven contact, or without one (channel "") for a social sign-in.
func (s *Service) createAccount(ctx context.Context, channel, dest, name string) (account, error) {
	u := account{ID: ids.New(), RiskTier: "standard", Status: "active"}
	var phone *string
	switch channel {
	case "":
	case "email":
		u.Email = &dest
	default:
		phone = &dest
	}
	name = strings.TrimSpace(name)
	if name == "" {
		name = cmp.Or(strings.SplitN(dest, "@", 2)[0], "User")
	}
	if r := []rune(name); len(r) > 60 {
		name = string(r[:60])
	}
	if err := s.db.Conn(ctx).Exec(`INSERT INTO app.users (id, display_name, email, phone_e164) VALUES (?, ?, ?, ?)`, u.ID, name, u.Email, phone).Error; err != nil {
		if db.IsUnique(err, "") {
			return u, apperr.New(apperr.Conflict, "This account was just created. Sign in instead.")
		}
		return u, err
	}
	_, err := s.boot.Bootstrap(ctx, u.ID, name)
	return u, err
}

// newSession signs the account in on a device. Call it in the transaction that found the account.
func (s *Service) newSession(ctx context.Context, u account, device, ip, ua string) (Tokens, error) {
	if u.Status == "suspended" {
		return Tokens{}, apperr.New(apperr.Suspended, "This account is suspended.")
	}
	deviceID, err := uuid.Parse(device)
	if err != nil {
		deviceID = ids.New()
	}
	var wsID uuid.UUID
	if err := s.db.Conn(ctx).Raw(`SELECT id FROM app.workspaces WHERE owner_id = ? AND kind = 'personal'`, u.ID).Row().Scan(&wsID); err != nil {
		return Tokens{}, err
	}
	raw := make([]byte, 32)
	_, _ = rand.Read(raw)
	return s.issue(ctx, base64.RawURLEncoding.EncodeToString(raw), u.ID, wsID, deviceID, u.RiskTier, ids.New(), ip, ua, time.Now().Add(refreshAbs))
}

// issue creates a session row (one per refresh token) for the given refresh token and signs an access token.
func (s *Service) issue(ctx context.Context, refresh string, userID, wsID, deviceID uuid.UUID, risk string, family uuid.UUID, ip, ua string, absExp time.Time) (Tokens, error) {
	hash := sha256.Sum256([]byte(refresh))
	sid := ids.New()
	exp := time.Now().Add(refreshSliding)
	if exp.After(absExp) {
		exp = absExp
	}
	if len(ua) > 200 {
		ua = ua[:200]
	}
	if err := s.db.Conn(ctx).Exec(`INSERT INTO app.sessions (id, user_id, device_id, family_id, refresh_hash, user_agent, expires_at, absolute_expires_at, ip)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULLIF(?, '')::inet)`, sid, userID, deviceID, family, hash[:], ua, exp, absExp, ip).Error; err != nil {
		return Tokens{}, err
	}
	return s.sign(refresh, userID, wsID, deviceID, risk, family)
}

// sign makes an access token for a session family and pairs it with the family's refresh token.
func (s *Service) sign(refresh string, userID, wsID, deviceID uuid.UUID, risk string, family uuid.UUID) (Tokens, error) {
	now := time.Now()
	claims := jwt.MapClaims{
		"sub": userID.String(), "sid": family.String(), "did": deviceID.String(), "wid": wsID.String(),
		"rt": risk, "typ": "access", "iat": now.Unix(), "exp": now.Add(accessTTL).Unix(),
		"aud": "tthoron-api", "iss": "tthoron", "jti": uuid.NewString(),
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodEdDSA, claims)
	tok.Header["kid"] = s.cfg.JWT.KID
	signed, err := tok.SignedString(s.cfg.JWT.Priv)
	if err != nil {
		return Tokens{}, err
	}
	return Tokens{AccessToken: signed, RefreshToken: refresh, ExpiresIn: int(accessTTL.Seconds())}, nil
}

// successor is the refresh token that replaces refresh. It is derived, not random, so that a repeated renewal
// gets the same token again without the server storing it. Only the server can derive it.
func (s *Service) successor(refresh string) string {
	m := hmac.New(sha256.New, s.cfg.OTPPepper)
	m.Write([]byte("refresh-successor:" + refresh))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

// Refresh rotates the refresh token. Presenting an already-rotated token again within refreshGrace returns the
// same new token; later, it means that the token was copied, and revokes the whole family.
func (s *Service) Refresh(ctx context.Context, ip, ua, refresh string) (Tokens, error) {
	hash := sha256.Sum256([]byte(refresh))
	next := s.successor(refresh)
	nextHash := sha256.Sum256([]byte(next))
	var out Tokens
	var reused uuid.UUID // the family to block
	err := s.db.WithTx(ctx, func(ctx context.Context) error {
		var row struct {
			ID, UserID, DeviceID, FamilyID uuid.UUID
			ExpiresAt, AbsoluteExpiresAt   time.Time
			RevokedAt                      *time.Time
			ReplacedBy                     *uuid.UUID
		}
		var owner struct{ UserID uuid.UUID }
		if res := s.db.Conn(ctx).Raw(`SELECT user_id FROM app.sessions WHERE refresh_hash = ?`, hash[:]).Scan(&owner); res.Error != nil {
			return res.Error
		} else if res.RowsAffected == 0 {
			return apperr.New(apperr.AuthInvalid, "invalid refresh token")
		}
		u, err := s.lockAccount(ctx, owner.UserID, "SHARE")
		if err != nil {
			return err
		}
		res := s.db.Conn(ctx).Raw(`SELECT id, user_id, device_id, family_id, expires_at, absolute_expires_at, revoked_at, replaced_by
			FROM app.sessions WHERE refresh_hash = ? FOR UPDATE`, hash[:]).Scan(&row)
		if res.Error != nil {
			return res.Error
		}
		if res.RowsAffected == 0 {
			return apperr.New(apperr.AuthInvalid, "invalid refresh token")
		}
		repeat := false // replaced moments ago, and the replacement is unused and live
		if row.ReplacedBy != nil {
			// A separate statement, so that it sees the replacement committed while this one waited for the lock.
			if err := s.db.Conn(ctx).Raw(`SELECT EXISTS (SELECT 1 FROM app.sessions n JOIN app.sessions o ON o.replaced_by = n.id
				WHERE o.id = ? AND n.refresh_hash = ? AND n.revoked_at IS NULL AND o.revoked_at > clock_timestamp() - make_interval(secs => ?))`,
				row.ID, nextHash[:], int(refreshGrace.Seconds())).Row().Scan(&repeat); err != nil {
				return err
			}
		}
		if row.RevokedAt != nil && !repeat {
			// Reuse detected. Return no error: that would roll the revocation back.
			reused = row.FamilyID
			return s.db.Conn(ctx).Exec(`UPDATE app.sessions SET revoked_at = now() WHERE family_id = ? AND revoked_at IS NULL`, row.FamilyID).Error
		}
		if time.Now().After(row.ExpiresAt) {
			return apperr.New(apperr.AuthExpired, "session expired")
		}
		if u.Status == "suspended" {
			return apperr.New(apperr.AuthInvalid, "account unavailable")
		}
		var wsID uuid.UUID
		if err := s.db.Conn(ctx).Raw(`SELECT id FROM app.workspaces WHERE owner_id = ? AND kind = 'personal'`, row.UserID).Row().Scan(&wsID); err != nil {
			return err
		}
		if repeat {
			t, err := s.sign(next, row.UserID, wsID, row.DeviceID, u.RiskTier, row.FamilyID)
			out = t
			return err
		}
		t, err := s.issue(ctx, next, row.UserID, wsID, row.DeviceID, u.RiskTier, row.FamilyID, ip, ua, row.AbsoluteExpiresAt)
		if err != nil {
			return err
		}
		if err := s.db.Conn(ctx).Exec(`UPDATE app.sessions SET revoked_at = now(), replaced_by = (SELECT id FROM app.sessions WHERE refresh_hash = ?) WHERE id = ?`, nextHash[:], row.ID).Error; err != nil {
			return err
		}
		out = t
		return nil
	})
	if err == nil && reused != uuid.Nil {
		s.log.Warn("refresh token reuse detected", "family_id", reused)
		// Outside the transaction: the store may need a connection of its own.
		if derr := s.rdb.Deny(context.WithoutCancel(ctx), reused.String(), accessTTL); derr != nil {
			s.log.Error("deny reused session", "family_id", reused, "err", derr)
		}
		return Tokens{}, apperr.New(apperr.AuthReuse, "session revoked")
	}
	return out, err
}

func (s *Service) Logout(ctx context.Context, p principal.Principal) error {
	if err := s.db.Conn(ctx).Exec(`UPDATE app.sessions SET revoked_at = now() WHERE family_id = ? AND revoked_at IS NULL`, p.SessionID).Error; err != nil {
		return err
	}
	return s.rdb.Deny(ctx, p.SessionID.String(), accessTTL)
}

// Verify implements httpx.Verifier: local signature check plus the Redis session denylist.
func (s *Service) Verify(c *gin.Context, token string) (principal.Principal, error) {
	claims := jwt.MapClaims{}
	_, err := jwt.ParseWithClaims(token, claims, func(*jwt.Token) (any, error) { return s.pubs, nil },
		jwt.WithValidMethods([]string{"EdDSA"}), jwt.WithAudience("tthoron-api"), jwt.WithIssuer("tthoron"))
	if err != nil {
		if errors.Is(err, jwt.ErrTokenExpired) {
			return principal.Principal{}, apperr.New(apperr.AuthExpired, "access token expired")
		}
		return principal.Principal{}, apperr.New(apperr.AuthInvalid, "invalid access token")
	}
	if claims["typ"] != "access" {
		return principal.Principal{}, apperr.New(apperr.AuthInvalid, "invalid access token")
	}
	parse := func(k string) uuid.UUID { id, _ := uuid.Parse(fmt.Sprint(claims[k])); return id }
	p := principal.Principal{UserID: parse("sub"), SessionID: parse("sid"), DeviceID: parse("did"), WorkspaceID: parse("wid"), RiskTier: fmt.Sprint(claims["rt"])}
	if denied, err := s.rdb.Denied(c.Request.Context(), p.SessionID.String()); err == nil && denied {
		return principal.Principal{}, apperr.New(apperr.AuthInvalid, "session revoked")
	}
	return p, nil
}
