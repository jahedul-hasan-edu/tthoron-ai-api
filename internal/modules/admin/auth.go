package admin

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"

	"tthoron/backend/internal/modules/auth"
	"tthoron/backend/internal/pkg/apperr"
	"tthoron/backend/internal/pkg/ids"
	"tthoron/backend/internal/pkg/password"
	"tthoron/backend/internal/platform/httpx"
	"tthoron/backend/internal/platform/mailer"
)

// Admin sign-in (stand-in for OIDC until an IdP exists): password → authenticator (TOTP, RFC 6238).
// A forgotten password, and the first sign-in after an invitation, start with an emailed code instead of the
// password and end by choosing one; the first sign-in also enrols the authenticator. A code alone never opens a
// session. Sessions: 30 min idle, 8 h absolute.
const (
	sessionAbs  = 8 * time.Hour
	sessionIdle = 30 * time.Minute
	mfaTTL      = 5 * time.Minute
	mfaAttempts = 5
	totpStep    = 30
	adminAud    = "tthoron-admin"

	// canSetUp selects admins who may use an emailed code: an invitation runs out, an enrolled authenticator doesn't.
	canSetUp = "status = 'active' AND (totp_enc IS NOT NULL OR invited_until > now())"
)

type adminRow struct {
	ID           uuid.UUID
	Email        string
	DisplayName  string
	Roles        string // JSON array
	Status       string
	PasswordHash string // "" = none yet
	TotpEnc      []byte
	TotpPending  []byte
}

func (s *Service) loadAdmin(ctx context.Context, where string, arg any) (adminRow, error) {
	return one[adminRow](ctx, s.db, `SELECT id, email::text AS email, display_name, to_jsonb(roles)::text AS roles, status,
		COALESCE(password_hash, '') AS password_hash, totp_enc, totp_pending FROM app.admin_users WHERE `+where, arg)
}

func parseRoles(js string) []string {
	js = strings.Trim(js, "[]")
	var out []string
	for _, r := range strings.Split(js, ",") {
		if r = strings.Trim(strings.TrimSpace(r), `"`); r != "" {
			out = append(out, r)
		}
	}
	return out
}

func (s *Service) limit(ctx context.Context, key string, n int, window time.Duration) error {
	ok, ttl, err := s.rdb.Allow(ctx, key, n, window)
	if err != nil {
		return apperr.Wrap(err, "rate limit")
	}
	if !ok {
		return apperr.New(apperr.RateLimited, "Too many attempts. Try again later.", map[string]any{"retry_after_s": int(ttl.Seconds()) + 1})
	}
	return nil
}

// startMFA remembers that the first step passed; the authenticator comes next. setup: it was an emailed code, so
// the last step also sets a password.
func (s *Service) startMFA(ctx context.Context, a adminRow, setup bool) (string, error) {
	mfa := randToken()
	return mfa, s.rdb.PutHash(ctx, "admmfa:"+mfa, map[string]string{
		"admin_id": a.ID.String(), "attempts": "0", "setup": strconv.FormatBool(setup), "password": fingerprint(a.PasswordHash)}, mfaTTL)
}

// fingerprint tells whether a password changed between two steps, without keeping its hash elsewhere.
func fingerprint(hash string) string {
	sum := sha256.Sum256([]byte(hash))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func (s *Service) registerAuth(g *gin.RouterGroup) {
	g.POST("/auth/login", httpx.Handle(func(c *gin.Context) (any, error) {
		req, err := bind[struct {
			Email    string `json:"email"`
			Password string `json:"password"`
		}](c)
		if err != nil {
			return nil, err
		}
		ctx := c.Request.Context()
		email := strings.ToLower(strings.TrimSpace(req.Email))
		if err := s.limit(ctx, "adm:pw:ip:"+c.ClientIP(), 50, time.Hour); err != nil {
			return nil, err
		}
		if err := s.limit(ctx, "adm:pw:acct:"+fingerprint(email), 10, 15*time.Minute); err != nil {
			return nil, err
		}
		a, err := s.loadAdmin(ctx, "email = ? AND status = 'active' AND totp_enc IS NOT NULL", email)
		if e, ok := apperr.As(err); err != nil && (!ok || e.Code != apperr.NotFound) {
			return nil, err
		}
		// Unknown, disabled and not set up: the same answer in the same time as a wrong password.
		ok, err := password.Verify(ctx, a.PasswordHash, req.Password)
		if err != nil {
			return nil, err
		}
		if !ok {
			return nil, apperr.New(apperr.PasswordInvalid, "That email or password isn't right.")
		}
		mfa, err := s.startMFA(ctx, a, false)
		return gin.H{"mfa_token": mfa, "expires_in": int(mfaTTL.Seconds())}, err
	}))

	g.POST("/auth/otp/send", httpx.Handle(func(c *gin.Context) (any, error) {
		req, err := bind[struct {
			Email string `json:"email"`
		}](c)
		if err != nil {
			return nil, err
		}
		ctx := c.Request.Context()
		if err := s.limit(ctx, "adm:otp:ip:"+c.ClientIP(), 10, time.Hour); err != nil {
			return nil, err
		}
		email := strings.ToLower(strings.TrimSpace(req.Email))
		a, err := s.loadAdmin(ctx, "email = ? AND "+canSetUp, email)
		if err != nil {
			// Unknown, disabled or an old invitation: the same answer and limits, but no code is sent (no enumeration).
			if err := s.auth.LimitCodes(ctx, c.ClientIP(), email); err != nil {
				return nil, err
			}
			return gin.H{"challenge_id": uuid.NewString(), "expires_in": 300}, nil
		}
		resp, err := s.auth.SendOTP(ctx, c.ClientIP(), auth.SendReq{Channel: "email", Destination: a.Email, Purpose: auth.PurposeAdmin})
		if err != nil {
			return nil, err
		}
		return resp, nil
	}))

	g.POST("/auth/otp/verify", httpx.Handle(func(c *gin.Context) (any, error) {
		req, err := bind[struct {
			ChallengeID string `json:"challenge_id"`
			Code        string `json:"code"`
		}](c)
		if err != nil {
			return nil, err
		}
		ctx := c.Request.Context()
		ch, dest, err := s.auth.CheckOTP(ctx, auth.PurposeAdmin, req.ChallengeID, req.Code)
		if err != nil {
			return nil, err
		}
		a, err := s.loadAdmin(ctx, "email = ? AND "+canSetUp, dest)
		if err != nil || ch != "email" {
			return nil, apperr.New(apperr.OTPInvalid, "That code isn't right.")
		}
		out := gin.H{"enrolled": a.TotpEnc != nil, "expires_in": int(mfaTTL.Seconds())}
		if a.TotpEnc == nil {
			secret := make([]byte, 20)
			_, _ = rand.Read(secret)
			enc, err := s.seal(secret)
			if err != nil {
				return nil, err
			}
			if err := s.db.Conn(ctx).Exec(`UPDATE app.admin_users SET totp_pending = ? WHERE id = ?`, enc, a.ID).Error; err != nil {
				return nil, err
			}
			b32 := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(secret)
			out["secret"] = b32
			out["otpauth_uri"] = fmt.Sprintf("otpauth://totp/%s?secret=%s&issuer=%s&algorithm=SHA1&digits=6&period=30",
				url.PathEscape("Tthoron Admin:"+a.Email), b32, url.QueryEscape("Tthoron Admin"))
		}
		if out["mfa_token"], err = s.startMFA(ctx, a, true); err != nil {
			return nil, err
		}
		return out, nil
	}))

	g.POST("/auth/totp/verify", httpx.Handle(func(c *gin.Context) (any, error) {
		req, err := bind[struct {
			MFAToken string `json:"mfa_token"`
			Code     string `json:"code"`
			Password string `json:"password"`
		}](c)
		if err != nil {
			return nil, err
		}
		ctx := c.Request.Context()
		expired := apperr.New(apperr.AuthExpired, "Sign-in expired. Start again.")
		key := "admmfa:" + req.MFAToken
		h, err := s.rdb.GetHash(ctx, key)
		if err != nil || len(h) == 0 {
			return nil, expired
		}
		setup := h["setup"] == "true"
		if setup { // first, so that a refused password uses up neither an attempt nor the code
			if err := password.Check(req.Password); err != nil {
				return nil, err
			}
		}
		if n, _ := s.rdb.IncrHash(ctx, key, "attempts"); n > mfaAttempts {
			_ = s.rdb.Del(ctx, key)
			return nil, apperr.New(apperr.OTPLocked, "Too many attempts. Start again.")
		}
		a, err := s.loadAdmin(ctx, "id = ? AND status = 'active'", h["admin_id"])
		if err != nil {
			return nil, apperr.New(apperr.AuthInvalid, "Sign-in failed")
		}
		// Across sign-ins: someone who knows the password can't keep guessing codes.
		if err := s.limit(ctx, "adm:totp:"+a.ID.String(), 30, time.Hour); err != nil {
			return nil, err
		}
		enrolling := a.TotpEnc == nil
		if enrolling && !setup {
			return nil, expired // reset since the password was checked
		}
		sealed := a.TotpEnc
		if enrolling {
			sealed = a.TotpPending
		}
		secret, err := s.open(sealed)
		if err != nil {
			return nil, apperr.New(apperr.AuthInvalid, "Authenticator not set up. Start again.")
		}
		step, ok := totpCheck(secret, strings.TrimSpace(req.Code), time.Now())
		if !ok {
			return nil, apperr.New(apperr.OTPInvalid, "That authenticator code isn't right.")
		}
		// Replay guard: each (admin, time step) code is usable once.
		if fresh, _, _ := s.rdb.Allow(ctx, fmt.Sprintf("admtotp:%s:%d", a.ID, step), 1, 3*totpStep*time.Second); !fresh {
			return nil, apperr.New(apperr.OTPInvalid, "That code was already used. Wait for the next one.")
		}
		_ = s.rdb.Del(ctx, key)
		newHash := ""
		if setup {
			if newHash, err = password.Hash(ctx, req.Password); err != nil {
				return nil, err
			}
		}
		sid := ids.New()
		exp := time.Now().Add(sessionAbs)
		ua := c.Request.UserAgent()
		if len(ua) > 200 {
			ua = ua[:200]
		}
		err = s.db.WithTx(ctx, func(ctx context.Context) error {
			// Locked: nobody disables, resets or changes the account between these checks and the new session.
			now, err := s.loadAdmin(ctx, "id = ? AND status = 'active' FOR UPDATE", a.ID)
			if err != nil {
				return apperr.New(apperr.AuthInvalid, "Sign-in failed")
			}
			if fingerprint(now.PasswordHash) != h["password"] || !bytes.Equal(now.TotpEnc, a.TotpEnc) || !bytes.Equal(now.TotpPending, a.TotpPending) {
				return expired
			}
			action := "admin.login"
			if setup {
				action = "admin.password_reset"
				q := `UPDATE app.admin_users SET password_hash = ? WHERE id = ?`
				if enrolling {
					action = "admin.totp_enrolled"
					q = `UPDATE app.admin_users SET password_hash = ?, totp_enc = totp_pending, totp_pending = NULL WHERE id = ?`
				}
				if err := s.db.Conn(ctx).Exec(q, newHash, a.ID).Error; err != nil {
					return err
				}
				if err := s.endSessions(ctx, a.ID, uuid.Nil); err != nil {
					return err
				}
			}
			if err := s.db.Conn(ctx).Exec(`UPDATE app.admin_users SET last_login_at = now() WHERE id = ?`, a.ID).Error; err != nil {
				return err
			}
			if err := s.db.Conn(ctx).Exec(`INSERT INTO app.admin_sessions (id, admin_user_id, expires_at, ip, user_agent) VALUES (?, ?, ?, NULLIF(?, '')::inet, ?)`,
				sid, a.ID, exp, c.ClientIP(), ua).Error; err != nil {
				return err
			}
			act := &Actor{ID: a.ID, SID: sid, Email: a.Email, Roles: parseRoles(a.Roles), IP: c.ClientIP()}
			return s.audit(ctx, act, action, "admin", a.ID.String(), nil)
		})
		if err != nil {
			return nil, err
		}
		if setup && !enrolling {
			s.notifyPassword(ctx, a.Email)
		}
		tok := jwt.NewWithClaims(jwt.SigningMethodEdDSA, jwt.MapClaims{
			"sub": a.ID.String(), "sid": sid.String(), "typ": "admin", "aud": adminAud, "iss": adminAud,
			"iat": time.Now().Unix(), "exp": exp.Unix(),
		})
		tok.Header["kid"] = "admin-1"
		signed, err := tok.SignedString(s.cfg.Admin.Priv)
		if err != nil {
			return nil, err
		}
		return gin.H{"access_token": signed, "expires_at": exp, "idle_timeout_s": int(sessionIdle.Seconds())}, nil
	}))
}

// changePassword replaces the signed-in admin's password and ends their other sessions.
func (s *Service) changePassword(c *gin.Context, a *Actor) (any, error) {
	req, err := bind[struct {
		CurrentPassword string `json:"current_password"`
		Password        string `json:"password"`
	}](c)
	if err != nil {
		return nil, err
	}
	if err := password.Check(req.Password); err != nil {
		return nil, err
	}
	ctx := c.Request.Context()
	if err := s.limit(ctx, "adm:pw:change:"+a.ID.String(), 10, 15*time.Minute); err != nil {
		return nil, err
	}
	row, err := s.loadAdmin(ctx, "id = ?", a.ID)
	if err != nil {
		return nil, err
	}
	if ok, err := password.Verify(ctx, row.PasswordHash, req.CurrentPassword); err != nil {
		return nil, err
	} else if !ok {
		return nil, apperr.New(apperr.PasswordInvalid, "Your current password isn't right.")
	}
	if req.Password == req.CurrentPassword {
		return nil, apperr.New(apperr.Validation, "Choose a password that's different from the current one.")
	}
	hash, err := password.Hash(ctx, req.Password)
	if err != nil {
		return nil, err
	}
	err = s.db.WithTx(ctx, func(ctx context.Context) error {
		res := s.db.Conn(ctx).Exec(`UPDATE app.admin_users SET password_hash = ? WHERE id = ? AND password_hash = ?`, hash, a.ID, row.PasswordHash)
		if res.Error != nil {
			return res.Error
		}
		if res.RowsAffected == 0 {
			return apperr.New(apperr.Conflict, "Your password was just changed somewhere else. Try again.")
		}
		if err := s.endSessions(ctx, a.ID, a.SID); err != nil {
			return err
		}
		return s.audit(ctx, a, "admin.password_changed", "admin", a.ID.String(), nil)
	})
	if err != nil {
		return nil, err
	}
	s.notifyPassword(ctx, a.Email)
	return gin.H{"ok": true}, nil
}

// endSessions ends an admin's sessions, except one.
func (s *Service) endSessions(ctx context.Context, adminID, except uuid.UUID) error {
	return s.db.Conn(ctx).Exec(`UPDATE app.admin_sessions SET revoked_at = now() WHERE admin_user_id = ? AND id <> ? AND revoked_at IS NULL`, adminID, except).Error
}

// notifyPassword tells the admin by email, in case it wasn't them. It never fails the request.
func (s *Service) notifyPassword(ctx context.Context, email string) {
	if err := s.send(ctx, mailer.PasswordChangedMessage(email, "admin account", uuid.NewString())); err != nil {
		s.log.Error("admin password notice failed", "err", err)
	}
}

var errNoMail = errors.New("email isn't set up")

func (s *Service) send(ctx context.Context, m mailer.Message) error {
	if s.mail == nil {
		return errNoMail
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	return s.mail.Send(ctx, m)
}

// invitation is the result of inviting an admin. The link holds no secret: opening the console still takes a code
// sent to the admin's own mailbox, so whoever invites them may pass it on.
type invitation struct {
	AdminID   uuid.UUID `json:"admin_id"`
	EmailSent bool      `json:"email_sent"`
	SetupURL  string    `json:"setup_url"` // "" when the console's address isn't configured
}

// invite emails the admin how to set up their sign-in, once the change that calls for it is saved.
func (s *Service) invite(ctx context.Context, out any) any {
	inv := out.(invitation)
	if o := s.cfg.Admin.ConsoleOrigins; len(o) > 0 {
		inv.SetupURL = o[0] + "/setup"
	}
	a, err := s.loadAdmin(ctx, "id = ?", inv.AdminID)
	if err == nil {
		err = s.send(ctx, mailer.AdminInviteMessage(a.Email, inv.SetupURL, uuid.NewString()))
	}
	if err != nil {
		s.log.Warn("admin invitation not emailed", "admin", inv.AdminID, "err", err)
	}
	inv.EmailSent = err == nil
	return inv
}

// verify checks the admin JWT and slides the session's idle window, unless the console made the request by itself
// (background): then it only reports how long the session has been idle.
func (s *Service) verify(ctx context.Context, token, clientIP string, background bool) (*Actor, error) {
	claims := jwt.MapClaims{}
	_, err := jwt.ParseWithClaims(token, claims, func(*jwt.Token) (any, error) { return s.pub, nil },
		jwt.WithValidMethods([]string{"EdDSA"}), jwt.WithAudience(adminAud), jwt.WithIssuer(adminAud))
	if err != nil || claims["typ"] != "admin" {
		return nil, apperr.New(apperr.AuthInvalid, "invalid admin token")
	}
	sid, _ := uuid.Parse(fmt.Sprint(claims["sid"]))
	var row struct {
		AdminUserID uuid.UUID
		IP          *string
		IdleS       int
	}
	res := s.db.Conn(ctx).Raw(`UPDATE app.admin_sessions SET last_seen_at = CASE WHEN ? THEN last_seen_at ELSE now() END
		WHERE id = ? AND revoked_at IS NULL AND expires_at > now() AND last_seen_at > now() - make_interval(secs => ?)
		RETURNING admin_user_id, host(ip) AS ip, EXTRACT(EPOCH FROM now() - last_seen_at)::int AS idle_s`, background, sid, int(sessionIdle.Seconds())).Scan(&row)
	if res.Error != nil {
		return nil, res.Error
	}
	if res.RowsAffected == 0 {
		return nil, apperr.New(apperr.AuthExpired, "Admin session ended. Sign in again.")
	}
	// IP pinning (SPEC §10): a token used from a different address is treated as stolen.
	if row.IP != nil && !sameIP(*row.IP, clientIP) {
		s.db.Conn(ctx).Exec(`UPDATE app.admin_sessions SET revoked_at = now() WHERE id = ?`, sid)
		s.log.Warn("admin session ip mismatch; revoked", "sid", sid, "admin", row.AdminUserID)
		return nil, apperr.New(apperr.AuthInvalid, "Session used from a new network. Sign in again.")
	}
	a, err := s.loadAdmin(ctx, "id = ? AND status = 'active'", row.AdminUserID)
	if err != nil {
		return nil, apperr.New(apperr.AuthInvalid, "admin disabled")
	}
	return &Actor{ID: a.ID, SID: sid, Email: a.Email, Roles: parseRoles(a.Roles), IdleLeft: sessionIdle - time.Duration(row.IdleS)*time.Second}, nil
}

func randToken() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// ── TOTP (RFC 6238, SHA-1, 6 digits, 30 s, ±1 step) ──────────────────────

func hotp(secret []byte, counter uint64) string {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], counter)
	m := hmac.New(sha1.New, secret)
	m.Write(msg[:])
	sum := m.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	v := binary.BigEndian.Uint32(sum[off:off+4]) & 0x7fffffff
	return fmt.Sprintf("%06d", v%1_000_000)
}

func totpCheck(secret []byte, code string, now time.Time) (int64, bool) {
	if _, err := strconv.Atoi(code); err != nil || len(code) != 6 {
		return 0, false
	}
	cur := now.Unix() / totpStep
	for _, d := range []int64{0, -1, 1} {
		if hmac.Equal([]byte(hotp(secret, uint64(cur+d))), []byte(code)) {
			return cur + d, true
		}
	}
	return 0, false
}

// ── TOTP secret at rest: AES-256-GCM with ADMIN_TOTP_KEY ───────────────

func (s *Service) gcm() (cipher.AEAD, error) {
	k := sha256.Sum256(s.cfg.Admin.TOTPKey) // normalises key length to 32
	b, err := aes.NewCipher(k[:])
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

func (s *Service) seal(plain []byte) ([]byte, error) {
	g, err := s.gcm()
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, g.NonceSize())
	_, _ = rand.Read(nonce)
	return g.Seal(nonce, nonce, plain, []byte("admin-totp")), nil
}

func (s *Service) open(sealed []byte) ([]byte, error) {
	g, err := s.gcm()
	if err != nil {
		return nil, err
	}
	if len(sealed) < g.NonceSize() {
		return nil, fmt.Errorf("sealed secret too short")
	}
	return g.Open(nil, sealed[:g.NonceSize()], sealed[g.NonceSize():], []byte("admin-totp"))
}

// sameIP compares addresses, treating all loopback addresses (127.0.0.1, ::1) as one.
func sameIP(a, b string) bool {
	x, err1 := netip.ParseAddr(a)
	y, err2 := netip.ParseAddr(b)
	if err1 != nil || err2 != nil {
		return a == b
	}
	x, y = x.Unmap(), y.Unmap()
	return x == y || (x.IsLoopback() && y.IsLoopback())
}
