package app

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/google/uuid"
)

// adminSetup starts two instances with the admin API on the API's port.
func adminSetup(t *testing.T) *env {
	t.Helper()
	dsn, pool := newDatabase(t)
	cfg := testConfig(dsn)
	cfg.Admin.Addr = ""
	cfg.Admin.ConsoleOrigins = []string{"http://localhost:1002"}
	e := &env{pool: pool, cfg: cfg}
	e.a, e.b = e.start(t, cfg), e.start(t, cfg)
	return e
}

// An admin's sign-in from invitation to reset, with every step on another instance than the one before.
func TestAdminSignIn(t *testing.T) {
	t.Parallel()
	e := adminSetup(t)
	type m = map[string]any
	ctx := context.Background()
	const auth, email = "/admin/v1/auth", "boss@example.com"
	const first, second, third = "the-first-password-1", "the-second-password-2", "the-third-password-3"
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := e.pool.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	add := func(email string) string {
		t.Helper()
		id := uuid.NewString()
		exec(`INSERT INTO app.admin_users (id, email, display_name, roles) VALUES ($1, $2, 'Admin', '{superadmin}')`, id, email)
		return id
	}
	refused := func(what string, got m, code string) {
		t.Helper()
		if got["code"] != code {
			t.Errorf("%s: code = %v, want %s (%v)", what, got["code"], code, got)
		}
	}
	const invalid, wrong, over = "auth.password_invalid", "auth.otp_invalid", "auth.expired"
	login := func(pw string, want int) m {
		t.Helper()
		exec(`DELETE FROM app.ephemeral WHERE key LIKE '%adm:pw:%'`) // TestAdminGuessing covers the limits
		return e.a.call(t, "POST", auth+"/login", "", m{"email": " Boss@Example.com ", "password": pw}, want)
	}
	secret := ""
	// The same authenticator code works once, so forget the ones used: the test doesn't wait for the next.
	totp := func(mfa any, pw string, want int) m {
		t.Helper()
		exec(`DELETE FROM app.ephemeral WHERE key LIKE '%admtotp:%'`)
		body := m{"mfa_token": mfa, "code": authenticator(t, secret)}
		if pw != "" {
			body["password"] = pw
		}
		return e.b.call(t, "POST", auth+"/totp/verify", "", body, want)
	}
	code := func() m {
		t.Helper()
		exec(`DELETE FROM app.ephemeral WHERE key LIKE '%otp:%'`) // TestAdminGuessing covers the limits
		ch := e.a.call(t, "POST", auth+"/otp/send", "", m{"email": email}, http.StatusOK)
		return e.b.call(t, "POST", auth+"/otp/verify", "", m{"challenge_id": ch["challenge_id"], "code": ch["dev_code"]}, http.StatusOK)
	}
	me := func(token string, want int) m {
		t.Helper()
		return e.a.call(t, "GET", "/admin/v1/me", token, nil, want)
	}
	session := func(pw string) string {
		t.Helper()
		return totp(login(pw, http.StatusOK)["mfa_token"], "", http.StatusOK)["access_token"].(string)
	}

	// Before the invitation is used, no password works and the answer is the one for a stranger.
	boss := add(email)
	refused("not set up", login(first, http.StatusBadRequest), invalid)
	refused("stranger", e.a.call(t, "POST", auth+"/login", "", m{"email": "nobody@example.com", "password": first}, http.StatusBadRequest), invalid)

	// First sign-in: code, authenticator and password together.
	mfa := code()
	secret = mfa["secret"].(string)
	if mfa["enrolled"] != false {
		t.Errorf("a new admin is enrolled: %v", mfa)
	}
	totp(mfa["mfa_token"], "", http.StatusBadRequest)
	totp(mfa["mfa_token"], "password", http.StatusBadRequest)
	refused("wrong authenticator code", e.b.call(t, "POST", auth+"/totp/verify", "", m{"mfa_token": mfa["mfa_token"], "code": "12", "password": first}, http.StatusBadRequest), wrong)
	refused("still not set up", login(first, http.StatusBadRequest), invalid)
	here := totp(mfa["mfa_token"], first, http.StatusOK)["access_token"].(string)
	me(here, http.StatusOK)
	refused("a token used twice", totp(mfa["mfa_token"], first, http.StatusUnauthorized), over)

	// Later: password and authenticator. The password step tells nothing about the authenticator, and can't set a password.
	refused("wrong password", login(second, http.StatusBadRequest), invalid)
	ok := login(first, http.StatusOK)
	if len(ok) != 2 || ok["mfa_token"] == nil || ok["expires_in"] == nil {
		t.Errorf("login = %v", ok)
	}
	there := totp(ok["mfa_token"], second, http.StatusOK)["access_token"].(string)
	refused("a password sent along with the authenticator code", login(second, http.StatusBadRequest), invalid)
	exec(`DELETE FROM app.ephemeral WHERE key LIKE '%admtotp:%'`)
	now := authenticator(t, secret)
	e.a.call(t, "POST", auth+"/totp/verify", "", m{"mfa_token": login(first, http.StatusOK)["mfa_token"], "code": now}, http.StatusOK)
	refused("the same code again", e.b.call(t, "POST", auth+"/totp/verify", "", m{"mfa_token": login(first, http.StatusOK)["mfa_token"], "code": now}, http.StatusBadRequest), wrong)

	// Change: this session goes on, the others and sign-ins under way end.
	change := func(cur, pw string, want int) m {
		t.Helper()
		return e.b.call(t, "POST", auth+"/password/change", here, m{"current_password": cur, "password": pw}, want)
	}
	half := login(first, http.StatusOK)["mfa_token"]
	refused("wrong current password", change(second, second, http.StatusBadRequest), invalid)
	change(first, first, http.StatusBadRequest)
	change(first, "short", http.StatusBadRequest)
	change(first, second, http.StatusOK)
	me(here, http.StatusOK)
	me(there, http.StatusUnauthorized)
	refused("half signed in before the change", totp(half, "", http.StatusUnauthorized), over)
	refused("old password", login(first, http.StatusBadRequest), invalid)

	// Forgotten: a code isn't enough without the authenticator, and every session ends.
	there = session(second)
	mfa = code()
	if mfa["enrolled"] != true || mfa["secret"] != nil {
		t.Errorf("a reset offers a new authenticator: %v", mfa)
	}
	refused("reset without the authenticator", e.b.call(t, "POST", auth+"/totp/verify", "", m{"mfa_token": mfa["mfa_token"], "code": "000", "password": third}, http.StatusBadRequest), wrong)
	fresh := totp(mfa["mfa_token"], third, http.StatusOK)["access_token"].(string)
	me(here, http.StatusUnauthorized)
	me(there, http.StatusUnauthorized)
	me(fresh, http.StatusOK)
	refused("password before the reset", login(second, http.StatusBadRequest), invalid)

	// Idle: only what the admin does counts.
	idle := func(minutes int) {
		t.Helper()
		exec(`UPDATE app.admin_sessions SET last_seen_at = now() - make_interval(mins => $1) WHERE admin_user_id = $2 AND revoked_at IS NULL`, minutes, boss)
	}
	left := func(hdr map[string]string) float64 {
		t.Helper()
		resp := e.a.do(t, ctx, "GET", "/admin/v1/me", fresh, nil, hdr)
		defer resp.Body.Close()
		var out struct {
			S float64 `json:"idle_left_s"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&out); err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("me = %d, %v", resp.StatusCode, err)
		}
		return out.S
	}
	quiet := map[string]string{"X-Background": "1"}
	idle(20)
	for range 2 {
		if s := left(quiet); s < 570 || s > 600 {
			t.Errorf("after 20 idle minutes %v s are left", s)
		}
	}
	if s := left(nil); s != 1800 {
		t.Errorf("after a click %v s are left", s)
	}
	idle(31)
	me(fresh, http.StatusUnauthorized)

	// Another admin invites this one again: signed out, and set up from the start.
	other := add("other@example.com")
	by := adminSignIn(t, e.a, "other@example.com")
	fresh = session(third)
	half = login(third, http.StatusOK)["mfa_token"]
	invite := func(id string, want int) m {
		t.Helper()
		return e.b.call(t, "POST", "/admin/v1/admins/"+id+"/invite", by, m{"reason": "lost phone"}, want)
	}
	res := invite(boss, http.StatusOK)["result"].(m)
	if res["admin_id"] != boss || res["email_sent"] != false || !strings.HasSuffix(res["setup_url"].(string), "/setup") {
		t.Errorf("invite = %v", res)
	}
	if e.a.do(t, ctx, "POST", "/admin/v1/admins/"+other+"/invite", by, m{"reason": "myself"}, nil).StatusCode < 400 {
		t.Error("an admin invited themselves again")
	}
	me(fresh, http.StatusUnauthorized)
	refused("half signed in before the invitation", totp(half, "", http.StatusUnauthorized), over)
	refused("password before the invitation", login(third, http.StatusBadRequest), invalid)
	mfa = code()
	if mfa["secret"] == nil || mfa["secret"] == secret {
		t.Error("the invitation kept the old authenticator")
	}

	// It runs out, also between the steps, and an unknown address looks the same.
	exec(`UPDATE app.admin_users SET invited_until = now() - interval '1 minute' WHERE id = $1`, boss)
	late := e.a.call(t, "POST", auth+"/otp/send", "", m{"email": email}, http.StatusOK)
	unknown := e.a.call(t, "POST", auth+"/otp/send", "", m{"email": "nobody@example.com"}, http.StatusOK)
	if len(late) != 2 || len(unknown) != 2 {
		t.Errorf("expired %v, unknown %v", late, unknown)
	}
	states := func() string {
		t.Helper()
		out := e.a.call(t, "GET", "/admin/v1/admins?sort=email", by, nil, http.StatusOK)
		s := ""
		for _, it := range out["items"].([]any) {
			s += it.(m)["email"].(string) + "=" + it.(m)["sign_in"].(string) + " "
		}
		return s
	}
	if s := states(); !strings.Contains(s, email+"=invitation_expired") || !strings.Contains(s, "other@example.com=ready") {
		t.Errorf("states: %s", s)
	}
	invite(boss, http.StatusOK)
	if s := states(); !strings.Contains(s, email+"=invited") {
		t.Errorf("states: %s", s)
	}
	mfa = code()
	secret = mfa["secret"].(string)
	fresh = totp(mfa["mfa_token"], first, http.StatusOK)["access_token"].(string)

	// Disabled: nothing works any more.
	half = login(first, http.StatusOK)["mfa_token"]
	e.a.call(t, "POST", "/admin/v1/admins/"+boss+"/disable", by, m{"reason": "left the team"}, http.StatusOK)
	me(fresh, http.StatusUnauthorized)
	totp(half, "", http.StatusUnauthorized)
	refused("disabled", login(first, http.StatusBadRequest), invalid)

	// No secret in the audit log.
	var log string
	if err := e.pool.QueryRow(ctx, `SELECT string_agg(l::text, ' ') FROM app.audit_logs l`).Scan(&log); err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{first, second, third, "argon2id"} {
		if strings.Contains(log, s) {
			t.Errorf("the audit log contains %q", s)
		}
	}
	for _, s := range []string{"admin.totp_enrolled", "admin.password_reset", "admin.password_changed", "admins.invite"} {
		if !strings.Contains(log, s) {
			t.Errorf("the audit log lacks %s", s)
		}
	}
}

// Guessing one admin's password stops working after ten tries, whichever instance is asked, and asking for codes
// doesn't tell who is an admin.
func TestAdminGuessing(t *testing.T) {
	t.Parallel()
	e := adminSetup(t)
	if _, err := e.pool.Exec(context.Background(), `INSERT INTO app.admin_users (id, email, display_name, roles) VALUES ($1, 'boss@example.com', 'Admin', '{support}')`, uuid.New()); err != nil {
		t.Fatal(err)
	}
	adminSignIn(t, e.a, "boss@example.com")
	try := func(in instance, pw string, want int) map[string]any {
		t.Helper()
		return in.call(t, "POST", "/admin/v1/auth/login", "", map[string]any{"email": "boss@example.com", "password": pw}, want)
	}
	for i := range 10 {
		try([]instance{e.a, e.b}[i%2], "not-the-password", http.StatusBadRequest)
	}
	if got := try(e.a, adminPassword, http.StatusTooManyRequests); got["retry_after_s"] == nil {
		t.Errorf("no waiting time: %v", got)
	}
	send := func(email string, want int) {
		t.Helper()
		e.b.call(t, "POST", "/admin/v1/auth/otp/send", "", map[string]any{"email": email}, want)
	}
	for range 2 { // the third for each: the admin set up their sign-in with one
		send("boss@example.com", http.StatusOK)
		send("nobody@example.com", http.StatusOK)
	}
	send("nobody@example.com", http.StatusOK)
	send("nobody@example.com", http.StatusTooManyRequests)
	send("boss@example.com", http.StatusTooManyRequests)
}
