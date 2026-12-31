package app

import (
	"context"
	"net/http"
	"slices"
	"testing"
)

// The social sign-in routes of the whole API. Signing in with a real token is tested in the auth module; here the
// link is written straight to the database, as if Facebook had shared no address.
func TestSocialRoutes(t *testing.T) {
	t.Parallel()
	dsn, pool := newDatabase(t)
	cfg := testConfig(dsn)
	cfg.Admin.Addr = "" // the admin API on the same port
	cfg.Social.GoogleClientIDs = []string{"1-web.apps.googleusercontent.com", "1-android.apps.googleusercontent.com"}
	cfg.Social.FacebookAppID, cfg.Social.FacebookAppSecret = "42", "never-shown"
	e := &env{pool: pool, cfg: cfg}
	e.a, e.b = e.start(t, cfg), e.start(t, cfg)
	ctx := context.Background()
	type m = map[string]any
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}

	ids := e.a.call(t, "GET", "/mobile/v1/auth/social", "", nil, http.StatusOK)
	g, _ := ids["google"].(m)
	f, _ := ids["facebook"].(m)
	if g["client_id"] != "1-web.apps.googleusercontent.com" || len(g) != 1 || f["app_id"] != "42" || f["version"] == "" || len(f) != 2 {
		t.Errorf("public IDs = %v", ids)
	}
	if body := e.a.call(t, "POST", "/v1/auth/social", "", m{"provider": "google", "token": "forged"}, http.StatusBadRequest); body["code"] != "auth.social_invalid" {
		t.Errorf("forged token: %v", body)
	}
	if body := e.a.call(t, "POST", "/v1/auth/social/confirm", "", m{"challenge_id": "x", "code": "123456"}, http.StatusBadRequest); body["code"] != "auth.otp_invalid" {
		t.Errorf("unknown challenge: %v", body)
	}

	// A user who came from Facebook without an address.
	token := e.signIn(t, "user@example.com")
	id := e.a.call(t, "GET", "/v1/me", token, nil, http.StatusOK)["id"].(string)
	exec(`INSERT INTO app.user_identities (provider, subject, user_id) VALUES ('facebook', '7', $1), ('facebook', '8', $1)`, id)
	exec(`UPDATE app.users SET email = NULL WHERE id = $1`, id)
	linked := func() []any {
		return e.b.call(t, "GET", "/v1/me", token, nil, http.StatusOK)["linked_accounts"].([]any)
	}
	if got := linked(); !slices.Equal(got, []any{"facebook"}) {
		t.Errorf("linked = %v", got)
	}

	// The console can still edit such a user.
	exec(`INSERT INTO app.admin_users (id, email, display_name, roles) VALUES (gen_random_uuid(), 'admin@example.com', 'Admin', '{superadmin}')`)
	admin := adminSignIn(t, e.a, "admin@example.com")
	e.a.call(t, "PATCH", "/admin/v1/users/"+id, admin, m{"reason": "asked by the user", "data": m{"name": "রহিমা খাতুন চৌধুরী", "email": nil, "phone": nil}}, http.StatusOK)

	if body := e.a.call(t, "DELETE", "/v1/me/linked-accounts/facebook", token, nil, http.StatusConflict); body["reason"] != "last_sign_in" {
		t.Errorf("unlink the only way in: %v", body)
	}
	e.a.call(t, "POST", "/v1/me/contact/code", "", m{"channel": "email", "destination": "new@example.com"}, http.StatusUnauthorized)
	ch := e.a.call(t, "POST", "/v1/me/contact/code", token, m{"channel": "email", "destination": "new@example.com"}, http.StatusAccepted)
	e.b.call(t, "POST", "/mobile/v1/me/contact", token, m{"challenge_id": ch["challenge_id"], "code": ch["dev_code"]}, http.StatusNoContent)
	e.b.call(t, "DELETE", "/v1/me/linked-accounts/facebook", token, nil, http.StatusNoContent)
	if me := e.a.call(t, "GET", "/v1/me", token, nil, http.StatusOK); me["email"] != "new@example.com" || len(linked()) != 0 {
		t.Errorf("me = %v", me)
	}

	// Deleting the user frees the Facebook account for a new one.
	exec(`INSERT INTO app.user_identities (provider, subject, user_id) VALUES ('facebook', '7', $1)`, id)
	e.a.call(t, "DELETE", "/admin/v1/users/"+id, admin, m{"reason": "asked by the user"}, http.StatusOK)
	var n int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM app.user_identities`).Scan(&n); err != nil || n != 0 {
		t.Errorf("%d links left after deleting the user (%v)", n, err)
	}
}
