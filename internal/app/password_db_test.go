package app

import (
	"context"
	"net/http"
	"testing"

	"github.com/google/uuid"
)

// The password routes of the whole API, on two instances behind a transaction pooler: the web app talks to
// one and the mobile app to the other.
func TestPasswordRoutes(t *testing.T) {
	t.Parallel()
	dsn, pool := newDatabase(t)
	cfg := testConfig(dsn)
	cfg.Admin.Addr = "" // the admin API on the same port
	e := &env{pool: pool, cfg: cfg}
	e.a, e.b = e.start(t, cfg), e.start(t, cfg)
	const web, mobile = "/v1", "/mobile/v1"
	const email, first, second, third = "user@example.com", "mango-river-boat", "green-hill-station", "quiet-lamp-window"
	type m = map[string]any
	reason := func(body m) any { // the error code, and the reason if there is one
		if r := body["reason"]; r != nil {
			return r
		}
		return body["code"]
	}
	refused := func(what string, body m, want string) {
		t.Helper()
		if got := reason(body); got != want {
			t.Errorf("%s: %v, want %s (%v)", what, got, want, body)
		}
	}
	proof := func(ch m, pw string) m {
		return m{"challenge_id": ch["challenge_id"], "code": ch["dev_code"], "password": pw}
	}
	dest := m{"channel": "email", "destination": email}

	// Sign up on one instance with a code from the other.
	ch := e.a.call(t, "POST", web+"/auth/signup/code", "", dest, http.StatusAccepted)
	refused("weak password", e.b.call(t, "POST", web+"/auth/signup", "", proof(ch, "password1"), http.StatusBadRequest), "validation.failed")
	tok := e.b.call(t, "POST", web+"/auth/signup", "", proof(ch, first), http.StatusOK)
	here := tok["access_token"].(string)
	if tok["is_new_user"] != true {
		t.Error("sign-up: not a new user")
	}
	if me := e.a.call(t, "GET", web+"/me", here, nil, http.StatusOK); me["has_password"] != true || me["email"] != email {
		t.Errorf("me = %v", me)
	}

	// Log in on the phone; then changing the password on the web signs the phone out.
	refused("wrong password", e.b.call(t, "POST", mobile+"/auth/login", "", m{"identifier": email, "password": second}, http.StatusBadRequest), "auth.password_invalid")
	refused("unknown account", e.b.call(t, "POST", mobile+"/auth/login", "", m{"identifier": "nobody@example.com", "password": first}, http.StatusBadRequest), "auth.password_invalid")
	phone := e.b.call(t, "POST", mobile+"/auth/login", "", m{"identifier": email, "password": first}, http.StatusOK)["access_token"].(string)
	e.b.call(t, "POST", web+"/auth/password/change", "", m{"current_password": first, "password": second}, http.StatusUnauthorized)
	refused("wrong current password", e.b.call(t, "POST", web+"/auth/password/change", here, m{"current_password": second, "password": third}, http.StatusBadRequest), "auth.password_invalid")
	e.b.call(t, "POST", web+"/auth/password/change", here, m{"current_password": first, "password": second}, http.StatusNoContent)
	e.a.call(t, "GET", web+"/me", here, nil, http.StatusOK)
	e.a.call(t, "GET", mobile+"/me", phone, nil, http.StatusUnauthorized)

	// Reset signs everything out.
	ch = e.a.call(t, "POST", mobile+"/auth/password/forgot", "", dest, http.StatusAccepted)
	reset := e.b.call(t, "POST", mobile+"/auth/password/reset", "", proof(ch, third), http.StatusOK)["access_token"].(string)
	e.a.call(t, "GET", web+"/me", here, nil, http.StatusUnauthorized)
	e.a.call(t, "GET", web+"/me", reset, nil, http.StatusOK)

	// Asking for a reset looks the same for an address that nobody uses.
	known, unknown := ch, e.a.call(t, "POST", web+"/auth/password/forgot", "", m{"channel": "email", "destination": "nobody@example.com"}, http.StatusAccepted)
	for k := range known {
		if _, ok := unknown[k]; !ok || len(known) != len(unknown) {
			t.Errorf("the answers differ: %v and %v", known, unknown)
		}
	}
	refused("reset without an account", e.b.call(t, "POST", web+"/auth/password/reset", "", proof(unknown, first), http.StatusNotFound), "no_account")

	// A customer's code isn't an admin's, even for the same address.
	if _, err := pool.Exec(context.Background(), `INSERT INTO app.admin_users (id, email, display_name, roles) VALUES ($1, $2, 'Admin', '{superadmin}')`, uuid.New(), "admin@example.com"); err != nil {
		t.Fatal(err)
	}
	ch = e.a.call(t, "POST", web+"/auth/otp/send", "", m{"channel": "email", "destination": "admin@example.com"}, http.StatusAccepted)
	refused("customer code on the console", e.b.call(t, "POST", "/admin/v1/auth/otp/verify", "", m{"challenge_id": ch["challenge_id"], "code": ch["dev_code"]}, http.StatusBadRequest), "auth.otp_invalid")
	admin := adminSignIn(t, e.a, "admin@example.com")

	// Deleting the user deletes the password.
	count := func() (n int) {
		if err := pool.QueryRow(context.Background(), `SELECT count(*) FROM app.user_passwords`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	var id string
	if err := pool.QueryRow(context.Background(), `SELECT id::text FROM app.users WHERE email = $1`, email).Scan(&id); err != nil || count() != 1 {
		t.Fatalf("user %q, %d passwords, %v", id, count(), err)
	}
	e.b.call(t, "DELETE", "/admin/v1/users/"+id, admin, m{"reason": "asked by the user"}, http.StatusOK)
	if n := count(); n != 0 {
		t.Errorf("%d passwords left after deleting the user", n)
	}
	e.a.call(t, "GET", web+"/me", reset, nil, http.StatusUnauthorized)
	refused("log in to a deleted account", e.a.call(t, "POST", web+"/auth/login", "", m{"identifier": email, "password": third}, http.StatusBadRequest), "auth.password_invalid")
}
