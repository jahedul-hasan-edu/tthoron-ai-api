package config

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func fakeParameter(t *testing.T, value string, err error) {
	t.Helper()
	old := readParameter
	t.Cleanup(func() { readParameter = old })
	readParameter = func(_ context.Context, name string) (string, error) {
		if name != "/tthoron/prod/app-config" {
			t.Errorf("read parameter %q", name)
		}
		return value, err
	}
}

func TestReadEnvFromParameter(t *testing.T) {
	setCfg(t, "")
	t.Setenv(SSMVar, "/tthoron/prod/app-config")
	t.Setenv("DB_DSN", "")
	t.Setenv("DB_MAX_CONNS", "3")
	fakeParameter(t, `{"db": {"dsn": "postgres://from-parameter", "max_conns": 9}}`, nil)
	e, err := ReadEnv()
	if err != nil || e.DBDSN != "postgres://from-parameter" || e.DBMaxConns != 3 { // a plain variable still wins
		t.Fatalf("%v %q %d", err, e.DBDSN, e.DBMaxConns)
	}

	fakeParameter(t, "", errors.New("AccessDenied"))
	if _, err := ReadEnv(); err == nil || !strings.Contains(err.Error(), "AccessDenied") {
		t.Fatalf("a failed read must stop startup, got %v", err)
	}

	t.Setenv(ConfigVar, `{"db": {"dsn": "postgres://from-env"}}`)
	if _, err := ReadEnv(); err == nil || !strings.Contains(err.Error(), "not both") {
		t.Fatalf("two sources must be refused, got %v", err)
	}
}

func TestServe(t *testing.T) {
	const seed = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	const public = `"db": {"dsn": "postgres://x"}, "mail": {"resend_api_key": "k", "from": "a@b.c"},
		"auth": {"jwt_ed25519_seed": "` + seed + `", "otp_pepper": "0123456789abcdef"}`
	const admin = `, "admin": {"jwt_ed25519_seed": "` + seed + `", "totp_key": "` + seed + `", "allowed_cidrs": ["203.0.113.0/24"]}`
	for _, tc := range []struct{ serve, extra, wantErr string }{
		{"api", "", ""}, // the public API needs no admin secrets
		{"admin", "", "admin.jwt_ed25519_seed"},
		{"all", "", "admin.allowed_cidrs"},
		{"admin", admin, ""},
		{"all", admin, ""},
		{"both", admin, "app.serve must be"},
	} {
		setCfg(t, `{"app": {"env": "prod", "serve": "`+tc.serve+`"}, `+public+tc.extra+`}`)
		for _, v := range []string{"DB_DSN", "APP_SERVE", SSMVar, "AWS_LAMBDA_FUNCTION_NAME"} {
			t.Setenv(v, "")
		}
		c, err := Load()
		if tc.wantErr == "" && (err != nil || c.Serve != tc.serve || c.Lambda) {
			t.Errorf("%s: %v %+v", tc.serve, err, c.Serve)
		}
		if tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)) {
			t.Errorf("%s: error %v, want %q", tc.serve, err, tc.wantErr)
		}
	}
}
