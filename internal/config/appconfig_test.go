package config

import (
	"strings"
	"testing"
)

func setCfg(t *testing.T, v string) {
	t.Helper()
	t.Chdir(t.TempDir()) // no .env is found from here
	t.Setenv(ConfigVar, v)
}

func TestReadEnvFromAppConfig(t *testing.T) {
	setCfg(t, `{
		"app": {"env": "dev", "web_origins": ["http://a", "http://b"]},
		"db": {"dsn": "postgres://x", "max_conns": 9}
	}`)
	t.Setenv("DB_MAX_CONNS", "")
	e, err := ReadEnv()
	if err != nil {
		t.Fatal(err)
	}
	if e.AppEnv != "dev" || e.DBDSN != "postgres://x" || e.DBMaxConns != 9 || e.WebOrigins != "http://a,http://b" {
		t.Fatalf("got %+v", e)
	}
	if e.HTTPAddr != ":1000" || e.WALang != "en_US" {
		t.Fatalf("defaults not applied: %q %q", e.HTTPAddr, e.WALang)
	}
}

func TestProcessVariableOverridesAppConfig(t *testing.T) {
	setCfg(t, `{"db": {"dsn": "postgres://from-json"}}`)
	t.Setenv("DB_DSN", "postgres://from-compose")
	e, err := ReadEnv()
	if err != nil || e.DBDSN != "postgres://from-compose" {
		t.Fatalf("%v %q", err, e.DBDSN)
	}
}

func TestAppConfigErrors(t *testing.T) {
	for in, want := range map[string]string{
		`{"db": {"dsnn": "x"}}`:         "unknown settings: db.dsnn",
		`{"dbb": {}}`:                   "unknown settings: dbb",
		`{"web": {}}`:                   "unknown settings: web",
		`{"db": {"max_conns": "many"}}`: "db.max_conns must be a whole number",
		`{"db": {"dsn": {"a": 1}}}`:     "not an object",
		`{"db": `:                       "not a valid JSON object",
		`{"extra_env": {}}`:             "unknown settings: extra_env",
		`{"providers": {"openrouter": {"api_key": "x"}}}`: "unknown settings: providers.openrouter",
		`{"app": {"web_origins": [1]}}`:                   "must be a list of strings",
	} {
		setCfg(t, in)
		t.Setenv("DB_MAX_CONNS", "")
		t.Setenv("DB_DSN", "")
		if _, err := ReadEnv(); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: got %v, want %q", in, err, want)
		}
	}
}

func TestPreviousJWTKeys(t *testing.T) {
	setCfg(t, `{"db": {"dsn": "postgres://x"}, "auth": {"jwt_previous_public_keys": ["not a key"]}}`)
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "auth.jwt_previous_public_keys must be base64 of 32 bytes") {
		t.Fatalf("a bad key was accepted: %v", err)
	}
	setCfg(t, `{"db": {"dsn": "postgres://x"}, "auth": {"jwt_previous_public_keys": ["`+strings.Repeat("A", 43)+`=", "`+strings.Repeat("B", 42)+`A="]}}`)
	c, err := Load()
	if len(c.JWT.PreviousPubs) != 2 {
		t.Fatalf("got %d keys (%v), want 2", len(c.JWT.PreviousPubs), err)
	}
}

func TestSocialSignIn(t *testing.T) {
	setCfg(t, `{"db": {"dsn": "postgres://x"}, "auth": {"google_client_ids": ["12-ab.apps.googleusercontent.com", "GOCSPX-oops"], "facebook_app_id": "123"}}`)
	c, err := Load()
	if err == nil || !strings.Contains(err.Error(), `"GOCSPX-oops" is not a client ID`) || strings.Contains(err.Error(), "12-ab") ||
		!strings.Contains(err.Error(), "needs both auth.facebook_app_id and auth.facebook_app_secret") {
		t.Fatalf("bad settings were accepted: %v", err)
	}
	if len(c.Social.GoogleClientIDs) != 2 || c.Social.GoogleClientIDs[0] != "12-ab.apps.googleusercontent.com" || c.Social.FacebookAppID != "123" {
		t.Fatalf("got %+v", c.Social)
	}
}
