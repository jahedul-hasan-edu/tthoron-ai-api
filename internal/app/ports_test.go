package app

import (
	"crypto/ed25519"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"tthoron/backend/internal/config"
	"tthoron/backend/internal/platform/redisx"
)

func TestOnePort(t *testing.T) {
	const webOrigin, consoleOrigin = "http://web.test", "http://console.test"
	build := func(serve, httpAddr, adminAddr string) map[string]*http.Server {
		var cfg config.Config
		cfg.Env, cfg.Serve, cfg.HTTPAddr, cfg.Admin.Addr = "local", serve, httpAddr, adminAddr
		cfg.WebOrigins, cfg.Admin.ConsoleOrigins = []string{webOrigin}, []string{consoleOrigin}
		cfg.JWT.Priv = ed25519.NewKeyFromSeed(make([]byte, 32))
		cfg.Admin.Priv = cfg.JWT.Priv
		setupMu.Lock() // the admin route table is package-level state
		defer setupMu.Unlock()
		return wire(cfg, quiet, nil, redisx.NewMemory()).servers
	}
	do := func(srv *http.Server, method, path, origin string) *httptest.ResponseRecorder {
		w, r := httptest.NewRecorder(), httptest.NewRequest(method, path, strings.NewReader("{}"))
		if origin != "" {
			r.Header.Set("Origin", origin)
		}
		srv.Handler.ServeHTTP(w, r)
		return w
	}
	type want map[string]int // path -> status without a token: 401 = the route is there
	check := func(name string, srv *http.Server, w want) {
		t.Helper()
		for path, code := range w {
			if got := do(srv, "GET", path, "").Code; got != code {
				t.Errorf("%s: GET %s = %d, want %d", name, path, got, code)
			}
		}
	}

	for _, adminAddr := range []string{"", ":1000"} {
		s := build(config.ServeAll, ":1000", adminAddr)
		if len(s) != 1 || s["api"].Addr != ":1000" {
			t.Fatalf("admin.addr %q: servers %v, want one on :1000", adminAddr, s)
		}
		check("one port", s["api"], want{
			"/healthz": 200, "/v1/me": 401, "/mobile/v1/me": 401, "/admin/v1/me": 401, "/docs": 200, "/admin/docs": 200,
			"/admin/v1/nope": 404, "/mobile/nope": 404, "/mobile/admin/v1/me": 404, "/mobile/v1/../../admin/v1/me": 404,
			"/mobilex/v1/me": 404, "/administrator": 404, "/v1/admin/v1/me": 404,
		})
		// Each API keeps its own CORS origins: the web app's origin must not open the admin API.
		for _, c := range []struct {
			path, origin string
			ok           bool
		}{{"/admin/v1/me", consoleOrigin, true}, {"/admin/v1/me", webOrigin, false}, {"/v1/me", webOrigin, true}, {"/v1/me", consoleOrigin, false}} {
			if got := do(s["api"], "OPTIONS", c.path, c.origin).Header().Get("Access-Control-Allow-Origin") != ""; got != c.ok {
				t.Errorf("CORS %s from %s allowed = %v, want %v", c.path, c.origin, got, c.ok)
			}
		}
	}

	// A separate admin listener keeps the admin API off the public one.
	s := build(config.ServeAll, ":1000", ":9090")
	check("public listener", s["api"], want{"/v1/me": 401, "/mobile/v1/me": 401, "/admin/v1/me": 404, "/admin/docs": 404})
	check("admin listener", s["admin api"], want{"/admin/v1/me": 401, "/healthz": 200, "/v1/me": 404, "/mobile/v1/me": 404})
	s = build(config.ServeAPI, ":1000", "")
	check("api only", s["api"], want{"/v1/me": 401, "/admin/v1/me": 404})
	if len(s) != 1 {
		t.Errorf("api only: %d servers", len(s))
	}
	s = build(config.ServeAdmin, ":1000", "")
	if len(s) != 1 || s["admin api"].Addr != ":1000" {
		t.Errorf("admin only without admin.addr: %v, want one on :1000", s)
	}
}
