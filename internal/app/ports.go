package app

import (
	"net/http"
	"strings"
)

// onePort serves every API on one listener, told apart by path:
//
//	/admin/...      the admin API, with its own sign-in, network allowlist and CORS origins
//	/mobile/v1/...  the public API, for the mobile app
//	anything else   the public API as it is (/v1/...)
//
// admin is nil when it has a listener of its own (admin.addr) or isn't served by this process.
func onePort(public, admin http.Handler) http.Handler {
	mobile := http.StripPrefix("/mobile", public)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case admin != nil && (r.URL.Path == "/admin" || strings.HasPrefix(r.URL.Path, "/admin/")):
			admin.ServeHTTP(w, r)
		case strings.HasPrefix(r.URL.Path, "/mobile/v1/"):
			mobile.ServeHTTP(w, r)
		default:
			public.ServeHTTP(w, r)
		}
	})
}
