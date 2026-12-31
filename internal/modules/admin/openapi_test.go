package admin

import (
	"testing"

	"tthoron/backend/api"
	"tthoron/backend/api/apitest"
)

// api/admin.yaml describes exactly the admin routes and their permissions, and Swagger UI is served in
// local and dev only.
func TestContractMatchesRoutes(t *testing.T) {
	routeTable = nil
	s := testService(t)
	s.cfg.Env = "local"
	local := s.Engine().Routes()
	documented := apitest.Check(t, api.Admin, local)
	want := map[string]string{}
	for _, r := range routeTable {
		want[r.Method+" "+apitest.Template(r.Path)] = string(r.Perm)
	}
	for op, perm := range documented {
		if perm != want[op] {
			t.Errorf("%s: x-permission %q, route requires %q", op, perm, want[op])
		}
	}
	if !apitest.HasDocs(local) {
		t.Error("local: /docs is not served")
	}
	s.cfg.Env = "prod"
	if apitest.HasDocs(s.Engine().Routes()) {
		t.Error("prod: /docs must not be served")
	}
}
