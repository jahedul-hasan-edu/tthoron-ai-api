package app

import (
	"crypto/ed25519"
	"testing"

	"github.com/gin-gonic/gin"

	"tthoron/backend/api"
	"tthoron/backend/api/apitest"
	"tthoron/backend/internal/config"
	"tthoron/backend/internal/platform/redisx"
)

// api/public.yaml describes exactly the public routes, and Swagger UI is served in local and dev only.
func TestPublicContractMatchesRoutes(t *testing.T) {
	routes := func(env string) gin.RoutesInfo {
		var cfg config.Config
		cfg.Env = env
		cfg.JWT.Priv = ed25519.NewKeyFromSeed(make([]byte, 32))
		setupMu.Lock() // the admin route table is package-level state
		defer setupMu.Unlock()
		return wire(cfg, quiet, nil, redisx.NewMemory()).servers["api"].Handler.(*gin.Engine).Routes()
	}
	local := routes("local") // includes the fake payment routes
	apitest.Check(t, api.Public, local)
	if !apitest.HasDocs(local) {
		t.Error("local: /docs is not served")
	}
	if apitest.HasDocs(routes("prod")) {
		t.Error("prod: /docs must not be served")
	}
}
