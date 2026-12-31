// Package api holds the OpenAPI 3.1 contracts of the public and admin APIs and serves them with
// Swagger UI. The YAML files are written by hand; the tests next to each router fail when a route
// and its contract drift apart.
package api

import (
	_ "embed"
	"net/http"

	"github.com/gin-gonic/gin"
)

var (
	// Public describes /v1 (also served as /mobile/v1), Admin describes /admin/v1.
	//go:embed public.yaml
	Public []byte
	//go:embed admin.yaml
	Admin []byte

	//go:embed docs.html
	page []byte
)

// Docs serves Swagger UI at /docs and spec at /docs/openapi.yaml, below the group's path. Register it in local and dev only.
func Docs(r gin.IRoutes, spec []byte) {
	r.GET("/docs", func(c *gin.Context) { c.Data(http.StatusOK, "text/html; charset=utf-8", page) })
	r.GET("/docs/openapi.yaml", func(c *gin.Context) { c.Data(http.StatusOK, "text/yaml; charset=utf-8", spec) })
}
