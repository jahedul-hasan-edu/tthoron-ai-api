// Package apitest checks a router against its OpenAPI contract. Only tests import it.
package apitest

import (
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/goccy/go-yaml"
)

var (
	ginParam  = regexp.MustCompile(`:(\w+)`)
	pathParam = regexp.MustCompile(`\{([^}]+)\}`)
	methods   = []string{"get", "put", "post", "delete", "patch"}
)

// Template turns a Gin path (/a/:id) into an OpenAPI one (/a/{id}).
func Template(path string) string { return ginParam.ReplaceAllString(path, "{$1}") }

// Check fails the test unless spec is an OpenAPI 3.1 document that describes exactly the given routes
// (the /docs pages aside), with resolvable references, unique operation ids and declared path parameters.
// It returns each operation's x-permission, keyed "METHOD /path".
func Check(t *testing.T, spec []byte, routes gin.RoutesInfo) map[string]string {
	t.Helper()
	var doc map[string]any
	if err := yaml.Unmarshal(spec, &doc); err != nil {
		t.Fatalf("parse contract: %v", err)
	}
	if v, _ := doc["openapi"].(string); !strings.HasPrefix(v, "3.1") {
		t.Fatalf("openapi = %q, want 3.1", v)
	}

	lookup := func(ref string) map[string]any {
		cur := doc
		for _, part := range strings.Split(strings.TrimPrefix(ref, "#/"), "/") {
			cur, _ = cur[part].(map[string]any)
		}
		return cur
	}
	var walk func(v any)
	walk = func(v any) {
		switch x := v.(type) {
		case map[string]any:
			for key, child := range x {
				if child == nil { // an unquoted comma in a {...} mapping splits the text into an empty key
					t.Errorf("key %q has no value: quote the text it came from", key)
				}
			}
			if ref, ok := x["$ref"].(string); ok && lookup(ref) == nil {
				t.Errorf("unresolved $ref %s", ref)
			}
			for _, child := range x {
				walk(child)
			}
		case []any:
			for _, child := range x {
				walk(child)
			}
		}
	}
	walk(doc)

	perms, ids := map[string]string{}, map[string]bool{}
	paths, _ := doc["paths"].(map[string]any)
	for path, raw := range paths {
		item, _ := raw.(map[string]any)
		for _, method := range methods {
			op, ok := item[method].(map[string]any)
			if !ok {
				continue
			}
			key := strings.ToUpper(method) + " " + path
			perms[key], _ = op["x-permission"].(string)
			if id, _ := op["operationId"].(string); id == "" || ids[id] {
				t.Errorf("%s: operationId %q is missing or repeated", key, id)
			} else {
				ids[id] = true
			}
			if r, _ := op["responses"].(map[string]any); len(r) == 0 {
				t.Errorf("%s: no responses", key)
			}
			var declared, want []string
			shared, _ := item["parameters"].([]any)
			own, _ := op["parameters"].([]any)
			for _, p := range slices.Concat(shared, own) {
				m, _ := p.(map[string]any)
				if ref, ok := m["$ref"].(string); ok {
					m = lookup(ref)
				}
				if m["in"] == "path" && m["required"] == true {
					name, _ := m["name"].(string)
					declared = append(declared, name)
				}
			}
			for _, m := range pathParam.FindAllStringSubmatch(path, -1) {
				want = append(want, m[1])
			}
			slices.Sort(declared)
			slices.Sort(want)
			if !slices.Equal(declared, want) {
				t.Errorf("%s: path parameters declared %v, template has %v", key, declared, want)
			}
		}
	}

	served := map[string]bool{}
	for _, r := range routes {
		if isDocs(r.Path) {
			continue
		}
		key := r.Method + " " + Template(r.Path)
		served[key] = true
		if _, ok := perms[key]; !ok {
			t.Errorf("route %s is not in the contract", key)
		}
	}
	for key := range perms {
		if !served[key] {
			t.Errorf("contract has %s, which no route serves", key)
		}
	}
	return perms
}

// HasDocs reports whether the Swagger UI routes are registered.
func HasDocs(routes gin.RoutesInfo) bool {
	return slices.ContainsFunc(routes, func(r gin.RouteInfo) bool { return isDocs(r.Path) })
}

func isDocs(path string) bool {
	path = strings.TrimPrefix(path, "/admin")
	return path == "/docs" || strings.HasPrefix(path, "/docs/")
}
