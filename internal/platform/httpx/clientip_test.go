package httpx

import (
	"log/slog"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
)

func TestClientIP(t *testing.T) {
	const rest = `{"identity":{"sourceIp":"198.51.100.1"}}`
	for _, tc := range []struct {
		name    string
		proxies []string
		lambda  bool
		peer    string
		headers map[string]string
		want    string
	}{
		{"direct: forwarded header ignored", nil, false, "192.0.2.1:1", map[string]string{"X-Forwarded-For": "1.1.1.1"}, "192.0.2.1"},
		{"direct: lambda header ignored", nil, false, "192.0.2.1:1", map[string]string{"X-Amzn-Request-Context": rest, lambdaIPHeader: "1.1.1.1"}, "192.0.2.1"},
		{"trusted proxy", []string{"10.0.0.0/8"}, false, "10.0.0.1:1", map[string]string{"X-Forwarded-For": "1.1.1.1, 198.51.100.1"}, "198.51.100.1"},
		{"lambda: REST API", nil, true, "127.0.0.1:1", map[string]string{"X-Amzn-Request-Context": rest}, "198.51.100.1"},
		{"lambda: HTTP API or function URL", nil, true, "127.0.0.1:1", map[string]string{"X-Amzn-Request-Context": `{"http":{"sourceIp":"2001:db8::1"}}`}, "2001:db8::1"},
		{"lambda: forged headers ignored", nil, true, "127.0.0.1:1", map[string]string{"X-Amzn-Request-Context": rest,
			"X-Forwarded-For": "1.1.1.1", "X-Real-IP": "1.1.1.1", lambdaIPHeader: "1.1.1.1"}, "198.51.100.1"},
		{"lambda: no context, forged headers", nil, true, "127.0.0.1:1", map[string]string{"X-Forwarded-For": "1.1.1.1", "X-Real-IP": "1.1.1.1",
			lambdaIPHeader: "1.1.1.1"}, "127.0.0.1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := NewEngine(slog.New(slog.DiscardHandler), nil, tc.proxies, tc.lambda)
			got := ""
			e.GET("/", func(c *gin.Context) { got = c.ClientIP() })
			r := httptest.NewRequest("GET", "/", nil)
			r.RemoteAddr = tc.peer
			for k, v := range tc.headers {
				r.Header.Set(k, v)
			}
			e.ServeHTTP(httptest.NewRecorder(), r)
			if got != tc.want {
				t.Fatalf("ClientIP = %q, want %q", got, tc.want)
			}
		})
	}
}
