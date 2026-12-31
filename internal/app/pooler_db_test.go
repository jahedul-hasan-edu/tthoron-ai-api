package app

import (
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base32"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"tthoron/backend/internal/config"
)

// Behind a transaction pooler pgx sends parameters without knowing the column types, so a statement can
// fail there and work on a direct connection. This runs the same requests in both modes: every read route
// of both APIs, sign-in, and the admin writes.
func TestSameResultsBehindATransactionPooler(t *testing.T) {
	t.Parallel()
	results := map[config.PoolerMode][]string{}
	for _, mode := range []config.PoolerMode{config.PoolerSession, config.PoolerTransaction} {
		results[mode] = exercise(t, mode)
	}
	direct, pooled := results[config.PoolerSession], results[config.PoolerTransaction]
	if len(direct) != len(pooled) {
		t.Fatalf("%d requests on a direct connection, %d behind the pooler", len(direct), len(pooled))
	}
	for i := range direct {
		if direct[i] != pooled[i] {
			t.Errorf("direct: %s\npooler: %s", direct[i], pooled[i])
		}
	}
}

var anID = regexp.MustCompile(`[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}`)

func exercise(t *testing.T, mode config.PoolerMode) (log []string) {
	ctx := context.Background()
	dsn, pool := newDatabase(t)
	cfg := testConfig(dsn)
	cfg.DB.Pooler = mode
	a := newApp(t, cfg)
	pub, adm := a.public, a.adminAPI
	api, console := instance{httptest.NewServer(pub), a}, instance{httptest.NewServer(adm), a}
	t.Cleanup(api.Close)
	t.Cleanup(console.Close)

	id := func(sql string) string { // an id from the database, "" when there is no such row
		t.Helper()
		var v string
		_ = pool.QueryRow(ctx, sql).Scan(&v)
		return v
	}
	do := func(in instance, method, path, token string, body any, ok func(int) bool) {
		t.Helper()
		resp := in.do(t, ctx, method, path, token, body, nil)
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if !ok(resp.StatusCode) {
			t.Errorf("%s: %s %s = %d %s", mode, method, path, resp.StatusCode, b)
		}
		log = append(log, fmt.Sprintf("%s %s = %d", method, anID.ReplaceAllString(path, "ID"), resp.StatusCode)) // ids differ between the databases
	}
	success := func(code int) bool { return code >= 200 && code < 300 }
	noFault := func(code int) bool { return code < 500 }

	// A signed-in user with a wallet and one finished chat (the fake provider answers).
	ch := api.call(t, "POST", "/v1/auth/otp/send", "", map[string]any{"channel": "email", "destination": "user@example.com"}, http.StatusAccepted)
	user := api.call(t, "POST", "/v1/auth/otp/verify", "", map[string]any{"challenge_id": ch["challenge_id"], "code": ch["dev_code"], "device_id": "device-0001"}, http.StatusOK)
	token := user["access_token"].(string)
	conv := api.call(t, "POST", "/v1/conversations", token, map[string]any{}, http.StatusOK)["id"].(string)
	chat := rest(t, sse(api.do(t, ctx, "POST", "/v1/conversations/"+conv+"/messages", token, map[string]any{"content": "Hello"}, map[string]string{"Idempotency-Key": "k"})))
	if text(chat) == "" || chat[len(chat)-1].Name != "done" {
		t.Fatalf("%s: chat = %v", mode, chat)
	}
	do(api, "PATCH", "/v1/conversations/"+conv, token, map[string]any{"title": "Renamed", "pinned": true}, success)
	do(api, "POST", "/v1/auth/refresh", "", map[string]any{"refresh_token": user["refresh_token"]}, success)

	// Two admins, so that one can approve the other's requests.
	admins := [2]string{}
	for i := range admins {
		email := fmt.Sprintf("admin%d@example.com", i)
		if _, err := pool.Exec(ctx, `INSERT INTO app.admin_users (id, email, display_name, roles) VALUES ($1, $2, 'Admin', '{superadmin}')`, uuid.New(), email); err != nil {
			t.Fatal(err)
		}
		admins[i] = adminSignIn(t, console, email)
	}
	userID, wsID := id(`SELECT id::text FROM app.users`), id(`SELECT id::text FROM app.workspaces`)
	write := func(method, path string, data map[string]any) {
		t.Helper()
		do(console, method, "/admin/v1"+path, admins[0], map[string]any{"reason": "pooler mode test", "data": data}, success)
		// Approve it if it was queued for a second admin.
		if ap := id(`SELECT id::text FROM app.admin_approvals WHERE status = 'pending'`); ap != "" {
			do(console, "POST", "/admin/v1/approvals/"+ap+"/approve", admins[1], map[string]any{}, success)
			if st := id(`SELECT status || ' ' || action FROM app.admin_approvals WHERE id = '` + ap + `'`); !strings.HasPrefix(st, "executed") {
				t.Errorf("%s: approval ended as %q", mode, st)
			}
		}
	}
	day := time.Now().UTC().Format("2006-01-02")
	write("POST", "/users", map[string]any{"name": "Second", "email": "second@example.com", "phone": "+8801712345678"})
	write("PATCH", "/users/"+userID, map[string]any{"name": "First", "phone": "+8801812345678", "risk_tier": "trusted"})
	write("POST", "/users/"+userID+"/devices", map[string]any{"token": "push-token", "platform": "android", "device_id": "device-0002", "user_ip": "203.0.113.9", "primary": true})
	write("PATCH", "/devices/"+id(`SELECT id::text FROM app.devices WHERE device_id = 'device-0002'`), map[string]any{"is_active": false, "user_ip": nil})
	write("DELETE", "/devices/"+id(`SELECT id::text FROM app.devices WHERE device_id = 'device-0002'`), nil)
	write("POST", "/users/"+userID+"/risk-tier", map[string]any{"tier": "standard"})
	write("POST", "/users/"+userID+"/suspend", map[string]any{"until": time.Now().Add(time.Hour)})
	write("POST", "/users/"+userID+"/restore", nil)
	write("POST", "/workspaces/"+wsID+"/credits", map[string]any{"amount_mc": 5000, "label": "small"})
	write("POST", "/workspaces/"+wsID+"/credits", map[string]any{"amount_mc": 2_000_000, "label": "needs approval"})
	write("POST", "/users/"+userID+"/subscriptions", map[string]any{"plan_id": "silver", "grant_credits": true})
	sub := id(`SELECT id::text FROM app.subscriptions`)
	write("PATCH", "/subscriptions/"+sub, map[string]any{"current_period_end": time.Now().Add(48 * time.Hour), "cancel_at_period_end": true})
	write("POST", "/subscriptions/"+sub+"/extend", map[string]any{"days": 3})
	write("POST", "/subscriptions/"+sub+"/cancel", map[string]any{"immediate": true})
	write("DELETE", "/subscriptions/"+sub, nil)
	write("PUT", "/catalog/providers/zz-test", map[string]any{"create": true, "name": "Test", "base_url": "https://example.test/v1", "api_key": "sk-123456789"})
	write("POST", "/catalog/models", map[string]any{"model_id": "zz-model", "provider_id": "zz-test", "provider_model_id": "x/y", "display_name": "Z", "tier": "lite",
		"context_window": 8000, "max_output": 1000, "modes": []string{"text", "image"}, "temperature": 0.7, "top_k": 40, "capabilities": map[string]any{"vision": true}})
	write("PATCH", "/catalog/models/zz-model", map[string]any{"display_name": "Z2", "fallback_model_ids": []string{}, "modes": []string{"text"}, "top_p": 0.9, "temperature": nil, "reasoning_effort": "low"})
	write("POST", "/catalog/models/zz-model/prices", map[string]any{"in_mc_per_1k": 100, "cached_in_mc_per_1k": 50, "out_mc_per_1k": 200})
	write("POST", "/catalog/models/zz-model/status", map[string]any{"status": "degraded"})
	write("PUT", "/catalog/defaults/text", map[string]any{"model_id": "zz-model"})
	write("POST", "/catalog/providers/zz-test/status", map[string]any{"status": "disabled"})
	ent := json.RawMessage(id(`SELECT entitlements::text FROM app.plans WHERE id = 'silver'`))
	write("POST", "/catalog/plans", map[string]any{"plan_id": "zz-plan", "name": "Z", "rank": 9, "price_poisha": 10000, "monthly_credits_mc": 1000, "entitlements": ent, "active": true})
	write("PATCH", "/catalog/plans/zz-plan", map[string]any{"name": "Z2", "entitlements": ent})
	write("DELETE", "/catalog/plans/zz-plan", nil)
	write("PUT", "/catalog/products/zz-pack", map[string]any{"create": true, "price_poisha": 5000, "credits_mc": 1000, "validity_days": 30, "active": true})
	write("DELETE", "/catalog/products/zz-pack", nil)
	write("PUT", "/catalog/prompts/zz_prompt", map[string]any{"create": true, "name": "Z", "system_prompt": "Be brief.", "active": true, "sort": 5})
	write("DELETE", "/catalog/prompts/zz_prompt", nil)
	write("PUT", "/finance/fx", map[string]any{"day": day, "usd_bdt": 120.5, "effective_usd_bdt": 123.25, "openrouter_fee_pct": 5.5})
	write("DELETE", "/finance/fx/"+day, nil)
	write("PUT", "/finance/infra", map[string]any{"month": day[:7], "storage_vm_bdt_poisha": 100000})
	write("PUT", "/flags/feature.test", map[string]any{"value": map[string]any{"enabled": true}})
	write("PUT", "/settings/maintenance", map[string]any{"value": map[string]any{"enabled": false, "message": ""}})
	write("POST", "/admins", map[string]any{"email": "third@example.com", "display_name": "Third", "roles": []string{"support", "finance"}})
	third := id(`SELECT id::text FROM app.admin_users WHERE email = 'third@example.com'`)
	write("POST", "/admins/"+third+"/roles", map[string]any{"roles": []string{"catalog"}})
	write("POST", "/admins/"+third+"/invite", nil)
	write("POST", "/admins/"+third+"/disable", nil)
	write("POST", "/users/"+userID+"/sessions/revoke", nil)

	// Every read route, with filters where they exist. The user signs in again: the sessions were revoked.
	ch = api.call(t, "POST", "/v1/auth/otp/send", "", map[string]any{"channel": "email", "destination": "user@example.com"}, http.StatusAccepted)
	token = api.call(t, "POST", "/v1/auth/otp/verify", "", map[string]any{"challenge_id": ch["challenge_id"], "code": ch["dev_code"], "device_id": "device-0001"}, http.StatusOK)["access_token"].(string)
	param := strings.NewReplacer("/conversations/:id", "/conversations/"+conv, "/generations/:id", "/generations/"+id(`SELECT id::text FROM app.generations`),
		"/users/:id", "/users/"+userID, "/workspaces/:id", "/workspaces/"+wsID, "/models/:id", "/models/zz-model", ":id", uuid.NewString())
	for _, side := range []struct {
		in     instance
		engine *gin.Engine
		token  string
	}{{api, pub, token}, {console, adm, admins[0]}} {
		n := 0
		for _, r := range side.engine.Routes() {
			if r.Method != http.MethodGet {
				continue
			}
			n++
			path := param.Replace(r.Path)
			do(side.in, "GET", path, side.token, nil, noFault)
			do(side.in, "GET", path+"?q=example&status=active&from="+day+"&to="+day+"&limit=5", side.token, nil, noFault)
		}
		if n < 8 {
			t.Fatalf("only %d read routes found", n)
		}
	}
	if err := a.RunJobs(ctx, time.Now(), true); err != nil {
		t.Errorf("%s: jobs: %v", mode, err)
	}
	return log
}

const adminPassword = "a-long-console-password"

// authenticator returns what an authenticator app with this secret shows now.
func authenticator(t *testing.T, secret string) string {
	t.Helper()
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(secret)
	if err != nil {
		t.Fatal(err)
	}
	h := hmac.New(sha1.New, key)
	_ = binary.Write(h, binary.BigEndian, uint64(time.Now().Unix()/30))
	sum := h.Sum(nil)
	off := sum[len(sum)-1] & 0xf
	return fmt.Sprintf("%06d", (binary.BigEndian.Uint32(sum[off:])&0x7fffffff)%1_000_000)
}

// adminSignIn sets up a new admin: the email code, an authenticator and a password. It returns their access token.
func adminSignIn(t *testing.T, console instance, email string) string {
	t.Helper()
	ch := console.call(t, "POST", "/admin/v1/auth/otp/send", "", map[string]any{"email": email}, http.StatusOK)
	mfa := console.call(t, "POST", "/admin/v1/auth/otp/verify", "", map[string]any{"challenge_id": ch["challenge_id"], "code": ch["dev_code"]}, http.StatusOK)
	code := authenticator(t, mfa["secret"].(string))
	return console.call(t, "POST", "/admin/v1/auth/totp/verify", "", map[string]any{"mfa_token": mfa["mfa_token"], "code": code, "password": adminPassword}, http.StatusOK)["access_token"].(string)
}
