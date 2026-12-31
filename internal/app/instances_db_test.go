package app

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"

	"tthoron/backend/internal/config"
	"tthoron/backend/internal/pkg/secretbox"
	"tthoron/backend/migrations"
)

// These tests run two copies of the whole API against one database, the way AWS Lambda does: transaction
// pooler mode, two connections each, and no shared memory. Set TEST_DB_DSN to a server where the user may
// create databases: every test makes its own database and drops it.
//
//	TEST_DB_DSN=postgres://… go test ./internal/app

var quiet = slog.New(slog.DiscardHandler)

var setupMu sync.Mutex // goose and the admin route table use package-level state

func newDatabase(t *testing.T) (dsn string, pool *pgxpool.Pool) {
	t.Helper()
	base := os.Getenv("TEST_DB_DSN")
	if base == "" {
		t.Skip("TEST_DB_DSN not set")
	}
	ctx := context.Background()
	server, err := pgx.Connect(ctx, base)
	if err != nil {
		t.Fatal(err)
	}
	name := "tthoron_it_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	if _, err := server.Exec(ctx, "CREATE DATABASE "+name); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := server.Exec(ctx, "DROP DATABASE "+name+" WITH (FORCE)"); err != nil {
			t.Errorf("drop test database %s: %v", name, err)
		}
		_ = server.Close(ctx)
	})
	u, err := url.Parse(base)
	if err != nil {
		t.Fatal(err)
	}
	u.Path = "/" + name
	dsn = u.String()

	cc, err := pgx.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	sqlDB := stdlib.OpenDB(*cc)
	defer sqlDB.Close()
	setupMu.Lock()
	defer setupMu.Unlock()
	goose.SetBaseFS(migrations.FS)
	goose.SetLogger(goose.NopLogger())
	if err := goose.SetDialect("postgres"); err != nil {
		t.Fatal(err)
	}
	if err := goose.Up(sqlDB, "."); err != nil {
		t.Fatal(err)
	}
	if pool, err = pgxpool.New(ctx, dsn); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	return dsn, pool
}

func testConfig(dsn string) config.Config {
	var cfg config.Config
	cfg.Env, cfg.Serve, cfg.StateStore = "local", config.ServeAll, "postgres"
	cfg.HTTPAddr, cfg.Admin.Addr = ":1000", ":9090" // separate listeners
	cfg.DB.DSN, cfg.DB.MaxConns, cfg.DB.Pooler = dsn, 2, config.PoolerTransaction
	cfg.JWT.KID, cfg.JWT.Priv = "k1", ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, 32))
	cfg.OTPPepper = bytes.Repeat([]byte{2}, 32)
	cfg.Admin.Priv = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{3}, 32))
	cfg.Admin.TOTPKey = bytes.Repeat([]byte{4}, 32)
	cfg.Providers.KeysKey = bytes.Repeat([]byte{5}, 32)
	return cfg
}

// upstream is an AI provider whose replies the test controls word by word.
type upstream struct {
	*httptest.Server
	words chan string // sent as they arrive; close it to end the reply
	calls atomic.Int32
	gone  chan struct{} // closed when the API drops the request before the reply ends
	stop  func()        // ends any reply still open, so that a failed test ends at once
}

func newUpstream(t *testing.T) *upstream {
	stopped := make(chan struct{})
	u := &upstream{words: make(chan string), gone: make(chan struct{}), stop: sync.OnceFunc(func() { close(stopped) })}
	u.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u.calls.Add(1)
		w.Header().Set("Content-Type", "text/event-stream")
		w.(http.Flusher).Flush()
		n := 0
		for {
			select {
			case word, ok := <-u.words:
				if !ok {
					fmt.Fprintf(w, "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":100,\"completion_tokens\":%d}}\n\ndata: [DONE]\n\n", n)
					return
				}
				n += 50
				b, _ := json.Marshal(word)
				fmt.Fprintf(w, "data: {\"choices\":[{\"delta\":{\"content\":%s}}]}\n\n", b)
				w.(http.Flusher).Flush()
			case <-r.Context().Done():
				close(u.gone)
				return
			case <-stopped:
				return
			}
		}
	}))
	t.Cleanup(u.Server.Close)
	return u
}

func (u *upstream) say(t *testing.T, words ...string) {
	t.Helper()
	for _, w := range words {
		select {
		case u.words <- w:
		case <-time.After(5 * time.Second):
			t.Fatal("the API is not reading the provider's reply")
		}
	}
}

type instance struct {
	*httptest.Server
	app *App
}

type env struct {
	pool *pgxpool.Pool
	cfg  config.Config
	up   *upstream
	a, b instance
}

const testModel = "it-model"

func setup(t *testing.T) *env {
	dsn, pool := newDatabase(t)
	e := &env{pool: pool, cfg: testConfig(dsn), up: newUpstream(t)}
	ctx := context.Background()
	box, _ := secretbox.New(e.cfg.Providers.KeysKey)
	key, err := box.Seal([]byte("test-key"), secretbox.ProviderLabel("huggingface"))
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{`UPDATE app.providers SET api_key_enc = $1, base_url = $2 WHERE id = 'huggingface'`, []any{key, e.up.URL}},
		{`INSERT INTO app.models (id, provider_id, provider_model_id, display_name, tier, context_window, max_output)
			VALUES ($1, 'huggingface', 'test', 'Test model', 'lite', 32000, 1000)`, []any{testModel}},
		{`INSERT INTO app.model_prices (id, model_id, effective_from, in_mc_per_1k, out_mc_per_1k) VALUES ($1, $2, now() - interval '1 day', 100, 100)`,
			[]any{uuid.New(), testModel}},
	} {
		if _, err := pool.Exec(ctx, q.sql, q.args...); err != nil {
			t.Fatal(err)
		}
	}
	e.a, e.b = e.start(t, e.cfg), e.start(t, e.cfg)
	return e
}

func newApp(t *testing.T, cfg config.Config) *App {
	t.Helper()
	setupMu.Lock()
	defer setupMu.Unlock()
	a, err := New(context.Background(), cfg, quiet)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(a.Close)
	return a
}

func (e *env) start(t *testing.T, cfg config.Config) instance {
	t.Helper()
	a := newApp(t, cfg)
	srv := httptest.NewServer(a.servers["api"].Handler)
	t.Cleanup(srv.Close)
	return instance{srv, a}
}

func (in instance) do(t *testing.T, ctx context.Context, method, path, token string, body any, hdr map[string]string) *http.Response {
	t.Helper()
	var r io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		r = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, in.URL+path, r)
	if err != nil {
		t.Fatal(err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func (in instance) call(t *testing.T, method, path, token string, body any, want int) map[string]any {
	t.Helper()
	resp := in.do(t, context.Background(), method, path, token, body, nil)
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != want {
		t.Fatalf("%s %s = %d, want %d: %s", method, path, resp.StatusCode, want, b)
	}
	out := map[string]any{}
	_ = json.Unmarshal(b, &out)
	return out
}

// signIn asks one instance for a code and verifies it on the other.
func (e *env) signIn(t *testing.T, email string) string {
	t.Helper()
	ch := e.a.call(t, "POST", "/v1/auth/otp/send", "", map[string]any{"channel": "email", "destination": email}, http.StatusAccepted)
	tok := e.b.call(t, "POST", "/v1/auth/otp/verify", "", map[string]any{"challenge_id": ch["challenge_id"], "code": ch["dev_code"], "device_id": "test-device-1"}, http.StatusOK)
	return tok["access_token"].(string)
}

type sseEvent struct {
	ID         string
	Name, Data string
}

// sse reads a stream's events until it ends.
func sse(resp *http.Response) <-chan sseEvent {
	out := make(chan sseEvent, 1000)
	go func() {
		defer close(out)
		var ev sseEvent
		sc := bufio.NewScanner(resp.Body)
		for sc.Scan() {
			k, v, _ := strings.Cut(sc.Text(), ": ")
			switch k {
			case "id":
				ev.ID = v
			case "event":
				ev.Name = v
			case "data":
				ev.Data = v
				out <- ev
			}
		}
	}()
	return out
}

func next(t *testing.T, ch <-chan sseEvent, name string) sseEvent {
	t.Helper()
	for {
		select {
		case ev, ok := <-ch:
			if !ok {
				t.Fatalf("the stream ended before %q", name)
			}
			if ev.Name == name {
				return ev
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("no %q event within 10 s", name)
		}
	}
}

func rest(t *testing.T, ch <-chan sseEvent) []sseEvent {
	t.Helper()
	var out []sseEvent
	for {
		select {
		case ev, ok := <-ch:
			if !ok {
				return out
			}
			out = append(out, ev)
		case <-time.After(10 * time.Second):
			t.Fatalf("the stream did not end; got %v", out)
		}
	}
}

func text(evs []sseEvent) string {
	var b strings.Builder
	for _, ev := range evs {
		if ev.Name == "delta" {
			var d struct{ T string }
			_ = json.Unmarshal([]byte(ev.Data), &d)
			b.WriteString(d.T)
		}
	}
	return b.String()
}

type chatRun struct {
	conv, gen, msg string
	resp           *http.Response
	events         <-chan sseEvent
	leave          context.CancelFunc // the client disconnects
}

func (e *env) send(t *testing.T, in instance, token, key string) chatRun {
	t.Helper()
	conv := in.call(t, "POST", "/v1/conversations", token, map[string]any{"model_id": testModel}, http.StatusOK)["id"].(string)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	t.Cleanup(e.up.stop)
	resp := in.do(t, ctx, "POST", "/v1/conversations/"+conv+"/messages", token, map[string]any{"content": "Tell me a story"},
		map[string]string{"Idempotency-Key": key})
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(resp.Body)
		t.Fatalf("send = %d: %s", resp.StatusCode, b)
	}
	r := chatRun{conv: conv, resp: resp, events: sse(resp), leave: cancel}
	var meta struct {
		GenerationID string `json:"generation_id"`
		MessageID    string `json:"message_id"`
	}
	_ = json.Unmarshal([]byte(next(t, r.events, "meta").Data), &meta)
	r.gen, r.msg = meta.GenerationID, meta.MessageID
	return r
}

type stored struct {
	Gen, Msg, Hold, Content string
	Credits, Held           int64
	Slots                   int
}

func (e *env) stored(t *testing.T, gen string) stored {
	t.Helper()
	var s stored
	err := e.pool.QueryRow(context.Background(), `SELECT g.status, m.status, h.status, m.content, m.credits_mc, w.held_mc,
			(SELECT count(*) FROM app.ephemeral_slots WHERE user_key = g.user_id::text)
		FROM app.generations g JOIN app.messages m ON m.id = g.message_id
		JOIN app.credit_holds h ON h.id = g.hold_id JOIN app.credit_wallets w ON w.id = h.wallet_id
		WHERE g.id = $1`, gen).Scan(&s.Gen, &s.Msg, &s.Hold, &s.Content, &s.Credits, &s.Held, &s.Slots)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func (e *env) wait(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		if ok() {
			return
		}
	}
	t.Fatalf("timed out waiting for: %s", what)
}

// A client that loses its connection continues on another instance, from the event it last saw, while
// the reply is still being written.
func TestReconnectOnAnotherInstance(t *testing.T) {
	t.Parallel()
	e := setup(t)
	token := e.signIn(t, "a@example.com")
	run := e.send(t, e.a, token, "key-1")
	e.up.say(t, "one ", "two ")
	first := next(t, run.events, "delta")
	second := next(t, run.events, "delta")
	run.leave()

	resp := e.b.do(t, context.Background(), "GET", "/v1/generations/"+run.gen+"/stream", token, nil, map[string]string{"Last-Event-ID": second.ID})
	follow := sse(resp)
	e.up.say(t, "three ")
	if got := next(t, follow, "delta"); got.Data != `{"t":"three "}` {
		t.Fatalf("after reconnecting got %+v (already had %+v, %+v)", got, first, second)
	}
	e.up.say(t, "four") // written after the reconnect
	close(e.up.words)
	evs := rest(t, follow)
	if text(evs) != "four" || evs[len(evs)-1].Name != "done" || evs[len(evs)-1].Data != `{"status":"complete"}` {
		t.Fatalf("rest of the stream = %+v", evs)
	}

	// Replaying the whole generation later, on either instance, gives the same events.
	var streams [2][]sseEvent
	for i, in := range []instance{e.a, e.b} {
		streams[i] = rest(t, sse(in.do(t, context.Background(), "GET", "/v1/generations/"+run.gen+"/stream", token, nil, nil)))
	}
	if !slices.Equal(streams[0], streams[1]) || text(streams[0]) != "one two three four" {
		t.Fatalf("replays differ:\n%v\n%v", streams[0], streams[1])
	}

	// Sending again with the same key replays that reply; it does not start (or charge) another.
	again := e.b.do(t, context.Background(), "POST", "/v1/conversations/"+run.conv+"/messages", token, map[string]any{"content": "Tell me a story"},
		map[string]string{"Idempotency-Key": "key-1"})
	if got := rest(t, sse(again)); !slices.Equal(got, streams[0]) || e.up.calls.Load() != 1 {
		t.Fatalf("retry replayed %v, provider calls = %d", got, e.up.calls.Load())
	}

	// Another user must not see any of it.
	other := e.signIn(t, "b@example.com")
	for _, in := range []instance{e.a, e.b} {
		in.call(t, "GET", "/v1/generations/"+run.gen+"/stream", other, nil, http.StatusNotFound)
		in.call(t, "POST", "/v1/generations/"+run.gen+"/cancel", other, nil, http.StatusNotFound)
	}
}

func TestCancelFromAnotherInstance(t *testing.T) {
	t.Parallel()
	e := setup(t)
	token := e.signIn(t, "a@example.com")
	run := e.send(t, e.a, token, "key-1")
	e.up.say(t, "one ", "two ")
	next(t, run.events, "delta")
	next(t, run.events, "delta")
	e.b.call(t, "POST", "/v1/generations/"+run.gen+"/cancel", token, nil, http.StatusAccepted)
	evs := rest(t, run.events)
	if last := evs[len(evs)-1]; last.Data != `{"status":"cancelled"}` {
		t.Fatalf("stream ended with %+v", last)
	}
	select {
	case <-e.up.gone:
	case <-time.After(5 * time.Second):
		t.Fatal("the provider request was not stopped")
	}
	s := e.stored(t, run.gen)
	if s.Gen != "cancelled" || s.Content != "one two " || s.Hold != "captured" || s.Credits == 0 || s.Held != 0 || s.Slots != 0 {
		t.Fatalf("stored %+v", s)
	}
	e.b.call(t, "POST", "/v1/generations/"+run.gen+"/cancel", token, nil, http.StatusAccepted) // already over: no-op
	e.b.call(t, "POST", "/v1/generations/"+uuid.NewString()+"/cancel", token, nil, http.StatusNotFound)
}

// On Lambda nothing runs after the handler returns, so the handler must outlive a client that leaves.
func TestRequestLastsUntilTheReplyIsCharged(t *testing.T) {
	t.Parallel()
	e := setup(t)
	token := e.signIn(t, "a@example.com")
	returned := make(chan stored, 1)
	inner := e.a.app.servers["api"].Handler
	var gen atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		inner.ServeHTTP(w, r)
		if g, ok := gen.Load().(string); ok && strings.HasSuffix(r.URL.Path, "/messages") {
			returned <- e.stored(t, g) // what is in the database at the moment Lambda would freeze
		}
	}))
	t.Cleanup(srv.Close)
	run := e.send(t, instance{srv, e.a.app}, token, "key-1")
	gen.Store(run.gen)
	e.up.say(t, "one ")
	next(t, run.events, "delta")
	run.leave()
	select {
	case s := <-returned:
		t.Fatalf("the request ended while the reply was still running: %+v", s)
	case <-time.After(1500 * time.Millisecond):
	}
	e.up.say(t, "two ", "three")
	close(e.up.words)
	select {
	case s := <-returned:
		if s.Gen != "complete" || s.Msg != "complete" || s.Content != "one two three" || s.Hold != "captured" || s.Credits == 0 || s.Held != 0 || s.Slots != 0 {
			t.Fatalf("when the request ended the database had %+v", s)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the request never ended")
	}
	evs := rest(t, sse(e.b.do(t, context.Background(), "GET", "/v1/generations/"+run.gen+"/stream", token, nil, nil)))
	if text(evs) != "one two three" {
		t.Fatalf("saved events = %v", evs)
	}
}

// An instance that dies mid-reply must not leave clients waiting or the conversation stuck.
func TestLostInstance(t *testing.T) {
	t.Parallel()
	e := setup(t)
	ctx := context.Background()
	token := e.signIn(t, "a@example.com")
	run := e.send(t, e.a, token, "key-1")
	e.up.say(t, "one ", "two ")
	e.wait(t, "the events to be saved", func() bool {
		var n int
		_ = e.pool.QueryRow(ctx, `SELECT COALESCE(max(last_seq), 0) FROM app.generation_events WHERE generation_id = $1`, run.gen).Scan(&n)
		return n >= 3
	})
	// A second generation row stands in for the dead instance's: nothing renews its lease or finishes it.
	// Before it comes one whose saved events can't be read: it must not keep the others from being closed.
	lost, msg, bad := uuid.NewString(), uuid.NewString(), uuid.NewString()
	for _, q := range []string{
		`INSERT INTO app.generations (id, workspace_id, user_id, conversation_id, kind, model_id, status, lease_until)
			SELECT '` + bad + `', workspace_id, user_id, conversation_id, 'chat', model_id, 'running', now() - interval '2 minutes' FROM app.generations WHERE id = '` + run.gen + `'`,
		`INSERT INTO app.generation_events VALUES ('` + bad + `', 1, 1, '{}', now() + interval '5 minutes')`,
		`INSERT INTO app.messages (id, conversation_id, parent_id, role, status, generation_id)
			SELECT '` + msg + `', conversation_id, parent_id, 'assistant', 'streaming', '` + lost + `' FROM app.messages WHERE id = '` + run.msg + `'`,
		`INSERT INTO app.generations (id, workspace_id, user_id, conversation_id, message_id, kind, model_id, status, lease_until)
			SELECT '` + lost + `', workspace_id, user_id, conversation_id, '` + msg + `', 'chat', model_id, 'running', now() - interval '2 minutes' FROM app.generations WHERE id = '` + run.gen + `'`,
		`INSERT INTO app.generation_events SELECT '` + lost + `', seq, last_seq, events, expires_at FROM app.generation_events WHERE generation_id = '` + run.gen + `'`,
	} {
		if _, err := e.pool.Exec(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	evs := rest(t, sse(e.b.do(t, ctx, "GET", "/v1/generations/"+lost+"/stream", token, nil, nil)))
	if n := len(evs); text(evs) != "one two " || evs[n-2].Name != "error" || evs[n-1].Data != `{"status":"interrupted"}` {
		t.Fatalf("client of the dead instance got %v", evs)
	}
	if err := e.b.app.RunJobs(ctx, time.Now(), true); err == nil || !strings.Contains(err.Error(), bad) {
		t.Fatalf("jobs = %v, want an error that names generation %s", err, bad)
	}
	var gen, m, content, live string
	if err := e.pool.QueryRow(ctx, `SELECT g.status, m.status, m.content, (SELECT status FROM app.generations WHERE id = $2)
		FROM app.generations g JOIN app.messages m ON m.id = g.message_id WHERE g.id = $1`, lost, run.gen).Scan(&gen, &m, &content, &live); err != nil {
		t.Fatal(err)
	}
	if gen != "interrupted" || m != "interrupted" || content != "one two " || live != "running" {
		t.Fatalf("after the jobs: lost generation %s, message %s %q, live generation %s", gen, m, content, live)
	}
	close(e.up.words)
	rest(t, run.events)
}

func TestJobsReleaseAndDelete(t *testing.T) {
	t.Parallel()
	e := setup(t)
	ctx := context.Background()
	token := e.signIn(t, "a@example.com")
	run := e.send(t, e.a, token, "key-1")
	e.up.say(t, "one ")
	close(e.up.words)
	rest(t, run.events)
	for _, q := range []string{
		`UPDATE app.credit_holds SET status = 'active', expires_at = now() - interval '1 minute'`,
		`UPDATE app.credit_wallets w SET held_mc = (SELECT sum(amount_mc) FROM app.credit_holds h WHERE h.wallet_id = w.id AND h.status = 'active') WHERE EXISTS (SELECT 1 FROM app.credit_holds h WHERE h.wallet_id = w.id)`,
		`UPDATE app.generation_events SET expires_at = now() - interval '1 minute'`,
		`INSERT INTO app.ephemeral (key, expires_at) VALUES ('old', now() - interval '1 minute')`,
	} {
		if _, err := e.pool.Exec(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	if err := e.a.app.RunJobs(ctx, time.Date(2026, 1, 1, 0, 1, 0, 0, time.UTC), false); err != nil { // minute 1: only the every-minute jobs
		t.Fatal(err)
	}
	if s := e.stored(t, run.gen); s.Hold != "released" || s.Held != 0 {
		t.Fatalf("hold not released: %+v", s)
	}
	count := func() (n int) {
		_ = e.pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM app.generation_events) + (SELECT count(*) FROM app.ephemeral WHERE key = 'old')`).Scan(&n)
		return n
	}
	if count() == 0 {
		t.Fatal("the 5-minute jobs ran at minute 1")
	}
	if err := e.a.app.RunJobs(ctx, time.Date(2026, 1, 1, 0, 5, 0, 0, time.UTC), false); err != nil {
		t.Fatal(err)
	}
	if n := count(); n != 0 {
		t.Fatalf("%d expired rows left", n)
	}
	// Saved events are gone: a late reconnect still ends cleanly.
	if _, err := e.pool.Exec(ctx, `UPDATE app.generations SET finished_at = now() - interval '1 hour'`); err != nil {
		t.Fatal(err)
	}
	evs := rest(t, sse(e.b.do(t, ctx, "GET", "/v1/generations/"+run.gen+"/stream", token, nil, nil)))
	if len(evs) != 1 || evs[0].Data != `{"status":"complete"}` {
		t.Fatalf("late reconnect got %v", evs)
	}
}

func TestServeSplitsTheListeners(t *testing.T) {
	t.Parallel()
	dsn, _ := newDatabase(t)
	cfg := testConfig(dsn)
	cfg.Admin.AllowedCIDRs = []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")}
	cfg.Lambda = true
	get := func(h http.Handler, path, sourceIP string) int {
		r := httptest.NewRequest("GET", path, nil)
		r.RemoteAddr = "127.0.0.1:5000"
		r.Header.Set("X-Forwarded-For", "203.0.113.7") // forged: must not get past the admin allowlist
		if sourceIP != "" {
			r.Header.Set("X-Amzn-Request-Context", `{"identity":{"sourceIp":"`+sourceIP+`"}}`)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	for serve, want := range map[string][]string{"all": {"admin api", "api"}, "api": {"api"}, "admin": {"admin api"}} {
		cfg.Serve = serve
		c := cfg
		if serve == "api" {
			c.Admin.Priv, c.Admin.TOTPKey, c.Admin.AllowedCIDRs = nil, nil, nil // not needed there
		}
		a := newApp(t, c)
		var got []string
		for name, srv := range a.servers {
			got = append(got, name)
			if code := get(srv.Handler, "/healthz", ""); code != 200 {
				t.Fatalf("%s/%s healthz = %d", serve, name, code)
			}
		}
		slices.Sort(got)
		if !slices.Equal(got, want) {
			t.Fatalf("app.serve %q starts %v, want %v", serve, got, want)
		}
		switch serve {
		case "all":
			if err := a.Run(context.Background()); err == nil || !strings.Contains(err.Error(), "app.serve") {
				t.Fatalf("on Lambda, serving both must be refused; got %v", err)
			}
		case "api":
			h := a.servers["api"].Handler
			if code := get(h, "/v1/config", ""); code != 200 {
				t.Fatalf("/v1/config without admin secrets = %d", code)
			}
			if code := get(h, "/admin/v1/me", "203.0.113.7"); code != 404 {
				t.Fatalf("the public API answers admin routes: %d", code)
			}
		case "admin":
			h := a.servers["admin api"].Handler
			for ip, want := range map[string]int{"203.0.113.7": 401, "198.51.100.9": 403, "": 403} { // 401 = past the allowlist, not signed in
				if code := get(h, "/admin/v1/me", ip); code != want {
					t.Errorf("admin request from %q = %d, want %d", ip, code, want)
				}
			}
			if code := get(h, "/v1/plans", "203.0.113.7"); code != 404 {
				t.Errorf("the admin API answers public routes: %d", code)
			}
		}
	}
}
