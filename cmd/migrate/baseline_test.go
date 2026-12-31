package main

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"tthoron/backend/migrations/baseline"
)

const regenerate = "run migrations/baseline/generate.py"

func TestBaselineIsCurrent(t *testing.T) {
	all, err := versions()
	if err != nil {
		t.Fatal(err)
	}
	want := fmt.Sprintf("-- version: %d\n", all[len(all)-1])
	for name, s := range map[string]string{"schema.sql": baseline.Schema, "seed.sql": baseline.Seed} {
		if !strings.Contains(strings.ReplaceAll(s, "\r\n", "\n"), want) {
			t.Errorf("%s is out of date: %s", name, regenerate)
		}
	}
}

// Everything that defines the schema, one line each, except column order.
const fingerprint = `
SELECT 'column '||attrelid::regclass||'.'||attname||' '||format_type(atttypid, atttypmod)||' '||attnotnull||' '||COALESCE(pg_get_expr(adbin, adrelid), '')
  FROM pg_attribute a JOIN pg_class c ON c.oid = attrelid LEFT JOIN pg_attrdef ON adrelid = attrelid AND adnum = attnum
  WHERE c.relnamespace = 'app'::regnamespace AND c.relkind IN ('r','p') AND attnum > 0 AND NOT attisdropped
UNION ALL SELECT 'table '||oid::regclass||' '||relkind::text||' '||relrowsecurity||' '||COALESCE(reloptions::text, '')||' '||COALESCE(pg_get_expr(relpartbound, oid), '')
  FROM pg_class WHERE relnamespace = 'app'::regnamespace AND relkind IN ('r','p')
UNION ALL SELECT 'constraint '||conrelid::regclass||' '||conname||' '||pg_get_constraintdef(oid) FROM pg_constraint WHERE connamespace = 'app'::regnamespace
UNION ALL SELECT 'index '||indexdef FROM pg_indexes WHERE schemaname = 'app'
UNION ALL SELECT 'trigger '||pg_get_triggerdef(oid) FROM pg_trigger WHERE NOT tgisinternal
UNION ALL SELECT 'function '||pg_get_functiondef(oid) FROM pg_proc WHERE pronamespace = 'app'::regnamespace
ORDER BY 1`

// Every row of the seeded tables, without the time it was written.
const seedRows = `
SELECT 'providers '||(to_jsonb(t))::text FROM app.providers t
UNION ALL SELECT 'plans '||(to_jsonb(t))::text FROM app.plans t
UNION ALL SELECT 'products '||(to_jsonb(t))::text FROM app.products t
UNION ALL SELECT 'models '||(to_jsonb(t))::text FROM app.models t
UNION ALL SELECT 'model_prices '||(to_jsonb(t))::text FROM app.model_prices t
UNION ALL SELECT 'feature_flags '||(to_jsonb(t)-'updated_at')::text FROM app.feature_flags t
UNION ALL SELECT 'app_settings '||(to_jsonb(t)-'updated_at')::text FROM app.app_settings t
UNION ALL SELECT 'modality_defaults '||(to_jsonb(t)-'updated_at')::text FROM app.modality_defaults t
UNION ALL SELECT 'prompt_categories '||(to_jsonb(t)-'updated_at')::text FROM app.prompt_categories t
ORDER BY 1`

func TestCreateAndSeedMatchTheMigrations(t *testing.T) {
	base := os.Getenv("TEST_DB_DSN")
	if base == "" {
		t.Skip("TEST_DB_DSN not set")
	}
	ctx := context.Background()
	server, err := pgx.Connect(ctx, base)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = server.Close(ctx) })
	open := func() (*pgx.Conn, func(cmd string) (int64, error)) {
		name := "tthoron_mig_" + strings.ReplaceAll(uuid.NewString(), "-", "")
		if _, err := server.Exec(ctx, "CREATE DATABASE "+name); err != nil {
			t.Fatal(err)
		}
		u, err := url.Parse(base)
		if err != nil {
			t.Fatal(err)
		}
		u.Path = "/" + name
		q := u.Query()
		q.Set("timezone", "UTC") // migrations write dates such as '2026-01-01' in the session's zone
		u.RawQuery = q.Encode()
		conn, err := pgx.Connect(ctx, u.String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_ = conn.Close(ctx)
			if _, err := server.Exec(ctx, "DROP DATABASE "+name+" WITH (FORCE)"); err != nil {
				t.Error(err)
			}
		})
		return conn, func(cmd string) (int64, error) {
			t.Setenv("DB_DSN", u.String())
			t.Setenv("DB_MIGRATOR_DSN", u.String())
			return run(ctx, cmd)
		}
	}
	lines := func(c *pgx.Conn, q string) string {
		t.Helper()
		rows, err := c.Query(ctx, q)
		if err != nil {
			t.Fatal(err)
		}
		out, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			t.Fatal(err)
		}
		return strings.Join(out, "\n")
	}
	exec := func(c *pgx.Conn, q string) {
		t.Helper()
		if _, err := c.Exec(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	must := func(v int64, err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		if all, _ := versions(); v != all[len(all)-1] {
			t.Fatalf("version %d", v)
		}
	}
	same := func(what, want, got string) {
		t.Helper()
		if want == got {
			return
		}
		have := map[string]bool{}
		for _, l := range strings.Split(want, "\n") {
			have[l] = true
		}
		for _, l := range strings.Split(got, "\n") {
			if !have[l] {
				t.Errorf("%s only in the baseline: %s", what, l)
			}
			delete(have, l)
		}
		for l := range have {
			t.Errorf("%s only in the migrations: %s", what, l)
		}
		t.Fatalf("%s differs: %s", what, regenerate)
	}

	migrated, runMigrated := open()
	created, runCreated := open()
	if _, err := runCreated("seed"); err == nil {
		t.Fatal("seed ran without tables")
	}
	must(runMigrated("up"))
	must(runCreated("create"))
	schema := lines(migrated, fingerprint)
	same("schema", schema, lines(created, fingerprint))
	if got := lines(created, seedRows); got != "" {
		t.Fatalf("create added data: %s", got)
	}
	must(runCreated("seed"))
	same("seed", lines(migrated, seedRows), lines(created, seedRows))

	// Repeating changes nothing, not even rows that staff edited; "up" carries on from it.
	exec(created, `UPDATE app.plans SET price_poisha = 1 WHERE id = 'gold'`)
	before := lines(created, seedRows)
	for _, cmd := range []string{"create", "seed", "up"} {
		must(runCreated(cmd))
	}
	same("schema", schema, lines(created, fingerprint))
	same("rows", before, lines(created, seedRows))

	// Only what is missing comes back.
	exec(created, `DROP TABLE app.generation_events; DROP TABLE app.usage_events; DELETE FROM app.products WHERE id = 'topup_5'`)
	must(runCreated("create"))
	must(runCreated("seed"))
	same("schema", schema, lines(created, fingerprint))
	same("rows", before, lines(created, seedRows))

	// An older schema needs "up", and is left alone.
	if _, err := runCreated("down"); err != nil {
		t.Fatal(err)
	}
	older := lines(created, fingerprint)
	for _, cmd := range []string{"create", "seed"} {
		if _, err := runCreated(cmd); err == nil {
			t.Fatalf("%s ran on an older schema", cmd)
		}
	}
	same("schema", older, lines(created, fingerprint))
	must(runCreated("up"))
	exec(created, `DROP TABLE public.app_goose_db_version`)
	if _, err := runCreated("create"); err == nil {
		t.Fatal("create ran on tables of an unknown version")
	}
}
