// Command migrate manages the database schema: migrate [up|create|seed|down|status|reset].
//
//	up      applies the migrations that are missing; they may create, change or delete things
//	create  creates only the tables that don't exist, without data; changes nothing that exists
//	seed    adds the starting data (plans, models, prices, settings); existing rows stay as they are
//	down    undoes the last migration; reset undoes all of them, which deletes every table
//	status  lists the migrations
//
// It uses APP_CONFIG db.migrator_dsn (falls back to db.dsn). On Supabase use the direct or session
// connection (port 5432) for migrations, never the transaction pooler.
//
// On AWS Lambda it is a function that the release pipeline invokes with {"command": "up"} (or "status")
// before it shifts traffic. "down" and "reset" destroy data, so they are refused there.
package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"

	"github.com/aws/aws-lambda-go/lambda"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"

	"tthoron/backend/internal/config"
	"tthoron/backend/migrations"
)

func main() {
	if os.Getenv("AWS_LAMBDA_FUNCTION_NAME") != "" {
		lambda.Start(handle)
		return
	}
	cmd := "up"
	if len(os.Args) > 1 {
		cmd = os.Args[1]
	}
	if _, err := run(context.Background(), cmd); err != nil {
		fmt.Fprintln(os.Stderr, "migrate:", err)
		os.Exit(1)
	}
}

type event struct {
	Command string `json:"command"`
}

type result struct {
	Version int64 `json:"version"` // the schema version after the command
}

func handle(ctx context.Context, ev event) (result, error) {
	if ev.Command != "up" && ev.Command != "status" {
		return result{}, fmt.Errorf(`command must be "up" or "status", got %q`, ev.Command)
	}
	v, err := run(ctx, ev.Command)
	return result{Version: v}, err
}

func run(ctx context.Context, cmd string) (version int64, err error) {
	env, err := config.ReadEnv()
	if err != nil {
		return 0, err
	}
	dsn := env.MigratorDSN()
	if dsn == "" {
		return 0, errors.New("set db.migrator_dsn or db.dsn in APP_CONFIG")
	}
	cc, err := pgx.ParseConfig(dsn)
	if err != nil {
		return 0, err
	}
	cc.DefaultQueryExecMode = pgx.QueryExecModeExec // safe behind any pooler
	if cmd == "create" || cmd == "seed" {
		return runBaseline(ctx, cc, cmd)
	}
	var db *sql.DB = stdlib.OpenDB(*cc)
	defer db.Close()
	goose.SetBaseFS(migrations.FS)
	goose.SetTableName("app_goose_db_version")
	if err := goose.SetDialect("postgres"); err != nil {
		return 0, err
	}
	if err := goose.RunContext(ctx, cmd, db, "."); err != nil {
		return 0, err
	}
	return goose.GetDBVersionContext(ctx, db)
}
