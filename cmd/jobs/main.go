// Command jobs runs the periodic maintenance (internal/app/jobs.go) once and exits: the jobs due this
// minute, or every job with "jobs all". On AWS Lambda it is a function that EventBridge Scheduler invokes
// every minute; the event {"all": true} runs every job. A long-lived API process does this by itself, so
// don't schedule it there.
package main

import (
	"context"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/aws/aws-lambda-go/lambda"

	"tthoron/backend/internal/app"
	"tthoron/backend/internal/config"
)

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	slog.SetDefault(log)
	cfg, err := config.Load()
	if err != nil {
		log.Error("config", "err", err)
		os.Exit(1)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	a, err := app.New(ctx, cfg, log)
	if err != nil {
		log.Error("startup", "err", err)
		os.Exit(1)
	}
	if cfg.Lambda {
		// A failed job fails the invocation, so it shows up in the function's error metric.
		lambda.Start(func(ctx context.Context, ev struct {
			All bool `json:"all"`
		}) error {
			return a.RunJobs(ctx, time.Now(), ev.All)
		})
		return
	}
	err = a.RunJobs(ctx, time.Now(), len(os.Args) > 1 && os.Args[1] == "all")
	a.Close()
	if err != nil {
		os.Exit(1) // already logged
	}
}
