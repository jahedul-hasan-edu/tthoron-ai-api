package app

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// job is one piece of periodic maintenance. Every job is safe to run late, twice, or on several instances
// at once. run returns how many items it handled.
type job struct {
	name  string
	every int // minutes: 1, 5 or 60
	run   func(ctx context.Context) (int64, error)
}

const jobTimeout = 45 * time.Second

func (a *App) jobs() []job {
	js := []job{
		// Holds left by instances that died mid-reply (00 §6.3 step 4).
		{"release expired holds", 1, func(ctx context.Context) (int64, error) {
			n, err := a.credit.SweepExpiredHolds(ctx)
			return int64(n), err
		}},
		{"close lost generations", 1, a.chat.CloseLost},
		{"expire approvals", 1, a.admin.ExpireApprovals},
		{"delete saved chat events", 5, a.chat.SweepEvents},
		{"prune admin sessions", 60, a.admin.PruneSessions},
		{"create usage partitions", 60, func(ctx context.Context) (int64, error) { return 0, a.db.EnsurePartitions(ctx) }},
	}
	if s, ok := a.rdb.(interface {
		Sweep(ctx context.Context) (int64, error)
	}); ok { // Redis and the in-memory store expire their own keys
		js = append(js, job{"delete expired state", 5, s.Sweep})
	}
	if a.smsBalance != nil {
		js = append(js, job{"check sms balance", 60, func(ctx context.Context) (int64, error) { return 0, a.checkSMS(ctx) }})
	}
	return js
}

// RunJobs runs the jobs due in now's minute, or every job when all is set. One failing job does not stop
// the others; their errors are logged and returned together. cmd/jobs calls it once a minute on AWS
// Lambda; elsewhere the API process does (jobLoop).
func (a *App) RunJobs(ctx context.Context, now time.Time, all bool) error {
	var errs []error
	for _, j := range a.jobs() {
		if !all && now.Minute()%j.every != 0 {
			continue
		}
		n, err := func() (int64, error) {
			jctx, cancel := context.WithTimeout(ctx, jobTimeout)
			defer cancel()
			return j.run(jctx)
		}()
		if err != nil {
			a.log.Error("job failed", "job", j.name, "err", err)
			errs = append(errs, fmt.Errorf("%s: %w", j.name, err))
		} else if n > 0 {
			a.log.Info("job done", "job", j.name, "count", n)
		}
	}
	return errors.Join(errs...)
}

// jobLoop runs the due jobs every minute until ctx is cancelled.
func (a *App) jobLoop(ctx context.Context) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-t.C:
			_ = a.RunJobs(ctx, now, false) // already logged
		}
	}
}

// checkSMS catches a wrong key or an empty balance before users do.
func (a *App) checkSMS(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	bal, err := a.smsBalance(ctx)
	if err != nil {
		return fmt.Errorf("sms.net.bd balance check failed, SMS sign-in may not work: %w", err)
	}
	if bal < 50 {
		a.log.Warn("sms.net.bd balance is low", "balance_bdt", bal)
	} else {
		a.log.Info("sms.net.bd ready", "balance_bdt", bal)
	}
	return nil
}
