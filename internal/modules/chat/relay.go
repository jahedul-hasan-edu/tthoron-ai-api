package chat

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"tthoron/backend/internal/pkg/apperr"
	"tthoron/backend/internal/platform/httpx"
)

// The relay shares a generation between API instances through Postgres (migration 0012). The instance
// that runs a generation (its owner) serves its own clients from the in-memory hub, and also saves the
// events, so a client that reconnects to any other instance can replay and follow them there. It polls
// instead of using LISTEN/NOTIFY, which does not work behind a transaction pooler.
const (
	flushEvery  = 500 * time.Millisecond // how often the owner saves new events
	cancelEvery = time.Second            // how often the owner looks for a cancel sent to another instance
	leaseEvery  = 10 * time.Second       // how often the owner renews its lease
	pollEvery   = 500 * time.Millisecond // how often a follower looks for new events
	dbTimeout   = 5 * time.Second        // per relay query

	leaseUntil    = `now() + interval '60 seconds'` // must be well above leaseEvery
	eventsExpire  = `now() + interval '30 minutes'` // must be above maxRunDuration, so a run can be replayed whole
	leaseOrLegacy = `COALESCE(lease_until, started_at + interval '15 minutes')`
)

// ── owner ─────────────────────────────────────────────────────────────────

// record saves r's events until stop is called, keeps the lease alive, and cancels the run when another
// instance asks for it. stop saves what is left before returning: on Lambda nothing runs after the
// request ends. A database problem never stops the generation; it only limits reconnecting elsewhere.
func (s *Service) record(genID uuid.UUID, r *run) (stop func()) {
	quit, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		saved := 0
		flush := func() bool {
			evs := r.since(saved)
			if len(evs) == 0 {
				return true
			}
			if err := s.saveEvents(genID, evs); err != nil {
				s.log.Warn("saving generation events failed", "generation_id", genID, "err", err)
				return false
			}
			saved += len(evs)
			return true
		}
		t := time.NewTicker(flushEvery)
		defer t.Stop()
		leased, checked := time.Now(), time.Now() // prepare wrote the first lease
		for {
			select {
			case <-quit:
				for attempt := 1; !flush() && attempt < 3; attempt++ {
					time.Sleep(time.Duration(attempt) * 200 * time.Millisecond)
				}
				return
			case <-t.C:
			}
			flush()
			if time.Since(checked) < cancelEvery {
				continue
			}
			checked = time.Now()
			renew := time.Since(leased) >= leaseEvery
			cancelled, err := s.checkIn(genID, renew)
			if err != nil {
				s.log.Warn("generation check-in failed", "generation_id", genID, "err", err)
				continue
			}
			if renew {
				leased = time.Now()
			}
			if cancelled {
				r.cancel()
			}
		}
	}()
	return func() { close(quit); <-done }
}

// saveEvents stores one batch. Saving the same batch again (a retry after a lost reply) replaces it.
func (s *Service) saveEvents(genID uuid.UUID, evs []Event) error {
	b, err := json.Marshal(evs)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), dbTimeout)
	defer cancel()
	return s.db.Conn(ctx).Exec(`INSERT INTO app.generation_events (generation_id, seq, last_seq, events, expires_at)
		VALUES (?, ?, ?, CAST(? AS json), `+eventsExpire+`)
		ON CONFLICT (generation_id, seq) DO UPDATE SET last_seq = EXCLUDED.last_seq, events = EXCLUDED.events, expires_at = EXCLUDED.expires_at`,
		genID, evs[0].ID, evs[len(evs)-1].ID, string(b)).Error
}

// checkIn reports whether a cancel was requested, renewing the lease when renew is set.
func (s *Service) checkIn(genID uuid.UUID, renew bool) (cancelled bool, err error) {
	ctx, cancel := context.WithTimeout(context.Background(), dbTimeout)
	defer cancel()
	q := `SELECT cancel_requested_at IS NOT NULL FROM app.generations WHERE id = ?`
	if renew {
		q = `UPDATE app.generations SET lease_until = ` + leaseUntil + ` WHERE id = ? RETURNING cancel_requested_at IS NOT NULL`
	}
	err = s.db.Conn(ctx).Raw(q, genID).Row().Scan(&cancelled)
	return cancelled, err
}

// ── other instances ───────────────────────────────────────────────────────

type saved struct {
	Status string
	Lost   bool // still marked running, but its owner stopped renewing the lease
	Over   bool // finished long enough ago that no more events are on their way
	Events []Event
}

// load reads a generation's state and its saved events after lastID in one statement, so both come from
// the same moment. It returns not_found unless the generation belongs to userID.
func (s *Service) load(ctx context.Context, userID, genID uuid.UUID, lastID int) (saved, error) {
	ctx, cancel := context.WithTimeout(ctx, dbTimeout)
	defer cancel()
	var rows []struct {
		Status string
		Lost   bool
		Over   bool
		Events *string
	}
	err := s.db.Conn(ctx).Raw(`SELECT g.status,
			g.status IN ('queued','running') AND `+leaseOrLegacy+` < now() AS lost,
			g.status NOT IN ('queued','running') AND COALESCE(g.finished_at, g.started_at) < now() - interval '10 seconds' AS over,
			CAST(e.events AS text) AS events
		FROM app.generations g
		LEFT JOIN app.generation_events e ON e.generation_id = g.id AND e.last_seq > ? AND e.expires_at > now()
		WHERE g.id = ? AND g.user_id = ? ORDER BY e.seq`, lastID, genID, userID).Scan(&rows).Error
	if err != nil {
		return saved{}, err
	}
	if len(rows) == 0 {
		return saved{}, apperr.New(apperr.NotFound, "generation not found")
	}
	out := saved{Status: rows[0].Status, Lost: rows[0].Lost, Over: rows[0].Over}
	for _, row := range rows {
		if row.Events == nil {
			continue
		}
		var evs []Event
		if err := json.Unmarshal([]byte(*row.Events), &evs); err != nil {
			return saved{}, err
		}
		for _, ev := range evs {
			if ev.ID > lastID { // a batch can start before lastID
				out.Events = append(out.Events, ev)
				lastID = ev.ID
			}
		}
	}
	return out, nil
}

// follow streams a generation owned by another instance (or already finished): it replays the saved
// events after lastID, then polls for new ones until the generation is done.
func (s *Service) follow(c *gin.Context, genID uuid.UUID, lastID int) {
	ctx, userID := c.Request.Context(), httpx.P(c).UserID
	st, err := s.load(ctx, userID, genID, lastID)
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	sse, err := httpx.StartSSE(c)
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	poll, hb := time.NewTicker(pollEvery), time.NewTicker(heartbeatEvery)
	defer poll.Stop()
	defer hb.Stop()
	for {
		for _, ev := range st.Events {
			if sse.Event(ev.ID, ev.Name, ev.Data) != nil {
				return
			}
			lastID = ev.ID
			if ev.Name == "done" {
				return
			}
		}
		if len(st.Events) == 0 && (st.Lost || st.Over) {
			// No done event is coming: the owner died, or the saved events have expired.
			status := st.Status
			if st.Lost {
				status = "interrupted"
				lastID++
				if sse.Event(lastID, "error", mustJSON(gin.H{"code": apperr.ProviderDown, "retryable": true})) != nil {
					return
				}
			}
			_ = sse.Event(lastID+1, "done", mustJSON(gin.H{"status": status}))
			return
		}
		for waiting := true; waiting; {
			select {
			case <-ctx.Done():
				return
			case <-hb.C:
				if sse.Heartbeat() != nil {
					return
				}
			case <-poll.C:
				waiting = false
			}
		}
		next, err := s.load(ctx, userID, genID, lastID)
		if err != nil {
			if ctx.Err() == nil {
				s.log.Warn("following a generation failed, retrying", "generation_id", genID, "err", err)
			}
			next = saved{Status: st.Status} // keep the stream open and try again on the next tick
		}
		st = next
	}
}

// requestCancel asks the owner, wherever it runs, to stop. A generation that already ended is left as it
// is. It returns not_found unless the generation belongs to userID.
func (s *Service) requestCancel(ctx context.Context, userID, genID uuid.UUID) error {
	res := s.db.Conn(ctx).Exec(`UPDATE app.generations SET cancel_requested_at = COALESCE(cancel_requested_at, now())
		WHERE id = ? AND user_id = ? AND status IN ('queued','running')`, genID, userID)
	if res.Error != nil || res.RowsAffected > 0 {
		return res.Error
	}
	var mine bool
	if err := s.db.Conn(ctx).Raw(`SELECT EXISTS(SELECT 1 FROM app.generations WHERE id = ? AND user_id = ?)`, genID, userID).Row().Scan(&mine); err != nil {
		return err
	}
	if !mine {
		return apperr.New(apperr.NotFound, "not found")
	}
	return nil
}

// ── maintenance (run by the jobs, see internal/app/jobs.go) ─────────────────

// CloseLost marks generations whose owner died as interrupted and keeps the text that was saved, so the
// conversation does not show a reply that never ends. Their credit hold expires and is released by the
// hold sweep: the user is not charged. One that can't be closed does not stop the others.
func (s *Service) CloseLost(ctx context.Context) (int64, error) {
	var lost []struct {
		ID        uuid.UUID
		UserID    uuid.UUID
		MessageID *uuid.UUID
	}
	// One minute of slack on top of the lease lets a slow owner finish by itself.
	const isLost = `kind = 'chat' AND status IN ('queued','running') AND ` + leaseOrLegacy + ` < now() - interval '1 minute'`
	if err := s.db.Conn(ctx).Raw(`SELECT id, user_id, message_id FROM app.generations WHERE ` + isLost + ` LIMIT 200`).Scan(&lost).Error; err != nil {
		return 0, err
	}
	var n int64
	var errs []error
	for _, g := range lost {
		st, err := s.load(ctx, g.UserID, g.ID, 0)
		if err != nil {
			errs = append(errs, fmt.Errorf("generation %s: %w", g.ID, err))
			continue
		}
		var text strings.Builder
		for _, ev := range st.Events {
			var d struct {
				T string `json:"t"`
			}
			if ev.Name == "delta" && json.Unmarshal(ev.Data, &d) == nil {
				text.WriteString(d.T)
			}
		}
		closed := false
		err = s.db.WithTx(ctx, func(ctx context.Context) error {
			res := s.db.Conn(ctx).Exec(`UPDATE app.generations SET status = 'interrupted', error_code = ?, finished_at = now()
				WHERE id = ? AND `+isLost, string(apperr.ProviderDown), g.ID)
			if res.Error != nil || res.RowsAffected == 0 {
				return res.Error // the owner finished it after all
			}
			closed = true
			return s.db.Conn(ctx).Exec(`UPDATE app.messages SET status = 'interrupted', content = ? WHERE id = ? AND status = 'streaming'`,
				strings.ReplaceAll(text.String(), "\x00", ""), g.MessageID).Error // Postgres text can't hold NUL
		})
		if err != nil {
			errs = append(errs, fmt.Errorf("generation %s: %w", g.ID, err))
		} else if closed {
			n++
		}
	}
	return n, errors.Join(errs...)
}

// SweepEvents deletes expired saved events.
func (s *Service) SweepEvents(ctx context.Context) (int64, error) {
	res := s.db.Conn(ctx).Exec(`DELETE FROM app.generation_events WHERE expires_at <= now()`)
	return res.RowsAffected, res.Error
}

func mustJSON(v any) json.RawMessage {
	b, _ := json.Marshal(v)
	return b
}
