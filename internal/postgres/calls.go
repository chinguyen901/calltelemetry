package postgres

import (
	"context"
	"log/slog"
	"strings"
	"time"

	"calltelemetry/internal/dashboard"
	"github.com/jackc/pgx/v5"
)

// CallHistory keeps the calls call-telemetry-backend reports, one row per
// call. It implements dashboard.TelemetryLog and dashboard.Source.
type CallHistory struct {
	store  *Store
	tenant string
}

// CallHistory returns the tenant's history. The tenant must already exist;
// Console registers it.
func (s *Store) CallHistory(tenant string) *CallHistory {
	return &CallHistory{store: s, tenant: tenant}
}

const callColumns = "received_at, caller, called, alert_level, details"

func scanCall(row pgx.CollectableRow) (dashboard.TelemetryEvent, error) {
	var event dashboard.TelemetryEvent
	err := row.Scan(&event.ReceivedAt, &event.Caller, &event.Called, &event.AlertLevel, &event.Details)
	event.ReceivedAt = event.ReceivedAt.UTC()
	return event, err
}

// Record adds a call, or completes it when this is its hangup report. Callers
// choose their own Call-ID, so a report only ever completes a call that is
// still open between the same two numbers: reusing the ID of an earlier call
// can't overwrite that call's verdict.
func (h *CallHistory) Record(ctx context.Context, ingest dashboard.TelemetryIngest) (dashboard.TelemetryEvent, error) {
	if err := ingest.Check(); err != nil {
		return dashboard.TelemetryEvent{}, err
	}
	details, _ := withoutNUL(ingest.Analytics.Details).(map[string]any)
	if details == nil {
		details = map[string]any{}
	}
	callID, _ := details["call_id"].(string)
	normalized, _ := details["normalized"].(map[string]any)
	sourceIP, _ := normalized["source_ip"].(string)
	_, ended := details["duration_seconds"]
	caller, called := removeNUL(ingest.Caller), removeNUL(ingest.Called)
	level := removeNUL(ingest.Analytics.AlertLvl)

	var event dashboard.TelemetryEvent
	err := pgx.BeginFunc(ctx, h.store.pool, func(tx pgx.Tx) error {
		if ended && callID != "" {
			rows, err := tx.Query(ctx, `
				update calltelemetry.screening_calls
				set ended = true, alert_level = $5, source_ip = $6, details = $7
				where id = (
				    select id from calltelemetry.screening_calls
				    where tenant_id = $1 and md5(call_id) = md5($2) and call_id = $2 and not ended
				      and caller = $3 and called = $4 and received_at > now() - interval '24 hours'
				    order by id desc limit 1
				    for update)
				returning `+callColumns, h.tenant, callID, caller, called, level, sourceIP, details)
			if err != nil {
				return err
			}
			completed, err := pgx.CollectRows(rows, scanCall)
			if err != nil {
				return err
			}
			if len(completed) == 1 {
				event = completed[0]
				return nil
			}
		}
		rows, err := tx.Query(ctx, `
			insert into calltelemetry.screening_calls
			    (tenant_id, ended, call_id, caller, called, source_ip, alert_level, details)
			values ($1, $2, $3, $4, $5, $6, $7, $8)
			returning `+callColumns, h.tenant, ended, callID, caller, called, sourceIP, level, details)
		if err != nil {
			return err
		}
		event, err = pgx.CollectExactlyOneRow(rows, scanCall)
		return err
	})
	return event, err
}

func removeNUL(text string) string { return strings.ReplaceAll(text, "\x00", "") }

// withoutNUL strips NUL characters, which PostgreSQL can't store. Dropping the
// whole report instead would let a caller keep a call out of the history.
func withoutNUL(value any) any {
	switch value := value.(type) {
	case string:
		return removeNUL(value)
	case []any:
		for i := range value {
			value[i] = withoutNUL(value[i])
		}
	case map[string]any:
		clean := make(map[string]any, len(value))
		for key, item := range value {
			clean[removeNUL(key)] = withoutNUL(item)
		}
		return clean
	}
	return value
}

func (h *CallHistory) List(ctx context.Context, limit int) ([]dashboard.TelemetryEvent, error) {
	rows, err := h.store.pool.Query(ctx, "select "+callColumns+`
		from calltelemetry.screening_calls where tenant_id = $1
		order by received_at desc, id desc limit $2`, h.tenant, limit)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, scanCall)
}

func (h *CallHistory) Overview(ctx context.Context, window dashboard.Window) (dashboard.Overview, error) {
	result := dashboard.NewOverview(window)
	rows, err := h.store.pool.Query(ctx, `
		select date_bin(make_interval(secs => $4::float8), received_at, $2::timestamptz), alert_level, count(*)
		from calltelemetry.screening_calls
		where tenant_id = $1 and received_at >= $2 and received_at < $3
		group by 1, 2`, h.tenant, window.Start, window.End, window.Step.Seconds())
	if err != nil {
		return result, err
	}
	var start time.Time
	var level string
	var count int64
	_, err = pgx.ForEachRow(rows, []any{&start, &level, &count}, func() error {
		result.Series[int(start.Sub(window.Start)/window.Step)].Add(level, count)
		result.Totals.Add(level, count)
		return nil
	})
	return result, err
}

func (h *CallHistory) Evaluations(ctx context.Context, filter dashboard.Filter) (dashboard.Page, error) {
	result := dashboard.Page{Items: []dashboard.Evaluation{}, Page: filter.Page, Limit: filter.Limit}
	const matching = `
		from calltelemetry.screening_calls
		where tenant_id = $1 and received_at >= $2 and received_at < $3
		  and ($4 = '' or alert_level = $4)
		  and ($5 = '' or strpos(lower(caller), lower($5)) > 0
		               or strpos(lower(called), lower($5)) > 0
		               or strpos(lower(source_ip), lower($5)) > 0)`
	args := []any{h.tenant, filter.Start, filter.End, filter.Action, filter.Search}
	snapshot := pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}
	err := pgx.BeginTxFunc(ctx, h.store.pool, snapshot, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, "select count(*)"+matching, args...).Scan(&result.Total); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, "select "+callColumns+matching+`
			order by received_at desc, id desc limit $6 offset $7`,
			append(args, filter.Limit, (filter.Page-1)*filter.Limit)...)
		if err != nil {
			return err
		}
		events, err := pgx.CollectRows(rows, scanCall)
		for _, event := range events {
			result.Items = append(result.Items, dashboard.EvaluationOf(event))
		}
		return err
	})
	return result, err
}

func (h *CallHistory) Check(ctx context.Context) error {
	return h.store.pool.Ping(ctx)
}

// StartCleanup deletes calls older than keep, now and then hourly, until ctx
// ends.
func (h *CallHistory) StartCleanup(ctx context.Context, keep time.Duration, logger *slog.Logger) {
	go func() {
		ticker := time.NewTicker(time.Hour)
		defer ticker.Stop()
		for {
			if deleted, err := h.DeleteBefore(ctx, time.Now().Add(-keep)); err != nil {
				logger.Warn("call history cleanup failed", "error", err)
			} else if deleted > 0 {
				logger.Info("deleted expired call history", "calls", deleted)
			}
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}
	}()
}

func (h *CallHistory) DeleteBefore(ctx context.Context, cutoff time.Time) (int64, error) {
	result, err := h.store.pool.Exec(ctx, "delete from calltelemetry.screening_calls where tenant_id = $1 and received_at < $2", h.tenant, cutoff)
	return result.RowsAffected(), err
}
