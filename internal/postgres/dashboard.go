package postgres

import (
	"context"
	"time"

	"calltelemetry/internal/dashboard"
	"github.com/jackc/pgx/v5"
)

// DashboardAudit is a tenant-scoped reader using a separate database login.
type DashboardAudit struct {
	store  *Store
	tenant string
}

func (s *Store) DashboardAudit(tenant string) *DashboardAudit {
	return &DashboardAudit{store: s, tenant: tenant}
}

func (a *DashboardAudit) Overview(ctx context.Context, window dashboard.Window) (dashboard.Overview, error) {
	result := dashboard.NewOverview(window)
	rows, err := a.store.pool.Query(ctx, `
		select date_bin(make_interval(secs => $4::float8), created_at, $2::timestamptz) as bucket,
		       response->>'action', count(*)
		from calltelemetry.evaluation_audit
		where tenant_id = $1 and created_at >= $2 and created_at < $3
		  and response->>'action' in ('allow', 'verify', 'warning')
		group by 1, 2`, a.tenant, window.Start, window.End, window.Step.Seconds())
	if err != nil {
		return result, err
	}
	defer rows.Close()

	for rows.Next() {
		var start time.Time
		var action string
		var count int64
		if err := rows.Scan(&start, &action, &count); err != nil {
			return result, err
		}
		index := int(start.Sub(window.Start) / window.Step)
		result.Series[index].Counts.Add(action, count)
		result.Totals.Add(action, count)
	}
	return result, rows.Err()
}

const dashboardFilter = `
	from calltelemetry.evaluation_audit
	where tenant_id = $1 and created_at >= $2 and created_at < $3
	  and response->>'action' in ('allow', 'verify', 'warning')
	  and ($4 = '' or response->>'action' = $4)
	  and ($5 = '' or strpos(lower(trunk_id), lower($5)) > 0
	               or strpos(lower(request_id), lower($5)) > 0
	               or exists (
	                   select from jsonb_array_elements_text(response->'reason_codes') as reason(code)
	                   where strpos(lower(reason.code), lower($5)) > 0
	               ))`

func (a *DashboardAudit) Evaluations(ctx context.Context, filter dashboard.Filter) (dashboard.Page, error) {
	result := dashboard.Page{Items: []dashboard.Evaluation{}, Page: filter.Page, Limit: filter.Limit}
	tx, err := a.store.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return result, err
	}
	defer func() {
		rollback, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = tx.Rollback(rollback)
	}()

	args := []any{a.tenant, filter.Start, filter.End, filter.Action, filter.Search}
	if err := tx.QueryRow(ctx, "select count(*) "+dashboardFilter, args...).Scan(&result.Total); err != nil {
		return result, err
	}

	rows, err := tx.Query(ctx, `
		select request_id, trunk_id, created_at, observed_at, response->>'action',
		       (response->>'risk_score')::integer, coalesce(response->>'status', ''),
		       coalesce(response->>'policy_version', ''), coalesce((response->>'duration_ms')::bigint, 0),
		       coalesce(response->'reason_codes', '[]'), coalesce(response->'checks', '{}')
		`+dashboardFilter+`
		order by created_at desc, trunk_id, transaction_key
		limit $6 offset $7`, append(args, filter.Limit, (filter.Page-1)*filter.Limit)...)
	if err != nil {
		return result, err
	}
	defer rows.Close()
	for rows.Next() {
		var row dashboard.Evaluation
		if err := rows.Scan(&row.RequestID, &row.Trunk, &row.RecordedAt, &row.ObservedAt,
			&row.Action, &row.RiskScore, &row.Status, &row.PolicyVersion, &row.DurationMS,
			&row.ReasonCodes, &row.Checks); err != nil {
			return result, err
		}
		result.Items = append(result.Items, row)
	}
	if err := rows.Err(); err != nil {
		return result, err
	}
	return result, tx.Commit(ctx)
}

func (a *DashboardAudit) Check(ctx context.Context) error {
	var exists bool
	return a.store.pool.QueryRow(ctx, `
		select exists (select from calltelemetry.evaluation_audit where tenant_id = $1)
	`, a.tenant).Scan(&exists)
}
