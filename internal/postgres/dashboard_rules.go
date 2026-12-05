package postgres

import (
	"context"
	"errors"

	"calltelemetry/internal/dashboard"
	"calltelemetry/internal/evaluation"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

type DashboardRules struct {
	store  *Store
	tenant string
}

func (s *Store) DashboardRules(tenant string) *DashboardRules {
	return &DashboardRules{store: s, tenant: tenant}
}

func (d *DashboardRules) Settings(ctx context.Context) (dashboard.Settings, error) {
	result := dashboard.Settings{Trunks: []dashboard.TrunkFeatures{}}
	err := d.store.pool.QueryRow(ctx, `
		select has_table_privilege('calltelemetry.call_rules', 'INSERT')
		   and has_column_privilege('calltelemetry.call_rules', 'revision', 'UPDATE')`).Scan(&result.CanEdit)
	if err != nil {
		return result, ruleDatabaseError(err)
	}
	rows, err := d.store.pool.Query(ctx, `
		select trunk_id, verify_at, reject_unauthorized_peer, velocity_enabled, velocity_required,
		       identity_enabled, identity_required
		from calltelemetry.sip_trunks
		where tenant_id = $1
		order by trunk_id`, d.tenant)
	if err != nil {
		return result, err
	}
	defer rows.Close()
	for rows.Next() {
		var trunk dashboard.TrunkFeatures
		if err := rows.Scan(&trunk.ID, &trunk.VerifyAt, &trunk.RejectUnauthorized, &trunk.VelocityEnabled,
			&trunk.VelocityRequired, &trunk.IdentityEnabled, &trunk.IdentityRequired); err != nil {
			return result, err
		}
		result.Trunks = append(result.Trunks, trunk)
	}
	return result, rows.Err()
}

const ruleColumns = "id, revision, kind, pattern, trigger, enabled"

func (d *DashboardRules) ListRules(ctx context.Context, trunk string) ([]evaluation.CallRule, error) {
	var exists bool
	err := d.store.pool.QueryRow(ctx, `
		select exists (select from calltelemetry.sip_trunks where tenant_id = $1 and trunk_id = $2)
	`, d.tenant, trunk).Scan(&exists)
	if err != nil {
		return nil, ruleDatabaseError(err)
	}
	if !exists {
		return nil, dashboard.ErrTrunkNotFound
	}
	rows, err := d.store.pool.Query(ctx, `select `+ruleColumns+`
		from calltelemetry.call_rules where tenant_id = $1 and trunk_id = $2 order by id`, d.tenant, trunk)
	if err != nil {
		return nil, ruleDatabaseError(err)
	}
	defer rows.Close()
	rules := []evaluation.CallRule{}
	for rows.Next() {
		rule, err := scanCallRule(rows)
		if err != nil {
			return nil, err
		}
		rules = append(rules, rule)
	}
	return rules, rows.Err()
}

func (d *DashboardRules) SaveRule(ctx context.Context, trunk string, rule evaluation.CallRule) (evaluation.CallRule, error) {
	var row pgx.Row
	if rule.ID == 0 {
		row = d.store.pool.QueryRow(ctx, `
			insert into calltelemetry.call_rules (tenant_id, trunk_id, kind, pattern, trigger, enabled)
			values ($1, $2, $3, $4, $5, $6)
			returning `+ruleColumns, d.tenant, trunk, rule.Kind, rule.Pattern, rule.Trigger, rule.Enabled)
	} else {
		row = d.store.pool.QueryRow(ctx, `
			update calltelemetry.call_rules
			set kind = $3, pattern = $4, trigger = $5, enabled = $6, revision = revision + 1
			where tenant_id = $1 and trunk_id = $2 and id = $7 and revision = $8
			returning `+ruleColumns, d.tenant, trunk, rule.Kind, rule.Pattern, rule.Trigger, rule.Enabled, rule.ID, rule.Revision)
	}
	saved, err := scanCallRule(row)
	if errors.Is(err, pgx.ErrNoRows) {
		return saved, dashboard.ErrRuleConflict
	}
	return saved, ruleDatabaseError(err)
}

func scanCallRule(row pgx.Row) (evaluation.CallRule, error) {
	var rule evaluation.CallRule
	err := row.Scan(&rule.ID, &rule.Revision, &rule.Kind, &rule.Pattern, &rule.Trigger, &rule.Enabled)
	return rule, err
}

func ruleDatabaseError(err error) error {
	var databaseError *pgconn.PgError
	if errors.As(err, &databaseError) {
		switch databaseError.Code {
		case "42P01":
			return dashboard.ErrRulesNotInstalled
		case "42501":
			return dashboard.ErrRulesReadOnly
		case "23503":
			return dashboard.ErrTrunkNotFound
		case "23505":
			return dashboard.ErrRuleDuplicate
		}
	}
	return err
}

func loadRules(ctx context.Context, tx pgx.Tx, snapshot *evaluation.Snapshot) error {
	// Installations can continue to evaluate calls while migration 004 is pending.
	var installed bool
	err := tx.QueryRow(ctx, "select to_regclass('calltelemetry.call_rules') is not null").Scan(&installed)
	if err != nil || !installed {
		return err
	}
	rows, err := tx.Query(ctx, `
		select tenant_id, trunk_id, id, revision, kind, pattern, trigger
		from calltelemetry.call_rules where enabled`)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var scope evaluation.Scope
		rule := evaluation.CallRule{RuleSpec: evaluation.RuleSpec{Enabled: true}}
		if err := rows.Scan(&scope.Tenant, &scope.Trunk, &rule.ID, &rule.Revision, &rule.Kind, &rule.Pattern, &rule.Trigger); err != nil {
			return err
		}
		snapshot.Policies[scope].Rules.Add(rule)
	}
	return rows.Err()
}
