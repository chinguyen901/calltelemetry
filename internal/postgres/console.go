package postgres

import (
	"context"
	"errors"
	"fmt"
	"time"

	"calltelemetry/internal/dashboard"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// Console stores one tenant's dashboard accounts, sessions and change log. It
// implements dashboard.AccountStore.
type Console struct {
	store  *Store
	tenant string
}

// Console registers the tenant if needed and returns its storage.
func (s *Store) Console(ctx context.Context, tenant string) (*Console, error) {
	if _, err := s.pool.Exec(ctx, "insert into calltelemetry.tenants (tenant_id) values ($1) on conflict do nothing", tenant); err != nil {
		return nil, fmt.Errorf("register dashboard tenant (are the migrations applied?): %w", err)
	}
	return &Console{store: s, tenant: tenant}, nil
}

const accountColumns = "a.username, a.role, a.password_hash, a.disabled, a.created_at"

func scanAccount(row pgx.CollectableRow) (dashboard.Account, error) {
	var account dashboard.Account
	err := row.Scan(&account.Username, &account.Role, &account.PasswordHash, &account.Disabled, &account.CreatedAt)
	return account, err
}

func (c *Console) oneAccount(ctx context.Context, query string, args ...any) (dashboard.Account, error) {
	rows, err := c.store.pool.Query(ctx, query, args...)
	if err != nil {
		return dashboard.Account{}, err
	}
	account, err := pgx.CollectExactlyOneRow(rows, scanAccount)
	if errors.Is(err, pgx.ErrNoRows) {
		return dashboard.Account{}, dashboard.ErrAccountMissing
	}
	return account, err
}

func (c *Console) Account(ctx context.Context, username string) (dashboard.Account, error) {
	return c.oneAccount(ctx, "select "+accountColumns+`
		from calltelemetry.dashboard_accounts a where a.tenant_id = $1 and a.username = $2`, c.tenant, username)
}

func (c *Console) Accounts(ctx context.Context) ([]dashboard.Account, error) {
	rows, err := c.store.pool.Query(ctx, "select "+accountColumns+`
		from calltelemetry.dashboard_accounts a where a.tenant_id = $1 order by a.username`, c.tenant)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, scanAccount)
}

func (c *Console) CreateAccount(ctx context.Context, account dashboard.Account) error {
	_, err := c.store.pool.Exec(ctx, `
		insert into calltelemetry.dashboard_accounts (tenant_id, username, role, password_hash)
		values ($1, $2, $3, $4)`, c.tenant, account.Username, string(account.Role), account.PasswordHash)
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" {
		return dashboard.ErrAccountExists
	}
	return err
}

func (c *Console) UpdateAccount(ctx context.Context, username string, change dashboard.AccountChange) error {
	return pgx.BeginFunc(ctx, c.store.pool, func(tx pgx.Tx) error {
		// Serialize account changes, so two admins can't each remove the other.
		if _, err := tx.Exec(ctx, "select pg_advisory_xact_lock(hashtextextended('dashboard_accounts:' || $1, 0))", c.tenant); err != nil {
			return err
		}
		updated, err := tx.Exec(ctx, `
			update calltelemetry.dashboard_accounts
			set role = coalesce($3, role), disabled = coalesce($4, disabled), password_hash = coalesce($5, password_hash)
			where tenant_id = $1 and username = $2`,
			c.tenant, username, (*string)(change.Role), change.Disabled, change.PasswordHash)
		if err != nil {
			return err
		}
		if updated.RowsAffected() == 0 {
			return dashboard.ErrAccountMissing
		}
		var admins bool
		if err := tx.QueryRow(ctx, `select exists (select from calltelemetry.dashboard_accounts
			where tenant_id = $1 and role = 'admin' and not disabled)`, c.tenant).Scan(&admins); err != nil {
			return err
		}
		if !admins {
			return dashboard.ErrLastAdmin
		}
		if change.PasswordHash != nil || (change.Disabled != nil && *change.Disabled) {
			_, err = tx.Exec(ctx, "delete from calltelemetry.dashboard_sessions where tenant_id = $1 and username = $2", c.tenant, username)
		}
		return err
	})
}

func (c *Console) CreateSession(ctx context.Context, token [32]byte, username string, expires time.Time) error {
	return pgx.BeginFunc(ctx, c.store.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "delete from calltelemetry.dashboard_sessions where expires_at <= now()"); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `
			insert into calltelemetry.dashboard_sessions (token_sha256, tenant_id, username, expires_at)
			values ($1, $2, $3, $4)`, token[:], c.tenant, username, expires)
		return err
	})
}

func (c *Console) SessionAccount(ctx context.Context, token [32]byte) (dashboard.Account, error) {
	return c.oneAccount(ctx, "select "+accountColumns+`
		from calltelemetry.dashboard_sessions s
		join calltelemetry.dashboard_accounts a using (tenant_id, username)
		where s.token_sha256 = $1 and s.tenant_id = $2 and s.expires_at > now() and not a.disabled`, token[:], c.tenant)
}

func (c *Console) DeleteSession(ctx context.Context, token [32]byte) error {
	_, err := c.store.pool.Exec(ctx, "delete from calltelemetry.dashboard_sessions where token_sha256 = $1", token[:])
	return err
}

func (c *Console) RecordAction(ctx context.Context, action dashboard.Action) error {
	_, err := c.store.pool.Exec(ctx, `
		insert into calltelemetry.dashboard_actions (tenant_id, username, action, detail, status)
		values ($1, $2, $3, $4, $5)`, c.tenant, action.Username, action.Action, action.Detail, action.Status)
	return err
}

func (c *Console) Actions(ctx context.Context, limit int) ([]dashboard.Action, error) {
	rows, err := c.store.pool.Query(ctx, `
		select username, action, detail, status, occurred_at
		from calltelemetry.dashboard_actions where tenant_id = $1 order by id desc limit $2`, c.tenant, limit)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[dashboard.Action])
}
