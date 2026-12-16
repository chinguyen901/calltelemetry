package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"calltelemetry/internal/telemetrybackend/feeds"
	"calltelemetry/internal/telemetrybackend/lists"
	"calltelemetry/internal/telemetrybackend/modes"
	"calltelemetry/internal/telemetrybackend/ratelimit"
	"github.com/jackc/pgx/v5"
)

// Screening stores call-telemetry-backend's lists and third-party feeds for
// one tenant. It implements lists.EntryStore, feeds.Store, modes.Store and
// ratelimit.Store.
type Screening struct {
	store  *Store
	tenant string
}

// Screening registers the tenant if needed and returns its storage.
func (s *Store) Screening(ctx context.Context, tenant string) (*Screening, error) {
	if _, err := s.pool.Exec(ctx, "insert into calltelemetry.tenants (tenant_id) values ($1) on conflict do nothing", tenant); err != nil {
		return nil, fmt.Errorf("register screening tenant (are the migrations applied?): %w", err)
	}
	return &Screening{store: s, tenant: tenant}, nil
}

func (s *Screening) LoadEntries(ctx context.Context) (block, allow lists.Entries, err error) {
	block, allow = lists.NewEntries(), lists.NewEntries()
	rows, err := s.store.pool.Query(ctx, `
		select list, kind, value, reason, added_at
		from calltelemetry.screening_entries where tenant_id = $1`, s.tenant)
	if err != nil {
		return block, allow, fmt.Errorf("load screening entries (is migration 005 applied?): %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var list, kind, value string
		var entry lists.ListedEntry
		if err := rows.Scan(&list, &kind, &value, &entry.Reason, &entry.AddedAt); err != nil {
			return block, allow, err
		}
		entry.AddedAt = entry.AddedAt.UTC()
		target := block
		entry.Source = lists.ConfirmedSource
		if list == string(lists.AllowList) {
			target, entry.Source = allow, lists.AllowedSource
		}
		if kind == "number" {
			target.Numbers[value] = entry
			continue
		}
		network, err := parseNetwork(value)
		if err != nil {
			return block, allow, err
		}
		target.Networks[network] = entry
	}
	return block, allow, rows.Err()
}

func (s *Screening) SaveEntries(ctx context.Context, list lists.EntryList, changes lists.Entries) error {
	size := len(changes.Numbers) + len(changes.Networks)
	kinds, values := make([]string, 0, size), make([]string, 0, size)
	reasons, added := make([]string, 0, size), make([]time.Time, 0, size)
	queue := func(kind, value string, entry lists.ListedEntry) {
		kinds, values = append(kinds, kind), append(values, value)
		reasons, added = append(reasons, entry.Reason), append(added, entry.AddedAt)
	}
	for number, entry := range changes.Numbers {
		queue("number", number, entry)
	}
	for network, entry := range changes.Networks {
		queue("network", network.String(), entry)
	}
	_, err := s.store.pool.Exec(ctx, `
		insert into calltelemetry.screening_entries (tenant_id, list, kind, value, reason, added_at)
		select $1, $2, * from unnest($3::text[], $4::text[], $5::text[], $6::timestamptz[])
		on conflict (tenant_id, list, kind, value) do update
		    set reason = excluded.reason, added_at = excluded.added_at`,
		s.tenant, string(list), kinds, values, reasons, added)
	return err
}

func (s *Screening) DeleteEntry(ctx context.Context, list lists.EntryList, number string, network netip.Prefix) error {
	kind, value := "number", number
	if number == "" {
		kind, value = "network", network.String()
	}
	_, err := s.store.pool.Exec(ctx, `
		delete from calltelemetry.screening_entries
		where tenant_id = $1 and list = $2 and kind = $3 and value = $4`, s.tenant, string(list), kind, value)
	return err
}

func (s *Screening) LoadFeeds(ctx context.Context) (imported []feeds.Imported, networks map[string][]netip.Prefix, err error) {
	networks = make(map[string][]netip.Prefix)
	snapshot := pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}
	err = pgx.BeginTxFunc(ctx, s.store.pool, snapshot, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, "select feed_id, network from calltelemetry.screening_feed_entries where tenant_id = $1", s.tenant)
		if err != nil {
			return err
		}
		var id string
		var network netip.Prefix
		if _, err := pgx.ForEachRow(rows, []any{&id, &network}, func() error {
			networks[id] = append(networks[id], network)
			return nil
		}); err != nil {
			return err
		}
		rows, err = tx.Query(ctx, `
			select feed_id, auto_refresh, imported_at, expires_at, content_sha256
			from calltelemetry.screening_feeds where tenant_id = $1`, s.tenant)
		if err != nil {
			return err
		}
		imported, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (feeds.Imported, error) {
			var feed feeds.Imported
			err := row.Scan(&feed.FeedID, &feed.AutoRefresh, &feed.ImportedAt, &feed.ExpiresAt, &feed.SHA256)
			feed.ImportedAt, feed.ExpiresAt = feed.ImportedAt.UTC(), feed.ExpiresAt.UTC()
			feed.Entries = len(networks[feed.FeedID])
			return feed, err
		})
		return err
	})
	return imported, networks, err
}

func (s *Screening) ReplaceFeed(ctx context.Context, feed feeds.Imported, networks []netip.Prefix, event feeds.Event) error {
	return pgx.BeginFunc(ctx, s.store.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `
			insert into calltelemetry.screening_feeds (tenant_id, feed_id, auto_refresh, imported_at, expires_at, content_sha256)
			values ($1, $2, $3, $4, $5, $6)
			on conflict (tenant_id, feed_id) do update set
			    auto_refresh = excluded.auto_refresh, imported_at = excluded.imported_at,
			    expires_at = excluded.expires_at, content_sha256 = excluded.content_sha256`,
			s.tenant, feed.FeedID, feed.AutoRefresh, feed.ImportedAt, feed.ExpiresAt, feed.SHA256); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "delete from calltelemetry.screening_feed_entries where tenant_id = $1 and feed_id = $2",
			s.tenant, feed.FeedID); err != nil {
			return err
		}
		rows := pgx.CopyFromSlice(len(networks), func(i int) ([]any, error) {
			return []any{s.tenant, feed.FeedID, networks[i]}, nil
		})
		if _, err := tx.CopyFrom(ctx, pgx.Identifier{"calltelemetry", "screening_feed_entries"},
			[]string{"tenant_id", "feed_id", "network"}, rows); err != nil {
			return err
		}
		return s.recordFeedEvent(ctx, tx, event)
	})
}

func (s *Screening) SetFeedAutoRefresh(ctx context.Context, id string, enabled bool) error {
	_, err := s.store.pool.Exec(ctx, `
		update calltelemetry.screening_feeds set auto_refresh = $3
		where tenant_id = $1 and feed_id = $2`, s.tenant, id, enabled)
	return err
}

// RemoveFeed deletes a feed and, by cascade, its entries.
func (s *Screening) RemoveFeed(ctx context.Context, event feeds.Event) error {
	return pgx.BeginFunc(ctx, s.store.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "delete from calltelemetry.screening_feeds where tenant_id = $1 and feed_id = $2",
			s.tenant, event.FeedID); err != nil {
			return err
		}
		return s.recordFeedEvent(ctx, tx, event)
	})
}

func (s *Screening) RecordFeedFailure(ctx context.Context, event feeds.Event) error {
	return pgx.BeginFunc(ctx, s.store.pool, func(tx pgx.Tx) error { return s.recordFeedEvent(ctx, tx, event) })
}

func (s *Screening) recordFeedEvent(ctx context.Context, tx pgx.Tx, event feeds.Event) error {
	_, err := tx.Exec(ctx, `
		insert into calltelemetry.screening_feed_events
		    (tenant_id, feed_id, operation, error, accepted, rejected, added, removed)
		values ($1, $2, $3, $4, $5, $6, $7, $8)`,
		s.tenant, event.FeedID, string(event.Operation), event.Error,
		event.Accepted, event.Rejected, event.Added, event.Removed)
	return err
}

// LoadModes returns the tenant's saved check modes. It implements
// modes.Store.
func (s *Screening) LoadModes(ctx context.Context) (map[string]modes.Mode, error) {
	rows, err := s.store.pool.Query(ctx,
		"select check_name, mode from calltelemetry.screening_check_modes where tenant_id = $1", s.tenant)
	if err != nil {
		return nil, err
	}
	saved := map[string]modes.Mode{}
	for rows.Next() {
		var check, mode string
		if err := rows.Scan(&check, &mode); err != nil {
			rows.Close()
			return nil, err
		}
		saved[check] = modes.Mode(mode)
	}
	return saved, rows.Err()
}

func (s *Screening) SaveMode(ctx context.Context, check string, mode modes.Mode) error {
	_, err := s.store.pool.Exec(ctx, `
		insert into calltelemetry.screening_check_modes (tenant_id, check_name, mode) values ($1, $2, $3)
		on conflict (tenant_id, check_name) do update set mode = excluded.mode, updated_at = now()`,
		s.tenant, check, string(mode))
	return err
}

// LoadRules returns the tenant's saved rate rules. It implements
// ratelimit.Store.
func (s *Screening) LoadRules(ctx context.Context) ([]ratelimit.Rule, bool, error) {
	var raw []byte
	err := s.store.pool.QueryRow(ctx,
		"select rules from calltelemetry.screening_rate_rules where tenant_id = $1", s.tenant).Scan(&raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	rules := []ratelimit.Rule{}
	if err := json.Unmarshal(raw, &rules); err != nil {
		return nil, false, fmt.Errorf("decode saved rate rules: %w", err)
	}
	return rules, true, nil
}

func (s *Screening) SaveRules(ctx context.Context, rules []ratelimit.Rule) error {
	if rules == nil {
		rules = []ratelimit.Rule{}
	}
	raw, err := json.Marshal(rules)
	if err != nil {
		return err
	}
	_, err = s.store.pool.Exec(ctx, `
		insert into calltelemetry.screening_rate_rules (tenant_id, rules) values ($1, $2)
		on conflict (tenant_id) do update set rules = excluded.rules, updated_at = now()`, s.tenant, raw)
	return err
}

func (s *Screening) ResetRules(ctx context.Context) error {
	_, err := s.store.pool.Exec(ctx, "delete from calltelemetry.screening_rate_rules where tenant_id = $1", s.tenant)
	return err
}
