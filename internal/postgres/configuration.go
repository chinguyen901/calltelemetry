package postgres

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"slices"
	"time"

	"calltelemetry/internal/adminapi"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func (s *Store) ReadConfiguration(ctx context.Context, tenant string) (bundle adminapi.Bundle, err error) {
	err = pgx.BeginTxFunc(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		bundle, err = loadConfiguration(ctx, tx, tenant)
		return err
	})
	return bundle, err
}

func (s *Store) UpdateConfiguration(ctx context.Context, edit adminapi.Edit) (result adminapi.Bundle, err error) {
	err = pgx.BeginTxFunc(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
		// Serialize writers for the same tenant before loading the state used by If-Match.
		if _, err := tx.Exec(ctx, `select pg_advisory_xact_lock(hashtextextended($1, 0))`, "calltelemetry.config:"+edit.Tenant); err != nil {
			return err
		}
		current, err := loadConfiguration(ctx, tx, edit.Tenant)
		if err != nil {
			return err
		}
		before, err := current.ETag()
		if err != nil {
			return err
		}
		if before != edit.ExpectedETag {
			return adminapi.ErrStaleConfig
		}

		next := current
		next.Trunks = slices.Clone(current.Trunks)
		next.Indicators = slices.Clone(current.Indicators)
		if err := edit.Apply(&next); err != nil {
			return err
		}
		// A trunk update may supply a peer slice, while a feature patch retains the
		// already sorted slice from the read snapshot.
		next.Sort()
		batch := &pgx.Batch{}
		queueTrunkChanges(batch, edit.Tenant, current.Trunks, next.Trunks)
		queueIndicatorChanges(batch, edit.Tenant, current.Indicators, next.Indicators)
		if batch.Len() == 0 {
			result = current
			return nil
		}
		if err := tx.SendBatch(ctx, batch).Close(); err != nil {
			var dbError *pgconn.PgError
			if errors.As(err, &dbError) && (dbError.Code == "23514" || dbError.Code == "22P02" || dbError.Code == "22008") {
				return adminapi.InvalidConfig("a configuration value violates the database constraints")
			}
			return err
		}
		result, err = loadConfiguration(ctx, tx, edit.Tenant)
		if err != nil {
			return err
		}
		after, err := result.ETag()
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `
			insert into calltelemetry.configuration_audit (tenant_id, actor_sha256, operation, before_etag, after_etag)
			values ($1, $2, $3, $4, $5)`, edit.Tenant, edit.Actor, edit.Operation, before, after)
		return err
	})
	return result, err
}

func loadConfiguration(ctx context.Context, tx pgx.Tx, tenant string) (adminapi.Bundle, error) {
	bundle := adminapi.Bundle{SchemaVersion: adminapi.SchemaVersion, Trunks: []adminapi.Trunk{}, Indicators: []adminapi.Indicator{}}
	var exists bool
	if err := tx.QueryRow(ctx, "select exists (select from calltelemetry.tenants where tenant_id = $1)", tenant).Scan(&exists); err != nil {
		return bundle, err
	}
	if !exists {
		return bundle, adminapi.ErrTenantNotFound
	}
	trunks, err := readAdminTrunks(ctx, tx, tenant)
	if err != nil {
		return bundle, fmt.Errorf("read trunk configuration: %w", err)
	}
	bundle.Trunks = trunks
	rows, err := tx.Query(ctx, `
		select kind, value, source, confidence, confirmed_fraud, expires_at
		from calltelemetry.threat_indicators where tenant_id = $1`, tenant)
	if err != nil {
		return bundle, err
	}
	defer rows.Close()
	for rows.Next() {
		var indicator adminapi.Indicator
		var expires *time.Time
		if err := rows.Scan(&indicator.Kind, &indicator.Value, &indicator.Source, &indicator.Confidence,
			&indicator.ConfirmedFraud, &expires); err != nil {
			return bundle, err
		}
		if expires != nil {
			utc := expires.UTC()
			indicator.ExpiresAt = &utc
		}
		bundle.Indicators = append(bundle.Indicators, indicator)
	}
	bundle.Sort()
	return bundle, rows.Err()
}

func readAdminTrunks(ctx context.Context, tx pgx.Tx, tenant string) ([]adminapi.Trunk, error) {
	rows, err := tx.Query(ctx, `
		select trunk_id, policy_version, verify_at, reject_unauthorized_peer,
		       velocity_enabled, velocity_required, caller_10s_limit, caller_60s_limit,
		       peer_60s_limit, identity_enabled, identity_required
		from calltelemetry.sip_trunks where tenant_id = $1`, tenant)
	if err != nil {
		return nil, err
	}
	trunks := []adminapi.Trunk{}
	indexes := make(map[string]int)
	for rows.Next() {
		trunk := adminapi.Trunk{Peers: []adminapi.Peer{}}
		if err := rows.Scan(&trunk.ID, &trunk.PolicyVersion, &trunk.VerifyAt, &trunk.RejectUnauthorized,
			&trunk.Velocity.Enabled, &trunk.Velocity.Required, &trunk.Velocity.Caller10sLimit,
			&trunk.Velocity.Caller60sLimit, &trunk.Velocity.Peer60sLimit,
			&trunk.Identity.Enabled, &trunk.Identity.Required); err != nil {
			rows.Close()
			return nil, err
		}
		indexes[trunk.ID] = len(trunks)
		trunks = append(trunks, trunk)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}

	peers, err := tx.Query(ctx, "select trunk_id, network, transport from calltelemetry.trunk_peers where tenant_id = $1", tenant)
	if err != nil {
		return nil, err
	}
	defer peers.Close()
	for peers.Next() {
		var trunk string
		var network netip.Prefix
		var peer adminapi.Peer
		if err := peers.Scan(&trunk, &network, &peer.Transport); err != nil {
			return nil, err
		}
		index, ok := indexes[trunk]
		if !ok {
			return nil, errors.New("peer belongs to a trunk outside the configuration snapshot")
		}
		peer.Network = network.String()
		trunks[index].Peers = append(trunks[index].Peers, peer)
	}
	return trunks, peers.Err()
}

func queueTrunkChanges(batch *pgx.Batch, tenant string, before, after []adminapi.Trunk) {
	old := make(map[string]adminapi.Trunk, len(before))
	for _, trunk := range before {
		old[trunk.ID] = trunk
	}
	for _, trunk := range after {
		existing, exists := old[trunk.ID]
		delete(old, trunk.ID)
		samePeers := slices.Equal(existing.Peers, trunk.Peers)
		if exists && samePeers && trunk.VerifyAt == existing.VerifyAt && trunk.RejectUnauthorized == existing.RejectUnauthorized &&
			trunk.Velocity == existing.Velocity && trunk.Identity == existing.Identity {
			continue
		}
		batch.Queue(`
			insert into calltelemetry.sip_trunks
			    (tenant_id, trunk_id, policy_version, verify_at, reject_unauthorized_peer, velocity_enabled, velocity_required,
			     caller_10s_limit, caller_60s_limit, peer_60s_limit, identity_enabled, identity_required)
			values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
			on conflict (tenant_id, trunk_id) do update set
			    policy_version = excluded.policy_version, verify_at = excluded.verify_at,
			    reject_unauthorized_peer = excluded.reject_unauthorized_peer, velocity_enabled = excluded.velocity_enabled,
			    velocity_required = excluded.velocity_required, caller_10s_limit = excluded.caller_10s_limit,
			    caller_60s_limit = excluded.caller_60s_limit, peer_60s_limit = excluded.peer_60s_limit,
			    identity_enabled = excluded.identity_enabled, identity_required = excluded.identity_required`,
			tenant, trunk.ID, "cfg-"+rand.Text(), trunk.VerifyAt, trunk.RejectUnauthorized, trunk.Velocity.Enabled, trunk.Velocity.Required,
			trunk.Velocity.Caller10sLimit, trunk.Velocity.Caller60sLimit, trunk.Velocity.Peer60sLimit, trunk.Identity.Enabled, trunk.Identity.Required)
		if !samePeers {
			batch.Queue(`delete from calltelemetry.trunk_peers where tenant_id = $1 and trunk_id = $2`, tenant, trunk.ID)
			for _, peer := range trunk.Peers {
				batch.Queue(`insert into calltelemetry.trunk_peers (tenant_id, trunk_id, network, transport)
					values ($1, $2, $3::text::cidr, $4)`, tenant, trunk.ID, peer.Network, peer.Transport)
			}
		}
	}
	for id := range old {
		batch.Queue(`delete from calltelemetry.sip_trunks where tenant_id = $1 and trunk_id = $2`, tenant, id)
	}
}

func queueIndicatorChanges(batch *pgx.Batch, tenant string, before, after []adminapi.Indicator) {
	old := make(map[adminapi.IndicatorKey]adminapi.Indicator, len(before))
	for _, item := range before {
		old[item.Key()] = item
	}
	for _, item := range after {
		key := item.Key()
		previous, exists := old[key]
		delete(old, key)
		if exists && reflect.DeepEqual(item, previous) {
			continue
		}
		batch.Queue(`
			insert into calltelemetry.threat_indicators (tenant_id, kind, value, source, confidence, confirmed_fraud, expires_at)
			values ($1, $2, $3, $4, $5, $6, $7)
			on conflict (tenant_id, kind, value, source) do update set
			    confidence = excluded.confidence, confirmed_fraud = excluded.confirmed_fraud, expires_at = excluded.expires_at`,
			tenant, item.Kind, item.Value, item.Source, item.Confidence, item.ConfirmedFraud, item.ExpiresAt)
	}
	for key := range old {
		batch.Queue(`delete from calltelemetry.threat_indicators where tenant_id = $1 and kind = $2 and value = $3 and source = $4`,
			tenant, key.Kind, key.Value, key.Source)
	}
}
