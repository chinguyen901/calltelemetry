// Package postgres loads policy and intelligence and persists admission decisions.
package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"calltelemetry/internal/evaluation"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type Store struct {
	pool *pgxpool.Pool
}

func Open(ctx context.Context, databaseURL string) (*Store, error) {
	if databaseURL == "" {
		return nil, errors.New("DATABASE_URL is required")
	}
	config, err := pgxpool.ParseConfig(databaseURL)
	if err != nil {
		return nil, errors.New("DATABASE_URL is invalid")
	}
	config.MaxConns = 8
	config.MinConns = 0
	config.MinIdleConns = 0
	config.ConnConfig.ConnectTimeout = 2 * time.Second
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		return nil, fmt.Errorf("open PostgreSQL pool: %w", err)
	}
	return &Store{pool: pool}, nil
}

func (s *Store) Close() {
	s.pool.Close()
}

func (s *Store) LoadSnapshot(ctx context.Context) (*evaluation.Snapshot, error) {
	snapshot := &evaluation.Snapshot{
		LoadedAt:     time.Now(),
		Policies:     make(map[evaluation.Scope]*evaluation.Policy),
		Intelligence: make(map[string]*evaluation.Intelligence),
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, err
	}
	defer func() {
		rollback, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = tx.Rollback(rollback)
	}()

	if err := loadPolicies(ctx, tx, snapshot); err != nil {
		return nil, fmt.Errorf("load trunk policies: %w", err)
	}
	if err := loadPeers(ctx, tx, snapshot); err != nil {
		return nil, fmt.Errorf("load trunk peers: %w", err)
	}
	if err := loadIndicators(ctx, tx, snapshot); err != nil {
		return nil, fmt.Errorf("load intelligence: %w", err)
	}
	if err := loadRules(ctx, tx, snapshot); err != nil {
		return nil, fmt.Errorf("load call rules: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return snapshot, nil
}

func loadPolicies(ctx context.Context, tx pgx.Tx, snapshot *evaluation.Snapshot) error {
	rows, err := tx.Query(ctx, `
		select tenant_id, trunk_id, policy_version, verify_at, reject_unauthorized_peer,
		       velocity_enabled, velocity_required, caller_10s_limit, caller_60s_limit,
		       peer_60s_limit, identity_enabled, identity_required
		from calltelemetry.sip_trunks`)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var scope evaluation.Scope
		var policy evaluation.Policy
		var velocity evaluation.VelocityPolicy
		var identity evaluation.IdentityPolicy
		var velocityEnabled, identityEnabled bool
		if err := rows.Scan(&scope.Tenant, &scope.Trunk, &policy.Version, &policy.VerifyAt, &policy.RejectUnauthorized,
			&velocityEnabled, &velocity.Required, &velocity.Caller10sLimit, &velocity.Caller60sLimit,
			&velocity.Peer60sLimit, &identityEnabled, &identity.Required); err != nil {
			return err
		}
		if velocityEnabled {
			policy.Velocity = &velocity
		}
		if identityEnabled {
			policy.Identity = &identity
		}
		snapshot.Policies[scope] = &policy
		if snapshot.Intelligence[scope.Tenant] == nil {
			snapshot.Intelligence[scope.Tenant] = &evaluation.Intelligence{
				Networks: make(map[netip.Prefix][]evaluation.Indicator),
				Numbers:  make(map[string][]evaluation.Indicator),
				Domains:  make(map[string][]evaluation.Indicator),
			}
		}
	}
	return rows.Err()
}

func loadPeers(ctx context.Context, tx pgx.Tx, snapshot *evaluation.Snapshot) error {
	rows, err := tx.Query(ctx, "select tenant_id, trunk_id, network, transport from calltelemetry.trunk_peers")
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var scope evaluation.Scope
		var peer evaluation.Peer
		if err := rows.Scan(&scope.Tenant, &scope.Trunk, &peer.Network, &peer.Transport); err != nil {
			return err
		}
		peer.Network, err = normalizeNetwork(peer.Network)
		if err != nil {
			return err
		}
		policy := snapshot.Policies[scope]
		policy.Peers = append(policy.Peers, peer)
	}
	return rows.Err()
}

func loadIndicators(ctx context.Context, tx pgx.Tx, snapshot *evaluation.Snapshot) error {
	rows, err := tx.Query(ctx, `
		select tenant_id, kind,
		       case when kind = 'peer_ip' then network(value::inet)::text else value end,
		       source, confidence, confirmed_fraud, expires_at
		from calltelemetry.threat_indicators
		where expires_at is null or expires_at > transaction_timestamp()
		order by tenant_id, kind, value, source`)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var tenant, kind, value string
		var hit evaluation.Indicator
		var expires *time.Time
		if err := rows.Scan(&tenant, &kind, &value, &hit.Source, &hit.Confidence, &hit.ConfirmedFraud, &expires); err != nil {
			return err
		}
		intel := snapshot.Intelligence[tenant]
		if intel == nil {
			continue
		}
		if expires != nil {
			hit.ExpiresAt = *expires
		}
		switch kind {
		case "peer_ip":
			network, err := parseNetwork(value)
			if err != nil {
				return err
			}
			intel.Networks[network] = append(intel.Networks[network], hit)
		case "phone":
			if !evaluation.ValidNumber(value) {
				return errors.New("invalid phone indicator")
			}
			intel.Numbers[value] = append(intel.Numbers[value], hit)
		case "domain":
			domain, ok := evaluation.NormalizeDomain(value)
			if !ok {
				return errors.New("invalid domain indicator")
			}
			intel.Domains[domain] = append(intel.Domains[domain], hit)
		}
	}
	return rows.Err()
}

func parseNetwork(value string) (netip.Prefix, error) {
	prefix, err := netip.ParsePrefix(value)
	if err != nil {
		address, err := netip.ParseAddr(value)
		if err != nil || address.Zone() != "" {
			return netip.Prefix{}, errors.New("invalid network indicator")
		}
		prefix = netip.PrefixFrom(address, address.BitLen())
	}
	return normalizeNetwork(prefix)
}

func normalizeNetwork(prefix netip.Prefix) (netip.Prefix, error) {
	if prefix.Addr().Is4In6() {
		if prefix.Bits() < 96 {
			return netip.Prefix{}, errors.New("invalid IPv4-mapped network prefix")
		}
		prefix = netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()-96)
	}
	return prefix.Masked(), nil
}

func (s *Store) WriteAudit(ctx context.Context, record evaluation.AuditRecord) error {
	response, err := json.Marshal(record.Response)
	if err != nil {
		return err
	}
	_, err = s.pool.Exec(ctx, `
		insert into calltelemetry.evaluation_audit
		    (tenant_id, trunk_id, transaction_key, request_id, observed_at, response)
		values ($1, $2, $3, $4, $5, $6)
		on conflict (tenant_id, trunk_id, transaction_key) do nothing`,
		record.Scope.Tenant, record.Scope.Trunk, record.TransactionKey, record.Response.RequestID, record.ObservedAt, response)
	return err
}
