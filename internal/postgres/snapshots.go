package postgres

import (
	"context"
	"log/slog"
	"sync/atomic"
	"time"

	"calltelemetry/internal/evaluation"
)

type Snapshots struct {
	current atomic.Pointer[evaluation.Snapshot]
	store   *Store
	logger  *slog.Logger
}

func StartSnapshots(ctx context.Context, store *Store, logger *slog.Logger) (*Snapshots, error) {
	snapshots := &Snapshots{store: store, logger: logger}
	if err := snapshots.refresh(ctx); err != nil {
		return nil, err
	}
	go snapshots.refreshPeriodically(ctx)
	return snapshots, nil
}

func (s *Snapshots) Current() *evaluation.Snapshot {
	snapshot := s.current.Load()
	if snapshot == nil || time.Since(snapshot.LoadedAt) > 45*time.Second {
		return nil
	}
	return snapshot
}

func (s *Snapshots) refresh(ctx context.Context) error {
	load, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	snapshot, err := s.store.LoadSnapshot(load)
	if err != nil {
		return err
	}
	s.current.Store(snapshot)
	return nil
}

func (s *Snapshots) refreshPeriodically(ctx context.Context) {
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := s.refresh(ctx); err != nil && ctx.Err() == nil {
				s.logger.Error("policy and intelligence snapshot refresh failed", "error", err)
			}
		}
	}
}
