package postgres

import (
	"context"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"calltelemetry/internal/evaluation"
)

type AuditWriter struct {
	queue  chan evaluation.AuditRecord
	done   chan struct{}
	cancel context.CancelFunc
	logger *slog.Logger

	mu      sync.Mutex
	closed  bool
	dropped atomic.Uint64
}

func StartAuditWriter(store *Store, logger *slog.Logger) *AuditWriter {
	ctx, cancel := context.WithCancel(context.Background())
	writer := &AuditWriter{
		queue:  make(chan evaluation.AuditRecord, 1024),
		done:   make(chan struct{}),
		cancel: cancel,
		logger: logger,
	}
	go writer.write(ctx, store)
	return writer
}

func (w *AuditWriter) Submit(record evaluation.AuditRecord) {
	w.mu.Lock()
	if !w.closed {
		select {
		case w.queue <- record:
			w.mu.Unlock()
			return
		default:
		}
	}
	w.mu.Unlock()
	w.dropped.Add(1)
}

func (w *AuditWriter) Close() {
	w.mu.Lock()
	if !w.closed {
		w.closed = true
		close(w.queue)
	}
	w.mu.Unlock()

	drain := time.NewTimer(3 * time.Second)
	defer drain.Stop()
	select {
	case <-w.done:
	case <-drain.C:
		w.cancel()
		<-w.done
	}
	w.cancel()
}

func (w *AuditWriter) write(ctx context.Context, store *Store) {
	defer close(w.done)
	report := time.NewTicker(10 * time.Second)
	defer report.Stop()
	var reportedDrops uint64
	reportDrops := func() {
		if count := w.dropped.Load(); count != reportedDrops {
			w.logger.Warn("admission audit records dropped", "total", count)
			reportedDrops = count
		}
	}
	defer reportDrops()

	var failures int
	for {
		var record evaluation.AuditRecord
		select {
		case <-ctx.Done():
			w.logger.Warn("admission audit drain timed out", "remaining", len(w.queue))
			return
		case <-report.C:
			reportDrops()
			continue
		case next, ok := <-w.queue:
			if !ok {
				return
			}
			record = next
		}
		if ctx.Err() != nil {
			w.logger.Warn("admission audit drain timed out", "remaining", len(w.queue)+1)
			return
		}
		write, cancel := context.WithTimeout(ctx, 750*time.Millisecond)
		err := store.WriteAudit(write, record)
		cancel()
		if err != nil {
			failures++
			if failures&(failures-1) == 0 {
				w.logger.Error("admission audit writes failed", "total", failures)
			}
		}
	}
}
