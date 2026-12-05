package telemetrybackend

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"sync/atomic"
	"time"
)

// DashboardClient reports verdicts to the existing dashboard's ingest
// endpoint asynchronously, mirroring internal/postgres.AuditWriter's
// never-block-the-caller queue so a slow or unreachable dashboard never
// stalls the AGI request.
type DashboardClient struct {
	url     string
	client  *http.Client
	queue   chan DashboardEvent
	logger  *slog.Logger
	dropped atomic.Uint64
}

func NewDashboardClient(url string, logger *slog.Logger) *DashboardClient {
	c := &DashboardClient{
		url:    url,
		client: &http.Client{Timeout: 2 * time.Second},
		queue:  make(chan DashboardEvent, 256),
		logger: logger,
	}
	go c.run()
	return c
}

// Submit never blocks: it drops and counts the event if the queue is full
// or no dashboard URL is configured.
func (c *DashboardClient) Submit(event DashboardEvent) {
	if c.url == "" {
		return
	}
	select {
	case c.queue <- event:
	default:
		if dropped := c.dropped.Add(1); dropped&(dropped-1) == 0 {
			c.logger.Warn("dashboard ingest queue saturated", "dropped_total", dropped)
		}
	}
}

func (c *DashboardClient) run() {
	for event := range c.queue {
		c.send(event)
	}
}

func (c *DashboardClient) send(event DashboardEvent) {
	body, err := json.Marshal(event)
	if err != nil {
		c.logger.Warn("dashboard ingest encode failed", "error", err)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, c.url, bytes.NewReader(body))
	if err != nil {
		c.logger.Warn("dashboard ingest request failed", "error", err)
		return
	}
	request.Header.Set("Content-Type", "application/json")
	response, err := c.client.Do(request)
	if err != nil {
		c.logger.Warn("dashboard ingest unreachable", "error", err)
		return
	}
	defer response.Body.Close()
	if response.StatusCode >= 300 {
		c.logger.Warn("dashboard ingest rejected", "status", response.StatusCode)
	}
}
