package reporting

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"sync/atomic"
	"time"
)

// Client reports verdicts to the dashboard's ingest endpoint (the
// full event, including raw/normalized SIP header detail), and optionally to
// any number of additional report URLs (e.g. a partner fraud service like
// ScamGuard) with a trimmed event — call identity and check outcomes only,
// no raw headers. Delivery is asynchronous, mirroring
// internal/postgres.AuditWriter's never-block-the-caller queue so a slow or
// unreachable destination never stalls the AGI request.
type Client struct {
	dashboardURLs []string
	reportURLs    []string
	token         string
	client        *http.Client
	queue         chan submission
	logger        *slog.Logger
	dropped       atomic.Uint64
}

type submission struct {
	full    Event
	trimmed Event
}

// NewClient fans the full event out to every non-empty dashboardURL,
// and the trimmed event out to every non-empty reportURL. Submit is a no-op
// if none are configured. token, if set, authenticates to the dashboard URLs
// only.
func NewClient(dashboardURLs, reportURLs []string, token string, logger *slog.Logger) *Client {
	c := &Client{
		dashboardURLs: nonEmptyStrings(dashboardURLs),
		reportURLs:    nonEmptyStrings(reportURLs),
		token:         token,
		client:        &http.Client{Timeout: 2 * time.Second},
		queue:         make(chan submission, 256),
		logger:        logger,
	}
	go c.run()
	return c
}

func nonEmptyStrings(values []string) []string {
	out := make([]string, 0, len(values))
	for _, value := range values {
		if value != "" {
			out = append(out, value)
		}
	}
	return out
}

// Submit never blocks: it drops and counts the event if the queue is full
// or no destination URL is configured.
func (c *Client) Submit(full, trimmed Event) {
	if len(c.dashboardURLs) == 0 && len(c.reportURLs) == 0 {
		return
	}
	select {
	case c.queue <- submission{full: full, trimmed: trimmed}:
	default:
		if dropped := c.dropped.Add(1); dropped&(dropped-1) == 0 {
			c.logger.Warn("dashboard ingest queue saturated", "dropped_total", dropped)
		}
	}
}

func (c *Client) run() {
	for s := range c.queue {
		c.sendTo(c.dashboardURLs, c.token, s.full)
		c.sendTo(c.reportURLs, "", s.trimmed)
	}
}

func (c *Client) sendTo(urls []string, token string, event Event) {
	if len(urls) == 0 {
		return
	}
	body, err := json.Marshal(event)
	if err != nil {
		c.logger.Warn("dashboard ingest encode failed", "error", err)
		return
	}
	for _, url := range urls {
		c.post(url, token, body)
	}
}

func (c *Client) post(url, token string, body []byte) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		c.logger.Warn("dashboard ingest request failed", "url", url, "error", err)
		return
	}
	request.Header.Set("Content-Type", "application/json")
	if token != "" {
		request.Header.Set("Authorization", "Bearer "+token)
	}
	response, err := c.client.Do(request)
	if err != nil {
		c.logger.Warn("dashboard ingest unreachable", "url", url, "error", err)
		return
	}
	defer response.Body.Close()
	if response.StatusCode >= 300 {
		c.logger.Warn("dashboard ingest rejected", "url", url, "status", response.StatusCode)
	}
}

// Event is the exact wire shape the dashboard's ingest endpoint accepts.
type Event struct {
	Caller    string    `json:"caller"`
	Called    string    `json:"called"`
	Analytics Analytics `json:"analytics"`
}

type Analytics struct {
	AlertLvl string         `json:"alert_lvl"`
	Details  map[string]any `json:"details"`
}
