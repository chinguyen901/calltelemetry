package feeds

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"calltelemetry/internal/telemetrybackend/lists"
)

const (
	previewLifetime  = 30 * time.Minute
	feedRetryDelay   = 30 * time.Minute
	feedJobTimeout   = 90 * time.Second
	feedPollInterval = time.Minute
	feedSampleSize   = 10
	storeTimeout     = 2500 * time.Millisecond
)

var (
	ErrUnknown     = errors.New("this source is not in the catalog")
	ErrNotImported = errors.New("this source has not been imported")
	ErrBusy        = errors.New("this source is already being downloaded or imported")
	ErrPreview     = errors.New("that preview is no longer available; download the source again")
)

// Imported is the stored state of a feed that is affecting calls.
type Imported struct {
	FeedID      string    `json:"-"`
	AutoRefresh bool      `json:"auto_refresh"`
	ImportedAt  time.Time `json:"imported_at"`
	ExpiresAt   time.Time `json:"expires_at"`
	SHA256      string    `json:"content_sha256"`
	Entries     int       `json:"entries"`
}

// Counts summarizes what one download contains and would change.
type Counts struct {
	Accepted int `json:"accepted"`
	Rejected int `json:"rejected"`
	Added    int `json:"added"`
	Removed  int `json:"removed"`
}

// Preview is a validated download waiting for an operator's decision. It
// has no effect on calls until it is imported. Immutable once published.
type Preview struct {
	ID        string    `json:"id"`
	FetchedAt time.Time `json:"fetched_at"`
	Counts
	Sample         []string `json:"sample"`
	RejectedSample []string `json:"rejected_sample"`
	Warning        string   `json:"warning,omitempty"`

	sha256   string
	networks []netip.Prefix
}

// Status is one catalog source with everything known about it.
type Status struct {
	Definition
	Job      string    `json:"job"` // "downloading", "importing" or empty
	Error    string    `json:"error"`
	Imported *Imported `json:"imported"`
	Preview  *Preview  `json:"preview"`
}

type Operation string

const (
	ManualImport Operation = "manual_import"
	AutoImport   Operation = "auto_import"
	Removal      Operation = "remove"
)

// Event is one audit record of an attempt to change a feed.
type Event struct {
	FeedID    string
	Operation Operation
	Error     string
	Counts
}

// Store persists imported feeds. Implemented by internal/postgres.
type Store interface {
	LoadFeeds(context.Context) ([]Imported, map[string][]netip.Prefix, error)
	// ReplaceFeed swaps a feed's entire contents and records the event, or
	// changes nothing.
	ReplaceFeed(context.Context, Imported, []netip.Prefix, Event) error
	SetFeedAutoRefresh(ctx context.Context, id string, enabled bool) error
	RemoveFeed(context.Context, Event) error
	RecordFeedFailure(context.Context, Event) error
}

type feedState struct {
	definition  Definition
	job         string
	err         string
	imported    *Imported
	preview     *Preview
	nextAttempt time.Time
}

// Manager downloads, previews and imports the catalog's feeds. Downloads
// and imports run in the background because they outlast the HTTP timeouts;
// callers poll List for progress. A feed runs one job at a time.
type Manager struct {
	blacklist *lists.Blacklist
	store     Store
	download  feedDownloadFunc
	logger    *slog.Logger
	ctx       context.Context
	jobs      sync.WaitGroup

	mu     sync.Mutex
	order  []string
	states map[string]*feedState
}

// Start restores previously imported feeds into blacklist and
// keeps those with auto-refresh enabled up to date until ctx ends.
func Start(ctx context.Context, blacklist *lists.Blacklist, store Store, logger *slog.Logger) (*Manager, error) {
	manager, err := newFeedManager(ctx, Catalog(), blacklist, store, newFeedDownloader(), logger)
	if err != nil {
		return nil, err
	}
	go func() {
		ticker := time.NewTicker(feedPollInterval)
		defer ticker.Stop()
		for {
			manager.tick(time.Now())
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}
	}()
	return manager, nil
}

func newFeedManager(ctx context.Context, catalog []Definition, blacklist *lists.Blacklist, store Store,
	download feedDownloadFunc, logger *slog.Logger) (*Manager, error) {
	m := &Manager{
		blacklist: blacklist, store: store, download: download, logger: logger, ctx: ctx,
		states: make(map[string]*feedState, len(catalog)),
	}
	for _, definition := range catalog {
		m.order = append(m.order, definition.ID)
		m.states[definition.ID] = &feedState{definition: definition}
	}
	imported, networks, err := store.LoadFeeds(ctx)
	if err != nil {
		return nil, fmt.Errorf("load imported feeds: %w", err)
	}
	for _, feed := range imported {
		state, known := m.states[feed.FeedID]
		if !known {
			// A source dropped from the catalog must stop affecting calls.
			logger.Warn("ignoring imported feed that is no longer in the catalog", "feed", feed.FeedID)
			continue
		}
		state.imported = &feed
		state.nextAttempt = feed.ImportedAt.Add(state.definition.refreshEvery())
		blacklist.SetFeed(feed.FeedID, state.definition.Points, feed.ImportedAt, feed.ExpiresAt, networks[feed.FeedID])
	}
	return m, nil
}

// List reports every catalog source in display order.
func (m *Manager) List() []Status {
	m.mu.Lock()
	defer m.mu.Unlock()
	result := make([]Status, 0, len(m.order))
	for _, id := range m.order {
		state := m.states[id]
		status := Status{Definition: state.definition, Job: state.job, Error: state.err, Preview: state.preview}
		if state.imported != nil {
			imported := *state.imported
			status.Imported = &imported
		}
		result = append(result, status)
	}
	return result
}

// begin claims a feed for one job. The caller holds m.mu.
func (m *Manager) begin(id, job string) (*feedState, error) {
	state, ok := m.states[id]
	if !ok {
		return nil, ErrUnknown
	}
	if state.job != "" {
		return nil, ErrBusy
	}
	state.job, state.err = job, ""
	return state, nil
}

func (m *Manager) finish(state *feedState, message string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	state.job, state.err = "", message
}

// StartPreview downloads and validates a source in the background.
func (m *Manager) StartPreview(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	state, err := m.begin(id, "downloading")
	if err != nil {
		return err
	}
	state.preview = nil
	m.jobs.Go(func() {
		preview, err := m.fetch(state.definition)
		if err != nil {
			m.logger.Warn("feed download failed", "feed", id, "error", err)
			m.finish(state, err.Error())
			return
		}
		m.mu.Lock()
		state.preview = preview
		m.mu.Unlock()
		m.finish(state, "")
	})
	return nil
}

func (m *Manager) fetch(definition Definition) (*Preview, error) {
	ctx, cancel := context.WithTimeout(m.ctx, feedJobTimeout)
	defer cancel()
	data, err := m.download(ctx, definition.url)
	if err != nil {
		return nil, fmt.Errorf("The download failed: %w", err)
	}
	parsed := definition.parse(data)
	if len(parsed.networks) == 0 {
		return nil, errors.New("The download contained no usable networks.")
	}
	digest := sha256.Sum256(data)
	current, added, removed := m.blacklist.CompareFeed(definition.ID, parsed.networks)
	preview := &Preview{
		ID: rand.Text(), FetchedAt: time.Now().UTC(),
		Counts:         Counts{Accepted: len(parsed.networks), Rejected: len(parsed.rejected), Added: added, Removed: removed},
		Sample:         []string{},
		RejectedSample: append([]string{}, parsed.rejected[:min(feedSampleSize, len(parsed.rejected))]...),
		sha256:         hex.EncodeToString(digest[:]), networks: parsed.networks,
	}
	for _, network := range parsed.networks[:min(feedSampleSize, len(parsed.networks))] {
		preview.Sample = append(preview.Sample, network.String())
	}
	if len(parsed.networks) < current/2 {
		preview.Warning = fmt.Sprintf("This download has %d networks, less than half of the %d imported now. The source may be incomplete.",
			len(parsed.networks), current)
	}
	return preview, nil
}

// preview finds a live preview. The caller holds m.mu.
func (m *Manager) preview(id, previewID string) (*feedState, *Preview, error) {
	state, ok := m.states[id]
	if !ok {
		return nil, nil, ErrUnknown
	}
	if state.preview == nil || state.preview.ID != previewID || time.Since(state.preview.FetchedAt) > previewLifetime {
		return nil, nil, ErrPreview
	}
	return state, state.preview, nil
}

// StartImport applies exactly the previewed download in the background.
func (m *Manager) StartImport(id, previewID string, autoRefresh bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	state, preview, err := m.preview(id, previewID)
	if err != nil {
		return err
	}
	if _, err := m.begin(id, "importing"); err != nil {
		return err
	}
	m.jobs.Go(func() {
		if err := m.apply(state, preview, autoRefresh, ManualImport); err != nil {
			m.finish(state, "The import could not be saved, so nothing was changed.")
			return
		}
		m.mu.Lock()
		state.preview = nil
		m.mu.Unlock()
		m.finish(state, "")
	})
	return nil
}

// apply saves a download and then makes it effective. The caller owns the
// feed's job, so nothing else changes the feed meanwhile.
func (m *Manager) apply(state *feedState, preview *Preview, autoRefresh bool, operation Operation) error {
	ctx, cancel := context.WithTimeout(m.ctx, feedJobTimeout)
	defer cancel()
	definition := state.definition
	imported := Imported{
		FeedID: definition.ID, AutoRefresh: autoRefresh, ImportedAt: preview.FetchedAt,
		ExpiresAt: preview.FetchedAt.Add(definition.lifetime()), SHA256: preview.sha256, Entries: len(preview.networks),
	}
	event := Event{FeedID: definition.ID, Operation: operation, Counts: preview.Counts}
	if err := m.store.ReplaceFeed(ctx, imported, preview.networks, event); err != nil {
		m.logger.Error("feed import failed", "feed", definition.ID, "error", err)
		return err
	}
	m.blacklist.SetFeed(definition.ID, definition.Points, imported.ImportedAt, imported.ExpiresAt, preview.networks)
	m.mu.Lock()
	state.imported = &imported
	state.nextAttempt = imported.ImportedAt.Add(definition.refreshEvery())
	m.mu.Unlock()
	m.logger.Info("feed imported", "feed", definition.ID, "operation", operation,
		"accepted", preview.Accepted, "rejected", preview.Rejected, "added", preview.Added, "removed", preview.Removed)
	return nil
}

// SetAutoRefresh turns periodic updates of an imported feed on or off.
func (m *Manager) SetAutoRefresh(ctx context.Context, id string, enabled bool) error {
	return m.change(id, func(state *feedState) error {
		if err := m.store.SetFeedAutoRefresh(ctx, id, enabled); err != nil {
			return err
		}
		m.mu.Lock()
		state.imported.AutoRefresh = enabled
		m.mu.Unlock()
		return nil
	})
}

// Remove stops a feed affecting calls and deletes its entries.
func (m *Manager) Remove(ctx context.Context, id string) error {
	return m.change(id, func(state *feedState) error {
		event := Event{FeedID: id, Operation: Removal, Counts: Counts{Removed: state.imported.Entries}}
		if err := m.store.RemoveFeed(ctx, event); err != nil {
			return err
		}
		m.blacklist.RemoveFeed(id)
		m.mu.Lock()
		// A preview's added/removed counts compared it with the old contents.
		state.imported, state.preview = nil, nil
		m.mu.Unlock()
		return nil
	})
}

// change runs a quick synchronous edit of an imported feed.
func (m *Manager) change(id string, edit func(*feedState) error) error {
	m.mu.Lock()
	if state, ok := m.states[id]; ok && state.job == "" && state.imported == nil {
		m.mu.Unlock()
		return ErrNotImported
	}
	state, err := m.begin(id, "importing")
	m.mu.Unlock()
	if err != nil {
		return err
	}
	err = edit(state)
	m.finish(state, "")
	if err != nil {
		return fmt.Errorf("%w: %w", lists.ErrStorage, err)
	}
	return nil
}

// tick drops abandoned previews and starts the refreshes that are due.
func (m *Manager) tick(now time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, state := range m.states {
		if state.job != "" {
			continue
		}
		if state.preview != nil && now.Sub(state.preview.FetchedAt) > previewLifetime {
			state.preview = nil
		}
		if state.imported == nil || !state.imported.AutoRefresh || now.Before(state.nextAttempt) {
			continue
		}
		// Assume failure; a successful apply restores the regular schedule.
		state.nextAttempt = now.Add(feedRetryDelay)
		state.job = "downloading"
		m.jobs.Go(func() { m.refresh(state) })
	}
}

// refresh replaces a feed without anyone looking at the result, so unlike a
// manual import it refuses a download that lost over half of its entries.
func (m *Manager) refresh(state *feedState) {
	id := state.definition.ID
	preview, err := m.fetch(state.definition)
	if err == nil && preview.Warning != "" {
		err = errors.New(preview.Warning)
	}
	if err != nil {
		m.logger.Warn("feed refresh failed, keeping the previous list", "feed", id, "error", err)
		ctx, cancel := context.WithTimeout(m.ctx, storeTimeout)
		defer cancel()
		event := Event{FeedID: id, Operation: AutoImport, Error: err.Error()}
		if err := m.store.RecordFeedFailure(ctx, event); err != nil {
			m.logger.Warn("feed failure not recorded", "feed", id, "error", err)
		}
		m.finish(state, "Automatic refresh failed, so the previous list is still in use. "+err.Error())
		return
	}
	if m.apply(state, preview, true, AutoImport) != nil {
		m.finish(state, "Automatic refresh could not be saved, so the previous list is still in use.")
		return
	}
	m.finish(state, "")
}

// WritePreviewCSV writes the normalized rows an import would apply. It
// writes nothing if it returns ErrUnknown or ErrPreview.
func (m *Manager) WritePreviewCSV(w io.Writer, id, previewID string) error {
	m.mu.Lock()
	state, preview, err := m.preview(id, previewID)
	m.mu.Unlock()
	if err != nil {
		return err
	}
	out := csv.NewWriter(w)
	_ = out.Write([]string{"kind", "value", "source", "points", "expires_at"})
	weight := strconv.Itoa(state.definition.Points)
	expires := preview.FetchedAt.Add(state.definition.lifetime()).Format(time.RFC3339)
	for _, network := range preview.networks {
		_ = out.Write([]string{"network", network.String(), id, weight, expires})
	}
	out.Flush()
	return out.Error()
}
