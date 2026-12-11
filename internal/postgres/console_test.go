package postgres_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"calltelemetry/internal/dashboard"
	"github.com/jackc/pgx/v5"
)

func TestConsoleStorage(t *testing.T) {
	databaseURL := os.Getenv("CALLTELEMETRY_CONSOLE_TEST_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("set CALLTELEMETRY_CONSOLE_TEST_DATABASE_URL to a disposable empty PostgreSQL database")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	setup, err := pgx.Connect(ctx, databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	defer setup.Close(context.Background())
	for _, name := range []string{"001_evaluation.sql", "006_dashboard_accounts.sql"} {
		sql, err := os.ReadFile(filepath.Join("..", "..", "migrations", name))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := setup.Exec(ctx, string(sql)); err != nil {
			t.Fatalf("apply %s: %v", name, err)
		}
	}
	// Use only the privileges the migration grants.
	if _, err := setup.Exec(ctx, `
		drop role if exists console_test;
		create role console_test login;
		grant calltelemetry_console to console_test;`); err != nil {
		t.Fatal(err)
	}
	store := asRole(t, ctx, databaseURL, "console_test")
	defer store.Close()
	console, err := store.Console(ctx, "asterisk")
	if err != nil {
		t.Fatal(err)
	}
	other, err := store.Console(ctx, "other")
	if err != nil {
		t.Fatal(err)
	}

	t.Run("accounts", func(t *testing.T) {
		const password = "correct horse battery"
		for range 2 { // the second call resets the existing account
			if err := dashboard.SetAdmin(ctx, console, "ada", password); err != nil {
				t.Fatal(err)
			}
		}
		if err := console.CreateAccount(ctx, dashboard.Account{Username: "ada", Role: dashboard.RoleViewer}); !errors.Is(err, dashboard.ErrAccountExists) {
			t.Fatalf("duplicate account = %v", err)
		}
		viewer, disabled, hash := dashboard.RoleViewer, true, "new"
		for _, change := range []dashboard.AccountChange{{Role: &viewer}, {Disabled: &disabled}} {
			if err := console.UpdateAccount(ctx, "ada", change); !errors.Is(err, dashboard.ErrLastAdmin) {
				t.Fatalf("removing the last admin = %v", err)
			}
		}
		if err := console.UpdateAccount(ctx, "nobody", dashboard.AccountChange{}); !errors.Is(err, dashboard.ErrAccountMissing) {
			t.Fatalf("updating a missing account = %v", err)
		}

		live, expired := [32]byte{1}, [32]byte{2}
		if err := console.CreateSession(ctx, live, "ada", time.Now().Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
		if err := console.CreateSession(ctx, expired, "ada", time.Now().Add(-time.Second)); err != nil {
			t.Fatal(err)
		}
		if account, err := console.SessionAccount(ctx, live); err != nil || account.Username != "ada" || account.Role != dashboard.RoleAdmin {
			t.Fatalf("live session = %+v, %v", account, err)
		}
		if _, err := console.SessionAccount(ctx, expired); !errors.Is(err, dashboard.ErrAccountMissing) {
			t.Fatalf("expired session = %v", err)
		}
		if _, err := other.SessionAccount(ctx, live); !errors.Is(err, dashboard.ErrAccountMissing) {
			t.Fatalf("session used in another tenant = %v", err)
		}
		if err := console.UpdateAccount(ctx, "ada", dashboard.AccountChange{PasswordHash: &hash}); err != nil {
			t.Fatal(err)
		}
		if _, err := console.SessionAccount(ctx, live); !errors.Is(err, dashboard.ErrAccountMissing) {
			t.Fatalf("session after a password change = %v", err)
		}
		if err := console.RecordAction(ctx, dashboard.Action{Username: "ada", Action: "sign in", Status: 200}); err != nil {
			t.Fatal(err)
		}
		if actions, err := console.Actions(ctx, 10); err != nil || len(actions) != 1 || actions[0].Status != 200 {
			t.Fatalf("actions = %+v, %v", actions, err)
		}
	})

	t.Run("calls", func(t *testing.T) {
		history := store.CallHistory("asterisk")
		report := func(callID, caller, level string, ended bool) dashboard.TelemetryEvent {
			t.Helper()
			ingest := dashboard.TelemetryIngest{Caller: caller, Called: "100"}
			ingest.Analytics.AlertLvl = level
			ingest.Analytics.Details = map[string]any{
				"call_id": callID, "trunk": "main\x00", "normalized": map[string]any{"source_ip": "203.0.113.7"},
				"analysis": map[string]any{"reputation_score": 40, "findings": []any{map[string]any{"code": "VERSTAT_FAILED"}}},
			}
			if ended {
				ingest.Analytics.Details["duration_seconds"] = 2.5
			}
			event, err := history.Record(ctx, ingest)
			if err != nil {
				t.Fatal(err)
			}
			return event
		}
		started := report("a", "1001", "allow", false)
		finished := report("a", "1001", "verify", true)
		if !finished.ReceivedAt.Equal(started.ReceivedAt) || finished.AlertLevel != "verify" {
			t.Fatalf("hangup report = %+v, want it to complete %+v", finished, started)
		}
		// A reused Call-ID, or another caller's, must not replace that verdict.
		report("a", "1001", "allow", true)
		report("b", "1002", "warning", false)
		report("b", "1003", "allow", true)
		calls, err := history.List(ctx, 10)
		if err != nil {
			t.Fatal(err)
		}
		got := ""
		for _, call := range calls {
			got += call.Caller + ":" + call.AlertLevel + " "
		}
		if want := "1003:allow 1002:warning 1001:allow 1001:verify "; got != want {
			t.Fatalf("calls = %q, want %q", got, want)
		}

		end := time.Now().Add(time.Minute)
		window := dashboard.Window{Start: end.Add(-time.Hour), End: end, Step: 5 * time.Minute}
		overview, err := history.Overview(ctx, window)
		if err != nil || overview.Totals != (dashboard.Counts{Allow: 2, Verify: 1, Warning: 1}) {
			t.Fatalf("overview = %+v, %v", overview.Totals, err)
		}
		page, err := history.Evaluations(ctx, dashboard.Filter{Window: window, Action: "verify", Search: "203.0.113", Page: 1, Limit: 20})
		if err != nil || page.Total != 1 || len(page.Items) != 1 {
			t.Fatalf("evaluations = %+v, %v", page, err)
		}
		if row := page.Items[0]; row.Caller != "1001" || row.Trunk != "main" || row.DurationMS != 2500 || *row.RiskScore != 40 || row.ReasonCodes[0] != "VERSTAT_FAILED" {
			t.Fatalf("evaluation = %+v", row)
		}
		if calls, err := store.CallHistory("other").List(ctx, 10); err != nil || len(calls) != 0 {
			t.Fatalf("another tenant sees %d calls, %v", len(calls), err)
		}
		if deleted, err := history.DeleteBefore(ctx, time.Now().Add(-time.Hour)); err != nil || deleted != 0 {
			t.Fatalf("cleanup of recent calls deleted %d, %v", deleted, err)
		}
		if deleted, err := history.DeleteBefore(ctx, end); err != nil || deleted != 4 {
			t.Fatalf("cleanup deleted %d, %v, want 4", deleted, err)
		}
	})
}
