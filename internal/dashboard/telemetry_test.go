package dashboard

import (
	"context"
	"testing"
)

func TestTelemetryStoreRecordRejectsMissingFields(t *testing.T) {
	store := NewTelemetryStore(10)
	if _, err := store.Record(context.Background(), TelemetryIngest{}); err != ErrTelemetryInvalid {
		t.Fatalf("Record of an empty ingest = %v, want ErrTelemetryInvalid", err)
	}
}

func TestTelemetryStoreListReturnsNewestFirstAndWraps(t *testing.T) {
	store := NewTelemetryStore(3)
	for _, caller := range []string{"1001", "1002", "1003", "1004"} {
		ingest := TelemetryIngest{Caller: caller, Called: "100"}
		ingest.Analytics.AlertLvl = "low"
		if _, err := store.Record(context.Background(), ingest); err != nil {
			t.Fatalf("Record(%s): %v", caller, err)
		}
	}
	got, err := store.List(context.Background(), 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 {
		t.Fatalf("List returned %d events, want 3 (bounded by maxSize)", len(got))
	}
	want := []string{"1004", "1003", "1002"}
	for i, event := range got {
		if event.Caller != want[i] {
			t.Fatalf("event %d caller = %q, want %q (newest first, oldest dropped)", i, event.Caller, want[i])
		}
	}
}

func TestTelemetryStoreListLimit(t *testing.T) {
	store := NewTelemetryStore(10)
	for _, caller := range []string{"1001", "1002", "1003"} {
		ingest := TelemetryIngest{Caller: caller, Called: "100"}
		ingest.Analytics.AlertLvl = "low"
		if _, err := store.Record(context.Background(), ingest); err != nil {
			t.Fatalf("Record(%s): %v", caller, err)
		}
	}
	if got, err := store.List(context.Background(), 2); err != nil || len(got) != 2 {
		t.Fatalf("List(2) returned %d events, want 2", len(got))
	}
}
