package jsonfile

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// Repeated replacements of the same file all land, each one complete, and no
// temp files are left behind.
func TestWriteReplacesAtomically(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "nested")
	path := filepath.Join(dir, "state.json")
	for value := range 50 {
		if err := Write(path, map[string]int{"value": value}); err != nil {
			t.Fatal(err)
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var read map[string]int
		if err := json.Unmarshal(raw, &read); err != nil || read["value"] != value {
			t.Fatalf("after write %d: %s, %v", value, raw, err)
		}
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 1 {
		t.Fatalf("directory holds %d files, want only state.json", len(entries))
	}
	if err := Write(path, func() {}); err == nil {
		t.Fatal("a value JSON cannot encode must be refused")
	}
}
