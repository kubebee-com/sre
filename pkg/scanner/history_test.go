package scanner

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestFileHistoryStorePersistsSanitizedResolvedFindings(t *testing.T) {
	directory := t.TempDir()
	store, err := NewFileHistoryStore(directory)
	if err != nil {
		t.Fatalf("NewFileHistoryStore() error = %v", err)
	}
	issue := &Issue{ID: "finding-1", Namespace: "prod", Kind: "Pod", Name: "worker", Category: CategoryCrashLoop, Summary: "token=history-secret"}
	if err := store.Record([]*Issue{issue}); err != nil {
		t.Fatalf("Record() error = %v", err)
	}
	entries, err := store.List()
	if err != nil || len(entries) != 1 {
		t.Fatalf("List() = %#v, %v", entries, err)
	}
	if strings.Contains(entries[0].Issue.Summary, "history-secret") {
		t.Fatal("history stored an unsanitized finding")
	}
	mode, err := os.Stat(filepath.Join(directory, "scan-history.json"))
	if err != nil {
		t.Fatalf("stat history file: %v", err)
	}
	if mode.Mode().Perm() != 0o600 {
		t.Fatalf("history file mode = %o, want 600", mode.Mode().Perm())
	}

	reopened, err := NewFileHistoryStore(directory)
	if err != nil {
		t.Fatalf("reopen history: %v", err)
	}
	if err := reopened.Record(nil); err != nil {
		t.Fatalf("Record(nil) error = %v", err)
	}
	entries, err = reopened.List()
	if err != nil || len(entries) != 1 || !entries[0].Resolved {
		t.Fatalf("resolved history = %#v, %v", entries, err)
	}
}

func TestMemoryHistoryStoreIncrementsOccurrences(t *testing.T) {
	store := NewMemoryHistoryStore()
	issue := &Issue{ID: "finding-1", Category: CategoryPodFailed}
	if err := store.Record([]*Issue{issue}); err != nil {
		t.Fatal(err)
	}
	if err := store.Record([]*Issue{issue}); err != nil {
		t.Fatal(err)
	}
	entries, err := store.List()
	if err != nil || len(entries) != 1 || entries[0].Occurrences != 2 {
		t.Fatalf("history entries = %#v, %v", entries, err)
	}
}

func TestHistoryStoreListLimitBoundsProjection(t *testing.T) {
	store := NewMemoryHistoryStore()
	for _, id := range []string{"finding-a", "finding-b", "finding-c"} {
		if err := store.Record([]*Issue{{ID: id, Category: CategoryPodFailed}}); err != nil {
			t.Fatal(err)
		}
	}
	entries, err := store.ListLimit(2)
	if err != nil || len(entries) != 2 {
		t.Fatalf("ListLimit() = %#v, %v; want two bounded entries", entries, err)
	}
}

func TestHistoryStoreReconcileConfiguredAnalyzers(t *testing.T) {
	issues := []*Issue{
		{ID: "sec-1", Namespace: "sre", Kind: "Pod", Name: "sec-pod", Category: CategorySecurityPrivilege, AnalyzerNames: []string{"SecurityAnalyzer"}},
		{ID: "pod-1", Namespace: "app", Kind: "Pod", Name: "web-0", Category: CategoryPodFailed, AnalyzerNames: []string{"PodAnalyzer", "SecurityAnalyzer"}},
		{ID: "legacy-1", Namespace: "app", Kind: "Pod", Name: "old-0", Category: CategoryPodFailed},
	}

	for name, newStore := range map[string]func(t *testing.T) (ConfiguredAnalyzerHistoryStore, func() (ConfiguredAnalyzerHistoryStore, error)){
		"memory": func(t *testing.T) (ConfiguredAnalyzerHistoryStore, func() (ConfiguredAnalyzerHistoryStore, error)) {
			s := NewMemoryHistoryStore()
			return s, func() (ConfiguredAnalyzerHistoryStore, error) { return s, nil }
		},
		"file": func(t *testing.T) (ConfiguredAnalyzerHistoryStore, func() (ConfiguredAnalyzerHistoryStore, error)) {
			dir := t.TempDir()
			s, err := NewFileHistoryStore(dir)
			if err != nil {
				t.Fatalf("NewFileHistoryStore() error = %v", err)
			}
			return s, func() (ConfiguredAnalyzerHistoryStore, error) { return NewFileHistoryStore(dir) }
		},
	} {
		t.Run(name, func(t *testing.T) {
			store, reopen := newStore(t)
			if err := store.Record(issues); err != nil {
				t.Fatalf("Record() error = %v", err)
			}

			// Empty or blank allowlist means all built-in analyzers are enabled -> resolve nothing.
			if count, err := store.ReconcileConfiguredAnalyzers(nil); err != nil || count != 0 {
				t.Fatalf("ReconcileConfiguredAnalyzers(nil) = (%d, %v), want (0, nil)", count, err)
			}
			if count, err := store.ReconcileConfiguredAnalyzers([]string{"   ", ""}); err != nil || count != 0 {
				t.Fatalf("ReconcileConfiguredAnalyzers(blank) = (%d, %v), want (0, nil)", count, err)
			}

			count, err := store.ReconcileConfiguredAnalyzers([]string{"  podanalyzer  ", "EventAnalyzer"})
			if err != nil || count != 1 {
				t.Fatalf("ReconcileConfiguredAnalyzers() = (%d, %v), want (1, nil)", count, err)
			}

			// Re-running is idempotent and returns 0.
			if count2, err := store.ReconcileConfiguredAnalyzers([]string{"PodAnalyzer", "EventAnalyzer"}); err != nil || count2 != 0 {
				t.Fatalf("second ReconcileConfiguredAnalyzers() = (%d, %v), want (0, nil)", count2, err)
			}

			// Reopen verifies disk persistence for FileHistoryStore.
			reopened, err := reopen()
			if err != nil {
				t.Fatalf("reopen() error = %v", err)
			}
			entries, err := reopened.List()
			if err != nil {
				t.Fatalf("List() error = %v", err)
			}
			byID := map[string]HistoryEntry{}
			for _, entry := range entries {
				byID[entry.Issue.ID] = entry
			}
			if !byID["sec-1"].Resolved || byID["sec-1"].ResolvedAt.IsZero() {
				t.Fatalf("sec-1 from disabled SecurityAnalyzer should be resolved with timestamp: %+v", byID["sec-1"])
			}
			if byID["pod-1"].Resolved {
				t.Fatal("pod-1 still covered by enabled PodAnalyzer must remain unresolved")
			}
			if byID["legacy-1"].Resolved {
				t.Fatal("legacy-1 without AnalyzerNames should remain untouched")
			}
		})
	}
}
