package scanner

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/kubebee-com/sre/pkg/scanplan"
)

type historySweeper interface{ PruneRetention(time.Time) (int, error) }

func TestHistoryRetentionCanceledWorkerDoesNotPrune(t *testing.T) {
	s, err := NewFileHistoryStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	s.entries["old"] = HistoryEntry{Resolved: true, ResolvedAt: time.Now().Add(-73 * time.Hour)}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := s.RunRetention(ctx, time.Hour); !errors.Is(err, context.Canceled) {
		t.Fatalf("unexpected cancellation: %v", err)
	}
	if len(s.entries) != 1 {
		t.Fatal("canceled worker still changed history")
	}
}

func TestHistoryRetentionCountBudgetKeepsActiveFinding(t *testing.T) {
	s := NewMemoryHistoryStore()
	now := time.Now().UTC()
	s.entries["active"] = HistoryEntry{Resolved: false, LastSeen: now.Add(-30 * 24 * time.Hour)}
	for i := 0; i < maxInactiveHistoryEntries+1; i++ {
		s.entries[fmt.Sprintf("resolved-%05d", i)] = HistoryEntry{Resolved: true, ResolvedAt: now.Add(-time.Hour)}
	}
	removed, err := s.PruneRetention(now)
	if err != nil || removed != 1 || len(s.entries) != maxInactiveHistoryEntries+1 {
		t.Fatalf("budget result removed=%d err=%v", removed, err)
	}
	if _, ok := s.entries["active"]; !ok {
		t.Fatal("active finding was discarded")
	}
}

func TestHistoryRetentionRecordsFirstResolutionAndClearsOnReappearance(t *testing.T) {
	s := NewMemoryHistoryStore()
	issue := &Issue{ID: "one", Category: CategoryPodFailed}
	if err := s.Record([]*Issue{issue}); err != nil {
		t.Fatal(err)
	}
	if err := s.Record(nil); err != nil {
		t.Fatal(err)
	}
	entries, _ := s.List()
	raw, _ := json.Marshal(entries[0])
	var row map[string]interface{}
	if err := json.Unmarshal(raw, &row); err != nil {
		t.Fatal(err)
	}
	first, ok := row["resolved_at"].(string)
	if !ok || first == "" || first == "0001-01-01T00:00:00Z" {
		t.Fatal("first resolution timestamp is missing")
	}
	if err := s.Record(nil); err != nil {
		t.Fatal(err)
	}
	entries, _ = s.List()
	raw, _ = json.Marshal(entries[0])
	_ = json.Unmarshal(raw, &row)
	if row["resolved_at"] != first {
		t.Fatal("repeated absence reset the TTL")
	}
	if err := s.Record([]*Issue{issue}); err != nil {
		t.Fatal(err)
	}
	entries, _ = s.List()
	raw, _ = json.Marshal(entries[0])
	row = nil
	_ = json.Unmarshal(raw, &row)
	if entries[0].Resolved || (row["resolved_at"] != nil && row["resolved_at"] != "0001-01-01T00:00:00Z") {
		t.Fatal("reappearance retained a resolution timestamp")
	}
}

func TestHistoryRetentionPersistsExpiryWithoutDeletingActiveOrLegacyRows(t *testing.T) {
	dir := t.TempDir()
	now := time.Now().UTC()
	row := func(resolved bool, at interface{}) map[string]interface{} {
		return map[string]interface{}{"schema_version": historySchemaVersion, "resolved": resolved, "resolved_at": at, "last_seen": now.Add(-30 * 24 * time.Hour)}
	}
	state := map[string]interface{}{"schema_version": historySchemaVersion, "entries": map[string]interface{}{
		"old": row(true, now.Add(-73*time.Hour)), "recent": row(true, now.Add(-2*time.Hour)),
		"active": row(false, time.Time{}), "legacy": row(true, time.Time{}), "future": row(true, now.Add(time.Hour)),
	}}
	raw, _ := json.Marshal(state)
	if err := os.WriteFile(filepath.Join(dir, "scan-history.json"), raw, 0600); err != nil {
		t.Fatal(err)
	}
	s, err := NewFileHistoryStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	sweeper, ok := interface{}(s).(historySweeper)
	if !ok {
		t.Fatal("atomic history retention sweep missing")
	}
	if _, err := sweeper.PruneRetention(now); err != nil {
		t.Fatal(err)
	}
	raw, err = os.ReadFile(filepath.Join(dir, "scan-history.json"))
	if err != nil {
		t.Fatal(err)
	}
	var stored historyState
	if err := json.Unmarshal(raw, &stored); err != nil {
		t.Fatal(err)
	}
	if _, exists := stored.Entries["old"]; exists {
		t.Fatal("expired finding still persisted")
	}
	for _, key := range []string{"recent", "active", "legacy", "future"} {
		if _, exists := stored.Entries[key]; !exists {
			t.Fatalf("deleted protected row %s", key)
		}
	}
}

func TestHistoryRetentionFailureLeavesMemoryAndDiskUnchanged(t *testing.T) {
	dir := t.TempDir()
	s, err := NewFileHistoryStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	sweeper, ok := interface{}(s).(historySweeper)
	if !ok {
		t.Fatal("retention sweep missing")
	}
	raw := []byte(`{"schema_version":"scan-history/v1","resolved":true,"resolved_at":"2020-01-01T00:00:00Z"}`)
	var entry HistoryEntry
	_ = json.Unmarshal(raw, &entry)
	s.entries["old"] = entry
	s.path = filepath.Join(dir, "missing-parent", "state.json")
	if _, err := sweeper.PruneRetention(time.Now()); err == nil {
		t.Fatal("persistence failure was hidden")
	}
	if _, ok := s.entries["old"]; !ok {
		t.Fatal("memory changed although persistence failed")
	}
}

func TestFileHistoryStoreCleansOrphanedTempFilesOnStartup(t *testing.T) {
	dir := t.TempDir()
	orphan1 := filepath.Join(dir, ".scan-history-111.tmp")
	orphan2 := filepath.Join(dir, ".scan-history-222.tmp")
	unrelated := filepath.Join(dir, "keep.txt")
	subDir := filepath.Join(dir, ".scan-history-dir.tmp")
	linkPath := filepath.Join(dir, ".scan-history-link.tmp")

	if err := os.WriteFile(orphan1, []byte("partial"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(orphan2, []byte("partial"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(unrelated, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(subDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(unrelated, linkPath); err != nil {
		t.Fatal(err)
	}

	s, err := NewFileHistoryStore(dir)
	if err != nil {
		t.Fatalf("NewFileHistoryStore() error = %v", err)
	}
	defer s.Close()

	for _, removed := range []string{orphan1, orphan2} {
		if _, err := os.Stat(removed); !os.IsNotExist(err) {
			t.Fatalf("expected orphaned temp file %s to be removed, stat err=%v", removed, err)
		}
	}
	for _, kept := range []string{unrelated, subDir, linkPath} {
		if _, err := os.Lstat(kept); err != nil {
			t.Fatalf("expected non-orphan path %s to be preserved, lstat err=%v", kept, err)
		}
	}
}

func TestHistoryRetentionPrunesStaleAndBloatedCoverageWhileKeepingNewestSuccessful(t *testing.T) {
	dir := t.TempDir()
	now := time.Now().UTC()

	// Seed disk with 100 legacy unique-error coverage keys plus 1 newer clean run.
	legacyCoverage := make(map[string]HistoryCoverage, 102)
	scope := scanplan.Default().EffectiveScope()
	for i := 0; i < 100; i++ {
		at := now.Add(-time.Duration(i+100) * time.Hour)
		key := fmt.Sprintf("legacy-err-%03d", i)
		legacyCoverage[key] = HistoryCoverage{
			Scope:      scope,
			StartedAt:  at,
			FinishedAt: at.Add(time.Second),
			Analyzers: []AnalyzerRun{{
				Info:  AnalyzerInfo{Name: "PodAnalyzer", Resource: "Pod"},
				Error: fmt.Sprintf("transient error %d", i),
			}},
		}
	}
	cleanAt := now.Add(-10 * time.Minute)
	legacyCoverage["clean-default"] = HistoryCoverage{
		Scope:      scope,
		StartedAt:  cleanAt,
		FinishedAt: cleanAt.Add(time.Second),
		Analyzers:  []AnalyzerRun{{Info: AnalyzerInfo{Name: "PodAnalyzer", Resource: "Pod"}}},
	}
	raw, err := json.Marshal(historyState{
		SchemaVersion: historySchemaVersion,
		Entries:       map[string]HistoryEntry{},
		Coverage:      legacyCoverage,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "scan-history.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}

	s, err := NewFileHistoryStore(dir)
	if err != nil {
		t.Fatalf("NewFileHistoryStore() error = %v", err)
	}
	defer s.Close()

	if got := len(s.Coverage()); got != 1 {
		t.Fatalf("expected startup retention to collapse 100 superseded error coverage entries to 1, got %d", got)
	}

	// Recording repeated failed scans with distinct transient error messages must
	// not grow coverage unboundedly and must not erase the newest successful run.
	for i := 0; i < 10; i++ {
		at := cleanAt.Add(time.Duration(i+1) * time.Minute)
		failed := &ScanReport{
			Scope:      scope,
			StartedAt:  at,
			FinishedAt: at.Add(time.Second),
			Analyzers: []AnalyzerRun{{
				Info:  AnalyzerInfo{Name: "PodAnalyzer", Resource: "Pod"},
				Error: fmt.Sprintf("unique error #%d", i),
			}},
		}
		if err := s.RecordReport(failed); err != nil {
			t.Fatalf("RecordReport(failed %d) error = %v", i, err)
		}
	}
	if got := len(s.Coverage()); got != 2 {
		t.Fatalf("expected 1 successful + 1 latest failed coverage entry, got %d", got)
	}

	// Older out-of-order report predating cleanAt must still be rejected.
	staleReport := &ScanReport{
		Scope:      scope,
		StartedAt:  cleanAt.Add(-time.Hour),
		FinishedAt: cleanAt.Add(-time.Hour + time.Second),
		Issues:     []*Issue{coverageIssue("a", "one")},
		Analyzers:  []AnalyzerRun{{Info: AnalyzerInfo{Name: "PodAnalyzer", Resource: "Pod"}}},
	}
	if err := s.RecordReport(staleReport); err != nil {
		t.Fatalf("RecordReport(stale) error = %v", err)
	}
	if len(activeHistory(t, s)) != 0 {
		t.Fatal("pruning coverage allowed stale older report to resurrect finding")
	}
}

func TestFileHistoryStoreList10kResolvedEntriesFastPath(t *testing.T) {
	dir := t.TempDir()
	store, err := NewFileHistoryStore(dir)
	if err != nil {
		t.Fatalf("NewFileHistoryStore() error = %v", err)
	}
	defer store.Close()

	now := time.Now().UTC()
	entries := make(map[string]HistoryEntry, 10000)
	for i := 0; i < 10000; i++ {
		key := fmt.Sprintf("fp-%05d", i)
		entries[key] = HistoryEntry{
			SchemaVersion: historySchemaVersion,
			Fingerprint:   key,
			FirstSeen:     now.Add(-2 * time.Hour),
			LastSeen:      now.Add(-time.Hour),
			Resolved:      true,
			ResolvedAt:    now.Add(-30 * time.Minute),
			Occurrences:   3,
			Issue: &SanitizedIssue{
				ID:        fmt.Sprintf("issue-%05d", i),
				Namespace: "default",
				Kind:      "Pod",
				Name:      fmt.Sprintf("worker-%05d", i),
				Severity:  SeverityMedium,
				Category:  CategoryCrashLoop,
				Group:     GroupFailures,
				Summary:   "Container 'app' is in CrashLoopBackOff",
				Details:   "Container exited with code 1; retrying after backoff",
			},
		}
	}
	store.mu.Lock()
	store.entries = entries
	store.mu.Unlock()

	start := time.Now()
	got, err := store.ListLimit(100)
	listElapsed := time.Since(start)
	if err != nil {
		t.Fatalf("ListLimit(100) error = %v", err)
	}
	if len(got) != 100 {
		t.Fatalf("ListLimit(100) len = %d, want 100", len(got))
	}
	if listElapsed > 500*time.Millisecond {
		t.Fatalf("ListLimit(100) over 10k resolved entries took %s, want < 500ms", listElapsed)
	}

	fullStart := time.Now()
	all, err := store.List()
	fullElapsed := time.Since(fullStart)
	if err != nil {
		t.Fatalf("List() error = %v", err)
	}
	if len(all) != 10000 {
		t.Fatalf("List() len = %d, want 10000", len(all))
	}
	if fullElapsed > 500*time.Millisecond {
		t.Fatalf("List() over 10k resolved entries took %s, want < 500ms", fullElapsed)
	}

	pruneStart := time.Now()
	removed, err := store.PruneRetention(now)
	pruneElapsed := time.Since(pruneStart)
	if err != nil {
		t.Fatalf("PruneRetention() error = %v", err)
	}
	if removed != 0 {
		t.Fatalf("PruneRetention() removed = %d, want 0 within 10k/128MiB budget", removed)
	}
	if pruneElapsed > 500*time.Millisecond {
		t.Fatalf("PruneRetention() over 10k resolved entries took %s, want < 500ms", pruneElapsed)
	}
}

func TestControllerKeyAndIssueSignatureDeduplicateAcrossEphemeralPodsAndRollouts(t *testing.T) {
	podRS1A := &Issue{
		ID:        "pod-1",
		Namespace: "prod",
		Kind:      "Pod",
		Name:      "payments-7d9c8f7b5f-abc12",
		Category:  CategoryCrashLoop,
		Summary:   "Container 'api' in pod payments-7d9c8f7b5f-abc12 is in CrashLoopBackOff",
		Parent:    &ResourceRef{Namespace: "prod", Kind: "ReplicaSet", Name: "payments-7d9c8f7b5f"},
	}
	podRS2B := &Issue{
		ID:        "pod-2",
		Namespace: "prod",
		Kind:      "Pod",
		Name:      "payments-6b5d4c3b2a-xyz89",
		Category:  CategoryCrashLoop,
		Summary:   "Container 'api' in pod payments-6b5d4c3b2a-xyz89 is in CrashLoopBackOff",
		Parent:    &ResourceRef{Namespace: "prod", Kind: "ReplicaSet", Name: "payments-6b5d4c3b2a"},
	}
	folded := FoldIssues([]*Issue{podRS1A, podRS2B})
	if len(folded) != 1 {
		t.Fatalf("FoldIssues() across ReplicaSet rollout len = %d, want 1", len(folded))
	}
	if got := ControllerKey(podRS1A); got != "prod/Deployment/payments" {
		t.Fatalf("ControllerKey(podRS1A) = %q, want prod/Deployment/payments", got)
	}
	if ControllerKey(podRS2B) != ControllerKey(podRS1A) || ControllerKey(folded[0]) != ControllerKey(podRS1A) {
		t.Fatalf("controller keys differed: %q vs %q vs folded %q", ControllerKey(podRS1A), ControllerKey(podRS2B), ControllerKey(folded[0]))
	}
	if IssueSignature(podRS1A) != IssueSignature(podRS2B) || IssueSignature(podRS1A) != IssueSignature(folded[0]) {
		t.Fatalf("issue signatures differed across rollout/folding: %q vs %q vs %q", IssueSignature(podRS1A), IssueSignature(podRS2B), IssueSignature(folded[0]))
	}
}

func TestControllerRefCronJobAndWarningEventNormalization(t *testing.T) {
	jobPod1 := &Issue{
		ID:        "job-pod-1",
		Namespace: "ops",
		Kind:      "Pod",
		Name:      "nightly-backup-29384711-abc12",
		Category:  CategoryWarningEvent,
		Summary:   "Warning event BackOff for Pod nightly-backup-29384711-abc12",
	}
	jobPod2 := &Issue{
		ID:        "job-pod-2",
		Namespace: "ops",
		Kind:      "Pod",
		Name:      "nightly-backup-29384712-xyz89",
		Category:  CategoryWarningEvent,
		Summary:   "Warning event BackOff for Pod nightly-backup-29384712-xyz89",
	}
	if got := ControllerKey(jobPod1); got != "ops/CronJob/nightly-backup" {
		t.Fatalf("ControllerKey(jobPod1) = %q, want ops/CronJob/nightly-backup", got)
	}
	if ControllerKey(jobPod2) != ControllerKey(jobPod1) {
		t.Fatalf("CronJob pod controller keys differed: %q vs %q", ControllerKey(jobPod1), ControllerKey(jobPod2))
	}
	if IssueSignature(jobPod1) != IssueSignature(jobPod2) {
		t.Fatalf("CronJob pod warning signatures differed: %q vs %q", IssueSignature(jobPod1), IssueSignature(jobPod2))
	}
}

func TestIsIgnorableContainerLogErrorCoversWaitingAndMissingPrevious(t *testing.T) {
	if !isIgnorableContainerLogError(fmt.Errorf("container \"app\" in pod \"web\" is waiting to start: ContainerCreating")) {
		t.Fatal("expected ContainerCreating waiting error to be ignorable")
	}
	if !isIgnorableContainerLogError(fmt.Errorf("previous terminated container \"app\" in pod \"web\" not found")) {
		t.Fatal("expected missing previous container error to be ignorable")
	}
	if isIgnorableContainerLogError(fmt.Errorf("apiserver internal error 500")) {
		t.Fatal("did not expect 500 error to be ignorable")
	}
}
