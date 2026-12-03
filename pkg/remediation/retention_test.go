package remediation

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestRetentionCanceledWorkerDoesNotPrune(t *testing.T) {
	s := &FileProposalStore{dir: t.TempDir(), state: newProposalState()}
	s.path = s.dir + "/proposals.json"
	s.state.Proposals = []*Proposal{{ID: "old", Status: StatusCompleted, UpdatedAt: time.Now().Add(-8 * 24 * time.Hour)}}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := s.RunRetention(ctx, time.Hour); !errors.Is(err, context.Canceled) {
		t.Fatalf("unexpected cancellation: %v", err)
	}
	if len(s.state.Proposals) != 1 {
		t.Fatal("canceled worker still mutated the store")
	}
}

func TestRetentionPersistenceFailureDoesNotDiscardInMemoryState(t *testing.T) {
	s := &FileProposalStore{dir: t.TempDir(), state: newProposalState()}
	s.path = s.dir + "/missing/proposals.json"
	s.state.Proposals = []*Proposal{{ID: "old", Status: StatusCompleted, UpdatedAt: time.Now().Add(-8 * 24 * time.Hour)}}
	if _, err := s.PruneRetention(time.Now()); err == nil {
		t.Fatal("persistence error was hidden")
	}
	if len(s.state.Proposals) != 1 {
		t.Fatal("failed persistence discarded in-memory state")
	}
}

func TestRetentionCountBudgetNeverCountsActiveRows(t *testing.T) {
	state := newProposalState()
	now := time.Now().UTC()
	state.Proposals = append(state.Proposals, &Proposal{ID: "active", Status: StatusExecuting, UpdatedAt: now.Add(-30 * 24 * time.Hour)})
	for i := 0; i < maxInactiveProposals+1; i++ {
		state.Proposals = append(state.Proposals, &Proposal{ID: fmt.Sprintf("done-%05d", i), Status: StatusCompleted, UpdatedAt: now.Add(-time.Hour)})
	}
	result, removed, err := retentionState(state, now)
	if err != nil || removed != 1 || len(result.Proposals) != maxInactiveProposals+1 {
		t.Fatalf("budget result removed=%d err=%v", removed, err)
	}
	if result.Proposals[0].ID != "active" || len(state.Proposals) != maxInactiveProposals+2 {
		t.Fatal("active row or input state was altered")
	}
}

func TestRetentionNeverTruncatesActiveProposals(t *testing.T) {
	s := &FileProposalStore{dir: t.TempDir(), state: newProposalState()}
	s.path = s.dir + "/proposals.json"
	for i := 0; i < 650; i++ {
		s.state.Proposals = append(s.state.Proposals, &Proposal{ID: fmt.Sprintf("pending-%d", i), Status: StatusPending, UpdatedAt: time.Now().Add(-30 * 24 * time.Hour)})
	}
	s.pruneOldProposalsLocked()
	if len(s.state.Proposals) != 650 {
		t.Fatalf("lost active approvals: retained %d of 650", len(s.state.Proposals))
	}
}

func TestRetentionExpiresSmallStoresAndKeepsSevenDayWindow(t *testing.T) {
	s := &FileProposalStore{dir: t.TempDir(), state: newProposalState()}
	s.path = s.dir + "/proposals.json"
	now := time.Now().UTC()
	s.state.Proposals = []*Proposal{
		{ID: "expired", Status: StatusCompleted, UpdatedAt: now.Add(-8 * 24 * time.Hour)},
		{ID: "recent", Status: StatusCompleted, UpdatedAt: now.Add(-2 * 24 * time.Hour)},
		{ID: "pending", Status: StatusPending, UpdatedAt: now.Add(-30 * 24 * time.Hour)},
		{ID: "unknown", Status: ProposalStatus("FUTURE_ACTIVE"), UpdatedAt: now.Add(-30 * 24 * time.Hour)},
	}
	s.pruneOldProposalsLocked()
	have := map[string]bool{}
	for _, p := range s.state.Proposals {
		have[p.ID] = true
	}
	if have["expired"] || !have["recent"] || !have["pending"] || !have["unknown"] {
		t.Fatalf("unsafe TTL selection: %v", have)
	}
}

func TestRetentionDoesNotDeleteIndependentAuditRecords(t *testing.T) {
	s := &FileProposalStore{dir: t.TempDir(), state: newProposalState()}
	s.path = s.dir + "/proposals.json"
	for i := 0; i < 201; i++ {
		id := fmt.Sprintf("done-%d", i)
		s.state.Proposals = append(s.state.Proposals, &Proposal{ID: id, Status: StatusCompleted, UpdatedAt: time.Now().Add(-8 * 24 * time.Hour)})
		s.state.Audit = append(s.state.Audit, AuditEvent{ID: id, ProposalID: id, Actor: "operator", At: time.Now().Add(-8 * 24 * time.Hour)})
	}
	s.pruneOldProposalsLocked()
	if len(s.state.Audit) != 201 {
		t.Fatal("operational history TTL must not silently shorten security audit retention")
	}
}

func TestRetentionTransitionsAndPrunesStaleExpiredPendingProposals(t *testing.T) {
	now := time.Now().UTC()
	recentExp := now.Add(-2 * time.Hour)
	staleExp := now.Add(-25 * time.Hour)
	ancientExp := now.Add(-9 * 24 * time.Hour)
	state := newProposalState()
	state.Proposals = []*Proposal{
		{ID: "pending-no-expiry", Status: StatusPending, UpdatedAt: now.Add(-30 * 24 * time.Hour)},
		{ID: "pending-recent-expiry", Status: StatusPending, UpdatedAt: now.Add(-3 * time.Hour), ExpiresAt: &recentExp},
		{ID: "pending-stale-expiry", Status: StatusPending, UpdatedAt: now.Add(-26 * time.Hour), ExpiresAt: &staleExp},
		{ID: "pending-ancient-expiry", Status: StatusPending, UpdatedAt: now.Add(-10 * 24 * time.Hour), ExpiresAt: &ancientExp},
		{ID: "expired-refreshed-on-restart", Status: StatusExpired, UpdatedAt: now.Add(-time.Hour), ExpiresAt: &ancientExp},
	}

	result, changed, err := retentionState(state, now)
	if err != nil {
		t.Fatalf("retentionState() error = %v", err)
	}
	if changed != 3 {
		t.Fatalf("changed = %d, want 3 (1 transitioned + 2 dropped without double-counting)", changed)
	}
	// Input state must remain unmutated.
	if state.Proposals[2].Status != StatusPending {
		t.Fatalf("input proposal was mutated: got %s", state.Proposals[2].Status)
	}

	byID := map[string]*Proposal{}
	for _, p := range result.Proposals {
		byID[p.ID] = p
	}
	if byID["pending-no-expiry"] == nil || byID["pending-no-expiry"].Status != StatusPending {
		t.Fatalf("pending-no-expiry should stay pending: %#v", byID["pending-no-expiry"])
	}
	if byID["pending-recent-expiry"] == nil || byID["pending-recent-expiry"].Status != StatusPending {
		t.Fatalf("pending-recent-expiry (<24h grace) should stay pending: %#v", byID["pending-recent-expiry"])
	}
	if byID["pending-stale-expiry"] == nil || byID["pending-stale-expiry"].Status != StatusExpired {
		t.Fatalf("pending-stale-expiry (>24h past ExpiresAt) should transition to EXPIRED: %#v", byID["pending-stale-expiry"])
	}
	if byID["pending-ancient-expiry"] != nil {
		t.Fatalf("pending-ancient-expiry (>7d past ExpiresAt) should be pruned")
	}
	if byID["expired-refreshed-on-restart"] != nil {
		t.Fatalf("expired-refreshed-on-restart (>7d past ExpiresAt despite recent UpdatedAt) should be pruned")
	}
	if len(result.Audit) != 2 {
		t.Fatalf("expected 2 expire audit events for transitioned proposals, got %d", len(result.Audit))
	}
}

func TestRetentionBoundsAuditByAgeAndMaxEntries(t *testing.T) {
	now := time.Now().UTC()
	state := newProposalState()
	state.Audit = append(state.Audit, AuditEvent{ID: "ancient", ProposalID: "p0", At: now.Add(-31 * 24 * time.Hour)})
	for i := 0; i < maxAuditEntries+5; i++ {
		state.Audit = append(state.Audit, AuditEvent{ID: fmt.Sprintf("ev-%05d", i), ProposalID: "p1", At: now.Add(-time.Hour)})
	}
	result, removed, err := retentionState(state, now)
	if err != nil {
		t.Fatalf("retentionState() error = %v", err)
	}
	if len(result.Audit) != maxAuditEntries {
		t.Fatalf("len(result.Audit) = %d, want %d", len(result.Audit), maxAuditEntries)
	}
	if removed != 6 {
		t.Fatalf("removed = %d, want 6", removed)
	}
	if result.Audit[0].ID != "ev-00005" {
		t.Fatalf("expected oldest retained audit to be ev-00005, got %s", result.Audit[0].ID)
	}
}

func TestFileProposalStoreCleansOrphanedTempFilesOnStartup(t *testing.T) {
	dir := t.TempDir()
	orphan1 := filepath.Join(dir, ".proposals-111.tmp")
	orphan2 := filepath.Join(dir, ".proposals-222.tmp")
	unrelated := filepath.Join(dir, "keep.txt")
	subDir := filepath.Join(dir, ".proposals-dir.tmp")
	linkPath := filepath.Join(dir, ".proposals-link.tmp")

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

	s, err := NewFileProposalStore(dir)
	if err != nil {
		t.Fatalf("NewFileProposalStore() error = %v", err)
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
