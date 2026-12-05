package scanner

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/kubebee-com/sre/pkg/scanplan"
)

const resolvedHistoryTTL = 72 * time.Hour
const maxInactiveHistoryEntries = 10000
const maxInactiveHistoryBytes = 128 << 20
const maxCoverageEntries = 64

func markHistoryResolved(entry HistoryEntry, now time.Time) HistoryEntry {
	if !entry.Resolved || entry.ResolvedAt.IsZero() {
		entry.ResolvedAt = now
	}
	entry.Resolved = true
	return entry
}

// pruneHistory modifies a caller-owned copy. Active findings and coverage
// watermarks remain untouched so an old scan cannot resurrect a removed finding.
// Legacy resolved rows receive a full grace period rather than immediate expiry.
func pruneHistory(entries map[string]HistoryEntry, now time.Time) (int, bool, error) {
	type candidate struct {
		key     string
		at      time.Time
		estSize int
	}
	candidates := make([]candidate, 0)
	removed, estBytes, changed := 0, 0, false
	for key, entry := range entries {
		if !entry.Resolved {
			continue
		}
		if entry.ResolvedAt.IsZero() {
			entry.ResolvedAt = now
			entries[key] = entry
			changed = true
		}
		if entry.ResolvedAt.After(now) {
			continue
		}
		if now.Sub(entry.ResolvedAt) >= resolvedHistoryTTL {
			delete(entries, key)
			removed++
			changed = true
			continue
		}
		estSize := estimateHistoryEntryMaxBytes(key, entry)
		candidates = append(candidates, candidate{key: key, at: entry.ResolvedAt, estSize: estSize})
		estBytes += estSize
	}
	if len(candidates) <= maxInactiveHistoryEntries && estBytes <= maxInactiveHistoryBytes {
		return removed, changed, nil
	}
	sort.Slice(candidates, func(i, j int) bool {
		if candidates[i].at.Equal(candidates[j].at) {
			return candidates[i].key < candidates[j].key
		}
		return candidates[i].at.Before(candidates[j].at)
	})
	remaining := len(candidates)
	keepStart := 0
	for keepStart < len(candidates) && remaining > maxInactiveHistoryEntries {
		c := candidates[keepStart]
		delete(entries, c.key)
		removed++
		remaining--
		estBytes -= c.estSize
		changed = true
		keepStart++
	}
	if estBytes <= maxInactiveHistoryBytes {
		return removed, changed, nil
	}
	exactBytes := 0
	exactSizes := make([]int, len(candidates))
	for i := keepStart; i < len(candidates); i++ {
		c := candidates[i]
		size, err := measureHistoryEntryBytes(c.key, entries[c.key])
		if err != nil {
			return 0, false, err
		}
		exactSizes[i] = size
		exactBytes += size
	}
	for i := keepStart; i < len(candidates); i++ {
		if exactBytes <= maxInactiveHistoryBytes {
			break
		}
		delete(entries, candidates[i].key)
		removed++
		exactBytes -= exactSizes[i]
		changed = true
	}
	return removed, changed, nil
}

func estimateHistoryEntryMaxBytes(key string, entry HistoryEntry) int {
	// Conservative upper bound of indented JSON size without running redactor regexes.
	// Worst-case JSON string escaping is bounded safely by 2x raw string byte lengths plus wrapper.
	strBytes := len(key) + len(entry.Fingerprint) + len(entry.SchemaVersion)
	if entry.Issue != nil {
		issue := entry.Issue
		strBytes += len(issue.ID) + len(issue.Namespace) + len(issue.Kind) + len(issue.Name) +
			len(issue.TargetUID) + len(issue.TargetResourceVersion) + len(issue.Severity) +
			len(issue.Category) + len(issue.Group) + len(issue.Summary) + len(issue.Details) +
			len(issue.LogsSnippet) + len(issue.SpecSnippet) + len(issue.DocsURL) + len(issue.FoldKey)
		if issue.Parent != nil {
			strBytes += len(issue.Parent.Namespace) + len(issue.Parent.Kind) + len(issue.Parent.Name) + len(issue.Parent.UID)
		}
		for _, analyzer := range issue.AnalyzerNames {
			strBytes += len(analyzer) + 12
		}
		for _, ev := range issue.Events {
			strBytes += len(ev) + 16
		}
		for _, res := range issue.AffectedResources {
			strBytes += len(res) + 16
		}
		for _, f := range issue.Report.Fields {
			strBytes += len(f) + 12
		}
	}
	return 1536 + strBytes*2
}

func measureHistoryEntryBytes(key string, entry HistoryEntry) (int, error) {
	data, err := json.MarshalIndent(entry, "    ", "  ")
	if err != nil {
		return 0, fmt.Errorf("measure inactive history: %w", err)
	}
	encodedKey, _ := json.Marshal(key)
	return len(data) + len(encodedKey) + 12, nil
}

func coverageHasError(c HistoryCoverage) bool {
	if c.Error != "" {
		return true
	}
	for _, run := range c.Analyzers {
		if run.Error != "" {
			return true
		}
	}
	return false
}

// pruneCoverage removes superseded or stale failed coverage records while always
// preserving the newest successful observation for every (scope, analyzer) pair
// and the newest observation per scope, so out-of-order older scans can never
// resurrect resolved findings and recent failures remain visible for freshness.
func pruneCoverage(coverage map[string]HistoryCoverage, now time.Time) (int, bool) {
	if len(coverage) == 0 {
		return 0, false
	}
	type scopeAnalyzer struct {
		scope    string
		analyzer string
	}
	type bestObservation struct {
		key       string
		startedAt time.Time
	}
	scopeKeys := make(map[string]string, len(coverage))
	newestCleanByScope := make(map[string]time.Time)
	newestAnyByScope := make(map[string]bestObservation)
	bestByAnalyzer := make(map[scopeAnalyzer]bestObservation)

	for key, c := range coverage {
		scopeBytes, _ := json.Marshal(c.Scope)
		sk := string(scopeBytes)
		scopeKeys[key] = sk
		if prev, ok := newestAnyByScope[sk]; !ok || c.StartedAt.After(prev.startedAt) || (c.StartedAt.Equal(prev.startedAt) && key > prev.key) {
			newestAnyByScope[sk] = bestObservation{key: key, startedAt: c.StartedAt}
		}
		if c.Error == "" && c.Scope.SchemaVersion == scanplan.SchemaVersion && c.Scope.LabelSelector == "" {
			if !coverageHasError(c) {
				if prev, ok := newestCleanByScope[sk]; !ok || c.StartedAt.After(prev) {
					newestCleanByScope[sk] = c.StartedAt
				}
			}
			for _, run := range c.Analyzers {
				if run.Error != "" {
					continue
				}
				sa := scopeAnalyzer{scope: sk, analyzer: strings.ToLower(run.Info.Name)}
				prev, ok := bestByAnalyzer[sa]
				if !ok || c.StartedAt.After(prev.startedAt) || (c.StartedAt.Equal(prev.startedAt) && key > prev.key) {
					bestByAnalyzer[sa] = bestObservation{key: key, startedAt: c.StartedAt}
				}
			}
		}
	}

	protected := make(map[string]bool, len(bestByAnalyzer)+len(newestAnyByScope))
	for _, best := range bestByAnalyzer {
		protected[best.key] = true
	}
	for _, best := range newestAnyByScope {
		protected[best.key] = true
	}

	removed := 0
	for key, c := range coverage {
		if protected[key] {
			continue
		}
		sk := scopeKeys[key]
		cleanAt, hasClean := newestCleanByScope[sk]
		supersededByClean := hasClean && !c.StartedAt.After(cleanAt)
		staleError := coverageHasError(c) && !c.StartedAt.IsZero() && !c.StartedAt.After(now) && now.Sub(c.StartedAt) >= resolvedHistoryTTL
		if supersededByClean || staleError {
			delete(coverage, key)
			removed++
		}
	}

	if len(coverage) > maxCoverageEntries {
		type removable struct {
			key       string
			startedAt time.Time
		}
		extras := make([]removable, 0, len(coverage))
		for key, c := range coverage {
			if protected[key] {
				continue
			}
			extras = append(extras, removable{key: key, startedAt: c.StartedAt})
		}
		sort.Slice(extras, func(i, j int) bool {
			if extras[i].startedAt.Equal(extras[j].startedAt) {
				return extras[i].key < extras[j].key
			}
			return extras[i].startedAt.Before(extras[j].startedAt)
		})
		for _, item := range extras {
			if len(coverage) <= maxCoverageEntries {
				break
			}
			delete(coverage, item.key)
			removed++
		}
	}
	return removed, removed > 0
}

func (s *FileHistoryStore) pruneRetentionLocked(now time.Time) (int, error) {
	entries := copyHistoryMap(s.entries)
	coverage := copyCoverage(s.coverage)
	removed, changed, err := pruneHistory(entries, now)
	if err != nil {
		return 0, err
	}
	covRemoved, covChanged := pruneCoverage(coverage, now)
	if !changed && !covChanged {
		return removed + covRemoved, nil
	}
	if err := s.writeLocked(entries, coverage); err != nil {
		return 0, err
	}
	s.entries, s.coverage = entries, coverage
	return removed + covRemoved, nil
}

// PruneRetention persists expiry without depending on a subsequent scan/write.
func (s *FileHistoryStore) PruneRetention(now time.Time) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.pruneRetentionLocked(now)
}

func (s *MemoryHistoryStore) PruneRetention(now time.Time) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	entries := copyHistoryMap(s.entries)
	removed, _, err := pruneHistory(entries, now)
	if err == nil {
		s.entries = entries
	}
	return removed, err
}

// RunRetention is started by the owner with its lifecycle context. Returning an
// error prevents a persistence failure being mistaken for successful expiry.
func (s *FileHistoryStore) RunRetention(ctx context.Context, interval time.Duration) error {
	if interval <= 0 {
		return fmt.Errorf("retention interval must be positive")
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		if _, err := s.PruneRetention(time.Now().UTC()); err != nil {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}
