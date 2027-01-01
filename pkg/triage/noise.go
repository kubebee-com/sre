package triage

import (
	"strings"
	"sync"
	"time"

	"github.com/kubebee-com/sre/pkg/scanner"
)

// IsNoise requires an explicit non-actionable verdict. A low severity, a
// manual action or a phrase in untrusted log text cannot silence an alert.
func (d *Diagnosis) IsNoise() bool {
	return d != nil && d.Noise && d.ActionType == ActionManual &&
		strings.TrimSpace(d.RootCause) != "" && strings.HasPrefix(strings.TrimSpace(d.ProposedCommand), "#") &&
		len(d.ProposedCommands) == 0 && d.GitOpsPatch == "" && d.TargetReplicas == nil && d.TargetImage == "" && d.TargetVersion == ""
}

// NoiseVerdicts holds asynchronous investigations until the next scans.
// Never install a controller-wide suppression for one observation.
type NoiseVerdicts struct {
	mu      sync.Mutex
	entries map[string]time.Time
}

func noiseKey(i *scanner.Issue) string { return findingKey(i) + "\x00" + evidenceDigest(i) }

func (v *NoiseVerdicts) Record(i *scanner.Issue, d *Diagnosis, now time.Time) bool {
	if !memoizable(i) || !d.IsNoise() || d.IssueID != i.ID {
		return false
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.entries == nil {
		v.entries = make(map[string]time.Time)
	}
	if len(v.entries) >= maxMemoizedDiagnoses {
		for key, until := range v.entries {
			if !now.Before(until) {
				delete(v.entries, key)
			}
		}
	}
	if len(v.entries) < maxMemoizedDiagnoses {
		v.entries[noiseKey(i)] = now.Add(diagnosisReuseUnchanged)
	}
	return true
}

func (v *NoiseVerdicts) Contains(i *scanner.Issue, now time.Time) bool {
	if !memoizable(i) {
		return false
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	return now.Before(v.entries[noiseKey(i)])
}
