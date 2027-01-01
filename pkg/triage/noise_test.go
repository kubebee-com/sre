package triage

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/kubebee-com/sre/pkg/scanner"
)

func TestNoiseRequiresExplicitEvidenceAndExpires(t *testing.T) {
	const response = `{"noise":true,"issue_id":"svc","summary":"Service inactive","severity":"HIGH","root_cause":"Desired replicas zero after migration","action_type":"Manual","proposed_command":"# no action","remediation_plan":"No action","confidence_score":0.95}`
	issue := &scanner.Issue{ID: "svc", Severity: scanner.SeverityHigh, TargetUID: "first", Details: "zero replicas"}
	d, err := ParseDiagnosisJSON(response, issue.ID, "provider")
	if err != nil || !d.IsNoise() {
		t.Fatalf("noise verdict: %+v %v", d, err)
	}
	encoded, err := json.Marshal(d.Sanitized())
	var decoded Diagnosis
	if err != nil || json.Unmarshal(encoded, &decoded) != nil || !decoded.IsNoise() {
		t.Fatal("lost verdict during sanitization")
	}
	for _, input := range []string{strings.Replace(response, "Manual", "GitOpsPR", 1), strings.Replace(response, "# no action", "kubectl get pods", 1), strings.Replace(response, "true", "null", 1), strings.Replace(response, "\"noise\":true,", "", 1)} {
		got, _ := ParseDiagnosisJSON(input, issue.ID, "provider")
		if got.IsNoise() {
			t.Fatalf("suppressed contradictory or absent verdict %q", input)
		}
	}
	now := time.Now()
	var verdicts NoiseVerdicts
	if !verdicts.Record(issue, d, now) || !verdicts.Contains(issue, now) || verdicts.Contains(issue, now.Add(diagnosisReuseUnchanged)) {
		t.Fatal("incorrect verdict lifetime")
	}
	memo := &MemoizedProvider{provider: NewRuleBasedProvider(), now: time.Now, diagnoses: make(map[string]memoizedDiagnosis)}
	memo.remember(issue, d)
	if got, ok := memo.Remembered(issue); !ok || !got.IsNoise() {
		t.Fatal("lost unchanged verdict")
	}
	for _, change := range []func(*scanner.Issue){
		func(i *scanner.Issue) { i.TargetUID = "replacement" },
		func(i *scanner.Issue) { i.Details = "three desired" },
		func(i *scanner.Issue) { i.Severity = scanner.SeverityCritical },
		func(i *scanner.Issue) { i.AffectedResources = []string{"other"} },
	} {
		changed := *issue
		change(&changed)
		if _, ok := memo.Remembered(&changed); ok || verdicts.Contains(&changed, now) {
			t.Fatal("carried a noise verdict across changed evidence")
		}
	}
}
