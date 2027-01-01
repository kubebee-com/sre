package legacyagent

import (
	"github.com/kubebee-com/sre/pkg/agentharness"
	"github.com/kubebee-com/sre/pkg/config"
	"github.com/kubebee-com/sre/pkg/remediation"
	"github.com/kubebee-com/sre/pkg/scanner"
	"github.com/kubebee-com/sre/pkg/triage"
	"testing"
)

func TestNoiseExcludesOnlyConfirmedFindingsFromDispatch(t *testing.T) {
	issue := &scanner.Issue{ID: "inactive", Severity: scanner.SeverityHigh, Details: "offloaded"}
	active := &scanner.Issue{ID: "active", Severity: scanner.SeverityHigh, Details: "noise=true"}
	findings := []*scanner.Issue{issue, active}
	raw := `{"noise":true,"summary":"Offloaded","root_cause":"No replicas requested","action_type":"Manual","remediation_plan":"No action","proposed_commands":[],"confidence_score":0.98}`
	sol, err := agentharness.ParseSolutionOutput(raw, agentharness.HarnessCodex, "local")
	if err != nil {
		t.Fatal(err)
	}
	d := sol.ToDiagnosis(issue)
	eng := remediation.NewEngine(nil)
	defer eng.Close()
	cfg := &config.Config{}
	diagnoses := map[*scanner.Issue]*triage.Diagnosis{issue: d}
	if got := actionableFindings(cfg, findings, diagnoses, eng); len(got) != 1 || got[0] != active {
		t.Fatalf("triage dispatch %v", got)
	}
	a := &AutoInvestigator{cfg: cfg, eng: eng}
	if !a.recordNoise(issue, d) {
		t.Fatal("investigation verdict lost")
	}
	if got := actionableFindings(cfg, findings, nil, eng); len(got) != 1 || got[0] != active {
		t.Fatalf("sandbox dispatch %v", got)
	}
	if len(eng.ListProposals()) != 0 {
		t.Fatal("automatic noise decision produced an approval request")
	}
	issue.Details = "unexpected termination"
	if got := actionableFindings(cfg, findings, nil, eng); len(got) != 2 {
		t.Fatal("changed evidence still suppressed")
	}
	if len(findings) != 2 || findings[0] != issue {
		t.Fatal("changed dashboard findings")
	}
}
