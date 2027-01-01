package agentharness

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestPlanChecksDiffAgainstReadOnlyCheckout(t *testing.T) {
	dir := t.TempDir()
	if err := exec.Command("git", "init", "-q", dir).Run(); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "values.yaml")
	if err := os.WriteFile(file, []byte("replicas: 0\n"), 0600); err != nil {
		t.Fatal(err)
	}
	const valid = "--- a/values.yaml\n+++ b/values.yaml\n@@ -1 +1 @@\n-replicas: 0\n+replicas: 1\n"
	for _, tc := range []struct {
		patch, repo string
		want        bool
	}{
		{valid, "infra", true}, {strings.Replace(valid, "-1 +1", "-1,3 +1", 1), "infra", false},
		{strings.Replace(valid, "-replicas: 0", "-replicas: 2", 1), "infra", false},
		{"@@\n+broken", "infra", false}, {valid, "unknown", false}, {"", "infra", false},
	} {
		input, _ := json.Marshal(map[string]string{"action_type": "GitOpsPR", "gitops_patch": tc.patch, "target_repo": tc.repo, "summary": "set replicas", "remediation_plan": "update values"})
		path := filepath.Join(dir, "plan.json")
		if err := os.WriteFile(path, input, 0600); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command("sh", "-ec", planCheck)
		cmd.Env = append(os.Environ(), "SRE_GITOPS_REPOS=infra="+dir, "solution="+path)
		out, err := cmd.Output()
		if (err == nil) != tc.want {
			t.Fatalf("validation %v: %v", tc, err)
		}
		if tc.want {
			sol, err := ParseSolutionOutput(string(out), HarnessCodex, "local")
			if err != nil || sol.GitOpsPatch != strings.TrimSpace(valid) {
				t.Fatalf("checked plan: %v %v", sol, err)
			}
		}
	}
	if b, err := os.ReadFile(file); err != nil || string(b) != "replicas: 0\n" {
		t.Fatal("validation modified checkout")
	}
}
