package agentharness

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestK8sJobRunnerCanonicalEgressGuardEnv(t *testing.T) {
	runner := NewK8sJobRunner(nil, Config{
		Enabled:      true,
		Namespace:    "sre",
		ProxyEnabled: true,
	})

	wantProxy := fmt.Sprintf(
		"127.0.0.1:%d,127.0.0.1:%d,127.0.0.1:%d,127.0.0.1:%d,127.0.0.1:%d",
		GuardrailKubePort,
		GuardrailLLMPort,
		GuardrailGitOpsPort,
		GuardrailObsPort,
		GuardrailEgressProxyPort,
	)

	for _, phase := range []Phase{PhasePlan, PhasePR, PhaseApply} {
		t.Run(string(phase), func(t *testing.T) {
			job, err := runner.BuildJobSpecWithRuntime(
				"sre-egress-guard-test",
				"prompt-cm",
				HarnessCodex,
				phase,
				"gvisor",
				IsolationTierGVisor,
				nil,
			)
			if err != nil {
				t.Fatalf("BuildJobSpecWithRuntime(%s) error = %v", phase, err)
			}

			envMap := make(map[string]string, len(job.Spec.Template.Spec.Containers[0].Env))
			for _, env := range job.Spec.Template.Spec.Containers[0].Env {
				envMap[env.Name] = env.Value
			}

			if got := envMap["SWARM_EGRESS_REQUIRE_PROXY"]; got != "1" {
				t.Errorf("SWARM_EGRESS_REQUIRE_PROXY = %q, want %q", got, "1")
			}
			if got := envMap["SWARM_EGRESS_PROXY"]; got != wantProxy {
				t.Errorf("SWARM_EGRESS_PROXY = %q, want %q", got, wantProxy)
			}
			if got := envMap["SWARM_EGRESS_BLOCKED_DOMAINS"]; !strings.Contains(got, "metadata.google.internal") || !strings.Contains(got, "metadata.goog") {
				t.Errorf("SWARM_EGRESS_BLOCKED_DOMAINS = %q, want cloud metadata domains", got)
			}
			if got := envMap["LD_PRELOAD"]; got != "/usr/local/lib/libsre_egress_guard.so" {
				t.Errorf("LD_PRELOAD = %q, want /usr/local/lib/libsre_egress_guard.so", got)
			}
			for _, legacy := range []string{"SRE_EGRESS_GUARD", "SRE_EGRESS_ALLOW_LOCALHOST_PORTS"} {
				if _, exists := envMap[legacy]; exists {
					t.Errorf("legacy env var %s must not be set on agent container", legacy)
				}
			}
		})
	}
}

func TestSandboxDockerfilePinsCanonicalAgentSwarmEgressGuard(t *testing.T) {
	repoRoot := filepath.Join("..", "..")

	legacyPath := filepath.Join(repoRoot, "deploy", "sandbox", "egress_guard.c")
	if _, err := os.Stat(legacyPath); !os.IsNotExist(err) {
		t.Fatalf("legacy forked egress guard %s must be removed (stat err=%v)", legacyPath, err)
	}

	dockerfilePath := filepath.Join(repoRoot, "deploy", "Dockerfile.sandbox")
	raw, err := os.ReadFile(dockerfilePath)
	if err != nil {
		t.Fatalf("read %s: %v", dockerfilePath, err)
	}
	content := string(raw)

	requiredSnippets := []string{
		"ARG AGENT_SWARM_EGRESS_GUARD_REF=v0.3.1",
		"ARG AGENT_SWARM_EGRESS_GUARD_SHA256=f9f244860fc1b716c0500be3e854030a075d8b908a560107a93cec7fb5d022b2",
		"https://raw.githubusercontent.com/omnisolo-llc/omni-agent-swarm/${AGENT_SWARM_EGRESS_GUARD_REF}/csrc/egress_guard/egress_guard.c",
		"sha256sum -c -",
		"gcc -shared -fPIC -O2 -Wall -Wextra -Werror /tmp/egress_guard.c -o /tmp/libsre_egress_guard.so -ldl",
		"COPY --from=c-builder /tmp/libsre_egress_guard.so /usr/local/lib/libsre_egress_guard.so",
	}
	for _, want := range requiredSnippets {
		if !strings.Contains(content, want) {
			t.Errorf("deploy/Dockerfile.sandbox missing required canonical egress guard line %q", want)
		}
	}
	if strings.Contains(content, "deploy/sandbox/egress_guard.c") {
		t.Error("deploy/Dockerfile.sandbox must not copy removed deploy/sandbox/egress_guard.c")
	}

	e2eScriptPath := filepath.Join(repoRoot, "scripts", "ci", "kind-sandbox-e2e.sh")
	scriptRaw, err := os.ReadFile(e2eScriptPath)
	if err != nil {
		t.Fatalf("read %s: %v", e2eScriptPath, err)
	}
	scriptContent := string(scriptRaw)
	for _, want := range []string{
		"SWARM_EGRESS_REQUIRE_PROXY",
		"SWARM_EGRESS_PROXY",
		"127.0.0.1:18080,127.0.0.1:18081,127.0.0.1:18082,127.0.0.1:18083,127.0.0.1:18128",
	} {
		if !strings.Contains(scriptContent, want) {
			t.Errorf("scripts/ci/kind-sandbox-e2e.sh missing %q", want)
		}
	}
	for _, legacy := range []string{"SRE_EGRESS_GUARD", "SRE_EGRESS_ALLOW_LOCALHOST_PORTS"} {
		if strings.Contains(scriptContent, legacy) {
			t.Errorf("scripts/ci/kind-sandbox-e2e.sh still references legacy %q", legacy)
		}
	}
}
