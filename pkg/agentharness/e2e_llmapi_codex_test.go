package agentharness

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kubebee-com/sre/pkg/scanner"
	"github.com/kubebee-com/sre/pkg/triage"
)

func TestE2E_CodexResponsesThroughGuardrailProxyHermetic(t *testing.T) {
	const (
		proxyToken    = "sre-hermetic-proxy-token"
		realAPIKey    = "sk-hermetic-upstream-secret"
		hermeticModel = "hermetic-codex-test-model"
	)

	var (
		mu             sync.Mutex
		seenAuths      []string
		seenProxyToken []string
		seenModels     []string
		forceSSE       atomic.Bool
	)

	triageJSON := `{"issue_id":"iss-codex-hermetic-1","summary":"Deployment fixture failing readiness check","severity":"CRITICAL","root_cause":"Missing config key in fixture deployment","remediation_plan":"Restart fixture deployment rollout and verify healthy pods","action_type":"RolloutRestart","proposed_command":"kubectl rollout restart deployment/fixture -n sre-fixtures","confidence_score":0.93}`
	solutionJSON := `{"summary":"Repair missing config key in fixture deployment","root_cause":"Fixture deployment is missing CONFIG_OK env var","remediation_plan":"Patch fixture deployment env and verify Ready replicas","action_type":"AgentRemediation","proposed_commands":["kubectl -n sre-fixtures set env deployment/fixture CONFIG_OK=true"],"verification_plan":"Wait for rollout status and verify pod readiness","rollback_plan":"kubectl -n sre-fixtures rollout undo deployment/fixture","confidence_score":0.94}`

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/backend-api/codex/responses" {
			http.Error(w, "unexpected path "+r.URL.Path, http.StatusNotFound)
			return
		}
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		body, _ := io.ReadAll(r.Body)
		var payload struct {
			Model  string `json:"model"`
			Stream bool   `json:"stream"`
		}
		_ = json.Unmarshal(body, &payload)

		mu.Lock()
		seenAuths = append(seenAuths, r.Header.Get("Authorization"))
		seenProxyToken = append(seenProxyToken, r.Header.Get("X-SRE-Proxy-Token"))
		seenModels = append(seenModels, payload.Model)
		mu.Unlock()

		answerText := triageJSON
		if strings.Contains(string(body), "proposed_commands") {
			answerText = solutionJSON
		}

		respObj := map[string]any{
			"id":     "resp_hermetic_01",
			"object": "response",
			"status": "completed",
			"model":  payload.Model,
			"output": []map[string]any{
				{
					"id":     "msg_hermetic_01",
					"type":   "message",
					"role":   "assistant",
					"status": "completed",
					"content": []map[string]any{
						{
							"type":        "output_text",
							"text":        answerText,
							"annotations": []any{},
						},
					},
				},
			},
			"usage": map[string]any{
				"input_tokens":  42,
				"output_tokens": 28,
				"total_tokens":  70,
			},
		}

		if payload.Stream || forceSSE.Load() {
			w.Header().Set("Content-Type", "text/event-stream")
			w.Header().Set("Cache-Control", "no-cache")
			w.WriteHeader(http.StatusOK)

			createdBytes, _ := json.Marshal(map[string]any{
				"type": "response.created",
				"response": map[string]any{
					"id":     "resp_hermetic_01",
					"object": "response",
					"status": "in_progress",
					"model":  payload.Model,
					"output": []any{},
				},
			})
			itemAddedBytes, _ := json.Marshal(map[string]any{
				"type":         "response.output_item.added",
				"output_index": 0,
				"item": map[string]any{
					"id":      "msg_hermetic_01",
					"type":    "message",
					"role":    "assistant",
					"status":  "in_progress",
					"content": []any{},
				},
			})
			partAddedBytes, _ := json.Marshal(map[string]any{
				"type":          "response.content_part.added",
				"item_id":       "msg_hermetic_01",
				"output_index":  0,
				"content_index": 0,
				"part": map[string]any{
					"type":        "output_text",
					"text":        "",
					"annotations": []any{},
				},
			})
			deltaBytes, _ := json.Marshal(map[string]any{
				"type":          "response.output_text.delta",
				"item_id":       "msg_hermetic_01",
				"output_index":  0,
				"content_index": 0,
				"delta":         answerText,
			})
			itemDoneBytes, _ := json.Marshal(map[string]any{
				"type":         "response.output_item.done",
				"output_index": 0,
				"item": map[string]any{
					"id":     "msg_hermetic_01",
					"type":   "message",
					"role":   "assistant",
					"status": "completed",
					"content": []map[string]any{
						{
							"type":        "output_text",
							"text":        answerText,
							"annotations": []any{},
						},
					},
				},
			})
			completedBytes, _ := json.Marshal(map[string]any{
				"type":     "response.completed",
				"response": respObj,
			})

			writeSSE := func(eventName string, data []byte) {
				_, _ = fmt.Fprintf(w, "event: %s\ndata: %s\n\n", eventName, data)
			}
			writeSSE("response.created", createdBytes)
			writeSSE("response.output_item.added", itemAddedBytes)
			writeSSE("response.content_part.added", partAddedBytes)
			writeSSE("response.output_text.delta", deltaBytes)
			writeSSE("response.output_item.done", itemDoneBytes)
			writeSSE("response.completed", completedBytes)
			if flusher, ok := w.(http.Flusher); ok {
				flusher.Flush()
			}
			return
		}

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(respObj)
	}))
	defer upstream.Close()

	proxy, err := NewGuardrailProxy(GuardrailProxyConfig{
		Phase:            PhasePlan,
		ProxyToken:       proxyToken,
		KubeAPIServerURL: "https://127.0.0.1:6443",
		OpenAIEndpoint:   upstream.URL + "/backend-api/codex",
		OpenAIAPIKey:     realAPIKey,
	})
	if err != nil {
		t.Fatalf("NewGuardrailProxy() error = %v", err)
	}
	proxySrv := httptest.NewServer(proxy.LLMHandler())
	defer proxySrv.Close()

	proxyCodexBase := buildAgentProxyEndpoint(proxySrv.URL, upstream.URL+"/backend-api/codex")
	if !strings.HasSuffix(proxyCodexBase, "/backend-api/codex") {
		t.Fatalf("proxyCodexBase = %q, expected /backend-api/codex path preserved", proxyCodexBase)
	}

	issue := &scanner.Issue{
		ID:        "iss-codex-hermetic-1",
		Namespace: "sre-fixtures",
		Kind:      "Deployment",
		Name:      "fixture",
		Severity:  scanner.SeverityCritical,
		Category:  scanner.CategoryCrashLoop,
		Summary:   "Deployment fixture failing readiness check",
		Details:   "Container missing CONFIG_OK=true env",
	}

	t.Run("triage_provider_responses_json_and_sse", func(t *testing.T) {
		provider, err := triage.NewProviderFromProfile(triage.ProviderProfile{
			Provider:          "codex",
			WireAPI:           triage.WireAPIResponses,
			Model:             hermeticModel,
			Endpoint:          proxyCodexBase,
			EndpointAllowlist: []string{proxySrv.URL},
			APIKey:            proxyToken,
			Timeout:           10 * time.Second,
		})
		if err != nil {
			t.Fatalf("NewProviderFromProfile() error = %v", err)
		}

		forceSSE.Store(false)
		diagJSON, err := provider.Diagnose(context.Background(), issue)
		if err != nil {
			t.Fatalf("Diagnose(JSON) error = %v", err)
		}
		if diagJSON.ActionType != triage.ActionRolloutRestart || !strings.Contains(diagJSON.ProposedCommand, "rollout restart") {
			t.Fatalf("unexpected JSON diagnosis: %+v", diagJSON)
		}

		forceSSE.Store(true)
		diagSSE, err := provider.Diagnose(context.Background(), issue)
		if err != nil {
			t.Fatalf("Diagnose(SSE) error = %v", err)
		}
		if diagSSE.ActionType != triage.ActionRolloutRestart || !strings.Contains(diagSSE.RootCause, "Missing config key") {
			t.Fatalf("unexpected SSE diagnosis: %+v", diagSSE)
		}
	})

	t.Run("sre_sandbox_init_and_codex_cli_exec", func(t *testing.T) {
		repoRoot, err := filepath.Abs(filepath.Join("..", ".."))
		if err != nil {
			t.Fatalf("filepath.Abs(repoRoot) = %v", err)
		}
		initScript := filepath.Join(repoRoot, "deploy", "sandbox", "sre-sandbox-init.sh")
		mcpScript := filepath.Join(repoRoot, "deploy", "sandbox", "mcp", "sre_readonly_mcp.py")

		sandboxHome := t.TempDir()
		codexHome := filepath.Join(sandboxHome, ".codex")
		workDir := t.TempDir()

		env := []string{
			"PATH=" + os.Getenv("PATH"),
			"HOME=" + sandboxHome,
			"CODEX_HOME=" + codexHome,
			"OPENAI_BASE_URL=" + proxyCodexBase,
			"OPENAI_API_ENDPOINT=" + proxyCodexBase,
			"OPENAI_API_KEY=" + proxyToken,
			"OPENAI_WIRE_API=responses",
			"SRE_MCP_SCRIPT=" + mcpScript,
		}
		if err := os.WriteFile(filepath.Join(sandboxHome, ".placeholder"), []byte("ok"), 0o600); err != nil {
			t.Fatal(err)
		}

		initCmd := exec.Command("sh", initScript)
		initCmd.Env = env
		if out, err := initCmd.CombinedOutput(); err != nil {
			t.Fatalf("sre-sandbox-init.sh failed: %v\n%s", err, string(out))
		}

		cfgBytes, err := os.ReadFile(filepath.Join(codexHome, "config.toml"))
		if err != nil {
			t.Fatalf("read generated config.toml: %v", err)
		}
		cfgText := string(cfgBytes)
		for _, want := range []string{
			`model_provider = "openai-custom"`,
			`[model_providers.openai-custom]`,
			fmt.Sprintf(`base_url = %q`, proxyCodexBase),
			`wire_api = "responses"`,
			`supports_websockets = false`,
			`env_key = "OPENAI_API_KEY"`,
			`requires_openai_auth = true`,
			`[mcp_servers.kubebee_ro]`,
		} {
			if !strings.Contains(cfgText, want) {
				t.Fatalf("generated config.toml missing %q:\n%s", want, cfgText)
			}
		}

		prompt := BuildPlanPromptWithRequest(SolutionRequest{
			Issue:   issue,
			Harness: HarnessCodex,
		}, "")
		spec, err := BuildCommandSpec(Config{
			SandboxMode: SandboxModeK8sJob,
			Model:       hermeticModel,
		}, HarnessCodex, PhasePlan, prompt)
		if err != nil {
			t.Fatalf("BuildCommandSpec() error = %v", err)
		}
		if !containsArg(spec.Args, "--skip-git-repo-check") || !containsArgPair(spec.Args, "--sandbox", "danger-full-access") {
			t.Fatalf("BuildCommandSpec args missing k8s codex flags: %v", spec.Args)
		}

		codexBin, lookErr := exec.LookPath("codex")
		if lookErr != nil {
			t.Logf("codex binary not installed in PATH; validated config.toml and BuildCommandSpec args %v", spec.Args)
			return
		}

		forceSSE.Store(true)
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, codexBin, spec.Args...)
		cmd.Dir = workDir
		cmd.Env = env
		cmd.Stdin = strings.NewReader(spec.PromptText)
		rawOut, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("codex exec via GuardrailProxy failed: %v\noutput:\n%s", err, string(rawOut))
		}
		sol, err := ParseSolutionOutput(string(rawOut), HarnessCodex, IsolationTierHardenedPod, realAPIKey)
		if err != nil {
			t.Fatalf("ParseSolution(codex output) error = %v\nraw:\n%s", err, string(rawOut))
		}
		if sol.ActionType != triage.ActionAgentRemediation || len(sol.ProposedCommands) == 0 {
			t.Fatalf("unexpected parsed solution from codex exec: %+v", sol)
		}
	})

	mu.Lock()
	defer mu.Unlock()
	if len(seenAuths) < 2 {
		t.Fatalf("expected >=2 proxied requests to mock upstream, got %d", len(seenAuths))
	}
	for i, auth := range seenAuths {
		if auth != "Bearer "+realAPIKey {
			t.Fatalf("upstream call %d Authorization = %q, want Bearer %s", i, auth, realAPIKey)
		}
		if seenProxyToken[i] != "" {
			t.Fatalf("upstream call %d leaked X-SRE-Proxy-Token = %q", i, seenProxyToken[i])
		}
		if seenModels[i] != hermeticModel {
			t.Fatalf("upstream call %d model = %q, want %q", i, seenModels[i], hermeticModel)
		}
	}
}

// TestE2E_LiveCodexResponsesEndpointFromEnv verifies end-to-end connectivity from
// both triage.CodexProvider (WireAPIResponses) and real `codex exec` + `sre-sandbox-init.sh`
// routed through GuardrailProxy against the operator-configured endpoint from env.
// Never hardcodes any endpoint, API key, or model.
func TestE2E_LiveCodexResponsesEndpointFromEnv(t *testing.T) {
	if os.Getenv("SRE_E2E_LIVE_LLMAPI") != "1" {
		t.Skip("set SRE_E2E_LIVE_LLMAPI=1 with OPENAI_API_ENDPOINT/OPENAI_API_KEY/OPENAI_MODEL in env to run live Codex Responses E2E")
	}

	endpoint := strings.TrimSpace(os.Getenv("OPENAI_API_ENDPOINT"))
	if endpoint == "" {
		endpoint = strings.TrimSpace(os.Getenv("OPENAI_BASE_URL"))
	}
	apiKey := strings.TrimSpace(os.Getenv("OPENAI_API_KEY"))
	model := strings.TrimSpace(os.Getenv("OPENAI_MODEL"))
	wireAPI := strings.TrimSpace(os.Getenv("OPENAI_WIRE_API"))
	if wireAPI == "" {
		wireAPI = string(triage.WireAPIResponses)
	}
	if endpoint == "" || apiKey == "" || model == "" {
		t.Fatalf("SRE_E2E_LIVE_LLMAPI=1 requires OPENAI_API_ENDPOINT (or OPENAI_BASE_URL), OPENAI_API_KEY, and OPENAI_MODEL in environment")
	}

	const proxyToken = "sre-live-proxy-token"
	proxy, err := NewGuardrailProxy(GuardrailProxyConfig{
		Phase:            PhasePlan,
		ProxyToken:       proxyToken,
		KubeAPIServerURL: "https://127.0.0.1:6443",
		OpenAIEndpoint:   endpoint,
		OpenAIAPIKey:     apiKey,
	})
	if err != nil {
		t.Fatalf("NewGuardrailProxy() error = %v", err)
	}
	proxySrv := httptest.NewServer(proxy.LLMHandler())
	defer proxySrv.Close()

	proxyEndpoint := buildAgentProxyEndpoint(proxySrv.URL, endpoint)

	issue := &scanner.Issue{
		ID:        "iss-codex-live-1",
		Namespace: "sre-fixtures",
		Kind:      "Deployment",
		Name:      "fixture-web",
		Severity:  scanner.SeverityCritical,
		Category:  scanner.CategoryCrashLoop,
		Summary:   "Pod CrashLoopBackOff due to invalid command flag --bad-flag",
		Details:   "Container exited with code 2: unknown flag: --bad-flag",
	}

	t.Run("triage_provider_live_via_guardrail_proxy", func(t *testing.T) {
		provider, err := triage.NewProviderFromProfile(triage.ProviderProfile{
			Provider:          "codex",
			WireAPI:           triage.WireAPI(wireAPI),
			Model:             model,
			Endpoint:          proxyEndpoint,
			EndpointAllowlist: []string{proxySrv.URL},
			APIKey:            proxyToken,
			Timeout:           45 * time.Second,
		})
		if err != nil {
			t.Fatalf("NewProviderFromProfile() error = %v", err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
		defer cancel()
		diag, err := provider.Diagnose(ctx, issue)
		if err != nil {
			t.Fatalf("live Diagnose() through GuardrailProxy failed: %v", err)
		}
		if strings.TrimSpace(diag.RootCause) == "" || strings.TrimSpace(diag.RemediationPlan) == "" {
			t.Fatalf("live diagnosis returned empty fields: %+v", diag)
		}
	})

	t.Run("codex_cli_live_via_guardrail_proxy", func(t *testing.T) {
		codexBin, lookErr := exec.LookPath("codex")
		if lookErr != nil {
			t.Skip("codex CLI not installed on host")
		}
		repoRoot, err := filepath.Abs(filepath.Join("..", ".."))
		if err != nil {
			t.Fatalf("filepath.Abs(repoRoot) = %v", err)
		}
		initScript := filepath.Join(repoRoot, "deploy", "sandbox", "sre-sandbox-init.sh")
		mcpScript := filepath.Join(repoRoot, "deploy", "sandbox", "mcp", "sre_readonly_mcp.py")

		sandboxHome := t.TempDir()
		codexHome := filepath.Join(sandboxHome, ".codex")
		workDir := t.TempDir()

		env := []string{
			"PATH=" + os.Getenv("PATH"),
			"HOME=" + sandboxHome,
			"CODEX_HOME=" + codexHome,
			"OPENAI_BASE_URL=" + proxyEndpoint,
			"OPENAI_API_ENDPOINT=" + proxyEndpoint,
			"OPENAI_API_KEY=" + proxyToken,
			"OPENAI_WIRE_API=" + wireAPI,
			"SRE_MCP_SCRIPT=" + mcpScript,
		}
		initCmd := exec.Command("sh", initScript)
		initCmd.Env = env
		if out, err := initCmd.CombinedOutput(); err != nil {
			t.Fatalf("sre-sandbox-init.sh failed: %v\n%s", err, string(out))
		}

		prompt := "Do NOT run shell commands or inspect external directories. Based solely on this summary, return ONLY a single valid JSON object matching: " +
			solutionJSONSchema + "\nIssue: Deployment sre-fixtures/fixture-web fails because container arg has unknown flag --bad-flag."
		spec, err := BuildCommandSpec(Config{
			SandboxMode: SandboxModeK8sJob,
			Model:       model,
		}, HarnessCodex, PhasePlan, prompt)
		if err != nil {
			t.Fatalf("BuildCommandSpec() error = %v", err)
		}

		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, codexBin, spec.Args...)
		cmd.Dir = workDir
		cmd.Env = env
		cmd.Stdin = strings.NewReader(spec.PromptText)
		rawOut, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("live codex exec via GuardrailProxy failed: %v\noutput:\n%s", err, string(rawOut))
		}
		if strings.Contains(string(rawOut), apiKey) {
			t.Fatalf("live output leaked upstream API key")
		}
		sol, err := ParseSolutionOutput(string(rawOut), HarnessCodex, IsolationTierHardenedPod, apiKey)
		if err != nil {
			t.Fatalf("ParseSolution(live codex output) error = %v\nraw:\n%s", err, string(rawOut))
		}
		if strings.TrimSpace(sol.Summary) == "" || strings.TrimSpace(sol.RootCause) == "" {
			t.Fatalf("live codex solution missing summary/root_cause: %+v", sol)
		}
	})
}

func buildAgentProxyEndpoint(proxySrvURL, upstream string) string {
	base := strings.TrimRight(proxySrvURL, "/")
	parsed, err := url.Parse(strings.TrimSpace(upstream))
	if err != nil {
		return base + "/v1"
	}
	trimmedPath := strings.TrimRight(parsed.Path, "/")
	if trimmedPath == "" {
		return base
	}
	return base + trimmedPath
}

func containsArg(args []string, target string) bool {
	for _, a := range args {
		if a == target {
			return true
		}
	}
	return false
}

func containsArgPair(args []string, first, second string) bool {
	for i := 0; i+1 < len(args); i++ {
		if args[i] == first && args[i+1] == second {
			return true
		}
	}
	return false
}
