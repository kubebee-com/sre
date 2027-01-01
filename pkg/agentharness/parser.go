package agentharness

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/kubebee-com/sre/pkg/sanitizer"
	"github.com/kubebee-com/sre/pkg/triage"
)

type rawSolutionPayload struct {
	Noise            bool     `json:"noise,omitempty"`
	Summary          string   `json:"summary"`
	RootCause        string   `json:"root_cause"`
	RemediationPlan  string   `json:"remediation_plan"`
	ActionType       string   `json:"action_type"`
	ProposedCommands []string `json:"proposed_commands"`
	ProposedCommand  string   `json:"proposed_command"`
	GitOpsPatch      string   `json:"gitops_patch"`
	TargetRepo       string   `json:"target_repo"`
	VerificationPlan string   `json:"verification_plan"`
	RollbackPlan     string   `json:"rollback_plan"`
	ConfidenceScore  float64  `json:"confidence_score"`
}

const (
	solutionBlockBegin = "===SRE_SOLUTION_BEGIN==="
	solutionBlockEnd   = "===SRE_SOLUTION_END==="
	prResultBlockBegin = "===SRE_PR_RESULT_BEGIN==="
	prResultBlockEnd   = "===SRE_PR_RESULT_END==="
)

var githubPRURLPattern = regexp.MustCompile(`https://github\.com/([A-Za-z0-9._-]+)/([A-Za-z0-9._-]+)/pull/([0-9]+)`)

// ParseSolutionOutput extracts and sanitizes a structured Solution from raw
// `codex exec` or `agy --print --output-format json` stdout.
func ParseSolutionOutput(raw string, harness HarnessKind, sandboxRuntime string, secretValues ...string) (*Solution, error) {
	redactor := sanitizer.RedactorForSecrets(secretValues...)
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, errors.New("agent harness returned empty output")
	}

	if marked := extractMarkedSolution(trimmed); marked != "" {
		trimmed = marked
	} else {
		// Unwrap envelope formats like `agy --output-format json` (`{"result": "..."}`).
		trimmed = unwrapHarnessEnvelope(trimmed)
	}

	jsonBlock := extractJSONObject(trimmed)
	if jsonBlock == "" {
		return nil, errors.New("agent harness output did not contain a valid JSON solution object")
	}

	var payload rawSolutionPayload
	if err := json.Unmarshal([]byte(jsonBlock), &payload); err != nil {
		return nil, fmt.Errorf("parse agent solution JSON: %w", err)
	}

	summary := strings.TrimSpace(redactor.SanitizeText(payload.Summary))
	rootCause := strings.TrimSpace(redactor.SanitizeText(payload.RootCause))
	plan := strings.TrimSpace(redactor.SanitizeText(payload.RemediationPlan))
	if summary == "" || plan == "" {
		return nil, errors.New("agent solution requires non-empty summary and remediation_plan")
	}

	commands := make([]string, 0, len(payload.ProposedCommands)+1)
	for _, cmd := range payload.ProposedCommands {
		if cleaned := strings.TrimSpace(redactor.SanitizeText(cmd)); cleaned != "" {
			commands = append(commands, cleaned)
		}
	}
	if len(commands) == 0 && strings.TrimSpace(payload.ProposedCommand) != "" {
		commands = append(commands, strings.TrimSpace(redactor.SanitizeText(payload.ProposedCommand)))
	}

	actionType := normalizeAgentActionType(payload.ActionType)
	if payload.Noise && (actionType != triage.ActionManual || rootCause == "" || len(commands) > 0 || payload.GitOpsPatch != "") {
		return nil, errors.New("noise requires an evidenced Manual decision without remediation")
	}
	if actionType == triage.ActionGitOpsPR && (strings.Contains(payload.GitOpsPatch, "[REDACTED]") || redactor.SanitizeText(payload.GitOpsPatch) != payload.GitOpsPatch) {
		return nil, errors.New("proposed patch contains redacted content")
	}
	confidence := payload.ConfidenceScore
	if confidence < 0 {
		confidence = 0
	}
	if confidence > 1 {
		confidence = 1
	}

	return &Solution{
		Noise:            payload.Noise,
		Harness:          harness,
		SandboxRuntime:   sandboxRuntime,
		Summary:          summary,
		RootCause:        rootCause,
		RemediationPlan:  plan,
		ActionType:       actionType,
		ProposedCommands: commands,
		GitOpsPatch:      strings.TrimSpace(redactor.SanitizeText(payload.GitOpsPatch)),
		TargetRepo:       sanitizeRepoKey(payload.TargetRepo),
		VerificationPlan: strings.TrimSpace(redactor.SanitizeText(payload.VerificationPlan)),
		RollbackPlan:     strings.TrimSpace(redactor.SanitizeText(payload.RollbackPlan)),
		ConfidenceScore:  confidence,
		RawOutput:        redactor.SanitizeText(raw),
	}, nil
}

func normalizeAgentActionType(raw string) triage.ActionType {
	switch triage.ActionType(strings.TrimSpace(raw)) {
	case triage.ActionAgentRemediation,
		triage.ActionGitOpsPR,
		triage.ActionRestartPod,
		triage.ActionDeleteFailedPod,
		triage.ActionRolloutRestart,
		triage.ActionScaleWorkload,
		triage.ActionCordonNode,
		triage.ActionCleanupPods,
		triage.ActionBumpVersion,
		triage.ActionUpgradeApp,
		triage.ActionManual:
		return triage.ActionType(strings.TrimSpace(raw))
	default:
		return triage.ActionAgentRemediation
	}
}

func unwrapHarnessEnvelope(raw string) string {
	var envelope map[string]json.RawMessage
	if err := json.Unmarshal([]byte(raw), &envelope); err != nil {
		return raw
	}
	if _, hasSummary := envelope["summary"]; hasSummary {
		return raw
	}
	for _, key := range []string{"structured_output", "result", "output", "response", "text"} {
		field, ok := envelope[key]
		if !ok || len(field) == 0 {
			continue
		}
		var asString string
		if err := json.Unmarshal(field, &asString); err == nil && strings.TrimSpace(asString) != "" {
			return strings.TrimSpace(asString)
		}
		trimmed := strings.TrimSpace(string(field))
		if strings.HasPrefix(trimmed, "{") && strings.HasSuffix(trimmed, "}") {
			return trimmed
		}
	}
	return raw
}

func extractMarkedSolution(raw string) string {
	beginIdx := strings.LastIndex(raw, solutionBlockBegin)
	if beginIdx < 0 {
		return ""
	}
	afterBegin := raw[beginIdx+len(solutionBlockBegin):]
	endIdx := strings.LastIndex(afterBegin, solutionBlockEnd)
	if endIdx < 0 {
		return ""
	}
	return strings.TrimSpace(afterBegin[:endIdx])
}

func extractJSONObject(text string) string {
	// Strip markdown ```json ... ``` fences if present.
	cleaned := strings.TrimSpace(text)
	if strings.HasPrefix(cleaned, "```") {
		if idx := strings.Index(cleaned, "\n"); idx >= 0 {
			cleaned = cleaned[idx+1:]
		}
		if end := strings.LastIndex(cleaned, "```"); end >= 0 {
			cleaned = cleaned[:end]
		}
		cleaned = strings.TrimSpace(cleaned)
	}
	// Collect balanced top-level JSON objects. Prefer the last valid JSON
	// object containing non-empty summary and remediation_plan so interleaved
	// stderr diagnostics or earlier schema prompts never mask a valid solution.
	lastValid := ""
	lastSolution := ""
	depth := 0
	start := -1
	inString := false
	escaped := false
	for i := 0; i < len(cleaned); i++ {
		ch := cleaned[i]
		if inString {
			if escaped {
				escaped = false
				continue
			}
			if ch == '\\' {
				escaped = true
				continue
			}
			if ch == '"' {
				inString = false
			}
			continue
		}
		switch ch {
		case '"':
			inString = true
		case '{':
			if depth == 0 {
				start = i
			}
			depth++
		case '}':
			if depth > 0 {
				depth--
				if depth == 0 && start >= 0 {
					candidate := cleaned[start : i+1]
					if json.Valid([]byte(candidate)) {
						lastValid = candidate
						var probe rawSolutionPayload
						if json.Unmarshal([]byte(candidate), &probe) == nil &&
							strings.TrimSpace(probe.Summary) != "" &&
							strings.TrimSpace(probe.RemediationPlan) != "" {
							lastSolution = candidate
						}
					}
					start = -1
				}
			}
		}
	}
	if lastSolution != "" {
		return lastSolution
	}
	return lastValid
}

// ParsePRResultOutput extracts structured PR metadata from a PhasePR sandbox
// output, preferring explicit ===SRE_PR_RESULT_BEGIN=== markers or JSON
// payloads and falling back to scanning for a GitHub pull request URL.
func ParsePRResultOutput(raw string, secretValues ...string) (*PRResult, error) {
	return ParsePRResultOutputForRepo(raw, "", secretValues...)
}

// ParsePRResultOutputForRepo behaves like ParsePRResultOutput while rejecting
// cross-repository pull request URLs whenever expectedRepoURL resolves to an
// owner/repo pair.
func ParsePRResultOutputForRepo(raw, expectedRepoURL string, secretValues ...string) (*PRResult, error) {
	redactor := sanitizer.RedactorForSecrets(secretValues...)
	sanitized := redactor.SanitizeText(strings.TrimSpace(raw))
	if sanitized == "" {
		return nil, errors.New("agent PR job returned empty output")
	}
	expectedOwner, expectedRepo := expectedPRRepoOwnerName(expectedRepoURL)
	res := &PRResult{}

	// 1. Check marked PR result block emitted by sre-gitops-pr or harness.
	if beginIdx := strings.LastIndex(sanitized, prResultBlockBegin); beginIdx >= 0 {
		after := sanitized[beginIdx+len(prResultBlockBegin):]
		if endIdx := strings.LastIndex(after, prResultBlockEnd); endIdx >= 0 {
			block := strings.TrimSpace(after[:endIdx])
			candidate := &PRResult{}
			if parsePRJSONInto(block, candidate) && prResultMatchesExpectedRepo(candidate, expectedOwner, expectedRepo) {
				res = candidate
			}
		}
	}

	// 2. Scan lines for guardrail-proxy JSON response ({"url":..., "number":...}).
	if res.PRURL == "" && !res.SkippedClosed {
		lines := strings.Split(sanitized, "\n")
		for i := len(lines) - 1; i >= 0; i-- {
			line := strings.TrimSpace(lines[i])
			if strings.HasPrefix(line, "{") && strings.HasSuffix(line, "}") {
				candidate := &PRResult{}
				if parsePRJSONInto(line, candidate) && prResultMatchesExpectedRepo(candidate, expectedOwner, expectedRepo) {
					res = candidate
					break
				}
			}
		}
	}

	// 3. Fallback: scan for GitHub PR URL in plain text output.
	if res.PRURL == "" && !res.SkippedClosed {
		matches := githubPRURLPattern.FindAllStringSubmatch(sanitized, -1)
		for i := len(matches) - 1; i >= 0; i-- {
			candidate := matches[i]
			if expectedOwner != "" && expectedRepo != "" &&
				(!strings.EqualFold(candidate[1], expectedOwner) || !strings.EqualFold(candidate[2], expectedRepo)) {
				continue
			}
			res.PRURL = candidate[0]
			if num, err := strconv.Atoi(candidate[3]); err == nil {
				res.PRNumber = num
			}
			break
		}
	}

	if res.PRURL == "" && !res.SkippedClosed {
		return nil, errors.New("agent PR job completed without creating or referencing a pull request")
	}
	if res.Summary == "" {
		if res.SkippedClosed {
			res.Summary = "Skipped reopening a PR previously closed by a human reviewer"
		} else {
			res.Summary = fmt.Sprintf("Opened PR #%d: %s", res.PRNumber, res.PRURL)
		}
	}
	return res, nil
}

func expectedPRRepoOwnerName(repoURL string) (string, string) {
	trimmed := strings.TrimSpace(repoURL)
	if trimmed == "" {
		return "", ""
	}
	if strings.HasPrefix(trimmed, "git@") {
		if colon := strings.Index(trimmed, ":"); colon >= 0 {
			trimmed = trimmed[colon+1:]
		}
	}
	owner, repo, err := parseOwnerRepo(trimmed)
	if err != nil {
		return "", ""
	}
	return owner, repo
}

func prResultMatchesExpectedRepo(res *PRResult, expectedOwner, expectedRepo string) bool {
	if res == nil {
		return false
	}
	if expectedOwner == "" || expectedRepo == "" {
		return true
	}
	if strings.TrimSpace(res.PRURL) == "" {
		return res.SkippedClosed
	}
	m := githubPRURLPattern.FindStringSubmatch(strings.TrimSpace(res.PRURL))
	if len(m) != 4 {
		return false
	}
	return strings.EqualFold(m[1], expectedOwner) && strings.EqualFold(m[2], expectedRepo)
}

func parsePRJSONInto(raw string, dst *PRResult) bool {
	var payload struct {
		URL           string `json:"url"`
		HTMLURL       string `json:"html_url"`
		PRURL         string `json:"pr_url"`
		Number        int    `json:"number"`
		PRNumber      int    `json:"pr_number"`
		Branch        string `json:"branch"`
		Head          string `json:"head"`
		RepoKey       string `json:"repo_key"`
		Repo          string `json:"repo"`
		Draft         bool   `json:"draft"`
		Reused        bool   `json:"reused"`
		SkippedClosed bool   `json:"skipped_closed"`
		AutoMerged    bool   `json:"auto_merged"`
		Summary       string `json:"summary"`
		Error         string `json:"error"`
	}
	if err := json.Unmarshal([]byte(raw), &payload); err != nil {
		return false
	}
	urlStr := firstNonEmptyPR(payload.PRURL, payload.HTMLURL, payload.URL)
	if urlStr == "" && !payload.SkippedClosed {
		return false
	}
	if urlStr != "" {
		dst.PRURL = urlStr
	}
	if payload.PRNumber > 0 {
		dst.PRNumber = payload.PRNumber
	} else if payload.Number > 0 {
		dst.PRNumber = payload.Number
	}
	if dst.PRNumber == 0 && dst.PRURL != "" {
		if m := githubPRURLPattern.FindStringSubmatch(dst.PRURL); len(m) == 4 {
			if num, err := strconv.Atoi(m[3]); err == nil {
				dst.PRNumber = num
			}
		}
	}
	if b := firstNonEmptyPR(payload.Branch, payload.Head); b != "" {
		dst.Branch = b
	}
	if r := firstNonEmptyPR(payload.RepoKey, payload.Repo); r != "" {
		dst.RepoKey = r
	}
	dst.Draft = payload.Draft
	dst.Reused = payload.Reused
	dst.SkippedClosed = payload.SkippedClosed
	dst.AutoMerged = payload.AutoMerged
	if s := firstNonEmptyPR(payload.Summary, payload.Error); s != "" {
		dst.Summary = s
	}
	return true
}

func firstNonEmptyPR(vals ...string) string {
	for _, v := range vals {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return ""
}
