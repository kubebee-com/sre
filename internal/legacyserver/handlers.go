package legacyserver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"os"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/kubebee-com/sre/pkg/agentharness"
	"github.com/kubebee-com/sre/pkg/alertmanager"
	"github.com/kubebee-com/sre/pkg/buildinfo"
	"github.com/kubebee-com/sre/pkg/falco"
	"github.com/kubebee-com/sre/pkg/notifier"
	"github.com/kubebee-com/sre/pkg/remediation"
	"github.com/kubebee-com/sre/pkg/sanitizer"
	"github.com/kubebee-com/sre/pkg/scanner"
	"github.com/kubebee-com/sre/pkg/scanplan"
	"github.com/kubebee-com/sre/pkg/triage"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
)

const statusClientClosedRequest = 499

var serverQueryableResourceKinds = map[string]struct{}{
	"pod": {}, "service": {}, "configmap": {}, "persistentvolumeclaim": {},
	"deployment": {}, "statefulset": {}, "daemonset": {}, "replicaset": {},
	"job": {}, "cronjob": {}, "ingress": {}, "networkpolicy": {},
	"horizontalpodautoscaler": {}, "poddisruptionbudget": {}, "node": {},
}

func canonicalServerResourceKind(kind string) string {
	kind = strings.ToLower(strings.TrimSpace(kind))
	if slash := strings.LastIndexByte(kind, '/'); slash >= 0 {
		kind = kind[slash+1:]
	}
	switch kind {
	case "pods":
		return "pod"
	case "services":
		return "service"
	case "configmaps":
		return "configmap"
	case "persistentvolumeclaims", "pvc", "pvcs":
		return "persistentvolumeclaim"
	case "deployments":
		return "deployment"
	case "statefulsets":
		return "statefulset"
	case "daemonsets":
		return "daemonset"
	case "replicasets":
		return "replicaset"
	case "jobs":
		return "job"
	case "cronjobs":
		return "cronjob"
	case "ingresses":
		return "ingress"
	case "networkpolicies", "netpol", "netpols":
		return "networkpolicy"
	case "hpa", "horizontalpodautoscalers":
		return "horizontalpodautoscaler"
	case "pdb", "poddisruptionbudgets":
		return "poddisruptionbudget"
	case "nodes":
		return "node"
	case "secret", "secrets", "secretlist":
		return "secret"
	default:
		return kind
	}
}

func validateServerQueryableKind(kind string) error {
	canonical := canonicalServerResourceKind(kind)
	if canonical == "secret" {
		return scanner.ErrSecretResource
	}
	if _, ok := serverQueryableResourceKinds[canonical]; !ok {
		return fmt.Errorf("resource kind %q is not queryable", strings.TrimSpace(kind))
	}
	return nil
}

type StatusResponse struct {
	OpenAIProvider          string            `json:"openai_provider"`
	LastScan                time.Time         `json:"last_scan"`
	ActiveIssuesCount       int               `json:"active_issues_count"`
	RawActiveIssuesCount    int               `json:"raw_active_issues_count,omitempty"`
	FoldedCategoriesCount   int               `json:"folded_categories_count,omitempty"`
	PendingProposalsCount   int               `json:"pending_proposals_count"`
	CompletedProposalsCount int               `json:"completed_proposals_count"`
	Version                 string            `json:"version"`
	ErrorCounts             map[string]uint64 `json:"error_counts"`
	TokenUsage              TokenUsageStatus  `json:"token_usage"`
	Settings                StatusSettings    `json:"settings"`
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	s.mu.RLock()
	lastScan := s.lastScan
	s.mu.RUnlock()
	rawIssues := s.issueSnapshot()
	foldedIssues := scanner.FoldIssues(rawIssues)
	categorySummaries := scanner.SummarizeCategories(rawIssues)
	issuesCount := len(foldedIssues)

	var proposals []*remediation.Proposal
	if s.engine != nil {
		var err error
		proposals, err = s.engine.ListProposalsWithError()
		if err != nil {
			s.writeError(w, http.StatusServiceUnavailable, "proposal storage unavailable")
			return
		}
	}
	pendingCount := 0
	completedCount := 0
	for _, p := range proposals {
		if p.Status == remediation.StatusPending {
			pendingCount++
		} else if p.Status == remediation.StatusCompleted {
			completedCount++
		}
	}

	redactor := s.currentRedactor()
	providerName := ""
	if s.triage != nil {
		providerName = redactor.SanitizeText(s.triage.Name())
	}
	errorCounts := s.statusErrorSnapshot()
	resp := StatusResponse{
		OpenAIProvider:          providerName,
		LastScan:                lastScan,
		ActiveIssuesCount:       issuesCount,
		RawActiveIssuesCount:    len(rawIssues),
		FoldedCategoriesCount:   len(categorySummaries),
		PendingProposalsCount:   pendingCount,
		CompletedProposalsCount: completedCount,
		Version:                 buildinfo.String(),
		ErrorCounts:             errorCounts,
		TokenUsage:              s.tokenUsageStatus(),
		Settings:                s.statusSettings(),
	}

	s.writeStatusJSON(w, http.StatusOK, resp)
}

func (s *Server) writeStatusJSON(w http.ResponseWriter, status int, response StatusResponse) {
	redactor := s.currentRedactor()
	response.OpenAIProvider = redactor.SanitizeText(response.OpenAIProvider)
	response.Version = redactor.SanitizeText(response.Version)
	settings := response.Settings
	for index := range settings.AllowedOrigins {
		settings.AllowedOrigins[index] = redactor.SanitizeURL(settings.AllowedOrigins[index])
	}
	response.Settings = settings
	payload, err := json.Marshal(response)
	if err != nil {
		writeErrorWithRedactor(w, http.StatusInternalServerError, "response serialization failed", redactor)
		return
	}
	if s.maxResponseBytes > 0 && int64(len(payload)) > s.maxResponseBytes {
		s.writeError(w, http.StatusRequestEntityTooLarge, "response body too large")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, string(payload))
	_, _ = io.WriteString(w, "\n")
}

func (s *Server) statusErrorSnapshot() map[string]uint64 {
	if s == nil {
		return map[string]uint64{}
	}
	s.statusMetricsMu.Lock()
	defer s.statusMetricsMu.Unlock()
	counts := make(map[string]uint64, len(s.statusErrorCounts))
	for code, count := range s.statusErrorCounts {
		counts[code] = count
	}
	if s.metrics != nil {
		for source, count := range s.metrics.Snapshot().ErrorCounts {
			counts[source] += count
		}
	}
	if s.engine != nil {
		counts["remediation_persistence"] = s.engine.PersistenceErrors()
	}
	return counts
}

func (s *Server) tokenUsageStatus() TokenUsageStatus {
	if s.metrics != nil {
		snapshot := s.metrics.Snapshot()
		if snapshot.ProviderUsageSeen {
			return TokenUsageStatus{
				InputTokens:  snapshot.InputTokens,
				OutputTokens: snapshot.OutputTokens,
				TotalTokens:  snapshot.TotalTokens,
				Estimated:    false,
			}
		}
	}
	input := s.inputTokens.Load()
	output := s.outputTokens.Load()
	return TokenUsageStatus{InputTokens: input, OutputTokens: output, TotalTokens: input + output, Estimated: true}
}

func (s *Server) statusSettings() StatusSettings {
	origins := make([]string, 0, len(s.allowedOrigins))
	for origin := range s.allowedOrigins {
		if origin != "*" {
			origins = append(origins, origin)
		}
	}
	slices.Sort(origins)
	settings := StatusSettings{
		APITokenRequired:          s.authenticator != nil && s.authenticator.enabled,
		AllowedOrigins:            origins,
		MaxRequestBytes:           s.maxBodyBytes,
		MaxResponseBytes:          s.maxResponseBytes,
		RequestsPerMinute:         s.requestsPerMinute,
		RequestBurst:              s.requestBurst,
		ReadinessManaged:          s.readiness != nil,
		OpenAIProvider:            s.runtime.OpenAIProvider,
		OpenAIMode:                s.runtime.OpenAIMode,
		OpenAIWireAPI:             s.runtime.OpenAIWireAPI,
		OpenAIModel:               s.runtime.OpenAIModel,
		OpenAIAPIEndpointDisplay:  s.runtime.OpenAIAPIEndpointDisplay,
		ScanInterval:              s.runtime.ScanInterval,
		ScanJitter:                s.runtime.ScanJitter,
		EventDrivenScanning:       s.runtime.EventDrivenScanning,
		EventQueueCapacity:        s.runtime.EventQueueCapacity,
		EventDebounce:             s.runtime.EventDebounce,
		CacheEnabled:              s.runtime.CacheEnabled,
		CacheConfigured:           s.runtime.CacheConfigured,
		AlertmanagerConfigured:    s.runtime.AlertmanagerConfigured,
		AgentSolverEnabled:        s.agentSolver != nil || s.runtime.AgentSolverEnabled,
		AgentSolverDefaultHarness: s.runtime.AgentSolverDefaultHarness,
		AgentSolverRuntimeClass:   s.runtime.AgentSolverRuntimeClass,
		AgentSolverMode:           s.runtime.AgentSolverMode,
		AgentSolverAutoPREnabled:  s.runtime.AgentSolverAutoPREnabled,
		AgentSolverAutoPRDraft:    s.runtime.AgentSolverAutoPRDraft,
		AgentSolverReposCount:     s.runtime.AgentSolverReposCount,
	}
	if s.agentSolver != nil {
		cfg := s.agentSolver.Config().Normalized()
		settings.AgentSolverEnabled = true
		settings.AgentSolverDefaultHarness = string(cfg.DefaultHarness)
		settings.AgentSolverRuntimeClass = cfg.RuntimeClassName
		settings.AgentSolverMode = string(cfg.SandboxMode)
		settings.AgentSolverAutoPREnabled = cfg.AutoPREnabled
		settings.AgentSolverAutoPRDraft = cfg.AutoPRDraft
		settings.AgentSolverReposCount = len(cfg.EffectiveRepos())
		harnesses := make([]string, 0, len(cfg.AllowedHarnesses))
		for _, h := range cfg.AllowedHarnesses {
			harnesses = append(harnesses, string(h))
		}
		settings.AgentSolverHarnesses = harnesses
	} else if settings.AgentSolverEnabled {
		settings.AgentSolverHarnesses = []string{string(agentharness.HarnessCodex), string(agentharness.HarnessAgy)}
	}
	if s.notifier != nil {
		settings.WebhookConfigured = s.notifier.HasWebhookURL()
	}
	if s.bark != nil {
		settings.BarkConfigured = s.bark.HasBarkConfig()
		settings.BarkURLDisplay = s.bark.MaskedURL()
		settings.BarkServerURLDisplay = s.bark.PreconfiguredServerURL()
		settings.BarkProxyURLDisplay = s.bark.MaskedProxyURL()
		settings.BarkTargets = s.bark.MaskedTargets()
		group, sound, encrypted, allowedHTTPS, allowedInternal := s.bark.Settings()
		settings.BarkGroup = group
		settings.BarkSound = sound
		settings.BarkEncrypted = encrypted
		settings.BarkAllowedHTTPSHosts = allowedHTTPS
		settings.BarkAllowedInternalHosts = allowedInternal
	}
	return settings
}

func (s *Server) handleListIssues(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	ns := r.URL.Query().Get("namespace")
	severity := r.URL.Query().Get("severity")
	category := r.URL.Query().Get("category")
	group := r.URL.Query().Get("group")
	rawView := strings.EqualFold(r.URL.Query().Get("folded"), "false") || strings.EqualFold(r.URL.Query().Get("raw"), "true")

	matched := make([]*scanner.Issue, 0)
	for _, issue := range s.issueSnapshot() {
		if issue == nil {
			continue
		}
		if ns != "" && issue.Namespace != ns {
			continue
		}
		if severity != "" && string(issue.Severity) != severity {
			continue
		}
		if category != "" && string(issue.Category) != category {
			continue
		}
		issueGroup := issue.Group
		if issueGroup == "" {
			issueGroup = scanner.ResolveFindingGroup(issue.Category)
		}
		if group != "" && !strings.EqualFold(string(issueGroup), group) {
			continue
		}
		matched = append(matched, issue)
	}
	if !rawView {
		matched = scanner.FoldIssues(matched)
	}

	redactor := s.currentRedactor()
	filtered := make([]*scanner.SanitizedIssue, 0, len(matched))
	for _, issue := range matched {
		filtered = append(filtered, scanner.SanitizeIssueWithRedactor(issue, redactor))
	}

	s.writeJSON(w, http.StatusOK, filtered)
}

func (s *Server) handleListIssueCategories(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	ns := r.URL.Query().Get("namespace")
	severity := r.URL.Query().Get("severity")
	group := r.URL.Query().Get("group")

	matched := make([]*scanner.Issue, 0)
	for _, issue := range s.issueSnapshot() {
		if issue == nil {
			continue
		}
		if ns != "" && issue.Namespace != ns {
			continue
		}
		if severity != "" && string(issue.Severity) != severity {
			continue
		}
		issueGroup := issue.Group
		if issueGroup == "" {
			issueGroup = scanner.ResolveFindingGroup(issue.Category)
		}
		if group != "" && !strings.EqualFold(string(issueGroup), group) {
			continue
		}
		matched = append(matched, issue)
	}
	redactor := s.currentRedactor()
	summaries := scanner.SummarizeCategories(matched)
	for index := range summaries {
		for nsIdx, itemNS := range summaries[index].Namespaces {
			summaries[index].Namespaces[nsIdx] = redactor.SanitizeText(itemNS)
		}
	}
	s.writeJSON(w, http.StatusOK, summaries)
}

func (s *Server) handleListProposals(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	statusFilter := r.URL.Query().Get("status")
	groupFilter := r.URL.Query().Get("group")
	dedupParam := r.URL.Query().Get("dedup")
	dedup := dedupParam != "false"

	if s.engine == nil {
		s.writeError(w, http.StatusServiceUnavailable, "remediation engine unavailable")
		return
	}
	all, err := s.engine.ListProposalsWithError()
	if err != nil {
		s.writeError(w, http.StatusServiceUnavailable, "proposal storage unavailable")
		return
	}

	sorted := append([]*remediation.Proposal(nil), all...)
	sort.SliceStable(sorted, func(i, j int) bool {
		return sorted[i].CreatedAt.After(sorted[j].CreatedAt)
	})

	seenIssues := make(map[string]bool)
	var filtered []*remediation.SanitizedProposal
	for _, p := range sorted {
		if statusFilter != "" && string(p.Status) != statusFilter {
			continue
		}
		if groupFilter != "" && !strings.EqualFold(p.Group, groupFilter) {
			continue
		}
		if dedup {
			dedupKey := p.IssueID
			if dedupKey == "" {
				dedupKey = p.Namespace + "/" + p.Kind + "/" + p.Name
			}
			if seenIssues[dedupKey] {
				continue
			}
			seenIssues[dedupKey] = true
		}
		filtered = append(filtered, s.sanitizeProposalResponse(p))
	}
	if filtered == nil {
		filtered = make([]*remediation.SanitizedProposal, 0)
	}
	s.writeJSON(w, http.StatusOK, filtered)
}

func (s *Server) handleAudit(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if s.engine == nil {
		s.writeError(w, http.StatusServiceUnavailable, "remediation engine unavailable")
		return
	}
	proposalID := strings.TrimSpace(r.URL.Query().Get("proposal_id"))
	events, err := s.engine.ListAuditEvents(proposalID)
	if err != nil {
		s.writeError(w, http.StatusInternalServerError, "audit history unavailable")
		return
	}
	s.writeJSON(w, http.StatusOK, events)
}

func (s *Server) handleIssueAction(w http.ResponseWriter, r *http.Request) {
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	// Expected: /api/issues/{id}/solve
	if len(parts) != 4 || parts[3] != "solve" {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if s.agentSolver == nil {
		s.writeError(w, http.StatusServiceUnavailable, "AI agent solver is not enabled (set SRE_AGENT_SOLVER_ENABLED=true)")
		return
	}
	if s.engine == nil {
		s.writeError(w, http.StatusServiceUnavailable, "remediation engine unavailable")
		return
	}
	actor := requestActor(s, r)
	if actor == "" {
		s.writeError(w, http.StatusUnauthorized, "authenticated actor is required")
		return
	}

	var req struct {
		Harness string `json:"harness"`
	}
	if r.ContentLength != 0 {
		if !requireJSONContentType(w, r) {
			return
		}
		if !decodeJSON(w, r, &req) {
			return
		}
	}

	harness, err := s.agentSolver.Config().ResolveHarness(req.Harness)
	if err != nil {
		s.writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	issueID := parts[2]
	issue := s.findActiveIssueByID(issueID)
	if issue == nil {
		s.writeError(w, http.StatusNotFound, "issue not found")
		return
	}

	extendAgentWriteDeadline(w, s.agentSolver)
	solution, err := s.agentSolver.CreateSolution(r.Context(), issue, harness)
	if err != nil {
		s.writeError(w, http.StatusBadGateway, s.currentRedactor().SanitizeText(err.Error()))
		return
	}
	diagnosis := solution.ToDiagnosis(issue)
	proposal, err := s.engine.CreateProposalForActor(issue, diagnosis, actor)
	if err != nil {
		s.writeError(w, http.StatusConflict, s.currentRedactor().SanitizeText(err.Error()))
		return
	}
	s.writeJSON(w, http.StatusCreated, s.sanitizeProposalResponse(proposal))
}

func (s *Server) findActiveIssueByID(id string) *scanner.Issue {
	id = strings.TrimSpace(id)
	if id == "" {
		return nil
	}
	raw := s.issueSnapshot()
	for _, issue := range scanner.FoldIssues(raw) {
		if issue != nil && issue.ID == id {
			return issue
		}
	}
	for _, issue := range raw {
		if issue != nil && issue.ID == id {
			return issue
		}
	}
	return nil
}

func (s *Server) handleProposalAction(w http.ResponseWriter, r *http.Request) {
	if s.engine == nil {
		s.writeError(w, http.StatusServiceUnavailable, "remediation engine unavailable")
		return
	}
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	// Expected: /api/proposals/{id} or /api/proposals/{id}/{action}
	if len(parts) == 3 {
		if r.Method != http.MethodGet {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		s.handleGetProposalDetail(w, r, parts[2])
		return
	}
	if len(parts) != 4 {
		http.NotFound(w, r)
		return
	}

	id := parts[2]
	action := parts[3]

	switch action {
	case "approve":
		if r.Method != http.MethodPost {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		user := requestActor(s, r)
		if user == "" {
			s.writeError(w, http.StatusUnauthorized, "authenticated actor is required")
			return
		}
		proposal, err := s.engine.Approve(r.Context(), id, user)
		if err != nil {
			status := http.StatusBadRequest
			if errors.Is(err, remediation.ErrActorRequired) {
				status = http.StatusUnauthorized
			} else if errors.Is(err, remediation.ErrStalePrecondition) || errors.Is(err, remediation.ErrMissingPrecondition) {
				status = http.StatusConflict
			}
			s.writeError(w, status, err.Error())
			return
		}
		s.writeJSON(w, http.StatusOK, s.sanitizeProposalResponse(proposal))

	case "reject":
		if r.Method != http.MethodPost {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if !requireJSONContentType(w, r) {
			return
		}
		var req struct {
			Reason string `json:"reason"`
		}
		if !decodeJSON(w, r, &req) {
			return
		}
		user := requestActor(s, r)
		if user == "" {
			s.writeError(w, http.StatusUnauthorized, "authenticated actor is required")
			return
		}
		proposal, err := s.engine.Reject(id, user, req.Reason)
		if err != nil {
			s.writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		s.writeJSON(w, http.StatusOK, s.sanitizeProposalResponse(proposal))

	case "suggest":
		s.handleSuggestProposal(w, r, id)

	case "ignore":
		s.handleIgnoreProposal(w, r, id)

	default:
		http.NotFound(w, r)
	}
}

func (s *Server) handleGetProposalDetail(w http.ResponseWriter, r *http.Request, id string) {
	proposal, ok := s.engine.GetProposal(id)
	if !ok || proposal == nil {
		s.writeError(w, http.StatusNotFound, "proposal not found")
		return
	}

	redactor := s.currentRedactor()
	sanitizedProposal := s.sanitizeProposalResponse(proposal)
	matchedIssue := s.findIssueForProposal(proposal)
	var sanitizedIssue *scanner.SanitizedIssue
	if matchedIssue != nil {
		sanitizedIssue = scanner.SanitizeIssueWithRedactor(matchedIssue, redactor)
	}

	evidence := map[string]interface{}{
		"target": fmt.Sprintf("%s/%s/%s", proposal.Namespace, proposal.Kind, proposal.Name),
	}
	if sanitizedIssue != nil {
		evidence["details"] = sanitizedIssue.Details
		evidence["logs_snippet"] = sanitizedIssue.LogsSnippet
		evidence["events"] = sanitizedIssue.Events
		evidence["spec_snippet"] = sanitizedIssue.SpecSnippet
		evidence["affected_resources"] = sanitizedIssue.AffectedResources
		evidence["occurrence_count"] = sanitizedIssue.OccurrenceCount
		evidence["docs_url"] = sanitizedIssue.DocsURL
		evidence["analyzer_names"] = sanitizedIssue.AnalyzerNames
		evidence["first_observed"] = sanitizedIssue.FirstObserved
		evidence["last_observed"] = sanitizedIssue.LastObserved
		evidence["fold_key"] = sanitizedIssue.FoldKey
	}

	diffPlan := map[string]interface{}{}
	if sanitizedProposal.Diagnosis != nil {
		d := sanitizedProposal.Diagnosis
		diffPlan["summary"] = d.Summary
		diffPlan["root_cause"] = d.RootCause
		diffPlan["severity"] = d.Severity
		diffPlan["action_type"] = d.ActionType
		diffPlan["remediation_plan"] = d.RemediationPlan
		diffPlan["proposed_command"] = d.ProposedCommand
		diffPlan["proposed_commands"] = d.ProposedCommands
		diffPlan["gitops_patch"] = d.GitOpsPatch
		diffPlan["target_image"] = d.TargetImage
		diffPlan["target_version"] = d.TargetVersion
		diffPlan["target_replicas"] = d.TargetReplicas
		diffPlan["verification_plan"] = d.VerificationPlan
		diffPlan["rollback_plan"] = d.RollbackPlan
		diffPlan["agent_harness"] = d.AgentHarness
		diffPlan["sandbox_runtime"] = d.SandboxRuntime
		diffPlan["provider_name"] = d.ProviderName
		diffPlan["confidence_score"] = d.ConfidenceScore
		diffPlan["agent_job_name"] = d.AgentJobName
	}

	auditEvents, _ := s.engine.ListAuditEvents(proposal.ID)
	redactedAudit := make([]remediation.AuditEvent, 0, len(auditEvents))
	for _, ev := range auditEvents {
		ev.Actor = redactor.SanitizeText(ev.Actor)
		ev.Reason = redactor.SanitizeText(ev.Reason)
		ev.Message = redactor.SanitizeText(ev.Message)
		redactedAudit = append(redactedAudit, ev)
	}

	actions := map[string]bool{
		"can_approve": proposal.Status == remediation.StatusPending,
		"can_suggest": proposal.Status == remediation.StatusPending || proposal.Status == remediation.StatusRejected,
		"can_ignore":  proposal.Status != remediation.StatusExecuting && proposal.Status != remediation.StatusIgnored,
		"can_reject":  proposal.Status == remediation.StatusPending,
	}

	s.writeJSON(w, http.StatusOK, map[string]interface{}{
		"proposal":     sanitizedProposal,
		"issue":        sanitizedIssue,
		"evidence":     evidence,
		"diff_plan":    diffPlan,
		"audit_events": redactedAudit,
		"actions":      actions,
	})
}

func (s *Server) findIssueForProposal(proposal *remediation.Proposal) *scanner.Issue {
	if proposal == nil {
		return nil
	}
	if issue := s.findActiveIssueByID(proposal.IssueID); issue != nil {
		return issue
	}
	for _, issue := range s.issueSnapshot() {
		if issue == nil {
			continue
		}
		if issue.Namespace == proposal.Namespace && issue.Kind == proposal.Kind && issue.Name == proposal.Name {
			if proposal.Category == "" || string(issue.Category) == proposal.Category {
				return issue
			}
		}
	}
	return nil
}

func (s *Server) handleSuggestProposal(w http.ResponseWriter, r *http.Request, id string) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !requireJSONContentType(w, r) {
		return
	}
	var req struct {
		Guidance string `json:"guidance"`
		Harness  string `json:"harness"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	guidance := strings.TrimSpace(req.Guidance)
	if guidance == "" {
		s.writeError(w, http.StatusBadRequest, "suggestion guidance is required")
		return
	}
	if utf8.RuneCountInString(guidance) > 4096 {
		s.writeError(w, http.StatusBadRequest, "suggestion guidance exceeds maximum length")
		return
	}
	resolvedHarness := strings.TrimSpace(req.Harness)
	if resolvedHarness != "" && s.agentSolver != nil {
		h, err := s.agentSolver.Config().ResolveHarness(resolvedHarness)
		if err != nil {
			s.writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		resolvedHarness = string(h)
	}
	actor := requestActor(s, r)
	if actor == "" {
		s.writeError(w, http.StatusUnauthorized, "authenticated actor is required")
		return
	}

	proposal, err := s.engine.SuggestAction(id, actor, guidance)
	if err != nil {
		status := http.StatusBadRequest
		switch {
		case errors.Is(err, remediation.ErrActorRequired):
			status = http.StatusUnauthorized
		case errors.Is(err, remediation.ErrProposalNotFound):
			status = http.StatusNotFound
		case errors.Is(err, remediation.ErrProposalExpired), errors.Is(err, remediation.ErrInvalidTransition), errors.Is(err, remediation.ErrStalePrecondition):
			status = http.StatusConflict
		}
		s.writeError(w, status, s.currentRedactor().SanitizeText(err.Error()))
		return
	}

	reInvestigated := false
	if s.reSolveProposal != nil {
		extendAgentWriteDeadline(w, s.agentSolver)
		if err := s.reSolveProposal(r.Context(), id, guidance, resolvedHarness, actor); err != nil {
			s.writeOperationError(w, r, http.StatusBadGateway, s.currentRedactor().SanitizeText(err.Error()), err)
			return
		}
		reInvestigated = true
		if latest, ok := s.engine.GetProposal(id); ok && latest != nil {
			proposal = latest
		}
	}

	s.writeJSON(w, http.StatusOK, map[string]interface{}{
		"proposal":                   s.sanitizeProposalResponse(proposal),
		"re_investigation_triggered": reInvestigated,
		"message":                    "Suggestion captured and AI re-investigation queued",
	})
}

func (s *Server) handleIgnoreProposal(w http.ResponseWriter, r *http.Request, id string) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Reason     string `json:"reason"`
		TTL        string `json:"ttl"`
		TTLSeconds int64  `json:"ttl_seconds"`
	}
	if r.ContentLength != 0 {
		if !requireJSONContentType(w, r) {
			return
		}
		if !decodeJSON(w, r, &req) {
			return
		}
	}
	var ttlDuration time.Duration
	if strings.TrimSpace(req.TTL) != "" {
		parsed, err := time.ParseDuration(strings.TrimSpace(req.TTL))
		if err != nil || parsed < 0 {
			s.writeError(w, http.StatusBadRequest, "invalid ignore ttl duration")
			return
		}
		ttlDuration = parsed
	} else if req.TTLSeconds < 0 {
		s.writeError(w, http.StatusBadRequest, "ignore ttl_seconds must not be negative")
		return
	} else if req.TTLSeconds > 0 {
		ttlDuration = time.Duration(req.TTLSeconds) * time.Second
	}

	reason := strings.TrimSpace(req.Reason)
	if utf8.RuneCountInString(reason) > 1024 {
		s.writeError(w, http.StatusBadRequest, "ignore reason exceeds maximum length")
		return
	}
	actor := requestActor(s, r)
	if actor == "" {
		s.writeError(w, http.StatusUnauthorized, "authenticated actor is required")
		return
	}

	proposal, err := s.engine.Ignore(id, actor, reason, ttlDuration)
	if err != nil {
		status := http.StatusBadRequest
		switch {
		case errors.Is(err, remediation.ErrActorRequired):
			status = http.StatusUnauthorized
		case errors.Is(err, remediation.ErrProposalNotFound):
			status = http.StatusNotFound
		case errors.Is(err, remediation.ErrInvalidTransition), errors.Is(err, remediation.ErrStalePrecondition):
			status = http.StatusConflict
		}
		s.writeError(w, status, s.currentRedactor().SanitizeText(err.Error()))
		return
	}

	s.writeJSON(w, http.StatusOK, map[string]interface{}{
		"proposal":            s.sanitizeProposalResponse(proposal),
		"suppressed":          true,
		"suppression_rule_id": proposal.SuppressionRuleID,
	})
}

func (s *Server) handleSuppressions(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if s.engine == nil {
		s.writeError(w, http.StatusServiceUnavailable, "remediation engine unavailable")
		return
	}
	rules, err := s.engine.ListSuppressions()
	if err != nil {
		s.writeError(w, http.StatusServiceUnavailable, "suppression storage unavailable")
		return
	}
	redactor := s.currentRedactor()
	sanitized := make([]*remediation.SuppressionRule, 0, len(rules))
	for _, rule := range rules {
		if rule == nil {
			continue
		}
		copyRule := *rule
		copyRule.ControllerKey = redactor.SanitizeText(copyRule.ControllerKey)
		copyRule.Namespace = redactor.SanitizeText(copyRule.Namespace)
		copyRule.Name = redactor.SanitizeText(copyRule.Name)
		copyRule.Reason = redactor.SanitizeText(copyRule.Reason)
		copyRule.CreatedBy = redactor.SanitizeText(copyRule.CreatedBy)
		sanitized = append(sanitized, &copyRule)
	}
	s.writeJSON(w, http.StatusOK, sanitized)
}

func (s *Server) handleSuppressionAction(w http.ResponseWriter, r *http.Request) {
	if s.engine == nil {
		s.writeError(w, http.StatusServiceUnavailable, "remediation engine unavailable")
		return
	}
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	if len(parts) != 3 || parts[2] == "" {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodDelete {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	actor := requestActor(s, r)
	if actor == "" {
		s.writeError(w, http.StatusUnauthorized, "authenticated actor is required")
		return
	}
	id := parts[2]
	if err := s.engine.DeleteSuppression(id, actor); err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, remediation.ErrSuppressionNotFound) {
			status = http.StatusNotFound
		} else if errors.Is(err, remediation.ErrActorRequired) {
			status = http.StatusUnauthorized
		}
		s.writeError(w, status, s.currentRedactor().SanitizeText(err.Error()))
		return
	}
	s.writeJSON(w, http.StatusOK, map[string]interface{}{
		"status": "deleted",
		"id":     id,
	})
}

func (s *Server) handleTriggerScan(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	if s.scanner == nil {
		s.writeError(w, http.StatusServiceUnavailable, "scanner unavailable")
		return
	}
	ns := r.URL.Query().Get("namespace")
	extendWriteDeadline(w, scanplan.MaxScanTimeout)
	ctx, cancel := context.WithTimeout(r.Context(), scanplan.MaxScanTimeout)
	defer cancel()
	issues, err := s.scanner.Scan(ctx, ns)
	if err != nil {
		s.writeOperationError(w, r, http.StatusInternalServerError, "scan failed", err)
		return
	}

	s.UpdateScanResults(issues)
	s.writeJSON(w, http.StatusOK, map[string]interface{}{
		"message":         "Scan triggered successfully",
		"anomalies_found": len(issues),
		"timestamp":       time.Now(),
	})
}

// handleAllowlistedQueryResource is the versioned query boundary. The
// compatibility handler remains available to older in-package callers, but
// public registration must validate the resource kind before any backend call.
func (s *Server) handleAllowlistedQueryResource(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		s.writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if !requireJSONContentType(w, r) {
		return
	}
	var request queryRequest
	if !decodeJSON(w, r, &request) {
		return
	}
	if err := validateServerQueryableKind(request.Kind); err != nil {
		status := http.StatusBadRequest
		message := "invalid resource query"
		if errors.Is(err, scanner.ErrSecretResource) {
			status = http.StatusForbidden
			message = "resource cannot be queried"
		}
		s.writeError(w, status, message)
		return
	}
	if s.scanner == nil {
		s.writeError(w, http.StatusServiceUnavailable, "scanner unavailable")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	resource, err := s.scanner.QueryResource(ctx, request.Kind, request.Namespace, request.Name)
	if err != nil {
		status := http.StatusInternalServerError
		message := "resource query failed"
		switch {
		case errors.Is(err, scanner.ErrSecretResource), apierrors.IsForbidden(err):
			status = http.StatusForbidden
			message = "resource cannot be queried"
		case apierrors.IsUnauthorized(err):
			status = http.StatusUnauthorized
			message = "resource query is unauthorized"
		case apierrors.IsNotFound(err):
			status = http.StatusNotFound
			message = "resource was not found"
		case errors.Is(err, context.DeadlineExceeded), errors.Is(ctx.Err(), context.DeadlineExceeded):
			status = http.StatusGatewayTimeout
			message = "resource query timed out"
		case errors.Is(err, context.Canceled), errors.Is(ctx.Err(), context.Canceled):
			status = statusClientClosedRequest
			message = "resource query canceled"
		case queryInputError(err):
			status = http.StatusBadRequest
			message = "invalid resource query"
		}
		s.writeError(w, status, message)
		return
	}
	safeResource, err := scanner.SanitizeResourceForKind(request.Kind, resource, s.currentRedactor())
	if err != nil {
		s.writeError(w, http.StatusInternalServerError, "resource projection failed")
		return
	}
	s.writeJSON(w, http.StatusOK, map[string]interface{}{
		"schema_version": compatibilitySchemaVersion,
		"kind":           request.Kind,
		"name":           request.Name,
		"namespace":      request.Namespace,
		"resource":       safeResource,
	})
}

func (s *Server) handleValidatedVersionedScan(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		s.writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var request scanRequest
	if r.ContentLength != 0 && !decodeJSON(w, r, &request) {
		return
	}
	if s.scanner == nil {
		s.writeError(w, http.StatusServiceUnavailable, "scanner unavailable")
		return
	}
	for _, values := range [][]string{request.IncludeNamespaces, request.ExcludeNamespaces, request.Kinds, request.Names, request.Analyzers} {
		if len(values) > mcpMaxItems {
			s.writeError(w, http.StatusBadRequest, "scan request list exceeds limit")
			return
		}
		for _, value := range values {
			if err := validateMCPString("scan request", value); err != nil {
				s.writeError(w, http.StatusBadRequest, "scan request field exceeds limit")
				return
			}
		}
	}
	if err := validateMCPString("label selector", request.LabelSelector); err != nil {
		s.writeError(w, http.StatusBadRequest, "scan request field exceeds limit")
		return
	}
	plan, err := request.plan()
	if err != nil {
		s.writeError(w, http.StatusBadRequest, "invalid scan request")
		return
	}
	if plan.SchemaVersion == "" {
		plan.SchemaVersion = scanplan.SchemaVersion
	}
	known := make([]string, 0, mcpMaxItems)
	for _, info := range s.scanner.GetAnalyzers() {
		known = append(known, info.Name)
		if len(known) == mcpMaxItems {
			break
		}
	}
	if err := plan.Validate(known); err != nil {
		s.writeError(w, http.StatusBadRequest, "invalid scan request")
		return
	}
	scanTimeout := scanplan.MaxScanTimeout
	if plan.Timeout > 0 && plan.Timeout < scanTimeout {
		scanTimeout = plan.Timeout
	}
	extendWriteDeadline(w, scanTimeout)
	ctx, cancel := context.WithTimeout(r.Context(), scanTimeout)
	defer cancel()
	report, err := s.scanner.ScanWithPlan(ctx, plan)
	if err != nil {
		s.writeOperationError(w, r, http.StatusInternalServerError, "scan failed", err)
		return
	}
	if report == nil {
		s.writeError(w, http.StatusBadGateway, "scanner returned no report")
		return
	}
	s.UpdateScanResults(report.Issues)
	s.writeJSON(w, http.StatusOK, report)
}

// handleListAnalyzers returns the analyzer catalog with active issue counts.
func (s *Server) handleListAnalyzers(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	if s.scanner == nil {
		s.writeError(w, http.StatusServiceUnavailable, "scanner unavailable")
		return
	}
	analyzers := s.scanner.GetAnalyzers()

	issues := s.issueSnapshot()

	// Compute issue counts by resource kind
	for i := range analyzers {
		count := 0
		for _, issue := range issues {
			if issue == nil {
				continue
			}
			if strings.EqualFold(issue.Kind, analyzers[i].Resource) {
				count++
			}
		}
		analyzers[i].IssueCount = count
	}

	s.writeJSON(w, http.StatusOK, analyzerResponse(s.scanner, analyzers))
}

func analyzerResponse(source Scanner, analyzers []scanner.AnalyzerInfo) []interface{} {
	dynamicByName := make(map[string]scanner.DynamicAnalyzerInfo)
	if catalog, ok := source.(interface {
		DynamicAnalyzerInfos() []scanner.DynamicAnalyzerInfo
	}); ok {
		for _, info := range catalog.DynamicAnalyzerInfos() {
			dynamicByName[strings.ToLower(info.Name)] = info
		}
	}
	result := make([]interface{}, 0, len(analyzers))
	for _, info := range analyzers {
		if dynamic, ok := dynamicByName[strings.ToLower(info.Name)]; ok {
			dynamic.AnalyzerInfo = info
			result = append(result, dynamic)
			continue
		}
		result = append(result, info)
	}
	return result
}

// handleCleanPods lists current candidates and creates approval proposals for
// mutations. It never performs a direct delete from an HTTP request.
func (s *Server) handleCleanPods(w http.ResponseWriter, r *http.Request) {
	if s.scanner == nil {
		s.writeError(w, http.StatusServiceUnavailable, "scanner unavailable")
		return
	}
	cleaner := s.scanner.GetPodCleaner()
	if cleaner == nil {
		s.writeError(w, http.StatusInternalServerError, "Pod cleaner not initialized")
		return
	}

	switch r.Method {
	case http.MethodGet:
		ns := r.URL.Query().Get("namespace")
		pods, err := cleaner.ListCleanablePods(r.Context(), ns)
		if err != nil {
			s.writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		s.writeJSON(w, http.StatusOK, pods)

	case http.MethodPost:
		if !requireJSONContentType(w, r) {
			return
		}
		var req struct {
			Namespace string   `json:"namespace"`
			PodNames  []string `json:"pod_names"`
			DryRun    bool     `json:"dry_run"`
		}
		if !decodeJSON(w, r, &req) {
			return
		}

		if len(req.PodNames) == 0 {
			s.writeError(w, http.StatusBadRequest, "pod_names list cannot be empty")
			return
		}

		if req.DryRun {
			report, err := cleaner.CleanPods(r.Context(), req.Namespace, req.PodNames, true)
			if err != nil {
				s.writeError(w, http.StatusInternalServerError, err.Error())
				return
			}
			s.writeJSON(w, http.StatusOK, report)
			return
		}

		actor := requestActor(s, r)
		if actor == "" {
			s.writeError(w, http.StatusUnauthorized, "authenticated actor is required")
			return
		}
		candidates, err := cleaner.ListCleanablePods(r.Context(), req.Namespace)
		if err != nil {
			s.writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		byName := make(map[string]*scanner.CleanablePod, len(candidates))
		for _, candidate := range candidates {
			if _, exists := byName[candidate.Name]; exists {
				// An all-namespace request must identify a unique target. Requiring
				// namespace in that case avoids approving the wrong pod.
				byName[candidate.Name] = nil
				continue
			}
			byName[candidate.Name] = candidate
		}

		selected := make([]*scanner.CleanablePod, 0, len(req.PodNames))
		seen := make(map[string]struct{}, len(req.PodNames))
		for _, name := range req.PodNames {
			name = strings.TrimSpace(name)
			if name == "" {
				continue
			}
			if _, duplicate := seen[name]; duplicate {
				continue
			}
			seen[name] = struct{}{}
			candidate, ok := byName[name]
			if !ok || candidate == nil {
				s.writeError(w, http.StatusConflict, "one or more requested pods are not currently eligible for cleanup")
				return
			}
			selected = append(selected, candidate)
		}
		if len(selected) == 0 {
			s.writeError(w, http.StatusBadRequest, "pod_names list cannot be empty")
			return
		}

		proposals := make([]*remediation.Proposal, 0, len(selected))
		for _, candidate := range selected {
			issue := &scanner.Issue{
				ID:                    fmt.Sprintf("cleanup-%s-%s-%s", candidate.Namespace, candidate.Name, candidate.TargetUID),
				Namespace:             candidate.Namespace,
				Kind:                  "Pod",
				Name:                  candidate.Name,
				TargetUID:             candidate.TargetUID,
				TargetResourceVersion: candidate.TargetResourceVersion,
				Severity:              scanner.SeverityMedium,
				Category:              scanner.CategoryPodFailed,
				Summary:               fmt.Sprintf("Pod %s is eligible for authorized cleanup", candidate.Name),
				Details:               fmt.Sprintf("Current cleanup reason: %s", candidate.Reason),
				FirstObserved:         time.Now().UTC(),
				LastObserved:          time.Now().UTC(),
			}
			diagnosis := &triage.Diagnosis{
				IssueID:         issue.ID,
				Summary:         issue.Summary,
				RootCause:       issue.Details,
				Severity:        issue.Severity,
				RemediationPlan: "Delete the currently eligible pod only after human approval and target precondition checks.",
				ActionType:      triage.ActionCleanupPods,
				ProposedCommand: fmt.Sprintf("kubectl delete pod %s -n %s", candidate.Name, candidate.Namespace),
				ConfidenceScore: 1,
				ProviderName:    "cleanup-policy",
			}
			if s.engine == nil {
				s.writeError(w, http.StatusServiceUnavailable, "remediation engine unavailable")
				return
			}
			proposal, err := s.engine.CreateProposalForActor(issue, diagnosis, actor)
			if err != nil {
				s.writeError(w, http.StatusConflict, "cleanup proposal could not be created")
				return
			}
			proposals = append(proposals, proposal)
		}
		candidateNames := make([]string, 0, len(selected))
		for _, candidate := range selected {
			candidateNames = append(candidateNames, candidate.Name)
		}
		s.writeJSON(w, http.StatusAccepted, map[string]interface{}{
			"candidate_pods": candidateNames,
			"proposals":      s.sanitizeProposalResponses(proposals),
		})

	default:
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
	}
}

// handleChat handles conversational interaction with SRE AI
func (s *Server) handleChat(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !requireJSONContentType(w, r) {
		return
	}

	var req struct {
		Message   string `json:"message"`
		IssueID   string `json:"issue_id,omitempty"`
		SessionID string `json:"session_id,omitempty"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}

	if strings.TrimSpace(req.Message) == "" {
		s.writeError(w, http.StatusBadRequest, "message cannot be empty")
		return
	}
	if sessionID := strings.TrimSpace(req.SessionID); sessionID != "" {
		if s.chatSessions == nil {
			s.writeError(w, http.StatusServiceUnavailable, "chat sessions are unavailable")
			return
		}
		extendWriteDeadline(w, defaultChatHandlerTimeout)
		ctx, cancel := context.WithTimeout(r.Context(), defaultChatHandlerTimeout)
		defer cancel()
		reply, err := s.chatSessions.Send(ctx, requestActor(s, r), sessionID, req.Message)
		if err != nil {
			s.writeChatError(w, err)
			return
		}
		s.recordTokenUsage(req.Message, reply)
		s.writeJSON(w, http.StatusOK, map[string]interface{}{
			"schema_version": chatSchemaVersion,
			"session_id":     sessionID,
			"reply":          reply,
		})
		return
	}

	var matchingIssue *scanner.Issue
	if req.IssueID != "" {
		for _, issue := range s.issueSnapshot() {
			if issue.ID == req.IssueID {
				matchingIssue = issue
				break
			}
		}
	}

	redactor := s.currentRedactor()
	if matchingIssue != nil {
		matchingIssue = scanner.SanitizeIssueWithRedactor(matchingIssue, redactor).AsIssue()
	}
	if s.triage == nil {
		s.writeError(w, http.StatusServiceUnavailable, "AI response unavailable")
		return
	}
	extendWriteDeadline(w, defaultChatHandlerTimeout)
	ctx, cancel := context.WithTimeout(r.Context(), defaultChatHandlerTimeout)
	defer cancel()
	reply, err := s.triage.Explain(ctx, redactor.SanitizeText(req.Message), matchingIssue)
	if err != nil {
		s.writeOperationError(w, r, http.StatusInternalServerError, "AI response unavailable", err)
		return
	}
	s.recordTokenUsage(req.Message, reply)

	s.writeJSON(w, http.StatusOK, map[string]interface{}{
		"reply":     reply,
		"provider":  s.triage.Name(),
		"timestamp": time.Now(),
	})
}

// handleTestNotification dispatches a test alert via the configured or provided webhook
func (s *Server) handleTestNotification(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !requireJSONContentType(w, r) {
		return
	}

	var req struct {
		WebhookURL string `json:"webhook_url,omitempty"`
		BarkURL    string `json:"bark_url,omitempty"`
		Channel    string `json:"channel,omitempty"`
	}
	if r.ContentLength != 0 && !decodeJSON(w, r, &req) {
		return
	}

	useBark := strings.EqualFold(strings.TrimSpace(req.Channel), "bark") ||
		(strings.TrimSpace(req.Channel) == "" && strings.TrimSpace(req.BarkURL) != "")
	if useBark {
		if s.bark == nil {
			s.writeError(w, http.StatusInternalServerError, "bark notifier service not available")
			return
		}
		if err := s.bark.SendTestNotification(r.Context(), req.BarkURL); err != nil {
			errRedactor := s.currentRedactor().WithSecrets(notifier.ExtractBarkURLSecrets(req.BarkURL)...)
			s.writeError(w, http.StatusBadRequest, fmt.Sprintf("bark notification delivery failed: %s", notifier.SanitizeBarkErrorText(err, errRedactor, req.BarkURL)))
			return
		}
		s.writeJSON(w, http.StatusOK, map[string]interface{}{
			"status":  "success",
			"channel": "bark",
			"message": "Bark test notification delivered successfully",
		})
		return
	}

	if s.notifier == nil {
		s.writeError(w, http.StatusInternalServerError, "notifier service not available")
		return
	}

	err := s.notifier.SendTestNotification(r.Context(), req.WebhookURL)
	if err != nil {
		errRedactor := s.currentRedactor().WithSecrets(notifier.ExtractWebhookURLSecrets(req.WebhookURL)...)
		s.writeError(w, http.StatusBadRequest, fmt.Sprintf("notification delivery failed: %s", notifier.SanitizeWebhookErrorText(err, errRedactor, req.WebhookURL)))
		return
	}

	s.writeJSON(w, http.StatusOK, map[string]interface{}{
		"status":  "success",
		"channel": "webhook",
		"message": "Test notification delivered successfully",
	})
}

// handleConfig returns and updates runtime configurations
func (s *Server) handleConfig(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		settings := s.statusSettings()
		providerName := ""
		if s.triage != nil {
			providerName = s.currentRedactor().SanitizeText(s.triage.Name())
		}
		s.writeJSON(w, http.StatusOK, map[string]interface{}{
			"openai_provider":             providerName,
			"settings":                    settings,
			"openai_mode":                 settings.OpenAIMode,
			"openai_wire_api":             settings.OpenAIWireAPI,
			"openai_model":                settings.OpenAIModel,
			"openai_api_endpoint_display": settings.OpenAIAPIEndpointDisplay,
			"scan_interval":               settings.ScanInterval,
			"scan_jitter":                 settings.ScanJitter,
			"cache_enabled":               settings.CacheEnabled,
			"webhook_configured":          settings.WebhookConfigured,
			"bark_configured":             settings.BarkConfigured,
			"bark_url_display":            settings.BarkURLDisplay,
			"bark_server_url_display":     settings.BarkServerURLDisplay,
			"bark_proxy_url_display":      settings.BarkProxyURLDisplay,
			"bark_targets":                settings.BarkTargets,
			"bark_group":                  settings.BarkGroup,
			"bark_sound":                  settings.BarkSound,
			"bark_encrypted":              settings.BarkEncrypted,
			"bark_allowed_https_hosts":    settings.BarkAllowedHTTPSHosts,
			"bark_allowed_internal_hosts": settings.BarkAllowedInternalHosts,
			"alertmanager_configured":     settings.AlertmanagerConfigured,
		})

	case http.MethodPost:
		if !requireJSONContentType(w, r) {
			return
		}
		var req struct {
			WebhookURL               *string   `json:"webhook_url"`
			BarkURL                  *string   `json:"bark_url"`
			ClearBarkURL             bool      `json:"clear_bark_url"`
			BarkDeviceKeys           *[]string `json:"bark_device_keys"`
			ClearBarkDeviceKeys      bool      `json:"clear_bark_device_keys"`
			BarkGroup                *string   `json:"bark_group"`
			BarkSound                *string   `json:"bark_sound"`
			BarkEncryptionKey        *string   `json:"bark_encryption_key"`
			BarkEncryptionIV         *string   `json:"bark_encryption_iv"`
			ClearBarkEncryption      bool      `json:"clear_bark_encryption"`
			BarkAllowedHTTPSHosts    *[]string `json:"bark_allowed_https_hosts"`
			BarkAllowedInternalHosts *[]string `json:"bark_allowed_internal_hosts"`
			BarkProxyURL             *string   `json:"bark_proxy_url"`
			ClearBarkProxyURL        bool      `json:"clear_bark_proxy_url"`
		}
		if !decodeJSON(w, r, &req) {
			return
		}
		configUpdated := false
		if s.notifier != nil && req.WebhookURL != nil {
			if err := s.notifier.SetWebhookURL(*req.WebhookURL); err != nil {
				s.writeError(w, http.StatusBadRequest, "webhook URL is not allowed")
				return
			}
			configUpdated = true
		}
		hasBarkUpdate := req.BarkURL != nil || req.ClearBarkURL ||
			req.BarkDeviceKeys != nil || req.ClearBarkDeviceKeys ||
			req.BarkGroup != nil || req.BarkSound != nil ||
			req.BarkEncryptionKey != nil || req.BarkEncryptionIV != nil || req.ClearBarkEncryption ||
			req.BarkAllowedHTTPSHosts != nil || req.BarkAllowedInternalHosts != nil ||
			req.BarkProxyURL != nil || req.ClearBarkProxyURL
		if s.bark != nil && hasBarkUpdate {
			if err := s.bark.UpdateConfig(notifier.BarkConfigPatch{
				URL:                  req.BarkURL,
				ClearURL:             req.ClearBarkURL,
				DeviceKeys:           req.BarkDeviceKeys,
				ClearDeviceKeys:      req.ClearBarkDeviceKeys,
				Group:                req.BarkGroup,
				Sound:                req.BarkSound,
				EncryptionKey:        req.BarkEncryptionKey,
				EncryptionIV:         req.BarkEncryptionIV,
				ClearEncryption:      req.ClearBarkEncryption,
				AllowedHTTPSHosts:    req.BarkAllowedHTTPSHosts,
				AllowedInternalHosts: req.BarkAllowedInternalHosts,
				ProxyURL:             req.BarkProxyURL,
				ClearProxyURL:        req.ClearBarkProxyURL,
			}); err != nil {
				errRedactor := s.currentRedactor()
				if req.BarkURL != nil {
					errRedactor = errRedactor.WithSecrets(notifier.ExtractBarkURLSecrets(*req.BarkURL)...)
				}
				if req.BarkProxyURL != nil {
					errRedactor = errRedactor.WithSecrets(notifier.ExtractWebhookURLSecrets(*req.BarkProxyURL)...)
				}
				s.writeError(w, http.StatusBadRequest, errRedactor.SanitizeText(err.Error()))
				return
			}
			configUpdated = true
		}
		if configUpdated {
			s.refreshRedactor()
		}
		settings := s.statusSettings()
		s.writeJSON(w, http.StatusOK, map[string]interface{}{
			"status":                  "success",
			"message":                 "Configuration updated",
			"bark_configured":         settings.BarkConfigured,
			"bark_url_display":        settings.BarkURLDisplay,
			"bark_server_url_display": settings.BarkServerURLDisplay,
			"bark_proxy_url_display":  settings.BarkProxyURLDisplay,
			"bark_targets":            settings.BarkTargets,
			"bark_encrypted":          settings.BarkEncrypted,
		})

	default:
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *Server) writeJSON(w http.ResponseWriter, status int, data interface{}) {
	if s.maxResponseBytes > 0 {
		if payload, err := json.Marshal(data); err == nil && int64(len(payload)) > s.maxResponseBytes {
			s.writeError(w, http.StatusRequestEntityTooLarge, "response body too large")
			return
		}
	}
	writeJSONWithRedactor(w, status, data, s.currentRedactor())
}

func (s *Server) writeError(w http.ResponseWriter, status int, message string) {
	s.recordBoundaryError(status)
	writeErrorWithRedactor(w, status, message, s.currentRedactor())
}

func (s *Server) recordBoundaryError(status int) {
	if s == nil {
		return
	}
	code := boundaryErrorCode(status)
	s.statusMetricsMu.Lock()
	if s.statusErrorCounts == nil {
		s.statusErrorCounts = make(map[string]uint64)
	}
	s.statusErrorCounts[code]++
	s.statusMetricsMu.Unlock()
}

func (s *Server) recordTokenUsage(input, output string) {
	if s == nil {
		return
	}
	s.inputTokens.Add(estimatedTokenCount(input))
	s.outputTokens.Add(estimatedTokenCount(output))
}

func estimatedTokenCount(value string) uint64 {
	count := utf8.RuneCountInString(value)
	if count <= 0 {
		return 0
	}
	const maximum = 1 << 20
	if count > maximum*4 {
		return maximum
	}
	return uint64((count + 3) / 4)
}

func (s *Server) writeOperationError(w http.ResponseWriter, r *http.Request, fallbackStatus int, message string, err error) {
	status := fallbackStatus
	safeMessage := message
	if errors.Is(err, context.Canceled) || (r != nil && errors.Is(r.Context().Err(), context.Canceled)) {
		status = statusClientClosedRequest
		safeMessage = "request canceled"
	} else if errors.Is(err, context.DeadlineExceeded) || (r != nil && errors.Is(r.Context().Err(), context.DeadlineExceeded)) {
		status = http.StatusGatewayTimeout
		safeMessage = "request timed out"
	}
	s.writeError(w, status, safeMessage)
}

func writeJSON(w http.ResponseWriter, status int, data interface{}) {
	writeJSONWithRedactor(w, status, data, nil)
}

func writeJSONWithRedactor(w http.ResponseWriter, status int, data interface{}, redactor *sanitizer.Redactor) {
	payload, err := json.Marshal(data)
	if err != nil {
		payload = []byte(`{"error":"response serialization failed"}`)
	} else {
		if redactor == nil {
			redactor = sanitizer.NewRedactor()
		}
		payload = []byte(redactor.SanitizeJSON(string(payload)))
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, string(payload))
	_, _ = io.WriteString(w, "\n")
}

func writeError(w http.ResponseWriter, status int, message string) {
	writeErrorWithRedactor(w, status, message, nil)
}

func writeErrorWithRedactor(w http.ResponseWriter, status int, message string, redactor *sanitizer.Redactor) {
	writeJSONWithRedactor(w, status, map[string]interface{}{
		"schema_version": "error/v1",
		"code":           boundaryErrorCode(status),
		"status":         status,
		"error":          message,
	}, redactor)
}

func boundaryErrorCode(status int) string {
	switch status {
	case http.StatusBadRequest:
		return "bad_request"
	case http.StatusUnauthorized:
		return "unauthorized"
	case http.StatusForbidden:
		return "forbidden"
	case http.StatusRequestEntityTooLarge:
		return "request_too_large"
	case http.StatusTooManyRequests:
		return "rate_limited"
	case statusClientClosedRequest:
		return "request_canceled"
	case http.StatusGatewayTimeout:
		return "deadline_exceeded"
	case http.StatusNotFound:
		return "not_found"
	case http.StatusConflict:
		return "conflict"
	case http.StatusUnsupportedMediaType:
		return "unsupported_media_type"
	case http.StatusServiceUnavailable:
		return "service_unavailable"
	default:
		if status >= 500 {
			return "internal_error"
		}
		return "request_failed"
	}
}

func (s *Server) sanitizeProposalResponses(proposals []*remediation.Proposal) []*remediation.SanitizedProposal {
	responses := make([]*remediation.SanitizedProposal, 0, len(proposals))
	for _, proposal := range proposals {
		responses = append(responses, s.sanitizeProposalResponse(proposal))
	}
	return responses
}

func (s *Server) sanitizeProposalResponse(proposal *remediation.Proposal) *remediation.SanitizedProposal {
	return proposal.SanitizedWithRedactor(s.currentRedactor())
}

func requestActor(s *Server, r *http.Request) string {
	actor := actorFromContext(r.Context())
	if actor == "" && (s.authenticator == nil || !s.authenticator.enabled) && s.oidcAuth == nil {
		return localActor
	}
	return actor
}

const (
	defaultWriteDeadlineBuffer = 30 * time.Second
	defaultChatHandlerTimeout  = 5 * time.Minute
)

func extendWriteDeadline(w http.ResponseWriter, operationTimeout time.Duration) {
	if operationTimeout <= 0 {
		return
	}
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(operationTimeout + defaultWriteDeadlineBuffer))
}

func extendAgentWriteDeadline(w http.ResponseWriter, solver agentharness.Runner) {
	timeout := 10 * time.Minute
	if solver != nil {
		if cfgTimeout := solver.Config().Timeout; cfgTimeout > 0 {
			timeout = cfgTimeout
		}
	}
	extendWriteDeadline(w, timeout)
}

func requireJSONContentType(w http.ResponseWriter, r *http.Request) bool {
	contentType := r.Header.Get("Content-Type")
	mediaType, _, err := mime.ParseMediaType(contentType)
	if err != nil || (mediaType != "application/json" && !strings.HasSuffix(strings.ToLower(mediaType), "+json")) {
		writeError(w, http.StatusUnsupportedMediaType, "content type must be application/json")
		return false
	}
	return true
}

func decodeJSON(w http.ResponseWriter, r *http.Request, destination interface{}) bool {
	decoder := json.NewDecoder(r.Body)
	if err := decoder.Decode(destination); err != nil {
		writeDecodeError(w, err)
		return false
	}

	var extra interface{}
	if err := decoder.Decode(&extra); err != io.EOF {
		if err == nil {
			writeError(w, http.StatusBadRequest, "invalid request payload")
		} else {
			writeDecodeError(w, err)
		}
		return false
	}
	return true
}

func writeDecodeError(w http.ResponseWriter, err error) {
	var maxBytesError *http.MaxBytesError
	if errors.As(err, &maxBytesError) {
		writeError(w, http.StatusRequestEntityTooLarge, "request body too large")
		return
	}
	writeError(w, http.StatusBadRequest, "invalid request payload")
}

func (s *Server) handleFalcoWebhook(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	secret := strings.TrimSpace(os.Getenv("SRE_FALCO_WEBHOOK_SECRET"))
	events, err := falco.ParseWebhookPayload(w, r, secret)
	if err != nil {
		switch {
		case errors.Is(err, falco.ErrUnauthorized):
			s.writeError(w, http.StatusUnauthorized, "invalid or missing webhook authentication token")
		case errors.Is(err, falco.ErrPayloadTooLarge):
			s.writeError(w, http.StatusRequestEntityTooLarge, "payload exceeds maximum limit")
		case errors.Is(err, falco.ErrInvalidJSON):
			s.writeError(w, http.StatusBadRequest, "invalid JSON payload")
		default:
			s.writeError(w, http.StatusBadRequest, "unable to process webhook")
		}
		return
	}

	var newIssues []*scanner.Issue
	for _, ev := range events {
		if ev == nil {
			continue
		}
		kind := "Pod"
		name := ev.PodName()
		if name == "" {
			kind = "Node"
			name = ev.Hostname
			if name == "" {
				name = "cluster"
			}
		}
		ns := ev.Namespace()
		if ns == "" {
			ns = "default"
		}
		issue := &scanner.Issue{
			ID:            scanner.GenerateIssueID(ns, kind, name, string(scanner.CategoryFalcoSecurityAlert)+"-"+ev.Rule),
			Namespace:     ns,
			Kind:          kind,
			Name:          name,
			Severity:      ev.ScannerSeverity(),
			Category:      scanner.CategoryFalcoSecurityAlert,
			Summary:       fmt.Sprintf("Falco security alert [%s]: %s on %s %s", ev.Priority, ev.Rule, kind, name),
			Details:       ev.Output,
			Events:        []string{ev.Output},
			FirstObserved: ev.Time,
			LastObserved:  ev.Time,
		}
		newIssues = append(newIssues, issue)
	}

	if len(newIssues) > 0 {
		s.UpdateScanResults(newIssues)
	}

	s.writeJSON(w, http.StatusOK, map[string]interface{}{
		"status":           "accepted",
		"events_processed": len(events),
	})
}

func (s *Server) handleAlertmanagerWebhook(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	secret := strings.TrimSpace(s.alertmanagerWebhookSecret)
	if secret == "" {
		secret = strings.TrimSpace(os.Getenv("SRE_ALERTMANAGER_WEBHOOK_SECRET"))
	}
	parsed, err := alertmanager.ParseWebhookPayload(w, r, secret)
	if err != nil {
		switch {
		case errors.Is(err, alertmanager.ErrUnauthorized):
			s.writeError(w, http.StatusUnauthorized, "invalid or missing alertmanager webhook secret")
		case errors.Is(err, alertmanager.ErrPayloadTooLarge):
			s.writeError(w, http.StatusRequestEntityTooLarge, "payload exceeds maximum limit")
		case errors.Is(err, alertmanager.ErrInvalidJSON):
			s.writeError(w, http.StatusBadRequest, "invalid JSON payload")
		default:
			s.writeError(w, http.StatusBadRequest, "unable to process alertmanager webhook")
		}
		return
	}

	if len(parsed.FiringIssues) > 0 || len(parsed.ResolvedIssueIDs) > 0 {
		s.UpsertWebhookIssues(parsed.FiringIssues, parsed.ResolvedIssueIDs)
		if s.onAlertmanagerIssues != nil {
			s.onAlertmanagerIssues(parsed.FiringIssues, parsed.ResolvedIssueIDs)
		}
	}

	s.writeJSON(w, http.StatusOK, map[string]interface{}{
		"status":             "accepted",
		"firing_accepted":    len(parsed.FiringIssues),
		"resolved_processed": len(parsed.ResolvedIssueIDs),
		"ignored_count":      parsed.IgnoredCount,
	})
}
