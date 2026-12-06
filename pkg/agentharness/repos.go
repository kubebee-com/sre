package agentharness

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"path"
	"regexp"
	"strings"

	"github.com/kubebee-com/sre/pkg/scanner"
)

// DefaultDenyPathPatterns returns sensitive repository path patterns that
// autonomous SRE PRs are never permitted to modify.
func DefaultDenyPathPatterns() []string {
	return []string{
		"data/.vault/**",
		"data/.ssh/**",
		"data/.kube/**",
		".github/workflows/**",
		"**/*.key",
		"**/*.pem",
		"**/*.p12",
		"**/*.pfx",
		"**/vault.yml",
		"**/vault.yaml",
		"**/.env",
		"**/.env.*",
	}
}

// GitRepoConfig describes one allowlisted Git repository that Kubebee SRE can
// inspect and open remediation pull requests against.
type GitRepoConfig struct {
	Key             string   `json:"key"`
	URL             string   `json:"url"`
	BaseBranch      string   `json:"base_branch,omitempty"`
	BranchPrefix    string   `json:"branch_prefix,omitempty"`
	Default         bool     `json:"default,omitempty"`
	MatchNamespaces []string `json:"match_namespaces,omitempty"`
	MatchImages     []string `json:"match_images,omitempty"`
	TestCommand     string   `json:"test_command,omitempty"`
	Draft           *bool    `json:"draft,omitempty"`
	AutoMerge       bool     `json:"auto_merge,omitempty"`
}

// ParseGitRepoConfigs parses a JSON array of GitRepoConfig definitions.
func ParseGitRepoConfigs(rawJSON string) ([]GitRepoConfig, error) {
	trimmed := strings.TrimSpace(rawJSON)
	if trimmed == "" {
		return nil, nil
	}
	var repos []GitRepoConfig
	if err := json.Unmarshal([]byte(trimmed), &repos); err != nil {
		return nil, fmt.Errorf("parse git repo configs: %w", err)
	}
	seen := make(map[string]bool, len(repos))
	out := make([]GitRepoConfig, 0, len(repos))
	for i, r := range repos {
		key := sanitizeRepoKey(r.Key)
		if key == "" {
			return nil, fmt.Errorf("git repo config[%d] requires a valid alphanumeric key", i)
		}
		if seen[key] {
			return nil, fmt.Errorf("duplicate git repo key %q", key)
		}
		urlStr := strings.TrimSpace(r.URL)
		if urlStr == "" {
			return nil, fmt.Errorf("git repo %q requires a non-empty url", key)
		}
		r.Key = key
		r.URL = urlStr
		if strings.TrimSpace(r.BaseBranch) == "" {
			r.BaseBranch = DefaultGitOpsBaseBranch
		}
		if strings.TrimSpace(r.BranchPrefix) == "" {
			r.BranchPrefix = DefaultGitOpsBranchPrefix
		}
		seen[key] = true
		out = append(out, r)
	}
	return out, nil
}

// EffectiveRepos returns the normalized allowlisted repository list from Config,
// synthesizing a default entry from GitOpsRepoURL when no explicit list is set.
func (c Config) EffectiveRepos() []GitRepoConfig {
	norm := c.Normalized()
	repos := make([]GitRepoConfig, 0, len(norm.Repos)+1)
	if len(norm.Repos) > 0 {
		for _, r := range norm.Repos {
			item := r
			item.Key = sanitizeRepoKey(item.Key)
			if item.Key == "" || strings.TrimSpace(item.URL) == "" {
				continue
			}
			if strings.TrimSpace(item.BaseBranch) == "" {
				item.BaseBranch = norm.GitOpsBaseBranch
			}
			if strings.TrimSpace(item.BranchPrefix) == "" {
				item.BranchPrefix = norm.GitOpsBranchPrefix
			}
			repos = append(repos, item)
		}
	}
	if len(repos) == 0 && strings.TrimSpace(norm.GitOpsRepoURL) != "" {
		repos = append(repos, GitRepoConfig{
			Key:          "default",
			URL:          strings.TrimSpace(norm.GitOpsRepoURL),
			BaseBranch:   norm.GitOpsBaseBranch,
			BranchPrefix: norm.GitOpsBranchPrefix,
			Default:      true,
		})
	}
	return repos
}

// ResolveRepoForIssue selects the target Git repository for an issue using:
// 1. Explicit targetRepoKey (if present in allowlist),
// 2. MatchNamespaces exact/glob match against issue.Namespace,
// 3. MatchImages wildcard match against issue details/summary,
// 4. Repository marked Default: true,
// 5. First configured repository.
func ResolveRepoForIssue(repos []GitRepoConfig, targetRepoKey string, issue *scanner.Issue) (GitRepoConfig, bool) {
	if len(repos) == 0 {
		return GitRepoConfig{}, false
	}
	if key := sanitizeRepoKey(targetRepoKey); key != "" {
		for _, r := range repos {
			if sanitizeRepoKey(r.Key) == key {
				return r, true
			}
		}
	}
	if issue != nil {
		ns := strings.ToLower(strings.TrimSpace(issue.Namespace))
		if ns != "" {
			for _, r := range repos {
				for _, pat := range r.MatchNamespaces {
					p := strings.ToLower(strings.TrimSpace(pat))
					if p == "" {
						continue
					}
					if p == ns || wildcardMatch(p, ns) {
						return r, true
					}
				}
			}
		}
		haystack := strings.ToLower(issue.Summary + "\n" + issue.Details + "\n" + issue.LogsSnippet)
		if strings.TrimSpace(haystack) != "" {
			for _, r := range repos {
				for _, imgPat := range r.MatchImages {
					p := strings.ToLower(strings.TrimSpace(imgPat))
					if p == "" {
						continue
					}
					prefix := strings.TrimSuffix(p, "*")
					if prefix != "" && strings.Contains(haystack, prefix) {
						return r, true
					}
				}
			}
		}
	}
	for _, r := range repos {
		if r.Default {
			return r, true
		}
	}
	return repos[0], true
}

var (
	k8sPodRandomSuffixRe = regexp.MustCompile(`^(.+?)-[a-z0-9]{5}$`)
	k8sPodDeploySuffixRe = regexp.MustCompile(`^(.+?)-[a-f0-9]{8,10}-[a-z0-9]{5}$`)
)

// stableBranchTargetName extracts a controller-stable workload name for PR
// branch naming so DaemonSet/Deployment pod restarts (e.g. falco-4q2fp ->
// falco-9x2ab) map to the exact same single branch and PR.
func stableBranchTargetName(issue *scanner.Issue) string {
	if issue == nil {
		return "target"
	}
	ref := scanner.ControllerRef(issue)
	name := ""
	kind := issue.Kind
	if ref != nil && strings.TrimSpace(ref.Name) != "" {
		name = strings.TrimSpace(ref.Name)
		kind = ref.Kind
	} else {
		name = strings.TrimSpace(issue.Name)
	}
	if strings.EqualFold(kind, "Pod") && name != "" {
		if m := k8sPodDeploySuffixRe.FindStringSubmatch(name); len(m) == 2 && len(m[1]) >= 2 {
			name = m[1]
		} else if m := k8sPodRandomSuffixRe.FindStringSubmatch(name); len(m) == 2 && len(m[1]) >= 2 {
			name = m[1]
		}
	}
	return name
}

// DeterministicPRBranchStem returns the stable branch prefix up to the trailing
// hash segment (`sre-fix/<cat>-<ns>-<controller>-`), enabling deduplication
// against any existing open PR for the same controller and category.
func DeterministicPRBranchStem(prefix string, issue *scanner.Issue) string {
	p := strings.TrimSpace(prefix)
	if p == "" {
		p = DefaultGitOpsBranchPrefix
	}
	if !strings.HasSuffix(p, "/") {
		p += "/"
	}
	if issue == nil {
		return p + "issue-"
	}
	cat := sanitizeBranchSegment(string(issue.Category), 18)
	if cat == "" {
		cat = "finding"
	}
	ns := sanitizeBranchSegment(issue.Namespace, 16)
	if ns == "" {
		ns = "cluster"
	}
	name := sanitizeBranchSegment(stableBranchTargetName(issue), 24)
	if name == "" {
		name = "target"
	}
	return fmt.Sprintf("%s%s-%s-%s-", p, cat, ns, name)
}

// DeterministicPRBranch generates a controller-stable, git-safe branch name for
// an issue so repeated scans, pod restarts, or varying log messages always reuse
// the exact same branch and GitHub PR instead of opening duplicates.
func DeterministicPRBranch(prefix string, issue *scanner.Issue) string {
	p := strings.TrimSpace(prefix)
	if p == "" {
		p = DefaultGitOpsBranchPrefix
	}
	if !strings.HasSuffix(p, "/") {
		p += "/"
	}
	if issue == nil {
		return p + "issue-unknown"
	}
	stem := DeterministicPRBranchStem(p, issue)
	// Hash strictly on stable controller identity + category (not volatile log
	// message text or ephemeral pod names) so at most one PR opens per
	// (controller, category).
	ctrlKey := strings.TrimSpace(scanner.ControllerKey(issue))
	stableName := stableBranchTargetName(issue)
	key := fmt.Sprintf("pr/v2|%s|%s|%s|%s", strings.TrimSpace(issue.Namespace), ctrlKey, stableName, strings.TrimSpace(string(issue.Category)))
	if ctrlKey == "" && stableName == "" {
		key = scanner.IssueSignature(issue)
	}
	sum := sha256.Sum256([]byte(key))
	shortHash := hex.EncodeToString(sum[:4])
	return stem + shortHash
}

// MatchDeniedPath checks whether a repository-relative file path matches any
// configured deny pattern (supporting `**`, `*`, and prefix directories).
func MatchDeniedPath(filePath string, patterns []string) (string, bool) {
	cleaned := strings.TrimPrefix(path.Clean("/"+strings.ReplaceAll(strings.TrimSpace(filePath), "\\", "/")), "/")
	if cleaned == "" || cleaned == "." {
		return "", false
	}
	if len(patterns) == 0 {
		patterns = DefaultDenyPathPatterns()
	}
	lowerPath := strings.ToLower(cleaned)
	base := path.Base(lowerPath)
	for _, rawPat := range patterns {
		pat := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(rawPat), "/"))
		if pat == "" {
			continue
		}
		if matchGlobPath(pat, lowerPath, base) {
			return rawPat, true
		}
	}
	return "", false
}

func matchGlobPath(pat, fullPath, baseName string) bool {
	// Prefix directory wildcard: e.g. "data/.vault/**"
	if strings.HasSuffix(pat, "/**") {
		dir := strings.TrimSuffix(pat, "/**")
		return fullPath == dir || strings.HasPrefix(fullPath, dir+"/")
	}
	// Any-depth suffix/file pattern: e.g. "**/*.key", "**/vault.yml", "**/.env.*"
	if strings.HasPrefix(pat, "**/") {
		sub := strings.TrimPrefix(pat, "**/")
		if matched, _ := path.Match(sub, baseName); matched {
			return true
		}
		if matched, _ := path.Match(sub, fullPath); matched {
			return true
		}
		if strings.HasSuffix(fullPath, "/"+sub) {
			return true
		}
		return false
	}
	if matched, _ := path.Match(pat, fullPath); matched {
		return true
	}
	if !strings.Contains(pat, "/") {
		if matched, _ := path.Match(pat, baseName); matched {
			return true
		}
	}
	return wildcardMatch(pat, fullPath)
}

func wildcardMatch(pattern, text string) bool {
	// Simple glob matching where '*' matches any sequence of characters.
	parts := strings.Split(pattern, "*")
	if len(parts) == 1 {
		return pattern == text
	}
	if !strings.HasPrefix(text, parts[0]) {
		return false
	}
	rest := text[len(parts[0]):]
	for i := 1; i < len(parts)-1; i++ {
		idx := strings.Index(rest, parts[i])
		if idx < 0 {
			return false
		}
		rest = rest[idx+len(parts[i]):]
	}
	return strings.HasSuffix(rest, parts[len(parts)-1])
}

var secretLeakPatterns = []struct {
	name string
	re   *regexp.Regexp
}{
	{name: "private_key", re: regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----`)},
	{name: "github_pat", re: regexp.MustCompile(`\b(ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|ghs_[A-Za-z0-9]{20,}|gho_[A-Za-z0-9]{20,})\b`)},
	{name: "aws_access_key", re: regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`)},
	{name: "openai_key", re: regexp.MustCompile(`\bsk-(?:proj-)?[A-Za-z0-9_-]{24,}\b`)},
	{name: "ansible_vault", re: regexp.MustCompile(`\$ANSIBLE_VAULT;\d+\.\d+;AES256`)},
}

// ScanPatchForSecrets scans added diff lines (or raw patch text) for common
// hardcoded secret/credential signatures before opening a pull request.
func ScanPatchForSecrets(patch string) (string, bool) {
	if strings.TrimSpace(patch) == "" {
		return "", false
	}
	for _, line := range strings.Split(patch, "\n") {
		// Ignore removed lines in unified diffs; inspect added lines or raw text.
		if strings.HasPrefix(line, "-") && !strings.HasPrefix(line, "---") {
			continue
		}
		for _, p := range secretLeakPatterns {
			if p.re.MatchString(line) {
				return p.name, true
			}
		}
	}
	return "", false
}

func sanitizeRepoKey(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return ""
	}
	var b strings.Builder
	for _, r := range s {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_':
			b.WriteRune(r)
		}
	}
	out := strings.Trim(b.String(), "-_")
	if len(out) > 48 {
		out = out[:48]
	}
	return out
}

func sanitizeBranchSegment(raw string, maxLen int) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	var b strings.Builder
	prevDash := false
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			prevDash = false
		} else if !prevDash && b.Len() > 0 {
			b.WriteByte('-')
			prevDash = true
		}
	}
	out := strings.Trim(b.String(), "-")
	if maxLen > 0 && len(out) > maxLen {
		out = strings.TrimRight(out[:maxLen], "-")
	}
	return out
}
