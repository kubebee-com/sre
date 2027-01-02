package maintenance

import (
	"bytes"
	"errors"
	"fmt"
	"strings"

	"gopkg.in/yaml.v3"
)

// ClusterConfigMeta holds parsed auto-maintenance settings and related
// cluster metadata extracted from data/configs/cluster.yml.
type ClusterConfigMeta struct {
	HasAutoMaintenance bool
	Settings           Settings
	K3sVersion         string
	SystemTimeZone     string
}

type clusterYAMLPartial struct {
	Cluster struct {
		System struct {
			TimeZone string `yaml:"timezone"`
		} `yaml:"system"`
		K3s struct {
			Version string `yaml:"version"`
		} `yaml:"k3s"`
		AutoMaintenance *Settings `yaml:"auto_maintenance"`
	} `yaml:"cluster"`
}

// ParseClusterConfigYAML extracts cluster.auto_maintenance, cluster.k3s.version,
// and cluster.system.timezone from a cluster.yml document. Missing fields in
// auto_maintenance fall back to DefaultSettings().
func ParseClusterConfigYAML(raw []byte) (ClusterConfigMeta, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return ClusterConfigMeta{}, errors.New("cluster config YAML is empty")
	}

	var doc yaml.Node
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return ClusterConfigMeta{}, fmt.Errorf("parse cluster YAML: %w", err)
	}
	root := documentMapping(&doc)
	if root == nil {
		return ClusterConfigMeta{}, errors.New("cluster config YAML root must be a mapping")
	}
	clusterNode := findMapValue(root, "cluster")
	if clusterNode == nil || clusterNode.Kind != yaml.MappingNode {
		return ClusterConfigMeta{}, errors.New("cluster config YAML missing top-level \"cluster\" mapping")
	}

	var partial clusterYAMLPartial
	if err := yaml.Unmarshal(raw, &partial); err != nil {
		return ClusterConfigMeta{}, fmt.Errorf("decode cluster YAML: %w", err)
	}

	meta := ClusterConfigMeta{
		K3sVersion:     strings.TrimSpace(partial.Cluster.K3s.Version),
		SystemTimeZone: strings.TrimSpace(partial.Cluster.System.TimeZone),
	}

	autoNode := findMapValue(clusterNode, "auto_maintenance")
	if autoNode == nil || autoNode.Kind != yaml.MappingNode {
		defaults := DefaultSettings()
		if meta.SystemTimeZone != "" {
			defaults.OSUpdates.TimeZone = meta.SystemTimeZone
		}
		meta.Settings = defaults
		return meta, nil
	}

	meta.HasAutoMaintenance = true
	// Start from defaults so omitted keys in partial YAML stay safely populated.
	merged := DefaultSettings()
	if meta.SystemTimeZone != "" {
		merged.OSUpdates.TimeZone = meta.SystemTimeZone
	}
	if err := autoNode.Decode(&merged); err != nil {
		return ClusterConfigMeta{}, fmt.Errorf("decode cluster.auto_maintenance: %w", err)
	}
	if normalized, err := NormalizeAndValidate(merged); err == nil {
		meta.Settings = normalized
	} else {
		meta.Settings = merged
	}
	return meta, nil
}

// PatchClusterConfigYAML validates settings and surgically updates only
// cluster.auto_maintenance in raw while preserving comments and untouched lines.
func PatchClusterConfigYAML(raw []byte, settings Settings) ([]byte, bool, error) {
	normalized, err := NormalizeAndValidate(settings)
	if err != nil {
		return nil, false, err
	}

	existing, err := ParseClusterConfigYAML(raw)
	if err != nil {
		return nil, false, err
	}
	if existing.HasAutoMaintenance && EqualSettings(existing.Settings, normalized) {
		return append([]byte(nil), raw...), false, nil
	}

	var doc yaml.Node
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return nil, false, fmt.Errorf("parse cluster YAML: %w", err)
	}
	root := documentMapping(&doc)
	if root == nil {
		return nil, false, errors.New("cluster config YAML root must be a mapping")
	}
	clusterNode := findMapValue(root, "cluster")
	if clusterNode == nil || clusterNode.Kind != yaml.MappingNode {
		return nil, false, errors.New("cluster config YAML missing top-level \"cluster\" mapping")
	}

	// Prefer surgical line-range splicing for standard block-style YAML so
	// unrelated comments and formatting across large cluster.yml files stay untouched.
	if clusterNode.Style&yaml.FlowStyle == 0 {
		if spliced, ok := spliceAutoMaintenanceBlock(raw, root, clusterNode, normalized); ok {
			if verifyPatchedYAML(spliced, normalized) == nil {
				changed := !bytes.Equal(raw, spliced)
				return spliced, changed, nil
			}
		}
	}

	// Fallback: full yaml.Node AST update for flow-style or edge-case YAML.
	updated, err := replaceAutoMaintenanceAST(&doc, clusterNode, normalized)
	if err != nil {
		return nil, false, err
	}
	if err := verifyPatchedYAML(updated, normalized); err != nil {
		return nil, false, err
	}
	return updated, !bytes.Equal(raw, updated), nil
}

func verifyPatchedYAML(updated []byte, want Settings) error {
	reparsed, err := ParseClusterConfigYAML(updated)
	if err != nil {
		return fmt.Errorf("verify patched cluster YAML: %w", err)
	}
	if !reparsed.HasAutoMaintenance || !EqualSettings(reparsed.Settings, want) {
		return errors.New("patched cluster YAML failed round-trip verification")
	}
	return nil
}

func spliceAutoMaintenanceBlock(raw []byte, root, clusterNode *yaml.Node, settings Settings) ([]byte, bool) {
	lineEnding := "\n"
	if bytes.Contains(raw, []byte("\r\n")) {
		lineEnding = "\r\n"
	}
	hadTrailingNewline := bytes.HasSuffix(raw, []byte("\n"))
	normalizedText := strings.ReplaceAll(string(raw), "\r\n", "\n")
	lines := strings.Split(normalizedText, "\n")
	if hadTrailingNewline && len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}

	// Determine child indentation inside cluster mapping (default 2 spaces).
	childIndent := 2
	if len(clusterNode.Content) >= 2 && clusterNode.Content[0].Column > 1 {
		childIndent = clusterNode.Content[0].Column - 1
	}

	renderedLines, err := renderAutoMaintenanceBlock(settings, childIndent)
	if err != nil {
		return nil, false
	}

	// Check if auto_maintenance already exists under cluster.
	keyIdx := -1
	for i := 0; i+1 < len(clusterNode.Content); i += 2 {
		if clusterNode.Content[i].Value == "auto_maintenance" {
			keyIdx = i
			break
		}
	}

	var outLines []string
	if keyIdx >= 0 {
		startLine := clusterNode.Content[keyIdx].Line - 1 // 0-indexed
		if startLine < 0 || startLine >= len(lines) {
			return nil, false
		}
		endLine := findBlockEndLine(lines, startLine, childIndent)
		outLines = make([]string, 0, len(lines)-(endLine-startLine)+len(renderedLines))
		outLines = append(outLines, lines[:startLine]...)
		outLines = append(outLines, renderedLines...)
		outLines = append(outLines, lines[endLine:]...)
	} else {
		insertLine := findClusterInsertLine(lines, root)
		outLines = make([]string, 0, len(lines)+len(renderedLines)+1)
		outLines = append(outLines, lines[:insertLine]...)
		if insertLine > 0 && strings.TrimSpace(outLines[len(outLines)-1]) != "" {
			outLines = append(outLines, "")
		}
		outLines = append(outLines, renderedLines...)
		if insertLine < len(lines) && strings.TrimSpace(lines[insertLine]) != "" {
			outLines = append(outLines, "")
		}
		outLines = append(outLines, lines[insertLine:]...)
	}

	joined := strings.Join(outLines, lineEnding)
	if hadTrailingNewline || len(outLines) > 0 {
		joined += lineEnding
	}
	return []byte(joined), true
}

// findBlockEndLine finds the exclusive 0-indexed line where a YAML mapping
// block starting at startLine with baseIndent ends, preserving trailing blank
// lines and comments belonging to the following sibling key.
func findBlockEndLine(lines []string, startLine, baseIndent int) int {
	end := startLine + 1
	for end < len(lines) {
		line := lines[end]
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			end++
			continue
		}
		indent := leadingSpaces(line)
		if indent <= baseIndent {
			break
		}
		end++
	}
	// Backtrack over trailing blank lines and comments that belong to the next sibling.
	for end > startLine+1 {
		trimmed := strings.TrimSpace(lines[end-1])
		if trimmed == "" || (strings.HasPrefix(trimmed, "#") && leadingSpaces(lines[end-1]) <= baseIndent) {
			end--
			continue
		}
		break
	}
	return end
}

// findClusterInsertLine locates the 0-indexed line where a new child key of
// the top-level "cluster" mapping should be appended.
func findClusterInsertLine(lines []string, root *yaml.Node) int {
	clusterKeyLine := -1
	nextTopKeyLine := len(lines)
	for i := 0; i+1 < len(root.Content); i += 2 {
		k := root.Content[i]
		if k.Value == "cluster" {
			clusterKeyLine = k.Line - 1
			if i+2 < len(root.Content) {
				nextTopKeyLine = root.Content[i+2].Line - 1
			}
			break
		}
	}
	if clusterKeyLine < 0 {
		return len(lines)
	}
	insert := nextTopKeyLine
	for insert > clusterKeyLine+1 {
		trimmed := strings.TrimSpace(lines[insert-1])
		if trimmed == "" || (strings.HasPrefix(trimmed, "#") && leadingSpaces(lines[insert-1]) == 0) {
			insert--
			continue
		}
		break
	}
	return insert
}

func renderAutoMaintenanceBlock(settings Settings, baseIndent int) ([]string, error) {
	wrapper := struct {
		AutoMaintenance Settings `yaml:"auto_maintenance"`
	}{
		AutoMaintenance: settings,
	}
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(wrapper); err != nil {
		return nil, err
	}
	_ = enc.Close()

	prefix := strings.Repeat(" ", baseIndent)
	rawLines := strings.Split(strings.TrimRight(buf.String(), "\n"), "\n")
	out := make([]string, 0, len(rawLines))
	for _, line := range rawLines {
		if strings.TrimSpace(line) == "" {
			out = append(out, "")
		} else {
			out = append(out, prefix+line)
		}
	}
	return out, nil
}

func replaceAutoMaintenanceAST(doc *yaml.Node, clusterNode *yaml.Node, settings Settings) ([]byte, error) {
	var valDoc yaml.Node
	rawVal, err := yaml.Marshal(settings)
	if err != nil {
		return nil, err
	}
	if err := yaml.Unmarshal(rawVal, &valDoc); err != nil {
		return nil, err
	}
	if len(valDoc.Content) == 0 {
		return nil, errors.New("failed to encode auto_maintenance YAML node")
	}
	valNode := valDoc.Content[0]

	replaced := false
	for i := 0; i+1 < len(clusterNode.Content); i += 2 {
		if clusterNode.Content[i].Value == "auto_maintenance" {
			clusterNode.Content[i+1] = valNode
			replaced = true
			break
		}
	}
	if !replaced {
		clusterNode.Content = append(clusterNode.Content,
			&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "auto_maintenance"},
			valNode,
		)
	}

	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(doc); err != nil {
		return nil, err
	}
	_ = enc.Close()
	return buf.Bytes(), nil
}

func documentMapping(doc *yaml.Node) *yaml.Node {
	if doc == nil {
		return nil
	}
	if doc.Kind == yaml.DocumentNode && len(doc.Content) > 0 {
		if doc.Content[0].Kind == yaml.MappingNode {
			return doc.Content[0]
		}
		return nil
	}
	if doc.Kind == yaml.MappingNode {
		return doc
	}
	return nil
}

func findMapValue(mapping *yaml.Node, key string) *yaml.Node {
	if mapping == nil || mapping.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(mapping.Content); i += 2 {
		if mapping.Content[i].Value == key {
			return mapping.Content[i+1]
		}
	}
	return nil
}

func leadingSpaces(s string) int {
	n := 0
	for _, r := range s {
		if r == ' ' {
			n++
		} else {
			break
		}
	}
	return n
}

// UnifiedDiff produces a deterministic unified diff with 3 lines of context
// between before and after. Returns empty string if before == after.
func UnifiedDiff(filePath, before, after string) string {
	if before == after {
		return ""
	}
	a := splitLinesPreserveContent(before)
	b := splitLinesPreserveContent(after)

	// Trim identical prefix and suffix to keep LCS O(changed^2) fast even on
	// multi-thousand-line cluster.yml files.
	prefix := 0
	for prefix < len(a) && prefix < len(b) && a[prefix] == b[prefix] {
		prefix++
	}
	suffix := 0
	for suffix < len(a)-prefix && suffix < len(b)-prefix && a[len(a)-1-suffix] == b[len(b)-1-suffix] {
		suffix++
	}

	type diffOp struct {
		kind byte // ' ', '-', '+'
		line string
	}
	ops := make([]diffOp, 0, len(a)+len(b))
	for i := 0; i < prefix; i++ {
		ops = append(ops, diffOp{kind: ' ', line: a[i]})
	}

	midA := a[prefix : len(a)-suffix]
	midB := b[prefix : len(b)-suffix]
	ops = append(ops, lcsDiffOps(midA, midB, func(k byte, l string) diffOp {
		return diffOp{kind: k, line: l}
	})...)

	for i := len(a) - suffix; i < len(a); i++ {
		ops = append(ops, diffOp{kind: ' ', line: a[i]})
	}

	// Build unified diff hunks with 3 lines of context.
	const ctxLines = 3
	type hunkRange struct{ start, end int }
	var ranges []hunkRange
	for i, op := range ops {
		if op.kind == ' ' {
			continue
		}
		s := i - ctxLines
		if s < 0 {
			s = 0
		}
		e := i + ctxLines + 1
		if e > len(ops) {
			e = len(ops)
		}
		if len(ranges) > 0 && s <= ranges[len(ranges)-1].end {
			if e > ranges[len(ranges)-1].end {
				ranges[len(ranges)-1].end = e
			}
		} else {
			ranges = append(ranges, hunkRange{start: s, end: e})
		}
	}
	if len(ranges) == 0 {
		return ""
	}

	cleanPath := strings.TrimPrefix(strings.TrimSpace(filePath), "/")
	if cleanPath == "" {
		cleanPath = DefaultConfigPath
	}
	var out strings.Builder
	fmt.Fprintf(&out, "--- a/%s\n+++ b/%s\n", cleanPath, cleanPath)
	for _, r := range ranges {
		oldStart, newStart := 1, 1
		for i := 0; i < r.start; i++ {
			if ops[i].kind != '+' {
				oldStart++
			}
			if ops[i].kind != '-' {
				newStart++
			}
		}
		oldCount, newCount := 0, 0
		for i := r.start; i < r.end; i++ {
			if ops[i].kind != '+' {
				oldCount++
			}
			if ops[i].kind != '-' {
				newCount++
			}
		}
		fmt.Fprintf(&out, "@@ -%d,%d +%d,%d @@\n", oldStart, oldCount, newStart, newCount)
		for i := r.start; i < r.end; i++ {
			out.WriteByte(ops[i].kind)
			out.WriteString(ops[i].line)
			out.WriteByte('\n')
		}
	}
	return out.String()
}

func splitLinesPreserveContent(s string) []string {
	if s == "" {
		return nil
	}
	normalized := strings.ReplaceAll(s, "\r\n", "\n")
	lines := strings.Split(normalized, "\n")
	if len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	return lines
}

func lcsDiffOps[T any](a, b []string, makeOp func(byte, string) T) []T {
	m, n := len(a), len(b)
	if m == 0 {
		res := make([]T, 0, n)
		for _, l := range b {
			res = append(res, makeOp('+', l))
		}
		return res
	}
	if n == 0 {
		res := make([]T, 0, m)
		for _, l := range a {
			res = append(res, makeOp('-', l))
		}
		return res
	}
	// Bound DP table size for pathological huge diffs.
	if m*n > 250000 {
		res := make([]T, 0, m+n)
		for _, l := range a {
			res = append(res, makeOp('-', l))
		}
		for _, l := range b {
			res = append(res, makeOp('+', l))
		}
		return res
	}
	dp := make([][]int, m+1)
	for i := range dp {
		dp[i] = make([]int, n+1)
	}
	for i := m - 1; i >= 0; i-- {
		for j := n - 1; j >= 0; j-- {
			if a[i] == b[j] {
				dp[i][j] = dp[i+1][j+1] + 1
			} else if dp[i+1][j] >= dp[i][j+1] {
				dp[i][j] = dp[i+1][j]
			} else {
				dp[i][j] = dp[i][j+1]
			}
		}
	}
	res := make([]T, 0, m+n)
	i, j := 0, 0
	for i < m && j < n {
		if a[i] == b[j] {
			res = append(res, makeOp(' ', a[i]))
			i++
			j++
		} else if dp[i+1][j] >= dp[i][j+1] {
			res = append(res, makeOp('-', a[i]))
			i++
		} else {
			res = append(res, makeOp('+', b[j]))
			j++
		}
	}
	for ; i < m; i++ {
		res = append(res, makeOp('-', a[i]))
	}
	for ; j < n; j++ {
		res = append(res, makeOp('+', b[j]))
	}
	return res
}
