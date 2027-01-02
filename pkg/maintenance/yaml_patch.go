package maintenance

import (
	"bytes"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

var minorChannelRe = regexp.MustCompile(`^v[0-9]+\.[0-9]+$`)

// ClusterConfigMeta holds parsed auto-maintenance settings and related
// cluster metadata extracted from data/configs/cluster.yml.
type ClusterConfigMeta struct {
	HasAutoMaintenance bool
	IsCanonicalSchema  bool
	AlertFilterRegexp  string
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
	} `yaml:"cluster"`
}

// ParseClusterConfigYAML extracts cluster.auto_maintenance, cluster.k3s.version,
// and cluster.system.timezone from a cluster.yml document. Supports both the
// canonical nested myk3s cluster.auto_maintenance schema and legacy flat keys.
// Missing fields fall back to DefaultSettings().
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
	merged := DefaultSettings()
	if meta.SystemTimeZone != "" {
		merged.OSUpdates.TimeZone = meta.SystemTimeZone
	}
	isCanonical, alertRegexp, err := decodeAutoMaintenanceNode(autoNode, &merged)
	if err != nil {
		return ClusterConfigMeta{}, fmt.Errorf("decode cluster.auto_maintenance: %w", err)
	}
	meta.IsCanonicalSchema = isCanonical
	meta.AlertFilterRegexp = alertRegexp
	if normalized, err := NormalizeAndValidate(merged); err == nil {
		meta.Settings = normalized
	} else {
		meta.Settings = merged
	}
	return meta, nil
}

func decodeAutoMaintenanceNode(autoNode *yaml.Node, dst *Settings) (bool, string, error) {
	isCanonical := false
	alertRegexp := ""
	var firstErr error
	readBool := func(m *yaml.Node, key string) (bool, bool) {
		v, ok, err := nodeBool(findMapValue(m, key))
		if err != nil && firstErr == nil {
			firstErr = err
		}
		return v, ok
	}
	readStr := func(m *yaml.Node, key string) (string, bool) {
		v, ok, err := nodeString(findMapValue(m, key))
		if err != nil && firstErr == nil {
			firstErr = err
		}
		return v, ok
	}
	readSlice := func(m *yaml.Node, key string) ([]string, bool) {
		v, ok, err := nodeStringSlice(findMapValue(m, key))
		if err != nil && firstErr == nil {
			firstErr = err
		}
		return v, ok
	}

	if tz, ok := readStr(autoNode, "timezone"); ok && tz != "" {
		dst.OSUpdates.TimeZone = tz
		isCanonical = true
	}

	if osNode := findMapValue(autoNode, "os_updates"); osNode != nil && osNode.Kind == yaml.MappingNode {
		if v, ok := readBool(osNode, "enabled"); ok {
			dst.OSUpdates.UnattendedUpgradesEnabled = v
			isCanonical = true
		} else if v, ok := readBool(osNode, "unattended_upgrades_enabled"); ok {
			dst.OSUpdates.UnattendedUpgradesEnabled = v
		}
		if tz, ok := readStr(osNode, "time_zone"); ok && tz != "" && findMapValue(autoNode, "timezone") == nil {
			dst.OSUpdates.TimeZone = tz
		}

		rebootSrc := osNode
		rebootKey, daysKey := "auto_reboot_enabled", "reboot_days"
		if rebootNode := findMapValue(osNode, "reboot"); rebootNode != nil && rebootNode.Kind == yaml.MappingNode {
			isCanonical = true
			rebootSrc = rebootNode
			rebootKey, daysKey = "enabled", "days"
		}
		if v, ok := readBool(rebootSrc, rebootKey); ok {
			dst.OSUpdates.AutoRebootEnabled = v
		}
		if days, ok := readSlice(rebootSrc, daysKey); ok {
			dst.OSUpdates.RebootDays = days
		}
		if st, ok := readStr(rebootSrc, "start_time"); ok {
			dst.OSUpdates.StartTime = st
		}
		if et, ok := readStr(rebootSrc, "end_time"); ok {
			dst.OSUpdates.EndTime = et
		}
		if delay, ok := readStr(rebootSrc, "lock_release_delay"); ok {
			dst.OSUpdates.LockReleaseDelay = delay
		}
	}

	if k3sNode := findMapValue(autoNode, "k3s_upgrade"); k3sNode != nil && k3sNode.Kind == yaml.MappingNode {
		if v, ok := readBool(k3sNode, "enabled"); ok {
			dst.K3sUpgrade.Enabled = v
		}
		if ch, ok := readStr(k3sNode, "channel"); ok {
			lower := strings.ToLower(strings.TrimSpace(ch))
			switch {
			case lower == ChannelMinor:
				dst.K3sUpgrade.Channel = ChannelMinor
			case lower == ChannelPatch || minorChannelRe.MatchString(lower):
				dst.K3sUpgrade.Channel = ChannelPatch
			default:
				dst.K3sUpgrade.Channel = ch
			}
		}
		if days, ok := readSlice(k3sNode, "days"); ok && len(days) > 0 {
			dst.K3sUpgrade.Day = days[0]
			isCanonical = true
		} else if d, ok := readStr(k3sNode, "day"); ok {
			dst.K3sUpgrade.Day = d
		}
		kStart, hasKStart := readStr(k3sNode, "start_time")
		kEnd, hasKEnd := readStr(k3sNode, "end_time")
		if hasKStart && hasKEnd {
			dst.K3sUpgrade.Window = kStart + "-" + kEnd
			isCanonical = true
		} else if win, ok := readStr(k3sNode, "window"); ok {
			dst.K3sUpgrade.Window = win
		}
		if conc, ok, err := nodeInt(findMapValue(k3sNode, "concurrency")); err != nil && firstErr == nil {
			firstErr = err
		} else if ok {
			dst.K3sUpgrade.Concurrency = conc
		}
		if mode, ok := readStr(k3sNode, "approval_mode"); ok {
			switch strings.ToLower(strings.TrimSpace(mode)) {
			case "auto-merge-patch-cve", ApprovalModePatchCVE:
				dst.K3sUpgrade.ApprovalMode = ApprovalModePatchCVE
			case ApprovalModePR:
				dst.K3sUpgrade.ApprovalMode = ApprovalModePR
			default:
				dst.K3sUpgrade.ApprovalMode = mode
			}
		}
	}

	if gatesNode := findMapValue(autoNode, "safety_gates"); gatesNode != nil && gatesNode.Kind == yaml.MappingNode {
		gateMap := []struct {
			canonical string
			legacy    string
			dst       *bool
		}{
			{"vault_not_ready", "require_vault_unsealed", &dst.SafetyGates.RequireVaultUnsealed},
			{"longhorn_instance_manager_not_ready", "require_longhorn_ready", &dst.SafetyGates.RequireLonghornReady},
			{"cnpg_instance_not_ready", "require_cnpg_healthy", &dst.SafetyGates.RequireCNPGHealthy},
			{"kube_node_not_ready", "require_nodes_ready", &dst.SafetyGates.RequireNodesReady},
		}
		for _, gm := range gateMap {
			if v, ok := readBool(gatesNode, gm.canonical); ok {
				*gm.dst = v
				isCanonical = true
			} else if v, ok := readBool(gatesNode, gm.legacy); ok {
				*gm.dst = v
			}
		}
		if v, ok := readBool(gatesNode, "abort_on_critical_alerts"); ok {
			dst.SafetyGates.AbortOnCriticalAlerts = v
		}
		if rx, ok := readStr(gatesNode, "alert_filter_regexp"); ok {
			alertRegexp = rx
		}
	}

	if firstErr != nil {
		return false, "", firstErr
	}
	return isCanonical, alertRegexp, nil
}

// PatchClusterConfigYAML validates settings and surgically updates only
// cluster.auto_maintenance in raw using the canonical myk3s nested schema while
// preserving unrelated lines, comments, and extra myk3s policy fields.
func PatchClusterConfigYAML(raw []byte, settings Settings) ([]byte, bool, error) {
	normalized, err := NormalizeAndValidate(settings)
	if err != nil {
		return nil, false, err
	}

	existing, err := ParseClusterConfigYAML(raw)
	if err != nil {
		return nil, false, err
	}
	wantRegexp := BuildAlertFilterRegexp(normalized.SafetyGates)
	if existing.HasAutoMaintenance &&
		existing.IsCanonicalSchema &&
		existing.AlertFilterRegexp == wantRegexp &&
		EqualSettings(existing.Settings, normalized) {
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
		if spliced, ok := spliceAutoMaintenanceBlock(raw, root, clusterNode, normalized, existing.K3sVersion); ok {
			if verifyPatchedYAML(spliced, normalized) == nil {
				changed := !bytes.Equal(raw, spliced)
				return spliced, changed, nil
			}
		}
	}

	// Fallback: full yaml.Node AST update for flow-style or edge-case YAML.
	updated, err := replaceAutoMaintenanceAST(&doc, clusterNode, normalized, existing.K3sVersion)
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
	if !reparsed.HasAutoMaintenance || !reparsed.IsCanonicalSchema || !EqualSettings(reparsed.Settings, want) {
		return errors.New("patched cluster YAML failed round-trip verification")
	}
	if reparsed.AlertFilterRegexp != BuildAlertFilterRegexp(want.SafetyGates) {
		return errors.New("patched cluster YAML alert_filter_regexp mismatch")
	}
	return nil
}

func spliceAutoMaintenanceBlock(raw []byte, root, clusterNode *yaml.Node, settings Settings, k3sVersion string) ([]byte, bool) {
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

	childIndent := 2
	if len(clusterNode.Content) >= 2 && clusterNode.Content[0].Column > 1 {
		childIndent = clusterNode.Content[0].Column - 1
	}

	keyIdx := -1
	for i := 0; i+1 < len(clusterNode.Content); i += 2 {
		if clusterNode.Content[i].Value == "auto_maintenance" {
			keyIdx = i
			break
		}
	}

	var outLines []string
	if keyIdx >= 0 {
		startLine := clusterNode.Content[keyIdx].Line - 1
		if startLine < 0 || startLine >= len(lines) {
			return nil, false
		}
		endLine := findBlockEndLine(lines, startLine, childIndent)
		renderedLines, err := patchExistingBlockLines(lines[startLine:endLine], childIndent, settings, k3sVersion)
		if err != nil {
			return nil, false
		}
		outLines = make([]string, 0, len(lines)-(endLine-startLine)+len(renderedLines))
		outLines = append(outLines, lines[:startLine]...)
		outLines = append(outLines, renderedLines...)
		outLines = append(outLines, lines[endLine:]...)
	} else {
		renderedLines, err := renderNewAutoMaintenanceBlock(settings, k3sVersion, childIndent)
		if err != nil {
			return nil, false
		}
		insertLine := findClusterInsertLine(lines, root)
		outLines = make([]string, 0, len(lines)+len(renderedLines)+2)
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

func patchExistingBlockLines(blockLines []string, baseIndent int, settings Settings, k3sVersion string) ([]string, error) {
	dedented := make([]string, len(blockLines))
	for i, line := range blockLines {
		if leadingSpaces(line) >= baseIndent {
			dedented[i] = line[baseIndent:]
		} else {
			dedented[i] = line
		}
	}
	var subDoc yaml.Node
	if err := yaml.Unmarshal([]byte(strings.Join(dedented, "\n")+"\n"), &subDoc); err != nil {
		return nil, err
	}
	subMap := documentMapping(&subDoc)
	if subMap == nil {
		return nil, errors.New("auto_maintenance block is not a mapping")
	}
	autoNode := findMapValue(subMap, "auto_maintenance")
	if autoNode == nil || autoNode.Kind != yaml.MappingNode {
		autoNode = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		setMapValue(subMap, "auto_maintenance", autoNode)
	}
	applySettingsToAutoMaintenanceNode(autoNode, settings, k3sVersion)
	return encodeYAMLNodeIndented(&subDoc, baseIndent)
}

func renderNewAutoMaintenanceBlock(settings Settings, k3sVersion string, baseIndent int) ([]string, error) {
	autoNode := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	applySettingsToAutoMaintenanceNode(autoNode, settings, k3sVersion)
	wrapper := &yaml.Node{
		Kind: yaml.MappingNode,
		Tag:  "!!map",
		Content: []*yaml.Node{
			scalarNode("auto_maintenance", 0),
			autoNode,
		},
	}
	return encodeYAMLNodeIndented(wrapper, baseIndent)
}

func encodeYAMLNodeIndented(node *yaml.Node, baseIndent int) ([]string, error) {
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(node); err != nil {
		return nil, err
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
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

func applySettingsToAutoMaintenanceNode(autoNode *yaml.Node, settings Settings, k3sVersion string) {
	setMapValue(autoNode, "timezone", scalarNode(settings.OSUpdates.TimeZone, yaml.DoubleQuotedStyle))

	// os_updates (preserve existing Ansible keys such as cadence, weekly_day, upgrade_time, etc.)
	osNode := ensureMapNode(autoNode, "os_updates")
	deleteMapKeys(osNode, "unattended_upgrades_enabled", "auto_reboot_enabled", "reboot_days", "start_time", "end_time", "time_zone", "lock_release_delay")
	setMapValue(osNode, "enabled", boolNode(settings.OSUpdates.UnattendedUpgradesEnabled))

	rebootNode := ensureMapNode(osNode, "reboot")
	setMapValue(rebootNode, "enabled", boolNode(settings.OSUpdates.AutoRebootEnabled))
	setMapValue(rebootNode, "lock_release_delay", scalarNode(settings.OSUpdates.LockReleaseDelay, yaml.DoubleQuotedStyle))
	setMapValue(rebootNode, "days", stringSliceNode(settings.OSUpdates.RebootDays))
	setMapValue(rebootNode, "start_time", scalarNode(settings.OSUpdates.StartTime, yaml.DoubleQuotedStyle))
	setMapValue(rebootNode, "end_time", scalarNode(settings.OSUpdates.EndTime, yaml.DoubleQuotedStyle))

	// k3s_upgrade (preserve post_complete_delay and sync suspended if present)
	k3sNode := ensureMapNode(autoNode, "k3s_upgrade")
	deleteMapKeys(k3sNode, "day", "window")
	setMapValue(k3sNode, "enabled", boolNode(settings.K3sUpgrade.Enabled))
	if findMapValue(k3sNode, "suspended") != nil {
		setMapValue(k3sNode, "suspended", boolNode(!settings.K3sUpgrade.Enabled))
	}

	existingChannel, _, _ := nodeString(findMapValue(k3sNode, "channel"))
	yamlChannel := resolveYAMLK3sChannel(settings.K3sUpgrade.Channel, k3sVersion, existingChannel)
	setMapValue(k3sNode, "channel", scalarNode(yamlChannel, yaml.DoubleQuotedStyle))

	yamlApproval := ApprovalModePR
	if settings.K3sUpgrade.ApprovalMode == ApprovalModePatchCVE {
		yamlApproval = "auto-merge-patch-cve"
	}
	setMapValue(k3sNode, "approval_mode", scalarNode(yamlApproval, yaml.DoubleQuotedStyle))
	setMapValue(k3sNode, "days", stringSliceNode([]string{settings.K3sUpgrade.Day}))

	kStart, kEnd := splitWindowStrings(settings.K3sUpgrade.Window)
	setMapValue(k3sNode, "start_time", scalarNode(kStart, yaml.DoubleQuotedStyle))
	setMapValue(k3sNode, "end_time", scalarNode(kEnd, yaml.DoubleQuotedStyle))
	setMapValue(k3sNode, "concurrency", intNode(settings.K3sUpgrade.Concurrency))

	// safety_gates (canonical myk3s booleans + synchronized alert_filter_regexp)
	gatesNode := ensureMapNode(autoNode, "safety_gates")
	deleteMapKeys(gatesNode, "require_vault_unsealed", "require_longhorn_ready", "require_cnpg_healthy", "require_nodes_ready")
	setMapValue(gatesNode, "vault_not_ready", boolNode(settings.SafetyGates.RequireVaultUnsealed))
	setMapValue(gatesNode, "longhorn_instance_manager_not_ready", boolNode(settings.SafetyGates.RequireLonghornReady))
	setMapValue(gatesNode, "cnpg_instance_not_ready", boolNode(settings.SafetyGates.RequireCNPGHealthy))
	setMapValue(gatesNode, "kube_node_not_ready", boolNode(settings.SafetyGates.RequireNodesReady))
	setMapValue(gatesNode, "abort_on_critical_alerts", boolNode(settings.SafetyGates.AbortOnCriticalAlerts))
	setMapValue(gatesNode, "alert_filter_regexp", scalarNode(BuildAlertFilterRegexp(settings.SafetyGates), yaml.DoubleQuotedStyle))
}

func resolveYAMLK3sChannel(apiChannel, k3sVersion, existingChannel string) string {
	if apiChannel == ChannelMinor {
		return ChannelMinor
	}
	if pv := parseK3sVersion(k3sVersion); pv.valid {
		return fmt.Sprintf("v%d.%d", pv.major, pv.minor)
	}
	if minorChannelRe.MatchString(strings.TrimSpace(existingChannel)) {
		return strings.TrimSpace(existingChannel)
	}
	return ChannelPatch
}

func splitWindowStrings(window string) (string, string) {
	parts := strings.Split(window, "-")
	if len(parts) != 2 {
		return "", ""
	}
	return strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1])
}

func replaceAutoMaintenanceAST(doc *yaml.Node, clusterNode *yaml.Node, settings Settings, k3sVersion string) ([]byte, error) {
	autoNode := findMapValue(clusterNode, "auto_maintenance")
	if autoNode == nil || autoNode.Kind != yaml.MappingNode {
		autoNode = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		setMapValue(clusterNode, "auto_maintenance", autoNode)
	}
	applySettingsToAutoMaintenanceNode(autoNode, settings, k3sVersion)

	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(doc); err != nil {
		return nil, err
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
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
		if leadingSpaces(line) <= baseIndent {
			break
		}
		end++
	}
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

func ensureMapNode(mapping *yaml.Node, key string) *yaml.Node {
	if existing := findMapValue(mapping, key); existing != nil && existing.Kind == yaml.MappingNode {
		return existing
	}
	child := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	setMapValue(mapping, key, child)
	return child
}

func setMapValue(mapping *yaml.Node, key string, val *yaml.Node) {
	for i := 0; i+1 < len(mapping.Content); i += 2 {
		if mapping.Content[i].Value == key {
			// Preserve existing inline comments on the value node when replacing scalars/sequences.
			prev := mapping.Content[i+1]
			if val.LineComment == "" && prev.LineComment != "" {
				val.LineComment = prev.LineComment
			}
			if val.FootComment == "" && prev.FootComment != "" {
				val.FootComment = prev.FootComment
			}
			mapping.Content[i+1] = val
			return
		}
	}
	mapping.Content = append(mapping.Content, scalarNode(key, 0), val)
}

func deleteMapKeys(mapping *yaml.Node, keys ...string) {
	if mapping == nil || mapping.Kind != yaml.MappingNode || len(keys) == 0 {
		return
	}
	drop := make(map[string]bool, len(keys))
	for _, k := range keys {
		drop[k] = true
	}
	filtered := make([]*yaml.Node, 0, len(mapping.Content))
	for i := 0; i+1 < len(mapping.Content); i += 2 {
		if drop[mapping.Content[i].Value] {
			continue
		}
		filtered = append(filtered, mapping.Content[i], mapping.Content[i+1])
	}
	mapping.Content = filtered
}

func scalarNode(val string, style yaml.Style) *yaml.Node {
	return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: val, Style: style}
}

func boolNode(val bool) *yaml.Node {
	return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!bool", Value: strconv.FormatBool(val)}
}

func intNode(val int) *yaml.Node {
	return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!int", Value: strconv.Itoa(val)}
}

func stringSliceNode(vals []string) *yaml.Node {
	seq := &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
	if len(vals) == 0 {
		seq.Style = yaml.FlowStyle
		return seq
	}
	for _, v := range vals {
		seq.Content = append(seq.Content, scalarNode(v, 0))
	}
	return seq
}

func nodeString(n *yaml.Node) (string, bool, error) {
	if n == nil || n.Tag == "!!null" {
		return "", false, nil
	}
	if n.Kind != yaml.ScalarNode {
		return "", false, fmt.Errorf("expected scalar string, got kind %d", n.Kind)
	}
	return n.Value, true, nil
}

func nodeBool(n *yaml.Node) (bool, bool, error) {
	if n == nil || n.Tag == "!!null" {
		return false, false, nil
	}
	var b bool
	if err := n.Decode(&b); err != nil {
		return false, false, err
	}
	return b, true, nil
}

func nodeInt(n *yaml.Node) (int, bool, error) {
	if n == nil || n.Tag == "!!null" {
		return 0, false, nil
	}
	var v int
	if err := n.Decode(&v); err != nil {
		return 0, false, err
	}
	return v, true, nil
}

func nodeStringSlice(n *yaml.Node) ([]string, bool, error) {
	if n == nil || n.Tag == "!!null" {
		return nil, false, nil
	}
	var out []string
	if err := n.Decode(&out); err != nil {
		return nil, false, err
	}
	return out, true, nil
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
