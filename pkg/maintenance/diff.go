package maintenance

import (
	"fmt"
	"strings"
)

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
