package scanner

import (
	"strings"
	"time"
)

func matchContainerLogLines(logs string, target podLogTarget, previous, hostPID, selfAgent bool) []string {
	if target.name == "falco" && target.kind == "regular" && !previous && target.status.Ready && target.status.State.Running != nil {
		logs = filterFalcoStartup(logs, hostPID)
	}
	return matchLogLinesForPod(logs, target.restartCount == 0, selfAgent)
}

// Filter before the five-line evidence cap so real failures remain visible.
// A missing banner or an unfamiliar log format leaves the evidence intact.
func filterFalcoStartup(logs string, hostPID bool) string {
	var started, arm64 bool
	lines := strings.Split(logs, "\n")
	kept := lines[:0]
	for _, line := range lines {
		if len(line) > len(time.ANSIC) && line[len(time.ANSIC)] == ':' {
			if _, err := time.Parse(time.ANSIC, line[:len(time.ANSIC)]); err == nil {
				msg := strings.TrimSpace(line[len(time.ANSIC)+1:])
				if strings.HasPrefix(msg, "Falco version: ") {
					started, arm64 = true, strings.HasSuffix(msg, " (aarch64)")
				}
				if started && expectedFalcoStartup(msg, hostPID, arm64) {
					continue
				}
			}
		}
		kept = append(kept, line)
	}
	return strings.Join(kept, "\n")
}

func expectedFalcoStartup(msg string, hostPID, arm64 bool) bool {
	// Falco falls back to procfs outside the host PID namespace.
	if !hostPID && msg == "[libs]: libpman: disabled BPF iterators (not running in the root PID namespace, or failed to determine it)" {
		return true
	}
	// Native ARM64 has neither of these legacy syscall tracepoints.
	if arm64 {
		for _, call := range []string{"creat", "open"} {
			tracepoint := "'syscalls/sys_enter_" + call + "'"
			if msg == "[libs]: libbpf: failed to determine tracepoint "+tracepoint+" perf event ID: No such file or directory" ||
				msg == "[libs]: libbpf: prog '"+call+"_e': failed to create tracepoint "+tracepoint+" perf event: No such file or directory" {
				return true
			}
		}
	}
	return false
}
