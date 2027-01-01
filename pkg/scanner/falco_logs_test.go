package scanner

import (
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
)

func TestFalcoStartupDoesNotHideOperationalFailures(t *testing.T) {
	const startup = `Fri Jan 01 07:44:52 2027: Falco version: 0.45.2 (aarch64)
Fri Jan 01 07:44:53 2027: [libs]: libpman: disabled BPF iterators (not running in the root PID namespace, or failed to determine it)
Fri Jan 01 07:45:04 2027: [libs]: libbpf: failed to determine tracepoint 'syscalls/sys_enter_creat' perf event ID: No such file or directory
Fri Jan 01 07:45:04 2027: [libs]: libbpf: prog 'creat_e': failed to create tracepoint 'syscalls/sys_enter_creat' perf event: No such file or directory
Fri Jan 01 07:45:04 2027: [libs]: libbpf: failed to determine tracepoint 'syscalls/sys_enter_open' perf event ID: No such file or directory
Fri Jan 01 07:45:04 2027: [libs]: libbpf: prog 'open_e': failed to create tracepoint 'syscalls/sys_enter_open' perf event: No such file or directory`
	target := podLogTarget{kind: "regular", name: "falco", status: corev1.ContainerStatus{Ready: true, State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{}}}}
	check := func(logs string, previous, hostPID bool, want int) {
		t.Helper()
		if got := matchContainerLogLines(logs, target, previous, hostPID, false); len(got) != want {
			t.Errorf("want %d signals, got %q", want, got)
		}
	}
	check(startup, false, false, 0)
	check(startup, false, true, 1)
	check(startup, true, false, 5)
	check(strings.ReplaceAll(startup, "aarch64", "x86_64"), false, false, 4)
	check(strings.ReplaceAll(startup, "sys_enter_open", "sys_enter_openat"), false, false, 2)
	check(strings.ReplaceAll(startup, "No such file or directory", "Permission denied"), false, false, 4)
	check(strings.SplitN(startup, "\n", 2)[1], false, false, 5)
	const failure = "failed to create webhook connection"
	lines := matchContainerLogLines(startup+"\n"+failure, target, false, false, false)
	if len(lines) != 1 || lines[0] != failure || classifyPodLogSeverity(lines) != SeverityHigh {
		t.Fatalf("real failure lost behind startup messages: %q", lines)
	}
	target.status.Ready = false
	check(startup, false, false, 5)
	target.status.Ready = true
	target.name = "worker"
	check(startup, false, false, 5)
}
