package scanner

import "testing"

func TestNonFatalWriteFailureIsVisibleWithoutCrashEscalation(t *testing.T) {
	const warning = "WARN background write-through failed (non-fatal) error=HTTP 404"
	lines := matchingOperationalFailureLines(warning)
	if len(lines) != 1 || classifyPodLogSeverity(lines) != SeverityMedium || hasProcessCrashSignal(warning) {
		t.Fatalf("expected a visible non-fatal warning, got %q with severity %s", lines, classifyPodLogSeverity(lines))
	}
	for _, failure := range []string{"fatal: process stopped", "panic: bad state", "failed to reconcile"} {
		line := warning + " " + failure
		if classifyPodLogSeverity([]string{line}) != SeverityHigh {
			t.Errorf("missed serious signal in %q", line)
		}
	}
}
