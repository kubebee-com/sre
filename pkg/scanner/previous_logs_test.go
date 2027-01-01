package scanner

import (
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"testing"
	"time"
)

func TestPreviousLogWindowOnRecoveredContainer(t *testing.T) {
	now := time.Now()
	for _, tc := range []struct {
		age         time.Duration
		ready, want bool
	}{
		{25 * time.Hour, true, false}, {24 * time.Hour, true, true}, {time.Hour, true, true}, {25 * time.Hour, false, true},
	} {
		status := corev1.ContainerStatus{Name: "worker", Ready: tc.ready, RestartCount: 1, LastTerminationState: corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{FinishedAt: metav1.NewTime(now.Add(-tc.age))}}}
		targets := podLogTargets(&corev1.Pod{Status: corev1.PodStatus{ContainerStatuses: []corev1.ContainerStatus{status}}})
		if !targets[0].canReadCurrentLogs || shouldReadPreviousLogs(targets[0], now) != tc.want {
			t.Errorf("unexpected log selection %+v", tc)
		}
	}
}

func TestPreviousCrashOnRecoveredContainerStopsPaging(t *testing.T) {
	now := time.Now()
	crash := []string{"level=fatal msg=\"Error starting manager: Operation cannot be fulfilled\""}
	for _, tc := range []struct {
		age             time.Duration
		ready, previous bool
		want            Severity
	}{
		{6 * time.Hour, true, true, SeverityMedium},
		{6 * time.Hour, true, false, SeverityHigh},
		{6 * time.Hour, false, true, SeverityHigh},
		{time.Minute, true, true, SeverityHigh},
		{time.Hour, true, true, SeverityHigh},
	} {
		at := metav1.NewTime(now.Add(-tc.age))
		cs := corev1.ContainerStatus{Ready: tc.ready, RestartCount: 1, State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{StartedAt: at}}, LastTerminationState: corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{FinishedAt: at}}}
		if got := classifyPodLogTaskSeverity(crash, tc.previous, cs, now); got != tc.want {
			t.Errorf("%+v returned %s", tc, got)
		}
	}
}
