package agentharness

import (
	"context"
	"fmt"
	"strings"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
)

// ClassifyIsolationTier maps a Kubernetes RuntimeClassName to a normalized
// isolation tier label ("microvm", "gvisor", or "hardened-pod").
func ClassifyIsolationTier(runtimeClass string) string {
	lower := strings.ToLower(strings.TrimSpace(runtimeClass))
	switch {
	case lower == "", lower == RuntimePod, lower == "runc", lower == "crun":
		return IsolationTierHardenedPod
	case lower == RuntimeGVisor, lower == "runsc", strings.HasPrefix(lower, "gvisor-"):
		return IsolationTierGVisor
	case lower == RuntimeMicroVM,
		lower == RuntimeKata,
		lower == RuntimeKataFC,
		lower == RuntimeKataQEMU,
		lower == RuntimeKataCLH,
		lower == RuntimeFirecracker,
		strings.HasPrefix(lower, "kata-"),
		strings.HasPrefix(lower, "firecracker-"),
		strings.HasPrefix(lower, "microvm-"):
		return IsolationTierMicroVM
	default:
		return sanitizeLabelValue(lower)
	}
}

// ResolveRuntimeClass selects the sandbox RuntimeClassName (supporting gVisor,
// Kata/Firecracker microVMs, and "auto" / "microvm" probing against cluster
// node.k8s.io/v1 RuntimeClasses with configurable fallback).
func ResolveRuntimeClass(ctx context.Context, client kubernetes.Interface, cfg Config) (string, string, error) {
	norm := cfg.Normalized()
	requested := strings.TrimSpace(norm.RuntimeClassName)
	lowerReq := strings.ToLower(requested)

	if lowerReq == "" || lowerReq == RuntimePod {
		return "", IsolationTierHardenedPod, nil
	}

	fallback := strings.TrimSpace(norm.RuntimeFallback)
	strict := strings.EqualFold(fallback, "strict") || strings.EqualFold(fallback, "none")

	var available map[string]bool
	var listErr error
	if client != nil {
		if ctx == nil {
			ctx = context.Background()
		}
		list, err := client.NodeV1().RuntimeClasses().List(ctx, metav1.ListOptions{})
		if err != nil {
			listErr = err
		} else {
			available = make(map[string]bool, len(list.Items))
			for _, rc := range list.Items {
				available[rc.Name] = true
			}
		}
	}

	if client == nil || (listErr != nil && (apierrors.IsForbidden(listErr) || apierrors.IsNotFound(listErr) || apierrors.IsMethodNotSupported(listErr))) || len(available) == 0 {
		if lowerReq == RuntimeAuto || lowerReq == RuntimeMicroVM {
			if strict {
				return "", "", fmt.Errorf("requested runtime %q requires cluster RuntimeClass discovery (strict fallback disabled)", requested)
			}
			if strings.EqualFold(fallback, RuntimePod) || fallback == "" {
				return "", IsolationTierHardenedPod, nil
			}
			return fallback, ClassifyIsolationTier(fallback), nil
		}
		if listErr != nil && strict && !apierrors.IsForbidden(listErr) && !apierrors.IsNotFound(listErr) {
			return "", "", fmt.Errorf("probe RuntimeClass %q: %w", requested, listErr)
		}
		return requested, ClassifyIsolationTier(requested), nil
	}

	if lowerReq == RuntimeAuto {
		candidates := norm.PreferredRuntimes
		if len(candidates) == 0 {
			candidates = DefaultAutoRuntimeClasses
		}
		for _, candidate := range candidates {
			c := strings.TrimSpace(candidate)
			if c != "" && available[c] {
				return c, ClassifyIsolationTier(c), nil
			}
		}
		return resolveRuntimeFallback(requested, fallback, strict, available)
	}

	if lowerReq == RuntimeMicroVM {
		candidates := microVMCandidates(norm.PreferredRuntimes)
		for _, candidate := range candidates {
			if available[candidate] {
				return candidate, IsolationTierMicroVM, nil
			}
		}
		return resolveRuntimeFallback(requested, fallback, strict, available)
	}

	if available[requested] {
		return requested, ClassifyIsolationTier(requested), nil
	}
	if strict {
		return "", "", fmt.Errorf("requested RuntimeClass %q is not registered in cluster", requested)
	}
	return resolveRuntimeFallback(requested, fallback, false, available)
}

func microVMCandidates(preferred []string) []string {
	seen := make(map[string]bool, len(preferred)+len(DefaultMicroVMRuntimeClasses))
	out := make([]string, 0, len(preferred)+len(DefaultMicroVMRuntimeClasses))
	for _, item := range preferred {
		trimmed := strings.TrimSpace(item)
		if trimmed == "" || seen[trimmed] {
			continue
		}
		if ClassifyIsolationTier(trimmed) == IsolationTierMicroVM {
			seen[trimmed] = true
			out = append(out, trimmed)
		}
	}
	for _, item := range DefaultMicroVMRuntimeClasses {
		if !seen[item] {
			seen[item] = true
			out = append(out, item)
		}
	}
	return out
}

func resolveRuntimeFallback(requested, fallback string, strict bool, available map[string]bool) (string, string, error) {
	if strict {
		return "", "", fmt.Errorf("no matching RuntimeClass available for %q", requested)
	}
	if strings.EqualFold(fallback, RuntimePod) {
		return "", IsolationTierHardenedPod, nil
	}
	if fallback != "" && available[fallback] {
		return fallback, ClassifyIsolationTier(fallback), nil
	}
	if available[RuntimeGVisor] {
		return RuntimeGVisor, IsolationTierGVisor, nil
	}
	if fallback != "" && len(available) == 0 {
		return fallback, ClassifyIsolationTier(fallback), nil
	}
	return "", IsolationTierHardenedPod, nil
}
