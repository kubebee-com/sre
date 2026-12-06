package scanner

import (
	"context"
	"fmt"
	"strings"
)

// scanHPAs analyzes HorizontalPodAutoscalers for unreadable metrics or scaling limit traps
func (s *ClusterScanner) scanHPAs(ctx context.Context, namespace string) ([]*Issue, error) {
	hpas, err := s.client.AutoscalingV2().HorizontalPodAutoscalers(namespace).List(ctx, listOptionsForScan(ctx))
	if err != nil {
		return nil, err
	}

	var issues []*Issue
	for _, h := range hpas.Items {
		for _, cond := range h.Status.Conditions {
			if cond.Type == "ScalingActive" && cond.Status == "False" {
				issues = append(issues, &Issue{
					ID:            generateIssueID(h.Namespace, "HPA", h.Name, string(CategoryHPAMetricsUnavailable)),
					Namespace:     h.Namespace,
					Kind:          "HorizontalPodAutoscaler",
					Name:          h.Name,
					Severity:      SeverityHigh,
					Category:      CategoryHPAMetricsUnavailable,
					Summary:       fmt.Sprintf("HPA cannot compute replica count: %s", cond.Reason),
					Details:       fmt.Sprintf("HPA '%s' ScalingActive is False: %s. Metric server may be down or metrics query failed.", h.Name, cond.Message),
					FirstObserved: cond.LastTransitionTime.Time,
					LastObserved:  cond.LastTransitionTime.Time,
				})
			}
			if cond.Type == "ScalingLimited" && cond.Status == "True" && cond.Reason == "TooManyReplicas" {
				issues = append(issues, &Issue{
					ID:            generateIssueID(h.Namespace, "HPA", h.Name, string(CategoryHPAScalingLimited)),
					Namespace:     h.Namespace,
					Kind:          "HorizontalPodAutoscaler",
					Name:          h.Name,
					Severity:      SeverityMedium,
					Category:      CategoryHPAScalingLimited,
					Summary:       fmt.Sprintf("HPA has capped out at maxReplicas (%d)", h.Spec.MaxReplicas),
					Details:       fmt.Sprintf("HPA '%s' desired replicas is at or exceeds maxReplicas limit %d. Workload is under sustained high load.", h.Name, h.Spec.MaxReplicas),
					FirstObserved: cond.LastTransitionTime.Time,
					LastObserved:  cond.LastTransitionTime.Time,
				})
			}
		}
	}
	return issues, nil
}

// scanPDBs analyzes PodDisruptionBudgets for 0 allowed disruptions (which blocks node drains)
func (s *ClusterScanner) scanPDBs(ctx context.Context, namespace string) ([]*Issue, error) {
	pdbs, err := s.client.PolicyV1().PodDisruptionBudgets(namespace).List(ctx, listOptionsForScan(ctx))
	if err != nil {
		return nil, err
	}

	var issues []*Issue
	for _, pdb := range pdbs.Items {
		if pdb.Status.DisruptionsAllowed != 0 || pdb.Status.ExpectedPods <= 0 {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(pdb.Annotations["sre.kubebee.com/ignore-pdb-drain-check"]), "true") {
			continue
		}
		if pdb.Status.CurrentHealthy < pdb.Status.DesiredHealthy {
			issues = append(issues, &Issue{
				ID:            generateIssueID(pdb.Namespace, "PodDisruptionBudget", pdb.Name, string(CategoryPDBDisruptionsBlocked)),
				Namespace:     pdb.Namespace,
				Kind:          "PodDisruptionBudget",
				Name:          pdb.Name,
				Severity:      SeverityMedium,
				Category:      CategoryPDBDisruptionsBlocked,
				Summary:       fmt.Sprintf("PDB allows 0 disruptions (CurrentHealthy: %d < Desired: %d)", pdb.Status.CurrentHealthy, pdb.Status.DesiredHealthy),
				Details:       fmt.Sprintf("PodDisruptionBudget '%s' has 0 disruptions allowed. Node upgrades/drains will be blocked until unhealthy pods recover.", pdb.Name),
				FirstObserved: pdb.CreationTimestamp.Time,
				LastObserved:  pdb.CreationTimestamp.Time,
			})
			continue
		}
		// Detect healthy single-replica workloads guarded by a 0-disruption PDB
		// (e.g. minAvailable=1 or maxUnavailable=0 with ExpectedPods==1), which
		// permanently blocks kubectl drain and Kured node reboots.
		if pdb.Status.ExpectedPods == 1 && pdb.Status.DesiredHealthy >= 1 {
			if pdb.Namespace == "longhorn-system" && strings.HasPrefix(pdb.Name, "instance-manager-") {
				continue
			}
			issues = append(issues, &Issue{
				ID:            generateIssueID(pdb.Namespace, "PodDisruptionBudget", pdb.Name, string(CategoryPDBDisruptionsBlocked)),
				Namespace:     pdb.Namespace,
				Kind:          "PodDisruptionBudget",
				Name:          pdb.Name,
				Severity:      SeverityMedium,
				Category:      CategoryPDBDisruptionsBlocked,
				Summary:       fmt.Sprintf("Single-replica PDB '%s' permanently blocks node drains (ExpectedPods: 1, DisruptionsAllowed: 0)", pdb.Name),
				Details:       fmt.Sprintf("PodDisruptionBudget '%s' in namespace '%s' protects a single-replica workload (ExpectedPods=%d, CurrentHealthy=%d, DesiredHealthy=%d) with DisruptionsAllowed=0. This permanently blocks Kured and manual node drains. Fix via GitOps PR by scaling replicas >= 2 or disabling/removing the PDB for single-instance workloads.", pdb.Name, pdb.Namespace, pdb.Status.ExpectedPods, pdb.Status.CurrentHealthy, pdb.Status.DesiredHealthy),
				FirstObserved: pdb.CreationTimestamp.Time,
				LastObserved:  pdb.CreationTimestamp.Time,
			})
		}
	}
	return issues, nil
}
