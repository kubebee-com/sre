---
name: k8s-triage
description: Read-only Kubernetes root-cause triage and FluxCD GitOps mapping inside the Kubebee SRE sandbox.
---

# Kubernetes Read-Only Investigation Skill

1. Inspect the failing resource directly with `kubectl get -n <ns> <kind>/<name> -o yaml` and `kubectl describe`.
2. Inspect recent sorted events: `kubectl get events -n <ns> --sort-by=.lastTimestamp`.
3. Inspect current and previous pod logs: `kubectl logs -n <ns> <pod> --previous --tail=150`.
4. Check Prometheus/Alertmanager signals via the read-only observability MCP tools (`prom_query`, `prom_alerts`, `alertmanager_alerts`) when investigating throttling, alert rules, or trends.
5. Check service routing mismatches with `kubectl get svc,endpoints,endpointslice -n <ns>`.
6. **Trace FluxCD GitOps ownership**:
   - Check `kustomize.toolkit.fluxcd.io/name`, `helm.toolkit.fluxcd.io/name`, `meta.helm.sh/release-name`, and `kubectl get helmreleases,kustomizations -A`.
   - Locate the corresponding Helm values, manifest, or application code under `/workspace/gitops` (or `/workspace/repos/<repo-key>`).
   - **Always prefer `action_type: "GitOpsPR"`** with a minimal unified diff in `gitops_patch` and `target_repo` so fixes are persisted in Git and reconciled declaratively by FluxCD rather than overwritten on the next reconcile.
7. Never attempt to access `Secret` resources, `pods/exec`, `pods/portforward`, or cloud metadata endpoints; the guardrail proxy blocks and audits those requests.
