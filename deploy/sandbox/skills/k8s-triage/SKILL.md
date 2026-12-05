---
name: k8s-triage
description: Read-only Kubernetes root-cause triage inside the Kubebee SRE sandbox.
---

# Kubernetes Read-Only Investigation Skill

1. Inspect the failing resource directly with `kubectl get -n <ns> <kind>/<name> -o yaml` and `kubectl describe`.
2. Inspect recent sorted events: `kubectl get events -n <ns> --sort-by=.lastTimestamp`.
3. Inspect current and previous pod logs: `kubectl logs -n <ns> <pod> --previous --tail=150`.
4. Check service routing mismatches with `kubectl get svc,endpoints,endpointslice -n <ns>`.
5. Check FluxCD status when GitOps-managed: `kubectl get helmreleases,kustomizations -A`.
6. Never attempt to access `Secret` resources, `pods/exec`, `pods/portforward`, or cloud metadata endpoints; the guardrail proxy blocks and audits those requests.
