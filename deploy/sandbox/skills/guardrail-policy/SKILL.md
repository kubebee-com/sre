---
name: guardrail-policy
description: Operational guardrails enforced by the in-pod Kubebee guardrail proxy and seccomp/egress policy.
---

# Sandbox Guardrail Policy

- All Kubernetes API traffic goes through `KUBECONFIG` -> `https://127.0.0.1:18080`.
  - Phase 1 (`plan`) and PhasePR (`pr`): strictly read-only (`GET`/`HEAD`/`OPTIONS` only) with the read-only ServiceAccount (`sre-agent-solver-ro`).
  - Phase 2 (`apply`): bounded operational remediation (`pods delete`, `deployments/statefulsets/daemonsets/replicasets/nodes patch`, FluxCD reconcile).
  - Always denied across all phases: `secrets`, `pods/exec`, `pods/attach`, `pods/portforward`, `pods/proxy`, RBAC/CRD/webhook writes, `gracePeriodSeconds=0`, and protected namespaces (`kube-system`, `sre`).
- All read-only observability queries go through `SRE_OBS_PROXY_URL` (`http://127.0.0.1:18083`):
  - Strictly `GET`/`HEAD` on `/prometheus/api/v1/{query,query_range,alerts,rules}` and `/alertmanager/api/v2/alerts`.
- All GitOps traffic goes through `SRE_GITOPS_PROXY_URL` (`http://127.0.0.1:18082`):
  - Pushes and PRs are allowed only in `PhasePR` and `PhaseApply`, strictly on `sre-fix/*` branches, enforcing path-deny lists, secret scanning, open-PR limits, and closed-PR non-reopening.
- All outbound HTTP traffic goes through `HTTP_PROXY`/`HTTPS_PROXY=http://127.0.0.1:18128` + `LD_PRELOAD=/usr/local/lib/libsre_egress_guard.so`. Cloud metadata IPs (`169.254.169.254`, `fd00:ec2::254`) and internal RFC1918/CGNAT ranges are blocked fail-closed.
