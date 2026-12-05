---
name: guardrail-policy
description: Operational guardrails enforced by the in-pod Kubebee guardrail proxy and seccomp/egress policy.
---

# Sandbox Guardrail Policy

- All Kubernetes API traffic goes through `KUBECONFIG` -> `http://127.0.0.1:18080`.
  - Phase 1 (`plan`): strictly read-only (`GET`/`HEAD` only).
  - Phase 2 (`apply`): bounded operational remediation (`pods delete`, `deployments/statefulsets/daemonsets/replicasets/nodes patch`, FluxCD reconcile).
  - Always denied: `secrets`, `pods/exec`, `pods/attach`, `pods/portforward`, `pods/proxy`, RBAC/CRD/webhook writes, `gracePeriodSeconds=0`, and protected namespaces (`kube-system`, `sre`).
- All outbound HTTP traffic goes through `HTTP_PROXY`/`HTTPS_PROXY=http://127.0.0.1:18128` + `LD_PRELOAD=/usr/local/lib/libsre_egress_guard.so`. Cloud metadata IPs (`169.254.169.254`, `fd00:ec2::254`) and internal RFC1918/CGNAT ranges are blocked fail-closed.
