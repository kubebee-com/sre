---
name: gitops-pr-workflow
description: Safe branch-scoped GitOps & multi-repo remediation Pull Request workflow for Kubebee SRE PhasePR and Phase 2.
---

# GitOps & Multi-Repo PR Remediation Workflow

> **FluxCD GitOps-First Rule**: Because this cluster is reconciled by FluxCD, durable fixes (resource limits, PDBs, Helm values, CronJobs, NetworkPolicies, Ingresses, image versions, and app code) MUST be persisted through a GitOps PR rather than imperative `kubectl patch` mutations that FluxCD will revert.

1. **Phase 1 (`plan` — read-only)**:
   - `/workspace/gitops` (default repo) and `/workspace/repos/<repo-key>` (additional allowlisted repos) are mounted **read-only**.
   - Inspect manifests, Helm charts, or application code and return `action_type: "GitOpsPR"`, a minimal unified diff in `gitops_patch`, and `target_repo` matching the repository key when targeting a non-default repository.
   - Use read-only MCP tools (`kube_get`, `kube_events`, `kube_logs`, `prom_query`, `prom_alerts`, `alertmanager_alerts`, `repo_list`, `gitops_inspect`) to verify root cause before proposing edits.
2. **PhasePR (`pr` — read-only Kubernetes + branch-scoped PR) & Phase 2 (`apply`)**:
   - In `PhasePR`, Kubernetes API access remains strictly **READ-ONLY**; only the repository working copy is writable.
   - Always create/reset the deterministic branch prefixed with `sre-fix/` from the repository base branch (`main`):
     `git -C <repo-dir> checkout -B "<branch>"`
   - Never modify secrets, vault files (`data/.vault/**`), SSH/kube credentials, or `.github/workflows/**` — the guardrail proxy rejects forbidden paths and secret patterns before creating a PR.
   - Run repository validation checks (`helm template`, `kubectl kustomize`, or configured test command) before committing.
   - Push to the guardrail GitOps remote:
     - Default repo: `http://x-access-token:${SRE_PROXY_TOKEN}@127.0.0.1:18082/git/`
     - Named repo `<key>`: `http://x-access-token:${SRE_PROXY_TOKEN}@127.0.0.1:18082/git/<key>/`
   - Open or update the PR via:
     `/usr/local/bin/sre-gitops-pr --repo <key> --title "<summary>" --head "<sre-fix/...>" --base "<main>" --draft --body "<root cause + diff summary + verification + rollback>"`
   - If a PR for the same branch is already open, `sre-gitops-pr` updates it in place; if a human reviewer previously closed it without merging, it refuses to reopen (`skipped_closed: true`).
3. Never hardcode credentials or tokens in git remotes, patches, or commit messages.
