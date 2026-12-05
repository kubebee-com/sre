---
name: gitops-pr-workflow
description: Safe branch-scoped GitOps remediation and Pull Request workflow for Kubebee SRE Phase 2.
---

# GitOps PR Remediation Workflow

1. In Phase 1 (planning), `/workspace/gitops` is mounted **read-only**. Inspect the relevant HelmRelease, Kustomization, or manifest under `/workspace/gitops` and capture the minimal diff in `gitops_patch`.
2. In Phase 2 (human-approved execution), `/workspace/gitops` is writable:
   - Always branch from `main` using the `sre-fix/` prefix:
     `git -C /workspace/gitops checkout -b "sre-fix/<proposal-id>"`
   - Never push directly to `main`, `master`, or `prod`.
   - Push to the guardrail GitOps remote:
     `git -C /workspace/gitops push "http://x-access-token:${SRE_PROXY_TOKEN}@127.0.0.1:18082/git/" "HEAD:refs/heads/sre-fix/<proposal-id>"`
   - Create the PR via `/usr/local/bin/sre-gitops-pr --title "<summary>" --head "sre-fix/<proposal-id>" --base "${SRE_GITOPS_BASE_BRANCH:-main}" --body "<root cause + verification>"`.
3. Never hardcode credentials or tokens in git remotes or commit messages.
