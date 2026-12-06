#!/bin/sh
# Helper inside PhasePR and Phase 2 sandbox containers to open or update a
# GitOps Pull Request via the guardrail-proxy sidecar without holding
# GITOPS_TOKEN or GitHub App credentials inside the agent container.
set -eu

REPO=""
TITLE=""
BODY=""
HEAD=""
BASE="${SRE_GITOPS_BASE_BRANCH:-main}"
DRAFT="false"
AUTO_MERGE="false"
LABELS=""

while [ $# -gt 0 ]; do
  case "$1" in
    --repo) REPO="${2:-}"; shift 2 ;;
    --title) TITLE="${2:-}"; shift 2 ;;
    --body) BODY="${2:-}"; shift 2 ;;
    --head) HEAD="${2:-}"; shift 2 ;;
    --base) BASE="${2:-}"; shift 2 ;;
    --draft) DRAFT="true"; shift 1 ;;
    --no-draft) DRAFT="false"; shift 1 ;;
    --auto-merge) AUTO_MERGE="true"; shift 1 ;;
    --label)
      if [ -n "$LABELS" ]; then
        LABELS="${LABELS},${2:-}"
      else
        LABELS="${2:-}"
      fi
      shift 2
      ;;
    *)
      echo "usage: sre-gitops-pr --title <title> --head <sre-fix/...> [--repo <key>] [--body <body>] [--base <main>] [--draft] [--label <name>] [--auto-merge]" >&2
      exit 2
      ;;
  esac
done

WORK_DIR="/workspace/gitops"
if [ -n "$REPO" ] && [ -d "/workspace/repos/${REPO}" ]; then
  WORK_DIR="/workspace/repos/${REPO}"
fi

if [ -z "$HEAD" ] && [ -d "$WORK_DIR" ]; then
  HEAD=$(git -C "$WORK_DIR" rev-parse --abbrev-ref HEAD 2>/dev/null || true)
fi
if [ -z "$TITLE" ] || [ -z "$HEAD" ]; then
  echo "error: --title and --head are required" >&2
  exit 2
fi

PROXY_URL="${SRE_GITOPS_PROXY_URL:-http://127.0.0.1:18082}/gitops/pr"
PAYLOAD=$(jq -cn \
  --arg repo "$REPO" \
  --arg title "$TITLE" \
  --arg body "$BODY" \
  --arg head "$HEAD" \
  --arg base "$BASE" \
  --arg labels "$LABELS" \
  --argjson draft "$DRAFT" \
  --argjson auto_merge "$AUTO_MERGE" \
  '{
    repo: $repo,
    title: $title,
    body: $body,
    head: $head,
    base: $base,
    draft: $draft,
    auto_merge: $auto_merge,
    labels: ($labels | split(",") | map(gsub("^\\s+|\\s+$"; "")) | map(select(length > 0)))
  }')

RESP_FILE=$(mktemp /tmp/sre-pr-resp.XXXXXX)
trap 'rm -f "$RESP_FILE"' EXIT

HTTP_CODE=$(curl -sS --noproxy '*' \
  -o "$RESP_FILE" \
  -w "%{http_code}" \
  -X POST "$PROXY_URL" \
  -H "Content-Type: application/json" \
  -H "X-SRE-Proxy-Token: ${SRE_PROXY_TOKEN:-}" \
  -d "$PAYLOAD")

if [ "$HTTP_CODE" = "200" ] || [ "$HTTP_CODE" = "201" ] || [ "$HTTP_CODE" = "409" ]; then
  printf '\n===SRE_PR_RESULT_BEGIN===\n'
  cat "$RESP_FILE"
  printf '\n===SRE_PR_RESULT_END===\n'
  exit 0
fi

echo "sre-gitops-pr failed (HTTP ${HTTP_CODE}):" >&2
cat "$RESP_FILE" >&2
exit 1
