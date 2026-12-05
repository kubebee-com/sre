#!/bin/sh
# Helper inside the Phase 2 sandbox container to open a GitOps Pull Request via
# the guardrail-proxy sidecar without holding GITOPS_TOKEN inside the container.
set -eu

TITLE=""
BODY=""
HEAD=""
BASE="${SRE_GITOPS_BASE_BRANCH:-main}"

while [ $# -gt 0 ]; do
  case "$1" in
    --title) TITLE="${2:-}"; shift 2 ;;
    --body) BODY="${2:-}"; shift 2 ;;
    --head) HEAD="${2:-}"; shift 2 ;;
    --base) BASE="${2:-}"; shift 2 ;;
    *) echo "usage: sre-gitops-pr --title <title> --head <sre-fix/...> [--body <body>] [--base <main>]" >&2; exit 2 ;;
  esac
done

if [ -z "$HEAD" ] && [ -d /workspace/gitops ]; then
  HEAD=$(git -C /workspace/gitops rev-parse --abbrev-ref HEAD 2>/dev/null || true)
fi
if [ -z "$TITLE" ] || [ -z "$HEAD" ]; then
  echo "error: --title and --head are required" >&2
  exit 2
fi

PROXY_URL="${SRE_GITOPS_PROXY_URL:-http://127.0.0.1:18082}/gitops/pr"
PAYLOAD=$(jq -cn --arg title "$TITLE" --arg body "$BODY" --arg head "$HEAD" --arg base "$BASE" \
  '{title: $title, body: $body, head: $head, base: $base}')

exec curl -fsS --noproxy '*' \
  -X POST "$PROXY_URL" \
  -H "Content-Type: application/json" \
  -H "X-SRE-Proxy-Token: ${SRE_PROXY_TOKEN:-}" \
  -d "$PAYLOAD"
