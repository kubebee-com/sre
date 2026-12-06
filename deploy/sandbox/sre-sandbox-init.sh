#!/bin/sh
# Sourced or executed at the start of the sandboxed agent container to bind
# kubectl/helm/git/codex/MCP clients strictly to the in-pod guardrail proxy.
set -eu

mkdir -p "${HOME:-/workspace}/.kube" "${CODEX_HOME:-${HOME:-/workspace}/.codex}" "${HOME:-/workspace}/.config/sre"

if [ -n "${SRE_KUBE_PROXY_URL:-}" ] && [ -n "${SRE_PROXY_TOKEN:-}" ]; then
  TLS_SKIP_LINE=""
  case "${SRE_KUBE_PROXY_URL}" in
    https://*) TLS_SKIP_LINE="    insecure-skip-tls-verify: true" ;;
  esac
  cat > "${HOME:-/workspace}/.kube/config" <<EOF
apiVersion: v1
kind: Config
clusters:
- name: sre-guardrail
  cluster:
    server: ${SRE_KUBE_PROXY_URL}
${TLS_SKIP_LINE}
contexts:
- name: sre-guardrail
  context:
    cluster: sre-guardrail
    user: sre-sandbox
current-context: sre-guardrail
users:
- name: sre-sandbox
  user:
    token: ${SRE_PROXY_TOKEN}
EOF
  chmod 0600 "${HOME:-/workspace}/.kube/config" 2>/dev/null || true
  export KUBECONFIG="${HOME:-/workspace}/.kube/config"

  # Wait briefly for guardrail-proxy native sidecar /healthz before launching harness.
  i=0
  while [ "$i" -lt 20 ]; do
    if curl -kfsS --noproxy '*' "${SRE_KUBE_PROXY_URL}/healthz" >/dev/null 2>&1; then
      break
    fi
    i=$((i + 1))
    sleep 1
  done
fi

if [ -d /workspace/gitops ] || [ -d /workspace/repos ]; then
  git config --global --add safe.directory /workspace/gitops 2>/dev/null || true
  if [ -d /workspace/repos ]; then
    for repo_dir in /workspace/repos/*; do
      [ -d "$repo_dir" ] && git config --global --add safe.directory "$repo_dir" 2>/dev/null || true
    done
  fi
  git config --global user.name "kubebee-sre-bot" 2>/dev/null || true
  git config --global user.email "sre-agent@kubebee.local" 2>/dev/null || true
fi

CODEX_CFG_PATH="${CODEX_HOME:-${HOME:-/workspace}/.codex}/config.toml"
SAFE_BASE_URL=$(printf '%s' "${OPENAI_BASE_URL:-${OPENAI_API_ENDPOINT:-}}" | tr -d '"\r\n')
SAFE_WIRE_API=$(printf '%s' "${OPENAI_WIRE_API:-responses}" | tr -d '"\r\n')
SAFE_MCP_SCRIPT=$(printf '%s' "${SRE_MCP_SCRIPT:-/usr/local/share/sre-mcp/sre_readonly_mcp.py}" | tr -d '"\r\n')

cat > "${CODEX_CFG_PATH}" <<'EOF'
approval_policy = "never"
EOF
if [ -n "${SAFE_BASE_URL}" ]; then
  cat >> "${CODEX_CFG_PATH}" <<EOF
model_provider = "openai-custom"

[model_providers.openai-custom]
name = "OpenAI"
base_url = "${SAFE_BASE_URL}"
wire_api = "${SAFE_WIRE_API}"
supports_websockets = false
env_key = "OPENAI_API_KEY"
requires_openai_auth = true

EOF
else
  echo "warning: OPENAI_BASE_URL/OPENAI_API_ENDPOINT unset; skipping Codex provider config" >&2
fi

cat >> "${CODEX_CFG_PATH}" <<EOF
# Kubebee SRE Sandbox read-only diagnostics MCP server
[mcp_servers.kubebee_ro]
command = "python3"
args = ["${SAFE_MCP_SCRIPT}"]
env_vars = ["SRE_PROXY_TOKEN", "SRE_OBS_PROXY_URL", "SRE_GITOPS_REPOS", "KUBECONFIG"]
EOF
