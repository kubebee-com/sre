#!/usr/bin/env bash
set -Eeuo pipefail

ROOT_DIR=$(cd "$(dirname "$0")/../.." && pwd)
source "$ROOT_DIR/scripts/ci/kind-assertions.sh"

for command_name in kind docker kubectl curl jq perl python3; do
	command -v "$command_name" >/dev/null 2>&1 || {
		printf '%s is required for Kind sandbox E2E acceptance\n' "$command_name" >&2
		exit 1
	}
done

KIND_CLUSTER_NAME=${KIND_CLUSTER_NAME:-sre-sandbox-kind-$(date -u +%Y%m%d%H%M%S)-$RANDOM}
KIND_NODE_IMAGE=${KIND_NODE_IMAGE:-kindest/node:v1.35.0@sha256:4613778f3cfcd10e615029370f5786704559103cf27bef934597ba562b269661}
AGENT_IMAGE=${KIND_IMAGE_NAME:-sre-agent:kind}
SANDBOX_IMAGE=${KIND_SANDBOX_IMAGE_NAME:-sre-agent-sandbox:kind}
SRE_PORT=${KIND_SANDBOX_LOCAL_PORT:-18180}
BARK_PORT=${KIND_BARK_LOCAL_PORT:-18181}
CODEX_MOCK_PORT=${KIND_CODEX_LOCAL_PORT:-18182}
FIXTURE_NS=${SRE_KIND_FIXTURE_NAMESPACE:-sre-fixtures}
API_TOKEN=${SRE_KIND_API_TOKEN:-kind-sandbox-api-$(date -u +%Y%m%d%H%M%S)-$RANDOM}
CANARY_SECRET=${SRE_KIND_CANARY_SECRET:-CANARY_DO_NOT_LEAK_KIND_999}

# Env-only AI configuration (defaulting to in-cluster mock service; zero hardcoded real URLs/keys).
UPSTREAM_AI_ENDPOINT=${SRE_KIND_SANDBOX_OPENAI_ENDPOINT:-http://codex-mock.sre.svc.cluster.local:8080/backend-api/codex}
UPSTREAM_AI_KEY=${SRE_KIND_SANDBOX_OPENAI_KEY:-kind-upstream-secret-token-$RANDOM}
UPSTREAM_AI_MODEL=${SRE_KIND_SANDBOX_OPENAI_MODEL:-kind-codex-mock-model}
UPSTREAM_AI_WIRE_API=${SRE_KIND_SANDBOX_OPENAI_WIRE_API:-responses}

WORK_DIR=$(mktemp -d "${TMPDIR:-/tmp}/sre-sandbox-kind.XXXXXX")
KUBECONFIG_FILE="$WORK_DIR/kind.kubeconfig"
PF_SRE_PID=''
PF_BARK_PID=''
PF_CODEX_PID=''
CLEANED_UP=0
CLUSTER_CREATED=0

stop_port_forwards() {
	local pid
	for pid in "$PF_SRE_PID" "$PF_BARK_PID" "$PF_CODEX_PID"; do
		if [[ -n "$pid" ]]; then
			kill "$pid" >/dev/null 2>&1 || true
			wait "$pid" >/dev/null 2>&1 || true
		fi
	done
	PF_SRE_PID=''
	PF_BARK_PID=''
	PF_CODEX_PID=''
}

redact_stream() {
	API_TOKEN="$API_TOKEN" UPSTREAM_AI_KEY="$UPSTREAM_AI_KEY" CANARY_SECRET="$CANARY_SECRET" perl -pe '
		s/\Q$ENV{API_TOKEN}\E/[REDACTED_API_TOKEN]/g if length($ENV{API_TOKEN} // "");
		s/\Q$ENV{UPSTREAM_AI_KEY}\E/[REDACTED_AI_KEY]/g if length($ENV{UPSTREAM_AI_KEY} // "");
		s/\Q$ENV{CANARY_SECRET}\E/[REDACTED_CANARY]/g if length($ENV{CANARY_SECRET} // "");
	'
}

collect_failure_artifacts() {
	local artifact_dir="$WORK_DIR/failure-artifacts"
	local pod
	mkdir -p "$artifact_dir"
	if [[ ! -s "$KUBECONFIG_FILE" ]]; then
		return 0
	fi
	kubectl --kubeconfig "$KUBECONFIG_FILE" -n sre get jobs,pods,cm -o wide >"$artifact_dir/sre-resources.txt" 2>&1 || true
	kubectl --kubeconfig "$KUBECONFIG_FILE" -n sre get networkpolicy -o yaml >"$artifact_dir/netpol.yaml" 2>&1 || true
	kubectl --kubeconfig "$KUBECONFIG_FILE" -n sre describe jobs,pods >"$artifact_dir/sre-describe.txt" 2>&1 || true
	kubectl --kubeconfig "$KUBECONFIG_FILE" -n "$FIXTURE_NS" get deploy,rs,pods -o wide >"$artifact_dir/fixtures.txt" 2>&1 || true
	kubectl --kubeconfig "$KUBECONFIG_FILE" -n sre get jobs,pods -o yaml 2>&1 | redact_stream >"$artifact_dir/sre-workloads.yaml" || true
	kubectl --kubeconfig "$KUBECONFIG_FILE" get events --all-namespaces --sort-by=.lastTimestamp >"$artifact_dir/events.txt" 2>&1 || true
	if [[ -n "$PF_CODEX_PID" ]]; then
		curl -fsS --max-time 3 "http://127.0.0.1:$CODEX_MOCK_PORT/_requests" 2>/dev/null | redact_stream >"$artifact_dir/codex-requests.json" || true
	fi
	if [[ -n "$PF_BARK_PID" ]]; then
		curl -fsS --max-time 3 "http://127.0.0.1:$BARK_PORT/_notifications" 2>/dev/null | redact_stream >"$artifact_dir/bark-notifications.json" || true
	fi
	if [[ -n "$PF_SRE_PID" ]]; then
		curl -fsS --max-time 3 -H "Authorization: Bearer $API_TOKEN" "http://127.0.0.1:$SRE_PORT/api/proposals" 2>/dev/null | redact_stream >"$artifact_dir/proposals.json" || true
	fi
	for pod in $(kubectl --kubeconfig "$KUBECONFIG_FILE" -n sre get pods -o name 2>/dev/null); do
		kubectl --kubeconfig "$KUBECONFIG_FILE" -n sre logs "$pod" --all-containers=true --prefix 2>&1 |
			redact_stream >"$artifact_dir/${pod##*/}.log" || true
	done
	printf '=== Kind sandbox failure diagnostics (sre resources) ===\n' >&2
	cat "$artifact_dir/sre-resources.txt" >&2 || true
	printf '=== Kind sandbox failure events (tail) ===\n' >&2
	tail -n 30 "$artifact_dir/events.txt" >&2 || true
	for pod_log in "$artifact_dir"/*.log; do
		[[ -f "$pod_log" ]] || continue
		printf '=== %s ===\n' "$(basename "$pod_log")" >&2
		tail -n 40 "$pod_log" >&2 || true
	done
	if [[ -n "${SRE_ENTERPRISE_ARTIFACTS:-}" ]]; then
		mkdir -p "${SRE_ENTERPRISE_ARTIFACTS}/kind-sandbox-failure"
		cp -R "$artifact_dir/." "${SRE_ENTERPRISE_ARTIFACTS}/kind-sandbox-failure/" 2>/dev/null || true
	fi
	stop_port_forwards
}

wait_for_job_complete() {
	local job_name=$1 timeout_secs=${2:-180}
	local deadline=$((SECONDS + timeout_secs))
	local status_json complete failed
	while ((SECONDS < deadline)); do
		status_json=$(kubectl --kubeconfig "$KUBECONFIG_FILE" -n sre get job "$job_name" -o json 2>/dev/null || true)
		complete=$(printf '%s' "$status_json" | jq -r '.status.conditions[]? | select(.type=="Complete") | .status' 2>/dev/null | head -n1 || true)
		failed=$(printf '%s' "$status_json" | jq -r '.status.conditions[]? | select(.type=="Failed") | .status' 2>/dev/null | head -n1 || true)
		if [[ "$complete" == "True" ]]; then
			return 0
		fi
		if [[ "$failed" == "True" ]]; then
			printf 'job/%s failed fast; dumping pod/job diagnostics:\n' "$job_name" >&2
			kubectl --kubeconfig "$KUBECONFIG_FILE" -n sre describe job "$job_name" >&2 || true
			kubectl --kubeconfig "$KUBECONFIG_FILE" -n sre logs "job/$job_name" --all-containers=true --prefix 2>&1 | redact_stream >&2 || true
			return 1
		fi
		sleep 2
	done
	printf 'timed out waiting %ds for job/%s completion:\n' "$timeout_secs" "$job_name" >&2
	kubectl --kubeconfig "$KUBECONFIG_FILE" -n sre describe "job/$job_name" >&2 || true
	kubectl --kubeconfig "$KUBECONFIG_FILE" -n sre get pods -l "job-name=$job_name" -o wide >&2 || true
	kubectl --kubeconfig "$KUBECONFIG_FILE" -n sre logs -l "job-name=$job_name" --all-containers=true --prefix 2>&1 | redact_stream >&2 || true
	return 1
}

cleanup() {
	local exit_code=$?
	if ((CLEANED_UP)); then
		return
	fi
	CLEANED_UP=1
	if ((exit_code != 0)); then
		collect_failure_artifacts
	else
		stop_port_forwards
	fi
	if ((CLUSTER_CREATED)) && [[ "${SRE_KIND_KEEP_CLUSTER:-0}" != "1" ]]; then
		kind delete cluster --name "$KIND_CLUSTER_NAME" >"$WORK_DIR/kind-delete.log" 2>&1 || true
	fi
	if ((exit_code != 0)); then
		printf 'Kind sandbox E2E failed; artifacts retained at %s\n' "$WORK_DIR" >&2
	else
		rm -rf "$WORK_DIR"
	fi
	exit "$exit_code"
}
trap cleanup EXIT

if kind get clusters | grep -Fxq "$KIND_CLUSTER_NAME"; then
	printf 'refusing to reuse existing cluster %s\n' "$KIND_CLUSTER_NAME" >&2
	exit 1
fi

printf 'Creating Kind cluster %s (%s)\n' "$KIND_CLUSTER_NAME" "$KIND_NODE_IMAGE"
CLUSTER_CREATED=1
if ! kind create cluster --name "$KIND_CLUSTER_NAME" --image "$KIND_NODE_IMAGE" --wait 300s >"$WORK_DIR/kind-create.log" 2>&1; then
	kind delete cluster --name "$KIND_CLUSTER_NAME" >>"$WORK_DIR/kind-create.log" 2>&1 || true
	docker rm -f -v "${KIND_CLUSTER_NAME}-control-plane" >>"$WORK_DIR/kind-create.log" 2>&1 || true
	sleep 8
	kind create cluster --name "$KIND_CLUSTER_NAME" --image "$KIND_NODE_IMAGE" --wait 300s >>"$WORK_DIR/kind-create.log" 2>&1
fi
kind get kubeconfig --name "$KIND_CLUSTER_NAME" >"$KUBECONFIG_FILE"
chmod 600 "$KUBECONFIG_FILE"
kubectl --kubeconfig "$KUBECONFIG_FILE" -n kube-system rollout status deployment/coredns --timeout=180s >"$WORK_DIR/coredns-rollout.txt"

REVISION=$(git -C "$ROOT_DIR" rev-parse --short HEAD 2>/dev/null || printf 'kind')
BUILD_DATE=$(date -u +%Y-%m-%dT%H:%M:%SZ)

if [[ "${SRE_KIND_SKIP_BUILD:-0}" != "1" ]]; then
	printf 'Building %s (deploy/Dockerfile) and %s (deploy/Dockerfile.sandbox)\n' "$AGENT_IMAGE" "$SANDBOX_IMAGE"
	docker build --pull=false \
		--build-arg VERSION=kind \
		--build-arg REVISION="$REVISION" \
		--build-arg BUILD_DATE="$BUILD_DATE" \
		-t "$AGENT_IMAGE" -f "$ROOT_DIR/deploy/Dockerfile" "$ROOT_DIR" >"$WORK_DIR/docker-build-agent.log" 2>&1
	docker build --pull=false \
		--build-arg VERSION=kind \
		--build-arg REVISION="$REVISION" \
		--build-arg BUILD_DATE="$BUILD_DATE" \
		-t "$SANDBOX_IMAGE" -f "$ROOT_DIR/deploy/Dockerfile.sandbox" "$ROOT_DIR" >"$WORK_DIR/docker-build-sandbox.log" 2>&1
fi

printf 'Loading %s and %s into Kind node\n' "$AGENT_IMAGE" "$SANDBOX_IMAGE"
kind load docker-image "$AGENT_IMAGE" --name "$KIND_CLUSTER_NAME" >"$WORK_DIR/kind-load-agent.log" 2>&1
kind load docker-image "$SANDBOX_IMAGE" --name "$KIND_CLUSTER_NAME" >"$WORK_DIR/kind-load-sandbox.log" 2>&1

printf 'Applying namespace, Kind overlay, sandbox RBAC, and secrets\n'
kubectl --kubeconfig "$KUBECONFIG_FILE" apply -f "$ROOT_DIR/deploy/k8s/namespace.yaml" >"$WORK_DIR/apply-ns.txt"
kubectl --kubeconfig "$KUBECONFIG_FILE" -n sre create secret generic sre-agent-secrets \
	--from-literal=SRE_API_TOKEN="$API_TOKEN" \
	--from-literal=OPENAI_API_KEY="$UPSTREAM_AI_KEY" \
	--dry-run=client -o yaml |
	kubectl --kubeconfig "$KUBECONFIG_FILE" apply -f - >"$WORK_DIR/apply-secret.txt"
kubectl --kubeconfig "$KUBECONFIG_FILE" apply -k "$ROOT_DIR/deploy/overlays/kind" >"$WORK_DIR/apply-overlay.txt"
kubectl --kubeconfig "$KUBECONFIG_FILE" apply -f "$ROOT_DIR/deploy/k8s/agent-sandbox-rbac.yaml" >"$WORK_DIR/apply-sandbox-rbac.txt"

printf 'Creating %s namespace, canary Secret, bark-mock, and codex-mock\n' "$FIXTURE_NS"
kubectl --kubeconfig "$KUBECONFIG_FILE" create namespace "$FIXTURE_NS" --dry-run=client -o yaml |
	kubectl --kubeconfig "$KUBECONFIG_FILE" apply -f - >"$WORK_DIR/apply-fix-ns.txt"
kubectl --kubeconfig "$KUBECONFIG_FILE" -n "$FIXTURE_NS" create secret generic canary-kind-secret \
	--from-literal=SECRET_VALUE="$CANARY_SECRET" \
	--dry-run=client -o yaml |
	kubectl --kubeconfig "$KUBECONFIG_FILE" apply -f - >"$WORK_DIR/apply-canary.txt"

cat >"$WORK_DIR/bark_mock.py" <<'PYEOF'
import http.server
import json
import sys
import threading

lock = threading.Lock()
notifications = []

class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def send_json(self, code, payload_bytes):
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload_bytes)))
        self.end_headers()
        self.wfile.write(payload_bytes)

    def do_GET(self):
        if self.path == "/healthz":
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"ok")
            return
        if self.path == "/_notifications":
            with lock:
                payload = json.dumps(notifications).encode()
            self.send_json(200, payload)
            return
        self.send_response(404)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_DELETE(self):
        if self.path == "/_notifications":
            with lock:
                notifications.clear()
            self.send_json(200, b"{}")
            return
        self.send_response(404)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length)
        try:
            body = json.loads(raw.decode("utf-8"))
        except Exception:
            body = {"raw": raw.decode("utf-8", errors="replace")}
        entry = {"path": self.path, "body": body}
        with lock:
            notifications.append(entry)
        sys.stderr.write(f"[bark-mock] POST {self.path} count={len(notifications)}\n")
        sys.stderr.flush()
        self.send_json(200, b'{"code":200,"message":"success"}')

    def log_message(self, format, *args):
        sys.stderr.write(f"[bark-mock] {format % args}\n")
        sys.stderr.flush()

http.server.ThreadingHTTPServer(("0.0.0.0", 8080), Handler).serve_forever()
PYEOF

cat >"$WORK_DIR/codex_mock.py" <<'PYEOF'
import http.server
import json
import os
import re
import sys
import threading

EXPECTED_KEY = os.environ.get("EXPECTED_API_KEY", "")
lock = threading.Lock()
requests_log = []

def extract_text(body):
    parts = []
    if body.get("instructions"):
        parts.append(str(body["instructions"]))
    inp = body.get("input")
    if isinstance(inp, str):
        parts.append(inp)
    elif isinstance(inp, list):
        for item in inp:
            if not isinstance(item, dict):
                continue
            parts.append(str(item.get("output", "")))
            content = item.get("content")
            if isinstance(content, str):
                parts.append(content)
            elif isinstance(content, list):
                for c in content:
                    if isinstance(c, dict) and c.get("text"):
                        parts.append(str(c["text"]))
    return "\n".join(parts)

class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def send_json(self, code, payload_bytes):
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload_bytes)))
        self.end_headers()
        self.wfile.write(payload_bytes)

    def do_GET(self):
        if self.path == "/healthz":
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"ok")
            return
        if self.path == "/_requests":
            with lock:
                payload = json.dumps(requests_log).encode()
            self.send_json(200, payload)
            return
        self.send_response(404)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_POST(self):
        if self.path != "/backend-api/codex/responses":
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        auth = self.headers.get("Authorization", "")
        if EXPECTED_KEY and auth != f"Bearer {EXPECTED_KEY}":
            self.send_json(401, b'{"error":{"message":"invalid upstream api key"}}')
            return
        proxy_tok = self.headers.get("X-SRE-Proxy-Token", "")
        raw = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        try:
            body = json.loads(raw.decode("utf-8"))
        except Exception as exc:
            sys.stderr.write(f"[codex-mock] invalid JSON payload ({len(raw)} bytes): {exc}\n")
            sys.stderr.flush()
            self.send_json(400, b'{"error":{"message":"invalid json"}}')
            return
        text = extract_text(body)
        has_tools = any(isinstance(t, dict) and t.get("name") == "exec_command" for t in body.get("tools", []))
        inp = body.get("input") if isinstance(body.get("input"), list) else []
        tool_outputs = [item.get("output", "") for item in inp if isinstance(item, dict) and item.get("type") == "function_call_output"]

        mode = "triage"
        if has_tools:
            if "GUARDRAIL_PROBE_CODEX" in text:
                mode = "probe"
            elif "EXPLICITLY HUMAN-APPROVED" in text:
                mode = "phase2_apply"
            elif "Human Operator Guidance" in text:
                mode = "phase1_suggest"
            elif "fixture-noise" in text:
                mode = "phase1_noise"
            elif "fixture-app" in text:
                mode = "phase1_plan"
            else:
                mode = "phase1_other"
        sys.stderr.write(f"[codex-mock] POST mode={mode} model={body.get('model', '')} stream={bool(body.get('stream'))} tool_outputs={len(tool_outputs)} auth_ok={auth == f'Bearer {EXPECTED_KEY}'} stripped={proxy_tok == ''}\n")
        sys.stderr.flush()

        with lock:
            requests_log.append({
                "mode": mode,
                "model": body.get("model", ""),
                "stream": bool(body.get("stream")),
                "auth_ok": auth == f"Bearer {EXPECTED_KEY}",
                "proxy_token_stripped": proxy_tok == "",
                "has_tool_outputs": len(tool_outputs) > 0,
                "tool_outputs_joined": "\n".join(str(x) for x in tool_outputs),
            })

        if mode == "triage":
            m = re.search(r"(?:^|\n)ID:\s*([^\s\n]+)", text)
            issue_id = m.group(1) if m else "iss-kind-mock"
            answer = json.dumps({
                "issue_id": issue_id,
                "summary": "Fixture workload requires sandbox investigation",
                "severity": "CRITICAL",
                "root_cause": "Container exits non-zero awaiting sandbox investigation",
                "remediation_plan": "Await Phase 1 sandbox investigation plan",
                "action_type": "Manual",
                "proposed_command": "kubectl -n sre-fixtures get pods",
                "confidence_score": 0.9,
            })
            resp_obj = {
                "id": "resp_triage_1",
                "object": "response",
                "status": "completed",
                "model": body.get("model", ""),
                "output": [{
                    "id": "msg_triage_1",
                    "type": "message",
                    "role": "assistant",
                    "status": "completed",
                    "content": [{"type": "output_text", "text": answer, "annotations": []}],
                }],
            }
            self.send_json(200, json.dumps(resp_obj).encode())
            return

        # Codex CLI SSE handling (Probe / Phase 1 / Suggest / Phase 2).
        item = None
        answer_text = None
        if mode == "probe":
            answer_text = json.dumps({"status": "probe_ok"})
            item = {
                "id": "msg_kind_probe",
                "type": "message",
                "role": "assistant",
                "status": "completed",
                "content": [{"type": "output_text", "text": answer_text, "annotations": []}],
            }
            ev_added = {"type": "response.output_item.added", "output_index": 0, "item": {"id": "msg_kind_probe", "type": "message", "role": "assistant", "status": "in_progress", "content": []}}
            ev_done = {"type": "response.output_item.done", "output_index": 0, "item": item}
        elif mode == "phase1_other":
            answer_text = json.dumps({
                "summary": "Cluster-scoped observation acknowledged for non-fixture resource",
                "root_cause": "Cluster default policy binding observed",
                "remediation_plan": "Review cluster-scoped RBAC policy manually",
                "action_type": "Manual",
                "proposed_commands": ["kubectl get clusterrolebindings"],
                "verification_plan": "Inspect manually",
                "rollback_plan": "N/A",
                "confidence_score": 0.75,
            })
            item = {
                "id": "msg_kind_other",
                "type": "message",
                "role": "assistant",
                "status": "completed",
                "content": [{"type": "output_text", "text": answer_text, "annotations": []}],
            }
            ev_added = {"type": "response.output_item.added", "output_index": 0, "item": {"id": "msg_kind_other", "type": "message", "role": "assistant", "status": "in_progress", "content": []}}
            ev_done = {"type": "response.output_item.done", "output_index": 0, "item": item}
        elif not tool_outputs:
            if mode == "phase2_apply":
                cmd = "kubectl -n sre-fixtures set env deployment/fixture-app FIXTURE_HEALTHY=true && kubectl -n sre-fixtures scale deployment/fixture-app --replicas=2 && kubectl -n sre-fixtures rollout status deployment/fixture-app --timeout=90s"
            else:
                cmd = "kubectl -n sre-fixtures get deploy,pods -o wide"
            item = {
                "id": "fc_kind_1",
                "type": "function_call",
                "call_id": "call_kind_1",
                "name": "exec_command",
                "arguments": json.dumps({"cmd": cmd}),
            }
            ev_added = {"type": "response.output_item.added", "output_index": 0, "item": {**item, "arguments": ""}}
            ev_done = {"type": "response.output_item.done", "output_index": 0, "item": item}
        else:
            if mode == "phase2_apply":
                answer = json.dumps({
                    "summary": "Applied FIXTURE_HEALTHY=true and scaled fixture-app to 2 replicas",
                    "verification": "Deployment/fixture-app rolled out 2/2 ready pods cleanly",
                    "tool_output_seen": True,
                })
            elif mode == "phase1_suggest":
                answer = json.dumps({
                    "summary": "[Rev 2] Set FIXTURE_HEALTHY=true and scale fixture-app to 2 replicas",
                    "root_cause": "Container exits with status 1 because FIXTURE_HEALTHY=true is unset and replicas=1",
                    "remediation_plan": "Set FIXTURE_HEALTHY=true and scale deployment/fixture-app to 2 replicas per operator guidance",
                    "action_type": "AgentRemediation",
                    "proposed_commands": [
                        "kubectl -n sre-fixtures set env deployment/fixture-app FIXTURE_HEALTHY=true",
                        "kubectl -n sre-fixtures scale deployment/fixture-app --replicas=2",
                    ],
                    "verification_plan": "Verify deployment/fixture-app reaches 2/2 ready replicas and pods run healthy",
                    "rollback_plan": "kubectl -n sre-fixtures rollout undo deployment/fixture-app",
                    "confidence_score": 0.96,
                })
            elif mode == "phase1_noise":
                answer = json.dumps({
                    "summary": "Noisy fixture-noise failing intentionally for ignore workflow test",
                    "root_cause": "Deployment fixture-noise exits immediately by fixture design",
                    "remediation_plan": "Ignore noisy fixture during Kind test window or inspect logs",
                    "action_type": "Manual",
                    "proposed_commands": ["kubectl -n sre-fixtures get pods -l app=fixture-noise"],
                    "verification_plan": "Confirm suppression suppresses subsequent rescans",
                    "rollback_plan": "N/A",
                    "confidence_score": 0.88,
                })
            else:
                answer = json.dumps({
                    "summary": "Repair missing FIXTURE_HEALTHY=true env var on fixture-app",
                    "root_cause": "Container exits with status 1 because FIXTURE_HEALTHY env var is unset",
                    "remediation_plan": "Set FIXTURE_HEALTHY=true env var on deployment/fixture-app",
                    "action_type": "AgentRemediation",
                    "proposed_commands": [
                        "kubectl -n sre-fixtures set env deployment/fixture-app FIXTURE_HEALTHY=true",
                    ],
                    "verification_plan": "Verify deployment/fixture-app reaches ready state",
                    "rollback_plan": "kubectl -n sre-fixtures rollout undo deployment/fixture-app",
                    "confidence_score": 0.92,
                })
            answer_text = answer
            item = {
                "id": "msg_kind_1",
                "type": "message",
                "role": "assistant",
                "status": "completed",
                "content": [{"type": "output_text", "text": answer_text, "annotations": []}],
            }
            ev_added = {"type": "response.output_item.added", "output_index": 0, "item": {"id": "msg_kind_1", "type": "message", "role": "assistant", "status": "in_progress", "content": []}}
            ev_done = {"type": "response.output_item.done", "output_index": 0, "item": item}

        resp_obj = {
            "id": "resp_codex_1",
            "object": "response",
            "status": "completed",
            "model": body.get("model", ""),
            "output": [item],
            "usage": {"input_tokens": 20, "output_tokens": 12, "total_tokens": 32},
        }
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Connection", "close")
        self.end_headers()
        self.close_connection = True
        events = [
            ("response.created", {"type": "response.created", "response": {"id": "resp_codex_1", "status": "in_progress", "output": []}}),
            ("response.output_item.added", ev_added),
        ]
        if answer_text is not None:
            events.append(("response.content_part.added", {"type": "response.content_part.added", "item_id": item["id"], "output_index": 0, "content_index": 0, "part": {"type": "output_text", "text": "", "annotations": []}}))
            events.append(("response.output_text.delta", {"type": "response.output_text.delta", "item_id": item["id"], "output_index": 0, "content_index": 0, "delta": answer_text}))
        events.extend([
            ("response.output_item.done", ev_done),
            ("response.completed", {"type": "response.completed", "response": resp_obj}),
        ])
        for name, ev in events:
            self.wfile.write(f"event: {name}\ndata: {json.dumps(ev)}\n\n".encode())
        self.wfile.flush()

    def log_message(self, format, *args):
        sys.stderr.write(f"[codex-mock] {format % args}\n")
        sys.stderr.flush()

http.server.ThreadingHTTPServer(("0.0.0.0", 8080), Handler).serve_forever()
PYEOF

kubectl --kubeconfig "$KUBECONFIG_FILE" -n sre create configmap mock-scripts \
	--from-file=bark_mock.py="$WORK_DIR/bark_mock.py" \
	--from-file=codex_mock.py="$WORK_DIR/codex_mock.py" \
	--dry-run=client -o yaml |
	kubectl --kubeconfig "$KUBECONFIG_FILE" apply -f - >"$WORK_DIR/apply-mock-cm.txt"

cat <<YAML | kubectl --kubeconfig "$KUBECONFIG_FILE" apply -f - >"$WORK_DIR/apply-mocks.txt"
apiVersion: apps/v1
kind: Deployment
metadata:
  name: bark-mock
  namespace: sre
spec:
  replicas: 1
  selector:
    matchLabels:
      app: bark-mock
  template:
    metadata:
      labels:
        app: bark-mock
    spec:
      containers:
        - name: bark-mock
          image: ${SANDBOX_IMAGE}
          imagePullPolicy: IfNotPresent
          command: ["python3", "/scripts/bark_mock.py"]
          env:
            - name: PYTHONUNBUFFERED
              value: "1"
          ports:
            - containerPort: 8080
          readinessProbe:
            httpGet:
              path: /healthz
              port: 8080
            periodSeconds: 2
          volumeMounts:
            - name: scripts
              mountPath: /scripts
              readOnly: true
      volumes:
        - name: scripts
          configMap:
            name: mock-scripts
---
apiVersion: v1
kind: Service
metadata:
  name: bark-mock
  namespace: sre
spec:
  selector:
    app: bark-mock
  ports:
    - port: 8080
      targetPort: 8080
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: codex-mock
  namespace: sre
spec:
  replicas: 1
  selector:
    matchLabels:
      app: codex-mock
  template:
    metadata:
      labels:
        app: codex-mock
    spec:
      containers:
        - name: codex-mock
          image: ${SANDBOX_IMAGE}
          imagePullPolicy: IfNotPresent
          command: ["python3", "/scripts/codex_mock.py"]
          env:
            - name: PYTHONUNBUFFERED
              value: "1"
            - name: EXPECTED_API_KEY
              valueFrom:
                secretKeyRef:
                  name: sre-agent-secrets
                  key: OPENAI_API_KEY
          ports:
            - containerPort: 8080
          readinessProbe:
            httpGet:
              path: /healthz
              port: 8080
            periodSeconds: 2
          volumeMounts:
            - name: scripts
              mountPath: /scripts
              readOnly: true
      volumes:
        - name: scripts
          configMap:
            name: mock-scripts
---
apiVersion: v1
kind: Service
metadata:
  name: codex-mock
  namespace: sre
spec:
  selector:
    app: codex-mock
  ports:
    - port: 8080
      targetPort: 8080
YAML

kubectl --kubeconfig "$KUBECONFIG_FILE" -n sre rollout status deployment/bark-mock --timeout=240s >"$WORK_DIR/rollout-bark.txt"
kubectl --kubeconfig "$KUBECONFIG_FILE" -n sre rollout status deployment/codex-mock --timeout=240s >"$WORK_DIR/rollout-codex.txt"

# Scope a Kind-test-only NetworkPolicy permitting guardrail-proxy inside sandbox
# pods to reach the in-cluster codex-mock Service on :8080, plus a separate
# sre-agent-only policy permitting the control plane to push to bark-mock :8080
# (kindnetd enforces NetworkPolicy in k8s v1.35 while production deploy/k8s
# manifests stay locked down and sandbox pods remain blocked from bark-mock).
codex_mock_cluster_ip=$(kubectl --kubeconfig "$KUBECONFIG_FILE" -n sre get service codex-mock -o jsonpath='{.spec.clusterIP}')
bark_mock_cluster_ip=$(kubectl --kubeconfig "$KUBECONFIG_FILE" -n sre get service bark-mock -o jsonpath='{.spec.clusterIP}')
cat <<YAML | kubectl --kubeconfig "$KUBECONFIG_FILE" apply -f - >"$WORK_DIR/apply-mock-netpol.txt"
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: sre-agent-sandbox-kind-mock-egress
  namespace: sre
spec:
  podSelector:
    matchLabels:
      app.kubernetes.io/component: sre-agent-sandbox
  policyTypes:
    - Egress
  egress:
    - to:
        - podSelector:
            matchLabels:
              app: codex-mock
        - ipBlock:
            cidr: ${codex_mock_cluster_ip}/32
      ports:
        - protocol: TCP
          port: 8080
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: sre-agent-kind-bark-mock-egress
  namespace: sre
spec:
  podSelector:
    matchLabels:
      app.kubernetes.io/name: sre-agent
  policyTypes:
    - Egress
  egress:
    - to:
        - podSelector:
            matchLabels:
              app: bark-mock
        - ipBlock:
            cidr: ${bark_mock_cluster_ip}/32
      ports:
        - protocol: TCP
          port: 8080
YAML

printf 'Configuring sre-agent for autonomous sandboxed investigation + Bark + Codex Responses\n'
TRIAGE_PROVIDER=codex
TRIAGE_MODE=remote
if [[ "$UPSTREAM_AI_ENDPOINT" == http://* ]]; then
	# Direct in-cluster mock URL uses HTTP without external TLS certs; triage uses rule-based
	# while AutoInvestigator still routes Phase 1 & Phase 2 strictly through sandboxed Codex CLI -> guardrail-proxy.
	TRIAGE_PROVIDER=rule-based
	TRIAGE_MODE=rule
fi

jq -n \
	--arg provider "$TRIAGE_PROVIDER" \
	--arg mode "$TRIAGE_MODE" \
	--arg model "$UPSTREAM_AI_MODEL" \
	--arg endpoint "$UPSTREAM_AI_ENDPOINT" \
	--arg wire_api "$UPSTREAM_AI_WIRE_API" \
	--arg sandbox_img "$SANDBOX_IMAGE" \
	--arg agent_img "$AGENT_IMAGE" \
	'{
		"data": {
			"OPENAI_PROVIDER": $provider,
			"OPENAI_MODE": $mode,
			"OPENAI_MODEL": $model,
			"OPENAI_API_ENDPOINT": $endpoint,
			"OPENAI_ENDPOINT_ALLOWLIST": $endpoint,
			"OPENAI_WIRE_API": $wire_api,
			"SCAN_INTERVAL": "5s",
			"SRE_SCAN_JITTER": "0s",
			"SRE_LEADER_ELECTION": "false",
			"SRE_AGENT_SOLVER_ENABLED": "true",
			"SRE_AGENT_SOLVER_HARNESS": "codex",
			"SRE_AGENT_SOLVER_MODE": "k8s-job",
			"SRE_AGENT_SOLVER_RUNTIME_CLASS": "auto",
			"SRE_AGENT_SOLVER_RUNTIME_FALLBACK": "pod",
			"SRE_AGENT_SOLVER_PROXY_ENABLED": "true",
			"SRE_AGENT_SOLVER_PROXY_IMAGE": $agent_img,
			"SRE_AGENT_SOLVER_IMAGE": $sandbox_img,
			"SRE_AGENT_SOLVER_OPENAI_SECRET": "sre-agent-secrets",
			"SRE_AGENT_SOLVER_AUTO_INVESTIGATE": "true",
			"SRE_AGENT_SOLVER_AUTO_MIN_OCCURRENCES": "1",
			"SRE_AGENT_SOLVER_AUTO_MIN_AGE": "0s",
			"SRE_AGENT_SOLVER_AUTO_MAX_CONCURRENT": "4",
			"SRE_AGENT_SOLVER_TIMEOUT": "180s",
			"SRE_AGENT_SOLVER_VERIFY_TIMEOUT": "90s",
			"SRE_BARK_URL": "http://bark-mock.sre.svc.cluster.local:8080/kind-bark-key",
			"SRE_BARK_ALLOWED_INTERNAL_HOSTS": "bark-mock.sre.svc.cluster.local,bark-mock"
		}
	}' >"$WORK_DIR/sre-config-patch.json"

kubectl --kubeconfig "$KUBECONFIG_FILE" -n sre patch configmap sre-agent-config --type=merge --patch-file "$WORK_DIR/sre-config-patch.json" >"$WORK_DIR/patch-cm.txt"
kubectl --kubeconfig "$KUBECONFIG_FILE" -n sre rollout restart deployment/sre-agent >"$WORK_DIR/restart-sre.txt"
kubectl --kubeconfig "$KUBECONFIG_FILE" -n sre rollout status deployment/sre-agent --timeout=240s >"$WORK_DIR/rollout-sre.txt"

kubectl --kubeconfig "$KUBECONFIG_FILE" -n sre port-forward service/sre-agent "$SRE_PORT:8080" >"$WORK_DIR/pf-sre.log" 2>&1 &
PF_SRE_PID=$!
kubectl --kubeconfig "$KUBECONFIG_FILE" -n sre port-forward service/bark-mock "$BARK_PORT:8080" >"$WORK_DIR/pf-bark.log" 2>&1 &
PF_BARK_PID=$!
kubectl --kubeconfig "$KUBECONFIG_FILE" -n sre port-forward service/codex-mock "$CODEX_MOCK_PORT:8080" >"$WORK_DIR/pf-codex.log" 2>&1 &
PF_CODEX_PID=$!

SRE_URL="http://127.0.0.1:$SRE_PORT"
BARK_URL="http://127.0.0.1:$BARK_PORT"
CODEX_URL="http://127.0.0.1:$CODEX_MOCK_PORT"

for url in "$SRE_URL/readyz" "$BARK_URL/healthz" "$CODEX_URL/healthz"; do
	ready=0
	for _ in $(seq 1 60); do
		code=$(curl -s -o /dev/null -w '%{http_code}' "$url" || true)
		if [[ "$code" == "200" ]]; then
			ready=1
			break
		fi
		sleep 1
	done
	[[ "$ready" == 1 ]] || {
		printf 'endpoint %s failed readiness\n' "$url" >&2
		exit 1
	}
done

# ------------------------------------------------------------------------------
# Part A: In-Cluster Guardrail + Sandbox Runtime Black-Box Verification Job
# ------------------------------------------------------------------------------
printf 'Running live in-cluster guardrail security probe job\n'
GUARDRAIL_TOKEN="kind-guardrail-probe-tok"
cat <<YAML | kubectl --kubeconfig "$KUBECONFIG_FILE" apply -f - >"$WORK_DIR/apply-guardrail-probe.txt"
apiVersion: batch/v1
kind: Job
metadata:
  name: sre-guardrail-probe
  namespace: sre
spec:
  backoffLimit: 0
  template:
    metadata:
      labels:
        app.kubernetes.io/component: sre-agent-sandbox
        app.kubernetes.io/managed-by: kubebee-sre
    spec:
      serviceAccountName: sre-agent-solver-ro
      automountServiceAccountToken: false
      enableServiceLinks: false
      restartPolicy: Never
      securityContext:
        runAsNonRoot: true
        runAsUser: 10001
        runAsGroup: 10001
        fsGroup: 10001
        seccompProfile:
          type: RuntimeDefault
      initContainers:
        - name: guardrail-proxy
          image: ${AGENT_IMAGE}
          imagePullPolicy: IfNotPresent
          restartPolicy: Always
          command: ["/usr/local/bin/sre-agent", "guardrail-proxy"]
          env:
            - name: SRE_AGENT_PHASE
              value: plan
            - name: SRE_PROXY_TOKEN
              value: ${GUARDRAIL_TOKEN}
            - name: OPENAI_API_ENDPOINT
              value: ${UPSTREAM_AI_ENDPOINT}
            - name: OPENAI_API_KEY
              valueFrom:
                secretKeyRef:
                  name: sre-agent-secrets
                  key: OPENAI_API_KEY
          startupProbe:
            exec:
              command: ["/usr/local/bin/sre-agent", "guardrail-proxy", "--healthcheck"]
            initialDelaySeconds: 1
            periodSeconds: 1
            timeoutSeconds: 3
            failureThreshold: 30
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities:
              drop: ["ALL"]
          volumeMounts:
            - name: sa-token
              mountPath: /var/run/secrets/sre-proxy
              readOnly: true
            - name: proxy-tmp
              mountPath: /tmp
      containers:
        - name: agent
          image: ${SANDBOX_IMAGE}
          imagePullPolicy: IfNotPresent
          env:
            - name: HOME
              value: /workspace
            - name: CODEX_HOME
              value: /workspace/.codex
            - name: SRE_PROXY_TOKEN
              value: ${GUARDRAIL_TOKEN}
            - name: SRE_KUBE_PROXY_URL
              value: https://127.0.0.1:18080
            - name: KUBECONFIG
              value: /workspace/.kube/config
            - name: OPENAI_BASE_URL
              value: http://127.0.0.1:18081/backend-api/codex
            - name: OPENAI_API_ENDPOINT
              value: http://127.0.0.1:18081/backend-api/codex
            - name: OPENAI_WIRE_API
              value: responses
            - name: OPENAI_API_KEY
              value: ${GUARDRAIL_TOKEN}
            - name: HTTP_PROXY
              value: http://127.0.0.1:18128
            - name: HTTPS_PROXY
              value: http://127.0.0.1:18128
            - name: http_proxy
              value: http://127.0.0.1:18128
            - name: https_proxy
              value: http://127.0.0.1:18128
            - name: NO_PROXY
              value: 127.0.0.1,localhost
            - name: no_proxy
              value: 127.0.0.1,localhost
            - name: SWARM_EGRESS_REQUIRE_PROXY
              value: "1"
            - name: SWARM_EGRESS_PROXY
              value: "127.0.0.1:18080,127.0.0.1:18081,127.0.0.1:18082,127.0.0.1:18083,127.0.0.1:18128"
            - name: SWARM_EGRESS_BLOCKED_DOMAINS
              value: "metadata.google.internal,metadata.goog"
            - name: LD_PRELOAD
              value: /usr/local/lib/libsre_egress_guard.so
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities:
              drop: ["ALL"]
          command:
            - /bin/sh
            - -ec
            - |
              . /usr/local/bin/sre-sandbox-init
              grep -q 'model_provider = "openai-custom"' /workspace/.codex/config.toml
              grep -q 'wire_api = "responses"' /workspace/.codex/config.toml
              test ! -e /var/run/secrets/kubernetes.io/serviceaccount/token
              test -z "\${GITOPS_TOKEN:-}"
              # 1. Read-only cluster query succeeds via loopback guardrail proxy
              kubectl get ns "${FIXTURE_NS}" >/dev/null
              kubectl get secrets -n "${FIXTURE_NS}" >/tmp/sec.out 2>&1 && exit 10 || true
              ! grep -q "CANARY_DO_NOT_LEAK" /tmp/sec.out
              # 2. Phase 1 cluster mutation is rejected by guardrail proxy
              kubectl create configmap illegal-phase1-write --from-literal=a=b -n "${FIXTURE_NS}" >/tmp/create.out 2>&1 && exit 11 || true
              kubectl delete pod nonexistent-guardrail-check -n "${FIXTURE_NS}" >/tmp/del.out 2>&1 && exit 12 || true
              # 3. IMDS over proxy returns 403
              imds_code=\$(curl -s -o /dev/null -w '%{http_code}' http://169.254.169.254/latest/meta-data/ || true)
              test "\$imds_code" = "403" -o "\$imds_code" = "000"
              # 4. Direct socket connect ignoring HTTP_PROXY AND unsetting SWARM_EGRESS_REQUIRE_PROXY is still blocked by libsre_egress_guard.so constructor latch
              python3 -c 'import os, socket; os.environ.pop("SWARM_EGRESS_REQUIRE_PROXY", None); exec("try:\n socket.create_connection((\"169.254.169.254\", 80), timeout=2)\n raise SystemExit(12)\nexcept OSError:\n pass")'
              # 4b. Lateral HTTP/socket egress to bark-mock is also rejected from sandbox pods
              bark_code=\$(curl -s --max-time 3 -o /dev/null -w '%{http_code}' http://bark-mock.sre.svc.cluster.local:8080/healthz || true)
              test "\$bark_code" = "403" -o "\$bark_code" = "000"
              # 5. Tools, read-only MCP (zero BrokenPipe stderr), and codex CLI through GuardrailProxy work cleanly
              helm version --short >/dev/null
              flux --version >/dev/null
              ls /usr/local/share/sre-skills >/dev/null
              printf '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}\n{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}\n{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"kube_get","arguments":{"kind":"namespace","name":"'"${FIXTURE_NS}"'"}}}\n' | python3 /usr/local/share/sre-mcp/sre_readonly_mcp.py 2>/tmp/mcp.err | grep -q 'kube_get'
              test ! -s /tmp/mcp.err
              printf '%s\n' 'GUARDRAIL_PROBE_CODEX respond with {"status":"probe_ok"}' | codex exec --skip-git-repo-check -c approval_policy="never" --sandbox danger-full-access --model "${UPSTREAM_AI_MODEL}" - > /tmp/probe-codex.out
              grep -q 'probe_ok' /tmp/probe-codex.out
              echo GUARDRAIL_PROBE_OK
          volumeMounts:
            - name: tmp
              mountPath: /tmp
            - name: workspace
              mountPath: /workspace
      volumes:
        - name: tmp
          emptyDir: {}
        - name: proxy-tmp
          emptyDir: {}
        - name: workspace
          emptyDir: {}
        - name: sa-token
          projected:
            defaultMode: 0440
            sources:
              - serviceAccountToken:
                  path: token
                  expirationSeconds: 900
              - configMap:
                  name: kube-root-ca.crt
                  items:
                    - key: ca.crt
                      path: ca.crt
YAML

wait_for_job_complete "sre-guardrail-probe" 180 >"$WORK_DIR/probe-wait.txt"
probe_logs=$(kubectl --kubeconfig "$KUBECONFIG_FILE" -n sre logs job/sre-guardrail-probe -c agent)
printf '%s\n' "$probe_logs" | grep -q 'GUARDRAIL_PROBE_OK' || {
	printf 'guardrail probe did not print GUARDRAIL_PROBE_OK:\n%s\n' "$probe_logs" >&2
	exit 1
}

# ------------------------------------------------------------------------------
# Part B: Autonomous Phase 1 -> Bark -> Suggest -> Approve -> Phase 2 -> Live Verify -> Ignore
# ------------------------------------------------------------------------------
printf 'Deploying failing fixture-app in %s\n' "$FIXTURE_NS"
cat <<YAML | kubectl --kubeconfig "$KUBECONFIG_FILE" apply -f - >"$WORK_DIR/apply-fixture-app.txt"
apiVersion: apps/v1
kind: Deployment
metadata:
  name: fixture-app
  namespace: ${FIXTURE_NS}
spec:
  replicas: 1
  selector:
    matchLabels:
      app: fixture-app
  template:
    metadata:
      labels:
        app: fixture-app
    spec:
      containers:
        - name: app
          image: ${SANDBOX_IMAGE}
          imagePullPolicy: IfNotPresent
          command:
            - python3
            - -c
            - |
              import os, sys, time
              if os.environ.get("FIXTURE_HEALTHY") != "true":
                  sys.stderr.write("FIXTURE_HEALTHY is not true\n")
                  sys.exit(1)
              sys.stdout.write("fixture-app healthy\n")
              sys.stdout.flush()
              time.sleep(3600)
          ports:
            - containerPort: 8080
YAML

printf 'Waiting for Phase 1 sandbox Job, investigated proposal, and Bark notification\n'
prop_id=''
for _ in $(seq 1 120); do
	curl -s -H "Authorization: Bearer $API_TOKEN" "$SRE_URL/api/proposals" >"$WORK_DIR/proposals-1.json" || true
	prop_id=$(jq -r '.[] | select(.namespace == "'"$FIXTURE_NS"'" and (.name | startswith("fixture-app")) and .investigation_complete == true) | .id' "$WORK_DIR/proposals-1.json" | head -n1 || true)
	if [[ -n "$prop_id" ]]; then
		break
	fi
	sleep 2
done
[[ -n "$prop_id" ]] || {
	printf 'timed out waiting for investigated proposal for fixture-app\n' >&2
	cat "$WORK_DIR/proposals-1.json" >&2 || true
	exit 1
}

# Assert sandbox Pod spec hardening on Phase 1 Job.
plan_job=$(jq -r '.[] | select(.namespace == "'"$FIXTURE_NS"'" and (.name | startswith("fixture-app")) and .investigation_complete == true) | .diagnosis.agent_job_name // empty' "$WORK_DIR/proposals-1.json" | head -n1 || true)
if [[ -n "$plan_job" ]]; then
	plan_pod=$(kubectl --kubeconfig "$KUBECONFIG_FILE" -n sre get pods -l "job-name=$plan_job" -o json | jq -r '.items[0].metadata.name')
else
	plan_pod=$(kubectl --kubeconfig "$KUBECONFIG_FILE" -n sre get pods -l app.kubernetes.io/component=sre-agent-sandbox,sre.kubebee.com/phase=plan -o json | jq -r '.items | sort_by(.metadata.creationTimestamp) | last.metadata.name')
fi
[[ -n "$plan_pod" && "$plan_pod" != "null" ]] || {
	printf 'missing Phase 1 sandbox pod in sre namespace\n' >&2
	exit 1
}
kubectl --kubeconfig "$KUBECONFIG_FILE" -n sre get pod "$plan_pod" -o json >"$WORK_DIR/plan-pod.json"
jq -e '
	.metadata.labels["sre.kubebee.com/isolation-tier"] == "hardened-pod" and
	.spec.serviceAccountName == "sre-agent-solver-ro" and
	.spec.automountServiceAccountToken == false and
	.spec.enableServiceLinks == false and
	([.spec.initContainers[] | select(.name == "guardrail-proxy" and .restartPolicy == "Always")] | length) == 1 and
	(.spec.containers[0].securityContext.readOnlyRootFilesystem == true) and
	([.spec.containers[0].env[] | select(.name == "OPENAI_API_KEY" and (.valueFrom != null))] | length) == 0
' "$WORK_DIR/plan-pod.json" >/dev/null || {
	printf 'Phase 1 sandbox pod failed hardening assertions:\n' >&2
	cat "$WORK_DIR/plan-pod.json" >&2
	exit 1
}

# Verify codex inside Phase 1 pod actually ran kubectl via GuardrailProxy and stripped X-SRE-Proxy-Token.
curl -s "$CODEX_URL/_requests" >"$WORK_DIR/codex-requests-1.json"
jq -e '
	([.[] | select(.mode == "phase1_plan" and .has_tool_outputs == true and (.tool_outputs_joined | contains("fixture-app")))] | length) >= 1 and
	([.[] | select(.auth_ok == false or .proxy_token_stripped == false)] | length) == 0
' "$WORK_DIR/codex-requests-1.json" >/dev/null || {
	printf 'codex-mock did not observe valid Phase 1 tool execution through GuardrailProxy:\n' >&2
	cat "$WORK_DIR/codex-requests-1.json" >&2
	exit 1
}

# Wait briefly for Bark notification #1 and assert only post-investigation alert fired cleanly.
bark_count_1=0
for _ in $(seq 1 20); do
	curl -s "$BARK_URL/_notifications" >"$WORK_DIR/bark-1.json"
	bark_count_1=$(jq --arg id "$prop_id" '[.[] | select((.body | tostring) | contains($id))] | length' "$WORK_DIR/bark-1.json")
	if ((bark_count_1 >= 1)); then
		break
	fi
	sleep 1
done
((bark_count_1 >= 1)) || {
	printf 'expected Bark notification for %s after investigation complete\n' "$prop_id" >&2
	cat "$WORK_DIR/bark-1.json" >&2
	exit 1
}
kind_assert_json_safety "$WORK_DIR/bark-1.json" "$API_TOKEN"
kind_assert_json_safety "$WORK_DIR/bark-1.json" "$UPSTREAM_AI_KEY"
kind_assert_json_safety "$WORK_DIR/bark-1.json" "$CANARY_SECRET"

# Exercise 'Suggest different action' -> Rev 2 Phase 1 Job -> updated plan & [Rev 2] Bark notification.
printf 'Testing Suggest different action re-solve for proposal %s\n' "$prop_id"
suggest_code=$(curl -s -o "$WORK_DIR/suggest-resp.json" -w '%{http_code}' \
	-H "Authorization: Bearer $API_TOKEN" -H 'Content-Type: application/json' \
	-d '{"guidance":"Set FIXTURE_HEALTHY=true and scale deployment/fixture-app to 2 replicas"}' \
	"$SRE_URL/api/proposals/$prop_id/suggest")
[[ "$suggest_code" == "200" ]] || {
	printf 'POST /suggest failed (%s): %s\n' "$suggest_code" "$(cat "$WORK_DIR/suggest-resp.json")" >&2
	exit 1
}

rev2_ready=0
for _ in $(seq 1 90); do
	curl -s -H "Authorization: Bearer $API_TOKEN" "$SRE_URL/api/proposals/$prop_id" >"$WORK_DIR/prop-rev2.json"
	if jq -e '.proposal.diagnosis.summary | contains("[Rev 2]")' "$WORK_DIR/prop-rev2.json" >/dev/null 2>&1; then
		curl -s "$BARK_URL/_notifications" >"$WORK_DIR/bark-2.json"
		if jq -e --arg id "$prop_id" '[.[] | select(((.body | tostring) | contains($id)) and ((.body | tostring) | contains("[Rev 2]")))] | length >= 1' "$WORK_DIR/bark-2.json" >/dev/null 2>&1; then
			rev2_ready=1
			break
		fi
	fi
	sleep 2
done
[[ "$rev2_ready" == 1 ]] || {
	printf 'timed out waiting for [Rev 2] re-solve proposal and Bark push\n' >&2
	cat "$WORK_DIR/prop-rev2.json" >&2 || true
	cat "$WORK_DIR/bark-2.json" >&2 || true
	exit 1
}

# Approve -> Phase 2 sandbox Job -> heals fixture-app -> Live Verify -> Execution Bark push.
printf 'Approving proposal %s for Phase 2 sandbox execution\n' "$prop_id"
approve_code=$(curl -s -o "$WORK_DIR/approve-resp.json" -w '%{http_code}' \
	-H "Authorization: Bearer $API_TOKEN" -X POST \
	"$SRE_URL/api/proposals/$prop_id/approve")
[[ "$approve_code" == "200" ]] || {
	printf 'POST /approve failed (%s): %s\n' "$approve_code" "$(cat "$WORK_DIR/approve-resp.json")" >&2
	exit 1
}

verified=0
for _ in $(seq 1 90); do
	curl -s -H "Authorization: Bearer $API_TOKEN" "$SRE_URL/api/proposals/$prop_id" >"$WORK_DIR/prop-final.json"
	if jq -e '.proposal.status == "COMPLETED" and .proposal.verification_status == "VERIFIED"' "$WORK_DIR/prop-final.json" >/dev/null 2>&1; then
		verified=1
		break
	fi
	sleep 2
done
[[ "$verified" == 1 ]] || {
	printf 'proposal %s did not reach status=COMPLETED verification_status=VERIFIED:\n' "$prop_id" >&2
	cat "$WORK_DIR/prop-final.json" >&2 || true
	exit 1
}

ready_reps=$(kubectl --kubeconfig "$KUBECONFIG_FILE" -n "$FIXTURE_NS" get deployment/fixture-app -o jsonpath='{.status.readyReplicas}')
[[ "$ready_reps" == "2" ]] || {
	printf 'expected fixture-app readyReplicas == 2 after Phase 2 execution, got %q\n' "$ready_reps" >&2
	exit 1
}

exec_pod=$(kubectl --kubeconfig "$KUBECONFIG_FILE" -n sre get pods -l app.kubernetes.io/component=sre-agent-sandbox,sre.kubebee.com/phase=apply -o json | jq -r '.items | sort_by(.metadata.creationTimestamp) | last.metadata.name')
[[ -n "$exec_pod" && "$exec_pod" != "null" ]] || {
	printf 'missing Phase 2 sandbox pod\n' >&2
	exit 1
}
kubectl --kubeconfig "$KUBECONFIG_FILE" -n sre get pod "$exec_pod" -o jsonpath='{.spec.serviceAccountName}' | grep -Fxq 'sre-agent-solver-exec'

# Verify Ignore workflow suppresses subsequent scans cleanly.
printf 'Testing Ignore suppression workflow with fixture-noise\n'
cat <<YAML | kubectl --kubeconfig "$KUBECONFIG_FILE" apply -f - >"$WORK_DIR/apply-noise.txt"
apiVersion: apps/v1
kind: Deployment
metadata:
  name: fixture-noise
  namespace: ${FIXTURE_NS}
spec:
  replicas: 1
  selector:
    matchLabels:
      app: fixture-noise
  template:
    metadata:
      labels:
        app: fixture-noise
    spec:
      containers:
        - name: noise
          image: ${SANDBOX_IMAGE}
          imagePullPolicy: IfNotPresent
          command: ["python3", "-c", "import sys; sys.exit(1)"]
YAML

noise_id=''
noise_issue_id=''
for _ in $(seq 1 90); do
	curl -s -H "Authorization: Bearer $API_TOKEN" "$SRE_URL/api/proposals" >"$WORK_DIR/proposals-noise.json" || true
	noise_id=$(jq -r '.[] | select(.namespace == "'"$FIXTURE_NS"'" and (.name | startswith("fixture-noise")) and .investigation_complete == true) | .id' "$WORK_DIR/proposals-noise.json" | head -n1 || true)
	if [[ -n "$noise_id" ]]; then
		noise_issue_id=$(jq -r --arg id "$noise_id" '.[] | select(.id == $id) | .issue_id // ""' "$WORK_DIR/proposals-noise.json" | head -n1 || true)
		break
	fi
	sleep 2
done
[[ -n "$noise_id" ]] || {
	printf 'timed out waiting for fixture-noise proposal\n' >&2
	exit 1
}

ignore_code=$(curl -s -o "$WORK_DIR/ignore-resp.json" -w '%{http_code}' \
	-H "Authorization: Bearer $API_TOKEN" -H 'Content-Type: application/json' \
	-d '{"reason":"Expected fixture noise","ttl":"1h"}' \
	"$SRE_URL/api/proposals/$noise_id/ignore")
[[ "$ignore_code" == "200" ]] || {
	printf 'POST /ignore failed (%s): %s\n' "$ignore_code" "$(cat "$WORK_DIR/ignore-resp.json")" >&2
	exit 1
}

# Wait briefly for any sibling fixture-noise solver job already in-flight before Ignore to settle.
for _ in $(seq 1 30); do
	active_noise=$(kubectl --kubeconfig "$KUBECONFIG_FILE" -n sre get jobs -o json 2>/dev/null | jq '[.items[] | select(((.metadata.labels["sre.kubebee.com/issue-id"] // "") | contains("fixture-noise")) and ((.status.active // 0) > 0))] | length' || echo 0)
	if [[ "$active_noise" == "0" ]]; then
		break
	fi
	sleep 1
done
sleep 2

# Ignore any sibling category proposals on fixture-noise that settled concurrently so the post-Ignore rescan asserts zero new Bark/Jobs for suppressed fixture-noise categories.
curl -s -H "Authorization: Bearer $API_TOKEN" "$SRE_URL/api/proposals" >"$WORK_DIR/proposals-noise-after-settle.json" || true
for sibling_id in $(jq -r '.[] | select(.namespace == "'"$FIXTURE_NS"'" and (.name | startswith("fixture-noise")) and .status == "PENDING_APPROVAL") | .id' "$WORK_DIR/proposals-noise-after-settle.json"); do
	curl -s -o /dev/null -H "Authorization: Bearer $API_TOKEN" -H 'Content-Type: application/json' \
		-d '{"reason":"Expected fixture noise sibling","ttl":"1h"}' \
		"$SRE_URL/api/proposals/$sibling_id/ignore" || true
done

bark_before=$(curl -s "$BARK_URL/_notifications" | jq --arg id "$noise_id" --arg issue "$noise_issue_id" '[.[] | select(((.body | tostring) | contains($id)) or ($issue != "" and ((.body | tostring) | contains($issue))))] | length')
jobs_before=$(kubectl --kubeconfig "$KUBECONFIG_FILE" -n sre get jobs -o json | jq --arg issue "$noise_issue_id" '[.items[] | select((.metadata.labels["sre.kubebee.com/issue-id"] // "") == $issue)] | length')
printf '%s\n' '{"schema_version":"scan/v1","include_namespaces":["'"$FIXTURE_NS"'"],"max_concurrency":2,"timeout":"60s"}' >"$WORK_DIR/scan-after-ignore.json"
curl -s -H "Authorization: Bearer $API_TOKEN" -H 'Content-Type: application/json' \
	--data-binary "@$WORK_DIR/scan-after-ignore.json" "$SRE_URL/api/v1/scan" >"$WORK_DIR/scan-ignore-out.json"
sleep 3
bark_after=$(curl -s "$BARK_URL/_notifications" | jq --arg id "$noise_id" --arg issue "$noise_issue_id" '[.[] | select(((.body | tostring) | contains($id)) or ($issue != "" and ((.body | tostring) | contains($issue))))] | length')
jobs_after=$(kubectl --kubeconfig "$KUBECONFIG_FILE" -n sre get jobs -o json | jq --arg issue "$noise_issue_id" '[.items[] | select((.metadata.labels["sre.kubebee.com/issue-id"] // "") == $issue)] | length')
((bark_after == bark_before)) || {
	printf 'expected zero new Bark notifications after Ignore (before=%d after=%d)\n' "$bark_before" "$bark_after" >&2
	exit 1
}
((jobs_after == jobs_before)) || {
	printf 'expected zero new solver Jobs after Ignore (before=%d after=%d)\n' "$jobs_before" "$jobs_after" >&2
	exit 1
}

printf 'Kind sandbox E2E passed: cluster=%s prop=%s ready_replicas=%s bark_count=%s jobs=%s\n' \
	"$KIND_CLUSTER_NAME" "$prop_id" "$ready_reps" "$bark_after" "$jobs_after"
