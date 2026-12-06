#!/usr/bin/env python3
"""Minimal read-only stdio MCP server baked into the Kubebee SRE sandbox image.

Every cluster operation runs through `kubectl` configured against the local
guardrail proxy (`KUBECONFIG`), every observability query goes through the
read-only local observability proxy (`SRE_OBS_PROXY_URL`), and every GitOps/repo
file read stays strictly path-confined to `/workspace/gitops` or `/workspace/repos`.
"""

import json
import os
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request

GITOPS_ROOT = os.path.realpath("/workspace/gitops")
REPOS_ROOT = os.path.realpath("/workspace/repos")
MAX_BYTES = 32768

TOOLS = [
    {
        "name": "kube_get",
        "description": "Read-only kubectl get -o yaml for a Kubernetes resource via the guardrail proxy.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "kind": {"type": "string"},
                "name": {"type": "string"},
                "namespace": {"type": "string"},
            },
            "required": ["kind"],
        },
    },
    {
        "name": "kube_events",
        "description": "List recent sorted Kubernetes events for a namespace or resource.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "namespace": {"type": "string"},
                "involved_name": {"type": "string"},
            },
            "required": ["namespace"],
        },
    },
    {
        "name": "kube_logs",
        "description": "Fetch tailed pod logs via the guardrail proxy.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "namespace": {"type": "string"},
                "pod": {"type": "string"},
                "container": {"type": "string"},
                "tail_lines": {"type": "integer", "default": 120},
                "previous": {"type": "boolean", "default": False},
            },
            "required": ["namespace", "pod"],
        },
    },
    {
        "name": "repo_list",
        "description": "List mounted GitOps and application repositories available for inspection.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "gitops_inspect",
        "description": "Read a file under /workspace/gitops or /workspace/repos/<repo> (read-only path-confined).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "rel_path": {"type": "string"},
                "repo": {"type": "string", "description": "Optional repo key mounted under /workspace/repos/<repo>"},
            },
            "required": ["rel_path"],
        },
    },
    {
        "name": "prom_query",
        "description": "Execute a read-only PromQL instant or range query via the local guardrail observability proxy.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {"type": "string"},
                "start": {"type": "string", "description": "Optional RFC3339 or Unix timestamp for query_range"},
                "end": {"type": "string", "description": "Optional RFC3339 or Unix timestamp for query_range"},
                "step": {"type": "string", "description": "Optional step duration (e.g. 60s) for query_range"},
            },
            "required": ["query"],
        },
    },
    {
        "name": "prom_alerts",
        "description": "List active Prometheus alerts via the local guardrail observability proxy.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "alertmanager_alerts",
        "description": "List active Alertmanager alerts via the local guardrail observability proxy.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "filter": {"type": "string", "description": "Optional Alertmanager matcher filter (e.g. namespace=\"sre\")"},
            },
        },
    },
]


def run_kubectl(args):
    proc = subprocess.run(
        ["kubectl", *args],
        capture_output=True,
        text=True,
        timeout=20,
    )
    out = proc.stdout if proc.returncode == 0 else (proc.stdout + "\n" + proc.stderr)
    return out[:MAX_BYTES], proc.returncode == 0


def _resolve_proxy_token():
    token = os.environ.get("SRE_PROXY_TOKEN", "").strip()
    if token:
        return token
    kubeconfig = os.environ.get("KUBECONFIG") or os.path.expanduser("~/.kube/config")
    try:
        with open(kubeconfig, "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                stripped = line.strip()
                if stripped.startswith("token:"):
                    val = stripped.split(":", 1)[1].strip().strip("'\"")
                    if val:
                        return val
    except OSError:
        pass
    return ""


def obs_get(path, params=None):
    base = os.environ.get("SRE_OBS_PROXY_URL", "http://127.0.0.1:18083").rstrip("/")
    token = _resolve_proxy_token()
    url = base + path
    if params:
        qs = urllib.parse.urlencode(params)
        if qs:
            url = f"{url}?{qs}"
    req = urllib.request.Request(url, method="GET")
    if token:
        req.add_header("X-SRE-Proxy-Token", token)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=15) as resp:
            data = resp.read(MAX_BYTES).decode("utf-8", errors="replace")
            return data, 200 <= resp.status < 300
    except urllib.error.HTTPError as exc:
        body = exc.read(4096).decode("utf-8", errors="replace")
        return f"HTTP {exc.code}: {body}", False
    except Exception as exc:
        return f"observability proxy request failed: {exc}", False


def resolve_repo_root(repo_key):
    key = (repo_key or "").strip().lower()
    if not key or key == "default":
        return GITOPS_ROOT
    safe = "".join(ch for ch in key if ch.isalnum() or ch in ("-", "_"))
    if not safe:
        return GITOPS_ROOT
    candidate = os.path.realpath(os.path.join(REPOS_ROOT, safe))
    if os.path.isdir(candidate) and (
        candidate == GITOPS_ROOT
        or candidate.startswith(REPOS_ROOT + os.sep)
    ):
        return candidate
    return GITOPS_ROOT


def handle_tool(name, arguments):
    args = arguments or {}
    if name == "kube_get":
        kind = str(args.get("kind", "")).strip()
        if not kind or kind.lower() in ("secret", "secrets"):
            return "denied: kind is invalid or restricted", False
        cmd = ["get", kind]
        if res_name := str(args.get("name", "")).strip():
            cmd.append(res_name)
        if ns := str(args.get("namespace", "")).strip():
            cmd.extend(["-n", ns])
        cmd.extend(["-o", "yaml"])
        return run_kubectl(cmd)

    if name == "kube_events":
        ns = str(args.get("namespace", "default")).strip()
        cmd = ["get", "events", "-n", ns, "--sort-by=.lastTimestamp"]
        if inv := str(args.get("involved_name", "")).strip():
            cmd.extend(["--field-selector", f"involvedObject.name={inv}"])
        return run_kubectl(cmd)

    if name == "kube_logs":
        ns = str(args.get("namespace", "default")).strip()
        pod = str(args.get("pod", "")).strip()
        tail = max(1, min(int(args.get("tail_lines", 120)), 500))
        cmd = ["logs", "-n", ns, pod, f"--tail={tail}"]
        if container := str(args.get("container", "")).strip():
            cmd.extend(["-c", container])
        if bool(args.get("previous", False)):
            cmd.append("--previous")
        return run_kubectl(cmd)

    if name == "repo_list":
        entries = []
        if os.path.isdir(GITOPS_ROOT):
            entries.append({"key": "default", "path": "/workspace/gitops"})
        if os.path.isdir(REPOS_ROOT):
            for entry in sorted(os.listdir(REPOS_ROOT)):
                full = os.path.join(REPOS_ROOT, entry)
                if os.path.isdir(full):
                    entries.append({"key": entry, "path": f"/workspace/repos/{entry}"})
        env_meta = os.environ.get("SRE_GITOPS_REPOS", "").strip()
        return json.dumps({"repos": entries, "configured": env_meta}, indent=2), True

    if name == "gitops_inspect":
        root = resolve_repo_root(str(args.get("repo", "")))
        if not os.path.isdir(root):
            return f"{root} is not mounted", False
        rel = str(args.get("rel_path", "")).lstrip("/")
        candidate = os.path.realpath(os.path.join(root, rel))
        if candidate != root and not candidate.startswith(root + os.sep):
            return "denied: path escapes repository root", False
        if not os.path.isfile(candidate):
            return f"file not found: {rel}", False
        with open(candidate, "r", encoding="utf-8", errors="replace") as fh:
            return fh.read(MAX_BYTES), True

    if name == "prom_query":
        query = str(args.get("query", "")).strip()
        if not query:
            return "error: query is required", False
        start = str(args.get("start", "")).strip()
        end = str(args.get("end", "")).strip()
        step = str(args.get("step", "")).strip()
        if start and end:
            params = {"query": query, "start": start, "end": end, "step": step or "60s"}
            return obs_get("/prometheus/api/v1/query_range", params)
        return obs_get("/prometheus/api/v1/query", {"query": query})

    if name == "prom_alerts":
        return obs_get("/prometheus/api/v1/alerts")

    if name == "alertmanager_alerts":
        params = {"active": "true", "silenced": "false", "inhibited": "false"}
        if filt := str(args.get("filter", "")).strip():
            params["filter"] = filt
        return obs_get("/alertmanager/api/v2/alerts", params)

    return f"unknown tool: {name}", False


def write_json_line(obj):
    try:
        sys.stdout.write(json.dumps(obj) + "\n")
        sys.stdout.flush()
        return True
    except BrokenPipeError:
        try:
            devnull = os.open(os.devnull, os.O_WRONLY)
            os.dup2(devnull, sys.stdout.fileno())
            os.close(devnull)
        except OSError:
            pass
        return False


def main():
    for raw in sys.stdin:
        line = raw.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            continue
        req_id = msg.get("id")
        method = msg.get("method", "")
        params = msg.get("params") or {}

        if method == "initialize":
            res = {
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "kubebee-sre-ro", "version": "1.1.0"},
            }
        elif method == "notifications/initialized":
            continue
        elif method == "tools/list":
            res = {"tools": TOOLS}
        elif method == "tools/call":
            text, ok = handle_tool(params.get("name", ""), params.get("arguments"))
            res = {
                "content": [{"type": "text", "text": text}],
                "isError": not ok,
            }
        else:
            if req_id is None:
                continue
            if not write_json_line({"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": "method not found"}}):
                return
            continue

        if req_id is not None:
            if not write_json_line({"jsonrpc": "2.0", "id": req_id, "result": res}):
                return


if __name__ == "__main__":
    main()
