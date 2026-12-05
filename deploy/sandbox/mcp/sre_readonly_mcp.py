#!/usr/bin/env python3
"""Minimal read-only stdio MCP server baked into the Kubebee SRE sandbox image.

Every cluster operation runs through `kubectl` configured against the local
guardrail proxy (`KUBECONFIG`), and every GitOps file read stays confined to
`/workspace/gitops`.
"""

import json
import os
import subprocess
import sys

GITOPS_ROOT = os.path.realpath("/workspace/gitops")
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
        "name": "gitops_inspect",
        "description": "Read a manifest file under /workspace/gitops (read-only path-confined).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "rel_path": {"type": "string"},
            },
            "required": ["rel_path"],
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

    if name == "gitops_inspect":
        if not os.path.isdir(GITOPS_ROOT):
            return "/workspace/gitops is not mounted", False
        rel = str(args.get("rel_path", "")).lstrip("/")
        candidate = os.path.realpath(os.path.join(GITOPS_ROOT, rel))
        if candidate != GITOPS_ROOT and not candidate.startswith(GITOPS_ROOT + os.sep):
            return "denied: path escapes /workspace/gitops", False
        if not os.path.isfile(candidate):
            return f"file not found: {rel}", False
        with open(candidate, "r", encoding="utf-8", errors="replace") as fh:
            return fh.read(MAX_BYTES), True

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
                "serverInfo": {"name": "kubebee-sre-ro", "version": "1.0.0"},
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
