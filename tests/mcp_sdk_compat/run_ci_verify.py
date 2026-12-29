"""CI runner proving Sagad compatibility against the official Python MCP SDK (JSON & SSE modes)."""

from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import httpx

REPO_ROOT = Path(__file__).resolve().parents[2]
SERVER_SCRIPT = Path(__file__).resolve().parent / "server.py"


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _wait_tcp(host: str, port: int, proc: subprocess.Popen[str], timeout: float = 15.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if proc.poll() is not None:
            out, err = proc.communicate(timeout=2)
            raise RuntimeError(f"server exited early ({proc.returncode}): stdout={out} stderr={err}")
        try:
            with socket.create_connection((host, port), timeout=0.5):
                return
        except OSError:
            time.sleep(0.1)
    proc.terminate()
    out, err = proc.communicate(timeout=2)
    raise RuntimeError(f"timed out waiting for {host}:{port}: stdout={out} stderr={err}")


def _wait_health(url: str, proc: subprocess.Popen[str], timeout: float = 15.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if proc.poll() is not None:
            out, err = proc.communicate(timeout=2)
            raise RuntimeError(f"sagad exited early ({proc.returncode}): stdout={out} stderr={err}")
        try:
            r = httpx.get(url, timeout=1.0)
            if r.status_code == 200:
                return
        except Exception:
            pass
        time.sleep(0.1)
    proc.terminate()
    out, err = proc.communicate(timeout=2)
    raise RuntimeError(f"timed out waiting for {url}: stdout={out} stderr={err}")


def _ensure_binaries(tmp_dir: Path) -> tuple[str, str]:
    sagactl = os.environ.get("SAGACTL_BIN", "").strip()
    sagad = os.environ.get("SAGAD_BIN", "").strip()
    ext = ".exe" if os.name == "nt" else ""
    if not sagactl:
        if Path("/tmp/sagactl").exists():
            sagactl = "/tmp/sagactl"
        else:
            sagactl = str(tmp_dir / f"sagactl{ext}")
            subprocess.run(["go", "build", "-o", sagactl, "./cmd/sagactl"], cwd=REPO_ROOT, check=True)
    if not sagad:
        if Path("/tmp/sagad").exists():
            sagad = "/tmp/sagad"
        else:
            sagad = str(tmp_dir / f"sagad{ext}")
            subprocess.run(["go", "build", "-o", sagad, "./cmd/sagad"], cwd=REPO_ROOT, check=True)
    return sagactl, sagad


def _verify_mode(sagactl: str, input_file: Path, json_response: bool) -> None:
    port = _find_free_port()
    args = [sys.executable, str(SERVER_SCRIPT), "--port", str(port)]
    if json_response:
        args.append("--json-response")
    srv = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    mcp_url = f"http://127.0.0.1:{port}/mcp"
    try:
        _wait_tcp("127.0.0.1", port, srv)
        # Honest undo MUST pass with exit 0 and zero HTTP 406.
        honest = subprocess.run(
            [
                sagactl,
                "verify",
                "--mcp-url",
                mcp_url,
                "--action-tool",
                "grant_credit",
                "--undo-tool",
                "revoke_credit_honest",
                "--probe-tool",
                "probe_credit",
                "--input",
                str(input_file),
            ],
            capture_output=True,
            text=True,
        )
        if honest.returncode != 0 or "406" in honest.stdout or "406" in honest.stderr:
            raise AssertionError(f"json_response={json_response} honest verify failed (rc={honest.returncode}):\n{honest.stdout}\n{honest.stderr}")

        # Lying undo MUST fail with exit 2.
        lying = subprocess.run(
            [
                sagactl,
                "verify",
                "--mcp-url",
                mcp_url,
                "--action-tool",
                "grant_credit",
                "--undo-tool",
                "revoke_credit_lying",
                "--probe-tool",
                "probe_credit",
                "--input",
                str(input_file),
            ],
            capture_output=True,
            text=True,
        )
        if lying.returncode != 2:
            raise AssertionError(f"json_response={json_response} lying verify expected rc=2, got {lying.returncode}:\n{lying.stdout}\n{lying.stderr}")
    finally:
        srv.terminate()
        out, _ = srv.communicate(timeout=5)
        for line in out.splitlines():
            if line.startswith("official_mcp_sdk_version="):
                print(line, flush=True)


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="sagad-official-mcp-ci-") as td:
        tmp_dir = Path(td)
        sagactl, sagad = _ensure_binaries(tmp_dir)
        input_file = tmp_dir / "input.json"
        input_file.write_text(json.dumps({"amount": 100}), encoding="utf-8")

        # 1. Verify BOTH official Python MCP SDK JSON and SSE response modes.
        _verify_mode(sagactl, input_file, json_response=True)
        _verify_mode(sagactl, input_file, json_response=False)

        # 2. Boot sagad (`driver: mcp`) against SSE official MCP SDK server and test forward + rollback.
        mcp_port = _find_free_port()
        mcp_srv = subprocess.Popen(
            [sys.executable, str(SERVER_SCRIPT), "--port", str(mcp_port)],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        mcp_url = f"http://127.0.0.1:{mcp_port}/mcp"
        try:
            _wait_tcp("127.0.0.1", mcp_port, mcp_srv)
            manifests_dir = tmp_dir / "manifests"
            manifests_dir.mkdir()
            (manifests_dir / "grant.yaml").write_text(
                f"""apiVersion: ocs.sagad.io/v1alpha1
kind: Compensator
metadata:
  name: official.mcp.grant_credit
  version: 0.1.0
spec:
  reversibility: reversible
  driver: mcp
  inputSchema:
    type: object
    required: ["amount"]
    properties:
      amount: {{ type: integer }}
  preflight:
    timeoutMs: 3000
    serverUrl: "{mcp_url}"
    toolName: "probe_credit"
    argumentsTemplate: '{{"amount": 0}}'
    extract:
      balance: "$.balance"
  forward:
    timeoutMs: 3000
    serverUrl: "{mcp_url}"
    toolName: "grant_credit"
    argumentsTemplate: '{{"amount": {{{{ .input.amount }}}}}}'
    extract:
      balance: "$.balance"
  compensate:
    timeoutMs: 3000
    serverUrl: "{mcp_url}"
    toolName: "revoke_credit_honest"
    argumentsTemplate: '{{"amount": {{{{ .input.amount }}}}}}'
    extract:
      balance: "$.balance"
""",
                encoding="utf-8",
            )
            policy_file = tmp_dir / "policy.yaml"
            policy_file.write_text(
                """apiVersion: policy.sagad.io/v1alpha1
version: "compat"
defaultAction: deny
rules:
  - id: allow-grant
    tool: official.mcp.grant_credit
    action: ALLOW
""",
                encoding="utf-8",
            )
            agent_port = _find_free_port()
            admin_port = _find_free_port()
            agent_addr = f"127.0.0.1:{agent_port}"
            admin_addr = f"127.0.0.1:{admin_port}"
            env = os.environ.copy()
            env.update(
                {
                    "SAGAD_AUDIT_KEY": "official-mcp-sdk-compat-audit-key!!",
                    "SAGAD_AGENT_TOKEN": "compat-agent-tok",
                    "SAGAD_OPERATOR_TOKEN": "compat-operator-tok",
                }
            )
            sagad_proc = subprocess.Popen(
                [
                    sagad,
                    "--db-driver=sqlite",
                    f"--db-dsn={tmp_dir / 'sagad.db'}",
                    f"--manifests={manifests_dir}",
                    f"--policy={policy_file}",
                    f"--agent-addr={agent_addr}",
                    f"--admin-addr={admin_addr}",
                    "--allow-private-network",
                ],
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            try:
                _wait_health(f"http://{agent_addr}/healthz", sagad_proc)
                run_id = "run_official_sdk_sse"
                call_resp = httpx.post(
                    f"http://{agent_addr}/mcp",
                    headers={
                        "Authorization": "Bearer compat-agent-tok",
                        "MCP-Protocol-Version": "2026-07-28",
                        "Mcp-Method": "tools/call",
                        "Mcp-Name": "official.mcp.grant_credit",
                        "X-Sagad-Run-ID": run_id,
                    },
                    json={
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "tools/call",
                        "params": {"name": "official.mcp.grant_credit", "arguments": {"amount": 100}},
                    },
                    timeout=10.0,
                )
                call_resp.raise_for_status()
                call_json = call_resp.json()
                if call_json.get("error"):
                    raise AssertionError(f"sagad forward error: {call_json}")
                bal = call_json["result"]["structuredContent"]["extracted"]["balance"]
                if bal != 100:
                    raise AssertionError(f"expected balance 100 after forward, got {bal}")

                rb = subprocess.run(
                    [
                        sagactl,
                        "rollback",
                        run_id,
                        "--admin-addr",
                        admin_addr,
                        "--operator",
                        "ci-op",
                        "--reason",
                        "rollback official mcp sdk",
                    ],
                    env=env,
                    capture_output=True,
                    text=True,
                )
                if rb.returncode != 0 or "COMPENSATED" not in rb.stdout:
                    raise AssertionError(f"expected COMPENSATED rollback exit 0, got rc={rb.returncode}:\n{rb.stdout}\n{rb.stderr}")

                # Confirm via direct official MCP SDK probe that balance returned to 0!
                verify_probe = httpx.post(
                    mcp_url,
                    headers={"Content-Type": "application/json", "Accept": "application/json, text/event-stream"},
                    json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "probe", "version": "1"}}},
                    timeout=5.0,
                )
                sid = verify_probe.headers.get("Mcp-Session-Id", "")
                httpx.post(
                    mcp_url,
                    headers={"Content-Type": "application/json", "Accept": "application/json, text/event-stream", "Mcp-Session-Id": sid},
                    json={"jsonrpc": "2.0", "method": "notifications/initialized"},
                    timeout=5.0,
                )
                probe_res = httpx.post(
                    mcp_url,
                    headers={"Content-Type": "application/json", "Accept": "application/json, text/event-stream", "Mcp-Session-Id": sid},
                    json={"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "probe_credit", "arguments": {"amount": 0}}},
                    timeout=5.0,
                )
                if '"balance":0' not in probe_res.text and '"balance": 0' not in probe_res.text:
                    raise AssertionError(f"expected balance 0 after rollback in server state, got: {probe_res.text}")
            finally:
                sagad_proc.terminate()
                sagad_proc.wait(timeout=5)
        finally:
            mcp_srv.terminate()
            out, _ = mcp_srv.communicate(timeout=5)
            for line in out.splitlines():
                if line.startswith("official_mcp_sdk_version="):
                    print(line, flush=True)

    print("OK: official Python MCP SDK JSON & SSE modes + sagad driver:mcp verified")
    return 0


if __name__ == "__main__":
    sys.exit(main())
