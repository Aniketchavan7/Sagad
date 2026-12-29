"""End-to-end integration test against a real official Python MCP SDK Streamable HTTP server.

Proves both:
1. `sagactl verify --mcp-url ...` passes (exit 0) on an honest FastMCP Streamable HTTP
   SSE server and fails (exit 2) when the undo tool is a lying no-op.
2. `sagad` (`driver: mcp`) executes `tools/call` against that real FastMCP server
   and `sagactl rollback` restores target balance to 0 cleanly (`COMPENSATED`).
"""

from __future__ import annotations

import contextlib
import inspect
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any

import httpx
import uvicorn

try:
    from mcp.server.mcpserver import MCPServer as _ServerClass  # mcp 2.x
except ImportError:
    from mcp.server.fastmcp import FastMCP as _ServerClass  # type: ignore[no-redef]  # mcp 1.x

REPO_ROOT = Path(__file__).resolve().parents[2]


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _start_fastmcp_server(port: int) -> tuple[dict[str, int], uvicorn.Server, threading.Thread]:
    state = {"balance": 0}
    lock = threading.Lock()
    init_params = inspect.signature(_ServerClass.__init__).parameters
    ctor_kwargs: dict[str, Any] = {}
    if "json_response" in init_params:
        ctor_kwargs["json_response"] = False
    if "stateless_http" in init_params:
        ctor_kwargs["stateless_http"] = False
    mcp = _ServerClass("sagad-e2e-bank", **ctor_kwargs)

    @mcp.tool()
    def acct_get(amount_cents: int = 0) -> dict[str, Any]:
        """Return current simulated customer balance."""
        with lock:
            return {"balance": state["balance"]}

    @mcp.tool()
    def acct_credit(amount_cents: int) -> dict[str, Any]:
        """Apply a balance credit."""
        with lock:
            state["balance"] -= int(amount_cents)
            return {"balance": state["balance"], "applied": int(amount_cents)}

    @mcp.tool()
    def acct_undo(amount_cents: int) -> dict[str, Any]:
        """Honest idempotent undo restoring balance."""
        with lock:
            state["balance"] += int(amount_cents)
            return {"balance": state["balance"], "reverted": True}

    @mcp.tool()
    def acct_lying_undo(amount_cents: int) -> dict[str, Any]:
        """Buggy undo claiming success without restoring balance."""
        with lock:
            return {"balance": state["balance"], "reverted": True}

    app_fn = mcp.streamable_http_app
    app_params = inspect.signature(app_fn).parameters
    app_kwargs: dict[str, Any] = {}
    if "json_response" in app_params:
        app_kwargs["json_response"] = False
    if "stateless_http" in app_params:
        app_kwargs["stateless_http"] = False
    if "streamable_http_path" in app_params:
        app_kwargs["streamable_http_path"] = "/mcp"
    app = app_fn(**app_kwargs)
    route_paths = {getattr(r, "path", "") for r in getattr(app, "routes", [])}
    if "/mcp" not in route_paths:
        from starlette.applications import Starlette
        from starlette.routing import Mount

        if hasattr(mcp, "session_manager"):
            @contextlib.asynccontextmanager
            async def _lifespan(_app: Any):  # type: ignore[no-untyped-def]
                async with mcp.session_manager.run():
                    yield
            app = Starlette(routes=[Mount("/mcp", app=app)], lifespan=_lifespan)
        else:
            app = Starlette(routes=[Mount("/mcp", app=app)])

    config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning")
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()

    deadline = time.time() + 15.0
    while time.time() < deadline:
        if server.started:
            break
        time.sleep(0.05)
    if not server.started:
        raise RuntimeError("FastMCP Streamable HTTP server failed to start in time")
    return state, server, thread


def _ensure_binaries(tmp_dir: Path) -> tuple[str, str]:
    sagactl = os.environ.get("SAGACTL_BIN", "").strip()
    sagad = os.environ.get("SAGAD_BIN", "").strip()
    ext = ".exe" if os.name == "nt" else ""
    if not sagactl:
        sagactl = str(tmp_dir / f"sagactl{ext}")
        subprocess.run(["go", "build", "-o", sagactl, "./cmd/sagactl"], cwd=REPO_ROOT, check=True)
    if not sagad:
        sagad = str(tmp_dir / f"sagad{ext}")
        subprocess.run(["go", "build", "-o", sagad, "./cmd/sagad"], cwd=REPO_ROOT, check=True)
    return sagactl, sagad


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


def main() -> int:
    mcp_port = _find_free_port()
    state, server, thread = _start_fastmcp_server(mcp_port)
    mcp_url = f"http://127.0.0.1:{mcp_port}/mcp"

    try:
        with tempfile.TemporaryDirectory(prefix="sagad-mcp-sdk-e2e-") as td:
            tmp_dir = Path(td)
            sagactl, sagad = _ensure_binaries(tmp_dir)
            input_file = tmp_dir / "input.json"
            input_file.write_text(json.dumps({"amount_cents": 4500}), encoding="utf-8")

            # 1. Honest FastMCP Streamable HTTP server MUST pass `sagactl verify` (exit 0).
            honest = subprocess.run(
                [
                    sagactl,
                    "verify",
                    "--mcp-url",
                    mcp_url,
                    "--action-tool",
                    "acct_credit",
                    "--undo-tool",
                    "acct_undo",
                    "--probe-tool",
                    "acct_get",
                    "--input",
                    str(input_file),
                ],
                capture_output=True,
                text=True,
            )
            if honest.returncode != 0:
                print(honest.stdout)
                print(honest.stderr, file=sys.stderr)
                raise AssertionError(f"expected honest FastMCP verify exit 0, got {honest.returncode}")
            if state["balance"] != 0:
                raise AssertionError(f"expected restored balance 0 after honest verify, got {state['balance']}")

            # 2. Lying FastMCP undo MUST fail `sagactl verify` with exit code 2.
            lying = subprocess.run(
                [
                    sagactl,
                    "verify",
                    "--mcp-url",
                    mcp_url,
                    "--action-tool",
                    "acct_credit",
                    "--undo-tool",
                    "acct_lying_undo",
                    "--probe-tool",
                    "acct_get",
                    "--input",
                    str(input_file),
                ],
                capture_output=True,
                text=True,
            )
            if lying.returncode != 2:
                print(lying.stdout)
                print(lying.stderr, file=sys.stderr)
                raise AssertionError(f"expected lying FastMCP verify exit 2, got {lying.returncode}")

            # Reset balance before testing sagad `driver: mcp` forward + rollback.
            state["balance"] = 0

            manifests_dir = tmp_dir / "manifests"
            manifests_dir.mkdir()
            (manifests_dir / "mcp_credit.yaml").write_text(
                f"""apiVersion: ocs.sagad.io/v1alpha1
kind: Compensator
metadata:
  name: mcp.acct.credit
  version: 0.1.0
spec:
  reversibility: reversible
  driver: mcp
  inputSchema:
    type: object
    required: ["amount_cents"]
    properties:
      amount_cents: {{ type: integer }}
  preflight:
    timeoutMs: 3000
    serverUrl: "{mcp_url}"
    toolName: "acct_get"
    argumentsTemplate: '{{"amount_cents": 0}}'
    extract:
      balance: "$.balance"
  forward:
    timeoutMs: 3000
    serverUrl: "{mcp_url}"
    toolName: "acct_credit"
    argumentsTemplate: '{{"amount_cents": {{{{ .input.amount_cents }}}}}}'
    extract:
      balance: "$.balance"
  compensate:
    timeoutMs: 3000
    serverUrl: "{mcp_url}"
    toolName: "acct_undo"
    argumentsTemplate: '{{"amount_cents": {{{{ .input.amount_cents }}}}}}'
    extract:
      balance: "$.balance"
""",
                encoding="utf-8",
            )
            policy_file = tmp_dir / "policy.yaml"
            policy_file.write_text(
                """apiVersion: policy.sagad.io/v1alpha1
version: "e2e"
defaultAction: deny
rules:
  - id: allow-mcp-credit
    tool: mcp.acct.credit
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
                    "SAGAD_AUDIT_KEY": "e2e-mcp-streamable-audit-key-32bytes!",
                    "SAGAD_AGENT_TOKEN": "e2e-agent-token",
                    "SAGAD_OPERATOR_TOKEN": "e2e-operator-token",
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
                run_id = "run_mcp_sdk_e2e"
                rpc_headers = {
                    "Authorization": "Bearer e2e-agent-token",
                    "MCP-Protocol-Version": "2026-07-28",
                    "Mcp-Method": "tools/call",
                    "Mcp-Name": "mcp.acct.credit",
                    "X-Sagad-Run-ID": run_id,
                }
                call_resp = httpx.post(
                    f"http://{agent_addr}/mcp",
                    headers=rpc_headers,
                    json={
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "tools/call",
                        "params": {"name": "mcp.acct.credit", "arguments": {"amount_cents": 4500}},
                    },
                    timeout=10.0,
                )
                call_resp.raise_for_status()
                call_json = call_resp.json()
                if call_json.get("error"):
                    raise AssertionError(f"tools/call via sagad returned error: {call_json}")
                if state["balance"] != -4500:
                    raise AssertionError(f"expected FastMCP balance -4500 after forward, got {state['balance']}")

                rb = subprocess.run(
                    [
                        sagactl,
                        "rollback",
                        run_id,
                        "--admin-addr",
                        admin_addr,
                        "--operator",
                        "e2e-op",
                        "--reason",
                        "verify FastMCP rollback",
                    ],
                    env=env,
                    capture_output=True,
                    text=True,
                )
                if rb.returncode != 0:
                    print(rb.stdout)
                    print(rb.stderr, file=sys.stderr)
                    raise AssertionError(f"expected sagactl rollback exit 0, got {rb.returncode}")
                if state["balance"] != 0:
                    raise AssertionError(f"expected FastMCP balance 0 after rollback, got {state['balance']}")
            finally:
                sagad_proc.terminate()
                sagad_proc.wait(timeout=5)

        print("OK: official Python MCP SDK Streamable HTTP server verified via sagactl verify and sagad driver:mcp")
        return 0
    finally:
        server.should_exit = True
        thread.join(timeout=5)


if __name__ == "__main__":
    sys.exit(main())
