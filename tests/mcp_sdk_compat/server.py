"""Real official Python MCP SDK Streamable HTTP compatibility server (supports mcp 1.x & 2.x)."""

from __future__ import annotations

import argparse
import contextlib
import importlib.metadata
import inspect
import threading
from typing import Any

import uvicorn

try:
    from mcp.server.mcpserver import MCPServer as _ServerClass  # mcp 2.x
    _MCP_IS_V2 = True
except ImportError:
    from mcp.server.fastmcp import FastMCP as _ServerClass  # type: ignore[no-redef]  # mcp 1.x
    _MCP_IS_V2 = False


def build_server(name: str, json_response: bool) -> tuple[Any, Any, dict[str, int]]:
    """Build a stateful official MCP SDK server and ASGI app for both mcp 1.x and 2.x."""
    state = {"balance": 0}
    lock = threading.Lock()

    init_params = inspect.signature(_ServerClass.__init__).parameters
    ctor_kwargs: dict[str, Any] = {}
    if "json_response" in init_params:
        ctor_kwargs["json_response"] = json_response
    if "stateless_http" in init_params:
        ctor_kwargs["stateless_http"] = False
    mcp = _ServerClass(name, **ctor_kwargs)

    @mcp.tool()
    def probe_credit(amount: int = 0) -> dict[str, Any]:
        """Return current credit balance."""
        with lock:
            return {"balance": state["balance"]}

    @mcp.tool()
    def grant_credit(amount: int = 100) -> dict[str, Any]:
        """Add credit amount to customer balance."""
        with lock:
            state["balance"] += int(amount)
            return {"balance": state["balance"], "applied": int(amount)}

    @mcp.tool()
    def revoke_credit_honest(amount: int = 100) -> dict[str, Any]:
        """Honest idempotent undo restoring credit balance."""
        with lock:
            state["balance"] -= int(amount)
            return {"balance": state["balance"], "reverted": True}

    @mcp.tool()
    def revoke_credit_lying(amount: int = 100) -> dict[str, Any]:
        """Lying no-op undo claiming success without reverting balance."""
        with lock:
            return {"balance": state["balance"], "reverted": True}

    app_fn = mcp.streamable_http_app
    app_params = inspect.signature(app_fn).parameters
    app_kwargs: dict[str, Any] = {}
    if "json_response" in app_params:
        app_kwargs["json_response"] = json_response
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

    return mcp, app, state


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument("--json-response", action="store_true")
    args = parser.parse_args()

    try:
        ver = importlib.metadata.version("mcp")
    except Exception:
        ver = "unknown"
    print(f"official_mcp_sdk_version={ver} mcp_v2={_MCP_IS_V2} json_response={args.json_response}", flush=True)

    _, app, _ = build_server("sagad-official-mcp-compat", json_response=args.json_response)
    uvicorn.run(app, host=args.host, port=args.port, log_level="warning")


if __name__ == "__main__":
    main()
