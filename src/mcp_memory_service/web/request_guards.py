"""Request guards for the HTTP server: Host allow-list, Origin allow-list and
keyed paths.

These close two browser routes into a server that is reachable on loopback:

- DNS rebinding. A page on an attacker's domain resolves that domain to
  127.0.0.1 and then talks to the server as a same-origin page. The Host
  header still carries the attacker's name, so a Host allow-list stops it.
- Cross-site "simple" requests. A form or multipart POST needs no CORS
  preflight, so CORS alone does not stop a page from writing. Browsers always
  send Origin on such a request, so refusing a foreign Origin stops it.
  Requests with no Origin (curl, scripts, server-to-server clients) are not
  affected.

Environment:
  MCP_HTTP_ALLOWED_HOSTS     comma-separated Host names, ports ignored
                             (default 127.0.0.1,localhost,::1). "*" turns the
                             check off. Entries may start with "*." for a
                             domain and its subdomains.
  MCP_HTTP_ORIGIN_GUARD      true (default) to refuse a request whose Origin
                             is present and not in MCP_CORS_ORIGINS
  MCP_HTTP_KEYED_PATHS       comma-separated path prefixes that need the API
                             key even when anonymous access is on (default
                             empty). With no MCP_API_KEY set they are refused.
  MCP_DOCUMENTS_ENABLED      false to leave the documents (upload) routes out
                             (read in app.py, default true)
"""

from __future__ import annotations

import os
import secrets
from typing import Iterable, List, Sequence

from starlette.datastructures import Headers
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Receive, Scope, Send

_TRUTHY = {"1", "true", "yes", "on"}
DEFAULT_ALLOWED_HOSTS = ("127.0.0.1", "localhost", "::1", "[::1]")


def _csv(value: str) -> List[str]:
    return [part.strip() for part in (value or "").split(",") if part.strip()]


def env_flag(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    return raw.strip().lower() in _TRUTHY


def allowed_hosts_from_env() -> List[str]:
    """Host names for TrustedHostMiddleware. IPv6 loopback is listed both
    bare and bracketed, because Starlette versions differ in which they
    compare."""
    hosts = _csv(os.getenv("MCP_HTTP_ALLOWED_HOSTS", "")) or list(DEFAULT_ALLOWED_HOSTS)
    out: List[str] = []
    for host in hosts:
        host = host.lower()
        out.append(host)
        if host == "::1":
            out.append("[::1]")
        elif host == "[::1]":
            out.append("::1")
    return sorted(set(out))


def _normalise_origin(origin: str) -> str:
    return origin.strip().rstrip("/").lower()


class OriginGuardMiddleware:
    """403 when an Origin header is present and not on the allow-list.

    No Origin header passes. A wildcard in the allow-list turns the guard off.
    """

    def __init__(self, app: ASGIApp, allowed_origins: Iterable[str]) -> None:
        self.app = app
        origins = [o for o in allowed_origins if o and o.strip()]
        self.allow_any = any(o.strip() == "*" for o in origins)
        self.allowed = frozenset(_normalise_origin(o) for o in origins)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if self.allow_any or scope["type"] not in ("http", "websocket"):
            await self.app(scope, receive, send)
            return
        origin = Headers(scope=scope).get("origin")
        if origin is not None and _normalise_origin(origin) not in self.allowed:
            if scope["type"] == "websocket":
                await send({"type": "websocket.close", "code": 1008})
                return
            await JSONResponse({"detail": "Origin not allowed"}, status_code=403)(scope, receive, send)
            return
        await self.app(scope, receive, send)


class KeyedPathMiddleware:
    """Require the API key on listed path prefixes, whatever the anonymous
    access setting. Accepts X-API-Key or Authorization: Bearer <key>."""

    def __init__(self, app: ASGIApp, prefixes: Sequence[str], api_key: str | None, root_path: str = "") -> None:
        self.app = app
        self.prefixes = tuple(p.rstrip("/") for p in prefixes if p.strip())
        self.api_key = api_key or ""
        self.root_path = root_path.rstrip("/")

    def _matches(self, path: str) -> bool:
        if self.root_path and path.startswith(self.root_path):
            path = path[len(self.root_path):] or "/"
        path = path.rstrip("/") or "/"
        return any(path == p or path.startswith(p + "/") for p in self.prefixes)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or not self.prefixes or not self._matches(scope.get("path", "")):
            await self.app(scope, receive, send)
            return
        headers = Headers(scope=scope)
        supplied = headers.get("x-api-key") or ""
        auth = headers.get("authorization") or ""
        if not supplied and auth.lower().startswith("bearer "):
            supplied = auth[7:].strip()
        ok = bool(self.api_key) and bool(supplied) and secrets.compare_digest(
            supplied.encode("utf-8", "surrogatepass"), self.api_key.encode("utf-8", "surrogatepass")
        )
        if not ok:
            await JSONResponse({"detail": "API key required"}, status_code=401)(scope, receive, send)
            return
        await self.app(scope, receive, send)


def _extract_host(raw: str) -> str:
    h = (raw or "").strip().lower()
    if not h:
        return ""
    if h.startswith("["):
        e = h.find("]")
        r = h[e + 1:] if e != -1 else "x"
        return h[:e + 1] if (not r or (r.startswith(":") and r[1:].isdigit())) else ""
    if ":" in h:
        n, pt = h.rsplit(":", 1)
        return n if pt.isdigit() else ""
    return h


class HostGuardMiddleware:
    def __init__(self, app: ASGIApp, allowed_hosts: Sequence[str]) -> None:
        self.app = app
        self.allowed = [x.strip().lower() for x in allowed_hosts if x and x.strip()]
        self.allow_any = "*" in self.allowed

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if self.allow_any or scope["type"] not in ("http", "websocket"):
            return await self.app(scope, receive, send)
        h = _extract_host(Headers(scope=scope).get("host", ""))
        if h and any(h == p or (p.startswith("*.") and h.endswith(p[1:]) and len(h) > len(p[1:])) for p in self.allowed):
            return await self.app(scope, receive, send)
        if scope["type"] == "websocket":
            return await send({"type": "websocket.close", "code": 1008})
        from starlette.responses import PlainTextResponse
        await PlainTextResponse("Invalid host header", status_code=400)(scope, receive, send)
