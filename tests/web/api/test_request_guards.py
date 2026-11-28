"""Host allow-list, Origin allow-list, keyed paths and the documents switch.

Each test builds its own app with create_app() under the environment it
needs, against a real sqlite-vec storage. The client talks to the app as
http://127.0.0.1:8000, the address a local client such as a bridge uses.
"""

import os

import pytest
import pytest_asyncio
from fastapi.testclient import TestClient

from mcp_memory_service.storage.sqlite_vec import SqliteVecMemoryStorage
from mcp_memory_service.web.dependencies import set_storage

BASE = "http://127.0.0.1:8000"
TEST_KEY = "guard-test-" + "placeholder"


@pytest_asyncio.fixture
async def storage(temp_db_path, monkeypatch):
    monkeypatch.setenv("MCP_SEMANTIC_DEDUP_ENABLED", "false")
    s = SqliteVecMemoryStorage(os.path.join(temp_db_path, "guards.db"))
    await s.initialize()
    yield s
    await s.close()


@pytest.fixture
def make_client(storage, monkeypatch):
    """Build an app under the given environment. Anonymous access is on and
    no key is set, which is the set-up the guards are meant to protect."""
    made = []

    def make(**env):
        base = {"MCP_ALLOW_ANONYMOUS_ACCESS": "true", "MCP_OAUTH_ENABLED": "false",
                "MCP_API_KEY": "", "INCLUDE_HOSTNAME": "false",
                # The shared test conftest turns the guard off; these tests need
                # the shipped default.
                "MCP_HTTP_ORIGIN_GUARD": "true"}
        monkeypatch.delenv("MCP_HTTP_ALLOWED_HOSTS", raising=False)
        for k, v in {**base, **env}.items():
            monkeypatch.setenv(k, v)
        from mcp_memory_service.web.app import create_app
        from mcp_memory_service.web.oauth.middleware import (
            AuthenticationResult, get_current_user, require_read_access,
            require_store_read, require_write_access,
        )
        set_storage(storage)
        app = create_app()

        async def _anonymous():
            # Stands in for anonymous access, which the auth module reads at import.
            return AuthenticationResult(authenticated=True, client_id="anonymous",
                                        scope="read write", auth_method="none")

        for dep in (get_current_user, require_read_access, require_write_access, require_store_read):
            app.dependency_overrides[dep] = _anonymous
        client = TestClient(app, base_url=BASE)
        made.append(client)
        return client

    yield make
    for c in made:
        c.app.dependency_overrides.clear()


def _store(client, content="The night ferry leaves at ten past eleven.", **headers):
    return client.post("/api/memories", json={"content": content, "tags": ["ferry"]}, headers=headers)


# --- Host -------------------------------------------------------------------

def test_bridge_style_write_with_no_origin_and_loopback_host_still_works(make_client):
    client = make_client()
    res = _store(client, **{"Host": "127.0.0.1:8000"})
    assert res.status_code == 200, res.text
    assert res.json()["success"] is True


@pytest.mark.parametrize("host", ["127.0.0.1:8000", "127.0.0.1", "localhost:8000", "[::1]:8000"])
def test_loopback_hosts_with_or_without_port_are_accepted(make_client, host):
    client = make_client()
    assert client.get("/api/health", headers={"Host": host}).status_code == 200


@pytest.mark.parametrize("host", ["rebind.attacker.example", "rebind.attacker.example:8000", "192.168.1.20:8000"])
def test_foreign_host_is_refused(make_client, host):
    client = make_client()
    assert client.get("/api/health", headers={"Host": host}).status_code == 400
    assert _store(client, Host=host).status_code == 400


def test_allowed_hosts_can_be_widened(make_client):
    client = make_client(MCP_HTTP_ALLOWED_HOSTS="memory.example.invalid")
    assert client.get("/api/health", headers={"Host": "memory.example.invalid:8000"}).status_code == 200
    assert client.get("/api/health", headers={"Host": "127.0.0.1:8000"}).status_code == 400


def test_wildcard_turns_the_host_check_off(make_client):
    client = make_client(MCP_HTTP_ALLOWED_HOSTS="*")
    assert client.get("/api/health", headers={"Host": "anything.example"}).status_code == 200


# --- Origin -----------------------------------------------------------------

@pytest.mark.parametrize("origin", ["http://evil.example", "null", "http://127.0.0.1:18970", "https://localhost:8000"])
def test_foreign_origin_is_refused_for_reads_and_writes(make_client, origin):
    client = make_client()
    assert _store(client, Origin=origin).status_code == 403
    assert client.get("/api/health", headers={"Origin": origin}).status_code == 403


def test_foreign_origin_multipart_upload_is_refused(make_client):
    client = make_client()
    res = client.post("/api/documents/upload", headers={"Origin": "http://evil.example"},
                      files={"file": ("note.txt", b"plain words", "text/plain")},
                      data={"tags": "ferry"})
    assert res.status_code == 403


@pytest.mark.parametrize("origin", ["http://localhost:8000", "http://127.0.0.1:8000", "http://127.0.0.1:8000/"])
def test_listed_origin_is_accepted(make_client, origin):
    client = make_client()
    res = _store(client, Origin=origin)
    assert res.status_code == 200, res.text


def test_origin_guard_can_be_turned_off(make_client):
    client = make_client(MCP_HTTP_ORIGIN_GUARD="false")
    assert client.get("/api/health", headers={"Origin": "http://evil.example"}).status_code == 200


# --- Documents switch -------------------------------------------------------

def _documents_present(client):
    return client.get("/api/documents/history").status_code != 404


def test_documents_routes_are_present_by_default(make_client):
    client = make_client()
    assert _documents_present(client)


def test_documents_routes_can_be_left_out(make_client):
    client = make_client(MCP_DOCUMENTS_ENABLED="false")
    assert not _documents_present(client)
    res = client.post("/api/documents/upload", files={"file": ("n.txt", b"x", "text/plain")})
    assert res.status_code in (404, 405)
    assert _store(client).status_code == 200


# --- Keyed paths ------------------------------------------------------------

KEYED = "/api/config/env,/api/backup/list"


def test_keyed_paths_refused_without_a_key(make_client):
    client = make_client(MCP_HTTP_KEYED_PATHS=KEYED)
    assert client.get("/api/config/env").status_code == 401
    assert client.get("/api/backup/list").status_code == 401
    # Other routes stay anonymous.
    assert _store(client).status_code == 200


def test_keyed_paths_accept_the_key(make_client):
    client = make_client(MCP_HTTP_KEYED_PATHS=KEYED, MCP_API_KEY=TEST_KEY)
    assert client.get("/api/config/env", headers={"X-API-Key": "wrong"}).status_code == 401
    ok = client.get("/api/config/env", headers={"X-API-Key": TEST_KEY})
    assert ok.status_code != 401
    ok = client.get("/api/backup/list", headers={"Authorization": f"Bearer {TEST_KEY}"})
    assert ok.status_code != 401


def test_keyed_paths_off_by_default(make_client):
    client = make_client()
    assert client.get("/api/config/env").status_code != 401


def test_keyed_path_match_is_by_segment():
    from mcp_memory_service.web.request_guards import KeyedPathMiddleware
    m = KeyedPathMiddleware(app=None, prefixes=["/api/backup/list"], api_key="k")
    assert m._matches("/api/backup/list") and m._matches("/api/backup/list/") and m._matches("/api/backup/list/x")
    assert not m._matches("/api/backup/listing") and not m._matches("/api/backup")
