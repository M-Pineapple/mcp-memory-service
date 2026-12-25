#!/usr/bin/env bash
# Start a throwaway memory service for injector tests. Own DB, spare port,
# loopback only, no mDNS, no OAuth, no consolidation, no rerank.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
RUN="$ROOT/scratch-run"
PORT="${SCRATCH_PORT:-18877}"
case "$PORT" in 8000|8765|8766|8767) echo "refusing reserved port $PORT" >&2; exit 2;; esac
mkdir -p "$RUN/db"
[ -s "$RUN/api_key" ] || python3 -c 'import secrets;print(secrets.token_urlsafe(24))' > "$RUN/api_key"
chmod 600 "$RUN/api_key"
export MCP_MEMORY_STORAGE_BACKEND=sqlite_vec
export MCP_MEMORY_SQLITE_PATH="$RUN/db/scratch.db"
export MCP_MEMORY_BACKUPS_PATH="$RUN/backups"
export MCP_API_KEY="$(cat "$RUN/api_key")"
export MCP_ALLOW_ANONYMOUS_ACCESS=false
export MCP_OAUTH_ENABLED=false
export MCP_MDNS_ENABLED=false
export MCP_HTTPS_ENABLED=false
export MCP_CONSOLIDATION_ENABLED=false
export MCP_RERANK_ENABLED=false
export MCP_HARVEST_SCHEDULE=
export MCP_SEMANTIC_DEDUP_ENABLED=false
export MCP_UPDATE_GIT_REMOTE=none
exec "$ROOT/.venv/bin/memory" server --http --http-host 127.0.0.1 --http-port "$PORT"
