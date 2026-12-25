"""Seed the scratch service with SYNTHETIC memories. Scratch port only."""
import json, os, sys, urllib.request
sys.path.insert(0, os.path.dirname(__file__))
from seed_data import SEED

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
PORT = os.environ.get("SCRATCH_PORT", "18877")
assert PORT not in {"8000", "8765", "8766", "8767"}, "refusing a live port"
KEY = open(os.path.join(ROOT, "scratch-run", "api_key")).read().strip()
mapping = {}
for i, row in enumerate(SEED):
    body = json.dumps({"content": row["content"], "tags": row["tags"], "memory_type": "observation",
                       "conversation_id": f"seed-{i}"}).encode()
    req = urllib.request.Request(f"http://127.0.0.1:{PORT}/api/memories", data=body, method="POST",
                                 headers={"Content-Type": "application/json", "X-API-Key": KEY})
    with urllib.request.urlopen(req, timeout=60) as r:
        resp = json.load(r)
    h = (resp.get("memory") or {}).get("content_hash") or resp.get("content_hash")
    if not resp.get("success", True) or not h:
        sys.exit(f"seed {i} failed: {str(resp)[:200]}")
    mapping[h] = {"kind": row["kind"], "topic": row["topic"], "i": i}
json.dump(mapping, open(os.path.join(ROOT, "scratch-run", "seed_map.json"), "w"), indent=1)
print(f"seeded {len(mapping)} of {len(SEED)}")
