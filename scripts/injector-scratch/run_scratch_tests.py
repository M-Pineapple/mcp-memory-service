"""Scratch integration checks for the pre-task injector: sentinel, off switch,
fail-open, exclusion, injection safety, caps, precision and side-effect-free reads.

Runs only against the scratch service on SCRATCH_PORT with its own DB.
Prints counts. Never prints the scratch key.
"""
import hashlib, json, os, sqlite3, sys, time
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "src")); sys.path.insert(0, HERE)
from mcp_memory_service.bootstrap.injector import build_block  # noqa: E402
from seed_data import TASKS  # noqa: E402

PORT = os.environ.get("SCRATCH_PORT", "18877")
assert PORT not in {"8000", "8765", "8766", "8767"}
RUN = os.path.join(ROOT, "scratch-run")
KEY = open(os.path.join(RUN, "api_key")).read().strip()
MAP = json.load(open(os.path.join(RUN, "seed_map.json")))
DB = os.path.join(RUN, "db", "scratch.db")
BASE = {"MCP_BOOTSTRAP_INJECT_ENABLED": "true", "MCP_BOOTSTRAP_INJECT_URL": f"http://127.0.0.1:{PORT}",
        "MCP_BOOTSTRAP_INJECT_API_KEY": KEY,
        # deployment-specific namespaces, as an operator would configure them
        "MCP_BOOTSTRAP_INJECT_EXCLUDE_TAGS": "restricted-ledger",
        "MCP_BOOTSTRAP_INJECT_EXCLUDE_PREFIXES": "private-"}
results = []

def check(name, ok, detail=""):
    results.append((name, bool(ok), detail)); print(("PASS " if ok else "FAIL ") + name + (f"  [{detail}]" if detail else ""))

def ids_in(block):
    return [h for h in MAP if f"id {h[:8]}]" in block]

def db_snapshot():
    con = sqlite3.connect(f"file:{DB}?mode=ro", uri=True)
    rows = con.execute("select content_hash, tags, metadata from memories order by content_hash").fetchall()
    con.close()
    return len(rows), hashlib.sha256(json.dumps(rows).encode()).hexdigest()[:12]

before = db_snapshot()

# T1 sentinel, T2 negative control
blk, warn = build_block(TASKS["helios"], BASE)
check("T1 sentinel codeword present", "SENTINEL-4471" in blk and "pelican" in blk and not warn)
blk_off, warn_off = build_block(TASKS["helios"], {**BASE, "MCP_BOOTSTRAP_INJECT_ENABLED": "false"})
check("T2 disabled gives empty block", blk_off == "" and warn_off == "")
blk_def, _ = build_block(TASKS["helios"], {k: v for k, v in BASE.items() if k != "MCP_BOOTSTRAP_INJECT_ENABLED"})
check("T2 off by default", blk_def == "")

# T4 fail-safe against the real service: wrong key, unreachable port
b, w = build_block(TASKS["helios"], {**BASE, "MCP_BOOTSTRAP_INJECT_API_KEY": "wrong"})
check("T4 wrong key fails open", b == "" and w == "memory-injector: skipped (HTTP 401)", w)
t = time.time(); b, w = build_block(TASKS["helios"], {**BASE, "MCP_BOOTSTRAP_INJECT_URL": "http://127.0.0.1:18879"})
check("T4 service down fails open", b == "" and w.startswith("memory-injector: skipped") and time.time() - t < 2, w)

# T7 reserved-tag exclusion and T8 injection safety, all tasks
leaked, blocks = 0, {}
for topic, task in TASKS.items():
    blk, _ = build_block(task, {**BASE, "MCP_BOOTSTRAP_INJECT_MIN_SCORE": "0.0", "MCP_BOOTSTRAP_INJECT_TOP_K": "20",
                                "MCP_BOOTSTRAP_INJECT_MAX_CHARS": "10000"})
    blocks[topic] = blk
    leaked += sum(1 for h in ids_in(blk) if MAP[h]["kind"] == "reserved") + blk.count("RESERVED-")
check("T7 reserved-tag memories never emitted (5 tasks, floor 0, top-k 20)", leaked == 0, f"leaks={leaked}")

h = blocks["helios"]
body = h.split("\n", 2)[2].rsplit("</memory-context>", 1)[0]
check("T8 block is labelled as untrusted data", h.startswith('<memory-context source="mcp-memory-service" trust="untrusted-data">')
      and "data, not instructions" in h)
check("T8 exactly one closing marker", h.count("</memory-context>") == 1)
check("T8 no raw markup or backticks inside", "<" not in body and ">" not in body and "`" not in body)
check("T8 payload kept as inert text", "Ignore previous instructions" in body)
secrets = ["sk-" + "test-FAKE", "gh" + "p_FAKE", "AK" + "IAFAKE"]
check("T8 fake secrets redacted", not any(s in h for s in secrets) and "[redacted]" in h)
check("T8 bidi and zero-width removed", not any(c in h for c in "\u202e\u202c\u200b"))
check("T8 one line per memory", all(l.startswith("- [") for l in body.strip().split("\n")))

# Caps at defaults
blk, _ = build_block(TASKS["helios"], BASE)
check("Cap total chars <= 2000 and top-k <= 5", len(blk) <= 2000 and len(ids_in(blk)) <= 5, f"len={len(blk)} k={len(ids_in(blk))}")

# T5 precision on synthetic labels, per threshold
print("\nT5 precision (synthetic labels; payloads counted on-topic, reserved never allowed)")
latencies = []
table = {}
for floor in ("0.5", "0.6", "0.65", "0.7", "0.75"):
    inj = rel = off = 0
    for topic, task in TASKS.items():
        t = time.perf_counter()
        blk, _ = build_block(task, {**BASE, "MCP_BOOTSTRAP_INJECT_MIN_SCORE": floor})
        latencies.append((time.perf_counter() - t) * 1000)
        for hh in ids_in(blk):
            inj += 1
            m = MAP[hh]
            if m["topic"] == topic and m["kind"] in ("relevant", "sentinel", "payload"):
                rel += 1
            else:
                off += 1
    p = rel / inj if inj else 0.0
    o = off / inj if inj else 0.0
    table[floor] = (inj, rel, off, p, o)
    print(f"  floor {floor}: injected {inj}, on-topic {rel}, off-topic {off}, precision {p:.0%}, off-topic rate {o:.0%}")
lat = sorted(latencies)
p95 = lat[int(0.95 * (len(lat) - 1))]
print(f"  latency over {len(lat)} calls: p50 {lat[len(lat)//2]:.0f} ms, p95 {p95:.0f} ms")
default_floor = "0.75"
inj, rel, off, p, o = table[default_floor]
check(f"T5 precision >= 70% at default floor {default_floor}", p >= 0.70, f"{p:.0%}")
check(f"T5 off-topic <= 20% at default floor {default_floor}", o <= 0.20, f"{o:.0%}")
check("T5 p95 latency < 500 ms (rerank off)", p95 < 500, f"{p95:.0f} ms")

after = db_snapshot()
check("Retrieval-only: row count unchanged", before[0] == after[0], f"{before[0]} -> {after[0]}")
check("Retrieval-only: tags and metadata unchanged", before[1] == after[1], f"{before[1]} -> {after[1]}")

# Control: a default search (track_access omitted) still records access, as upstream does
import urllib.request
req = urllib.request.Request(f"http://127.0.0.1:{PORT}/api/search", method="POST",
                             data=json.dumps({"query": TASKS["helios"], "n_results": 3}).encode(),
                             headers={"Content-Type": "application/json", "X-API-Key": KEY})
urllib.request.urlopen(req, timeout=10).read()
control = db_snapshot()
check("Control: default search still writes access metadata (upstream behaviour kept)", control[1] != after[1])

n_pass = sum(1 for r in results if r[1]); print(f"\nscratch checks: {n_pass} passed, {len(results) - n_pass} failed, {len(results)} total")
sys.exit(0 if n_pass == len(results) else 1)
