# analyzer.py
# Simple in-memory stats aggregator used by collector and dashboard

import time
from collections import defaultdict, deque
import threading

# Use a global stats dict: keys are tuples (proto, saddr, daddr, port)
stats = defaultdict(lambda: {"count": 0, "last_seen": 0, "comm": None})

_lock = threading.Lock()

def _normalize_addr(a):
    # If numeric dotted-quad passed, return as string — keep it simple.
    return str(a)

def update_stats(proto, saddr, daddr, port, comm):
    key = (proto, _normalize_addr(saddr), _normalize_addr(daddr), int(port))
    with _lock:
        entry = stats[key]
        entry["count"] += 1
        entry["last_seen"] = time.time()
        entry["comm"] = comm if isinstance(comm, str) else str(comm)

def detect_anomalies():
    # Very simple heuristics: many events from same src->dst in short time => alert
    alerts = []
    now = time.time()
    with _lock:
        for (proto, s, d, p), v in list(stats.items()):
            if v["count"] > 100 and now - v["last_seen"] < 30:
                alerts.append(f"Possible {proto} flood: {s} -> {d}:{p} (count={v['count']})")
    return alerts
