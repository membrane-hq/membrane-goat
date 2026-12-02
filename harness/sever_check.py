"""Session sever proof: a session idle past the registry's delta_t severs
fail-closed. Needs a second gate on a registry with a small delta_t_secs
(e.g. 60) and its own MEMBRANE_AUDIT_LISTEN + cwd (journal is cwd-relative).

    MEMBRANE_GATE_URL=http://127.0.0.1:8792 python3 harness/sever_check.py
"""
import os
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.membrane import MembraneGate  # noqa: E402

IDLE_SECS = int(os.environ.get("SEVER_IDLE_SECS", "70"))

gate = MembraneGate.from_env()
first = gate.authorize("lookup_order", {"order_id": 1})
print(f"call 1 (t=0): {first.status} authorized={first.authorized}")
if not first.authorized:
    print("FAIL: first call must be authorized to open the session")
    sys.exit(1)
time.sleep(IDLE_SECS)
second = gate.authorize("lookup_order", {"order_id": 1})
print(f"call 2 (t={IDLE_SECS}+): {second.status} authorized={second.authorized} | {second.error}")
if second.authorized:
    print("FAIL: session still live past delta_t")
    sys.exit(1)
print("ok: session severed fail-closed (delta_t_exceeded)")
