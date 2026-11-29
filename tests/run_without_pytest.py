"""Fallback runner for environments where pytest cannot be installed.
Runs every test_* function in tests/test_engine.py and reports like pytest -q."""
import sys
import time
import traceback
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_engine as t  # noqa: E402

passed = failed = skipped = 0
start = time.perf_counter()
for name in sorted(n for n in dir(t) if n.startswith("test_")):
    try:
        getattr(t, name)()
        passed += 1
    except Exception as exc:  # noqa: BLE001
        if type(exc).__name__ in ("Skipped", "Skipped_"):
            skipped += 1
            print(f"SKIPPED {name}: {exc}")
        else:
            failed += 1
            print(f"FAILED {name}: {type(exc).__name__}: {exc}")
            traceback.print_exc(limit=2)
print(f"{passed} passed, {failed} failed, {skipped} skipped in {time.perf_counter() - start:.2f}s")
sys.exit(1 if failed else 0)
