"""
Standalone smoke test for the Phase 2 Intelligence/Discovery wiring.
No pytest, no network — uses fake client/target like tests/test_bridge.py.
"""
import asyncio
import sys
from pathlib import Path
from unittest.mock import MagicMock

ROOT = Path(__file__).parent / "webshield"
sys.path.insert(0, str(ROOT / "stubs"))
sys.path.insert(1, str(ROOT))

from webshield.core.engine import ScanEngine, _INTELLIGENCE_BRIDGE_AVAILABLE  # noqa: E402
from webshield.scanners import get_all_scanners  # noqa: E402
from webshield.recon.intelligence_bridge import IntelligenceAwareScanner  # noqa: E402


def _make_response(status=200, body="<html>ok</html>"):
    r = MagicMock()
    r.url = "https://example.com"
    r.status_code = status
    r.headers = {"content-type": "text/html"}
    r.body = body.encode()
    r.text = body
    r.elapsed = 0.1
    return r


class FakeClient:
    request_count = 0

    async def get(self, url, **kw):
        return _make_response()

    async def post(self, *a, **kw):
        return _make_response()

    async def put(self, *a, **kw):
        return _make_response()

    async def delete(self, *a, **kw):
        return _make_response()


class FakeTarget:
    base_url = "https://example.com"
    url = "https://example.com"

    def to_dict(self):
        return {"url": self.url}


async def main():
    print("1. _INTELLIGENCE_BRIDGE_AVAILABLE =", _INTELLIGENCE_BRIDGE_AVAILABLE)
    assert _INTELLIGENCE_BRIDGE_AVAILABLE, "PhaseCoordinator failed to import into engine.py"

    scanners = get_all_scanners(FakeClient())
    print(f"2. get_all_scanners() returned {len(scanners)} scanners")
    assert len(scanners) >= 28

    not_upgraded = [s.__class__.__name__ for s in scanners if not isinstance(s, IntelligenceAwareScanner)]
    print(f"3. Scanners NOT upgraded to IntelligenceAwareScanner: {not_upgraded}")
    assert not not_upgraded, f"Some scanners are still plain BaseScanner: {not_upgraded}"

    engine = ScanEngine(
        target=FakeTarget(),
        client=FakeClient(),
        scanners=scanners,
        use_browser=False,
        analyze_js=False,
        discover_openapi=False,
        probe_api_endpoints=False,
        verbose=False,
    )
    print("4. ScanEngine constructed OK, run_intelligence_layer =", engine.run_intelligence_layer)

    class FakeResult:
        def __init__(self):
            self.metadata = {}

    result = FakeResult()
    await engine._run_intelligence_layer([], result)
    print("5. _run_intelligence_layer() ran without raising")
    print("   plan:", engine._intelligence_plan.to_dict() if engine._intelligence_plan else None)
    print("   metadata keys:", list(result.metadata.keys()))

    upgraded_count = sum(1 for s in scanners if hasattr(s, "context") and s.context is not None)
    print(f"6. Scanners with live context after injection: {upgraded_count}/{len(scanners)}")

    print("\nALL SMOKE CHECKS PASSED")


asyncio.run(main())
