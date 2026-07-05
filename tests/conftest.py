"""
conftest.py — يضيف stubs/ لـ sys.path فقط لو httpx الحقيقي مش متاح في البيئة.

ملاحظة: قديمًا كان الكود بيحط stubs/ في أول sys.path دايمًا، وده كان بيخلي
الـ stub (اللي ناقص منه أشياء زي httpx.HTTPTransport) يطغى على أي httpx حقيقي
متثبت، وده كان بيكسر استيراد dnspython (بيستخدم httpx.HTTPTransport) ويوقع
collection لملفات زي test_bridge.py و test_discovery.py وغيرها بالكامل.
دلوقتي بنجرب نستورد httpx الحقيقي الأول، ولو فشل (مش متثبت) نرجع للـ stub.
"""
import sys
from pathlib import Path

ROOT = Path(__file__).parent.parent
STUBS = ROOT / "stubs"

try:
    import httpx as _real_httpx  # noqa: F401
    _HTTPX_AVAILABLE = True
except ImportError:
    _HTTPX_AVAILABLE = False

if not _HTTPX_AVAILABLE and str(STUBS) not in sys.path:
    sys.path.insert(0, str(STUBS))
if str(ROOT) not in sys.path:
    sys.path.insert(1, str(ROOT))
