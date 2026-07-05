#!/usr/bin/env python3
"""
WebShield — Full Test Suite Runner
====================================
بدون pytest:  python3 run_all_tests.py
مع pytest:    pytest tests/ -v --asyncio-mode=auto
"""
import sys
import inspect
from pathlib import Path

ROOT = Path(__file__).parent
sys.path.insert(0, str(ROOT / "stubs"))
sys.path.insert(1, str(ROOT))

from webshield.platform.testing_framework import TestRunner


def get_test_classes(mod):
    return [
        cls for name, cls in inspect.getmembers(mod, inspect.isclass)
        if name.startswith("Test") and cls.__module__ == mod.__name__
    ]


def main() -> int:
    import tests.test_platform           as t1
    import tests.test_platform_parts9_10 as t910
    import tests.test_platform_part11    as t11
    import tests.test_platform_parts12_13 as t1213

    runner = TestRunner()
    total_pass = total_fail = total_err = 0

    print()
    print("═" * 65)
    print("  WebShield Platform — Full Test Suite")
    print("═" * 65)

    for mod, label in [
        (t1,    "Parts 1–8  "),
        (t910,  "Parts 9–10 "),
        (t11,   "Part  11   "),
        (t1213, "Parts 12–13"),
    ]:
        print(f"\n── {label} ──")
        for cls in get_test_classes(mod):
            suite = runner.run_class(cls)
            icon  = "✓" if suite.all_passed else "✗"
            print(f"  {icon} {suite.suite_name}: "
                  f"{suite.passed}P {suite.failed}F {suite.errored}E  ({suite.total_ms:.0f}ms)")
            for r in suite.results:
                if not r.passed and not r.skipped:
                    print(f"      ✗ {r.name}: {r.message}")
                    if r.traceback:
                        for line in r.traceback.splitlines()[-4:]:
                            print(f"          {line}")
            total_pass += suite.passed
            total_fail += suite.failed
            total_err  += suite.errored

    grand = total_pass + total_fail + total_err
    ok    = "✓" if total_fail == 0 and total_err == 0 else "✗"
    print()
    print("─" * 65)
    print(f"{ok}  {total_pass}/{grand} passed  |  {total_fail} failed  |  {total_err} errors")
    print("─" * 65)
    return 0 if (total_fail == 0 and total_err == 0) else 1


if __name__ == "__main__":
    sys.exit(main())
