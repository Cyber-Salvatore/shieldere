"""
Minimal pytest shim — يوفر API متوافق مع pytest بدون تثبيت حقيقي.
بيستخدمه TestRunner الداخلي للـ WebShield.
"""
import asyncio
import functools
import contextlib
import inspect
from typing import Any, Callable, Type

# ── Marks ──────────────────────────────────────────────────────────────────
class _Mark:
    def __call__(self, fn):
        return fn
    def __getattr__(self, name):
        return self

class mark:
    asyncio = _Mark()
    skip = staticmethod(lambda reason="": lambda fn: fn)
    skipif = staticmethod(lambda cond, reason="": lambda fn: fn)
    parametrize = staticmethod(lambda *a, **kw: lambda fn: fn)
    xfail = staticmethod(lambda *a, **kw: lambda fn: fn)

# ── raises ──────────────────────────────────────────────────────────────────
class RaisesContext:
    def __init__(self, expected, match=None):
        self.expected = expected
        self.match    = match
        self.value    = None
    def __enter__(self):
        return self
    def __exit__(self, exc_type, exc_val, tb):
        if exc_type is None:
            raise AssertionError(f"Expected {self.expected.__name__} but nothing was raised")
        if not issubclass(exc_type, self.expected):
            raise AssertionError(
                f"Expected {self.expected.__name__}, got {exc_type.__name__}: {exc_val}"
            )
        if self.match and self.match not in str(exc_val):
            raise AssertionError(
                f"Expected match={self.match!r} in {str(exc_val)!r}"
            )
        self.value = exc_val
        return True  # suppress the exception

def raises(exc_class, match=None):
    return RaisesContext(exc_class, match=match)

# ── fixtures ────────────────────────────────────────────────────────────────
def fixture(fn=None, **kw):
    if fn is not None:
        fn._is_fixture = True
        return fn
    def decorator(f):
        f._is_fixture = True
        return f
    return decorator

# ── skip / skipif ────────────────────────────────────────────────────────────
def skip(reason=""):
    def decorator(fn):
        fn._skip_reason = reason
        return fn
    return decorator

def skipif(condition, reason=""):
    def decorator(fn):
        if condition:
            fn._skip_reason = reason
        return fn
    return decorator

# ── ini / config stubs ───────────────────────────────────────────────────────
class ini:
    @staticmethod
    def get(key, default=None): return default

# ── Module-level ─────────────────────────────────────────────────────────────
__version__ = "7.0.0-shim"
