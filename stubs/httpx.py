"""Minimal httpx stub for environments where httpx is unavailable."""
class _FakeClient:
    async def __aenter__(self): return self
    async def __aexit__(self, *a): pass

class AsyncClient(_FakeClient): pass
class Client(_FakeClient): pass

class Request:
    def __init__(self, method="", url="", **kw): 
        self.method = method; self.url = url

class Response:
    def __init__(self, status_code=200, **kw):
        self.status_code = status_code
        self.text = ""
        self.content = b""
        self.headers = {}

class TimeoutException(Exception): pass
class ConnectTimeout(TimeoutException): pass
class ReadTimeout(TimeoutException): pass
class ConnectError(Exception): pass
class HTTPStatusError(Exception): pass
