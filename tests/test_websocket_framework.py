"""
Tests for WebSocket Framework — Part 10 of the Intelligence Layer.

All tests are fully self-contained: no real network calls are made.
A ``_FakeHTTPClient`` and ``_FakeTarget`` stand in for the real objects.
"""
# ╔══════════════════════════════════════════════════════════════════════════╗
# ║  WebShield — Advanced Web Application Security Scanner                  ║
# ║  Copyright (c) 2026 علاء محمود البدوي (Alaa Mahmoud El-Badawi)         ║
# ║  All rights reserved. For authorized security research only.            ║
# ╚══════════════════════════════════════════════════════════════════════════╝

from __future__ import annotations

import asyncio
import json
import sys
import os
import types
from dataclasses import dataclass, field
from typing import Any, Dict, Optional
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

# ---------------------------------------------------------------------------
# Path bootstrap
# ---------------------------------------------------------------------------
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

# ---------------------------------------------------------------------------
# Minimal stubs for external deps
# ---------------------------------------------------------------------------
for mod_name in ("httpx", "yaml", "cryptography", "cryptography.fernet",
                 "playwright", "playwright.async_api"):
    if mod_name not in sys.modules:
        stub = types.ModuleType(mod_name)
        if mod_name == "cryptography.fernet":
            class _Fernet:
                def __init__(self, k): pass
                def encrypt(self, d): return b"enc:" + d
                def decrypt(self, d): return d[4:]
            stub.Fernet = _Fernet
            stub.generate_key = lambda: b"key"
        sys.modules[mod_name] = stub


# ---------------------------------------------------------------------------
# Fake HTTP Client & Target
# ---------------------------------------------------------------------------

@dataclass
class _FakeHTTPResponse:
    status_code: int = 200
    headers: Dict[str, str] = field(default_factory=dict)
    text: str = ""
    content: bytes = b""

    def json(self):
        return json.loads(self.text)


class _FakeHTTPClient:
    """Fake HTTP client whose responses can be pre-configured per URL."""

    def __init__(self, responses: Optional[Dict[str, _FakeHTTPResponse]] = None):
        self._responses = responses or {}
        self._default = _FakeHTTPResponse(status_code=404)

    async def get(self, url: str, headers: Optional[Dict] = None, **kw) -> _FakeHTTPResponse:
        for key, resp in self._responses.items():
            if key in url:
                return resp
        return self._default

    async def post(self, url: str, **kw) -> _FakeHTTPResponse:
        return self._default

    user_agent: str = "WebShield-Test/3.2"


@dataclass
class _FakeTarget:
    base_url: str = "https://example.com"
    scope: list = field(default_factory=list)


# ---------------------------------------------------------------------------
# Import the module under test
# ---------------------------------------------------------------------------
from webshield.recon.websocket_framework import (
    WebSocketFramework,
    WSFrameworkReport,
    WSEndpoint,
    WSHandshake,
    WSMessageSample,
    WSChannel,
    WSAttackSurface,
    WSStatus,
    WSProtocolFamily,
    WSAuthScheme as WSAuthSchemeEnum,
    WSDataFormat,
    WSDiscoverySource,
    OriginPolicy,
    WSProtocolDetector,
    WSHandshakeAnalyser,
    WSMessageProbe,
    WSSourceMiner,
    WSAuthDetector,
    WSPathProber,
    WSEndpointEnricher,
    build_attack_surface,
    run_websocket_framework,
    _KNOWN_SUBPROTOCOLS,
    _WS_PATHS,
)


# ===========================================================================
# WSProtocolDetector
# ===========================================================================

class TestWSProtocolDetector:

    def _make_ep(self, url="wss://example.com/ws", subprotocol=None, server=None):
        ep = WSEndpoint(url=url)
        ep.handshake = WSHandshake(url=url, subprotocol=subprotocol, server_header=server)
        ep.server_software = server
        return ep

    def test_graphql_subprotocol_detection(self):
        det = WSProtocolDetector()
        ep = self._make_ep(subprotocol="graphql-transport-ws")
        fam, fmt = det.detect(ep, [])
        assert fam == WSProtocolFamily.GRAPHQL
        assert fmt == WSDataFormat.JSON

    def test_stomp_subprotocol(self):
        det = WSProtocolDetector()
        ep = self._make_ep(subprotocol="v12.stomp")
        fam, fmt = det.detect(ep, [])
        assert fam == WSProtocolFamily.STOMP

    def test_mqtt_subprotocol(self):
        det = WSProtocolDetector()
        ep = self._make_ep(subprotocol="mqtt")
        fam, fmt = det.detect(ep, [])
        assert fam == WSProtocolFamily.MQTT

    def test_socket_io_path(self):
        det = WSProtocolDetector()
        ep = self._make_ep(url="wss://example.com/socket.io/")
        fam, fmt = det.detect(ep, [])
        assert fam == WSProtocolFamily.SOCKET_IO

    def test_action_cable_path(self):
        det = WSProtocolDetector()
        ep = self._make_ep(url="wss://example.com/cable")
        fam, _ = det.detect(ep, [])
        assert fam == WSProtocolFamily.ACTION_CABLE

    def test_stomp_frame_in_message(self):
        det = WSProtocolDetector()
        ep = self._make_ep()
        msgs = [WSMessageSample(raw="CONNECTED\nversion:1.2\n\n\x00")]
        fam, fmt = det.detect(ep, msgs)
        assert fam == WSProtocolFamily.STOMP
        assert fmt == WSDataFormat.PLAIN_TEXT

    def test_phoenix_json_message(self):
        det = WSProtocolDetector()
        ep = self._make_ep()
        msg = json.dumps({"topic": "room:lobby", "event": "phx_reply", "payload": {}, "ref": "1"})
        msgs = [WSMessageSample(raw=msg)]
        fam, fmt = det.detect(ep, msgs)
        assert fam == WSProtocolFamily.PHOENIX
        assert fmt == WSDataFormat.JSON

    def test_action_cable_welcome(self):
        det = WSProtocolDetector()
        ep = self._make_ep()
        msgs = [WSMessageSample(raw='{"type":"welcome"}')]
        fam, _ = det.detect(ep, msgs)
        assert fam == WSProtocolFamily.ACTION_CABLE

    def test_json_rpc_message(self):
        det = WSProtocolDetector()
        ep = self._make_ep()
        msgs = [WSMessageSample(raw='{"jsonrpc":"2.0","result":{},"id":1}')]
        fam, _ = det.detect(ep, msgs)
        assert fam == WSProtocolFamily.JSON_RPC

    def test_socket_io_frame_encoding(self):
        det = WSProtocolDetector()
        ep = self._make_ep()
        msgs = [WSMessageSample(raw='42["message","hello"]')]
        fam, _ = det.detect(ep, msgs)
        assert fam == WSProtocolFamily.SOCKET_IO

    def test_wamp_array_message(self):
        det = WSProtocolDetector()
        ep = self._make_ep()
        msgs = [WSMessageSample(raw='[1,"realm1",{}]')]
        fam, _ = det.detect(ep, msgs)
        assert fam == WSProtocolFamily.WAMP

    def test_binary_message(self):
        det = WSProtocolDetector()
        ep = self._make_ep()
        msgs = [WSMessageSample(opcode="binary", raw="")]
        _, fmt = det.detect(ep, msgs)
        assert fmt == WSDataFormat.BINARY_BLOB

    def test_sockjs_frame(self):
        det = WSProtocolDetector()
        ep = self._make_ep()
        msgs = [WSMessageSample(raw='a["hello"]')]
        fam, _ = det.detect(ep, msgs)
        assert fam == WSProtocolFamily.SOCKJS

    def test_raw_json_fallback(self):
        det = WSProtocolDetector()
        ep = self._make_ep()
        msgs = [WSMessageSample(raw='{"data":"value"}')]
        fam, fmt = det.detect(ep, msgs)
        assert fam == WSProtocolFamily.RAW_JSON
        assert fmt == WSDataFormat.JSON

    def test_unknown_fallback_no_evidence(self):
        det = WSProtocolDetector()
        ep = self._make_ep()
        fam, fmt = det.detect(ep, [])
        assert fam == WSProtocolFamily.UNKNOWN
        assert fmt == WSDataFormat.UNKNOWN


# ===========================================================================
# WSMessageProbe
# ===========================================================================

class TestWSMessageProbe:

    def test_get_init_messages_graphql(self):
        probe = WSMessageProbe()
        msgs = probe.get_init_messages(WSProtocolFamily.GRAPHQL)
        assert len(msgs) >= 1
        for m in msgs:
            assert m.direction == "client"
            assert "connection_init" in m.raw

    def test_get_init_messages_stomp(self):
        probe = WSMessageProbe()
        msgs = probe.get_init_messages(WSProtocolFamily.STOMP)
        assert any("CONNECT" in m.raw for m in msgs)

    def test_parse_message_json(self):
        probe = WSMessageProbe()
        raw = '{"type":"subscribe","channel":"news"}'
        sample = probe.parse_message(raw)
        assert sample.parsed is not None
        assert sample.event_type == "subscribe"
        assert sample.channel == "news"

    def test_parse_message_auth_detection(self):
        probe = WSMessageProbe()
        raw = '{"type":"auth","token":"abc123"}'
        sample = probe.parse_message(raw)
        assert sample.is_auth

    def test_parse_message_binary_opcode(self):
        probe = WSMessageProbe()
        sample = probe.parse_message(b"\x00\x01".decode("latin-1"), opcode="binary")
        assert sample.opcode == "binary"
        assert sample.parsed is None

    def test_extract_injectable_fields_simple(self):
        probe = WSMessageProbe()
        msgs = [WSMessageSample(
            raw='{"action":"search","query":"hello","page":1}',
            parsed={"action": "search", "query": "hello", "page": 1},
        )]
        fields = probe.extract_injectable_fields(msgs)
        field_paths = [f["field_path"] for f in fields]
        assert "action" in field_paths
        assert "query" in field_paths
        assert "page" in field_paths

    def test_extract_injectable_fields_nested(self):
        probe = WSMessageProbe()
        msgs = [WSMessageSample(
            parsed={"user": {"id": 1, "name": "alice"}, "msg": "hello"},
        )]
        fields = probe.extract_injectable_fields(msgs)
        paths = [f["field_path"] for f in fields]
        assert "user.name" in paths
        assert "msg" in paths

    def test_extract_injectable_fields_deduplication(self):
        probe = WSMessageProbe()
        msgs = [
            WSMessageSample(parsed={"query": "a"}),
            WSMessageSample(parsed={"query": "b"}),
        ]
        fields = probe.extract_injectable_fields(msgs)
        field_paths = [f["field_path"] for f in fields]
        assert field_paths.count("query") == 1

    def test_extract_injectable_list_items(self):
        probe = WSMessageProbe()
        msgs = [WSMessageSample(parsed={"ids": [1, 2, 3]})]
        fields = probe.extract_injectable_fields(msgs)
        # list items are walked
        assert any("[0]" in f["field_path"] for f in fields)


# ===========================================================================
# WSSourceMiner
# ===========================================================================

class TestWSSourceMiner:

    def test_mine_js_native_websocket(self):
        miner = WSSourceMiner("https://example.com")
        js = 'const ws = new WebSocket("wss://example.com/ws");'
        urls, _, _ = miner.mine_js(js)
        assert "wss://example.com/ws" in urls

    def test_mine_js_socket_io(self):
        miner = WSSourceMiner("https://example.com")
        js = 'const socket = io("https://example.com");'
        urls, _, _ = miner.mine_js(js)
        assert any("example.com" in u for u in urls)

    def test_mine_js_sockjs(self):
        miner = WSSourceMiner("https://example.com")
        js = 'var sock = new SockJS("/sockjs");'
        urls, _, _ = miner.mine_js(js)
        assert any("/sockjs" in u for u in urls)

    def test_mine_js_relative_path(self):
        miner = WSSourceMiner("https://example.com")
        js = 'const ws = new WebSocket("/ws/chat");'
        urls, _, _ = miner.mine_js(js)
        assert any("ws/chat" in u for u in urls)

    def test_mine_js_absolute_wss_literal(self):
        miner = WSSourceMiner("https://example.com")
        js = 'url: "wss://api.example.com/stream"'
        urls, _, _ = miner.mine_js(js)
        assert "wss://api.example.com/stream" in urls

    def test_mine_js_channels_action_cable(self):
        miner = WSSourceMiner("https://example.com")
        js = 'App.cable.subscriptions.create({channel: "ChatChannel"})'
        _, channels, _ = miner.mine_js(js)
        names = [c.name for c in channels]
        assert "ChatChannel" in names

    def test_mine_js_channels_admin_detection(self):
        miner = WSSourceMiner("https://example.com")
        js = 'subscriptions.create({channel: "AdminChannel"})'
        _, channels, _ = miner.mine_js(js)
        admin = [c for c in channels if c.is_admin]
        assert any("Admin" in c.name for c in admin)

    def test_mine_js_phoenix_topics(self):
        miner = WSSourceMiner("https://example.com")
        js = 'channel = socket.channel("room:lobby", {})'
        _, channels, _ = miner.mine_js(js)
        names = [c.name for c in channels]
        assert any("room:lobby" in n for n in names)

    def test_mine_js_socket_io_namespace(self):
        miner = WSSourceMiner("https://example.com")
        js = 'const admin = io.of("/admin");'
        _, channels, _ = miner.mine_js(js)
        names = [c.name for c in channels]
        assert any("/admin" in n for n in names)

    def test_mine_js_event_types(self):
        miner = WSSourceMiner("https://example.com")
        js = '''
        socket.on("message", handler);
        socket.on("notification", handler);
        socket.emit("subscribe", data);
        '''
        _, _, events = miner.mine_js(js)
        assert "message" in events
        assert "notification" in events

    def test_mine_html_data_ws_attr(self):
        miner = WSSourceMiner("https://example.com")
        html = '<div data-ws-url="wss://example.com/ws"></div>'
        urls = miner.mine_html(html)
        assert "wss://example.com/ws" in urls

    def test_mine_html_data_socket_attr(self):
        miner = WSSourceMiner("https://example.com")
        html = '<div data-socket="wss://example.com/socket"></div>'
        urls = miner.mine_html(html)
        assert "wss://example.com/socket" in urls

    def test_mine_service_worker(self):
        miner = WSSourceMiner("https://example.com")
        sw = 'const ws = new WebSocket("wss://example.com/sw-ws");'
        urls = miner.mine_service_worker(sw)
        assert "wss://example.com/sw-ws" in urls

    def test_resolve_http_to_wss(self):
        miner = WSSourceMiner("https://example.com")
        js = 'const ws = new WebSocket("https://example.com/ws");'
        urls, _, _ = miner.mine_js(js)
        assert any(u.startswith("wss://") for u in urls)

    def test_no_duplicate_urls(self):
        miner = WSSourceMiner("https://example.com")
        js = '''
        new WebSocket("wss://example.com/ws");
        new WebSocket("wss://example.com/ws");
        '''
        urls, _, _ = miner.mine_js(js)
        assert urls.count("wss://example.com/ws") == 1


# ===========================================================================
# WSAuthDetector
# ===========================================================================

class TestWSAuthDetector:

    def test_query_param_token_detection(self):
        det = WSAuthDetector()
        scheme, param = det.detect_from_url("wss://example.com/ws?token=abc123")
        assert scheme == WSAuthSchemeEnum.QUERY_PARAM_TOKEN
        assert param == "token"

    def test_query_param_jwt(self):
        det = WSAuthDetector()
        scheme, param = det.detect_from_url("wss://example.com/ws?jwt=xxx")
        assert scheme == WSAuthSchemeEnum.QUERY_PARAM_TOKEN
        assert param == "jwt"

    def test_query_param_session(self):
        det = WSAuthDetector()
        scheme, param = det.detect_from_url("wss://example.com/ws?session_id=xyz")
        assert scheme == WSAuthSchemeEnum.QUERY_PARAM_SESSION

    def test_no_auth_in_url(self):
        det = WSAuthDetector()
        scheme, param = det.detect_from_url("wss://example.com/ws")
        assert scheme == WSAuthSchemeEnum.NONE
        assert param is None

    def test_handshake_cookie_auth(self):
        det = WSAuthDetector()
        hs = WSHandshake(url="wss://example.com/ws", set_cookies=["session=abc; HttpOnly"])
        scheme = det.detect_from_handshake(hs)
        assert scheme == WSAuthSchemeEnum.HANDSHAKE_COOKIE

    def test_handshake_www_auth(self):
        det = WSAuthDetector()
        hs = WSHandshake(url="wss://example.com/ws", www_authenticate="Bearer realm=ws")
        scheme = det.detect_from_handshake(hs)
        assert scheme == WSAuthSchemeEnum.HANDSHAKE_HEADER

    def test_first_message_auth_object(self):
        det = WSAuthDetector()
        msgs = [WSMessageSample(
            parsed={"type": "auth", "token": "jwt_here"},
            event_type="auth",
            is_auth=True,
        )]
        scheme = det.detect_from_messages(msgs)
        assert scheme == WSAuthSchemeEnum.FIRST_MESSAGE_AUTH_OBJ

    def test_first_message_token(self):
        det = WSAuthDetector()
        msgs = [WSMessageSample(
            parsed={"token": "abc", "user_id": 1},
            is_auth=True,
        )]
        scheme = det.detect_from_messages(msgs)
        assert scheme == WSAuthSchemeEnum.FIRST_MESSAGE_TOKEN

    def test_subscribe_with_token(self):
        det = WSAuthDetector()
        msgs = [WSMessageSample(
            parsed={"type": "subscribe", "token": "abc"},
            event_type="subscribe",
            is_auth=False,
        )]
        scheme = det.detect_from_messages(msgs)
        assert scheme == WSAuthSchemeEnum.SUBSCRIBE_WITH_TOKEN

    def test_js_bearer_header_pattern(self):
        det = WSAuthDetector()
        js = 'headers: { Authorization: "Bearer " + token }'
        scheme = det.detect_from_js(js)
        assert scheme == WSAuthSchemeEnum.HANDSHAKE_HEADER

    def test_js_token_query_param(self):
        det = WSAuthDetector()
        js = 'const url = "/ws?token=" + authToken;'
        scheme = det.detect_from_js(js)
        assert scheme == WSAuthSchemeEnum.QUERY_PARAM_TOKEN

    def test_best_scheme_priority(self):
        det = WSAuthDetector()
        best = det.best_scheme(
            WSAuthSchemeEnum.HANDSHAKE_COOKIE,
            WSAuthSchemeEnum.FIRST_MESSAGE_AUTH_OBJ,
            WSAuthSchemeEnum.NONE,
        )
        assert best == WSAuthSchemeEnum.FIRST_MESSAGE_AUTH_OBJ


# ===========================================================================
# WSHandshakeAnalyser
# ===========================================================================

class TestWSHandshakeAnalyser:

    def _make_analyser(self, responses: dict, base_url="https://example.com"):
        http = _FakeHTTPClient(responses)
        target = _FakeTarget(base_url=base_url)
        return WSHandshakeAnalyser(http, target)

    @pytest.mark.asyncio
    async def test_successful_101_handshake(self):
        resp = _FakeHTTPResponse(
            status_code=101,
            headers={
                "Upgrade": "websocket",
                "Connection": "Upgrade",
                "Sec-WebSocket-Accept": "abc123=",
                "Sec-WebSocket-Protocol": "graphql-transport-ws",
                "Sec-WebSocket-Extensions": "permessage-deflate",
            }
        )
        analyser = self._make_analyser({"/ws": resp})
        hs = await analyser.probe("wss://example.com/ws")
        assert hs.status_code == 101
        assert hs.upgrade_successful is True
        assert hs.subprotocol == "graphql-transport-ws"
        assert "permessage-deflate" in hs.extensions

    @pytest.mark.asyncio
    async def test_404_rejected(self):
        resp = _FakeHTTPResponse(status_code=404)
        analyser = self._make_analyser({"/missing": resp})
        hs = await analyser.probe("wss://example.com/missing")
        assert hs.upgrade_successful is False
        assert hs.status_code == 404

    @pytest.mark.asyncio
    async def test_connection_error_handled(self):
        class _ErrorClient:
            async def get(self, url, **kw):
                raise ConnectionError("refused")
            user_agent = "test"

        target = _FakeTarget()
        analyser = WSHandshakeAnalyser(_ErrorClient(), target)
        hs = await analyser.probe("wss://example.com/ws")
        assert hs.status_code == 0
        assert hs.upgrade_successful is False

    @pytest.mark.asyncio
    async def test_permissive_origin_detection(self):
        resp_normal = _FakeHTTPResponse(
            status_code=101,
            headers={"Upgrade": "websocket", "Connection": "Upgrade"},
        )
        resp_foreign = _FakeHTTPResponse(
            status_code=101,
            headers={"Upgrade": "websocket"},
        )
        analyser = self._make_analyser({"/ws": resp_normal})
        # Patch probe to always return 101 regardless of origin
        async def _always_101(url, origin=None):
            return WSHandshake(url=url, status_code=101, upgrade_successful=True)
        analyser.probe = _always_101
        policy = await analyser.probe_origin_policy("wss://example.com/ws")
        assert policy == OriginPolicy.PERMISSIVE

    @pytest.mark.asyncio
    async def test_strict_origin_returns_403(self):
        async def _strict_probe(url, origin=None):
            code = 403 if origin and "evil" in origin else 101
            return WSHandshake(url=url, status_code=code)
        analyser = self._make_analyser({})
        analyser.probe = _strict_probe
        policy = await analyser.probe_origin_policy("wss://example.com/ws")
        assert policy == OriginPolicy.STRICT

    def test_ws_to_http_conversion(self):
        assert WSHandshakeAnalyser._ws_to_http("wss://example.com/ws") == "https://example.com/ws"
        assert WSHandshakeAnalyser._ws_to_http("ws://example.com/ws") == "http://example.com/ws"

    def test_expected_accept_computation(self):
        key = "dGhlIHNhbXBsZSBub25jZQ=="
        accept = WSHandshakeAnalyser._expected_accept(key)
        assert accept == "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="

    def test_cookie_extraction(self):
        hs = WSHandshake(
            url="wss://example.com/ws",
            response_headers={"set-cookie": "session=abc; HttpOnly"},
        )
        analyser = self._make_analyser({})
        analyser._extract_cookies(hs)
        assert len(hs.set_cookies) >= 1


# ===========================================================================
# WSPathProber
# ===========================================================================

class TestWSPathProber:

    def _make_prober(self, responses: dict, concurrency: int = 5):
        http = _FakeHTTPClient(responses)
        target = _FakeTarget(base_url="https://example.com")
        analyser = WSHandshakeAnalyser(http, target)
        return WSPathProber(analyser, target, concurrency)

    @pytest.mark.asyncio
    async def test_open_endpoint_detected(self):
        # Patch analyser to return 101 for /ws
        prober = self._make_prober({})

        async def _probe_one(url):
            hs = WSHandshake(url=url)
            hs.status_code = 101 if "/ws" in url and "/ws/" not in url and url.endswith("/ws") else 404
            hs.upgrade_successful = hs.status_code == 101
            ep = WSEndpoint(url=url, source=WSDiscoverySource.PATH_PROBE)
            ep.handshake = hs
            ep.status = WSStatus.OPEN if hs.upgrade_successful else WSStatus.UNREACHABLE
            return ep

        prober._probe_one = _probe_one
        endpoints = await prober.probe_paths(paths=["/ws", "/missing"])
        open_eps = [e for e in endpoints if e.status == WSStatus.OPEN]
        assert len(open_eps) >= 1
        assert any(e.url.endswith("/ws") for e in open_eps)

    @pytest.mark.asyncio
    async def test_unreachable_on_404(self):
        prober = self._make_prober({})

        async def _probe_one(url):
            ep = WSEndpoint(url=url)
            ep.status = WSStatus.UNREACHABLE
            return ep

        prober._probe_one = _probe_one
        endpoints = await prober.probe_paths(paths=["/ws"])
        assert all(e.status == WSStatus.UNREACHABLE for e in endpoints)

    @pytest.mark.asyncio
    async def test_extra_urls_are_probed(self):
        probed = []
        prober = self._make_prober({})

        async def _probe_one(url):
            probed.append(url)
            ep = WSEndpoint(url=url)
            ep.status = WSStatus.UNREACHABLE
            return ep

        prober._probe_one = _probe_one
        extra = ["wss://example.com/custom-ws"]
        await prober.probe_paths(paths=[], extra_urls=extra)
        assert "wss://example.com/custom-ws" in probed

    def test_http_to_ws_conversion(self):
        assert WSPathProber._http_to_ws("https://x.com/ws") == "wss://x.com/ws"
        assert WSPathProber._http_to_ws("http://x.com/ws") == "ws://x.com/ws"


# ===========================================================================
# WSEndpointEnricher
# ===========================================================================

class TestWSEndpointEnricher:

    def test_protocol_family_set(self):
        enricher = WSEndpointEnricher()
        ep = WSEndpoint(url="wss://example.com/ws")
        ep.status = WSStatus.OPEN
        ep.handshake = WSHandshake(url=ep.url, subprotocol="graphql-transport-ws", upgrade_successful=True)
        enricher.enrich(ep)
        assert ep.protocol_family == WSProtocolFamily.GRAPHQL
        assert ep.data_format == WSDataFormat.JSON

    def test_framework_hint_populated(self):
        enricher = WSEndpointEnricher()
        ep = WSEndpoint(url="wss://example.com/cable")
        ep.handshake = WSHandshake(url=ep.url)
        enricher.enrich(ep)
        assert ep.framework_hint == "ActionCable (Rails)"

    def test_admin_commands_detected(self):
        enricher = WSEndpointEnricher()
        ep = WSEndpoint(url="wss://example.com/ws")
        ep.handshake = WSHandshake(url=ep.url)
        channels = [
            WSChannel(name="AdminChannel", is_admin=True),
            WSChannel(name="ChatChannel", is_admin=False),
        ]
        enricher.enrich(ep, js_channels=channels)
        assert "AdminChannel" in ep.admin_commands
        assert "ChatChannel" not in ep.admin_commands

    def test_privileged_channels_detected(self):
        enricher = WSEndpointEnricher()
        ep = WSEndpoint(url="wss://example.com/ws")
        ep.handshake = WSHandshake(url=ep.url)
        channels = [
            WSChannel(name="user:123", requires_auth=True, is_admin=False),
            WSChannel(name="public", requires_auth=False),
        ]
        enricher.enrich(ep, js_channels=channels)
        assert "user:123" in ep.privileged_channels
        assert "public" not in ep.privileged_channels

    def test_events_merged(self):
        enricher = WSEndpointEnricher()
        ep = WSEndpoint(url="wss://example.com/ws", event_types=["existing"])
        ep.handshake = WSHandshake(url=ep.url)
        enricher.enrich(ep, js_events=["new_event", "existing"])
        assert "new_event" in ep.event_types
        assert ep.event_types.count("existing") == 1

    def test_injectable_fields_from_messages(self):
        enricher = WSEndpointEnricher()
        ep = WSEndpoint(url="wss://example.com/ws")
        ep.handshake = WSHandshake(url=ep.url)
        ep.initial_messages = [
            WSMessageSample(parsed={"action": "search", "query": "test"}),
        ]
        enricher.enrich(ep)
        paths = [f["field_path"] for f in ep.injectable_fields]
        assert "query" in paths

    def test_subprotocol_label_populated(self):
        enricher = WSEndpointEnricher()
        ep = WSEndpoint(url="wss://example.com/ws")
        ep.handshake = WSHandshake(url=ep.url, subprotocol="graphql-ws")
        enricher.enrich(ep)
        assert ep.subprotocol_label is not None
        assert "GraphQL" in ep.subprotocol_label

    def test_auth_scheme_best_of_all_sources(self):
        enricher = WSEndpointEnricher()
        ep = WSEndpoint(url="wss://example.com/ws?token=abc")
        ep.handshake = WSHandshake(url=ep.url, set_cookies=["session=x"])
        enricher.enrich(ep)
        # Token in URL should win over cookie
        assert ep.auth_scheme == WSAuthSchemeEnum.QUERY_PARAM_TOKEN


# ===========================================================================
# build_attack_surface
# ===========================================================================

class TestBuildAttackSurface:

    def _make_report(self, endpoints):
        r = WSFrameworkReport(target_url="https://example.com")
        r.endpoints = endpoints
        return r

    def test_open_endpoints_collected(self):
        ep = WSEndpoint(url="wss://example.com/ws", status=WSStatus.OPEN)
        surface = build_attack_surface(self._make_report([ep]))
        assert "wss://example.com/ws" in surface.open_endpoints

    def test_closed_endpoints_excluded(self):
        ep = WSEndpoint(url="wss://example.com/ws", status=WSStatus.UNREACHABLE)
        surface = build_attack_surface(self._make_report([ep]))
        assert surface.open_endpoints == []

    def test_permissive_origin_collected(self):
        ep = WSEndpoint(url="wss://example.com/ws", status=WSStatus.OPEN,
                        origin_policy=OriginPolicy.PERMISSIVE)
        surface = build_attack_surface(self._make_report([ep]))
        assert "wss://example.com/ws" in surface.permissive_origin_urls

    def test_unauthenticated_url_collected(self):
        ep = WSEndpoint(url="wss://example.com/ws", status=WSStatus.OPEN,
                        auth_scheme=WSAuthSchemeEnum.NONE)
        surface = build_attack_surface(self._make_report([ep]))
        assert "wss://example.com/ws" in surface.unauthenticated_urls

    def test_authenticated_url_collected(self):
        ep = WSEndpoint(url="wss://example.com/ws", status=WSStatus.OPEN,
                        auth_scheme=WSAuthSchemeEnum.HANDSHAKE_HEADER)
        surface = build_attack_surface(self._make_report([ep]))
        assert "wss://example.com/ws" in surface.authenticated_urls

    def test_admin_url_flagged(self):
        ep = WSEndpoint(url="wss://example.com/ws", status=WSStatus.OPEN,
                        admin_commands=["AdminChannel"])
        surface = build_attack_surface(self._make_report([ep]))
        assert "wss://example.com/ws" in surface.admin_urls

    def test_injectable_endpoints(self):
        ep = WSEndpoint(url="wss://example.com/ws", status=WSStatus.OPEN,
                        injectable_fields=[{"field_path": "query"}])
        surface = build_attack_surface(self._make_report([ep]))
        assert len(surface.injectable_endpoints) == 1
        assert surface.injectable_endpoints[0]["url"] == "wss://example.com/ws"

    def test_channels_collected(self):
        ep = WSEndpoint(url="wss://example.com/ws", status=WSStatus.OPEN,
                        channels=[WSChannel(name="ChatChannel"), WSChannel(name="AdminChannel", is_admin=True)])
        surface = build_attack_surface(self._make_report([ep]))
        assert "ChatChannel" in surface.all_channels
        assert "AdminChannel" in surface.admin_channels

    def test_protocol_families_listed(self):
        ep = WSEndpoint(url="wss://example.com/ws", status=WSStatus.OPEN,
                        protocol_family=WSProtocolFamily.GRAPHQL)
        surface = build_attack_surface(self._make_report([ep]))
        assert "graphql" in surface.protocol_families

    def test_binary_endpoints(self):
        ep = WSEndpoint(url="wss://example.com/ws", status=WSStatus.OPEN,
                        data_format=WSDataFormat.BINARY_BLOB)
        surface = build_attack_surface(self._make_report([ep]))
        assert "wss://example.com/ws" in surface.binary_endpoints

    def test_token_param_names(self):
        ep = WSEndpoint(url="wss://example.com/ws?token=x", status=WSStatus.OPEN,
                        auth_scheme=WSAuthSchemeEnum.QUERY_PARAM_TOKEN,
                        token_param_name="token")
        surface = build_attack_surface(self._make_report([ep]))
        assert "token" in surface.token_param_names

    def test_deduplication_channels(self):
        ch = WSChannel(name="ChatChannel")
        ep1 = WSEndpoint(url="wss://example.com/ws", status=WSStatus.OPEN, channels=[ch])
        ep2 = WSEndpoint(url="wss://example.com/wss", status=WSStatus.OPEN, channels=[ch])
        surface = build_attack_surface(self._make_report([ep1, ep2]))
        assert surface.all_channels.count("ChatChannel") == 1


# ===========================================================================
# WebSocketFramework (integration)
# ===========================================================================

class TestWebSocketFramework:

    def _make_fw(self, responses=None, concurrency=3):
        http = _FakeHTTPClient(responses or {})
        target = _FakeTarget(base_url="https://example.com")
        fw = WebSocketFramework(http, target, concurrency)
        return fw

    @pytest.mark.asyncio
    async def test_run_returns_report(self):
        fw = self._make_fw()

        async def _fake_probe_paths(**kw):
            return []

        fw._prober.probe_paths = _fake_probe_paths
        report = await fw.run()
        assert isinstance(report, WSFrameworkReport)
        assert report.target_url == "https://example.com"

    @pytest.mark.asyncio
    async def test_run_mines_js_urls(self):
        fw = self._make_fw()
        mined_urls = []

        async def _fake_probe_paths(paths=None, extra_urls=None):
            if extra_urls:
                mined_urls.extend(extra_urls)
            return []

        fw._prober.probe_paths = _fake_probe_paths
        js = 'new WebSocket("wss://example.com/custom-ws");'
        await fw.run(js_contents=[js])
        assert any("custom-ws" in u for u in mined_urls)

    @pytest.mark.asyncio
    async def test_run_mines_html_urls(self):
        fw = self._make_fw()
        mined_urls = []

        async def _fake_probe_paths(paths=None, extra_urls=None):
            if extra_urls:
                mined_urls.extend(extra_urls)
            return []

        fw._prober.probe_paths = _fake_probe_paths
        html = '<div data-ws-url="wss://example.com/ws"></div>'
        await fw.run(html_content=html)
        assert any("example.com/ws" in u for u in mined_urls)

    @pytest.mark.asyncio
    async def test_run_deduplicates_endpoints(self):
        fw = self._make_fw()
        ep1 = WSEndpoint(url="wss://example.com/ws", status=WSStatus.OPEN)
        ep1.handshake = WSHandshake(url=ep1.url, status_code=101, upgrade_successful=True)
        ep2 = WSEndpoint(url="wss://example.com/ws", status=WSStatus.OPEN)
        ep2.handshake = WSHandshake(url=ep2.url, status_code=101, upgrade_successful=True)

        async def _fake_probe_paths(**kw):
            return [ep1, ep2]

        fw._prober.probe_paths = _fake_probe_paths
        report = await fw.run()
        urls = [e.url for e in report.endpoints]
        assert urls.count("wss://example.com/ws") == 1

    @pytest.mark.asyncio
    async def test_run_builds_attack_surface(self):
        fw = self._make_fw()
        ep = WSEndpoint(url="wss://example.com/ws", status=WSStatus.OPEN)
        ep.handshake = WSHandshake(url=ep.url, status_code=101, upgrade_successful=True)

        async def _fake_probe_paths(**kw):
            return [ep]

        fw._prober.probe_paths = _fake_probe_paths
        report = await fw.run()
        assert report.attack_surface is not None
        assert isinstance(report.attack_surface, WSAttackSurface)

    @pytest.mark.asyncio
    async def test_run_counts_open_endpoints(self):
        fw = self._make_fw()
        ep1 = WSEndpoint(url="wss://example.com/ws", status=WSStatus.OPEN)
        ep1.handshake = WSHandshake(url=ep1.url, status_code=101, upgrade_successful=True)
        ep2 = WSEndpoint(url="wss://example.com/ws2", status=WSStatus.UNREACHABLE)
        ep2.handshake = WSHandshake(url=ep2.url, status_code=404)

        async def _fake_probe_paths(**kw):
            return [ep1, ep2]

        fw._prober.probe_paths = _fake_probe_paths
        report = await fw.run()
        assert report.open_count == 1
        assert report.unreachable_count == 1

    @pytest.mark.asyncio
    async def test_analyse_endpoint(self):
        fw = self._make_fw()

        async def _fake_probe(url, origin=None):
            return WSHandshake(url=url, status_code=101, upgrade_successful=True)

        async def _fake_origin_probe(url):
            return OriginPolicy.STRICT

        fw._analyser.probe = _fake_probe
        fw._analyser.probe_origin_policy = _fake_origin_probe

        ep = await fw.analyse_endpoint("wss://example.com/ws")
        assert ep.status == WSStatus.OPEN
        assert ep.origin_policy == OriginPolicy.STRICT

    @pytest.mark.asyncio
    async def test_context_manager(self):
        fw = self._make_fw()
        async with fw as ctx:
            assert ctx is fw

    @pytest.mark.asyncio
    async def test_report_summary_string(self):
        fw = self._make_fw()

        async def _fake_probe_paths(**kw):
            return []

        fw._prober.probe_paths = _fake_probe_paths
        report = await fw.run()
        summary = report.summary()
        assert "WebSocket Framework Report" in summary
        assert "example.com" in summary


# ===========================================================================
# run_websocket_framework convenience function
# ===========================================================================

class TestRunWebSocketFramework:

    @pytest.mark.asyncio
    async def test_convenience_function_returns_report(self):
        http = _FakeHTTPClient()
        target = _FakeTarget()

        # Patch the inner prober
        with patch.object(WSPathProber, "probe_paths", new_callable=AsyncMock) as mock_probe:
            mock_probe.return_value = []
            report = await run_websocket_framework(http, target)
            assert isinstance(report, WSFrameworkReport)

    @pytest.mark.asyncio
    async def test_convenience_function_passes_js_content(self):
        http = _FakeHTTPClient()
        target = _FakeTarget()
        passed_extra = []

        async def _fake_probe(paths=None, extra_urls=None):
            if extra_urls:
                passed_extra.extend(extra_urls)
            return []

        with patch.object(WSPathProber, "probe_paths", side_effect=_fake_probe):
            js = 'const ws = new WebSocket("wss://example.com/via-js");'
            await run_websocket_framework(http, target, js_contents=[js])

        assert any("via-js" in u for u in passed_extra)


# ===========================================================================
# Constants / sanity checks
# ===========================================================================

class TestConstants:

    def test_ws_paths_non_empty(self):
        assert len(_WS_PATHS) >= 50

    def test_known_subprotocols_dict(self):
        assert "graphql-ws" in _KNOWN_SUBPROTOCOLS
        assert "stomp" in _KNOWN_SUBPROTOCOLS
        assert "mqtt" in _KNOWN_SUBPROTOCOLS
        assert "actioncable-v1-json" in _KNOWN_SUBPROTOCOLS

    def test_ws_status_values(self):
        assert WSStatus.OPEN == "open"
        assert WSStatus.REJECTED == "rejected"
        assert WSStatus.UNREACHABLE == "unreachable"

    def test_protocol_family_values(self):
        assert WSProtocolFamily.GRAPHQL == "graphql"
        assert WSProtocolFamily.SOCKET_IO == "socket_io"
        assert WSProtocolFamily.ACTION_CABLE == "action_cable"

    def test_auth_scheme_values(self):
        assert WSAuthSchemeEnum.QUERY_PARAM_TOKEN == "query_param_token"
        assert WSAuthSchemeEnum.FIRST_MESSAGE_AUTH_OBJ == "first_message_auth_obj"


# ===========================================================================
# WSFrameworkReport
# ===========================================================================

class TestWSFrameworkReport:

    def test_summary_with_open_endpoint(self):
        report = WSFrameworkReport(target_url="https://example.com", scan_duration_s=1.5)
        ep = WSEndpoint(
            url="wss://example.com/ws",
            status=WSStatus.OPEN,
            protocol_family=WSProtocolFamily.GRAPHQL,
            auth_scheme=WSAuthSchemeEnum.HANDSHAKE_HEADER,
        )
        report.endpoints = [ep]
        report.open_count = 1
        summary = report.summary()
        assert "[OPEN]" in summary
        assert "graphql" in summary

    def test_summary_empty(self):
        report = WSFrameworkReport(target_url="https://example.com")
        summary = report.summary()
        assert "WebSocket Framework Report" in summary
        assert "Endpoints open: 0" in summary


# ===========================================================================
# WSEndpoint & WSHandshake dataclass sanity
# ===========================================================================

class TestDataClasses:

    def test_ws_endpoint_defaults(self):
        ep = WSEndpoint(url="wss://example.com/ws")
        assert ep.status == WSStatus.UNKNOWN
        assert ep.protocol_family == WSProtocolFamily.UNKNOWN
        assert ep.channels == []
        assert ep.injectable_fields == []

    def test_ws_handshake_defaults(self):
        hs = WSHandshake(url="wss://example.com/ws")
        assert hs.upgrade_successful is False
        assert hs.extensions == []
        assert hs.set_cookies == []

    def test_ws_channel_defaults(self):
        ch = WSChannel(name="ChatChannel")
        assert ch.requires_auth is False
        assert ch.is_admin is False
        assert ch.event_types == []

    def test_ws_message_sample_defaults(self):
        msg = WSMessageSample()
        assert msg.direction == "server"
        assert msg.opcode == "text"
        assert msg.is_auth is False

    def test_ws_attack_surface_defaults(self):
        surface = WSAttackSurface()
        assert surface.open_endpoints == []
        assert surface.protocol_families == []
        assert surface.auth_schemes == []
