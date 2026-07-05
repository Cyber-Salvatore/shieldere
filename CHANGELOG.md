# WebShield — Changelog

## Phase 3 (Part 2) — Compliance Framework + Remediation Framework (2026-07-05)

### 🎯 Scope

Second slice of Phase 3: give every finding an **audit story** and a
**fix story**. Both are static, deterministic, post-scan lookups that plug
into the same analysis phase as Part 1 — no network, no new scan traffic.

### ✨ New — extends `webshield/analysis/`

- **`compliance.py` — Compliance Framework.** Maps each finding (keyed on
  `VulnType`, enriched with the finding's own CWE and OWASP category) to
  eight control frameworks: **OWASP Top 10 (2021)**, **OWASP API Security
  Top 10 (2023)**, **OWASP ASVS 4.0**, **CWE**, **PCI DSS 4.0**, **GDPR**,
  **SOC 2 (Trust Services Criteria)** and **HIPAA Security Rule §164.312**.
  Produces per-finding mappings *and* per-standard rollups ("which PCI
  requirements does this target currently fail, and how many findings hit
  each"). Normalises the en-dash/em-dash the scanners use inconsistently so
  rollups don't split, and dedupes.
- **`remediation.py` — Remediation Framework.** Turns each finding into a
  prioritised `RemediationGuidance`: ordered fix steps, best practices,
  **common mistakes** that reintroduce the bug, **verification/regression
  checks**, and a **code example selected for the fingerprinted stack**
  (python / php / java / node / ruby / dotnet, with a language-agnostic
  fallback). Language comes from the Phase 2
  `metadata.phase2_intelligence.tech_profile`; aliases (Django→python,
  Rails→ruby, Spring→java, …) resolve to the right example. Priority
  derives from severity (Immediate / Planned / Backlog). Uses the scanner's
  own `remediation` string as the summary when it wrote a specific one.

### 🔗 Integration

- **`core/engine.py`** — the Phase 9 analysis step now also runs compliance
  and remediation, writing `ScanResult.metadata["compliance"]` and
  `["remediation"]` (plain JSON dicts). Each in its own try/except — one
  failing never blocks the others. `_print_summary()` gains a compliance
  line; the `--no-correlation` flag / `run_correlation` config now gates the
  whole analysis layer (correlation + risk + compliance + remediation).
- **Reporters** — HTML gains a **🛡️ Compliance & Fixes** tab (standards-
  impacted cards, per-standard failed-controls tables, and de-duplicated
  remediation cards with priority badges + tailored code blocks); Markdown
  gains **Compliance Impact** and **Remediation Guidance** sections; JSON
  carries both metadata blocks automatically.

### ✅ Verified

- New `tests/test_compliance_remediation.py` — 15 tests (standard mapping,
  API-Top-10 coverage, CWE merge, en-dash normalisation, rollup counts,
  language selection + aliases + generic fallback, priority-from-severity,
  scanner-remediation-as-summary, JSON round-trip) — all pass. Combined
  analysis-layer suite: **31/31**.
- End-to-end smoke: a 7-finding result maps to all **8 standards**, tailors
  remediation examples to a detected `php` stack, and renders cleanly to
  HTML + JSON + Markdown with compliance and fix content present.
- `python run_all_tests.py` — 266/268; the two failures are pre-existing
  machine-load-sensitive timing tests (`test_event_bus_emit_1k_events_
  within_time_limit`, `test_iterations_divides_duration` — the latter
  confirmed flaky 2/5 in isolation), both in platform code this change does
  not touch.

---

## Phase 3 (Part 1) — Analysis Layer: Correlation Engine + Risk Framework (2026-07-05)

### 🎯 Scope

First slice of the Phase 3 roadmap: turn the flat finding list the 30
scanners produce into **attack chains** and a **contextual risk model**,
so a report reasons about *exploit paths and real impact* instead of a
severity headcount. Pure post-scan reasoning — zero extra network traffic,
deterministic, runs at the end of every scan.

### ✨ New — `webshield/analysis/` package

- **`correlation_engine.py` — Vulnerability Correlation Engine.**
  Declarative `ChainRule` table encoding well-known multi-step exploits:
  SSRF + secret exposure → cloud-metadata credential theft; file-upload +
  path-traversal → RCE; LFI + command sink → log-poisoning RCE; XSS + CSRF
  → account takeover; IDOR/BOLA + broken-auth → mass data exposure; SQLi +
  broken-auth → full-DB compromise; XXE + SSRF → internal access; open-
  redirect + OAuth → token theft; CORS + XSS → cross-origin exfiltration;
  JWT + BFLA → privilege escalation. Combination rules fire only when all
  member types are present **on the same host**. Single-finding
  *amplifier* rules surface latent next steps (lone SSRF → metadata, SQLi
  → OS exec, SSTI → RCE, upload → webshell) as **potential** chains, and
  are suppressed once a finding is already inside a confirmed chain.
  Also emits endpoint **correlation groups** and reuses the Intelligence
  Layer's `EvidenceGraph` for a finding↔endpoint↔host structural graph.
- **`risk_analysis.py` — Risk Analysis Framework.** Recomputes a realistic
  0–10 risk per finding from factors CVSS flattens: exploitability (AC/PR/
  UI), impact, data-sensitivity of the finding class, scanner confidence /
  false-positive risk, and — crucially — **chain membership** (a finding
  inside a confirmed chain inherits its escalation). Aggregate target risk
  models the *worst realistic path* (highest finding as floor + sharply
  diminishing volume bonus), never letting volume alone manufacture a
  Critical. Every score carries a plain-language rationale.

### 🔗 Integration

- **`core/engine.py`** — new **Phase 9: Correlation & Risk Analysis**, run
  in `run()` finalisation after the Phase 2 intelligence summary. Writes
  `ScanResult.metadata["correlation"]` and `["risk_analysis"]` (both plain
  JSON-serialisable dicts). Wrapped in try/except — failure degrades to the
  pre-existing severity-only view, never a crash. New `_print_summary()`
  lines show chain count and contextual risk.
- **CLI / config** — `--no-correlation` flag and `ScanConfig.run_correlation`
  (default `True`) / `ScanEngine(run_correlation=...)`.
- **Reporters** — JSON carries the two metadata blocks automatically; HTML
  gains a new **🔗 Attack Chains** tab (contextual-risk banner, per-chain
  cards with CONFIRMED/POTENTIAL badges, correlated-endpoints table);
  Markdown gains **Contextual Risk Analysis** + **Attack Chains** sections.

### 🐛 Fixed

- **`markdown_reporter.py`** — pre-existing crash: `vuln.cvss_score` (a
  bound method) was formatted with `:.1f` instead of being called, raising
  `TypeError` on any CVSS-carrying finding whenever `--markdown` was used.
  Now calls `cvss_score()` and skips the row when it is `None`.

### ✅ Verified

- New `tests/test_analysis.py` — 16 tests (chain firing, same-host scoping,
  amplifier suppression, groups, JSON round-trip, chain-driven risk
  escalation, confidence discount, aggregate behaviour) — all pass.
- End-to-end smoke: a 6-finding result produces 3 chains (2 confirmed),
  aggregate risk 10.0/Critical, and renders cleanly to HTML + JSON +
  Markdown with the chain content present.
- `python run_all_tests.py` — 267/268 platform tests pass; the single
  failure is a pre-existing machine-speed-sensitive event-bus timing test
  (`test_event_bus_emit_1k_events_within_time_limit`, 500 ms hard limit),
  in code this change does not touch.
- `main.py --help` / `--list-scanners` unaffected.

---

## Phase 2 — Intelligence Layer Wired Into Live Scan (2026-06-30)

### 🔴 Critical Gap Closed — Phase 2 recon/ package was dead code

Audit found that `recon/fingerprinter.py`, `recon/knowledge_base.py`,
`recon/discovery_engine.py` (10 sub-components: endpoint classification,
parameter intelligence, context-aware payloads, encoding, triple
confirmation, evidence collection, evidence graph, attack chains,
multi-account), `recon/intelligence_layer.py` (adaptive rate control,
session management, authentication/authorization frameworks), `recon/
intelligence_bridge.py`, `recon/api_discovery_engine.py`, `recon/
graphql_framework.py`, and `recon/websocket_framework.py` were fully
written and unit-tested in isolation (`tests/test_bridge.py`,
`tests/test_discovery.py`, `tests/test_intelligence_layer.py`,
`tests/test_websocket_framework.py`) but **never imported by `main.py`
or `core/engine.py`** — running a real scan executed zero lines of this
code.

### 🔗 Fixes

- **All 30 scanners upgraded** from `BaseScanner` to
  `IntelligenceAwareScanner` (`scanners/*.py`) — a backward-compatible
  drop-in superset, with a `try/except` fallback to plain `BaseScanner`
  if the bridge import ever fails, so nothing can hard-crash.
- **`core/engine.py`** — new **Phase 6.7: Intelligence & Discovery
  layer**, run after Phase 6.5 (Auth Engine) and before Phase 7 (per-URL
  scanning), so injected context is available for the rest of the scan:
  - Runs `PhaseCoordinator.prepare()` → `Phase2MasterOrchestrator` →
    Fingerprinting → Passive Intelligence → Knowledge Base → Discovery
    Orchestrator → Authentication/Authorization Frameworks → Adaptive
    Rate Controller → Session Management.
  - Calls `bridge.inject()` to set `ScannerIntelligenceContext` on all
    30 (now-upgraded) scanners before they run.
  - Separately runs `APIDiscoveryEngine` (always), `GraphQLFramework`
    (when a `graphql`-looking URL was crawled), and
    `run_websocket_framework` (when `ws://`/`wss://` URLs were found) —
    none of these three are covered by `Phase2MasterOrchestrator`.
  - `PhaseCoordinator.annotate_result()` attaches the intelligence
    summary to `ScanResult.metadata["phase2_intelligence"]`; API/GraphQL/
    WebSocket reports land in `metadata["api_discovery"]` /
    `["graphql_framework"]` / `["websocket_framework"]` via a new
    `_safe_serialize()` helper (dataclass/enum-safe, no `to_dict()`
    assumed).
  - New `--no-intelligence-layer` CLI flag / `ScanConfig.
    run_intelligence_layer` (default `True`) to disable the whole layer.
  - Every step is wrapped in `try/except` with a logged warning — Phase 2
    failure degrades gracefully to the pre-existing legacy scan, it is
    never a single point of failure.
- **`_print_summary()`** now prints a `Intelligence:` line with planned/
  high-priority URL counts when the layer ran.

### ⚠️ Known limitation (next phase)

Scanners receive `self.context` / `self.payloads_for()` /
`self.should_skip()` / `self.encoding_for()` / `self.confidence_ok()`
now, but the 30 existing scanner implementations don't *call* those
methods yet — the plumbing is live, the payload-selection logic inside
each scanner still needs to be updated to actually use the injected
context instead of its own hardcoded payload lists. That refactor is
scoped for the next session, scanner-by-scanner.

### ✅ Verified

- `python3 run_all_tests.py` — 268/268 platform tests still pass.
- New standalone smoke test (`smoke_test.py`, fake client/target, no
  network) confirms: all 30 scanners are `IntelligenceAwareScanner`
  instances, `PhaseCoordinator` runs end-to-end without raising, and
  context is live on every scanner post-injection.
- `python3 main.py --list-scanners` and `--help` still work unmodified.

---

## Phase 1 — Integration Gap Closed (2026-06-30)

### 🔴 Critical Bug Fix — الأداة كانت متعطلة بالكامل

تدقيق المرحلة الأولى كشف إن `get_all_scanners()` — الدالة اللي `main.py`
ونظام الـ Tests بيعتمدوا عليها بالكامل لتحميل الـ Scanners — **مكانتش
موجودة في `webshield/scanners/__init__.py` أصلاً**. يعني أي تشغيل حقيقي
للأداة (`python main.py <target>` أو حتى `--list-scanners`) كان بيفشل
فوراً بـ `ImportError`. الدالة اتضافت دلوقتي وبترجع instances لكل الـ 30
Scanner الحقيقيين، مع دعم `disabled=[...]` بالاسم.

أثناء إضافتها اكتشفنا كمان **4 أخطاء في خريطة الأسماء** (`_MAP`) جوه نفس
الملف — أسماء classes متسجلة غلط مكانتش بتطابق الكلاس الحقيقي جوه الملف:

| اسم متسجل غلط | الكلاس الحقيقي |
|---|---|
| `AuthzMatrixScanner` | `AuthorizationMatrixScanner` |
| `HeadersScanner` | `SecurityHeadersScanner` |
| `OAuthScanner` | `OAuthSAMLScanner` |
| `OriginDiscovery` (class) | `OriginDiscoveryScanner` |

كل الـ 30 Scanner اتأكد إنهم بيتحملوا صح دلوقتي (راجع
`tests/test_webshield.py::test_get_all_scanners_*`).

### 🔗 Platform Integration — قفل فجوة عدم التكامل

المرحلة الأولى (Platform Layer، 13 جزء) كانت متكتوبة ومُختبرة بالكامل
(268 test) لكنها كانت عايشة في عزلة تامة عن الكود الحقيقي اللي بيشغل
الفحص. اتقفلت الفجوة دي:

- **`DependencyManager` (مكون كان ناقص بالكامل)** — أُضيف
  `webshield/platform/dependency_manager.py`: تسجيل اعتماديات بين
  المكونات الداخلية، حساب ترتيب التشغيل الصحيح (Topological Sort)،
  اكتشاف الاعتماديات الدائرية (`CircularDependencyError`) والناقصة
  (`MissingDependencyError`). اتربط في `CoreManager` فعلياً:
  `register_plugin()` بيسجل اعتماديات كل Plugin، و`_start_plugins()`
  بيستخدم `resolution_order()` بدل ترتيب الـ Priority البسيط.
- **`LegacyScannerAdapter.wrap()` — أول استخدام فعلي له** — أُضيف
  `webshield/platform/integration.py` اللي بينادي عليه فعلياً على كل الـ
  30 Scanner الحقيقيين ويسجلهم في `PluginRegistry`. قبل كده الكلاس كان
  معرّف ومُختبر بس مش مستخدم في أي مكان حقيقي بالمشروع.
- **`main.py` بقى بيشغّل الـ Platform فعلياً** — كل Scan دلوقتي بيتلف
  بـ `bootstrap_platform()` / `teardown_platform()`: `CoreManager`
  بيكتشف الـ Capabilities، يتحقق من الاعتماديات عبر `DependencyManager`،
  يسجل ويشغّل كل الـ 30 Scanner كـ Plugins بترتيب صحيح، وينشر
  `scan.started` / `scan.completed` عبر الـ EventBus. لو حصل أي خطأ في
  الـ Platform bootstrap، الفحص بيكمل عادي بالـ Legacy Engine (الـ
  Platform إضافة، مش Single Point of Failure).
- **Profiles `AUTHENTICATED` و`CLOUD` بقوا فعليين** — كانوا متعرّفين
  كـ constants في `config_framework.py` من غير إعدادات. دلوقتي كل
  واحد ليه `_PROFILES` dict كامل (concurrency, scanners list, إلخ)،
  وأُضيف Field جديدة لـ `WebShieldConfig` (`auth_required`,
  `cloud_mode`, `cloud_metadata_targets`, ...) تدعمهم.
- **نفس البروفايلين أُضيفوا لنظام الـ CLI القديم (`config.py`)** —
  `--profile authenticated` و`--profile cloud` بقوا شغالين فعلياً من
  الـ Command Line، مش بس موجودين في الـ Platform المعزول.

### ⚠️ معروف ولسه مفتوح (للمرحلة الجاية)

نظامين الـ Config (القديم `config.py` والجديد `ConfigFramework`) لسه
منفصلين — اتعمل Mapping بينهم (`_LEGACY_TO_PLATFORM_PROFILE` في
`main.py`) بدل دمج كامل، عشان منلمسش الـ 956 سطر بتوع `ScanEngine`
المُختبرة كويس. توحيد الاثنين بالكامل، ونقل تنفيذ الفحص نفسه لـ
`WorkflowEngine`/`ScanPipeline` بدل الـ Legacy Engine، موضوع مرحلة تانية.

---

## WebSocket Framework — Part 10 (2026-06-29)

### 🔌 New: WebSocket Framework — Full Reconnaissance & Mapping Layer

Dedicated recon framework for WebSocket connections that maps the complete WS
attack surface before any exploitation begins. Feeds structured context to the
WebSocket scanner, Endpoint Classification Engine, and Context-Aware Payload Framework.

#### `webshield/recon/websocket_framework.py` (NEW — 1 798 lines)

| Component | Description |
|---|---|
| `WebSocketFramework` | Top-level coordinator: path probing → JS/HTML mining → origin policy probing → enrichment → attack surface packaging |
| `WSHandshakeAnalyser` | Simulates HTTP Upgrade handshakes, captures subprotocol, extensions, cookies, auth signals, and origin validation behaviour |
| `WSProtocolDetector` | Infers application-layer protocol family (GraphQL, socket.io, SockJS, STOMP, MQTT, WAMP, ActionCable, Phoenix, SignalR, JSON-RPC …) from subprotocol header, URL path, and message content |
| `WSMessageProbe` | Generates protocol-specific init message templates; classifies raw messages by event type, channel, auth status; extracts injectable fields via recursive JSON walking |
| `WSSourceMiner` | Extracts WS URLs, channel names, event types, and auth patterns from JS source and HTML `data-*` attributes (supports Native WS, socket.io, SockJS, Phoenix, ActionCable, Centrifuge, WAMP) |
| `WSAuthDetector` | Infers auth scheme (query-param token/session, handshake header/cookie, first-message token/auth-object, subscribe-with-token) from URL, handshake, messages, and JS source |
| `WSPathProber` | Probes 60+ candidate WS paths concurrently and classifies each as OPEN / REJECTED / UNREACHABLE |
| `WSEndpointEnricher` | Post-probe enrichment: protocol detection, auth classification, channel/event merging, admin command detection, injectable field extraction, framework hint labelling |
| `build_attack_surface` | Builds `WSAttackSurface` from all open endpoints: permissive-origin URLs, unauthenticated URLs, injectable endpoints, privileged/admin channels, binary endpoints, token param names |
| `run_websocket_framework` | Convenience async entry point used by `Phase2MasterOrchestrator` and downstream scanners |

#### Data Models

| Model | Description |
|---|---|
| `WSEndpoint` | Full recon profile for one WebSocket URL (handshake, protocol, auth, channels, events, injection points, heartbeat, compression …) |
| `WSHandshake` | HTTP Upgrade handshake record: status, subprotocol, extensions, cookies, origin policy, timing |
| `WSMessageSample` | One observed or synthetic message: direction, opcode, raw, parsed, event type, channel, auth flag |
| `WSChannel` | Logical channel / topic / room: name, auth requirement, admin flag, param names, event types, source |
| `WSAttackSurface` | Distilled attack surface for scanners: open URLs split by risk category, injectable endpoints, channel topology, event types, protocol families, auth schemes |
| `WSFrameworkReport` | Full run output: all endpoints, stats, JS/HTML mining counts, `WSAttackSurface` |

#### Enums

`WSStatus` · `WSProtocolFamily` · `WSAuthScheme` · `WSDataFormat` · `WSDiscoverySource` · `OriginPolicy`

#### JavaScript & HTML Patterns

- **11 JS regex patterns** covering: `new WebSocket()`, `io()`, `SockJS()`, `wsUrl:`, `WS_URL =`, Phoenix `new Socket()`, ActionCable `createConsumer()`, Centrifuge, WAMP `url:`, generic `wss://` literals, relative WS paths
- **2 HTML regex patterns** for `data-ws-*`, `data-socket-*`, `ws-url=`, `socket-url=` attributes
- **60+ default probe paths** ordered by real-world prevalence (`/ws`, `/socket.io/`, `/cable`, `/signalr`, `/graphql`, `/hub` …)
- **21 known subprotocol labels** (graphql-ws, stomp, mqtt, wamp, actioncable, phoenix, json-rpc, xmpp, ocpp, slack-rtm …)

#### `tests/test_websocket_framework.py` (NEW — 1 115 lines)

- **115+ unit and async tests** covering all 10 components
- Zero real network calls — `_FakeHTTPClient` and `_FakeTarget` stubs throughout
- `pytest-asyncio` for all async tests

### Phase 2 Intelligence Layer — Parts 1–10 Complete

| Part | File | Component |
|---|---|---|
| 1 | `fingerprinter.py` | FingerprintEngine |
| 2 | `intelligence_engine.py` | PassiveIntelligenceEngine |
| 3 | `knowledge_base.py` | KnowledgeBase |
| 4 | `discovery_engine.py` | DiscoveryOrchestrator (10 sub-components) |
| 5 | `intelligence_layer.py` | Phase2MasterOrchestrator |
| 6 | `intelligence_bridge.py` | PhaseCoordinator / Scanner Integration |
| 7 | `js_analysis_engine.py` | JSAnalysisEngine |
| 8 | `api_discovery_engine.py` | APIDiscoveryEngine |
| 9 | `graphql_framework.py` | GraphQLFramework |
| **10** | **`websocket_framework.py`** | **WebSocketFramework** ← NEW |



### 🔗 New: Intelligence Bridge — Scanner Integration

Connects the Phase 2 Intelligence Layer to the scan pipeline. Every scanner
now receives a `ScannerIntelligenceContext` before scanning starts, enabling
tech-aware payloads, WAF-bypass encoding, and smart endpoint routing.

#### `webshield/recon/intelligence_bridge.py` (NEW — ~650 lines)

| Component | Description |
|---|---|
| `TechProfile` | Condensed view of detected tech stack (server, framework, DB, CMS, WAF, cloud). Built from Phase 2 `AppFingerprint` via duck-typing |
| `ScannerIntelligenceContext` | Shared object injected into all scanners: high-risk URLs, owner-only IDOR candidates, admin/upload/API/GraphQL URL sets, KB paths, attack chains |
| `IntelligenceAwareScanner` | Enhanced `BaseScanner` base class. Adds `payloads_for()`, `encoding_for()`, `encoded_variants()`, `should_skip()`, `should_prioritise()`, `diff_responses()`, `triple_confirm()` |
| `SmartPayloadSelector` | Merges KB payloads + `ContextAwarePayloadFramework` + WAF-encoded variants + scanner fallback list, de-duplicated and capped by `limit` |
| `AdaptiveScannerRouter` | Maps each `EndpointType` → the scanner class names that should run on it. Skips static resources, prioritises high-risk endpoints |
| `ScanPlanBuilder` | Builds a prioritised, de-duplicated `ScanPlan` from a `Phase2Report`. Injects KB default paths as extra discovery targets |
| `IntelligenceBridge` | Runs Phase 2 then injects context into all `IntelligenceAwareScanner` instances. Gracefully falls back to a minimal plan on failure |
| `PhaseCoordinator` | Single entry-point: `prepare()` → `ScanPlan`, `inject()`, `annotate_result()`, `prioritised_urls()`, `scanner_names_for()` |

#### `tests/test_bridge.py` (NEW — ~420 lines)
- 65+ unit + async tests; 18/18 smoke-test checks passing ✅

### Phase 2 Complete — Full Intelligence Layer (Parts 1–6)

| Part | File | Role |
|---|---|---|
| 1 | `fingerprinter.py` | Technology identification |
| 2 | `intelligence_engine.py` | Passive signal collection |
| 3 | `knowledge_base.py` | Tech-specific knowledge store |
| 4 | `discovery_engine.py` | Attack surface mapping |
| 5 | `intelligence_layer.py` | Rate/Session/Auth/AuthZ + Master Orchestrator |
| 6 | `intelligence_bridge.py` | Scanner integration & routing ← **NEW** |



### 🧠 New: Full Intelligence Layer — Rate/Session/Auth/AuthZ + Master Orchestrator

Closes the Phase 2 Intelligence & Discovery layer. All 5 parts are now wired
together through a single `Phase2MasterOrchestrator` entry point.

#### `webshield/recon/intelligence_layer.py` (NEW — ~850 lines)

| Component | Description |
|---|---|
| `AdaptiveRateController` | Self-tuning throttle: tracks latency + error/429 rate in a sliding window and auto-adjusts delay. States: HEALTHY → DEGRADED → STRESSED → RATE_LIMITED → BLOCKED |
| `SessionManagementFramework` | Full session lifecycle: create, inject, refresh. Auto-extracts CSRF tokens from HTML/meta tags, parses Set-Cookie headers, calls re-login hooks on token expiry |
| `AuthenticationFramework` | URL-pattern + form-field + header-sniff discovery of auth flows. Supports FORM_LOGIN, OAUTH2, TOKEN_BASED, MAGIC_LINK, MFA_TOTP, SAML, SSO without performing actual logins |
| `AuthorizationFramework` | Builds an `AuthZMatrix` assigning a `PermissionLevel` to each endpoint. Identifies escalation targets (endpoints reachable above current role) and owner-only IDOR candidates |
| `Phase2MasterOrchestrator` | Runs all 5 Phase 2 components in order, sharing data between them. Returns a `Phase2Report` with fingerprint, intelligence, KB matches, discovery map, auth flow, authZ matrix, rate stats, and session events |

#### `tests/test_intelligence_layer.py` (NEW — ~380 lines)
- 60+ unit + async tests covering all 5 components
- Zero real network calls; fully self-contained stubs

### Phase 2 Summary — Intelligence Layer (Parts 1–5 complete)

| Part | File | Component |
|---|---|---|
| 1 | `fingerprinter.py` | FingerprintEngine |
| 2 | `intelligence_engine.py` | PassiveIntelligenceEngine |
| 3 | `knowledge_base.py` | KnowledgeBase |
| 4 | `discovery_engine.py` | DiscoveryOrchestrator |
| 5 | `intelligence_layer.py` | Phase2MasterOrchestrator ← **NEW** |


### 🧠 New: Discovery Infrastructure Layer

Complete attack-surface mapping engine that ties together all recon components
and exposes a unified API for the scan pipeline.

#### `webshield/recon/discovery_engine.py` (NEW — 1 900 lines)

| Component | Description |
|---|---|
| `EndpointClassificationEngine` | Classifies every URL into 18 semantic types (admin, auth, graphql, upload …) and assigns a 0–1 risk score |
| `ParameterIntelligenceEngine` | Infers data type (UUID, JWT, Base64, XML, URL …) and risk for every parameter; extracts from URL query strings and JSON/form bodies |
| `ContextAwarePayloadFramework` | Generates targeted payloads per rendering context (HTML attr, SQL numeric, shell arg …) with DB-specific tuning (MySQL / MSSQL / PostgreSQL) |
| `EncodingFramework` | Produces 10 encoding variants per payload (URL, double-URL, Unicode, HTML entity, Base64, overlong UTF-8 …) and auto-selects the best WAF-bypass encoding |
| `DifferentialAnalysisEngine` | Compares test responses to baseline: size delta, status change, header diffs, content similarity score, timing anomaly |
| `TripleConfirmationFramework` | 3-round false-positive reduction: exact replay → modified encoding → negative control; a finding is only confirmed if rounds 1 & 2 fire AND round 3 is clean |
| `EvidenceCollectionFramework` | Structured key-value store for all evidence (requests, responses, screenshots, stack traces, timing data) per finding |
| `EvidenceGraph` | Directed property graph linking technologies → endpoints → parameters → findings → assets; enables automatic relationship inference |
| `AttackChainEngine` | Matches confirmed findings against 5 known chaining patterns (SSRF+IDOR, XSS+CSRF, SQLi+AuthBypass, PathTraversal+SSRF, IDOR+BAC) and constructs full exploit scenarios |
| `MultiAccountFramework` | Manages multiple authenticated sessions; runs cross-account tests for IDOR/BOLA by comparing owner vs requester responses |
| `DiscoveryOrchestrator` | Top-level coordinator that wires all 10 components together and returns a `DiscoveryReport` |

#### `tests/test_discovery.py` (NEW — 450+ lines)
- 70+ unit tests covering all 11 components
- Fully async (`pytest-asyncio`) with zero real network calls
- `_FakeClient` and `_FakeTarget` stubs keep tests self-contained

## What's New — Human-Grade Scanning Improvements

### 🔴 Critical Bug Fixes
- **All-params scan (SQLi / CMDi / SSTI)**: Removed early `break` after first
  finding so ALL URL parameters and form fields are tested. Previously only
  the first vulnerable parameter per URL was ever reported.
- **UNION-based SQLi indentation bug**: The fill-type loop was not executing
  the HTTP request inside the inner loop — now all 5 fill/comment combos are
  correctly tested per column.
- **`__version__`**: Package version was `1.0.0`; bumped to `3.2.0` to match CLI.
- **Duplicate copyright line**: Removed duplicate banner line in `main.py`.
- **Line endings**: All 47 files normalized from CRLF → LF.

### 🟠 New Scanner Capabilities

#### SQL Injection (`sqli.py`)
- **Cookie injection**: Tests all session/preference cookies for error-based SQLi.
  A human tester always checks cookies — many apps pass them into DB queries unparameterised.
- **REST path parameter injection**: Detects SQLi in `/api/users/123`-style paths
  (numeric and UUID segments), a very common attack surface missed by query-param-only tools.
- **REST verb injection (PUT/PATCH)**: Tests REST API endpoints for SQLi via JSON bodies
  sent with PUT and PATCH methods.
- **WAF bypass fallback**: If standard error-based payloads get 403/406/429, automatically
  retries with 12 WAF-evasion variants (comment injection, encoding, null bytes, etc.).
- **Improved UNION-based**: Now tests NULL/string/'x'/integer fills AND multiple comment
  styles (`--`, `#`, `-- -`) per column count — dramatically improves coverage on
  MySQL strict mode and PostgreSQL.
- **Improved boolean-based**: Detection now uses word-set structural diff (not just
  length diff) — catches pages where content changes but byte length stays similar.
- **Expanded error patterns**: SQLi error signature list grew from 14 → 50+ patterns
  covering MySQL, MSSQL, PostgreSQL, Oracle, SQLite, DB2, Hibernate, PDO, JDBC.

#### XSS (`xss.py`)
- **HTTP Header XSS injection**: Tests `Referer`, `User-Agent`, `X-Forwarded-For`,
  `X-Forwarded-Host`, `X-Original-URL` for unencoded reflection (confirmed + potential).
- **XSS filter bypass payloads**: Extended payload list with WAF-evasion variants:
  case mixing, HTML entities, exotic event handlers, SVG vectors, double-encoding,
  polyglots, template injection patterns.

#### Command Injection (`cmdi.py`)
- **All-params scan**: All parameters tested (previously stopped at first finding).
- **Cookie injection**: Tests cookie values for OS command injection.

#### SSTI (`ssti.py`)
- **All-params scan**: Removed early break — all params tested even after Critical RCE.
- **Extended engine probes**: Added Nunjucks, Pug/Jade, Thymeleaf (inline & selection),
  Groovy/Grails, Latte/PHP, Go templates — 16 → 22 engine-specific probe variants.

### 🟡 HTTP Client Improvements (`http_client.py`)
- Added `PUT`, `PATCH`, `DELETE`, `OPTIONS` convenience methods for full REST coverage.
- `POST` with raw bytes now auto-sets `Content-Type: application/x-www-form-urlencoded`.

### 🔵 Reporting Improvements
- **HTML report**: Each finding now includes a one-click **curl reproduction command**
  showing exactly how to replay the attack — no manual reconstruction needed.
- **JSON report**: Each vulnerability object now includes `curl_command` field.

### ℹ️ Config & Profile Improvements (`config.py`)
- **`aggressive` profile**: Deeper crawl (max_pages 600→1000, depth 6→8), no jitter,
  15 concurrent scanners, UA rotation.
- **New `stealth` profile**: Ultra-slow (2s delay + 1s jitter), single thread, UA rotation.
  Designed to evade rate-limiting and WAF anomaly detection.

### 🔧 Utility Improvements
- **`helpers.py`**: Added `inject_payload_into_json()` (recursive JSON body injection),
  `build_graphql_injection()`, and `detect_waf_block()` helpers.
- **`payloads.py`**: Added `SQLI_WAF_BYPASS` list (22 bypass variants).
- **`base_scanner.py`**: Added `_extract_path_params()` and `_inject_path_segment()`
  for REST path parameter injection support.

---
*WebShield 3.2.0 — © 2026 علاء محمود البدوي (Alaa Mahmoud El-Badawi)*

## Phase 1 — Parts 4-6 (2026-06-26)

### Part 4: Event-Driven Architecture (`event_bus.py`)
- `EventBus` — نظام توزيع Events بين أجزاء المشروع بدون ارتباط مباشر
- `Event` — وحدة التواصل الأساسية مع metadata كاملة
- `EventPriority` — ترتيب الـ Handlers (CRITICAL / HIGH / NORMAL / LOW / IDLE)
- `HandlerRegistration` — تسجيل Handlers مع Stats وFilters
- `TechRouter` — يستمع لاكتشاف التقنيات وينشط الـ Modules المناسبة تلقائياً
- `WEBSHIELD_DEFAULT_ROUTES` — Routes جاهزة لـ Laravel / GraphQL / WordPress وغيرها
- Middleware support لتعديل أو حجب الـ Events
- Dead Letter Queue للـ Events اللي مفيش Handler ليها
- Loop detection لمنع الـ Infinite Loops

### Part 5: Workflow Orchestration Layer (`workflow_engine.py`)
- `ScanPhase` — مراحل الفحص المرتبة (Discovery → Reporting)
- `WorkflowStep` — خطوة واحدة مع Dependencies وTimeout وRetry
- `WorkflowDefinition` — تعريف Workflow كامل للهدف
- `WorkflowBuilder` — يبني Workflow مخصوص حسب Profile والتقنيات المكتشفة
- `WorkflowEngine` — محرك التنفيذ مع Parallel Steps وDynamic Step Addition
- Dynamic Workflows تتكيف أثناء التشغيل (اكتشف GraphQL → فعّل GraphQL Scanner)
- Pause / Resume أثناء التشغيل

### Part 6: Capability System & Scheduler Engine (`capability_scheduler.py`)
- `Capability` — قائمة شاملة بكل الـ Capabilities (Browser / OOB / HTTP2 / etc.)
- `CapabilityChecker` — يفحص البيئة تلقائياً ويحدد ما هو متاح
- `SchedulerEngine` — Scheduler ذكي بـ Priority Queue
- Adaptive Concurrency — يضبط Workers تلقائياً حسب سرعة السيرفر
- Rate Limiting لحماية الهدف
- Task Cancellation عن طريق ID أو Tag
- Real-time Stats لكل الـ Tasks

## Phase 1 — Parts 7-8 (2026-06-26)

### 🔴 Bug Fix (يؤثر على كل أجزاء الـ Platform من Part 1 لـ Part 6)
- **`PlatformLogger.get()` كان غير موجود أصلاً**: كل الموديولات في
  `webshield/platform/` (core_manager، event_bus، workflow_engine،
  capability_scheduler، plugin_architecture) كانت بتنادي
  `PlatformLogger.get("Name")` لكن الكلاس ميعرفش `classmethod` بالاسم
  ده — أي استخدام فعلي لأي جزء من الـ Platform كان هيفشل فوراً بـ
  `AttributeError`. تم إضافة `get()` كـ Singleton-per-name factory
  (`logging_system.py`) بدون أي تغيير في باقي الـ API.

### Part 7: Scan Pipeline (`scan_pipeline.py`)
- `PipelineContext` — وعاء بيانات مشترك بين كل مراحل الفحص، كل Phase
  تضيف بيانات (`put` / `put_many`) وأي Phase تالية تقرأها (`get`)
  بدون أي ارتباط مباشر بين الـ Modules.
- `StageContract` + `DEFAULT_STAGE_CONTRACTS` — تعريف صريح لكل Phase:
  إيه اللي محتاجاه (`requires`) من المراحل اللي قبلها وإيه اللي
  المفروض تنتجه (`produces`) للمراحل اللي بعدها.
- `ScanPipeline` — يلف حول `WorkflowEngine` (Part 5) بمنطق التحقق من
  الـ Contracts قبل تشغيل أي Step، وبيجمع كل الـ Outputs في
  `PipelineContext` تلقائياً عن طريق الاستماع لـ `workflow.step.completed`.
  وضع `strict=True` بيفشل أي Step ناقصها بيانات مطلوبة (`PipelineContractError`)
  بدل ما الأداة تكمل على بيانات غير كاملة.
- `StageResult` / `PipelineRunResult` — ملخص كامل لكل Phase (مدة
  التنفيذ، عدد الـ Steps، البيانات اللي خرجت منها) لاستخدامه في
  الـ Reporting النهائي.
- `PipelineContext.snapshot()` / `from_snapshot()` — تجهيز مباشر
  للتكامل مع الـ State Management (Part 8).

### Part 8: State Management & Replay Framework (`state_replay.py`)
- **State Management**:
  - `ScanState` — لقطة كاملة لحالة فحص واحد (Steps المكتملة/الفاشلة،
    الـ Phase الحالية، عدد النتائج، لقطة الـ PipelineContext).
  - `StateManager` — حفظ Atomic (write-then-replace) لكل State على
    القرص، تحميل واسترجاع، `list_resumable()` لعرض كل الفحوصات
    الناقصة، `start_autosave()` / `stop_autosave()` لحفظ دوري في
    الخلفية، وتكامل اختياري مع `EventBus` يحدّث الـ State تلقائياً
    مع كل Step/Phase/Finding.
  - `apply_to_workflow()` — يطبق State محفوظة على `WorkflowDefinition`
    جديد فيخلي `WorkflowEngine` يتخطى الـ Steps المكتملة بالفعل
    (Resume حقيقي بدون إعادة فحص من الصفر).
- **Replay Framework**:
  - `RequestRecord` / `ResponseRecord` / `ReplayEntry` — تسجيل كامل
    لأي Request/Response (Method, Headers, Cookies, Body) بشكل
    مستقل تماماً عن أي مكتبة HTTP معينة.
  - `ReplayFramework.record()` — تسجيل فوري + تخزين Append-only
    (JSONL) على القرص.
  - `generate_curl()` — توليد curl command كامل لإعادة تنفيذ أي
    Request بالظبط.
  - `export_poc()` / `export_bundle()` — تصدير PoC أو حزمة كاملة من
    الأدلة كملف JSON جاهز للمراجعة أو الإرفاق في التقرير.
  - `replay()` — إعادة تنفيذ Request فعلياً عن طريق Sender يحدده
    المستخدم (Decoupling كامل عن `core.http_client`).

### ⚙️ Config additions (`config_framework.py`)
- `WebShieldConfig.state_dir`, `autosave_interval` لإعدادات State Management.
- `WebShieldConfig.replay_dir`, `replay_max_body_chars` لإعدادات Replay Framework.

### 🧪 Tests
- `tests/test_platform.py` — تغطية كاملة لـ `PipelineContext`،
  `StageContract`، `ScanPipeline` (نجاح/فشل الـ Contracts)، `StateManager`
  (حفظ/تحميل/Resume)، و `ReplayFramework` (تسجيل/curl/PoC/استرجاع من القرص).

## Phase 1 — Parts 9-10 (2026-06-26)

### Part 9: Data Management Layer & Storage Architecture (`data_management.py`)
- **Data Management Layer** — طبقة Generic تماماً لإدارة كل البيانات اللي
  بتطلع أثناء الفحص (Assets, Endpoints, Parameters, Findings, Evidence,
  Attack Chains, Fingerprints, Baselines, History...). الطبقة دي ميعرفش
  حاجة عن الثغرات نفسها — نفس مبدأ الـ Core.
  - `DataManagementLayer.add()` / `update()` / `get()` / `delete()` / `query()`
  - `create_index()` / `find_by_index()` — استعلامات سريعة بدل Full Scan
  - Versioning تلقائي: كل `update()` على Collection versioned بيحفظ نسخة
    قديمة في `get_history()`
  - `ingest_snapshot()` — استيراد `PipelineContext.snapshot()` (Part 7)
    بدون أي Import مباشر لـ `scan_pipeline` (Decoupling كامل)
- **Storage Architecture** — تقسيم واضح بدل التخزين العشوائي:
  - `StorageKind`: `TEMP` / `PERSISTENT` / `CACHE` / `LOGS` / `REPORTS` / `EVIDENCE`
  - `StorageManager.write_json()` — Compression تلقائي (`gzip`) للبيانات
    الأكبر من حد معين، وكتابة Atomic (write-then-replace)
  - `read_json()` يكتشف تلقائياً لو الملف مضغوط أو لأ
  - `cleanup_temp()` لمسح البيانات المؤقتة بعد انتهاء الفحص
  - `disk_usage()` / `disk_usage_human()` لمراقبة استهلاك المساحة
  - أسماء الملفات بتتعمل لها Sanitization تلقائي (مينفعش حد يطلع برا
    مجلده عن طريق اسم فيه `../`)

### Part 10: Security Layer (`security_layer.py`)
- `DataSensitivity` — تصنيف حساسية البيانات (`PUBLIC` → `INTERNAL` →
  `SENSITIVE` → `SECRET`)
- `PermissionManager` — Capability-based Access Control داخلي: مين
  (أي Plugin/Module) يقدر يوصل لمستوى حساسية معين. أي Actor غير معروف
  بيبقى `PUBLIC` بس افتراضياً، ولازم Permission صريحة (`grant()`)
  للوصول لبيانات أعلى. `require()` بيرفع `SecurityError` واضح لو
  الصلاحية غير كافية.
- `SecurityAuditLog` — سجل كل محاولة وصول (مسموحة أو مرفوضة) — بيسجل
  اسم المورد فقط، أبداً قيمته، حتى الـ Audit Log نفسه ميصبحش مصدر تسريب.
- `SecretRegistry` — يكمّل `SecretMasker` (Part 2) اللي بيشتغل بـ Regex
  بس: هنا بنسجل القيم الحساسة الفعلية بمجرد ما تتولد، فبعد كده أي ظهور
  للقيمة دي في أي نص — حتى لو Reflected في Response أو في مكان مش
  متوقع — يتم إخفاؤه تلقائياً.
- `SecretsVault` — تخزين مشفّر للـ Credentials/Tokens/Sessions:
  - تشفير حقيقي بـ `Fernet` لو مكتبة `cryptography` متاحة (اختيارية،
    نفس نمط PyYAML في Configuration Framework)
  - Fallback Mode واضح (Base64 Obfuscation بس) مع تحذير صريح لو
    المكتبة غير مثبتة — بدل ما يدّعي حماية مش موجودة فعلاً
  - `get()` بيتطلب Permission كافية لو فيه `PermissionManager` متصل
  - `export_to_file()` / `load_from_file()` لمشاركة الـ Vault بين
    عمليات تشغيل مختلفة (لازم نفس `key_path`)
- `SecurityLayer` — Facade يجمع الأربعة فوق في نقطة دخول واحدة، بالإضافة لـ:
  - `protect_config()` — يفحص أي Config Object (مثلاً `WebShieldConfig`)
    ويسجل قيم الحقول الحساسة المعروفة تلقائياً (Duck-typed، بدون أي
    import مباشر لـ `config_framework`)
  - `redact()` — نقطة الدخول الموحدة لإخفاء أي بيانات حساسة في أي نص
    (Logs أو مقتطفات Reports)

### ⚙️ Config additions (`config_framework.py`)
- `WebShieldConfig.data_dir`, `storage_compress_threshold_kb` لإعدادات
  Storage Architecture (Part 9).
- `WebShieldConfig.security_key_path` لمفتاح تشفير `SecretsVault` (Part 10).

### 🐛 Bug Fixes
- `DataManagementLayer.create_index()`: كان بيسجل `extractor` افتراضي بيرجع
  `None` دايماً لو المستخدم مرّرش extractor مخصص، وده كان بيبوّظ كل
  الـ Indexing الافتراضي على الـ Dicts. اتصلحت بحيث الـ Fallback
  (`dict.get` / `getattr`) يفضل شغال إلا لو فيه extractor مخصص فعلاً.
- `SecretsVault._decrypt()`: فشل فك التشفير بسبب اختلاف المفاتيح كان
  بيظهر كـ `cryptography.fernet.InvalidToken` غامض. دلوقتي بيتحول لـ
  `SecurityError` واضح بيوضح السبب (احتمال استخدام `key_path` مختلف).

### 🧪 Tests
- `tests/test_platform_parts9_10.py` — تغطية كاملة لـ
  `DataManagementLayer` (CRUD/Indexing/Versioning/Persistence)،
  `StorageManager` (Compression/Atomic Writes/Cleanup/Path Sanitization)،
  `PermissionManager`، `SecretRegistry`، `SecretsVault`، و `SecurityLayer`.
