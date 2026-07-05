"""
WebShield global configuration.
"""
# ╔══════════════════════════════════════════════════════════════════════════╗
# ║  WebShield — Advanced Web Application Security Scanner                  ║
# ║  Copyright (c) 2026 علاء محمود البدوي (Alaa Mahmoud El-Badawi)         ║
# ║  All rights reserved. For authorized security research only.            ║
# ╚══════════════════════════════════════════════════════════════════════════╝

from __future__ import annotations

import copy
import os
from dataclasses import dataclass, field
from typing import Dict, List, Optional


@dataclass
class ScanConfig:
    """Top-level configuration for a WebShield scan."""

    # Target
    target: str = ""

    # HTTP client
    timeout: float        = float(os.getenv("WEBSHIELD_TIMEOUT",    "15"))
    connect_timeout: float = float(os.getenv("WEBSHIELD_CONNECT_TIMEOUT", "10"))
    max_retries: int      = int(os.getenv("WEBSHIELD_MAX_RETRIES",  "2"))
    delay: float          = float(os.getenv("WEBSHIELD_DELAY",      "0.1"))
    jitter: float         = float(os.getenv("WEBSHIELD_JITTER",     "0.05"))
    proxy: Optional[str]  = os.getenv("WEBSHIELD_PROXY")
    # Fix 1.7: default True — scanners should verify TLS by default.
    # Use --no-ssl-verify CLI flag or WEBSHIELD_VERIFY_SSL=false for labs/self-signed certs.
    verify_ssl: bool      = os.getenv("WEBSHIELD_VERIFY_SSL", "true").lower() == "true"
    rotate_ua: bool       = True
    max_redirects: int    = 10

    # Crawler
    max_depth: int        = int(os.getenv("WEBSHIELD_MAX_DEPTH",  "3"))
    max_pages: int        = int(os.getenv("WEBSHIELD_MAX_PAGES",  "150"))
    include_subdomains: bool       = False
    excluded_paths: List[str]      = field(default_factory=list)
    probe_api_endpoints: bool      = True

    # Phase 1: Modern web features
    use_browser: bool              = False      # headless Playwright crawl
    browser_screenshots: bool      = True       # capture screenshots
    browser_headless: bool         = True       # run browser in headless mode
    analyze_js: bool               = True       # JS bundle analysis
    discover_openapi: bool         = True       # OpenAPI/Swagger discovery

    # Phase 2: Advanced intelligence
    import_har: Optional[str]      = None       # path to HAR file for passive analysis
    import_burp: Optional[str]     = None       # path to Burp XML export
    run_asset_discovery: bool      = False      # subdomain + DNS enumeration

    # Phase 3: Authorization Engine
    auth_login_url: Optional[str]          = None   # login URL for automated auth
    auth_username: str                     = ""     # primary test user
    auth_password: str                     = ""     # primary test user password
    auth_success_indicator: str            = ""     # URL/text to confirm login
    auth_mfa_secret: Optional[str]         = None   # TOTP secret (base32)
    auth_session_path: Optional[str]       = None   # path to save/load session JSON
    auth_extra_users: List[Dict]           = field(default_factory=list)  # [{username,password,role}]
    run_authz_matrix: bool                 = False  # enable authorization matrix testing
    run_intelligence_layer: bool           = True   # Phase 2: fingerprint/discovery/intel layer
    run_correlation: bool                  = True   # Phase 3: attack-chain correlation + contextual risk

    # Authentication
    auth_token: Optional[str]      = os.getenv("WEBSHIELD_AUTH_TOKEN")
    username: Optional[str]        = os.getenv("WEBSHIELD_USERNAME")
    password: Optional[str]        = os.getenv("WEBSHIELD_PASSWORD")
    cookies: Dict[str, str]        = field(default_factory=dict)
    custom_headers: Dict[str, str] = field(default_factory=dict)

    # Scan control
    concurrent_scanners: int       = int(os.getenv("WEBSHIELD_CONCURRENT", "5"))
    scan_profile: str              = "full"
    enabled_scanners: List[str]    = field(default_factory=list)
    disabled_scanners: List[str]   = field(default_factory=list)

    # Reporting
    output_dir: str    = "./reports"
    report_json: bool  = True
    report_html: bool  = True
    report_pdf: bool   = False   # Fix 2.4: generate PDF (requires weasyprint)
    report_sarif: bool = False   # Fix 2.4: generate SARIF for CI/CD integration
    report_markdown: bool = False  # Generate Markdown report for PR comments / CI
    verbose: bool      = True

    # Scope
    scope_domains: List[str] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Scanner name lists for profiles
# ---------------------------------------------------------------------------

_PASSIVE_DISABLED = [
    "SQL Injection", "NoSQL Injection", "LDAP Injection", "XPath Injection",
    "Command Injection", "SSTI", "CRLF Injection",
    "Path Traversal / LFI", "File Upload",
    "SSRF", "XXE", "HTTP Smuggling",
    "Race Condition", "Auth Bypass",
    "IDOR", "Stored XSS", "XSS",
]

_HEADERS_ENABLED = [
    "Security Headers", "SSL/TLS", "JWT Vulnerabilities",
    "CORS", "Sensitive Files",
]

_INJECTION_ENABLED = [
    "SQL Injection", "NoSQL Injection", "LDAP Injection", "XPath Injection",
    "XSS", "Stored XSS", "Command Injection", "SSTI",
    "CRLF Injection", "SSRF", "XXE", "Path Traversal / LFI",
]

_API_ENABLED = [
    "SQL Injection", "NoSQL Injection",
    "XSS", "SSRF", "XXE",
    "IDOR", "Auth Bypass", "Race Condition",
    "CORS", "Security Headers", "JWT Vulnerabilities", "GraphQL",
]

_CLOUD_ENABLED = [
    "SSRF", "IDOR", "Auth Bypass", "Authorization Matrix", "Security Headers",
    "CORS", "JWT Vulnerabilities", "OAuth / SAML",
    "Secrets & Credentials Exposure", "Origin IP Discovery", "Open Redirect",
]

# ---------------------------------------------------------------------------
# Profiles
# ---------------------------------------------------------------------------

_SCAN_PROFILES: Dict[str, ScanConfig] = {

    "passive": ScanConfig(
        delay=0.5, jitter=0.1,
        max_depth=2, max_pages=50,
        concurrent_scanners=3,
        probe_api_endpoints=False,
        disabled_scanners=_PASSIVE_DISABLED,
    ),

    "full": ScanConfig(
        delay=0.1, jitter=0.05,
        max_depth=3, max_pages=150,
        concurrent_scanners=5,
        probe_api_endpoints=True,
    ),

    "aggressive": ScanConfig(
        delay=0.0, jitter=0.0,
        max_depth=8, max_pages=1000,
        concurrent_scanners=15,
        probe_api_endpoints=True,
        rotate_ua=True,
        max_retries=3,
    ),

    "headers-only": ScanConfig(
        delay=0.1, max_depth=1, max_pages=10,
        concurrent_scanners=2,
        probe_api_endpoints=False,
        enabled_scanners=_HEADERS_ENABLED,
    ),

    "injection": ScanConfig(
        delay=0.1, jitter=0.05,
        max_depth=3, max_pages=100,
        concurrent_scanners=5,
        probe_api_endpoints=True,
        enabled_scanners=_INJECTION_ENABLED,
    ),

    "api": ScanConfig(
        delay=0.05, jitter=0.02,
        max_depth=4, max_pages=200,
        concurrent_scanners=8,
        probe_api_endpoints=True,
        enabled_scanners=_API_ENABLED,
    ),

    "stealth": ScanConfig(
        delay=2.0, jitter=1.0,
        max_depth=2, max_pages=30,
        concurrent_scanners=1,
        probe_api_endpoints=False,
        rotate_ua=True,
        max_retries=1,
        disabled_scanners=["Race Condition", "HTTP Smuggling"],
    ),

    # Mirrors webshield.platform.config_framework.ScanProfile.AUTHENTICATED —
    # all scanners enabled, tuned for logged-in app testing. Pair with
    # --auth-login-url/--auth-username/--auth-password (or --auth-token)
    # to actually establish a session before scanning.
    "authenticated": ScanConfig(
        delay=0.15, jitter=0.05,
        max_depth=10, max_pages=500,
        concurrent_scanners=8,
        probe_api_endpoints=True,
        max_retries=2,
    ),

    # Mirrors webshield.platform.config_framework.ScanProfile.CLOUD —
    # focused on cloud-hosted app misconfigurations: SSRF/metadata exposure,
    # IDOR, auth/authz, JWT/OAuth, secrets leakage, CORS/headers.
    "cloud": ScanConfig(
        delay=0.2, jitter=0.1,
        max_depth=5, max_pages=300,
        concurrent_scanners=6,
        probe_api_endpoints=True,
        enabled_scanners=_CLOUD_ENABLED,
    ),
}

SCAN_PROFILES = _SCAN_PROFILES


def get_profile(name: str) -> ScanConfig:
    """Return a deep copy of the named profile (falls back to 'full')."""
    return copy.deepcopy(_SCAN_PROFILES.get(name, _SCAN_PROFILES["full"]))
