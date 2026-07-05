#!/usr/bin/env python3
# ╔══════════════════════════════════════════════════════════════════════════╗
# ║  WebShield — Advanced Web Application Security Scanner                  ║
# ║  Copyright (c) 2026 علاء محمود البدوي (Alaa Mahmoud El-Badawi)         ║
# ║  All rights reserved. For authorized security research only.            ║
# ╚══════════════════════════════════════════════════════════════════════════╝
"""
WebShield — Advanced Web Application Vulnerability Scanner
CLI Entry Point

Usage:
  python main.py <target> [options]

Examples:
  python main.py https://example.com
  python main.py https://example.com --profile aggressive -o ./results
  python main.py https://app.com --scanner "SQL Injection" --scanner XSS
  python main.py https://app.com --disable-scanner "Race Condition"
  python main.py https://api.com --auth-token <JWT> --profile api
  python main.py https://target.com --proxy http://127.0.0.1:8080 --browser
  python main.py --list-scanners
"""

from __future__ import annotations

import argparse
import asyncio
import os
import sys
from pathlib import Path
from typing import Dict, List, Optional

sys.path.insert(0, str(Path(__file__).parent))

from webshield.core.engine import ScanEngine
from webshield.core.http_client import HTTPClient
from webshield.core.target import ScanTarget
from webshield.reporters.html_reporter import HTMLReporter
from webshield.reporters.json_reporter import JSONReporter
from webshield.scanners import get_all_scanners
from webshield.utils.helpers import (
    normalize_url, BOLD, CYAN, RESET_COLOR, GREEN, DIM, severity_color,
)
from config import ScanConfig, SCAN_PROFILES, get_profile

# Phase 1 integration: wires the platform layer (CoreManager, PluginRegistry,
# DependencyManager) around the real scan lifecycle. Falls back gracefully
# if the platform package can't be imported, so the legacy engine keeps
# working even if platform bootstrap has an issue.
try:
    from webshield.platform.integration import bootstrap_platform, teardown_platform
    _PLATFORM_AVAILABLE = True
except Exception:
    _PLATFORM_AVAILABLE = False

# Maps legacy CLI profile names (config.py) to the closest platform-layer
# ScanProfile (webshield/platform/config_framework.py), so the platform
# applies comparable settings (concurrency/depth/rate-limit) alongside the
# legacy engine's own profile-driven config.
_LEGACY_TO_PLATFORM_PROFILE = {
    "passive": "stealth",
    "full": "balanced",
    "aggressive": "deep",
    "headers-only": "quick",
    "injection": "balanced",
    "api": "api",
    "stealth": "stealth",
    "authenticated": "authenticated",
    "cloud": "cloud",
}


BANNER = f"""\
{BOLD}{CYAN}
  ██╗    ██╗███████╗██████╗ ███████╗██╗  ██╗██╗███████╗██╗     ██████╗
  ██║    ██║██╔════╝██╔══██╗██╔════╝██║  ██║██║██╔════╝██║     ██╔══██╗
  ██║ █╗ ██║█████╗  ██████╔╝███████╗███████║██║█████╗  ██║     ██║  ██║
  ██║███╗██║██╔══╝  ██╔══██╗╚════██║██╔══██║██║██╔══╝  ██║     ██║  ██║
  ╚███╔███╔╝███████╗██████╔╝███████║██║  ██║██║███████╗███████╗██████╔╝
   ╚══╝╚══╝ ╚══════╝╚═════╝ ╚══════╝╚═╝  ╚═╝╚═╝╚══════╝╚══════╝╚═════╝
{RESET_COLOR}
  {DIM}Advanced Web Application Vulnerability Scanner & Security Assessment Framework{RESET_COLOR}
  {DIM}Developed by Alaa Mahmoud El-Badawi  |  For authorized security research only{RESET_COLOR}
"""

_SEVERITY_ORDER = ["Info", "Low", "Medium", "High", "Critical"]


# ---------------------------------------------------------------------------
# Argument parsing
# ---------------------------------------------------------------------------

def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="webshield",
        description="WebShield — Advanced Web Application Vulnerability Scanner",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Scan Profiles:
  passive       Low-noise: headers/SSL/recon only, zero injection
  full          Balanced: all scanners, moderate speed  (default)
  aggressive    Maximum depth: all scanners, no delay, deep crawl
  stealth       Ultra-slow, low-noise: evades rate limiting & WAFs
  headers-only  Infrastructure only (headers, SSL, CORS, JWT, Sensitive Files)
  injection     All injection scanners only (SQLi, XSS, CMDi, SSTI …)
  api           REST/GraphQL/JWT-focused surface
  authenticated All scanners, tuned for logged-in apps (pair with --auth-*)
  cloud         Cloud misconfig focus: SSRF/metadata, IDOR, IAM, secrets

Exit Codes:
  0    No findings (or only Info/Low)
  1    High severity findings
  2    Critical severity findings
  130  Interrupted (Ctrl+C)

Examples:
  python main.py https://example.com
  python main.py https://example.com --profile aggressive -o ./results
  python main.py https://app.com --scanner "SQL Injection" --scanner XSS
  python main.py https://app.com --disable-scanner "Race Condition"
  python main.py https://api.com --auth-token <JWT> --profile api
  python main.py https://target.com --proxy http://127.0.0.1:8080 --no-ssl-verify
  python main.py https://target.com --browser --no-js-analysis
  python main.py --list-scanners
        """,
    )

    # ── Target ───────────────────────────────────────────────────────────────
    parser.add_argument(
        "target", nargs="?", default=None,
        help="Target URL to scan (e.g. https://example.com)",
    )

    # ── Meta ─────────────────────────────────────────────────────────────────
    parser.add_argument(
        "--list-scanners", action="store_true",
        help="List all available scanners and exit",
    )
    parser.add_argument(
        "--version", action="version", version="WebShield 3.2.0",
    )

    # ── Profile ───────────────────────────────────────────────────────────────
    parser.add_argument(
        "--profile", "-p",
        choices=list(SCAN_PROFILES.keys()),
        default="full",
        help="Scan profile (default: full)",
    )

    # ── Scanner selection (mutually exclusive) ────────────────────────────────
    scanner_group = parser.add_mutually_exclusive_group()
    scanner_group.add_argument(
        "--scanner", "-s",
        action="append", default=[], metavar="NAME",
        dest="scanners",
        help="Run only this scanner — use exact name. Repeatable.",
    )
    scanner_group.add_argument(
        "--disable-scanner",
        action="append", default=[], metavar="NAME",
        dest="disabled_scanners",
        help="Skip this scanner. Repeatable.",
    )

    # ── Crawler ───────────────────────────────────────────────────────────────
    parser.add_argument("--depth", "-d", type=int, default=None,
                        help="Crawl depth (default from profile)")
    parser.add_argument("--max-pages", type=int, default=None,
                        help="Max pages to crawl (default from profile)")
    parser.add_argument("--no-api-probe", action="store_true",
                        help="Skip probing common API endpoints")
    parser.add_argument("--subdomains", action="store_true",
                        help="Include subdomains in crawl scope")
    parser.add_argument("--exclude-path", action="append", default=[], metavar="PATH",
                        help="Exclude path prefix from crawl (repeatable)")
    parser.add_argument("--scope-domain", action="append", default=[], metavar="DOMAIN",
                        help="Restrict crawl to this domain (repeatable)")

    # ── Phase 1: Modern web features ─────────────────────────────────────────
    parser.add_argument(
        "--browser", action="store_true",
        help="Enable headless browser crawl via Playwright "
             "(run 'playwright install chromium' first)",
    )
    parser.add_argument(
        "--no-browser-screenshots", action="store_true",
        help="Disable screenshots during browser crawl",
    )
    parser.add_argument(
        "--no-js-analysis", action="store_true",
        help="Skip JavaScript bundle analysis (secrets, hidden endpoints)",
    )
    parser.add_argument(
        "--no-openapi", action="store_true",
        help="Skip OpenAPI / Swagger spec auto-discovery",
    )

    # ── Phase 2: Advanced Intelligence ───────────────────────────────────────
    parser.add_argument(
        "--har-file", metavar="PATH",
        help="Import a HAR file for passive traffic analysis",
    )
    parser.add_argument(
        "--burp-file", metavar="PATH",
        help="Import a Burp Suite XML export for passive traffic analysis",
    )
    parser.add_argument(
        "--asset-discovery", action="store_true",
        help="Enable subdomain enumeration and DNS asset discovery",
    )

    # ── HTTP ────────────────────────────────────────────────────────────────
    parser.add_argument("--timeout", type=float, default=None,
                        help="Per-request timeout in seconds (default: 15)")
    parser.add_argument("--connect-timeout", type=float, default=10.0,
                        help="TCP connection timeout in seconds (default: 10)")
    parser.add_argument("--delay", type=float, default=None,
                        help="Delay between requests in seconds")
    parser.add_argument("--jitter", type=float, default=None,
                        help="Random jitter added to delay")
    parser.add_argument("--concurrent", "-c", type=int, default=None,
                        help="Concurrent scanner workers (default from profile)")
    parser.add_argument("--proxy", metavar="URL",
                        help="HTTP/HTTPS proxy URL (e.g. http://127.0.0.1:8080)")
    parser.add_argument("--no-ssl-verify", action="store_true",
                        help="Disable TLS certificate verification")
    parser.add_argument("--max-retries", type=int, default=None,
                        help="Max HTTP retry attempts (default: 2)")

    # ── Authentication ────────────────────────────────────────────────────────
    parser.add_argument("--auth-token", metavar="TOKEN",
                        help="Bearer token for Authorization header")
    parser.add_argument("--username", "-u", help="HTTP Basic Auth username")
    parser.add_argument("--password",       help="HTTP Basic Auth password")
    # ── Phase 3: Authorization Engine ───────────────────────────────────────
    parser.add_argument("--auth-login-url", metavar="URL",
                        help="Login page URL for automated multi-user auth engine")
    parser.add_argument("--auth-username", metavar="USER", default="",
                        help="Primary test user username for login flow")
    parser.add_argument("--auth-password", metavar="PASS", default="",
                        help="Primary test user password for login flow")
    parser.add_argument("--auth-success", metavar="INDICATOR", default="",
                        help="URL fragment or page text to confirm successful login")
    parser.add_argument("--auth-mfa-secret", metavar="TOTP_SECRET",
                        help="TOTP base32 secret for MFA bypass during auth flow")
    parser.add_argument("--auth-session-path", metavar="FILE",
                        help="Path to save/load session JSON (speeds up repeated scans)")
    parser.add_argument("--authz-matrix", action="store_true",
                        help="Run authorization matrix test (requires --auth-login-url)")
    parser.add_argument("--no-intelligence-layer", action="store_true",
                        help="Disable the Phase 2 Intelligence & Discovery layer "
                             "(fingerprinting, knowledge base, endpoint/parameter "
                             "classification, context-aware payloads, evidence graph, "
                             "attack chains, API/GraphQL/WebSocket discovery engines)")
    parser.add_argument("--no-correlation", action="store_true",
                        help="Disable the Phase 3 analysis layer "
                             "(attack-chain correlation, contextual risk analysis, "
                             "compliance mapping and remediation guidance)")
    parser.add_argument("--extra-user", action="append", default=[],
                        metavar="USER:PASS[:ROLE]",
                        dest="extra_users",
                        help="Add extra test user for authz matrix (repeatable). "
                             "Format: username:password or username:password:role")
    parser.add_argument("--rate-limit", type=float, default=None,
                        metavar="RPS",
                        help="Max requests per second (overrides profile delay)")
    parser.add_argument("--cookie", action="append", default=[], metavar="NAME=VALUE",
                        help="Add a session cookie (repeatable)")
    parser.add_argument("--header", action="append", default=[], metavar="Name:Value",
                        help="Add a custom request header (repeatable)")

    # ── Output ────────────────────────────────────────────────────────────────
    parser.add_argument("--output", "-o", default="./reports",
                        help="Report output directory (default: ./reports)")
    parser.add_argument("--no-json", action="store_true", help="Skip JSON report")
    parser.add_argument("--no-html", action="store_true", help="Skip HTML report")
    parser.add_argument("--pdf",   action="store_true",
                        help="Generate PDF report (requires: pip install weasyprint)")
    parser.add_argument("--sarif", action="store_true",
                        help="Generate SARIF 2.1.0 report (GitHub/GitLab CI integration)")
    parser.add_argument("--markdown", action="store_true",
                        help="Generate Markdown report (ideal for PR comments and CI pipelines)")
    parser.add_argument("--quiet", "-q", action="store_true",
                        help="Suppress progress output")
    parser.add_argument(
        "--min-severity",
        choices=_SEVERITY_ORDER,
        default="Info",
        help="Minimum severity to include in report (default: Info)",
    )

    return parser.parse_args()


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _parse_extra_users(raw: list) -> list:
    """Parse --extra-user USER:PASS[:ROLE] entries into dicts for AuthConfig."""
    users = []
    for entry in raw:
        parts = entry.split(":", 2)
        if len(parts) < 2:
            print(f"  [!] --extra-user format: USER:PASS[:ROLE] — skipping: {entry!r}",
                  file=__import__("sys").stderr)
            continue
        users.append({
            "username": parts[0],
            "password": parts[1],
            "role":     parts[2] if len(parts) > 2 else "user",
        })
    return users


# ---------------------------------------------------------------------------
# Config builder
# ---------------------------------------------------------------------------

def build_config(args: argparse.Namespace) -> ScanConfig:
    """Merge CLI arguments on top of the chosen profile."""
    profile = get_profile(args.profile)

    config = ScanConfig(
        target=normalize_url(args.target) if args.target else "",

        timeout=args.timeout          if args.timeout     is not None else profile.timeout,
        connect_timeout=args.connect_timeout,
        max_retries=args.max_retries  if args.max_retries is not None else profile.max_retries,
        delay=(1.0 / args.rate_limit) if args.rate_limit is not None else (args.delay if args.delay is not None else profile.delay),
        jitter=args.jitter            if args.jitter      is not None else profile.jitter,
        proxy=args.proxy              or profile.proxy,
        verify_ssl=not args.no_ssl_verify,
        max_redirects=profile.max_redirects,
        rotate_ua=profile.rotate_ua,

        max_depth=args.depth          if args.depth      is not None else profile.max_depth,
        max_pages=args.max_pages      if args.max_pages  is not None else profile.max_pages,
        include_subdomains=args.subdomains,
        excluded_paths=args.exclude_path or [],
        probe_api_endpoints=not args.no_api_probe and profile.probe_api_endpoints,
        scope_domains=args.scope_domain or [],

        auth_token=args.auth_token    or profile.auth_token,
        username=args.username        or profile.username,
        password=args.password        or profile.password,

        concurrent_scanners=args.concurrent if args.concurrent is not None else profile.concurrent_scanners,
        scan_profile=args.profile,

        # CLI scanner selection overrides profile defaults
        enabled_scanners=(args.scanners          if args.scanners          else profile.enabled_scanners),
        disabled_scanners=(args.disabled_scanners if args.disabled_scanners else profile.disabled_scanners),

        # Phase 1 flags — CLI takes precedence over profile defaults
        use_browser=args.browser,
        browser_screenshots=not args.no_browser_screenshots,
        browser_headless=True,   # always headless via CLI (no GUI needed)
        analyze_js=not args.no_js_analysis,
        discover_openapi=not args.no_openapi,

        # Phase 2 flags
        import_har=args.har_file,
        import_burp=args.burp_file,
        run_asset_discovery=args.asset_discovery,

        # Phase 3 flags
        auth_login_url=args.auth_login_url,
        auth_username=args.auth_username or "",
        auth_password=args.auth_password or "",
        auth_success_indicator=args.auth_success or "",
        auth_mfa_secret=args.auth_mfa_secret,
        auth_session_path=args.auth_session_path,
        run_authz_matrix=args.authz_matrix,
        auth_extra_users=_parse_extra_users(args.extra_users),
        run_intelligence_layer=not args.no_intelligence_layer,
        run_correlation=not args.no_correlation,

        output_dir=args.output,
        report_json=not args.no_json,
        report_html=not args.no_html,
        report_pdf=args.pdf,
        report_sarif=args.sarif,
        report_markdown=args.markdown,
        verbose=not args.quiet,
    )

    # Parse cookies: NAME=VALUE
    for cookie_str in args.cookie:
        if "=" in cookie_str:
            k, v = cookie_str.split("=", 1)
            config.cookies[k.strip()] = v.strip()

    # Parse custom headers: Name:Value
    for header_str in args.header:
        if ":" in header_str:
            k, v = header_str.split(":", 1)
            config.custom_headers[k.strip()] = v.strip()

    return config


# ---------------------------------------------------------------------------
# List scanners
# ---------------------------------------------------------------------------

def list_scanners() -> None:
    """Print all available scanners grouped by type."""
    async def _list() -> None:
        dummy = HTTPClient()
        try:
            scanners = get_all_scanners(dummy)
            per_url    = [s for s in scanners if not s.is_target_level]
            target_lvl = [s for s in scanners if s.is_target_level]
            print(f"\n{BOLD}WebShield \u2014 Available Scanners ({len(scanners)} total){RESET_COLOR}\n")
            print(f"  {BOLD}Per-URL scanners{RESET_COLOR} (run on every crawled page):")
            for s in per_url:
                print(f"    \u2022 {s.name}")
            print(f"\n  {BOLD}Target-level scanners{RESET_COLOR} (run once per host):")
            for s in target_lvl:
                print(f"    \u2022 {s.name}")
            print(f'\n  Use --scanner "<Name>" to run specific scanners.')
            print(f'  Use --disable-scanner "<Name>" to exclude specific scanners.\n')
        finally:
            await dummy.close()
    asyncio.run(_list())


# ---------------------------------------------------------------------------
# Main scan runner
# ---------------------------------------------------------------------------

async def run_scan(config: ScanConfig, min_severity: str = "Info") -> int:
    """Execute a full scan from config and return an exit code."""
    if config.verbose:
        print(BANNER)
        print(f"  {BOLD}Target   :{RESET_COLOR} {config.target}")
        print(f"  {BOLD}Profile  :{RESET_COLOR} {config.scan_profile}")
        print(f"  {BOLD}Depth    :{RESET_COLOR} {config.max_depth}  "
              f"{BOLD}Pages:{RESET_COLOR} {config.max_pages}  "
              f"{BOLD}Workers:{RESET_COLOR} {config.concurrent_scanners}")
        if config.proxy:
            print(f"  {BOLD}Proxy    :{RESET_COLOR} {config.proxy}")
        if config.use_browser:
            print(f"  {BOLD}Browser  :{RESET_COLOR} enabled (Playwright)")
        print()

    # ── HTTP client ──────────────────────────────────────────────────────────
    client = HTTPClient(
        timeout=config.timeout,
        connect_timeout=getattr(config, "connect_timeout", 10.0),
        max_retries=config.max_retries,
        delay=config.delay,
        jitter=config.jitter,
        proxy=config.proxy,
        verify_ssl=config.verify_ssl,
        rotate_ua=config.rotate_ua,
        custom_headers=config.custom_headers,
        cookies=config.cookies,
        auth_token=config.auth_token,
        username=config.username,
        password=config.password,
    )

    # ── Scan target ──────────────────────────────────────────────────────────
    target = ScanTarget(
        url=config.target,
        scope_domains=config.scope_domains,
        excluded_paths=config.excluded_paths,
        max_depth=config.max_depth,
        max_pages=config.max_pages,
        follow_redirects=True,
        include_subdomains=config.include_subdomains,
        custom_headers=config.custom_headers,
        cookies=config.cookies,
        auth_token=config.auth_token,
        username=config.username,
        password=config.password,
    )

    # ── Resolve scanner list ─────────────────────────────────────────────────
    all_scanners = get_all_scanners(client, disabled=config.disabled_scanners)

    if config.enabled_scanners:
        available = {s.name for s in all_scanners}
        for name in config.enabled_scanners:
            if name not in available:
                print(
                    f"  {DIM}[!] Warning: scanner '{name}' not found "
                    f"(check --list-scanners for valid names).{RESET_COLOR}",
                    file=sys.stderr,
                )
        scanners = [s for s in all_scanners if s.name in config.enabled_scanners]
    else:
        scanners = all_scanners

    if not scanners:
        print("  [!] No scanners selected — aborting.", file=sys.stderr)
        return 1

    if config.verbose:
        print(
            f"  {BOLD}Active scanners ({len(scanners)}):{RESET_COLOR} "
            f"{', '.join(s.name for s in scanners)}\n"
        )

    # ── Engine ───────────────────────────────────────────────────────────────
    # Phase 3: build AuthConfig if login URL provided
    auth_config = None
    if config.auth_login_url:
        try:
            from webshield.core.auth_engine import AuthConfig
            auth_config = AuthConfig(
                login_url=config.auth_login_url,
                username=config.auth_username,
                password=config.auth_password,
                success_indicator=config.auth_success_indicator,
                mfa_secret=config.auth_mfa_secret,
                session_storage_path=config.auth_session_path,
                extra_users=config.auth_extra_users,
            )
        except ImportError:
            print(
                "  [!] AuthEngine requires playwright: "
                "pip install playwright && playwright install chromium",
                file=sys.stderr,
            )

    engine = ScanEngine(
        target=target,
        client=client,
        scanners=scanners,
        concurrent_scanners=config.concurrent_scanners,
        probe_api_endpoints=config.probe_api_endpoints,
        use_browser=config.use_browser,
        browser_screenshots=config.browser_screenshots,
        browser_headless=config.browser_headless,
        analyze_js=config.analyze_js,
        discover_openapi=config.discover_openapi,
        # Phase 2
        import_har=config.import_har,
        import_burp=config.import_burp,
        run_asset_discovery=config.run_asset_discovery,
        # Phase 3
        auth_config=auth_config,
        run_authz_matrix=config.run_authz_matrix,
        run_intelligence_layer=config.run_intelligence_layer,
        run_correlation=config.run_correlation,
        verbose=config.verbose,
    )

    platform_session = None
    if _PLATFORM_AVAILABLE:
        try:
            platform_profile = _LEGACY_TO_PLATFORM_PROFILE.get(config.scan_profile, "balanced")
            platform_session = await bootstrap_platform(
                target_url=config.target,
                http_client=client,
                profile=platform_profile,
            )
            if config.verbose:
                status = platform_session.core.get_status()
                print(
                    f"  {DIM}[Platform] CoreManager running — "
                    f"{len(status['active_plugins'])} scanner plugins registered "
                    f"(profile: {platform_profile}){RESET_COLOR}"
                )
        except Exception as exc:
            if config.verbose:
                print(f"  {DIM}[Platform] bootstrap skipped ({exc}){RESET_COLOR}")
            platform_session = None

    try:
        result = await engine.run(scan_profile=config.scan_profile)
    finally:
        await client.close()
        if platform_session is not None:
            try:
                await teardown_platform(platform_session)
            except Exception:
                pass

    # ── WAF info ──────────────────────────────────────────────────────────────
    if config.verbose and client.waf.detected_waf:
        print(
            f"  {DIM}[WAF] Detected: {client.waf.detected_waf} — "
            f"evasion activated "
            f"({client.waf.blocked_count} blocks encountered){RESET_COLOR}\n"
        )

    # ── Severity filter ───────────────────────────────────────────────────────
    min_idx = _SEVERITY_ORDER.index(min_severity)
    if min_idx > 0:
        result.vulnerabilities = [
            v for v in result.vulnerabilities
            if _SEVERITY_ORDER.index(v.severity.value) >= min_idx
        ]

    # ── Reports ───────────────────────────────────────────────────────────────
    os.makedirs(config.output_dir, exist_ok=True)

    if config.report_json:
        json_path = JSONReporter(config.output_dir).generate(result)
        if config.verbose:
            print(f"  {GREEN}📄 JSON:{RESET_COLOR} {json_path}")

    if config.report_html:
        html_path = HTMLReporter(config.output_dir).generate(result)
        if config.verbose:
            print(f"  {GREEN}🌐 HTML:{RESET_COLOR} {html_path}")

    # Fix 2.4: PDF report (requires weasyprint — graceful fallback to print-HTML)
    if getattr(config, "report_pdf", False):
        try:
            from webshield.reporters.pdf_reporter import PDFReporter
            pdf_path = PDFReporter(config.output_dir).generate(result)
            if config.verbose:
                ext = "PDF" if pdf_path.endswith(".pdf") else "PDF (HTML fallback)"
                print(f"  {GREEN}📋 {ext}:{RESET_COLOR} {pdf_path}")
        except Exception as exc:
            if config.verbose:
                print(f"  {DIM}[!] PDF generation failed: {exc}{RESET_COLOR}")

    # Fix 2.4: SARIF report for GitHub/GitLab CI integration
    if getattr(config, "report_sarif", False):
        try:
            from webshield.reporters.sarif_reporter import SARIFReporter
            sarif_path = SARIFReporter(config.output_dir).generate(result)
            if config.verbose:
                print(f"  {GREEN}📊 SARIF:{RESET_COLOR} {sarif_path}")
        except Exception as exc:
            if config.verbose:
                print(f"  {DIM}[!] SARIF generation failed: {exc}{RESET_COLOR}")

    # Fix 4.1: Markdown report for CI/CD pipelines
    if getattr(config, "report_markdown", False):
        try:
            from webshield.reporters.markdown_reporter import MarkdownReporter
            md_path = MarkdownReporter(config.output_dir).generate(result)
            if config.verbose:
                print(f"  {GREEN}📝 Markdown:{RESET_COLOR} {md_path}")
        except Exception as exc:
            if config.verbose:
                print(f"  {DIM}[!] Markdown generation failed: {exc}{RESET_COLOR}")

    # ── Console summary ───────────────────────────────────────────────────────
    if config.verbose:
        counts = result.severity_counts()
        parts = [
            f"{severity_color(sev)}{sev}: {counts[sev]}{RESET_COLOR}"
            for sev in reversed(_SEVERITY_ORDER)
            if counts.get(sev, 0)
        ]
        summary = " | ".join(parts) if parts else f"{GREEN}No findings{RESET_COLOR}"
        print(f"\n  {BOLD}Findings :{RESET_COLOR} {summary}")
        print(f"  {BOLD}Risk     :{RESET_COLOR} {result.risk_score():.1f}/10")
        print(f"  {BOLD}Requests :{RESET_COLOR} {result.stats.requests_sent}")
        print(f"  {BOLD}Duration :{RESET_COLOR} {result.stats.duration_seconds:.1f}s\n")

    # ── Exit code ─────────────────────────────────────────────────────────────
    counts = result.severity_counts()
    if counts.get("Critical", 0):
        return 2
    if counts.get("High", 0):
        return 1
    return 0


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def main() -> None:
    args = parse_args()

    if args.list_scanners:
        list_scanners()
        sys.exit(0)

    if not args.target:
        print(
            "error: target URL is required.\n"
            "Run with --list-scanners to see available scanners, "
            "or --help for full usage.",
            file=sys.stderr,
        )
        sys.exit(1)

    config = build_config(args)

    try:
        code = asyncio.run(run_scan(config, min_severity=args.min_severity))
        sys.exit(code)
    except KeyboardInterrupt:
        print(f"\n  {DIM}[!] Scan interrupted.{RESET_COLOR}")
        sys.exit(130)
    except Exception as exc:
        print(f"\n  [ERROR] {exc}", file=sys.stderr)
        import traceback
        traceback.print_exc()
        sys.exit(1)


if __name__ == "__main__":
    main()
