"""
WebShield — Advanced Web Application Vulnerability Scanner
Setup configuration for pip install.

Install:
    pip install -e .                    # editable / dev install
    pip install .                       # regular install
    pip install .[optional]             # with browser + PDF support

After install you can run:
    webshield https://example.com
    python -m webshield https://example.com
"""
# ╔══════════════════════════════════════════════════════════════════════════╗
# ║  WebShield — Advanced Web Application Security Scanner                  ║
# ║  Copyright (c) 2026 علاء محمود البدوي (Alaa Mahmoud El-Badawi)         ║
# ║  All rights reserved. For authorized security research only.            ║
# ╚══════════════════════════════════════════════════════════════════════════╝

from setuptools import setup, find_packages
from pathlib import Path

# Long description from README / توثيق
here = Path(__file__).parent
readme = (here / "توثيق.md").read_text(encoding="utf-8") if (here / "توثيق.md").exists() else ""

setup(
    name="webshield",
    version="3.1.0",
    description="Advanced Web Application Vulnerability Scanner — 27+ scanners, CVSS v3.1, WAF evasion",
    long_description=readme,
    long_description_content_type="text/markdown",
    author="Alaa Mahmoud El-Badawi",
    license="Proprietary — Authorized Security Research Only",
    python_requires=">=3.10",

    packages=find_packages(exclude=["tests", "tests.*"]),

    install_requires=[
        "httpx[http2]>=0.27.0",
        "requests>=2.31.0",
        "beautifulsoup4>=4.12.3",
        "lxml>=5.3.2",
        "defusedxml>=0.7.1",
        "anyio>=4.4.0",
        "cryptography>=42.0.7",
        "PyJWT>=2.8.0",
        "colorama>=0.4.6",
        "dnspython>=2.6.1",
        "PyYAML>=6.0.1",
        "aiofiles>=23.2.1",
        "websockets>=13.1",
        "pyotp>=2.9.0",
    ],

    extras_require={
        "browser": [
            "playwright>=1.49.0",
        ],
        "pdf": [
            "weasyprint>=62.0",
        ],
        "optional": [
            "playwright>=1.49.0",
            "weasyprint>=62.0",
            "uvloop>=0.21.0; sys_platform != 'win32'",
        ],
        "dev": [
            "pytest>=8.0.0",
            "pytest-asyncio>=0.23.0",
            "pytest-cov>=5.0.0",
            "mypy>=1.9.0",
            "ruff>=0.4.0",
        ],
    },

    entry_points={
        "console_scripts": [
            "webshield=main:main",
        ],
    },

    classifiers=[
        "Development Status :: 4 - Beta",
        "Environment :: Console",
        "Intended Audience :: Information Technology",
        "Intended Audience :: System Administrators",
        "Topic :: Security",
        "Programming Language :: Python :: 3",
        "Programming Language :: Python :: 3.10",
        "Programming Language :: Python :: 3.11",
        "Programming Language :: Python :: 3.12",
        "Programming Language :: Python :: 3.13",
        "Operating System :: OS Independent",
    ],

    keywords=[
        "security", "scanner", "vulnerability", "penetration-testing",
        "web-security", "xss", "sqli", "csrf", "ssrf", "owasp",
        "bug-bounty", "appsec", "cvss",
    ],

    project_urls={
        "Bug Reports": "https://github.com/AlaaElBadawi/webshield/issues",
        "Source": "https://github.com/AlaaElBadawi/webshield",
    },
)
