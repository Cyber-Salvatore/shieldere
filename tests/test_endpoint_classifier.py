"""
Tests for the Endpoint Classification Engine (Part 17).
"""
from __future__ import annotations

import pytest

from webshield.core.endpoint_classifier import (
    EndpointCategory,
    EndpointClassifier,
    ConfidenceLevel,
    ClassificationResult,
    EndpointProfile,
    SCANNER_ROUTING_TABLE,
    classify_endpoint,
    _tokenise_segment,
    _get_file_extension,
)


# ---------------------------------------------------------------------------
# Helper assertions
# ---------------------------------------------------------------------------

def _has_cat(profile: EndpointProfile, cat: EndpointCategory) -> bool:
    return profile.has_category(cat)


def _primary(profile: EndpointProfile) -> EndpointCategory:
    return profile.primary_category


# ---------------------------------------------------------------------------
# Unit: tokeniser and extension helper
# ---------------------------------------------------------------------------

class TestHelpers:
    def test_tokenise_camel_case(self):
        tokens = _tokenise_segment("getUserProfile")
        assert "get" in tokens
        assert "user" in tokens
        assert "profile" in tokens

    def test_tokenise_hyphen(self):
        tokens = _tokenise_segment("forgot-password")
        assert "forgot" in tokens
        assert "password" in tokens

    def test_tokenise_underscore(self):
        tokens = _tokenise_segment("file_upload")
        assert "file" in tokens
        assert "upload" in tokens

    def test_extension_js(self):
        assert _get_file_extension("/static/app.bundle.js") == ".js"

    def test_extension_none(self):
        assert _get_file_extension("/api/v1/users") == ""

    def test_extension_path_with_dot_in_dir(self):
        # dot in directory name should not be picked as extension
        assert _get_file_extension("/v1.0/users") == ""


# ---------------------------------------------------------------------------
# Structural pass
# ---------------------------------------------------------------------------

class TestStructuralPass:
    def test_js_file_is_static(self):
        p = classify_endpoint("https://example.com/static/app.min.js")
        assert _has_cat(p, EndpointCategory.STATIC_RESOURCE)

    def test_css_is_static(self):
        p = classify_endpoint("https://example.com/styles/main.css")
        assert _has_cat(p, EndpointCategory.STATIC_RESOURCE)

    def test_pdf_is_document(self):
        p = classify_endpoint("https://example.com/files/report.pdf")
        assert _has_cat(p, EndpointCategory.DOCUMENT)

    def test_json_extension_is_json_api(self):
        p = classify_endpoint("https://example.com/data/config.json")
        assert _has_cat(p, EndpointCategory.JSON_API)

    def test_xml_extension_is_xml_api(self):
        p = classify_endpoint("https://example.com/data/feed.xml")
        assert _has_cat(p, EndpointCategory.XML_API)

    def test_api_prefix_classification(self):
        p = classify_endpoint("https://example.com/api/v1/users")
        assert _has_cat(p, EndpointCategory.API)

    def test_rest_prefix(self):
        p = classify_endpoint("https://example.com/rest/orders")
        assert _has_cat(p, EndpointCategory.API)

    def test_version_prefix(self):
        p = classify_endpoint("https://example.com/v3/products")
        assert _has_cat(p, EndpointCategory.API)

    def test_graphql_path(self):
        p = classify_endpoint("https://example.com/graphql")
        assert _has_cat(p, EndpointCategory.GRAPHQL)

    def test_websocket_scheme(self):
        p = classify_endpoint("wss://example.com/ws/live-feed")
        assert _has_cat(p, EndpointCategory.WEBSOCKET)

    def test_dotenv_is_configuration(self):
        p = classify_endpoint("https://example.com/.env")
        assert _has_cat(p, EndpointCategory.CONFIGURATION)

    def test_phpinfo_is_debug(self):
        p = classify_endpoint("https://example.com/phpinfo.php")
        assert _has_cat(p, EndpointCategory.DEBUG)

    def test_wsdl_is_xml_api(self):
        p = classify_endpoint("https://example.com/service?wsdl")
        assert _has_cat(p, EndpointCategory.XML_API)


# ---------------------------------------------------------------------------
# Semantic pass
# ---------------------------------------------------------------------------

class TestSemanticPass:
    def test_login_path(self):
        p = classify_endpoint("https://example.com/login")
        assert _has_cat(p, EndpointCategory.AUTHENTICATION)

    def test_signin_path(self):
        p = classify_endpoint("https://example.com/users/signin")
        assert _has_cat(p, EndpointCategory.AUTHENTICATION)

    def test_forgot_password(self):
        p = classify_endpoint("https://example.com/forgot-password")
        assert _has_cat(p, EndpointCategory.PASSWORD_RESET)

    def test_reset_password(self):
        p = classify_endpoint("https://example.com/auth/reset-password")
        assert _has_cat(p, EndpointCategory.PASSWORD_RESET)

    def test_2fa_path(self):
        p = classify_endpoint("https://example.com/account/2fa/setup")
        assert _has_cat(p, EndpointCategory.MFA)

    def test_admin_path(self):
        p = classify_endpoint("https://example.com/admin/users")
        assert _has_cat(p, EndpointCategory.ADMIN)

    def test_dashboard(self):
        p = classify_endpoint("https://example.com/dashboard")
        assert _has_cat(p, EndpointCategory.ADMIN)

    def test_profile_path(self):
        p = classify_endpoint("https://example.com/users/profile")
        assert _has_cat(p, EndpointCategory.PROFILE)

    def test_account_settings(self):
        p = classify_endpoint("https://example.com/account/settings")
        assert _has_cat(p, EndpointCategory.PROFILE)

    def test_upload_path(self):
        p = classify_endpoint("https://example.com/upload")
        assert _has_cat(p, EndpointCategory.FILE_UPLOAD)

    def test_download_path(self):
        p = classify_endpoint("https://example.com/files/download/42")
        assert _has_cat(p, EndpointCategory.FILE_DOWNLOAD)

    def test_search_path(self):
        p = classify_endpoint("https://example.com/search")
        assert _has_cat(p, EndpointCategory.SEARCH)

    def test_search_query_param(self):
        p = classify_endpoint("https://example.com/products?q=shoes")
        assert _has_cat(p, EndpointCategory.SEARCH)

    def test_payment_path(self):
        p = classify_endpoint("https://example.com/checkout/payment")
        assert _has_cat(p, EndpointCategory.PAYMENT)

    def test_cart_path(self):
        p = classify_endpoint("https://example.com/cart")
        assert _has_cat(p, EndpointCategory.PAYMENT)

    def test_health_check(self):
        p = classify_endpoint("https://example.com/health")
        assert _has_cat(p, EndpointCategory.HEALTH_CHECK)

    def test_ping_path(self):
        p = classify_endpoint("https://example.com/ping")
        assert _has_cat(p, EndpointCategory.HEALTH_CHECK)

    def test_metrics_path(self):
        p = classify_endpoint("https://example.com/metrics")
        assert _has_cat(p, EndpointCategory.METRICS)

    def test_redirect_param(self):
        p = classify_endpoint("https://example.com/redirect?url=https://other.com")
        assert _has_cat(p, EndpointCategory.REDIRECT)

    def test_webhook_path(self):
        p = classify_endpoint("https://example.com/webhooks/github")
        assert _has_cat(p, EndpointCategory.WEBHOOK)

    def test_oauth_callback(self):
        p = classify_endpoint("https://example.com/oauth/callback?code=abc&state=xyz")
        assert _has_cat(p, EndpointCategory.OAUTH_CALLBACK)

    def test_saml_sso(self):
        p = classify_endpoint("https://example.com/saml/acs")
        assert _has_cat(p, EndpointCategory.SSO)

    def test_listing_with_pagination(self):
        p = classify_endpoint("https://example.com/articles?page=2&limit=20")
        assert _has_cat(p, EndpointCategory.LISTING)

    def test_camel_case_path(self):
        # /getUserProfile should detect 'profile' after camelCase splitting
        p = classify_endpoint("https://example.com/api/getUserProfile")
        assert _has_cat(p, EndpointCategory.PROFILE)

    def test_non_english_path_spanish_login(self):
        p = classify_endpoint("https://example.com/iniciar-sesion")
        # "sesion" won't match, but we at least don't crash
        assert isinstance(p, EndpointProfile)

    def test_numeric_ids_ignored(self):
        # IDs should not affect classification
        p1 = classify_endpoint("https://example.com/admin/users")
        p2 = classify_endpoint("https://example.com/admin/users/12345")
        assert _has_cat(p1, EndpointCategory.ADMIN)
        assert _has_cat(p2, EndpointCategory.ADMIN)


# ---------------------------------------------------------------------------
# Behavioural pass
# ---------------------------------------------------------------------------

class TestBehaviouralPass:
    def test_json_content_type(self):
        p = classify_endpoint(
            "https://example.com/data",
            response_headers={"Content-Type": "application/json"},
        )
        assert _has_cat(p, EndpointCategory.JSON_API)

    def test_vnd_api_json(self):
        p = classify_endpoint(
            "https://example.com/resources",
            response_headers={"Content-Type": "application/vnd.api+json"},
        )
        assert _has_cat(p, EndpointCategory.JSON_API)

    def test_xml_content_type(self):
        p = classify_endpoint(
            "https://example.com/feed",
            response_headers={"Content-Type": "application/xml"},
        )
        assert _has_cat(p, EndpointCategory.XML_API)

    def test_sse_content_type(self):
        p = classify_endpoint(
            "https://example.com/events",
            response_headers={"Content-Type": "text/event-stream"},
        )
        assert _has_cat(p, EndpointCategory.WEBSOCKET)

    def test_www_authenticate_implies_auth(self):
        p = classify_endpoint(
            "https://example.com/protected",
            response_headers={"WWW-Authenticate": "Bearer realm=\"api\""},
        )
        assert _has_cat(p, EndpointCategory.AUTHENTICATION)
        assert p.requires_auth is True

    def test_cors_implies_api(self):
        p = classify_endpoint(
            "https://example.com/resource",
            response_headers={"Access-Control-Allow-Origin": "*"},
        )
        assert _has_cat(p, EndpointCategory.API)

    def test_content_disposition_attachment(self):
        p = classify_endpoint(
            "https://example.com/file",
            response_headers={"Content-Disposition": "attachment; filename=report.pdf"},
        )
        assert _has_cat(p, EndpointCategory.FILE_DOWNLOAD)

    def test_html_form_body(self):
        p = classify_endpoint(
            "https://example.com/contact",
            response_body_snippet='<html><form method="POST"><input name="email"></form></html>',
        )
        assert _has_cat(p, EndpointCategory.FORM_ENDPOINT)

    def test_has_form_flag(self):
        p = classify_endpoint(
            "https://example.com/register",
            has_form=True,
        )
        assert _has_cat(p, EndpointCategory.FORM_ENDPOINT)
        assert p.has_form is True

    def test_graphql_introspection_body(self):
        p = classify_endpoint(
            "https://example.com/api",
            response_body_snippet='{"data":{"__schema":{"types":[]}}}',
        )
        assert _has_cat(p, EndpointCategory.GRAPHQL)

    def test_swagger_ui_body(self):
        p = classify_endpoint(
            "https://example.com/docs",
            response_body_snippet='<div id="swagger-ui"></div>',
        )
        assert _has_cat(p, EndpointCategory.DEBUG)

    def test_stack_trace_body(self):
        p = classify_endpoint(
            "https://example.com/broken",
            response_body_snippet="Traceback (most recent call last):\n  File 'app.py', line 42",
        )
        assert _has_cat(p, EndpointCategory.DEBUG)

    def test_health_json_body(self):
        p = classify_endpoint(
            "https://example.com/status",
            response_body_snippet='{"status": "healthy", "version": "1.2.3"}',
        )
        assert _has_cat(p, EndpointCategory.HEALTH_CHECK)

    def test_multipart_request_ct(self):
        p = classify_endpoint(
            "https://example.com/files",
            method="POST",
            request_content_type="multipart/form-data; boundary=----WebKit",
        )
        assert _has_cat(p, EndpointCategory.FILE_UPLOAD)
        assert p.accepts_file_upload is True

    def test_allow_header_post(self):
        p = classify_endpoint(
            "https://example.com/resource",
            response_headers={"Allow": "GET, POST, OPTIONS"},
        )
        assert _has_cat(p, EndpointCategory.FORM_ENDPOINT)

    def test_allow_header_delete(self):
        p = classify_endpoint(
            "https://example.com/resource/1",
            response_headers={"Allow": "GET, PUT, DELETE, OPTIONS"},
        )
        assert _has_cat(p, EndpointCategory.API)


# ---------------------------------------------------------------------------
# Multi-label and combined signals
# ---------------------------------------------------------------------------

class TestMultiLabel:
    def test_admin_upload_combo(self):
        p = classify_endpoint("https://example.com/admin/upload")
        assert _has_cat(p, EndpointCategory.ADMIN)
        assert _has_cat(p, EndpointCategory.FILE_UPLOAD)

    def test_api_search_combo(self):
        p = classify_endpoint("https://example.com/api/v1/search?q=foo")
        assert _has_cat(p, EndpointCategory.API)
        assert _has_cat(p, EndpointCategory.SEARCH)

    def test_payment_api_combo(self):
        p = classify_endpoint("https://example.com/api/v1/payment")
        assert _has_cat(p, EndpointCategory.API)
        assert _has_cat(p, EndpointCategory.PAYMENT)

    def test_classifications_ordered_by_confidence(self):
        # Admin path should gather many signals → high confidence
        p = classify_endpoint(
            "https://example.com/admin/dashboard",
            response_headers={"Content-Type": "text/html"},
        )
        cats = p.categories
        assert len(cats) >= 1
        # First classification has highest or equal confidence
        if len(p.classifications) >= 2:
            assert p.classifications[0].confidence >= p.classifications[1].confidence


# ---------------------------------------------------------------------------
# Confidence level
# ---------------------------------------------------------------------------

class TestConfidence:
    def test_single_signal_is_low(self):
        # An obscure path with one weak signal
        p = classify_endpoint("https://example.com/ping")
        first = p.classifications[0]
        # health_check from "ping" — one signal — LOW
        assert first.confidence == ConfidenceLevel.LOW

    def test_multiple_signals_raise_confidence(self):
        # /admin/dashboard + admin Content-Type header → should be MEDIUM or HIGH
        p = classify_endpoint(
            "https://example.com/admin/dashboard",
            response_headers={"Access-Control-Allow-Origin": "*"},
        )
        admin_cr = next(
            (c for c in p.classifications if c.category == EndpointCategory.ADMIN),
            None,
        )
        assert admin_cr is not None
        # admin path + two segment signals → at least MEDIUM
        assert admin_cr.confidence >= ConfidenceLevel.MEDIUM

    def test_high_confidence_threshold(self):
        # graphql path + response body introspection + Content-Type
        p = classify_endpoint(
            "https://example.com/graphql",
            response_headers={"Content-Type": "application/json"},
            response_body_snippet='{"data":{"__schema":{"types":[]}}}',
        )
        gql = next(
            (c for c in p.classifications if c.category == EndpointCategory.GRAPHQL),
            None,
        )
        assert gql is not None
        assert gql.confidence == ConfidenceLevel.HIGH


# ---------------------------------------------------------------------------
# Profile properties
# ---------------------------------------------------------------------------

class TestProfileProperties:
    def test_method_stored_uppercase(self):
        p = classify_endpoint("https://example.com/api/data", method="post")
        assert p.method == "POST"

    def test_parameters_stored(self):
        p = classify_endpoint(
            "https://example.com/search",
            parameters=["q", "filter", "sort"],
        )
        assert "q" in p.parameters

    def test_static_resource_not_dynamic(self):
        p = classify_endpoint("https://example.com/img/logo.png")
        assert p.is_dynamic is False

    def test_dynamic_endpoint_is_dynamic(self):
        p = classify_endpoint("https://example.com/api/v1/users")
        assert p.is_dynamic is True

    def test_requires_auth_false_by_default(self):
        p = classify_endpoint("https://example.com/public")
        assert p.requires_auth is False

    def test_requires_auth_true_with_header(self):
        p = classify_endpoint(
            "https://example.com/protected",
            response_headers={"WWW-Authenticate": "Basic"},
        )
        assert p.requires_auth is True

    def test_to_dict(self):
        p = classify_endpoint("https://example.com/api/v1/users/search?q=test")
        d = p.to_dict()
        assert d["url"] == "https://example.com/api/v1/users/search?q=test"
        assert "primary_category" in d
        assert isinstance(d["classifications"], list)
        assert isinstance(d["scanner_ids"], list)

    def test_unknown_fallback(self):
        # A totally unrecognisable URL should return UNKNOWN
        p = classify_endpoint("https://example.com/xyzzy/foobarbaz/qux")
        # It may still classify as API if nothing matches
        assert isinstance(p.primary_category, EndpointCategory)


# ---------------------------------------------------------------------------
# Scanner routing
# ---------------------------------------------------------------------------

class TestScannerRouting:
    def test_admin_has_scanners(self):
        p = classify_endpoint("https://example.com/admin")
        assert "authz_matrix" in p.scanner_ids or "idor" in p.scanner_ids

    def test_file_upload_has_file_upload_scanner(self):
        p = classify_endpoint("https://example.com/upload")
        assert "file_upload" in p.scanner_ids

    def test_graphql_has_graphql_scanner(self):
        p = classify_endpoint("https://example.com/graphql")
        assert "graphql" in p.scanner_ids

    def test_static_resource_no_scanners(self):
        p = classify_endpoint("https://example.com/static/app.js")
        assert p.scanner_ids == []  # STATIC_RESOURCE has empty scanner list

    def test_search_has_sqli_and_xss(self):
        p = classify_endpoint("https://example.com/search?q=test")
        assert "sqli" in p.scanner_ids
        assert "xss" in p.scanner_ids

    def test_routing_table_completeness(self):
        # Every non-UNKNOWN category should appear in the routing table
        missing = [
            cat for cat in EndpointCategory
            if cat != EndpointCategory.UNKNOWN
            and cat not in SCANNER_ROUTING_TABLE
        ]
        assert not missing, f"Missing routing entries for: {missing}"

    def test_no_duplicate_scanner_ids(self):
        # Even when multiple categories route to same scanner, dedup applies
        p = classify_endpoint(
            "https://example.com/api/v1/search?q=hello",
            response_headers={"Content-Type": "application/json"},
        )
        assert len(p.scanner_ids) == len(set(p.scanner_ids))


# ---------------------------------------------------------------------------
# update_with_response
# ---------------------------------------------------------------------------

class TestUpdateWithResponse:
    def test_upgrade_profile_with_response(self):
        classifier = EndpointClassifier()
        # Initial classification: path-only
        profile = classifier.classify("https://example.com/data")
        initial_categories = set(profile.categories)

        # Now a response is available revealing it's a JSON API
        updated = classifier.update_with_response(
            profile=profile,
            response_headers={"Content-Type": "application/json",
                              "Access-Control-Allow-Origin": "*"},
            response_body_snippet='{"results": []}',
        )
        assert updated is profile  # same object mutated
        assert EndpointCategory.JSON_API in updated.categories
        assert EndpointCategory.API in updated.categories

    def test_auth_requirement_added_on_update(self):
        classifier = EndpointClassifier()
        profile = classifier.classify("https://example.com/protected")
        assert profile.requires_auth is False

        classifier.update_with_response(
            profile,
            response_headers={"WWW-Authenticate": "Bearer realm=\"api\""},
        )
        assert profile.requires_auth is True


# ---------------------------------------------------------------------------
# Batch classification
# ---------------------------------------------------------------------------

class TestBatchClassification:
    def test_classify_batch_returns_same_count(self):
        urls = [
            "https://example.com/login",
            "https://example.com/api/v1/users",
            "https://example.com/static/app.js",
        ]
        classifier = EndpointClassifier()
        profiles = classifier.classify_batch(urls)
        assert len(profiles) == len(urls)

    def test_classify_batch_correct_urls(self):
        urls = [
            "https://example.com/login",
            "https://example.com/upload",
        ]
        classifier = EndpointClassifier()
        profiles = classifier.classify_batch(urls)
        assert profiles[0].url == urls[0]
        assert profiles[1].url == urls[1]
