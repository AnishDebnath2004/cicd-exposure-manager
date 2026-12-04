"""
tests/test_hardening.py
Verification suite for ShieldCI Production Security Hardening:
1. SSRF Defense: Rejection of AWS/GCP metadata, localhost, and RFC1918 private subnets.
2. HTTP Security Headers: Validation of nosniff, frame denial, CSP, and permissions policies.
3. Token Versioning & Session Revocation: Instant invalidation of prior tokens upon password change.
4. Cryptographic Key Hardening: Valid token creation and verification.
"""

import os
import sys
import uuid
import asyncio
from datetime import datetime

# Ensure project root is in path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

# pyrefly: ignore [missing-import]
from fastapi import HTTPException, Request, Response
from app.core.security import (
    validate_safe_url, hash_password, verify_password,
    create_access_token, decode_access_token
)
from app.core.storage import storage
from app.main import (
    app, scan_website, test_webhook as api_test_webhook, get_current_user_optional,
    change_password, add_security_headers
)
from app.models.schemas import WebhookTestRequest
from app.models.auth_schemas import PasswordChangeRequest, UserResponse


def test_ssrf_protection():
    print("Testing SSRF Defense (validate_safe_url)...")
    
    # Cloud metadata endpoints
    safe, msg = validate_safe_url("http://169.254.169.254/latest/meta-data")
    assert not safe, "Should block AWS/GCP link-local metadata"
    assert "restricted" in msg or "SSRF" in msg

    safe, msg = validate_safe_url("http://metadata.google.internal/computeMetadata/v1/")
    assert not safe, "Should block Google cloud metadata"

    # Localhost & Loopback
    safe, msg = validate_safe_url("http://127.0.0.1:8080/admin")
    assert not safe, "Should block 127.0.0.1"

    safe, msg = validate_safe_url("http://localhost:5000/internal")
    assert not safe, "Should block localhost"

    safe, msg = validate_safe_url("http://[::1]:8080")
    assert not safe, "Should block IPv6 loopback"

    # Invalid schemes
    safe, msg = validate_safe_url("file:///etc/passwd")
    assert not safe, "Should block file:// scheme"

    safe, msg = validate_safe_url("gopher://127.0.0.1:70")
    assert not safe, "Should block gopher:// scheme"

    # Public legit domains
    safe, msg = validate_safe_url("https://example.com")
    assert safe, f"Legitimate public domain should be allowed, got: {msg}"

    print("[OK] SSRF core filter validation passed")


def test_endpoint_ssrf_enforcement():
    print("Testing SSRF enforcement on scan and webhook endpoints...")
    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)
    try:
        # 1. /api/settings/test-webhook with metadata IP
        from datetime import timezone
        admin_stub = UserResponse(id="admin-ssrf", email="debnathanish19@gmail.com", role="admin", created_at=datetime.now(timezone.utc).isoformat())
        req = WebhookTestRequest(webhook_url="http://169.254.169.254/latest/meta-data")
        try:
            loop.run_until_complete(api_test_webhook(req, admin_user=admin_stub))
            assert False, "Should raise HTTPException 400 for cloud metadata webhook"
        except HTTPException as e:
            assert e.status_code == 400
            assert "SSRF Protection" in e.detail

        # 2. /api/scan/website with loopback
        try:
            loop.run_until_complete(scan_website(url="http://127.0.0.1:8000"))
            assert False, "Should raise HTTPException 400 for loopback scan"
        except HTTPException as e:
            assert e.status_code == 400
            assert "SSRF Protection" in e.detail

        print("[OK] Endpoint SSRF enforcement passed")
    finally:
        loop.close()


def test_http_security_headers_middleware():
    print("Testing HTTP Security Response Headers...")
    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)
    try:
        scope = {
            "type": "http",
            "method": "GET",
            "path": "/",
            "headers": [],
            "query_string": b"",
            "scheme": "http"
        }
        dummy_req = Request(scope)

        async def dummy_next(request):
            return Response(content=b"OK", media_type="text/plain")

        response = loop.run_until_complete(add_security_headers(dummy_req, dummy_next))

        # Check required security headers
        assert response.headers.get("X-Content-Type-Options") == "nosniff"
        assert response.headers.get("X-Frame-Options") == "DENY"
        assert response.headers.get("X-XSS-Protection") == "1; mode=block"
        assert response.headers.get("Referrer-Policy") == "strict-origin-when-cross-origin"
        assert "geolocation=()" in response.headers.get("Permissions-Policy", "")
        assert "default-src 'self'" in response.headers.get("Content-Security-Policy", "")
        assert "frame-ancestors 'none'" in response.headers.get("Content-Security-Policy", "")

        print("[OK] HTTP Security Response Headers verified")
    finally:
        loop.close()


def test_session_revocation_on_password_change():
    print("Testing Session Token Invalidation on Password Change...")
    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)
    try:
        # 1. Create a user
        email = f"session_test_{uuid.uuid4().hex[:8]}@shieldci.io"
        pw1 = "InitialP@ssw0rd1!"
        pw_hash1, salt1 = hash_password(pw1)
        user = storage.create_user(email=email, password_hash=pw_hash1, salt=salt1)
        assert user.token_version == 1

        # 2. Issue a token for this user (version 1)
        token1 = create_access_token(user_id=user.id, email=user.email, token_version=user.token_version)

        # 3. Verify token1 resolves to user
        authenticated_user = loop.run_until_complete(get_current_user_optional(f"Bearer {token1}"))
        assert authenticated_user is not None
        assert authenticated_user.id == user.id

        # 4. User changes password
        pw2 = "UpdatedP@ssw0rd2!"
        change_req = PasswordChangeRequest(current_password=pw1, new_password=pw2)
        res = loop.run_until_complete(change_password(change_req, current_user=authenticated_user))
        assert res["status"] == "success"

        # Check in storage that token_version incremented
        updated_user = storage.get_user_by_id(user.id)
        assert updated_user.token_version == 2

        # 5. Verify the OLD token1 is NOW REJECTED (invalidated immediately!)
        stale_auth = loop.run_until_complete(get_current_user_optional(f"Bearer {token1}"))
        assert stale_auth is None, "Stale token must be revoked after password change"

        # 6. Verify NEW token with updated version is ACCEPTED
        token2 = create_access_token(user_id=user.id, email=user.email, token_version=updated_user.token_version)
        fresh_auth = loop.run_until_complete(get_current_user_optional(f"Bearer {token2}"))
        assert fresh_auth is not None
        assert fresh_auth.id == user.id

        print("[OK] Session Token Revocation on Password Change verified")
    finally:
        try:
            with storage.adapter._get_connection() as conn:
                if storage.engine_type == "postgresql":
                    with storage.adapter._get_cursor(conn) as cur:
                        cur.execute("DELETE FROM users WHERE email = %s", (email.lower(),))
                else:
                    cur = conn.cursor()
                    cur.execute("DELETE FROM users WHERE email = ?", (email.lower(),))
                conn.commit()
            storage.refresh()
        except Exception:
            pass
        loop.close()



def test_api_authorization_and_mfa_reset_enforcement(monkeypatch):
    """Verifies admin/ownership guards on settings, scans, schedules, webhook HMAC, and MFA password reset."""
    import hmac
    import hashlib
    import json
    from app.models.schemas import ScanResult, ScanSummary, TargetCategory, SourceType
    from app.core.security import generate_totp_secret

    async def asgi_call(method: str, path: str, body: bytes = b"", headers: dict = None, query: str = ""):
        raw_headers = [(b"host", b"testserver")]
        if body:
            raw_headers.append((b"content-type", b"application/json"))
        for k, v in (headers or {}).items():
            raw_headers.append((k.lower().encode("latin-1"), v.encode("latin-1")))
        scope = {
            "type": "http",
            "asgi": {"version": "3.0"},
            "http_version": "1.1",
            "method": method,
            "scheme": "http",
            "path": path,
            "query_string": query.encode("latin-1"),
            "headers": raw_headers,
        }
        sent = False
        status_code = 500
        chunks = []

        async def receive():
            nonlocal sent
            if not sent:
                sent = True
                return {"type": "http.request", "body": body, "more_body": False}
            return {"type": "http.disconnect"}

        async def send(msg):
            nonlocal status_code
            if msg["type"] == "http.response.start":
                status_code = msg["status"]
            elif msg["type"] == "http.response.body":
                chunks.append(msg.get("body", b""))

        await app(scope, receive, send)
        raw_out = b"".join(chunks).decode("utf-8", errors="ignore")
        try:
            parsed = json.loads(raw_out) if raw_out else None
        except Exception:
            parsed = raw_out
        return status_code, parsed

    def call(method, path, body_obj=None, raw_bytes=None, headers=None, query=""):
        b = raw_bytes if raw_bytes is not None else (json.dumps(body_obj).encode("utf-8") if body_obj is not None else b"")
        return asyncio.run(asgi_call(method, path, b, headers=headers, query=query))

    # 1. Create two developer users and tokens
    u1_email = f"owner_{uuid.uuid4().hex[:8]}@shieldci.io"
    u2_email = f"other_{uuid.uuid4().hex[:8]}@shieldci.io"
    pw_h, pw_s = hash_password("StrongP@ssword1!")
    u1 = storage.create_user(email=u1_email, password_hash=pw_h, salt=pw_s, role="developer")
    u2 = storage.create_user(email=u2_email, password_hash=pw_h, salt=pw_s, role="developer")
    u1_tok = create_access_token(user_id=u1.id, email=u1.email, token_version=1, role="developer")
    u2_tok = create_access_token(user_id=u2.id, email=u2.email, token_version=1, role="developer")

    # Save a private scan owned by u1 and a schedule owned by u1
    priv_scan_id = f"priv-scan-{uuid.uuid4().hex[:8]}"
    storage.save_scan(ScanResult(
        scan_id=priv_scan_id,
        target_path="owner/repo",
        repo_name="repo",
        source_type=SourceType.LOCAL,
        target_type=TargetCategory.REPOSITORY,
        user_email=u1.email,
        summary=ScanSummary(
            total_findings=0, critical_count=0, high_count=0, medium_count=0,
            low_count=0, info_count=0, pipeline_exposure_score=0.0,
            risk_grade="A+", policy_passed=True, scan_duration_seconds=0.1, scanned_files_count=1
        ),
        findings=[]
    ))
    from app.main import scheduler
    sched = scheduler.create_schedule(target="https://github.com/octocat/Hello-World", target_type=TargetCategory.REPOSITORY, user_email=u1.email)

    try:
        # Settings routes require Admin (unauthenticated -> 401, developer -> 403)
        assert call("GET", "/api/settings")[0] == 401
        assert call("PUT", "/api/settings", body_obj={"default_max_pes": 10}, headers={"Authorization": f"Bearer {u1_tok}"})[0] == 403
        assert call("POST", "/api/settings/reset", headers={"Authorization": f"Bearer {u1_tok}"})[0] == 403

        # /api/database/refresh requires authentication
        assert call("POST", "/api/database/refresh")[0] == 401

        # Single-scan endpoints enforce ownership
        assert call("GET", f"/api/scans/{priv_scan_id}")[0] == 401
        assert call("GET", f"/api/scans/{priv_scan_id}", headers={"Authorization": f"Bearer {u2_tok}"})[0] == 403
        assert call("GET", f"/api/scans/{priv_scan_id}/export", query="format=json", headers={"Authorization": f"Bearer {u2_tok}"})[0] == 403
        assert call("DELETE", f"/api/scans/{priv_scan_id}", headers={"Authorization": f"Bearer {u2_tok}"})[0] == 403
        assert call("GET", f"/api/scans/{priv_scan_id}", headers={"Authorization": f"Bearer {u1_tok}"})[0] == 200

        # Schedule endpoints enforce ownership
        assert call("POST", f"/api/schedules/{sched.id}/run", headers={"Authorization": f"Bearer {u2_tok}"})[0] == 403
        assert call("DELETE", f"/api/schedules/{sched.id}", headers={"Authorization": f"Bearer {u2_tok}"})[0] == 403
        assert call("DELETE", f"/api/schedules/{sched.id}", headers={"Authorization": f"Bearer {u1_tok}"})[0] == 200

        # MFA-enabled user cannot bypass MFA on forgot-password confirm by omitting mfa_code
        secret = generate_totp_secret()
        storage.enable_user_mfa(u1.id, secret, [])
        st_req, rdata = call("POST", "/api/auth/password/reset-request", body_obj={"email": u1.email, "role": "user"})
        assert st_req == 200
        assert rdata["mfa_required"] is True
        st_bypass, _ = call("POST", "/api/auth/password/reset-confirm", body_obj={
            "reset_token": rdata["reset_token"],
            "code": rdata["reset_code"],
            "new_password": "HijackedPassword999!",
            "confirm_password": "HijackedPassword999!"
        })
        assert st_bypass == 401

        # GitHub webhook verifies HMAC signature when GITHUB_WEBHOOK_SECRET is configured
        monkeypatch.setenv("GITHUB_WEBHOOK_SECRET", "super-webhook-secret")
        body_bytes = b'{"ref":"refs/heads/main"}'
        assert call("POST", "/api/webhook/github", raw_bytes=body_bytes)[0] == 401
        assert call("POST", "/api/webhook/github", raw_bytes=body_bytes, headers={"X-Hub-Signature-256": "sha256=deadbeef"})[0] == 403
        good_sig = "sha256=" + hmac.new(b"super-webhook-secret", body_bytes, hashlib.sha256).hexdigest()
        st_ok, ok_data = call("POST", "/api/webhook/github", raw_bytes=body_bytes, headers={"X-Hub-Signature-256": good_sig})
        assert st_ok == 200
        assert ok_data["status"] == "ignored"
    finally:
        storage.delete_scan(priv_scan_id)
        try:
            with storage.adapter._get_connection() as conn:
                if storage.engine_type == "postgresql":
                    with storage.adapter._get_cursor(conn) as cur:
                        cur.execute("DELETE FROM users WHERE id IN (%s, %s)", (u1.id, u2.id))
                else:
                    cur = conn.cursor()
                    cur.execute("DELETE FROM users WHERE id IN (?, ?)", (u1.id, u2.id))
                conn.commit()
        except Exception:
            pass


def test_critical_flaws_remediated(monkeypatch, tmp_path):
    """Regression suite covering all 5 Critical Flaw remediations."""
    import hashlib
    from app.config import settings
    from app.core.security import decode_password_reset_token, create_password_reset_token
    from app.core.repo_fetcher import RepoFetcher
    from app.core.github_service import GitHubService
    from app.models.auth_schemas import PasswordResetRequest, PasswordResetConfirmRequest
    from app.models.schemas import AIRemediationRequest, Finding, FindingCategory, SeverityLevel, ScanResult, ScanSummary, SourceType, TargetCategory
    from app.main import request_password_reset, confirm_password_reset, generate_ai_remediation

    # 1. Offline reset PIN cracking & single-use / 5-attempt lockout & prod 503 check
    email = f"crit_reset_{uuid.uuid4().hex[:8]}@shieldci.io"
    pw_h, pw_s = hash_password("InitialResetPass#1!")
    user = storage.create_user(email=email, password_hash=pw_h, salt=pw_s, role="developer")
    try:
        reset_res = asyncio.run(request_password_reset(PasswordResetRequest(email=email, role="user")))
        claims = decode_password_reset_token(reset_res.reset_token)
        assert claims is not None and claims.get("jti")
        plain_sha256 = hashlib.sha256(reset_res.reset_code.encode("utf-8")).hexdigest()
        assert claims["code_hash"] != plain_sha256, "Reset code digest must use server-secret HMAC, not unsalted SHA-256"

        # Exceed 5 invalid attempts -> 429 lockout even if 6th uses correct code
        for _ in range(5):
            try:
                asyncio.run(confirm_password_reset(PasswordResetConfirmRequest(
                    reset_token=reset_res.reset_token,
                    code="999999" if reset_res.reset_code != "999999" else "000000",
                    new_password="NewPassword#99!",
                    confirm_password="NewPassword#99!"
                )))
                assert False
            except HTTPException as he:
                assert he.status_code in (400, 429)

        try:
            asyncio.run(confirm_password_reset(PasswordResetConfirmRequest(
                reset_token=reset_res.reset_token,
                code=reset_res.reset_code,
                new_password="NewPassword#99!",
                confirm_password="NewPassword#99!"
            )))
            assert False, "Locked-out reset token must not succeed after 5 failures"
        except HTTPException as he:
            assert he.status_code == 429

        # Fresh token single-use consumption
        reset_res2 = asyncio.run(request_password_reset(PasswordResetRequest(email=email, role="user")))
        conf2 = asyncio.run(confirm_password_reset(PasswordResetConfirmRequest(
            reset_token=reset_res2.reset_token,
            code=reset_res2.reset_code,
            new_password="NewPassword#88!",
            confirm_password="NewPassword#88!"
        )))
        assert conf2.status == "success"
        # Same token replay must fail even if version hadn't prevented it
        try:
            asyncio.run(confirm_password_reset(PasswordResetConfirmRequest(
                reset_token=reset_res2.reset_token,
                code=reset_res2.reset_code,
                new_password="ReplayPassword#77!",
                confirm_password="ReplayPassword#77!"
            )))
            assert False
        except HTTPException as he:
            assert he.status_code in (400, 429)

        # In production without PYTEST_CURRENT_TEST and without SMTP_HOST -> fails closed (503)
        monkeypatch.delenv("PYTEST_CURRENT_TEST", raising=False)
        monkeypatch.delenv("SMTP_HOST", raising=False)
        monkeypatch.setattr(settings, "APP_ENV", "production")
        monkeypatch.setattr(settings, "IS_SERVERLESS", True)
        try:
            asyncio.run(request_password_reset(PasswordResetRequest(email=email, role="user")))
            assert False, "Production reset without SMTP_HOST should fail closed with 503"
        except HTTPException as he:
            assert he.status_code == 503
    finally:
        with storage.adapter._get_connection() as conn:
            conn.cursor().execute("DELETE FROM users WHERE id = ?", (user.id,))
            conn.commit()

    # 2. Hardcoded default admin password is removed: _auto_seed_owner_admin does not seed without env password
    monkeypatch.delenv("SHIELDCI_ADMIN_PASSWORD", raising=False)
    monkeypatch.setattr(settings, "ALLOWED_ADMIN_EMAILS", {"unconfigured_owner@shieldci.io"})
    storage._auto_seed_owner_admin()
    assert storage.get_user_by_email("unconfigured_owner@shieldci.io") is None

    # 3. Local path restriction & AI remediation path traversal confinement
    monkeypatch.delenv("PYTEST_CURRENT_TEST", raising=False)
    monkeypatch.setattr(settings, "ALLOW_LOCAL_PATHS", False)
    try:
        with RepoFetcher.prepare_scan_target(os.path.join(settings.BASE_DIR, "app")) as _:
            assert False, "Arbitrary server directory scan must be blocked"
    except ValueError as ve:
        assert "disabled" in str(ve).lower()

    # Path traversal inside generate_ai_remediation must not read files outside scan target
    secret_outside = tmp_path / "host_secret.txt"
    secret_outside.write_text("SECRET_MARKER_DO_NOT_READ=12345", encoding="utf-8")
    demo_dir = os.path.realpath(os.path.join(settings.BASE_DIR, "sample_vulnerable_repo"))
    trav_finding = Finding(
        id="f-trav",
        category=FindingCategory.SAST_VULNERABILITY,
        severity=SeverityLevel.HIGH,
        title="Path Traversal Probe",
        description="desc",
        file_path="../app/config.py",
        remediation_advice="fix"
    )
    trav_scan = ScanResult(
        scan_id=f"scan-trav-{uuid.uuid4().hex[:8]}",
        target_path=demo_dir,
        repo_name="sample_vulnerable_repo",
        source_type=SourceType.LOCAL,
        target_type=TargetCategory.REPOSITORY,
        summary=ScanSummary(
            total_findings=1, critical_count=0, high_count=1, medium_count=0,
            low_count=0, info_count=0, pipeline_exposure_score=12.0,
            risk_grade="B", policy_passed=True, scan_duration_seconds=0.1, scanned_files_count=1
        ),
        findings=[trav_finding]
    )
    storage.save_scan(trav_scan)
    try:
        ai_res = asyncio.run(generate_ai_remediation(AIRemediationRequest(scan_id=trav_scan.scan_id, finding_id="f-trav")))
        assert "SECRET_MARKER" not in (ai_res.original_code or "")
        assert "AppConfig" not in (ai_res.original_code or "")
    finally:
        storage.delete_scan(trav_scan.scan_id)

    # 4. Server GITHUB_TOKEN env var is never used as implicit fallback for PR creation
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_server_secret_should_never_leak")
    pr1 = GitHubService.open_remediation_pr(
        repo_target="octocat/demo",
        file_path="a.py",
        remediated_content="x = 1",
        finding_title="Test",
        finding_id="f1",
        github_token=None
    )
    assert pr1.success is False
    assert "token" in pr1.message.lower()
    pr2 = GitHubService.open_batch_remediation_pr(
        repo_target="octocat/demo",
        findings=[trav_finding],
        github_token=None
    )
    assert pr2.success is False
    assert "token" in pr2.message.lower()

    # 5. Frontend XSS escaping check on previously raw templates
    app_js_path = os.path.join(settings.BASE_DIR, "app", "static", "app.js")
    with open(app_js_path, "r", encoding="utf-8") as jf:
        app_js = jf.read()
    assert "${escapeHtml(f.title)}" in app_js
    assert "${escapeHtml(c.name)}" in app_js
    assert "${escapeHtml(u.email)}" in app_js
    assert "${escapeHtml(s.target)}" in app_js
    assert "ShieldCI@Admin2026!" not in app_js


if __name__ == "__main__":
    print("=" * 50)
    print(" ShieldCI Production Security Hardening Test Suite ")
    print("=" * 50)
    test_ssrf_protection()
    test_endpoint_ssrf_enforcement()
    test_http_security_headers_middleware()
    test_session_revocation_on_password_change()
    print("=" * 50)
    print(" ALL SECURITY HARDENING TESTS COMPLETED SUCCESSFULLY! ")
    print("=" * 50)
