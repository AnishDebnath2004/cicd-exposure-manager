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


def test_high_security_flaws_remediated(monkeypatch):
    """Regression suite covering all 6 High Security Flaw remediations."""
    import requests as _requests
    from starlette.requests import Request as _Request
    from app.config import settings
    from app.core.security import safe_http_get, generate_totp_code
    from app.core.repo_fetcher import RepoFetcher
    from app.core.orchestrator import ExposureOrchestrator
    from app.models.schemas import ScanRequest, ScheduleCreateRequest, TargetCategory, AutoDiscoveryResult
    from app.models.auth_schemas import UserLoginRequest, MfaPolicyUpdateRequest, MfaEnableRequest, MfaVerifyRequest, UserResponse
    from app.main import (
        trigger_scan, scan_database, scan_with_triangulation, create_schedule,
        get_client_ip, login, verify_mfa_challenge, logout,
        user_setup_mfa, user_enable_mfa, require_admin
    )

    # 1. Cross-boundary SSRF in /api/scan, /api/scan/database (prod), /triangulate, /schedules, & redirect bypass
    try:
        asyncio.run(trigger_scan(ScanRequest(target="https://169.254.169.254/repo.git", target_type=TargetCategory.REPOSITORY)))
        assert False
    except HTTPException as he:
        assert he.status_code == 400 and "SSRF" in he.detail

    try:
        asyncio.run(trigger_scan(ScanRequest(target="postgresql://u:p@169.254.169.254:5432/db", target_type=TargetCategory.DATABASE)))
        assert False
    except HTTPException as he:
        assert he.status_code == 400 and "SSRF" in he.detail

    try:
        asyncio.run(scan_with_triangulation(ScanRequest(target="https://169.254.169.254/org/repo")))
        assert False
    except HTTPException as he:
        assert he.status_code == 400

    sched_user = UserResponse(id="sched-u", email="sched@shieldci.io", role="developer", created_at=datetime.utcnow())
    try:
        asyncio.run(create_schedule(ScheduleCreateRequest(target="http://169.254.169.254/", target_type=TargetCategory.WEBSITE), current_user=sched_user))
        assert False
    except HTTPException as he:
        assert he.status_code == 400

    # Production DB scan blocks loopback without PYTEST_CURRENT_TEST
    monkeypatch.delenv("PYTEST_CURRENT_TEST", raising=False)
    monkeypatch.setattr(settings, "APP_ENV", "production")
    monkeypatch.setattr(settings, "IS_SERVERLESS", True)
    try:
        asyncio.run(scan_database(target="redis://127.0.0.1:6379"))
        assert False
    except HTTPException as he:
        assert he.status_code == 400 and "SSRF" in he.detail

    # Redirect SSRF bypass blocked by safe_http_get
    class _RedirectResp:
        status_code = 302
        headers = {"Location": "http://169.254.169.254/latest/meta-data"}
        def close(self):
            pass

    monkeypatch.setattr(_requests, "get", lambda *a, **kw: _RedirectResp())
    try:
        safe_http_get("https://example.com")
        assert False
    except ValueError as ve:
        assert "redirect" in str(ve).lower() or "SSRF" in str(ve)

    # 2. Git CLI argument injection & unsafe transport blocked
    for bad_branch in ("--upload-pack=touch /tmp/x", "-o", "main..evil", "feat;id"):
        try:
            RepoFetcher._validate_git_clone_inputs("https://github.com/octocat/Hello-World.git", branch=bad_branch)
            assert False, f"Branch '{bad_branch}' should be rejected"
        except ValueError:
            pass
    for bad_git_url in ("-oProxyCommand=id", "ext::sh -c id% ", "file:///etc/passwd"):
        try:
            RepoFetcher._validate_git_clone_inputs(bad_git_url)
            assert False, f"Git URL '{bad_git_url}' should be rejected"
        except ValueError:
            pass

    # 3. Authenticated website & database scans preserve user_email via orchestrator.run_scan
    orch = ExposureOrchestrator()
    monkeypatch.setattr(orch.web_scanner, "scan", lambda u: ([], {"url": u, "status_code": 200}))
    monkeypatch.setattr(orch.auto_discovery_engine, "discover_from_url", lambda u: AutoDiscoveryResult(
        discovered_db_targets=[], discovered_services=[], discovered_repo_url=None,
        discovered_web_targets=[u], source_files=[]
    ))
    monkeypatch.setattr(orch.database_scanner, "scan", lambda d, e=None: ([], {"engine": "postgres", "host": "db.example.com", "port": 5432}))

    web_res = orch.run_scan(ScanRequest(target="https://example.com", target_type=TargetCategory.WEBSITE, user_email="owner_web@shieldci.io"))
    assert web_res.user_email == "owner_web@shieldci.io"
    assert storage.get_scan(web_res.scan_id).user_email == "owner_web@shieldci.io"
    db_res = orch.run_scan(ScanRequest(target="postgresql://user:pass@db.example.com:5432/app", target_type=TargetCategory.DATABASE, user_email="owner_db@shieldci.io"))
    assert db_res.user_email == "owner_db@shieldci.io"
    assert storage.get_scan(db_res.scan_id).user_email == "owner_db@shieldci.io"
    storage.delete_scan(web_res.scan_id)
    storage.delete_scan(db_res.scan_id)

    # 4. Spoofable CF-Connecting-IP ignored on Vercel / non-CF deployments
    monkeypatch.setenv("VERCEL", "1")
    scope_cf = {
        "type": "http", "method": "GET", "path": "/",
        "headers": [(b"cf-connecting-ip", b"9.9.9.9"), (b"x-vercel-forwarded-for", b"198.51.100.42")],
        "query_string": b"", "scheme": "https", "client": ("10.0.0.2", 12345),
    }
    assert get_client_ip(_Request(scope_cf)) == "198.51.100.42"

    # 5 & 6. Global MFA policy enforcement, self-service MFA, login/MFA rate limits, and stateful logout
    u_email = f"high_sec_{uuid.uuid4().hex[:8]}@shieldci.io"
    u_pw = "HighSecPass#2026!"
    u_h, u_s = hash_password(u_pw)
    u = storage.create_user(email=u_email, password_hash=u_h, salt=u_s, role="developer")
    try:
        # 5 wrong logins trigger 429 lockout
        for attempt in range(5):
            try:
                asyncio.run(login(UserLoginRequest(email=u_email, password="WrongPassword!1"), http_req=_Request(scope_cf)))
                assert False
            except HTTPException as he:
                if attempt < 4:
                    assert he.status_code == 401
                else:
                    assert he.status_code == 429
        try:
            asyncio.run(login(UserLoginRequest(email=u_email, password=u_pw), http_req=_Request(scope_cf)))
            assert False, "Locked-out client should get 429 even with correct password until cleared"
        except HTTPException as he:
            assert he.status_code == 429

        storage.clear_auth_failures(f"login:198.51.100.42:{u_email}")

        # Enable enforce_all_users_mfa -> un-enrolled developer gets blocked from scans until self-enrolled
        storage.save_system_settings({"enforce_all_users_mfa": True})
        login_mandated = asyncio.run(login(UserLoginRequest(email=u_email, password=u_pw), http_req=_Request(scope_cf)))
        assert login_mandated.mfa_enrollment_required is True
        assert login_mandated.access_token is not None

        try:
            asyncio.run(trigger_scan(ScanRequest(target="./sample_vulnerable_repo", target_type=TargetCategory.REPOSITORY), current_user=login_mandated.user))
            assert False, "Un-enrolled user must be blocked when enforce_all_users_mfa=True"
        except HTTPException as he:
            assert he.status_code == 403 and "MFA" in he.detail

        # Self-service MFA enrollment unlocks protected scans
        setup_res = asyncio.run(user_setup_mfa(current_user=login_mandated.user))
        code_ok = generate_totp_code(setup_res.secret)
        asyncio.run(user_enable_mfa(MfaEnableRequest(secret=setup_res.secret, code=code_ok, recovery_codes=setup_res.recovery_codes), current_user=login_mandated.user))

        # MFA verify single-use & 5-attempt lockout
        mfa_login = asyncio.run(login(UserLoginRequest(email=u_email, password=u_pw), http_req=_Request(scope_cf)))
        assert mfa_login.mfa_required is True and mfa_login.mfa_token
        for idx in range(5):
            try:
                asyncio.run(verify_mfa_challenge(MfaVerifyRequest(mfa_token=mfa_login.mfa_token, code="000000" if code_ok != "000000" else "111111")))
                assert False
            except HTTPException as he:
                assert he.status_code in (401, 429)

        # Fresh MFA challenge succeeds once, cannot be replayed, and logout revokes JWT server-side
        mfa_login2 = asyncio.run(login(UserLoginRequest(email=u_email, password=u_pw), http_req=_Request(scope_cf)))
        fresh_tok = generate_totp_code(setup_res.secret)
        verified = asyncio.run(verify_mfa_challenge(MfaVerifyRequest(mfa_token=mfa_login2.mfa_token, code=fresh_tok)))
        assert verified.access_token
        try:
            asyncio.run(verify_mfa_challenge(MfaVerifyRequest(mfa_token=mfa_login2.mfa_token, code=fresh_tok)))
            assert False, "Consumed MFA challenge token must not replay"
        except HTTPException as he:
            assert he.status_code == 429

        assert asyncio.run(get_current_user_optional(f"Bearer {verified.access_token}")) is not None
        asyncio.run(logout(current_user=verified.user))
        assert asyncio.run(get_current_user_optional(f"Bearer {verified.access_token}")) is None
    finally:
        storage.save_system_settings({"enforce_all_users_mfa": False, "enforce_admin_mfa": False})
        with storage.adapter._get_connection() as conn:
            conn.cursor().execute("DELETE FROM users WHERE id = ?", (u.id,))
            conn.commit()


def test_zip_archive_security_limits(tmp_path):
    """#13: Verifies extract_zip_archive blocks symlinks, path traversal, and decompression bombs."""
    import stat
    import zipfile
    import pytest
    from app.core.repo_fetcher import RepoFetcher

    # 1. Symlink entry rejection
    sym_zip = tmp_path / "symlink.zip"
    with zipfile.ZipFile(sym_zip, "w") as zf:
        zinfo = zipfile.ZipInfo("evil_symlink")
        zinfo.external_attr = (stat.S_IFLNK | 0o777) << 16
        zf.writestr(zinfo, b"/etc/passwd")

    with pytest.raises(ValueError, match="symlink"):
        RepoFetcher.extract_zip_archive(str(sym_zip), dest_dir=str(tmp_path / "out_sym"))

    # 2. Path traversal entry rejection
    trav_zip = tmp_path / "traversal.zip"
    with zipfile.ZipFile(trav_zip, "w") as zf:
        zf.writestr("../escape.txt", b"pwned")

    with pytest.raises(ValueError):
        RepoFetcher.extract_zip_archive(str(trav_zip), dest_dir=str(tmp_path / "out_trav"))

    # 3. High compression-ratio decompression bomb (> 100x over > 10MB actual streamed bytes)
    bomb_zip = tmp_path / "bomb.zip"
    with zipfile.ZipFile(bomb_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("zeros.bin", b"\x00" * (12 * 1024 * 1024))

    bomb_out = tmp_path / "out_bomb"
    with pytest.raises(ValueError, match="compression ratio|decompression|bomb|exceeds"):
        RepoFetcher.extract_zip_archive(str(bomb_zip), dest_dir=str(bomb_out))
    assert not bomb_out.exists() or not any(bomb_out.iterdir())


def test_scheduler_ownership_threshold_propagation_and_cron_tick(monkeypatch):
    """#14: Verifies scheduled scans propagate owner/thresholds and cron endpoints validate auth."""
    import uuid
    import pytest
    from unittest.mock import MagicMock
    from datetime import datetime
    from fastapi import HTTPException
    from app.core.scheduler import scheduler
    from app.core.storage import storage
    from app.models.schemas import (
        ScanResult, ScanSummary, SeverityLevel, TargetCategory, SourceType
    )
    from app.models.auth_schemas import UserResponse
    from app.config import settings
    from app.main import trigger_schedule_tick, vercel_cron_schedules, health_check

    owner_email = f"sched-owner-{uuid.uuid4().hex[:8]}@example.com"
    sched = scheduler.create_schedule(
        target="./sample_vulnerable_repo",
        target_type=TargetCategory.REPOSITORY,
        interval_minutes=30,
        fail_on_severity=SeverityLevel.CRITICAL,
        max_allowed_pes=15.0,
        user_email=owner_email,
    )
    captured = {}

    def _fake_run_scan(req):
        captured["req"] = req
        return ScanResult(
            scan_id=f"sched_{uuid.uuid4().hex[:8]}",
            target_path=req.target_path or req.target or "./sample_vulnerable_repo",
            repo_name="sample_vulnerable_repo",
            source_type=SourceType.LOCAL,
            target_type=TargetCategory.REPOSITORY,
            timestamp=datetime.utcnow(),
            summary=ScanSummary(
                total_findings=0,
                pipeline_exposure_score=0.0,
                risk_grade="A+",
                policy_passed=True,
                scan_duration_seconds=0.1,
                scanned_files_count=1,
            ),
            findings=[],
            toxic_combinations=[],
        )

    orig_orch = scheduler.orchestrator
    mock_orch = MagicMock()
    mock_orch.run_scan.side_effect = _fake_run_scan
    scheduler.set_orchestrator(mock_orch)
    try:
        scheduler.run_scheduled_job(sched.id)
        assert "req" in captured
        assert captured["req"].user_email == owner_email
        assert captured["req"].fail_on_severity == SeverityLevel.CRITICAL
        assert captured["req"].max_allowed_pes == 15.0
    finally:
        scheduler.set_orchestrator(orig_orch)
        scheduler.delete_schedule(sched.id)

    # Cron endpoint authorization checks
    monkeypatch.setenv("CRON_SECRET", "super-secret-cron-token")
    tick_spy = MagicMock()
    monkeypatch.setattr(scheduler, "_check_and_run_schedules", tick_spy)

    # Unauthenticated -> 401
    with pytest.raises(HTTPException) as exc_unauth:
        asyncio.run(trigger_schedule_tick(authorization=None, current_user=None))
    assert exc_unauth.value.status_code == 401

    # Wrong bearer token -> 401
    with pytest.raises(HTTPException) as exc_wrong:
        asyncio.run(vercel_cron_schedules(authorization="Bearer wrong-token", current_user=None))
    assert exc_wrong.value.status_code == 401

    # Non-admin developer user -> 403
    dev_user = UserResponse(
        id="dev-cron-1",
        email="dev-cron@example.com",
        role="developer",
        mfa_enabled=True,
        created_at="2026-01-01T00:00:00Z",
    )
    with pytest.raises(HTTPException) as exc_dev:
        asyncio.run(trigger_schedule_tick(authorization=None, current_user=dev_user))
    assert exc_dev.value.status_code == 403

    # Valid CRON_SECRET Bearer token -> 200 & executes tick
    res_post = asyncio.run(trigger_schedule_tick(authorization="Bearer super-secret-cron-token", current_user=None))
    res_get = asyncio.run(vercel_cron_schedules(authorization="Bearer super-secret-cron-token", current_user=None))
    assert res_post["status"] == "completed" and res_post["triggered_by"] == "cron"
    assert res_get["status"] == "completed" and res_get["triggered_by"] == "cron"
    assert tick_spy.call_count == 2

    # Valid admin user -> 200 & executes tick
    admin_user = UserResponse(
        id="adm-cron-1",
        email="admin-cron@example.com",
        role="admin",
        mfa_enabled=True,
        created_at="2026-01-01T00:00:00Z",
    )
    res_adm = asyncio.run(trigger_schedule_tick(authorization=None, current_user=admin_user))
    assert res_adm["triggered_by"] == "admin"
    assert tick_spy.call_count == 3

    # Health check scheduler_mode field reflects IS_SERVERLESS
    monkeypatch.setattr(settings, "IS_SERVERLESS", True)
    health_serverless = asyncio.run(health_check())
    assert health_serverless["scheduler_mode"] == "cron"

    monkeypatch.setattr(settings, "IS_SERVERLESS", False)
    health_local = asyncio.run(health_check())
    assert health_local["scheduler_mode"] == "background_thread"


def test_production_cors_and_error_redaction(monkeypatch):
    """#15: Verifies non-wildcard production CORS defaults and internal error detail redaction."""
    from app.config import settings
    from app.main import _resolve_cors_policy, _safe_error_detail

    # Production / Vercel default CORS never uses wildcard '*'
    monkeypatch.delenv("SHIELDCI_CORS_ORIGINS", raising=False)
    monkeypatch.setenv("VERCEL", "1")
    monkeypatch.setenv("VERCEL_URL", "preview-branch.vercel.app")
    monkeypatch.setattr(settings, "APP_ENV", "production")
    monkeypatch.setattr(settings, "IS_SERVERLESS", True)

    origins, creds = _resolve_cors_policy()
    assert "*" not in origins
    assert "https://cicd-exposure-manager.vercel.app" in origins
    assert "https://preview-branch.vercel.app" in origins
    assert creds is True

    # Explicit CSV origin override works
    monkeypatch.setenv("SHIELDCI_CORS_ORIGINS", "https://sec.example.com, https://app.example.com")
    origins_custom, creds_custom = _resolve_cors_policy()
    assert origins_custom == ["https://sec.example.com", "https://app.example.com"]
    assert creds_custom is True

    # Production error detail redacts sensitive exception text
    monkeypatch.setattr(settings, "DEBUG", False)
    msg_prod = _safe_error_detail("Scan Error", RuntimeError("psycopg2://user:SecretPass123@db.internal/prod"))
    assert "SecretPass123" not in msg_prod
    assert "Internal server error" in msg_prod

    # Debug mode preserves diagnostic message
    monkeypatch.setattr(settings, "DEBUG", True)
    msg_dev = _safe_error_detail("Scan Error", RuntimeError("debug diagnostic detail"))
    assert "debug diagnostic detail" in msg_dev


def test_honest_self_scanning_and_no_hardcoded_discovery(monkeypatch):
    """#16: Verifies WebsiteScanner does not spoof self-target health and AutoDiscovery drops hardcoded fallback."""
    import requests
    from unittest.mock import MagicMock
    from app.scanners.web_scanner import WebsiteScanner
    from app.core.auto_discovery import AutoDiscoveryEngine

    # Simulate timeout/network failure when scanning ShieldCI's own domain (avoid real ISP DNS/NAT64 variance)
    monkeypatch.setattr("app.core.security.validate_safe_url", lambda *a, **kw: (True, "ok"))
    monkeypatch.setattr(
        requests.Session,
        "get",
        MagicMock(side_effect=requests.RequestException("Simulated timeout")),
    )
    monkeypatch.setattr(
        requests,
        "get",
        MagicMock(side_effect=requests.RequestException("Simulated timeout")),
    )

    scanner = WebsiteScanner()
    findings, metadata = scanner.scan("https://cicd-exposure-manager.vercel.app")
    assert metadata.get("server") != "ShieldCI-Hardened"
    assert metadata.get("status_code") != 200
    assert metadata.get("error") is not None
    assert any("Reachability" in f.title for f in findings)

    # Unrelated host whose hostname merely contains 'cicd-exposure-manager' must NOT resolve to hardcoded repo
    fake_resp = MagicMock(status_code=200, text="<html><head><title>Unrelated Fork</title></head><body>Hello</body></html>", headers={})
    monkeypatch.setattr(requests, "get", MagicMock(return_value=fake_resp))
    monkeypatch.setattr(requests.Session, "get", MagicMock(return_value=fake_resp))

    discovery = AutoDiscoveryEngine().discover_from_url("https://my-cicd-exposure-manager-fork.example.com", timeout=0.5)
    assert discovery.discovered_repo_url is None


def test_low_frontend_routing_and_ux_flaws_remediated():
    """#17 & #18: Verifies Docs preset IDs, precompiled Tailwind CSS + CSP, form wrapping, storage labels, and static routes."""
    import os
    import re
    from html.parser import HTMLParser
    from starlette.requests import Request
    from starlette.responses import Response
    from app.main import add_security_headers, serve_favicon, serve_robots

    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    html_path = os.path.join(root, "app", "static", "index.html")
    js_path = os.path.join(root, "app", "static", "app.js")
    tw_css_path = os.path.join(root, "app", "static", "tailwind.min.css")
    favicon_svg_path = os.path.join(root, "app", "static", "favicon.svg")

    html = open(html_path, encoding="utf-8").read()
    js = open(js_path, encoding="utf-8").read()

    # #17: Docs sample presets reference valid DOM IDs and domain scan triggers
    assert "getElementById('targetInput')" not in js
    assert "getElementById('webTargetInput')" not in js
    assert "document.getElementById('gitRepoUrl')" in js
    assert "document.getElementById('webTargetUrl')" in js
    assert 'data-sc-click="h_144"' in html and 'data-sc-click="h_145"' in html

    # Verify every data-sc-* handler attribute in index.html exists in SC_HANDLERS in app.js
    used_handlers = set(re.findall(r'data-sc-(?:click|change|submit|input|dragover|dragleave|drop)="(h_\d+)"', html))
    defined_handlers = set(re.findall(r'\b(h_\d+)\s*:\s*function\(', js))
    assert used_handlers, "Expected delegated data-sc-* handlers in index.html"
    assert used_handlers.issubset(defined_handlers), f"Undefined handlers: {used_handlers - defined_handlers}"

    # #18a: Precompiled static Tailwind CSS bundle replaces runtime Play CDN
    assert "https://cdn.tailwindcss.com" not in html
    assert "/static/tailwind-config.js" not in html
    assert "/static/tailwind.min.css" in html
    assert os.path.isfile(tw_css_path) and os.path.getsize(tw_css_path) > 20000
    tw_css = open(tw_css_path, encoding="utf-8").read()
    assert ".bg-surface-950" in tw_css and ".glass-card" not in tw_css

    # #18b: Every <input type="password"> sits inside a <form> and specifies autocomplete
    class _PasswordAudit(HTMLParser):
        def __init__(self):
            super().__init__()
            self.form_depth = 0
            self.violations = []

        def handle_starttag(self, tag, attrs):
            attr_map = dict(attrs)
            if tag == "form":
                self.form_depth += 1
            if tag == "input" and attr_map.get("type") == "password":
                if self.form_depth == 0 or not attr_map.get("autocomplete"):
                    self.violations.append((attr_map.get("id"), self.form_depth, attr_map.get("autocomplete")))

        def handle_endtag(self, tag):
            if tag == "form" and self.form_depth > 0:
                self.form_depth -= 1

    auditor = _PasswordAudit()
    auditor.feed(html)
    assert auditor.violations == [], f"Password inputs missing form/autocomplete: {auditor.violations}"

    # #18c: GitHub PAT checkbox copy accurately matches sessionStorage
    assert "Save token in browser (localStorage)" not in html
    assert "Save token for this browser session (sessionStorage)" in html

    # #18d: CSP tightened (no cdn.tailwindcss.com / no wide-open http: https: connect-src), plus favicon/robots & static caching
    assert os.path.isfile(favicon_svg_path)
    fav_resp = asyncio.run(serve_favicon())
    assert fav_resp.status_code == 200
    robots_body = asyncio.run(serve_robots())
    assert "Disallow: /api/" in (robots_body if isinstance(robots_body, str) else robots_body.body.decode())

    async def _ok_next(_req):
        return Response(content=b"ok", status_code=200)

    static_req = Request({"type": "http", "method": "GET", "path": "/static/tailwind.min.css", "headers": [], "query_string": b"", "scheme": "https"})
    static_resp = asyncio.run(add_security_headers(static_req, _ok_next))
    csp = static_resp.headers.get("Content-Security-Policy", "")
    assert "https://cdn.tailwindcss.com" not in csp
    assert "connect-src 'self' http: https:;" not in csp
    assert "max-age=3600" in static_resp.headers.get("Cache-Control", "")


def test_seo_discoverability_and_verification_endpoints(monkeypatch):
    """Verifies sitemap.xml, robots.txt Sitemap directive, canonical/OG/JSON-LD tags, and Search Console verification."""
    import json
    import os
    from starlette.requests import Request
    from starlette.responses import Response
    from fastapi import HTTPException
    from app.main import (
        add_security_headers, serve_robots, serve_sitemap,
        serve_dashboard, serve_google_verification_file
    )

    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    html_path = os.path.join(root, "app", "static", "index.html")
    og_img_path = os.path.join(root, "app", "static", "og-image.png")
    html_doc = open(html_path, encoding="utf-8").read()

    assert os.path.isfile(og_img_path) and os.path.getsize(og_img_path) > 1000
    assert '<link rel="canonical" href="https://cicd-exposure-manager.vercel.app/" />' in html_doc
    assert '<meta property="og:site_name" content="ShieldCI" />' in html_doc
    assert 'application/ld+json' in html_doc
    assert '"name": "ShieldCI"' in html_doc
    assert 'ShieldCI:' in html_doc

    # Default robots.txt & sitemap.xml
    monkeypatch.delenv("PUBLIC_BASE_URL", raising=False)
    robots = asyncio.run(serve_robots())
    assert "Allow: /" in robots
    assert "Disallow: /api/" in robots
    assert "Sitemap: https://cicd-exposure-manager.vercel.app/sitemap.xml" in robots

    sitemap_resp = asyncio.run(serve_sitemap())
    assert sitemap_resp.status_code == 200
    assert "application/xml" in sitemap_resp.media_type
    sitemap_body = sitemap_resp.body.decode("utf-8")
    assert "<loc>https://cicd-exposure-manager.vercel.app/</loc>" in sitemap_body

    # Custom PUBLIC_BASE_URL propagates cleanly and verification tokens are HTML-escaped
    monkeypatch.setenv("PUBLIC_BASE_URL", "https://shieldci.dev/")
    monkeypatch.setenv("GOOGLE_SITE_VERIFICATION", 'abc"123<tag>')
    monkeypatch.setenv("BING_SITE_VERIFICATION", "bing-verify-999")
    monkeypatch.setenv("GOOGLE_SITE_VERIFICATION_FILE", "googleabc12345.html")

    assert "Sitemap: https://shieldci.dev/sitemap.xml" in asyncio.run(serve_robots())
    custom_sitemap = asyncio.run(serve_sitemap()).body.decode("utf-8")
    assert "<loc>https://shieldci.dev/</loc>" in custom_sitemap

    dash_html = asyncio.run(serve_dashboard()).body.decode("utf-8")
    assert '<link rel="canonical" href="https://shieldci.dev/" />' in dash_html
    assert 'content="abc&quot;123&lt;tag&gt;"' in dash_html
    assert 'name="msvalidate.01" content="bing-verify-999"' in dash_html

    verif_body = asyncio.run(serve_google_verification_file("abc12345"))
    assert verif_body == "google-site-verification: googleabc12345.html\n"

    try:
        asyncio.run(serve_google_verification_file("wrongtoken"))
        assert False, "Mismatched verification token must return 404"
    except HTTPException as he:
        assert he.status_code == 404

    async def _ok_next(_req):
        return Response(content=b"ok", status_code=200)

    sm_req = Request({"type": "http", "method": "GET", "path": "/sitemap.xml", "headers": [], "query_string": b"", "scheme": "https"})
    sm_hdr_resp = asyncio.run(add_security_headers(sm_req, _ok_next))
    assert "max-age=3600" in sm_hdr_resp.headers.get("Cache-Control", "")


def test_ssrf_nat64_and_ipv4_mapped_ipv6(monkeypatch):
    """Verifies NAT64 (64:ff9b::/96) public hosts work while private/metadata IPv4 smuggling stays blocked."""
    import socket

    # Direct IPv6 metadata host with brackets & port is caught accurately
    safe, msg = validate_safe_url("http://[fd00:ec2::254]:80/latest/meta-data")
    assert not safe and "metadata" in msg

    def _mock_dns(ip_addr):
        monkeypatch.setattr(
            socket,
            "getaddrinfo",
            lambda host, port, family=0, type=0: [(socket.AF_INET6, socket.SOCK_STREAM, 6, "", (ip_addr, port or 443, 0, 0))],
        )

    # 1. Public IPv4 synthesized over DNS64/NAT64 (github.com 20.207.73.82 -> 64:ff9b::14cf:4952)
    _mock_dns("64:ff9b::14cf:4952")
    safe, msg = validate_safe_url("https://github.com/AnishDebnath2004/cicd-exposure-manager")
    assert safe, f"Public NAT64 host should be allowed, got: {msg}"

    # 2. NAT64 smuggling loopback, link-local metadata, or RFC1918 private IPs MUST stay blocked
    for evil_ip in ("64:ff9b::7f00:1", "64:ff9b::a9fe:a9fe", "64:ff9b::a00:1", "64:ff9b:1::14cf:4952"):
        _mock_dns(evil_ip)
        safe, _ = validate_safe_url("https://rebind.example.com")
        assert not safe, f"NAT64 smuggled/local-use IP {evil_ip} must be blocked"

    # 3. IPv4-mapped IPv6 & 6to4 smuggling checks
    _mock_dns("::ffff:93.184.216.34")
    safe, msg = validate_safe_url("https://example.org")
    assert safe, f"Public IPv4-mapped IPv6 should be allowed, got: {msg}"

    for mapped_evil in ("::ffff:127.0.0.1", "::ffff:169.254.169.254", "::ffff:10.0.0.5", "2002:a9fe:a9fe::1", "2002:7f00:1::1"):
        _mock_dns(mapped_evil)
        safe, _ = validate_safe_url("https://rebind.example.com")
        assert not safe, f"Smuggled IPv6 {mapped_evil} must be blocked"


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
