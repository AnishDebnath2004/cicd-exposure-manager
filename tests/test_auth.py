"""
tests/test_auth.py
Verification suite for Email Signup, Login, and Session Security in ShieldCI.
"""

import os
import sys
import asyncio
import urllib.parse
from unittest.mock import patch

# Ensure root dir is in sys.path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

# pyrefly: ignore [missing-import]
from fastapi import HTTPException
from app.config import settings
from app.models.auth_schemas import (
    UserSignupRequest, UserLoginRequest, EmailVerificationConfirmRequest, EmailVerificationResendRequest,
    PasswordResetRequest, PasswordResetConfirmRequest
)
from app.core.security import (
    hash_password, verify_password, create_access_token, decode_access_token
)
from app.core.storage import storage
from app.main import (
    signup, login, confirm_email_verification, resend_email_verification,
    request_password_reset, confirm_password_reset,
    get_my_profile, get_current_user, get_current_user_optional, health_check
)


def test_password_hashing_and_verification():
    print("Testing password hashing & verification...")
    password = "SuperSecretPassword123!"
    hash_val, salt = hash_password(password)
    
    assert hash_val is not None and len(hash_val) == 64
    assert salt is not None and len(salt) == 32
    assert verify_password(password, hash_val, salt) is True
    assert verify_password("WrongPassword!", hash_val, salt) is False
    print("[OK] Password hashing with PBKDF2-HMAC-SHA256 passed")


def test_token_creation_and_decoding():
    print("Testing token signing & validation...")
    user_id = "test-user-uuid-123"
    email = "security.engineer@shieldci.local"
    
    token = create_access_token(user_id=user_id, email=email, expires_seconds=3600)
    assert token is not None and len(token.split(".")) == 3
    
    claims = decode_access_token(token)
    assert claims is not None
    assert claims["sub"] == user_id
    assert claims["email"] == email
    
    # Test Bearer header parsing
    claims_bearer = decode_access_token(f"Bearer {token}")
    assert claims_bearer is not None
    assert claims_bearer["sub"] == user_id
    
    # Test invalid / tampered token
    tampered = token[:-4] + "abcd"
    assert decode_access_token(tampered) is None
    print("[OK] Cryptographic HMAC-SHA256 tokens passed")


def _cleanup_test_user(email: str):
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
    except Exception as e:
        print(f"Warning during auth cleanup: {e}")


def test_user_signup_and_login_flow():
    print("Testing user signup, first-login email confirmation, duplicate prevention, and login flow...")
    test_email = f"dev_{os.urandom(4).hex()}@shieldci.io"
    test_password = "StrongPassword2026!"

    try:
        # 1. Sign Up creates unverified account and requires email confirmation (no immediate JWT)
        signup_req = UserSignupRequest(
            email=test_email,
            password=test_password,
            full_name="Alex River",
            organization="CloudSec Ops"
        )
        auth_resp = asyncio.run(signup(signup_req))
        assert auth_resp.access_token is None
        assert auth_resp.email_verification_required is True
        assert auth_resp.verification_token is not None
        assert auth_resp.user is not None
        assert auth_resp.user.email == test_email.lower()
        assert auth_resp.user.full_name == "Alex River"
        assert auth_resp.user.organization == "CloudSec Ops"
        assert auth_resp.user.email_verified is False
        print(f"[OK] Sign up created unverified account awaiting confirmation for {test_email}")

        # Defense-in-depth: even if a token were constructed for an unverified user, Bearer auth must reject it
        forged_unverified_tok = create_access_token(
            user_id=auth_resp.user.id, email=auth_resp.user.email, token_version=1, role="developer"
        )
        assert asyncio.run(get_current_user_optional(f"Bearer {forged_unverified_tok}")) is None

        # 2. Duplicate Signup Rejection
        try:
            asyncio.run(signup(signup_req))
            assert False, "Duplicate signup should have failed with 409"
        except HTTPException as e:
            assert e.status_code == 409
        print("[OK] Duplicate signup rejected (409 Conflict)")

        # 3. Invalid Login (Wrong Password) must be rejected with 401 before confirmation flow
        bad_login_req = UserLoginRequest(email=test_email, password="WrongPassword999")
        try:
            asyncio.run(login(bad_login_req))
            assert False, "Bad login should have failed with 401"
        except HTTPException as e:
            assert e.status_code == 401
        print("[OK] Invalid login rejected (401 Unauthorized)")

        # 4. First Login before confirmation triggers confirmation mail challenge (no JWT yet)
        login_req = UserLoginRequest(email=test_email, password=test_password)
        first_login_resp = asyncio.run(login(login_req))
        assert first_login_resp.access_token is None
        assert first_login_resp.email_verification_required is True
        assert first_login_resp.verification_token is not None
        assert first_login_resp.verification_code is not None
        assert first_login_resp.verification_link is not None
        print("[OK] First login prior to verification blocked with confirmation email challenge")

        # Action isolation: challenge token from JSON cannot be swapped in as a link token
        try:
            asyncio.run(confirm_email_verification(
                EmailVerificationConfirmRequest(token=first_login_resp.verification_token)
            ))
            assert False, "Code challenge token must not be accepted as a link token"
        except HTTPException as e:
            assert e.status_code == 400

        # First login prior to confirmation must remain blocked repeatedly until confirmed
        second_unverified_login = asyncio.run(login(login_req))
        assert second_unverified_login.access_token is None
        assert second_unverified_login.email_verification_required is True

        # Forgot-password reset on an unverified account updates password without bypassing email confirmation
        reset_req = asyncio.run(request_password_reset(PasswordResetRequest(email=test_email)))
        reset_confirm = asyncio.run(confirm_password_reset(PasswordResetConfirmRequest(
            reset_token=reset_req.reset_token,
            code=reset_req.reset_code,
            new_password=test_password,
            confirm_password=test_password,
        )))
        assert reset_confirm.access_token is None
        still_unverified = storage.get_user_by_email(test_email)
        assert still_unverified is not None and still_unverified["email_verified"] is False

        # Re-issue fresh verification token after password update bumped token_version
        login_before_verify = asyncio.run(login(login_req))
        assert login_before_verify.access_token is None
        assert login_before_verify.email_verification_required is True

        # Wrong 6-digit code must be rejected with 400
        try:
            asyncio.run(confirm_email_verification(
                EmailVerificationConfirmRequest(
                    verification_token=login_before_verify.verification_token,
                    code="000000" if login_before_verify.verification_code != "000000" else "999999",
                )
            ))
            assert False, "Incorrect confirmation code should fail"
        except HTTPException as e:
            assert e.status_code == 400

        # 5. Confirm email using the 6-digit confirmation code -> verified & signed in
        confirm_resp = asyncio.run(confirm_email_verification(
            EmailVerificationConfirmRequest(
                verification_token=login_before_verify.verification_token,
                code=login_before_verify.verification_code,
            )
        ))
        assert confirm_resp.access_token is not None
        assert confirm_resp.email_verification_required is False
        assert confirm_resp.user is not None
        assert confirm_resp.user.email_verified is True
        print("[OK] Email confirmed via 6-digit confirmation code")

        # 6. Subsequent Login succeeds directly without requiring email confirmation again
        login_resp = asyncio.run(login(login_req))
        assert login_resp.access_token is not None
        assert login_resp.email_verification_required is False
        assert login_resp.user.email == test_email.lower()
        assert login_resp.user.email_verified is True
        print("[OK] Subsequent login successful with verified credentials")

        # 7. Session Verification (/api/auth/me)
        user_me = asyncio.run(get_my_profile(current_user=login_resp.user))
        assert user_me.email == test_email.lower()
        assert user_me.id == login_resp.user.id
        print("[OK] Current user session verification passed")
    finally:
        _cleanup_test_user(test_email)


def test_confirmation_link_resend_and_smtp_dispatch():
    print("Testing clickable confirmation link, single-use replay protection, resend, and SMTP dispatch...")
    test_email = f"link_{os.urandom(4).hex()}@shieldci.io"
    smtp_fail_email = f"smtpfail_{os.urandom(4).hex()}@shieldci.io"
    pw = "LinkVerifyPass2026!"

    try:
        # 1. Signup -> Resend -> Clickable Confirmation Link
        signup_resp = asyncio.run(signup(UserSignupRequest(email=test_email, password=pw, full_name="Link Tester")))
        assert signup_resp.email_verification_required is True
        assert signup_resp.verification_token is not None

        resend_resp = asyncio.run(resend_email_verification(
            EmailVerificationResendRequest(verification_token=signup_resp.verification_token)
        ))
        assert resend_resp.email_verification_required is True
        assert resend_resp.verification_link is not None and "?verify_email=" in resend_resp.verification_link

        parsed = urllib.parse.urlparse(resend_resp.verification_link)
        link_token = urllib.parse.parse_qs(parsed.query)["verify_email"][0]

        link_confirm = asyncio.run(confirm_email_verification(
            EmailVerificationConfirmRequest(token=link_token)
        ))
        assert link_confirm.access_token is not None
        assert link_confirm.user is not None and link_confirm.user.email_verified is True

        # Single-use link replay must be rejected
        try:
            asyncio.run(confirm_email_verification(EmailVerificationConfirmRequest(token=link_token)))
            assert False, "Replayed confirmation link should fail"
        except HTTPException as e:
            assert e.status_code == 400

        # 2. Verify SMTP dispatch hides code/link from JSON and rolls back on SMTP error
        sent_emails = []
        with patch.dict(os.environ, {"SMTP_HOST": "smtp.example.test", "SHIELDCI_ALLOW_DEMO_RESET_CODE": "false"}):
            def _fake_smtp(to_email, code, link, label):
                sent_emails.append((to_email, code, link, label))

            with patch("app.main._send_confirmation_email", side_effect=_fake_smtp):
                smtp_user_email = f"smtpok_{os.urandom(4).hex()}@shieldci.io"
                try:
                    prod_signup = asyncio.run(signup(UserSignupRequest(email=smtp_user_email, password=pw)))
                    assert prod_signup.access_token is None
                    assert prod_signup.email_verification_required is True
                    assert prod_signup.verification_code is None
                    assert prod_signup.verification_link is None
                    assert len(sent_emails) == 1
                    assert sent_emails[0][0] == smtp_user_email.lower()
                    assert len(sent_emails[0][1]) == 6
                    assert "?verify_email=" in sent_emails[0][2]
                finally:
                    _cleanup_test_user(smtp_user_email)

            # SMTP failure during signup rolls back user creation instead of leaving orphan unverified user
            with patch("app.main._send_confirmation_email", side_effect=RuntimeError("SMTP connection refused")):
                try:
                    asyncio.run(signup(UserSignupRequest(email=smtp_fail_email, password=pw)))
                    assert False, "SMTP send failure should raise 502"
                except HTTPException as e:
                    assert e.status_code == 502
                assert storage.get_user_by_email(smtp_fail_email) is None

        # 3. Verify frontend UI elements & handlers exist for email confirmation
        static_dir = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "app", "static")
        with open(os.path.join(static_dir, "index.html"), "r", encoding="utf-8") as f:
            html_src = f.read()
        with open(os.path.join(static_dir, "app.js"), "r", encoding="utf-8") as f:
            js_src = f.read()
        for dom_id in ("emailVerifyForm", "emailVerifyCodeInput", "emailVerifySubmitBtn", "emailVerifyResendBtn"):
            assert f'id="{dom_id}"' in html_src
        for fn_name in ("openEmailVerificationModal", "handleEmailVerificationSubmit", "resendVerificationEmail", "handleVerifyEmailLinkOnLoad"):
            assert fn_name in js_src
        print("[OK] Confirmation link, single-use replay protection, SMTP dispatch & UI checks passed")
    finally:
        _cleanup_test_user(test_email)
        _cleanup_test_user(smtp_fail_email)



def test_auth_feature_in_health():
    print("Testing user_authentication feature flag in health check...")
    health = asyncio.run(health_check())
    assert health["features"].get("user_authentication") is True
    print("[OK] Health check feature flag verified")


if __name__ == "__main__":
    os.environ.setdefault("SHIELDCI_ALLOW_DEMO_RESET_CODE", "true")
    print("==================================================")
    print(" ShieldCI Authentication & Security Test Suite ")
    print("==================================================")
    test_password_hashing_and_verification()
    test_token_creation_and_decoding()
    test_user_signup_and_login_flow()
    test_confirmation_link_resend_and_smtp_dispatch()
    test_auth_feature_in_health()
    print("==================================================")
    print(" ALL AUTHENTICATION TESTS COMPLETED SUCCESSFULLY! ")
    print("==================================================")
