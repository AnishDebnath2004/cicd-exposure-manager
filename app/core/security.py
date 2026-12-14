"""
app/core/security.py
Cryptographic security primitives, password hashing, and token signing for ShieldCI.
Uses standard Python hashlib & hmac for robust, zero-dependency, cross-platform security.
"""

from __future__ import annotations

import os
import hmac
import base64
import hashlib
import json
import secrets
import string
import time
import socket
import struct
import ipaddress
import sys
from urllib.parse import urlparse, urljoin
from typing import Optional, Tuple, Dict, Any, List, Union

# pyrefly: ignore [missing-import]
from fastapi import Header, HTTPException, status
from app.models.auth_schemas import UserResponse


# Secret key for HMAC token signing
def _resolve_secret_key() -> str:
    env_secret = os.getenv("SHIELDCI_SECRET_KEY")
    if env_secret and env_secret.strip():
        return env_secret.strip()

    # In production or local development without explicit secret key, generate and persist a secure key
    data_dir = os.getenv(
        "SHIELDCI_DATA_DIR",
        os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data")
    )
    secret_file = os.path.join(data_dir, ".shieldci_secret")
    try:
        if os.path.isfile(secret_file):
            with open(secret_file, "r", encoding="utf-8") as f:
                saved = f.read().strip()
                if saved:
                    return saved
        os.makedirs(data_dir, exist_ok=True)
        gen_secret = secrets.token_hex(32)
        with open(secret_file, "w", encoding="utf-8") as f:
            f.write(gen_secret)
        return gen_secret
    except Exception:
        pass

    # Deterministic fallback WITHOUT container HOSTNAME so serverless instances share signing keys.
    # Always configure SHIELDCI_SECRET_KEY in production deployments.
    if os.getenv("VERCEL") or os.getenv("AWS_LAMBDA_FUNCTION_NAME") or os.getenv("APP_ENV", "").lower() == "production":
        print(
            "[SHIELDCI SECURITY WARNING] SHIELDCI_SECRET_KEY is not set; using derived project key. "
            "Configure SHIELDCI_SECRET_KEY in your environment variables.",
            file=sys.stderr,
        )
    project_seed = (
        os.getenv("VERCEL_PROJECT_ID")
        or os.getenv("VERCEL_GIT_REPO_ID")
        or os.getenv("RENDER_SERVICE_ID")
        or os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    )
    host_context = f"shieldci_token_secret_{project_seed}_{os.name}"
    return hashlib.sha256(host_context.encode("utf-8")).hexdigest()


SECRET_KEY = _resolve_secret_key()

HASH_ITERATIONS = 200_000


def hash_password(password: str, salt: Optional[str] = None) -> Tuple[str, str]:
    """
    Hashes a password using PBKDF2-HMAC-SHA256 with a unique cryptographic salt.
    Returns (hex_digest, salt_hex).
    """
    if not salt:
        salt_bytes = secrets.token_bytes(16)
        salt = salt_bytes.hex()
    else:
        salt_bytes = bytes.fromhex(salt)

    key = hashlib.pbkdf2_hmac(
        'sha256',
        password.encode('utf-8'),
        salt_bytes,
        HASH_ITERATIONS
    )
    return key.hex(), salt


def verify_password(password: str, stored_hash: str, salt: str) -> bool:
    """
    Verifies a plain password against the stored PBKDF2 hash using constant-time comparison.
    """
    new_hash, _ = hash_password(password, salt=salt)
    return hmac.compare_digest(new_hash, stored_hash)


def _b64_url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode('utf-8').rstrip('=')


def _b64_url_decode(data: str) -> bytes:
    padding = '=' * (4 - (len(data) % 4)) if len(data) % 4 != 0 else ''
    return base64.urlsafe_b64decode((data + padding).encode('utf-8'))


def create_access_token(user_id: str, email: str, token_version: int = 1, expires_seconds: int = 7 * 86400, role: Optional[str] = None) -> str:
    """
    Generates a cryptographically signed Bearer token containing user claims, role, token_version, and expiration.
    Format: header_b64.payload_b64.signature_b64
    """
    now = int(time.time())
    header = {"alg": "HS256", "typ": "JWT"}
    payload = {
        "sub": user_id,
        "email": email,
        "role": role,
        "ver": token_version,
        "iat": now,
        "exp": now + expires_seconds
    }

    header_b64 = _b64_url_encode(json.dumps(header, separators=(',', ':')).encode('utf-8'))
    payload_b64 = _b64_url_encode(json.dumps(payload, separators=(',', ':')).encode('utf-8'))
    signing_input = f"{header_b64}.{payload_b64}".encode('utf-8')

    signature = hmac.new(SECRET_KEY.encode('utf-8'), signing_input, hashlib.sha256).digest()
    signature_b64 = _b64_url_encode(signature)

    return f"{header_b64}.{payload_b64}.{signature_b64}"


def decode_access_token(token: str) -> Optional[Dict[str, Any]]:
    """
    Decodes and validates a signed access token.
    Returns the claims dict if valid and non-expired; otherwise None.
    """
    if not token or not isinstance(token, str):
        return None

    # Handle Bearer prefix if passed directly
    if token.lower().startswith("bearer "):
        token = token[7:].strip()

    parts = token.split(".")
    if len(parts) != 3:
        return None

    header_b64, payload_b64, signature_b64 = parts
    signing_input = f"{header_b64}.{payload_b64}".encode('utf-8')

    expected_sig = hmac.new(SECRET_KEY.encode('utf-8'), signing_input, hashlib.sha256).digest()
    expected_sig_b64 = _b64_url_encode(expected_sig)

    if not hmac.compare_digest(signature_b64, expected_sig_b64):
        return None

    try:
        payload_bytes = _b64_url_decode(payload_b64)
        claims = json.loads(payload_bytes.decode('utf-8'))
        
        # Check expiration
        exp = claims.get("exp")
        if exp and int(time.time()) > int(exp):
            return None

        return claims
    except Exception:
        return None


def validate_safe_url(url: str, allow_private: Optional[bool] = None) -> Tuple[bool, str]:
    """
    Validates a target URL against Server-Side Request Forgery (SSRF).
    Guarantees that outbound HTTP requests cannot target:
    - Cloud metadata (169.254.169.254, fd00:ec2::254, metadata.google.internal)
    - Local loopback (127.0.0.0/8, ::1, localhost)
    - Private networks (RFC1918 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, fc00::/7)
    - Link-local, multicast, or unspecified IP addresses
    """
    if allow_private is None:
        allow_private = os.getenv("SHIELDCI_ALLOW_PRIVATE_TARGETS", "").lower() in ("true", "1", "yes")

    if not url or not isinstance(url, str):
        return False, "Target URL cannot be empty."

    try:
        parsed = urlparse(url.strip())
    except Exception as e:
        return False, f"Malformed URL: {str(e)}"

    if parsed.scheme.lower() not in ("http", "https"):
        return False, f"Unsupported URL scheme '{parsed.scheme}'. Only http and https are allowed."

    hostname = parsed.hostname
    if not hostname:
        return False, "URL missing valid hostname."

    port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
    return validate_safe_host(hostname, allow_private=allow_private, port=port)


_NAT64_WELL_KNOWN_NET = ipaddress.IPv6Network("64:ff9b::/96")


def _check_single_ip_safety(
    candidate_ip: Union[ipaddress.IPv4Address, ipaddress.IPv6Address],
    resolved_str: str,
    allow_private: bool,
    allow_loopback: bool,
) -> Optional[str]:
    if candidate_ip.is_link_local:
        return f"Target resolves to link-local/cloud metadata IP {resolved_str} (SSRF Protection)."
    if not allow_private and not allow_loopback and candidate_ip.is_loopback:
        return f"Target resolves to loopback IP {resolved_str} (SSRF Protection)."
    if not allow_private and candidate_ip.is_private and not (allow_loopback and candidate_ip.is_loopback):
        return f"Target resolves to private network IP {resolved_str} (SSRF Protection)."
    if candidate_ip.is_multicast or candidate_ip.is_reserved or candidate_ip.is_unspecified:
        return f"Target resolves to non-routable IP {resolved_str} (SSRF Protection)."
    return None


def _validate_resolved_ip(ip_str: str, allow_private: bool, allow_loopback: bool) -> Optional[str]:
    """
    Validates a resolved IP address against SSRF, safely unwrapping RFC 6052 NAT64 (64:ff9b::/96),
    IPv4-mapped (::ffff:0:0/96), 6to4, and Teredo addresses so public NAT64 destinations work
    while smuggled private/loopback/metadata IPv4 targets remain blocked.
    """
    ip_obj = ipaddress.ip_address(ip_str)
    candidates: List[Union[ipaddress.IPv4Address, ipaddress.IPv6Address]] = []

    if isinstance(ip_obj, ipaddress.IPv6Address):
        if ip_obj.ipv4_mapped is not None:
            candidates.append(ip_obj.ipv4_mapped)
        elif ip_obj in _NAT64_WELL_KNOWN_NET:
            candidates.append(ipaddress.IPv4Address(int(ip_obj) & 0xFFFFFFFF))
        else:
            candidates.append(ip_obj)
            if ip_obj.sixtofour is not None:
                candidates.append(ip_obj.sixtofour)
            if ip_obj.teredo is not None:
                candidates.extend(ip_obj.teredo)
    else:
        candidates.append(ip_obj)

    for cand in candidates:
        err = _check_single_ip_safety(cand, ip_str, allow_private, allow_loopback)
        if err:
            return err
    return None


def validate_safe_host(
    hostname: str,
    allow_private: Optional[bool] = None,
    allow_loopback: bool = False,
    port: int = 80
) -> Tuple[bool, str]:
    """
    Validates a target host or IP against Server-Side Request Forgery (SSRF) and intranet scanning.
    Guarantees outbound connections cannot target cloud metadata, unroutable IPs, or forbidden private subnets.
    """
    if allow_private is None:
        allow_private = os.getenv("SHIELDCI_ALLOW_PRIVATE_TARGETS", "").lower() in ("true", "1", "yes")

    if not hostname or not isinstance(hostname, str):
        return False, "Target host cannot be empty."

    raw_host = hostname.strip().lower()
    if raw_host.startswith("["):
        hostname_clean = raw_host[1:].split("]", 1)[0]
    elif raw_host.count(":") == 1:
        hostname_clean = raw_host.split(":", 1)[0]
    else:
        hostname_clean = raw_host

    if not hostname_clean:
        return False, "Invalid host format."

    # Cloud metadata is ALWAYS rejected unconditionally
    metadata_hosts = (
        "169.254.169.254", "metadata.google.internal",
        "instance-data", "metadata", "fd00:ec2::254"
    )
    if hostname_clean in metadata_hosts or hostname_clean.endswith(".internal"):
        return False, f"Target '{hostname_clean}' is a restricted cloud metadata host (SSRF Protection)."

    if not allow_private and not allow_loopback:
        if hostname_clean in ("localhost", "127.0.0.1", "::1", "0.0.0.0"):
            return False, f"Target '{hostname_clean}' is a restricted host (SSRF Protection)."

    try:
        addr_info = socket.getaddrinfo(hostname_clean, port, socket.AF_UNSPEC, socket.SOCK_STREAM)
    except socket.gaierror as e:
        return False, f"Unable to resolve hostname '{hostname_clean}': {str(e)}"
    except Exception as e:
        return False, f"DNS resolution error for '{hostname_clean}': {str(e)}"

    for entry in addr_info:
        ip_str = entry[4][0]
        try:
            err = _validate_resolved_ip(ip_str, bool(allow_private), bool(allow_loopback))
            if err:
                return False, err
        except ValueError:
            return False, f"Invalid IP address resolved: {ip_str}"

    return True, "Target host validated successfully."


def safe_http_get(
    url: str,
    *,
    allow_private: Optional[bool] = None,
    max_redirects: int = 5,
    verify: bool = True,
    **kwargs
):
    """
    Executes an HTTP GET request while preventing SSRF redirect bypasses by
    disabling automatic redirects and validating every redirect hop with validate_safe_url().
    """
    import requests

    current_url = url
    is_safe, msg = validate_safe_url(current_url, allow_private=allow_private)
    if not is_safe:
        raise ValueError(f"SSRF Protection: {msg}")

    kwargs.pop("allow_redirects", None)
    kwargs.pop("verify", None)

    for _ in range(max_redirects + 1):
        resp = requests.get(current_url, allow_redirects=False, verify=verify, **kwargs)
        if resp.status_code in (301, 302, 303, 307, 308):
            location = resp.headers.get("Location")
            if not location:
                return resp
            next_url = urljoin(current_url, location.strip())
            hop_safe, hop_msg = validate_safe_url(next_url, allow_private=allow_private)
            if not hop_safe:
                try:
                    resp.close()
                except Exception:
                    pass
                raise ValueError(f"SSRF Protection blocked redirect target: {hop_msg}")
            try:
                resp.close()
            except Exception:
                pass
            current_url = next_url
            continue
        return resp

    raise ValueError(f"Too many HTTP redirects (exceeded {max_redirects}).")


# ==============================================================
# Multi-Factor Authentication (MFA / 2FA - RFC 6238 TOTP)
# ==============================================================

def generate_totp_secret() -> str:
    """
    Generates a cryptographically strong 160-bit Base32 secret for TOTP (RFC 6238).
    Fully compatible with Google Authenticator, Microsoft Authenticator, Authy, Apple Passwords, 1Password.
    """
    return base64.b32encode(secrets.token_bytes(20)).decode('utf-8').replace('=', '')


def get_totp_uri(secret: str, email: str, issuer: str = "ShieldCI") -> str:
    """
    Constructs standard otpauth:// URI for authenticator applications.
    """
    clean_secret = secret.strip().replace(" ", "").upper()
    clean_email = email.strip()
    return f"otpauth://totp/{issuer}:{clean_email}?secret={clean_secret}&issuer={issuer}&algorithm=SHA1&digits=6&period=30"


def generate_totp_code(secret: str, for_time: Optional[int] = None, interval: int = 30, digits: int = 6) -> str:
    """
    Computes standard RFC 6238 TOTP 6-digit code for a given timestamp.
    """
    if for_time is None:
        for_time = int(time.time())
    counter = int(for_time // interval)
    clean_secret = secret.strip().replace(" ", "").upper()
    # Add Base32 padding if missing
    padded_secret = clean_secret + '=' * ((8 - len(clean_secret) % 8) % 8)
    secret_bytes = base64.b32decode(padded_secret)
    msg = struct.pack(">Q", counter)
    h = hmac.new(secret_bytes, msg, hashlib.sha1).digest()
    offset = h[-1] & 0x0F
    code_int = struct.unpack(">I", h[offset:offset + 4])[0] & 0x7FFFFFFF
    return f"{code_int % (10 ** digits):0{digits}d}"


def verify_totp_code(secret: str, code: str, valid_window: int = 1, interval: int = 30, digits: int = 6) -> bool:
    """
    Verifies a 6-digit TOTP code against the secret.
    Allows clock drift by checking +/- valid_window time intervals (default +/- 30s).
    """
    if not secret or not code:
        return False
    clean_code = str(code).strip().replace(" ", "").replace("-", "")
    if len(clean_code) != digits or not clean_code.isdigit():
        return False

    current_time = int(time.time())
    for offset in range(-valid_window, valid_window + 1):
        check_time = current_time + (offset * interval)
        expected = generate_totp_code(secret, check_time, interval, digits)
        if hmac.compare_digest(expected, clean_code):
            return True
    return False


# Unambiguous Base32 character set used for sampling MFA backup recovery codes.
# Excludes confusing glyphs (0, O, 1, I) to prevent human transcription errors.
# Note: This is an alphabet character set, NOT an API token or secret.
# It can be customized or supplied via the SHIELDCI_RECOVERY_CODE_CHARSET environment variable.
RECOVERY_CODE_ALPHABET = os.getenv(
    "SHIELDCI_RECOVERY_CODE_CHARSET",
    "".join(c for c in string.ascii_uppercase + string.digits if c not in "01IO")
)

    
def generate_recovery_codes(count: int = 8) -> List[str]:
    """
    Generates single-use emergency backup recovery codes (e.g. 'ABCD-EF23').
    """
    codes = []
    for _ in range(count):
        part1 = "".join(secrets.choice(RECOVERY_CODE_ALPHABET) for _ in range(4))
        part2 = "".join(secrets.choice(RECOVERY_CODE_ALPHABET) for _ in range(4))
        codes.append(f"{part1}-{part2}")
    return codes


def hash_recovery_code(code: str) -> str:
    """
    Hashes a recovery code for secure persistent database storage using SHA-256.
    """
    clean = str(code).strip().upper().replace(" ", "").replace("-", "")
    return hashlib.sha256(clean.encode("utf-8")).hexdigest()


def verify_recovery_code(code: str, hashed_codes: List[str]) -> Tuple[bool, Optional[str]]:
    """
    Verifies whether a provided code matches any stored hashed recovery codes.
    Returns (True, matched_hash) if matched, otherwise (False, None).
    """
    if not code or not hashed_codes:
        return False, None
    input_hash = hash_recovery_code(code)
    for stored_hash in hashed_codes:
        if hmac.compare_digest(input_hash, stored_hash):
            return True, stored_hash
    return False, None


def create_mfa_challenge_token(user_id: str, email: str, expires_seconds: int = 300) -> str:
    """
    Issues a short-lived cryptographically signed token (5 minutes) for completing 2FA challenge.
    Includes a unique jti to support single-use verification and attempt throttling.
    """
    now = int(time.time())
    header = {"alg": "HS256", "typ": "MFA"}
    payload = {
        "sub": user_id,
        "email": email,
        "jti": secrets.token_hex(16),
        "action": "mfa_challenge",
        "iat": now,
        "exp": now + expires_seconds
    }

    header_b64 = _b64_url_encode(json.dumps(header, separators=(',', ':')).encode('utf-8'))
    payload_b64 = _b64_url_encode(json.dumps(payload, separators=(',', ':')).encode('utf-8'))
    signing_input = f"{header_b64}.{payload_b64}".encode('utf-8')

    signature = hmac.new(SECRET_KEY.encode('utf-8'), signing_input, hashlib.sha256).digest()
    signature_b64 = _b64_url_encode(signature)

    return f"{header_b64}.{payload_b64}.{signature_b64}"


def decode_mfa_challenge_token(token: str) -> Optional[Dict[str, Any]]:
    """
    Decodes and validates a short-lived MFA challenge token.
    """
    claims = decode_access_token(token)
    if not claims or claims.get("action") != "mfa_challenge":
        return None
    return claims


def generate_numeric_code(length: int = 6) -> str:
    """
    Generates a cryptographically secure numeric verification code (e.g. 6-digit PIN).
    """
    return "".join(secrets.choice(string.digits) for _ in range(length))


def hash_reset_code(code: str, jti: str = "") -> str:
    """
    Computes a server-secret HMAC-SHA256 digest of the reset code bound to a token ID (jti),
    preventing offline brute-forcing of short numeric reset PINs from the signed token payload.
    """
    clean = str(code).strip()
    msg = f"{jti}:{clean}" if jti else clean
    return hmac.new(SECRET_KEY.encode("utf-8"), msg.encode("utf-8"), hashlib.sha256).hexdigest()


def _create_signed_code_token(
    user_id: str,
    email: str,
    action: str,
    typ: str,
    code: Optional[str] = None,
    token_version: int = 1,
    expires_seconds: int = 900,
    jti: Optional[str] = None,
    dummy: bool = False
) -> str:
    """Issues a short-lived HMAC-SHA256 signed action token with optional HMAC-bound verification PIN."""
    now = int(time.time())
    token_jti = jti or secrets.token_hex(16)
    header = {"alg": "HS256", "typ": typ}
    payload: Dict[str, Any] = {
        "sub": user_id,
        "email": email,
        "jti": token_jti,
        "action": action,
        "ver": token_version,
        "dummy": bool(dummy),
        "iat": now,
        "exp": now + expires_seconds
    }
    if code is not None:
        payload["code_hash"] = hash_reset_code(code, token_jti)

    header_b64 = _b64_url_encode(json.dumps(header, separators=(',', ':')).encode('utf-8'))
    payload_b64 = _b64_url_encode(json.dumps(payload, separators=(',', ':')).encode('utf-8'))
    signing_input = f"{header_b64}.{payload_b64}".encode('utf-8')

    signature = hmac.new(SECRET_KEY.encode('utf-8'), signing_input, hashlib.sha256).digest()
    signature_b64 = _b64_url_encode(signature)

    return f"{header_b64}.{payload_b64}.{signature_b64}"


def create_password_reset_token(
    user_id: str,
    email: str,
    code: str,
    token_version: int = 1,
    expires_seconds: int = 900,
    jti: Optional[str] = None,
    dummy: bool = False
) -> str:
    """
    Issues a short-lived cryptographically signed token (15 minutes) for resetting password.
    Embeds an HMAC-SHA256 verification digest bound to a unique jti, token_version, and expiry.
    """
    return _create_signed_code_token(
        user_id=user_id,
        email=email,
        action="password_reset",
        typ="RESET",
        code=code,
        token_version=token_version,
        expires_seconds=expires_seconds,
        jti=jti,
        dummy=dummy,
    )


def decode_password_reset_token(token: str) -> Optional[Dict[str, Any]]:
    """
    Decodes and validates a short-lived password reset token.
    """
    claims = decode_access_token(token)
    if not claims or claims.get("action") != "password_reset":
        return None
    return claims


def create_email_verification_code_token(
    user_id: str,
    email: str,
    code: str,
    token_version: int = 1,
    expires_seconds: int = 1800,
    jti: Optional[str] = None
) -> str:
    """Issues a short-lived signed challenge token (30 minutes) bound to a 6-digit confirmation code."""
    return _create_signed_code_token(
        user_id=user_id,
        email=email,
        action="email_verify_code",
        typ="EMAIL_VERIFY",
        code=code,
        token_version=token_version,
        expires_seconds=expires_seconds,
        jti=jti,
    )


def create_email_verification_link_token(
    user_id: str,
    email: str,
    token_version: int = 1,
    expires_seconds: int = 1800,
    jti: Optional[str] = None
) -> str:
    """Issues a single-use signed link token (30 minutes) dispatched exclusively via confirmation email."""
    return _create_signed_code_token(
        user_id=user_id,
        email=email,
        action="email_verify_link",
        typ="EMAIL_VERIFY_LINK",
        code=None,
        token_version=token_version,
        expires_seconds=expires_seconds,
        jti=jti,
    )


def decode_email_verification_token(token: str, expected_action: str = "email_verify_code") -> Optional[Dict[str, Any]]:
    """Decodes and validates an email verification token, enforcing exact action matching."""
    claims = decode_access_token(token)
    if not claims or claims.get("action") != expected_action:
        return None
    return claims


def verify_reset_code(input_code: str, expected_code_hash: str, jti: str = "") -> bool:
    """
    Verifies user-provided reset code against the HMAC-SHA256 token digest using constant-time comparison.
    """
    if not input_code or not expected_code_hash:
        return False
    computed_hash = hash_reset_code(input_code, jti=jti)
    return hmac.compare_digest(computed_hash, expected_code_hash)



