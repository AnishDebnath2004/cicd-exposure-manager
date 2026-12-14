"""
app/main.py
FastAPI Server for DevSecOps CI/CD Exposure Manager (ShieldCI).
Provides REST APIs for on-demand & scheduled scanning across Repositories, Websites, and Databases.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import html
import os
import re
import shutil
import smtplib
import ssl as _ssl
import sys
import tempfile
import urllib.parse
from contextlib import asynccontextmanager
from datetime import datetime
from email.message import EmailMessage
from typing import Any, Dict, List, Optional, Tuple, Union


# pyrefly: ignore [missing-import]
from fastapi import FastAPI, HTTPException, UploadFile, File, Form, Query, Response, Header, Depends, status, Request
# pyrefly: ignore [missing-import]
from fastapi.staticfiles import StaticFiles
# pyrefly: ignore [missing-import]
from fastapi.responses import HTMLResponse, FileResponse, JSONResponse, PlainTextResponse
# pyrefly: ignore [missing-import]
from fastapi.middleware.cors import CORSMiddleware

from app.config import settings
from app.models.schemas import (
    ScanRequest, ScanResult, ScanHistorySummary, ScheduledScan,
    ScheduleCreateRequest, SeverityLevel, TargetCategory, FindingCategory,
    SettingsSchema, SettingsUpdateRequest, WebhookTestRequest, WebhookTestResponse,
    AIRemediationRequest, AIRemediationResponse, GitHubPROpenRequest, GitHubBatchPROpenRequest, GitHubPROpenResponse,
    CopilotChatRequest, CopilotChatResponse
)
from app.models.auth_schemas import (
    UserSignupRequest, UserLoginRequest, UserResponse, AuthTokenResponse,
    UserProfileUpdateRequest, PasswordChangeRequest, AccountDeleteRequest, UserRoleUpdateRequest,
    AdminCreateUserRequest, UserListResponse, MfaSetupResponse, MfaEnableRequest,
    MfaDisableRequest, MfaVerifyRequest, MfaStatusResponse, MfaPolicyUpdateRequest,
    UserScansResponse,
    EmailVerificationConfirmRequest, EmailVerificationResendRequest,
    PasswordResetRequest, PasswordResetRequestResponse, PasswordResetConfirmRequest,
    PasswordResetConfirmResponse
)
from app.core.security import (
    hash_password, verify_password, create_access_token, decode_access_token, validate_safe_url,
    validate_safe_host, generate_totp_secret, get_totp_uri, verify_totp_code, generate_recovery_codes,
    hash_recovery_code, verify_recovery_code, create_mfa_challenge_token, decode_mfa_challenge_token,
    generate_numeric_code, create_password_reset_token, decode_password_reset_token,
    create_email_verification_code_token, create_email_verification_link_token,
    decode_email_verification_token, verify_reset_code
)
from app.core.orchestrator import ExposureOrchestrator
from app.core.repo_fetcher import RepoFetcher
from app.core.storage import storage
from app.core.scheduler import scheduler
from app.core.ai_remediator import AIRemediator
from app.core.github_service import GitHubService
from app.core.copilot import SecurityCopilot


orchestrator = ExposureOrchestrator()
scheduler.set_orchestrator(orchestrator)


async def get_current_user_optional(authorization: Optional[str] = Header(None)) -> Optional[UserResponse]:
    """Extracts authenticated user from Authorization Bearer token header if present."""
    if not authorization:
        return None
    claims = decode_access_token(authorization)
    if not claims or not claims.get("sub"):
        return None
    user = storage.get_user_by_id(claims["sub"])
    # If ID lookup fails (e.g. serverless instance restart or ephemeral DB UUID shift),
    # fallback to lookup by email from the cryptographically verified JWT
    if not user and claims.get("email"):
        user_rec = storage.get_user_by_email(claims["email"])
        if user_rec:
            user = storage.get_user_by_id(user_rec["id"])

    if not user:
        return None

    # Immediate session revocation: token version must match current user version
    token_ver = claims.get("ver", 1)
    if token_ver < getattr(user, "token_version", 1):
        return None

    # Unverified accounts cannot authenticate API requests via session tokens
    if not getattr(user, "email_verified", True):
        return None

    return user


async def get_current_user(authorization: Optional[str] = Header(None)) -> UserResponse:
    """Dependency that mandates a valid Bearer authentication token."""
    user = await get_current_user_optional(authorization)
    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required. Please sign in or create an account.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return user


def _is_mfa_mandated_for_user(role: Optional[str]) -> bool:
    """Checks global platform settings to see whether MFA is required for the given role."""
    sys_settings = storage.get_system_settings()
    if bool(sys_settings.get("enforce_all_users_mfa", False)):
        return True
    if (role or "developer") == "admin" and bool(sys_settings.get("enforce_admin_mfa", False)):
        return True
    return False


def _assert_mfa_policy_satisfied(user: Optional[UserResponse]):
    """Blocks access to privileged operations if platform MFA policy requires enrollment."""
    if not user:
        return
    if _is_mfa_mandated_for_user(getattr(user, "role", "developer")) and not getattr(user, "mfa_enabled", False):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Platform policy requires Multi-Factor Authentication (MFA). Enroll in 2FA via /api/auth/mfa/setup before performing this action."
        )


async def _require_admin_role(current_user: UserResponse = Depends(get_current_user)) -> UserResponse:
    """Dependency verifying Administrator role without requiring prior MFA enrollment (used for 2FA onboarding)."""
    user_email = (current_user.email or "").strip().lower()
    is_owner_email = user_email in settings.ALLOWED_ADMIN_EMAILS

    # If account belongs to the whitelisted platform owner, ensure admin role is honored
    if is_owner_email and getattr(current_user, "role", "developer") != "admin":
        try:
            storage.update_user_role(current_user.id, "admin")
            current_user.role = "admin"
        except Exception:
            pass

    if getattr(current_user, "role", "developer") != "admin" and not is_owner_email:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Access denied. Administrator privileges are required to perform this action."
        )
    return current_user


async def require_admin(current_user: UserResponse = Depends(_require_admin_role)) -> UserResponse:
    """Dependency that mandates administrator privileges and active MFA when enforced by policy."""
    verified_admin = await _require_admin_role(current_user)
    _assert_mfa_policy_satisfied(verified_admin)
    return verified_admin


def _resolve_optional_user(current_user: Optional[Any]) -> Optional[UserResponse]:
    """Normalizes optional dependency argument (handles direct Python test invocations)."""
    return current_user if isinstance(current_user, UserResponse) else None


def _safe_error_detail(prefix: str, exc: Exception) -> str:
    """Logs full internal error details to stderr and redacts them in non-debug mode."""
    print(f"[SHIELDCI ERROR] {prefix}: {exc}", file=sys.stderr)
    if settings.DEBUG:
        return f"{prefix}: {str(exc)}"
    return f"{prefix}: Internal server error. Check server logs for details."


def _assert_scan_access(scan: ScanResult, current_user: Optional[Any]):
    """Enforces ownership for user-owned scans while permitting guest scans for guests."""
    owner_email = (getattr(scan, "user_email", None) or "").strip().lower()
    if not owner_email:
        return
    user = _resolve_optional_user(current_user)
    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required to access this scan.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    caller_email = (user.email or "").strip().lower()
    is_admin = getattr(user, "role", "developer") == "admin" or caller_email in settings.ALLOWED_ADMIN_EMAILS
    if not is_admin and caller_email != owner_email:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Access denied: You do not have permission to access this scan."
        )


def _assert_schedule_access(schedule_id: str, user: UserResponse) -> ScheduledScan:
    """Verifies schedule existence and caller ownership (or admin privileges)."""
    all_scheds = storage.get_schedules()
    matched = next((s for s in all_scheds if s.id == schedule_id), None)
    if not matched:
        raise HTTPException(status_code=404, detail="Schedule not found.")
    owner_email = (getattr(matched, "user_email", None) or "").strip().lower()
    caller_email = (user.email or "").strip().lower()
    is_admin = getattr(user, "role", "developer") == "admin" or caller_email in settings.ALLOWED_ADMIN_EMAILS
    if not is_admin and owner_email != caller_email:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Access denied: You do not have permission to manage this schedule."
        )
    return matched


def get_client_ip(request: Optional[Request] = None) -> str:
    """
    Retrieves client IP address from trusted runtime peer or platform edge headers.
    Prevents arbitrary header spoofing (e.g. forged CF-Connecting-IP on non-Cloudflare hosts).
    """
    if not request:
        return "127.0.0.1"
    if os.getenv("SHIELDCI_TRUST_CF_HEADER", "").lower() in ("true", "1", "yes"):
        cf_ip = request.headers.get("CF-Connecting-IP")
        if cf_ip:
            return cf_ip.strip()
    if os.getenv("VERCEL"):
        vercel_ip = request.headers.get("x-vercel-forwarded-for")
        if vercel_ip:
            return vercel_ip.split(",")[0].strip()
    if request.client and request.client.host and os.getenv("SHIELDCI_TRUST_PROXY_HEADERS", "").lower() not in ("true", "1", "yes"):
        return request.client.host
    if os.getenv("SHIELDCI_TRUST_PROXY_HEADERS", "").lower() in ("true", "1", "yes") or not (request.client and request.client.host):
        real_ip = request.headers.get("X-Real-IP")
        if real_ip:
            return real_ip.strip()
        forwarded = request.headers.get("X-Forwarded-For")
        if forwarded:
            ips = [ip.strip() for ip in forwarded.split(",") if ip.strip()]
            if ips:
                return ips[-1]
    if request.client and request.client.host:
        return request.client.host
    return "127.0.0.1"


def _validate_scan_target_ssrf(target: str, target_type: TargetCategory):
    """Enforces SSRF and local filesystem boundaries across all scan/schedule entrypoints."""
    cleaned = (target or "").strip()
    if not cleaned:
        raise HTTPException(status_code=400, detail="Target URL, path, or connection string must be provided.")

    if target_type == TargetCategory.WEBSITE:
        is_safe, msg = validate_safe_url(cleaned)
        if not is_safe:
            raise HTTPException(status_code=400, detail=f"SSRF Protection: {msg}")
    elif target_type == TargetCategory.DATABASE:
        try:
            if "://" in cleaned:
                parsed_host = urllib.parse.urlparse(cleaned).hostname or ""
            else:
                parsed_host = cleaned.split(":")[0]
        except Exception as e:
            raise HTTPException(status_code=400, detail=f"Invalid database target: {str(e)}")
        if not parsed_host:
            raise HTTPException(status_code=400, detail="SSRF Protection: Missing database host.")
        allow_loopback_probe = (
            bool(os.getenv("PYTEST_CURRENT_TEST"))
            or (not settings.IS_SERVERLESS and settings.APP_ENV == "development")
        )
        is_safe, msg = validate_safe_host(parsed_host, allow_loopback=allow_loopback_probe)
        if not is_safe:
            raise HTTPException(status_code=400, detail=f"SSRF Protection: {msg}")
    else:
        lower = cleaned.lower()
        if lower.startswith(("http://", "https://")):
            is_safe, msg = validate_safe_url(cleaned)
            if not is_safe:
                raise HTTPException(status_code=400, detail=f"SSRF Protection: {msg}")
        elif lower.startswith(("ssh://", "git://")):
            host = urllib.parse.urlparse(cleaned).hostname or ""
            is_safe, msg = validate_safe_host(host)
            if not is_safe:
                raise HTTPException(status_code=400, detail=f"SSRF Protection: {msg}")
        elif lower.startswith("git@") and ":" in cleaned:
            host = cleaned.split("@", 1)[1].split(":", 1)[0]
            is_safe, msg = validate_safe_host(host)
            if not is_safe:
                raise HTTPException(status_code=400, detail=f"SSRF Protection: {msg}")
        elif not RepoFetcher.is_git_url(cleaned):
            if not RepoFetcher.is_allowed_local_scan_path(cleaned):
                raise HTTPException(
                    status_code=400,
                    detail="Arbitrary local filesystem path scanning is disabled. Provide a Git URL, upload a .zip archive, or use './sample_vulnerable_repo'."
                )


def enforce_guest_quota(request: Request = None, current_user: Optional[UserResponse] = None):
    """Enforces 5 scans/day quota for unauthenticated guests. Logged-in users get unlimited scans."""
    user = current_user if isinstance(current_user, UserResponse) else None
    if user or request is None:
        return
    client_ip = get_client_ip(request)
    allowed, count, limit = storage.check_and_increment_guest_quota(client_ip, limit=5)
    if not allowed:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=f"Guest daily scan quota exceeded ({count}/{limit} used). Please sign in or create an account for unlimited scans."
        )


DOMAIN_MAP = {
    "domain_01": {
        "name": "Domain 01: Code Repository & CI/CD Security",
        "short_name": "Domain 01 (Code & CI/CD)",
        "allowed_target_types": [TargetCategory.REPOSITORY, "repository"],
        "category": TargetCategory.REPOSITORY,
    },
    "domain_02": {
        "name": "Domain 02: Web & API Perimeter",
        "short_name": "Domain 02 (Web & API)",
        "allowed_target_types": [TargetCategory.WEBSITE, "website"],
        "category": TargetCategory.WEBSITE,
    },
    "domain_03": {
        "name": "Domain 03: Database & Cloud Infrastructure",
        "short_name": "Domain 03 (Database & Cloud)",
        "allowed_target_types": [TargetCategory.DATABASE, "database"],
        "category": TargetCategory.DATABASE,
    },
}


def enforce_developer_domain_access(user: Optional[UserResponse], target_type: Optional[Any]):
    """
    Developers and users have open access across Domain 01 (Code), Domain 02 (Web),
    and Domain 03 (Database), as well as the User portal.
    Administrator governance remains strictly restricted to administrators.
    """
    return



@asynccontextmanager
async def lifespan(app: FastAPI):
    # Startup: Start background continuous scheduler only if not in serverless runtime
    if not settings.IS_SERVERLESS:
        scheduler.start()
    elif not settings.DATABASE_URL:
        print(
            "[SHIELDCI WARNING] Running on serverless runtime without DATABASE_URL. "
            "Data in /tmp will be ephemeral between cold starts. "
            "Configure a PostgreSQL DATABASE_URL for permanent persistence.",
            file=sys.stderr
        )
    yield
    # Shutdown: Stop scheduler
    if not settings.IS_SERVERLESS:
        scheduler.stop()


is_production = os.getenv("APP_ENV", "").lower() == "production" or os.getenv("VERCEL", "") == "1" or not settings.DEBUG
docs_enabled = os.getenv("SHIELDCI_ENABLE_DOCS", "false").lower() in ("true", "1") or not is_production

app = FastAPI(
    title=settings.PROJECT_NAME,
    description="Universal Tri-Vector Posture Management: Audit Any Repository, Website, or Database At Any Time",
    version=settings.VERSION,
    debug=settings.DEBUG,
    docs_url="/docs" if docs_enabled else None,
    redoc_url="/redoc" if docs_enabled else None,
    openapi_url="/openapi.json" if docs_enabled else None,
    lifespan=lifespan
)

class VercelPathNormalizerMiddleware:
    """
    ASGI middleware ensuring robust routing under Vercel Serverless Functions.
    Normalizes rewritten paths, extracts __path__ query parameters, and resolves
    root/dashboard and API routes.
    """
    def __init__(self, asgi_app):
        self.asgi_app = asgi_app

    async def __call__(self, scope, receive, send):
        if scope.get("type") == "http":
            qs = scope.get("query_string", b"").decode("utf-8", "ignore")
            orig_path = None
            if "__path__=" in qs:
                pairs = urllib.parse.parse_qsl(qs, keep_blank_values=True)
                remaining = []
                for k, v in pairs:
                    if k == "__path__":
                        orig_path = v
                    else:
                        remaining.append((k, v))
                scope["query_string"] = urllib.parse.urlencode(remaining).encode("utf-8")

            if orig_path:
                while orig_path.startswith("//"):
                    orig_path = orig_path[1:]
                if not orig_path.startswith("/"):
                    orig_path = "/" + orig_path
                scope["path"] = orig_path
            else:
                path = scope.get("path", "")
                if path in ("/api/index.py", "/api/index.py/", "/api/index", "/api/index/", "/api", "/api/"):
                    scope["path"] = "/"
                elif path.startswith("/api/index.py/"):
                    scope["path"] = path[len("/api/index.py"):]
                elif path.startswith("/api/index/"):
                    scope["path"] = path[len("/api/index"):]

        await self.asgi_app(scope, receive, send)

app.add_middleware(VercelPathNormalizerMiddleware)

# HTTP Security Response Headers Middleware
@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    response = await call_next(request)
    # Defense-in-depth security response headers
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-XSS-Protection"] = "1; mode=block"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"

    # Strict Content Security Policy (all JS & Tailwind CSS precompiled statically + event delegation)
    csp_policy = (
        "default-src 'self'; "
        "script-src 'self' https://cdn.jsdelivr.net https://cdnjs.cloudflare.com; "
        "style-src 'self' 'unsafe-inline' https://cdnjs.cloudflare.com https://fonts.googleapis.com; "
        "font-src 'self' https://cdnjs.cloudflare.com https://fonts.gstatic.com data:; "
        "img-src 'self' data: https:; "
        "connect-src 'self' https://cdn.jsdelivr.net https://cdnjs.cloudflare.com; "
        "frame-ancestors 'none';"
    )
    response.headers["Content-Security-Policy"] = csp_policy

    # Edge & browser caching for static assets (avoids repeated serverless misses on immutable/static bundles)
    req_path = request.url.path or ""
    if response.status_code < 400 and (
        req_path.startswith("/static/")
        or req_path in ("/favicon.ico", "/robots.txt", "/sitemap.xml", "/qrcode.min.js")
    ):
        response.headers.setdefault(
            "Cache-Control",
            "public, max-age=3600, s-maxage=86400, stale-while-revalidate=604800",
        )

    # Strict-Transport-Security when HTTPS
    if request.url.scheme == "https" or request.headers.get("X-Forwarded-Proto") == "https":
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"

    return response

def _resolve_cors_policy() -> tuple[list[str], bool]:
    """Resolves CORS allowed origins and credentials policy without wildcard in production."""
    cors_origins_env = os.getenv("SHIELDCI_CORS_ORIGINS", "").strip()
    if cors_origins_env:
        if cors_origins_env == "*":
            return ["*"], False
        return [o.strip() for o in cors_origins_env.split(",") if o.strip()], True

    in_prod_or_serverless = (
        settings.IS_SERVERLESS
        or settings.APP_ENV == "production"
        or os.getenv("APP_ENV", "").lower() == "production"
        or os.getenv("VERCEL", "") == "1"
    )
    if in_prod_or_serverless:
        origins = ["https://cicd-exposure-manager.vercel.app"]
        vercel_url = os.getenv("VERCEL_URL", "").strip()
        if vercel_url:
            normalized = vercel_url if vercel_url.startswith(("http://", "https://")) else f"https://{vercel_url}"
            if normalized not in origins:
                origins.append(normalized)
        return origins, True

    return ["*"], False


# Hardened CORS policy
allow_origins, allow_credentials = _resolve_cors_policy()

app.add_middleware(
    CORSMiddleware,
    allow_origins=allow_origins,
    allow_credentials=allow_credentials,
    allow_methods=["*"],
    allow_headers=["*"],
)

STATIC_DIR = settings.STATIC_DIR
try:
    os.makedirs(STATIC_DIR, exist_ok=True)
except OSError:
    pass

app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")


@app.get("/qrcode.min.js")
async def serve_qrcode_js():
    js_path = os.path.join(STATIC_DIR, "qrcode.min.js")
    if os.path.isfile(js_path):
        return FileResponse(js_path, media_type="application/javascript")
    return Response(status_code=404)


@app.get("/favicon.ico")
async def serve_favicon():
    ico_path = os.path.join(STATIC_DIR, "favicon.ico")
    if os.path.isfile(ico_path):
        return FileResponse(ico_path, media_type="image/x-icon")
    svg_path = os.path.join(STATIC_DIR, "favicon.svg")
    if os.path.isfile(svg_path):
        return FileResponse(svg_path, media_type="image/svg+xml")
    return Response(status_code=204)


DEFAULT_PUBLIC_BASE_URL = "https://cicd-exposure-manager.vercel.app"


def _resolve_public_base_url() -> str:
    """Resolves the canonical public origin URL for SEO metadata, robots.txt, and sitemap.xml."""
    raw = (os.getenv("PUBLIC_BASE_URL") or os.getenv("SHIELDCI_PUBLIC_URL") or "").strip().rstrip("/")
    if raw.startswith(("http://", "https://")):
        return raw
    return DEFAULT_PUBLIC_BASE_URL


@app.get("/robots.txt", response_class=PlainTextResponse)
async def serve_robots():
    base_url = _resolve_public_base_url()
    return (
        "User-agent: *\n"
        "Allow: /\n"
        "Disallow: /api/\n"
        f"Sitemap: {base_url}/sitemap.xml\n"
    )


@app.get("/sitemap.xml")
async def serve_sitemap():
    base_url = html.escape(_resolve_public_base_url(), quote=True)
    lastmod = datetime.utcnow().strftime("%Y-%m-%d")
    sitemap_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n'
        "  <url>\n"
        f"    <loc>{base_url}/</loc>\n"
        f"    <lastmod>{lastmod}</lastmod>\n"
        "    <changefreq>weekly</changefreq>\n"
        "    <priority>1.0</priority>\n"
        "  </url>\n"
        "</urlset>\n"
    )
    return Response(content=sitemap_xml, media_type="application/xml")


@app.get("/google{token}.html", response_class=PlainTextResponse)
async def serve_google_verification_file(token: str):
    """Serves Google Search Console HTML verification file when configured via env."""
    expected_file = os.getenv("GOOGLE_SITE_VERIFICATION_FILE", "").strip()
    if expected_file and re.fullmatch(r"[A-Za-z0-9_-]{8,64}", token) and hmac.compare_digest(
        expected_file, f"google{token}.html"
    ):
        return f"google-site-verification: {expected_file}\n"
    raise HTTPException(status_code=404, detail="Not found")


_ASSET_VERSION_CACHE: Dict[str, Tuple[int, str]] = {}


def _get_static_asset_version(filename: str) -> str:
    """Returns a short content hash for a static asset so deploys bust stale browser/CDN caches."""
    asset_path = os.path.join(STATIC_DIR, filename)
    try:
        stat_res = os.stat(asset_path)
        mtime_ns = stat_res.st_mtime_ns
        cached = _ASSET_VERSION_CACHE.get(filename)
        if cached and cached[0] == mtime_ns:
            return cached[1]
        with open(asset_path, "rb") as f:
            digest = hashlib.sha256(f.read()).hexdigest()[:10]
        _ASSET_VERSION_CACHE[filename] = (mtime_ns, digest)
        return digest
    except Exception:
        return "1"


@app.get("/", response_class=HTMLResponse)
@app.get("/index.html", response_class=HTMLResponse)
async def serve_dashboard():
    index_path = os.path.join(STATIC_DIR, "index.html")
    if os.path.isfile(index_path):
        try:
            with open(index_path, "r", encoding="utf-8") as f:
                page_html = f.read()

            app_js_ver = _get_static_asset_version("app.js")
            tw_css_ver = _get_static_asset_version("tailwind.min.css")
            page_html = page_html.replace('src="/static/app.js"', f'src="/static/app.js?v={app_js_ver}"')
            page_html = page_html.replace('href="/static/tailwind.min.css"', f'href="/static/tailwind.min.css?v={tw_css_ver}"')

            base_url = _resolve_public_base_url()
            if base_url != DEFAULT_PUBLIC_BASE_URL:
                page_html = page_html.replace(DEFAULT_PUBLIC_BASE_URL, html.escape(base_url, quote=True))

            extra_meta = []
            google_verif = os.getenv("GOOGLE_SITE_VERIFICATION", "").strip()
            if google_verif:
                extra_meta.append(
                    f'  <meta name="google-site-verification" content="{html.escape(google_verif, quote=True)}" />'
                )
            bing_verif = os.getenv("BING_SITE_VERIFICATION", "").strip()
            if bing_verif:
                extra_meta.append(
                    f'  <meta name="msvalidate.01" content="{html.escape(bing_verif, quote=True)}" />'
                )
            if extra_meta and "</head>" in page_html:
                page_html = page_html.replace("</head>", "\n".join(extra_meta) + "\n</head>", 1)

            return HTMLResponse(
                content=page_html,
                headers={"Cache-Control": "no-cache, no-store, must-revalidate"}
            )
        except Exception:
            return FileResponse(index_path)
    return HTMLResponse("<h1>ShieldCI Exposure Manager API is running. UI file missing in /static/index.html</h1>")


@app.post("/api/scan", response_model=ScanResult)
async def trigger_scan(
    request: ScanRequest,
    http_req: Request = None,
    current_user: Optional[UserResponse] = Depends(get_current_user_optional)
):
    """
    Triggers a security exposure scan on any target:
    - Repository (Git URL or local path)
    - Website (HTTPS / HTTP URL)
    - Database (Connection URI or host:port)
    """
    user = current_user if isinstance(current_user, UserResponse) else None
    enforce_guest_quota(http_req, user)
    if user:
        request.user_email = user.email

    target = request.target or request.repo_url or request.target_path
    if not target or not target.strip():
        raise HTTPException(status_code=400, detail="Target URL, path, or connection string must be provided.")

    target = target.strip()
    target_type = request.target_type or orchestrator.detect_target_type(target)
    request.target_type = target_type

    if target_type == TargetCategory.WEBSITE and not target.startswith(("http://", "https://")):
        target = f"https://{target}"
        request.target = target

    # Strict single-domain isolation & MFA policy checks
    enforce_developer_domain_access(user, target_type)
    _assert_mfa_policy_satisfied(user)
    _validate_scan_target_ssrf(target, target_type)

    try:
        result = await asyncio.to_thread(orchestrator.run_scan, request)
        return result
    except FileNotFoundError as e:
        raise HTTPException(status_code=404, detail=str(e))
    except TimeoutError as e:
        raise HTTPException(status_code=408, detail=str(e))
    except ValueError as e:
        raise HTTPException(status_code=400, detail=f"Scan Error: {str(e)}")
    except Exception as e:
        raise HTTPException(status_code=500, detail=_safe_error_detail("Scan Error", e))


@app.post("/api/scan/website", response_model=ScanResult)
async def scan_website(
    url: str = Query(..., description="Target website or API URL (e.g. https://example.com)"),
    http_req: Request = None,
    fail_on_severity: SeverityLevel = Query(SeverityLevel.HIGH),
    max_allowed_pes: float = Query(60.0),
    current_user: Optional[UserResponse] = Depends(get_current_user_optional)
):
    """Dedicated endpoint to audit any live website or web API."""
    user = current_user if isinstance(current_user, UserResponse) else None
    enforce_guest_quota(http_req, user)
    enforce_developer_domain_access(user, TargetCategory.WEBSITE)
    _assert_mfa_policy_satisfied(user)
    if not url or not url.strip():
        raise HTTPException(status_code=400, detail="URL must be provided.")

    clean_url = url.strip()
    if not clean_url.startswith(("http://", "https://")):
        clean_url = f"https://{clean_url}"
    is_safe, msg = validate_safe_url(clean_url)
    if not is_safe:
        raise HTTPException(status_code=400, detail=f"SSRF Protection: {msg}")

    actual_fail_sev = fail_on_severity.default if hasattr(fail_on_severity, "default") else fail_on_severity
    actual_max_pes = max_allowed_pes.default if hasattr(max_allowed_pes, "default") else max_allowed_pes

    try:
        req = ScanRequest(
            target=clean_url,
            target_type=TargetCategory.WEBSITE,
            fail_on_severity=actual_fail_sev,
            max_allowed_pes=actual_max_pes,
            user_email=user.email if user else None
        )
        return await asyncio.to_thread(orchestrator.run_scan, req)
    except Exception as e:
        raise HTTPException(status_code=500, detail=_safe_error_detail("Website Scan Error", e))


@app.post("/api/scan/database", response_model=ScanResult)
async def scan_database(
    target: str = Query(..., description="Database URI (e.g. postgresql://user:pass@host:5432/db) or host:port"),
    http_req: Request = None,
    engine: Optional[str] = Query(None, description="Database engine (postgres, mysql, redis, mongodb, elasticsearch, mssql)"),
    fail_on_severity: SeverityLevel = Query(SeverityLevel.HIGH),
    max_allowed_pes: float = Query(60.0),
    current_user: Optional[UserResponse] = Depends(get_current_user_optional)
):
    """Dedicated endpoint to audit any database posture and access security."""
    user = current_user if isinstance(current_user, UserResponse) else None
    enforce_guest_quota(http_req, user)
    enforce_developer_domain_access(user, TargetCategory.DATABASE)
    _assert_mfa_policy_satisfied(user)
    if not target or not target.strip():
        raise HTTPException(status_code=400, detail="Database target must be provided.")
    _validate_scan_target_ssrf(target.strip(), TargetCategory.DATABASE)
    actual_fail_sev = fail_on_severity.default if hasattr(fail_on_severity, "default") else fail_on_severity
    actual_max_pes = max_allowed_pes.default if hasattr(max_allowed_pes, "default") else max_allowed_pes
    actual_engine = engine.default if hasattr(engine, "default") else engine

    try:
        req = ScanRequest(
            target=target.strip(),
            target_type=TargetCategory.DATABASE,
            db_type=actual_engine,
            fail_on_severity=actual_fail_sev,
            max_allowed_pes=actual_max_pes,
            user_email=user.email if user else None
        )
        return await asyncio.to_thread(orchestrator.run_scan, req)
    except Exception as e:
        raise HTTPException(status_code=500, detail=_safe_error_detail("Database Scan Error", e))


@app.post("/api/scan/upload", response_model=ScanResult)
async def upload_and_scan(
    file: UploadFile = File(...),
    http_req: Request = None,
    fail_on_severity: SeverityLevel = Form(SeverityLevel.HIGH),
    max_allowed_pes: float = Form(60.0),
    current_user: Optional[UserResponse] = Depends(get_current_user_optional)
):
    """
    Uploads a repository ZIP archive and runs full security audit.
    """
    user = current_user if isinstance(current_user, UserResponse) else None
    enforce_guest_quota(http_req, user)
    enforce_developer_domain_access(user, TargetCategory.REPOSITORY)
    _assert_mfa_policy_satisfied(user)
    if not file.filename or not file.filename.lower().endswith(".zip"):
        raise HTTPException(status_code=400, detail="Only .zip archive files are supported.")

    temp_zip = tempfile.NamedTemporaryFile(
        delete=False,
        suffix=".zip",
        dir=settings.TEMP_SCAN_DIR
    )
    temp_zip_path = temp_zip.name

    try:
        max_bytes = settings.MAX_UPLOAD_SIZE_MB * 1024 * 1024
        total_size = 0
        
        while chunk := await file.read(1024 * 1024):
            total_size += len(chunk)
            if total_size > max_bytes:
                raise HTTPException(status_code=413, detail=f"File exceeds maximum allowed size of {settings.MAX_UPLOAD_SIZE_MB}MB.")
            temp_zip.write(chunk)
        temp_zip.close()

        actual_fail_sev = fail_on_severity.default if hasattr(fail_on_severity, "default") else fail_on_severity
        actual_max_pes = max_allowed_pes.default if hasattr(max_allowed_pes, "default") else max_allowed_pes

        req = ScanRequest(
            target_path=file.filename,
            target_type=TargetCategory.REPOSITORY,
            repo_name=os.path.splitext(file.filename)[0],
            fail_on_severity=actual_fail_sev,
            max_allowed_pes=actual_max_pes,
            user_email=user.email if user else None
        )

        result = await asyncio.to_thread(
            orchestrator.run_scan,
            request=req,
            is_zip_upload=True,
            temp_zip_path=temp_zip_path
        )
        return result

    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=_safe_error_detail("Upload Scan Error", e))
    finally:
        if os.path.exists(temp_zip_path):
            try:
                os.remove(temp_zip_path)
            except Exception:
                pass


@app.get("/api/scans", response_model=List[ScanHistorySummary])
async def get_scan_history(
    limit: int = Query(50, ge=1, le=100),
    offset: int = Query(0, ge=0),
    target_type: Optional[str] = Query(None, pattern="^(repository|website|database)$"),
    current_user: Optional[UserResponse] = Depends(get_current_user_optional)
):
    """Retrieves list of past scans. Authenticated users see their own history; guests see guest scans."""
    actual_limit = limit.default if hasattr(limit, "default") else int(limit)
    actual_offset = offset.default if hasattr(offset, "default") else int(offset)
    actual_target_type = target_type.default if hasattr(target_type, "default") else target_type
    user = current_user if isinstance(current_user, UserResponse) else None
    user_email = user.email if user else None
    return storage.list_scans(limit=actual_limit, offset=actual_offset, target_type=actual_target_type, user_email=user_email)


@app.get("/api/stats/overview")
async def get_overview_stats():
    """Retrieves live aggregate platform metrics for landing hero stats."""
    return storage.get_overview_stats()


@app.get("/api/scans/{scan_id}", response_model=ScanResult)
async def get_scan_by_id(
    scan_id: str,
    current_user: Optional[UserResponse] = Depends(get_current_user_optional)
):
    """Retrieves full details of a specific scan."""
    result = storage.get_scan(scan_id)
    if not result:
        raise HTTPException(status_code=404, detail="Scan result not found.")
    _assert_scan_access(result, current_user)
    return result


@app.delete("/api/scans/{scan_id}")
async def delete_scan(
    scan_id: str,
    current_user: Optional[UserResponse] = Depends(get_current_user_optional)
):
    """Deletes a scan record from history."""
    existing = storage.get_scan(scan_id)
    if not existing:
        raise HTTPException(status_code=404, detail="Scan not found.")
    _assert_scan_access(existing, current_user)
    deleted = storage.delete_scan(scan_id)
    if not deleted:
        raise HTTPException(status_code=404, detail="Scan not found.")
    return {"status": "success", "message": f"Scan {scan_id} deleted"}


@app.get("/api/scans/{scan_id}/export")
async def export_scan(
    scan_id: str,
    format: str = Query("sarif", pattern="^(sarif|json|csv|pdf)$"),
    current_user: Optional[UserResponse] = Depends(get_current_user_optional)
):
    """
    Exports a scan report in SARIF 2.1.0, JSON, CSV, or executive PDF formats.
    """
    scan = storage.get_scan(scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan result not found.")
    _assert_scan_access(scan, current_user)
    _assert_mfa_policy_satisfied(_resolve_optional_user(current_user))

    clean_name = "".join(c if c.isalnum() or c in "-_" else "_" for c in scan.repo_name)

    if format == "sarif":
        sarif_data = storage.export_sarif(scan)
        return JSONResponse(
            content=sarif_data,
            headers={"Content-Disposition": f'attachment; filename="shieldci_{clean_name}_{scan_id[:8]}.sarif"'}
        )
    elif format == "csv":
        csv_data = storage.export_csv(scan)
        return PlainTextResponse(
            content=csv_data,
            media_type="text/csv",
            headers={"Content-Disposition": f'attachment; filename="shieldci_{clean_name}_{scan_id[:8]}.csv"'}
        )
    elif format == "pdf":
        pdf_bytes = storage.export_pdf(scan)
        return Response(
            content=pdf_bytes,
            media_type="application/pdf",
            headers={"Content-Disposition": f'attachment; filename="shieldci_{clean_name}_{scan_id[:8]}.pdf"'}
        )
    else:
        return JSONResponse(
            content=scan.model_dump(),
            headers={"Content-Disposition": f'attachment; filename="shieldci_{clean_name}_{scan_id[:8]}.json"'}
        )


@app.get("/api/scans/{scan_id}/pdf")
async def download_scan_pdf(
    scan_id: str,
    current_user: Optional[UserResponse] = Depends(get_current_user_optional)
):
    """
    Directly downloads the executive PDF security audit report.
    """
    return await export_scan(scan_id=scan_id, format="pdf", current_user=current_user)



@app.get("/api/scans/{scan_id}/patch")
async def download_scan_patch(
    scan_id: str,
    current_user: Optional[UserResponse] = Depends(get_current_user_optional)
):
    """
    Downloads the 1-click self-healing git unified patch (.patch) or server configuration.
    Applicable directly with `git apply shieldci-remediation.patch`.
    """
    scan = storage.get_scan(scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan result not found.")
    _assert_scan_access(scan, current_user)
    _assert_mfa_policy_satisfied(_resolve_optional_user(current_user))

    clean_name = "".join(c if c.isalnum() or c in "-_" else "_" for c in scan.repo_name)
    patch_content = scan.unified_patch or (
        "# ShieldCI Automated Remediation\n"
        "# No code-level patches required for this asset.\n"
    )

    return PlainTextResponse(
        content=patch_content,
        media_type="text/x-diff",
        headers={"Content-Disposition": f'attachment; filename="shieldci_remediation_{clean_name}_{scan_id[:8]}.patch"'}
    )


@app.get("/api/scans/{scan_id}/attack-graph")
async def get_scan_attack_graph(
    scan_id: str,
    current_user: Optional[UserResponse] = Depends(get_current_user_optional)
):
    """
    Retrieves the correlated Attack Graph and Toxic Combinations for a scan.
    """
    scan = storage.get_scan(scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan result not found.")
    _assert_scan_access(scan, current_user)
    _assert_mfa_policy_satisfied(_resolve_optional_user(current_user))

    if scan.attack_graph:
        return scan.attack_graph
    
    # Fallback compute if older scan record
    toxic_combos, graph = orchestrator.correlator.correlate(
        findings=scan.findings,
        target_name=scan.repo_name
    )
    return graph


@app.post("/api/remediation/ai-fix", response_model=AIRemediationResponse)
async def generate_ai_remediation(
    req: AIRemediationRequest,
    current_user: Optional[UserResponse] = Depends(get_current_user_optional)
):
    """
    Synthesizes an intelligent, context-aware code fix and unified git diff patch
    for a specific vulnerability finding.
    """
    scan = storage.get_scan(req.scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan result not found.")
    _assert_scan_access(scan, current_user)
    _assert_mfa_policy_satisfied(_resolve_optional_user(current_user))

    target_finding = next((f for f in scan.findings if f.id == req.finding_id), None)
    if not target_finding:
        raise HTTPException(status_code=404, detail=f"Finding '{req.finding_id}' not found in scan.")

    # Resolve repo file path (for live web URL findings, inspect vercel.json if present)
    is_live_web_url = (
        target_finding.category == FindingCategory.WEB_EXPOSURE
        and str(target_finding.file_path or "").strip().lower().startswith(("http://", "https://"))
    )
    lookup_rel_path = "vercel.json" if is_live_web_url else target_finding.file_path.lstrip("/\\")

    # Try reading original file content ONLY if path is strictly confined within an allowed local root
    original_content = None
    if scan.target_path and os.path.exists(scan.target_path) and RepoFetcher.is_allowed_local_scan_path(scan.target_path):
        base_real = os.path.realpath(scan.target_path)
        candidate_real = os.path.realpath(os.path.join(base_real, lookup_rel_path))
        try:
            in_bounds = os.path.commonpath([base_real, candidate_real]) == base_real
        except ValueError:
            in_bounds = False
        if in_bounds and os.path.isfile(candidate_real):
            try:
                with open(candidate_real, "r", encoding="utf-8", errors="ignore") as f:
                    original_content = f.read()
            except Exception:
                pass

    # If original_content is None and target is a remote GitHub repo, fetch directly
    if not original_content:
        repo_hint = req.repo_url or scan.repo_url or scan.target_path or scan.repo_name
        if not repo_hint or ("/" not in str(repo_hint).strip() and not str(repo_hint).strip().startswith("http")):
            if scan.repo_url and ("/" in scan.repo_url or "github.com" in scan.repo_url):
                repo_hint = scan.repo_url
            elif scan.target_path and ("/" in scan.target_path or "github.com" in scan.target_path):
                repo_hint = scan.target_path

        parsed = GitHubService.parse_repo_owner_name(repo_hint)
        if parsed:
            owner, repo = parsed
            branch = scan.branch or "main"
            clean_fp = lookup_rel_path.replace("\\", "/").lstrip("/")
            token = (req.github_token or "").strip() or None
            headers = {"User-Agent": "ShieldCI-Exposure-Manager/2.0"}
            if token:
                headers["Authorization"] = f"Bearer {token}"

            # 1. Fetch via authenticated GitHub Contents API (works for both public and private repos)
            try:
                import requests
                ref_query = f"?ref={branch}" if scan.branch else ""
                api_url = f"{GitHubService.GITHUB_API_BASE}/repos/{owner}/{repo}/contents/{clean_fp}{ref_query}"
                r = await asyncio.to_thread(requests.get, api_url, headers=headers, timeout=8)
                if r.status_code == 200:
                    data = r.json()
                    if data.get("encoding") == "base64" and "content" in data:
                        original_content = base64.b64decode(data["content"]).decode("utf-8", errors="ignore")
            except Exception:
                pass

            # 2. Fallback to raw.githubusercontent.com
            if not original_content:
                raw_url = f"https://raw.githubusercontent.com/{owner}/{repo}/{branch}/{clean_fp}"
                try:
                    import requests
                    raw_resp = await asyncio.to_thread(requests.get, raw_url, headers=headers, timeout=8)
                    if raw_resp.status_code == 200:
                        original_content = raw_resp.text
                except Exception:
                    pass

    return AIRemediator.generate_remediation(
        finding=target_finding,
        original_content=original_content,
        instructions=req.instructions,
        model=req.model
    )


def _resolve_repo_target_from_scan(requested_repo: Optional[str], scan: Optional[ScanResult]) -> Optional[str]:
    """Prefers explicit GitHub repo targets and falls back to valid GitHub targets from the scan record."""
    repo_target = requested_repo.strip() if requested_repo else None
    if scan:
        needs_owner_or_url = not repo_target or ("/" not in repo_target and not repo_target.startswith("http"))
        if needs_owner_or_url:
            for candidate in (scan.repo_url, scan.target_path):
                if candidate and GitHubService.parse_repo_owner_name(candidate):
                    return candidate
            if not repo_target and scan.repo_name:
                return scan.repo_name
    return repo_target


@app.post("/api/remediation/github-pr", response_model=GitHubPROpenResponse)
async def create_remediation_github_pr(
    req: GitHubPROpenRequest,
    current_user: Optional[UserResponse] = Depends(get_current_user_optional)
):
    """
    Creates a new branch on GitHub, commits the remediated file content,
    and opens a complete Pull Request with security advisories.
    """
    scan = storage.get_scan(req.scan_id) if req.scan_id else None
    if req.scan_id and not scan:
        raise HTTPException(status_code=404, detail=f"Scan record '{req.scan_id}' not found.")
    if scan:
        _assert_scan_access(scan, current_user)
    elif not _resolve_optional_user(current_user):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication or a valid scan context is required to open remediation PRs."
        )
    _assert_mfa_policy_satisfied(_resolve_optional_user(current_user))
    repo_target = _resolve_repo_target_from_scan(req.repo_url, scan)

    if not repo_target:
        raise HTTPException(
            status_code=400,
            detail="GitHub repository target URL or owner/repo slug is required."
        )

    target_finding = None
    if scan and req.finding_id:
        target_finding = next((f for f in scan.findings if f.id == req.finding_id), None)

    res = await asyncio.to_thread(
        GitHubService.open_remediation_pr,
        repo_target=repo_target,
        file_path=req.file_path,
        remediated_content=req.remediated_content,
        finding_title=req.finding_title,
        finding_id=req.finding_id or "secfix",
        github_token=req.github_token,
        branch_name=req.branch_name,
        pr_title=req.pr_title,
        pr_body=req.pr_body,
        finding=target_finding
    )
    return res


@app.post("/api/remediation/batch-pr", response_model=GitHubPROpenResponse)
async def create_batch_remediation_github_pr(
    req: GitHubBatchPROpenRequest,
    current_user: Optional[UserResponse] = Depends(get_current_user_optional)
):
    """
    Consolidated 1-Click Remediation:
    Surgically applies fixes for ALL findings across multiple files in a repository,
    commits them all into a single Git branch, and opens ONE unified Pull Request.
    """
    scan = storage.get_scan(req.scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail=f"Scan record '{req.scan_id}' not found.")
    _assert_scan_access(scan, current_user)
    _assert_mfa_policy_satisfied(_resolve_optional_user(current_user))

    repo_target = _resolve_repo_target_from_scan(req.repo_url, scan)

    if not repo_target:
        raise HTTPException(
            status_code=400,
            detail="GitHub repository target URL or owner/repo slug is required."
        )

    if not scan.findings:
        raise HTTPException(status_code=400, detail="No findings found to remediate in this scan.")

    res = await asyncio.to_thread(
        GitHubService.open_batch_remediation_pr,
        repo_target=repo_target,
        findings=scan.findings,
        github_token=req.github_token,
        branch_name=req.branch_name,
        pr_title=req.pr_title
    )
    return res


@app.post("/api/copilot/chat", response_model=CopilotChatResponse)
async def copilot_chat_interaction(
    req: CopilotChatRequest,
    current_user: Optional[UserResponse] = Depends(get_current_user_optional)
):
    """
    Interactive Security Copilot: provides conversational insights regarding findings,
    attack graph simulations, blast radius, and remediation strategies.
    """
    scan = None
    if req.scan_id:
        scan = storage.get_scan(req.scan_id)
        if scan:
            _assert_scan_access(scan, current_user)

    return SecurityCopilot.chat(
        message=req.message,
        scan=scan,
        finding_id=req.finding_id,
        history=req.history
    )


@app.post("/api/scan/triangulate", response_model=ScanResult)
async def scan_with_triangulation(
    request: ScanRequest,
    http_req: Request = None,
    current_user: Optional[UserResponse] = Depends(get_current_user_optional)
):
    """
    Automated Triangulation Scan:
    Inspects repository configs (compose, env, workflows) to auto-discover and probe
    live web endpoints and databases, linking all exposures into a unified attack graph.
    """
    user = current_user if isinstance(current_user, UserResponse) else None
    enforce_guest_quota(http_req, user)
    enforce_developer_domain_access(user, TargetCategory.REPOSITORY)
    _assert_mfa_policy_satisfied(user)
    if user:
        request.user_email = user.email

    target = request.target or request.repo_url or request.target_path
    if not target or not target.strip():
        raise HTTPException(status_code=400, detail="Target repository URL or path is required.")

    _validate_scan_target_ssrf(target.strip(), TargetCategory.REPOSITORY)
    request.auto_triangulate = True
    try:
        return await asyncio.to_thread(orchestrator.run_scan, request)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=f"Scan Error: {str(e)}")
    except Exception as e:
        raise HTTPException(status_code=500, detail=_safe_error_detail("Triangulation Scan Error", e))


# Scheduled Scans Endpoints (Restricted to Authenticated Users)
@app.get("/api/schedules", response_model=List[ScheduledScan])
async def list_schedules(current_user: UserResponse = Depends(get_current_user)):
    """Lists continuous automated scheduled scans for the authenticated user."""
    user = current_user if isinstance(current_user, UserResponse) else None
    if not user:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Authentication required. Please sign in.")
    return storage.get_schedules(user_email=user.email)


@app.post("/api/schedules", response_model=ScheduledScan)
async def create_schedule(
    req: ScheduleCreateRequest,
    current_user: UserResponse = Depends(get_current_user)
):
    """Creates a new recurring automated scan. Requires an authenticated account."""
    user = current_user if isinstance(current_user, UserResponse) else None
    if not user:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Authentication required. Please sign in.")

    enforce_developer_domain_access(user, req.target_type)
    _assert_mfa_policy_satisfied(user)

    if not req.target or not req.target.strip():
        raise HTTPException(status_code=400, detail="Target URL, path, or connection string is required.")

    sched_target = req.target.strip()
    detected_sched_type = req.target_type or orchestrator.detect_target_type(sched_target)
    _validate_scan_target_ssrf(sched_target, detected_sched_type)

    schedule = scheduler.create_schedule(
        target=req.target.strip(),
        target_type=req.target_type,
        branch=req.branch,
        interval_minutes=req.interval_minutes,
        fail_on_severity=req.fail_on_severity,
        max_allowed_pes=req.max_allowed_pes,
        user_email=user.email
    )
    return schedule


@app.post("/api/schedules/{schedule_id}/run")
async def trigger_schedule_now(
    schedule_id: str,
    current_user: UserResponse = Depends(get_current_user)
):
    """Triggers an immediate execution of a scheduled scan in the background. Requires authentication."""
    user = current_user if isinstance(current_user, UserResponse) else None
    if not user:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Authentication required. Please sign in.")

    matched = _assert_schedule_access(schedule_id, user)
    if getattr(user, "role", None) == "developer":
        enforce_developer_domain_access(user, matched.target_type)

    await asyncio.to_thread(scheduler.run_scheduled_job, schedule_id)
    return {"status": "triggered", "schedule_id": schedule_id}


async def _authorize_cron_or_admin(
    authorization: Optional[str],
    current_user: Optional[UserResponse],
) -> str:
    """Authorizes external/serverless cron via Bearer CRON_SECRET or an authenticated admin."""
    auth_header = authorization if isinstance(authorization, str) else None
    cron_secret = os.getenv("CRON_SECRET", "").strip()
    if cron_secret and auth_header:
        parts = auth_header.strip().split(None, 1)
        if len(parts) == 2 and parts[0].lower() == "bearer":
            if hmac.compare_digest(parts[1].strip().encode("utf-8"), cron_secret.encode("utf-8")):
                return "cron"

    user = _resolve_optional_user(current_user)
    if not user and auth_header:
        user = await get_current_user_optional(auth_header)
    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Valid CRON_SECRET Bearer token or administrator credentials required.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    await require_admin(user)
    return "admin"


async def _execute_schedule_tick(
    authorization: Optional[str] = None,
    current_user: Optional[UserResponse] = None,
):
    actor = await _authorize_cron_or_admin(authorization, current_user)
    await asyncio.to_thread(scheduler._check_and_run_schedules)
    return {
        "status": "completed",
        "triggered_by": actor,
        "scheduler_mode": "cron" if settings.IS_SERVERLESS else "background_thread",
        "executed_at": datetime.utcnow().isoformat() + "Z",
    }


@app.post("/api/schedules/tick")
async def trigger_schedule_tick(
    authorization: Optional[str] = Header(None),
    current_user: Optional[UserResponse] = Depends(get_current_user_optional),
):
    """Evaluates and runs due scheduled scans (for serverless cron or admin triggers)."""
    return await _execute_schedule_tick(authorization=authorization, current_user=current_user)


@app.get("/api/cron/schedules")
async def vercel_cron_schedules(
    authorization: Optional[str] = Header(None),
    current_user: Optional[UserResponse] = Depends(get_current_user_optional),
):
    """Vercel Cron GET hook for executing due scheduled scans in serverless mode."""
    return await _execute_schedule_tick(authorization=authorization, current_user=current_user)


@app.delete("/api/schedules/{schedule_id}")
async def delete_schedule(
    schedule_id: str,
    current_user: UserResponse = Depends(get_current_user)
):
    """Deletes a scheduled scan. Requires authentication."""
    user = current_user if isinstance(current_user, UserResponse) else None
    if not user:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Authentication required. Please sign in.")

    _assert_schedule_access(schedule_id, user)
    deleted = scheduler.delete_schedule(schedule_id)
    if not deleted:
        raise HTTPException(status_code=404, detail="Schedule not found.")
    return {"status": "success", "message": f"Schedule {schedule_id} removed"}


@app.get("/api/auth/quota")
async def get_scan_quota(
    http_req: Request = None,
    current_user: Optional[UserResponse] = Depends(get_current_user_optional)
):
    """
    Returns scan quota status for the current client:
    - Logged-in users receive unlimited scans.
    - Unauthenticated guests receive up to 5 scans per day.
    """
    user = current_user if isinstance(current_user, UserResponse) else None
    if user:
        return {
            "authenticated": True,
            "unlimited": True,
            "scans_used": 0,
            "max_scans": -1,
            "remaining_scans": -1,
            "user_email": user.email
        }
    client_ip = get_client_ip(http_req)
    used, limit = storage.get_guest_quota(client_ip, limit=5)
    return {
        "authenticated": False,
        "unlimited": False,
        "scans_used": used,
        "max_scans": limit,
        "remaining_scans": max(0, limit - used),
        "user_email": None
    }


# ==============================================================
# Authentication & User Management Endpoints
# ==============================================================
@app.post("/api/auth/signup", response_model=AuthTokenResponse, status_code=status.HTTP_201_CREATED)
async def signup(req: UserSignupRequest, http_req: Request = None):
    """
    Registers a new unverified user account and dispatches an email confirmation
    code + link before first sign-in.
    """
    clean_email = req.email.strip().lower()
    existing = storage.get_user_by_email(clean_email)
    if existing:
        if not existing.get("email_verified", True):
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="An account with this email address already exists and awaits email confirmation. Please sign in to verify your email."
            )
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An account with this email address already exists. Please sign in."
        )

    # Restriction: Only authorized owner accounts can register as Administrator
    if req.role == "admin":
        if clean_email not in settings.ALLOWED_ADMIN_EMAILS:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Registration restricted: Account '{req.email}' is not authorized to register as an Administrator. Administrator privileges are restricted to configured platform administrators. Please register as a Developer or User."
            )

    # Validate email delivery readiness prior to creating the user row
    _resolve_email_delivery_mode("Account confirmation")

    pw_hash, salt = hash_password(req.password)
    user_role = req.role if req.role in ("developer", "user", "admin") else "developer"
    user = storage.create_user(
        email=clean_email,
        password_hash=pw_hash,
        salt=salt,
        full_name=req.full_name,
        organization=req.organization,
        role=user_role,
        preferred_domain=req.preferred_domain or "domain_01",
        email_verified=False,
    )

    try:
        challenge = await _issue_email_verification_challenge(
            user_id=user.id,
            clean_email=user.email,
            token_version=getattr(user, "token_version", 1),
            role=user.role,
            http_req=http_req,
            feature_label="Account confirmation",
        )
    except HTTPException:
        storage.delete_user(user.id)
        raise

    storage.refresh()
    base_msg = (
        f"Account created! Confirmation mail sent to {user.email}. "
        f"Enter the 6-digit verification code or click the confirmation link to complete your first sign in."
    )
    if challenge["verification_code"]:
        base_msg += f" Confirmation Code: {challenge['verification_code']}"

    return AuthTokenResponse(
        access_token=None,
        token_type="bearer",
        user=user,
        email_verification_required=True,
        verification_token=challenge["verification_token"],
        verification_code=challenge["verification_code"],
        verification_link=challenge["verification_link"],
        message=base_msg,
    )


@app.post("/api/auth/login", response_model=AuthTokenResponse)
async def login(req: UserLoginRequest, http_req: Request = None):
    """
    Authenticates a user with email and password, returning a cryptographically signed access token.
    Enforces brute-force rate-limiting, first-login email confirmation, and MFA policies.
    """
    clean_email = req.email.strip().lower()
    client_ip = get_client_ip(http_req)
    rate_key = f"login:{client_ip}:{clean_email}"
    if not storage.check_auth_rate_limit(rate_key):
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many failed login attempts. Please try again in 15 minutes."
        )

    user_record = storage.get_user_by_email(clean_email)
    if not user_record or not verify_password(req.password, user_record["password_hash"], user_record["salt"]):
        _, locked = storage.record_auth_failure(rate_key, max_attempts=5, window_seconds=900)
        if locked:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Too many failed login attempts. Account sign-in temporarily locked for 15 minutes."
            )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password."
        )

    # Enforce role matching if a specific portal or role was requested
    user_role = user_record.get("role", "developer")
    if req.required_role:
        if req.required_role == "admin" and user_role != "admin":
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Access denied: Account '{req.email}' does not possess Administrator privileges. Administrator login is strictly disabled for other users and developers."
            )
        elif req.required_role in ("user", "developer") and user_role not in ("user", "developer", "admin"):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Access denied: Account '{req.email}' is not authorized."
            )

    storage.clear_auth_failures(rate_key)

    # Enforce email confirmation before first sign-in on newly signed-up accounts
    if not user_record.get("email_verified", True):
        challenge = await _issue_email_verification_challenge(
            user_id=user_record["id"],
            clean_email=user_record["email"],
            token_version=user_record.get("token_version", 1),
            role=user_role,
            http_req=http_req,
            feature_label="Account confirmation",
        )
        msg = (
            f"Sign-in blocked until your email is confirmed. "
            f"A confirmation code and verification link have been sent to {user_record['email']}."
        )
        if challenge["verification_code"]:
            msg += f" Confirmation Code: {challenge['verification_code']}"
        return AuthTokenResponse(
            access_token=None,
            user=None,
            email_verification_required=True,
            verification_token=challenge["verification_token"],
            verification_code=challenge["verification_code"],
            verification_link=challenge["verification_link"],
            message=msg,
        )

    # Check if Multi-Factor Authentication (MFA) is enabled for this user account
    if user_record.get("mfa_enabled"):
        mfa_token = create_mfa_challenge_token(user_id=user_record["id"], email=user_record["email"])
        return AuthTokenResponse(
            access_token=None,
            mfa_required=True,
            mfa_token=mfa_token,
            message="Two-Factor Authentication required. Please enter the 6-digit code from your authenticator app or an emergency recovery code."
        )

    storage.update_last_login(user_record["id"])
    storage.refresh()
    user = storage.get_user_by_id(user_record["id"])
    if not user:
        raise HTTPException(status_code=500, detail="User lookup failed.")

    mandated = _is_mfa_mandated_for_user(user.role)
    token = create_access_token(user_id=user.id, email=user.email, token_version=getattr(user, "token_version", 1), role=user.role)
    return AuthTokenResponse(
        access_token=token,
        token_type="bearer",
        user=user,
        mfa_enrollment_required=mandated,
        message=(
            "Platform policy requires Multi-Factor Authentication (MFA). Complete 2FA setup at /api/auth/mfa/setup before accessing protected resources."
            if mandated else None
        )
    )


@app.post("/api/auth/email/confirm", response_model=AuthTokenResponse)
async def confirm_email_verification(req: EmailVerificationConfirmRequest):
    """
    Confirms a newly registered user's email address via either a 6-digit verification code
    or a single-use verification link token dispatched by confirmation mail.
    """
    if req.token:
        claims = decode_email_verification_token(req.token.strip(), expected_action="email_verify_link")
        if not claims or not claims.get("sub"):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Confirmation link has expired or is invalid. Please sign in to request a new confirmation email."
            )
        jti = claims.get("jti", "")
        exp_ts = int(claims.get("exp") or 0)
        is_usable, _ = storage.check_reset_token_status(jti, max_attempts=1)
        if not jti or not is_usable:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="This confirmation link has already been used or expired. Please sign in with your email and password."
            )
    elif req.verification_token and req.code:
        claims = decode_email_verification_token(req.verification_token.strip(), expected_action="email_verify_code")
        if not claims or not claims.get("sub"):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Email confirmation session has expired or is invalid. Please sign in or click Resend Confirmation Email."
            )
        jti = claims.get("jti", "")
        exp_ts = int(claims.get("exp") or 0)
        is_usable, _ = storage.check_reset_token_status(jti, max_attempts=5)
        if not jti or not is_usable:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="This confirmation session has been used or locked after too many invalid attempts. Please resend a confirmation email."
            )
        if not verify_reset_code(req.code, claims.get("code_hash", ""), jti=jti):
            attempts = storage.record_reset_token_failure(jti, exp_ts)
            if attempts >= 5:
                raise HTTPException(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    detail="Too many invalid confirmation attempts. Please request a new confirmation email."
                )
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid confirmation code. Please check your 6-digit code and try again."
            )
    else:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Provide either a confirmation link token or your 6-digit verification code."
        )

    user_id = claims["sub"]
    user_email = claims.get("email")
    user_record = storage.get_user_by_id(user_id)
    if not user_record and user_email:
        raw = storage.get_user_by_email(user_email)
        if raw:
            user_id = raw["id"]
            user_record = storage.get_user_by_id(user_id)
    if not user_record:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User account not found.")

    if claims.get("ver", 1) != getattr(user_record, "token_version", 1):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="This confirmation token is no longer valid. Please sign in to request a new confirmation email."
        )

    storage.consume_reset_token(jti, exp_ts)
    storage.mark_user_email_verified(user_id)
    if user_record.email:
        storage.clear_login_failures_for_email(user_record.email)
    storage.refresh()

    verified_user = storage.get_user_by_id(user_id)
    if not verified_user:
        raise HTTPException(status_code=500, detail="User lookup failed after email verification.")

    if verified_user.mfa_enabled:
        mfa_token = create_mfa_challenge_token(user_id=verified_user.id, email=verified_user.email)
        return AuthTokenResponse(
            access_token=None,
            mfa_required=True,
            mfa_token=mfa_token,
            message="Email confirmed! Please complete Two-Factor Authentication to finish signing in."
        )

    storage.update_last_login(user_id)
    storage.refresh()
    verified_user = storage.get_user_by_id(user_id) or verified_user

    mandated = _is_mfa_mandated_for_user(verified_user.role)
    access_token = create_access_token(
        user_id=verified_user.id,
        email=verified_user.email,
        token_version=getattr(verified_user, "token_version", 1),
        role=verified_user.role,
    )
    return AuthTokenResponse(
        access_token=access_token,
        token_type="bearer",
        user=verified_user,
        mfa_enrollment_required=mandated,
        message=(
            "Email confirmed! Platform policy requires Multi-Factor Authentication (MFA). Complete 2FA setup now."
            if mandated else "Email confirmed successfully! You are now signed in."
        ),
    )


@app.post("/api/auth/email/resend", response_model=AuthTokenResponse)
async def resend_email_verification(req: EmailVerificationResendRequest, http_req: Request = None):
    """Dispatches a fresh account confirmation email (6-digit code + clickable link) for unverified accounts."""
    _resolve_email_delivery_mode("Account confirmation")

    clean_email = (req.email or "").strip().lower()
    user_record: Optional[Dict[str, Any]] = None

    if req.verification_token:
        claims = decode_email_verification_token(req.verification_token.strip(), expected_action="email_verify_code")
        if claims and claims.get("email"):
            clean_email = claims["email"].strip().lower()

    if not clean_email:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Provide your registered email address or active confirmation session."
        )

    client_ip = get_client_ip(http_req)
    rate_key = f"resend_email:{client_ip}:{clean_email}"
    if not storage.check_auth_rate_limit(rate_key):
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many confirmation email requests. Please wait a few minutes before requesting another email."
        )
    storage.record_auth_failure(rate_key, max_attempts=5, window_seconds=300)

    user_record = storage.get_user_by_email(clean_email)
    if not user_record or user_record.get("email_verified", True):
        return AuthTokenResponse(
            access_token=None,
            email_verification_required=True,
            message=f"If an unverified account exists for {clean_email}, a new confirmation email has been sent."
        )

    challenge = await _issue_email_verification_challenge(
        user_id=user_record["id"],
        clean_email=user_record["email"],
        token_version=user_record.get("token_version", 1),
        role=user_record.get("role", "developer"),
        http_req=http_req,
        feature_label="Account confirmation",
    )
    msg = f"A fresh confirmation code and link have been sent to {user_record['email']}."
    if challenge["verification_code"]:
        msg += f" Confirmation Code: {challenge['verification_code']}"
    return AuthTokenResponse(
        access_token=None,
        email_verification_required=True,
        verification_token=challenge["verification_token"],
        verification_code=challenge["verification_code"],
        verification_link=challenge["verification_link"],
        message=msg,
    )


@app.post("/api/auth/mfa/verify", response_model=AuthTokenResponse)
async def verify_mfa_challenge(req: MfaVerifyRequest):
    """
    Verifies 6-digit TOTP code or single-use recovery code against an active MFA challenge token.
    Enforces single-use jti consumption and 5-attempt lockout.
    """
    claims = decode_mfa_challenge_token(req.mfa_token)
    if not claims or not claims.get("sub"):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="MFA challenge session has expired or is invalid. Please sign in again with your password."
        )

    jti = claims.get("jti", "")
    exp_ts = int(claims.get("exp") or 0)
    if jti:
        is_usable, _ = storage.check_reset_token_status(jti, max_attempts=5)
        if not is_usable:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="MFA challenge session has been consumed or locked due to too many invalid attempts. Please sign in again."
            )

    user_id = claims["sub"]
    mfa_creds = storage.get_user_mfa_credentials(user_id)
    if not mfa_creds or not mfa_creds.get("mfa_enabled"):
        raise HTTPException(status_code=400, detail="MFA is not enabled for this user account.")

    code_clean = req.code.strip()
    is_valid = False

    # 1. Try TOTP code first (6 digits)
    digits_only = code_clean.replace(" ", "").replace("-", "")
    if len(digits_only) == 6 and digits_only.isdigit():
        if verify_totp_code(mfa_creds["mfa_secret"], digits_only):
            is_valid = True

    # 2. Try single-use recovery backup codes
    if not is_valid:
        matched, matched_hash = verify_recovery_code(code_clean, mfa_creds.get("recovery_codes", []))
        if matched and matched_hash:
            storage.consume_user_recovery_code(user_id, matched_hash)
            is_valid = True

    if not is_valid:
        if jti:
            attempts = storage.record_reset_token_failure(jti, exp_ts)
            if attempts >= 5:
                raise HTTPException(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    detail="Too many invalid MFA verification attempts. Please sign in again."
                )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid authentication code or recovery code. Please try again."
        )

    if jti:
        storage.consume_reset_token(jti, exp_ts)

    user = storage.get_user_by_id(user_id)
    if not user:
        raise HTTPException(status_code=500, detail="User lookup failed.")
    if not getattr(user, "email_verified", True):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Sign-in blocked: Please confirm your email address before signing in."
        )

    storage.update_last_login(user_id)
    storage.refresh()
    user = storage.get_user_by_id(user_id) or user

    token = create_access_token(user_id=user.id, email=user.email, token_version=getattr(user, "token_version", 1), role=user.role)
    return AuthTokenResponse(
        access_token=token,
        token_type="bearer",
        user=user,
        message="Two-factor authentication verified successfully."
    )


@app.get("/api/auth/me", response_model=UserResponse)
async def get_my_profile(current_user: UserResponse = Depends(get_current_user)):
    """
    Retrieves the currently authenticated user's profile from the session token.
    """
    return current_user


@app.post("/api/auth/logout")
async def logout(current_user: Optional[UserResponse] = Depends(get_current_user_optional)):
    """
    Revokes the active session server-side by incrementing token_version and syncs DB state.
    """
    user = _resolve_optional_user(current_user)
    if user:
        storage.increment_user_token_version(user.id)
    db_status = storage.refresh()
    return {
        "status": "success",
        "message": "Successfully logged out.",
        "database": db_status
    }


@app.post("/api/database/refresh")
async def refresh_database(current_user: UserResponse = Depends(get_current_user)):
    """
    Explicitly re-validates database connectivity and synchronizes runtime posture settings.
    """
    db_status = storage.refresh()
    orchestrator.reload_scanner_settings()
    return {
        "status": "refreshed",
        "database": db_status
    }


@app.put("/api/auth/profile", response_model=UserResponse)
async def update_profile(
    req: UserProfileUpdateRequest,
    current_user: UserResponse = Depends(get_current_user)
):
    user = storage.update_user_profile(
        user_id=current_user.id,
        full_name=req.full_name,
        organization=req.organization
    )
    if req.preferred_domain:
        user = storage.update_user_preferred_domain(current_user.id, req.preferred_domain)
    if not user:
        raise HTTPException(status_code=404, detail="User not found.")
    return user



@app.put("/api/auth/password")
async def change_password(
    req: PasswordChangeRequest,
    current_user: UserResponse = Depends(get_current_user)
):
    """Changes user password after validating existing credentials."""
    raw_user = storage.get_user_by_email(current_user.email)
    if not raw_user:
        raise HTTPException(status_code=404, detail="User not found.")

    if not verify_password(req.current_password, raw_user["password_hash"], raw_user["salt"]):
        raise HTTPException(status_code=400, detail="Current password is incorrect.")

    new_hash, new_salt = hash_password(req.new_password)
    updated = storage.update_user_password(current_user.id, new_hash, new_salt)
    if not updated:
        raise HTTPException(status_code=500, detail="Failed to update password.")

    storage.clear_login_failures_for_email(current_user.email)

    # Retrieve updated user record to get new token_version and issue fresh session token
    updated_user = storage.get_user_by_id(current_user.id)
    new_token = create_access_token(
        user_id=current_user.id,
        email=current_user.email,
        token_version=getattr(updated_user, "token_version", 1),
        role=getattr(updated_user, "role", "developer")
    )

    return {
        "status": "success",
        "message": "Password changed successfully.",
        "access_token": new_token,
        "token_type": "bearer",
        "user": updated_user
    }


def _verify_user_mfa_challenge_code(user_id: str, mfa_code: Optional[str], missing_detail: str) -> bool:
    """Verifies TOTP or single-use recovery code for an MFA-enabled user."""
    if not mfa_code or not mfa_code.strip():
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=missing_detail
        )
    mfa_creds = storage.get_user_mfa_credentials(user_id)
    if not mfa_creds:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="MFA credentials could not be verified."
        )
    mfa_clean = mfa_code.strip()
    digits_only = mfa_clean.replace(" ", "").replace("-", "")
    if len(digits_only) == 6 and digits_only.isdigit():
        if verify_totp_code(mfa_creds["mfa_secret"], digits_only):
            return True
    matched, matched_hash = verify_recovery_code(mfa_clean, mfa_creds.get("recovery_codes", []))
    if matched and matched_hash:
        storage.consume_user_recovery_code(user_id, matched_hash)
        return True
    return False


@app.delete("/api/auth/account")
@app.delete("/api/auth/me")
async def delete_own_account(
    req: AccountDeleteRequest,
    current_user: UserResponse = Depends(get_current_user)
):
    """Permanently deletes the authenticated user's own account after password (and MFA if enabled) verification."""
    raw_user = storage.get_user_by_email(current_user.email)
    if not raw_user:
        raise HTTPException(status_code=404, detail="User not found.")

    if (
        current_user.email.strip().lower() in settings.ALLOWED_ADMIN_EMAILS
        and os.getenv("SHIELDCI_ADMIN_PASSWORD", "").strip()
    ):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Server-configured platform owner accounts cannot be self-deleted while SHIELDCI_ADMIN_PASSWORD is active."
        )

    if not verify_password(req.password, raw_user["password_hash"], raw_user["salt"]):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Incorrect account password."
        )

    if bool(raw_user.get("mfa_enabled")) or getattr(current_user, "mfa_enabled", False):
        if not _verify_user_mfa_challenge_code(
            current_user.id,
            req.mfa_code,
            missing_detail="Multi-Factor Authentication (MFA) code or recovery code is required to delete your account."
        ):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid Multi-Factor Authentication (MFA) code or recovery code."
            )

    deleted = storage.delete_user(current_user.id)
    if not deleted:
        raise HTTPException(status_code=500, detail="Failed to delete user account.")

    storage.clear_login_failures_for_email(current_user.email)
    storage.refresh()

    return {
        "status": "success",
        "message": f"Account '{current_user.email}' has been permanently deleted.",
        "deleted_id": current_user.id
    }


def _resolve_email_delivery_mode(feature_label: str = "Password reset") -> Tuple[str, bool]:
    """
    Validates email delivery readiness and determines whether local/test demo codes may be exposed.
    Never exposes codes in production/serverless or when SMTP_HOST is configured.
    """
    smtp_host = os.getenv("SMTP_HOST", "").strip()
    is_pytest = bool(os.getenv("PYTEST_CURRENT_TEST"))
    allow_demo_flag = os.getenv("SHIELDCI_ALLOW_DEMO_RESET_CODE", "").lower()

    expose_demo_code = (
        (is_pytest and allow_demo_flag not in ("false", "0", "no") and not smtp_host)
        or (
            not settings.IS_SERVERLESS
            and settings.APP_ENV == "development"
            and allow_demo_flag in ("true", "1", "yes")
            and not smtp_host
        )
    )

    if not expose_demo_code and not smtp_host:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=f"{feature_label} email delivery is not configured on this server (SMTP_HOST unset). Contact your administrator."
        )
    return smtp_host, expose_demo_code


def _resolve_verification_base_url(http_req: Optional[Request] = None) -> str:
    """Resolves public origin URL for confirmation links safely."""
    configured = (os.getenv("PUBLIC_BASE_URL") or os.getenv("SHIELDCI_PUBLIC_URL") or "").strip().rstrip("/")
    if configured.startswith(("http://", "https://")):
        return configured
    if http_req is not None:
        try:
            parsed = urllib.parse.urlparse(str(http_req.base_url))
            host = (parsed.hostname or "").lower()
            if host in ("localhost", "127.0.0.1") or host.endswith(".vercel.app"):
                return f"{parsed.scheme}://{parsed.netloc}".rstrip("/")
        except Exception:
            pass
    return _resolve_public_base_url()


def _send_smtp_email(
    to_email: str,
    subject: str,
    body_text: str,
    body_html: Optional[str] = None,
) -> None:
    """Sends a transactional plain-text / multipart HTML email over configured SMTP."""
    smtp_host = os.getenv("SMTP_HOST", "").strip()
    if not smtp_host:
        raise RuntimeError("SMTP_HOST is not configured.")
    smtp_port = int(os.getenv("SMTP_PORT", "587"))
    smtp_user = os.getenv("SMTP_USER", "").strip()
    smtp_password = os.getenv("SMTP_PASSWORD", "")
    smtp_from = os.getenv("SMTP_FROM", smtp_user or "noreply@shieldci.local").strip()
    use_tls = os.getenv("SMTP_USE_TLS", "true").lower() in ("true", "1", "yes")

    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = smtp_from
    msg["To"] = to_email
    msg.set_content(body_text)
    if body_html:
        msg.add_alternative(body_html, subtype="html")

    if use_tls and smtp_port == 465:
        ctx = _ssl.create_default_context()
        with smtplib.SMTP_SSL(smtp_host, smtp_port, timeout=10, context=ctx) as server:
            if smtp_user:
                server.login(smtp_user, smtp_password)
            server.send_message(msg)
    else:
        with smtplib.SMTP(smtp_host, smtp_port, timeout=10) as server:
            if use_tls:
                server.starttls(context=_ssl.create_default_context())
            if smtp_user:
                server.login(smtp_user, smtp_password)
            server.send_message(msg)


def _send_password_reset_email(to_email: str, reset_code: str, account_type_label: str) -> None:
    """Sends a password reset verification code over configured SMTP."""
    _send_smtp_email(
        to_email=to_email,
        subject=f"ShieldCI {account_type_label} Password Reset Code",
        body_text=(
            f"Your ShieldCI password reset verification code is: {reset_code}\n\n"
            f"This code expires in 15 minutes and can only be used once.\n"
            f"If you did not request a password reset, please ignore this email."
        ),
    )


def _send_confirmation_email(
    to_email: str,
    verification_code: str,
    verification_link: str,
    account_type_label: str,
) -> None:
    """Dispatches both a 6-digit confirmation code and clickable confirmation link over SMTP."""
    escaped_link = html.escape(verification_link, quote=True)
    escaped_code = html.escape(verification_code)
    escaped_role = html.escape(account_type_label)
    body_text = (
        f"Welcome to ShieldCI!\n\n"
        f"Please confirm your {account_type_label} account email before your first sign in.\n\n"
        f"Your 6-digit confirmation code: {verification_code}\n\n"
        f"Or click the confirmation link below:\n"
        f"{verification_link}\n\n"
        f"This confirmation code and link expire in 30 minutes and can only be used once.\n"
        f"If you did not create a ShieldCI account, you can safely ignore this email."
    )
    body_html = (
        f"<div style=\"font-family:Arial,sans-serif;max-width:560px;margin:0 auto;padding:24px;"
        f"background:#0f172a;color:#e2e8f0;border-radius:12px;\">"
        f"<h2 style=\"color:#ffffff;margin-top:0;\">Confirm your ShieldCI {escaped_role} account</h2>"
        f"<p style=\"color:#cbd5e1;font-size:14px;line-height:1.6;\">"
        f"Verify your email address to activate your ShieldCI account and complete your first sign in.</p>"
        f"<div style=\"background:#1e293b;border:1px solid #334155;border-radius:10px;padding:16px;"
        f"text-align:center;margin:20px 0;\">"
        f"<div style=\"font-size:11px;color:#94a3b8;text-transform:uppercase;letter-spacing:1px;\">"
        f"6-Digit Confirmation Code</div>"
        f"<div style=\"font-size:28px;font-weight:bold;letter-spacing:6px;color:#fbbf24;margin-top:6px;\">"
        f"{escaped_code}</div></div>"
        f"<p style=\"text-align:center;margin:24px 0;\">"
        f"<a href=\"{escaped_link}\" style=\"display:inline-block;padding:12px 24px;background:#4f46e5;"
        f"color:#ffffff;text-decoration:none;font-weight:bold;border-radius:8px;font-size:14px;\">"
        f"Confirm Email &amp; Sign In</a></p>"
        f"<p style=\"color:#94a3b8;font-size:12px;word-break:break-all;\">"
        f"Or copy and open this link:<br/>{escaped_link}</p>"
        f"<p style=\"color:#64748b;font-size:11px;margin-top:20px;\">"
        f"Expires in 30 minutes. If you did not create this account, you can ignore this email.</p></div>"
    )
    _send_smtp_email(
        to_email=to_email,
        subject="Confirm your ShieldCI account",
        body_text=body_text,
        body_html=body_html,
    )


async def _issue_email_verification_challenge(
    user_id: str,
    clean_email: str,
    token_version: int,
    role: Optional[str],
    http_req: Optional[Request],
    feature_label: str = "Account confirmation",
) -> Dict[str, Any]:
    """Generates code + link tokens and sends confirmation email when SMTP is enabled."""
    smtp_host, expose_demo_code = _resolve_email_delivery_mode(feature_label)
    code = generate_numeric_code(6)
    verification_token = create_email_verification_code_token(
        user_id=user_id,
        email=clean_email,
        code=code,
        token_version=token_version,
        expires_seconds=1800,
    )
    link_token = create_email_verification_link_token(
        user_id=user_id,
        email=clean_email,
        token_version=token_version,
        expires_seconds=1800,
    )
    base_url = _resolve_verification_base_url(http_req)
    verify_url = f"{base_url}/?verify_email={urllib.parse.quote(link_token, safe='')}"
    account_label = "Administrator" if role == "admin" else "User / Developer"

    if smtp_host and not expose_demo_code:
        try:
            await asyncio.to_thread(_send_confirmation_email, clean_email, code, verify_url, account_label)
        except Exception as e:
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail="Unable to dispatch account confirmation email via configured SMTP server."
            ) from e

    return {
        "verification_token": verification_token,
        "verification_code": code if expose_demo_code else None,
        "verification_link": verify_url if expose_demo_code else None,
    }


# ==============================================================
# Password Reset / Forgot Password Endpoints (Both Admin & Users)
# ==============================================================
@app.post("/api/auth/password/reset-request", response_model=PasswordResetRequestResponse)
@app.post("/api/auth/forgot-password", response_model=PasswordResetRequestResponse)
async def request_password_reset(req: PasswordResetRequest):
    """
    Initiates password reset process for Admin or User accounts.
    Prevents user/role enumeration, dispatches via SMTP in production, and binds reset PINs
    with a server-secret HMAC + single-use jti.
    """
    clean_email = req.email.strip().lower()
    smtp_host, expose_demo_code = _resolve_email_delivery_mode("Password reset")

    user_record = storage.get_user_by_email(clean_email)
    user_role = user_record.get("role", "developer") if user_record else None
    is_role_eligible = (
        user_record is not None
        and not (req.role == "admin" and user_role != "admin")
        and not (req.role in ("user", "developer") and user_role not in ("user", "developer", "admin"))
    )

    # Generate 6-digit numeric verification code (also performed for ineligible targets to equalize timing)
    reset_code = generate_numeric_code(6)
    generic_msg = f"If an eligible account exists for {clean_email}, a password reset verification code has been dispatched."

    if not is_role_eligible:
        decoy_token = create_password_reset_token(
            user_id="00000000-0000-0000-0000-000000000000",
            email=clean_email,
            code=reset_code,
            token_version=1,
            expires_seconds=900,
            dummy=True
        )
        return PasswordResetRequestResponse(
            status="success",
            message=generic_msg,
            reset_token=decoy_token,
            reset_code=None,
            email=clean_email,
            role=req.role or "developer",
            mfa_required=False
        )

    token_version = user_record.get("token_version", 1)
    reset_token = create_password_reset_token(
        user_id=user_record["id"],
        email=clean_email,
        code=reset_code,
        token_version=token_version,
        expires_seconds=900,
        dummy=False
    )

    mfa_enabled = bool(user_record.get("mfa_enabled"))
    account_type_label = "Administrator" if user_role == "admin" else "User / Developer"

    if smtp_host and not expose_demo_code:
        try:
            await asyncio.to_thread(_send_password_reset_email, clean_email, reset_code, account_type_label)
        except Exception as e:
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail="Unable to dispatch password reset email via configured SMTP server."
            ) from e

    if expose_demo_code:
        message = (
            f"Password reset verification code generated for {account_type_label} account ({clean_email}). "
            f"Verification Code: {reset_code}"
        )
    else:
        message = generic_msg

    return PasswordResetRequestResponse(
        status="success",
        message=message,
        reset_token=reset_token,
        reset_code=reset_code if expose_demo_code else None,
        email=clean_email,
        role=user_role,
        mfa_required=mfa_enabled
    )


@app.post("/api/auth/password/reset-confirm", response_model=PasswordResetConfirmResponse)
@app.post("/api/auth/forgot-password/confirm", response_model=PasswordResetConfirmResponse)
async def confirm_password_reset(req: PasswordResetConfirmRequest):
    """
    Verifies the reset code against the signed reset token and updates the account password.
    Enforces single-use jti consumption and strict 5-attempt brute-force lockout.
    """
    claims = decode_password_reset_token(req.reset_token)
    if not claims or not claims.get("sub"):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Password reset session has expired or is invalid. Please request a new reset verification code."
        )

    jti = claims.get("jti", "")
    exp_ts = int(claims.get("exp") or 0)
    if claims.get("dummy") or not jti:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid verification code. Please check your 6-digit code and try again."
        )

    is_usable, _ = storage.check_reset_token_status(jti, max_attempts=5)
    if not is_usable:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="This password reset session has been used or locked after too many invalid attempts. Please request a new verification code."
        )

    user_id = claims["sub"]
    user_email = claims.get("email")

    user_record = storage.get_user_by_id(user_id)
    if not user_record:
        raw = storage.get_user_by_email(user_email) if user_email else None
        if not raw:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User account not found.")
        user_id = raw["id"]
        user_record = storage.get_user_by_id(user_id)

    # Invalidate if user's token version changed since reset token was issued
    current_token_ver = getattr(user_record, "token_version", 1)
    if claims.get("ver", 1) != current_token_ver:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="This password reset token has already been used or was invalidated. Please request a new verification code."
        )

    # Constant-time server-secret HMAC comparison of reset code bound to jti
    if not verify_reset_code(req.code, claims.get("code_hash", ""), jti=jti):
        attempts = storage.record_reset_token_failure(jti, exp_ts)
        if attempts >= 5:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Too many invalid verification attempts. Please request a new reset verification code."
            )
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid verification code. Please check your 6-digit code and try again."
        )

    # If MFA is active on account, MFA verification is mandatory (no omission bypass)
    if getattr(user_record, "mfa_enabled", False):
        if not _verify_user_mfa_challenge_code(
            user_id,
            req.mfa_code,
            missing_detail="Multi-Factor Authentication (MFA) code or recovery code is required to complete password reset."
        ):
            storage.record_reset_token_failure(jti, exp_ts)
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid Multi-Factor Authentication (MFA) code or recovery code."
            )

    # Mark token consumed prior to credential update so concurrent replays fail
    storage.consume_reset_token(jti, exp_ts)

    # Hash and persist new password
    pw_hash, salt = hash_password(req.new_password)
    updated = storage.update_user_password(user_id, pw_hash, salt)
    if not updated:
        raise HTTPException(status_code=500, detail="Failed to update password in database.")

    target_email = getattr(user_record, "email", None) or user_email
    if target_email:
        storage.clear_login_failures_for_email(target_email)

    storage.refresh()

    updated_user = storage.get_user_by_id(user_id)
    if not updated_user:
        raise HTTPException(status_code=500, detail="User record retrieval failed after password update.")

    if not getattr(updated_user, "email_verified", True):
        return PasswordResetConfirmResponse(
            status="success",
            message="Password updated. Please confirm your email address via your confirmation mail before signing in.",
            access_token=None,
            token_type="bearer",
            user=None
        )

    storage.update_last_login(user_id)
    storage.refresh()
    updated_user = storage.get_user_by_id(user_id) or updated_user

    new_token = create_access_token(
        user_id=updated_user.id,
        email=updated_user.email,
        token_version=getattr(updated_user, "token_version", 1),
        role=getattr(updated_user, "role", "developer")
    )

    role_label = "Administrator" if updated_user.role == "admin" else "User"
    return PasswordResetConfirmResponse(
        status="success",
        message=f"{role_label} password has been reset successfully. You are now authenticated.",
        access_token=new_token,
        token_type="bearer",
        user=updated_user
    )


# ==============================================================
# Admin User & Role Management Endpoints (Admin Only)
# ==============================================================
@app.get("/api/admin/users", response_model=UserListResponse)
async def admin_list_users(
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
    admin_user: UserResponse = Depends(require_admin)
):
    """Lists all registered users across all domains (Admin privilege required)."""
    safe_limit = limit if isinstance(limit, int) and not isinstance(limit, bool) else 100
    safe_offset = offset if isinstance(offset, int) and not isinstance(offset, bool) else 0
    users = storage.list_users(limit=safe_limit, offset=safe_offset)
    return UserListResponse(total=len(users), users=users)


@app.put("/api/admin/users/{user_id}/role", response_model=UserResponse)
async def admin_update_user_role(
    user_id: str,
    req: UserRoleUpdateRequest,
    admin_user: UserResponse = Depends(require_admin)
):
    """Promotes or demotes a user's role and/or updates domain delegation (Admin privilege required)."""
    if user_id == admin_user.id and req.role != "admin":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Administrators cannot demote their own account. Another administrator must change your role."
        )
    updated = storage.update_user_role(user_id=user_id, new_role=req.role)
    if not updated:
        raise HTTPException(status_code=404, detail="User not found.")
    if req.preferred_domain:
        updated = storage.update_user_preferred_domain(user_id=user_id, domain=req.preferred_domain) or updated
    storage.refresh()
    return updated


@app.delete("/api/admin/users/{user_id}")
async def admin_delete_user(
    user_id: str,
    admin_user: UserResponse = Depends(require_admin)
):
    """Permanently deletes a user account (Admin privilege required)."""
    if user_id == admin_user.id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Administrators cannot delete their own account."
        )
    target = storage.get_user_by_id(user_id)
    if not target:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found."
        )
    success = storage.delete_user(user_id=user_id)
    if not success:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to delete user account."
        )
    storage.refresh()
    return {
        "status": "success",
        "message": f"User '{target.email}' was permanently deleted.",
        "deleted_id": user_id
    }


@app.post("/api/admin/users", response_model=UserResponse, status_code=status.HTTP_201_CREATED)
async def admin_create_user(
    req: AdminCreateUserRequest,
    admin_user: UserResponse = Depends(require_admin)
):
    """Directly provisions a new user/admin account (Admin privilege required)."""
    existing = storage.get_user_by_email(req.email)
    if existing:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An account with this email address already exists."
        )

    pw_hash, salt = hash_password(req.password)
    user = storage.create_user(
        email=req.email,
        password_hash=pw_hash,
        salt=salt,
        full_name=req.full_name,
        organization=req.organization,
        role=req.role,
        preferred_domain=req.preferred_domain or "domain_01"
    )
    storage.refresh()
    return user


@app.get("/api/admin/users/{user_id}/scans", response_model=UserScansResponse)
async def admin_get_user_scans(
    user_id: str,
    limit: int = Query(50, ge=1, le=200),
    admin_user: UserResponse = Depends(require_admin)
):
    """
    Retrieves all security exposure scans executed by a specified user.
    Enables administrators to inspect scan volume, targets, risk grades, and findings.
    """
    target = storage.get_user_by_id(user_id)
    if not target:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found."
        )
    user_scans = storage.get_user_scans(user_email=target.email, limit=limit)
    return UserScansResponse(
        user_id=target.id,
        email=target.email,
        full_name=target.full_name,
        total_scans=len(user_scans),
        scans=user_scans
    )


# ==============================================================
# Self-Service & Admin Multi-Factor Authentication (MFA / 2FA)
# ==============================================================
def _build_mfa_status(user: UserResponse) -> MfaStatusResponse:
    creds = storage.get_user_mfa_credentials(user.id) or {}
    codes = creds.get("recovery_codes", [])
    stats = storage.get_mfa_stats() if getattr(user, "role", "developer") == "admin" else {}
    sys_settings = storage.get_system_settings()
    return MfaStatusResponse(
        mfa_enabled=bool(creds.get("mfa_enabled", False)),
        recovery_codes_remaining=len(codes),
        enforce_admin_mfa=bool(sys_settings.get("enforce_admin_mfa", False)),
        enforce_all_users_mfa=bool(sys_settings.get("enforce_all_users_mfa", False)),
        total_users_enrolled=stats.get("enrolled_users", 0),
        total_users_count=stats.get("total_users", 0),
        adoption_percentage=stats.get("adoption_percentage", 0.0),
        metrics=stats or None
    )


def _setup_mfa_for_user(user: UserResponse) -> MfaSetupResponse:
    secret = generate_totp_secret()
    uri = get_totp_uri(secret=secret, email=user.email, issuer="ShieldCI")
    recovery_codes = generate_recovery_codes(count=8)
    return MfaSetupResponse(
        secret=secret,
        otpauth_uri=uri,
        totp_uri=uri,
        recovery_codes=recovery_codes
    )


def _enable_mfa_for_user(user: UserResponse, req: MfaEnableRequest) -> dict:
    if not verify_totp_code(req.secret, req.code):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid 6-digit verification code. Please verify the code displayed in your authenticator app."
        )

    raw_recovery_codes = req.recovery_codes if (req.recovery_codes and len(req.recovery_codes) > 0) else generate_recovery_codes(count=8)
    hashed_codes = [hash_recovery_code(c) for c in raw_recovery_codes]
    success = storage.enable_user_mfa(
        user_id=user.id,
        mfa_secret=req.secret,
        recovery_codes_hashed=hashed_codes
    )
    if not success:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to enable Multi-Factor Authentication in database."
        )

    storage.refresh()
    role_label = "administrator " if getattr(user, "role", "developer") == "admin" else ""
    return {
        "status": "success",
        "message": f"Two-factor authentication has been successfully activated on your {role_label}account.",
        "recovery_codes": raw_recovery_codes,
        "recovery_codes_count": len(hashed_codes)
    }


def _disable_mfa_for_user(user: UserResponse, req: MfaDisableRequest) -> dict:
    if _is_mfa_mandated_for_user(getattr(user, "role", "developer")):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Cannot disable MFA while Multi-Factor Authentication is enforced by platform policy."
        )
    user_record = storage.get_user_by_email(user.email)
    if not user_record or not verify_password(req.password, user_record["password_hash"], user_record["salt"]):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Incorrect account password."
        )

    if req.code:
        creds = storage.get_user_mfa_credentials(user.id) or {}
        secret = creds.get("mfa_secret")
        if secret and not verify_totp_code(secret, req.code):
            matched, _ = verify_recovery_code(req.code, creds.get("recovery_codes", []))
            if not matched:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="Invalid authenticator code or recovery code."
                )

    success = storage.disable_user_mfa(user.id)
    if not success:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to disable MFA."
        )

    storage.refresh()
    return {
        "status": "success",
        "message": "Two-factor authentication has been successfully disabled."
    }


def _regen_recovery_codes_for_user(user: UserResponse) -> dict:
    creds = storage.get_user_mfa_credentials(user.id)
    if not creds or not creds.get("mfa_enabled"):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Multi-Factor Authentication is not enabled on this account."
        )

    new_codes = generate_recovery_codes(8)
    hashed = [hash_recovery_code(c) for c in new_codes]
    storage.update_user_recovery_codes(user.id, hashed)
    return {
        "status": "success",
        "message": "New emergency recovery codes generated successfully.",
        "recovery_codes": new_codes
    }


@app.get("/api/auth/mfa/status", response_model=MfaStatusResponse)
async def user_get_mfa_status(current_user: UserResponse = Depends(get_current_user)):
    """Retrieves the authenticated user's MFA enrollment status."""
    return _build_mfa_status(current_user)


@app.post("/api/auth/mfa/setup", response_model=MfaSetupResponse)
async def user_setup_mfa(current_user: UserResponse = Depends(get_current_user)):
    """Generates a TOTP enrollment secret, URI, and backup recovery codes for any authenticated user."""
    return _setup_mfa_for_user(current_user)


@app.post("/api/auth/mfa/enable")
async def user_enable_mfa(req: MfaEnableRequest, current_user: UserResponse = Depends(get_current_user)):
    """Verifies TOTP code and enables MFA for the authenticated user."""
    return _enable_mfa_for_user(current_user, req)


@app.post("/api/auth/mfa/disable")
async def user_disable_mfa(req: MfaDisableRequest, current_user: UserResponse = Depends(get_current_user)):
    """Disables MFA for the authenticated user when not mandated by platform policy."""
    return _disable_mfa_for_user(current_user, req)


@app.post("/api/auth/mfa/regenerate-recovery-codes")
async def user_regenerate_recovery_codes(current_user: UserResponse = Depends(get_current_user)):
    """Generates a new set of backup recovery codes for the authenticated user."""
    return _regen_recovery_codes_for_user(current_user)


@app.get("/api/admin/mfa/status", response_model=MfaStatusResponse)
async def admin_get_mfa_status(admin_user: UserResponse = Depends(_require_admin_role)):
    """
    Retrieves the administrator's MFA configuration status, remaining recovery codes,
    and platform-wide MFA adoption statistics.
    """
    return _build_mfa_status(admin_user)


@app.post("/api/admin/mfa/setup", response_model=MfaSetupResponse)
async def admin_setup_mfa(admin_user: UserResponse = Depends(_require_admin_role)):
    """
    Initiates TOTP multi-factor enrollment by generating a cryptographically secure
    Base32 secret, an otpauth:// provisioning URI, and 8 single-use emergency recovery codes.
    """
    return _setup_mfa_for_user(admin_user)


@app.post("/api/admin/mfa/enable")
async def admin_enable_mfa(
    req: MfaEnableRequest,
    admin_user: UserResponse = Depends(_require_admin_role)
):
    """
    Validates the 6-digit TOTP code against the generated secret and commits MFA enrollment.
    Saves the secret and hashed recovery codes to the database.
    """
    return _enable_mfa_for_user(admin_user, req)


@app.post("/api/admin/mfa/disable")
async def admin_disable_mfa(
    req: MfaDisableRequest,
    admin_user: UserResponse = Depends(_require_admin_role)
):
    """
    Disables MFA on the administrator account after verifying the current account password.
    """
    return _disable_mfa_for_user(admin_user, req)


@app.post("/api/admin/mfa/regenerate-recovery-codes")
async def admin_regenerate_recovery_codes(admin_user: UserResponse = Depends(_require_admin_role)):
    """
    Generates a new set of 8 single-use emergency backup recovery codes for the administrator.
    """
    return _regen_recovery_codes_for_user(admin_user)


@app.post("/api/admin/users/{user_id}/reset-mfa")
async def admin_reset_user_mfa(
    user_id: str,
    admin_user: UserResponse = Depends(require_admin)
):
    """
    Emergency lockout remediation: Allows an administrator to reset/disable MFA
    for any registered user in the directory (Admin privilege required).
    """
    target = storage.get_user_by_id(user_id)
    if not target:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found."
        )

    storage.disable_user_mfa(user_id)
    storage.refresh()
    return {
        "status": "success",
        "message": f"Multi-Factor Authentication was reset for '{target.email}'. The user may now authenticate with their password.",
        "user_id": user_id
    }


@app.get("/api/admin/mfa/policy")
async def admin_get_mfa_policy(admin_user: UserResponse = Depends(require_admin)):
    """
    Retrieves global platform MFA enforcement policies.
    """
    curr = storage.get_system_settings()
    return {
        "enforce_admin_mfa": bool(curr.get("enforce_admin_mfa", False)),
        "enforce_all_users_mfa": bool(curr.get("enforce_all_users_mfa", False))
    }


@app.put("/api/admin/mfa/policy")
async def admin_update_mfa_policy(
    req: MfaPolicyUpdateRequest,
    admin_user: UserResponse = Depends(require_admin)
):
    """
    Updates global platform MFA enforcement policies.
    """
    updated = storage.save_system_settings({
        "enforce_admin_mfa": req.enforce_admin_mfa,
        "enforce_all_users_mfa": req.enforce_all_users_mfa
    })
    return {
        "status": "success",
        "message": "Platform MFA security policy updated successfully.",
        "enforce_admin_mfa": bool(updated.get("enforce_admin_mfa", False)),
        "enforce_all_users_mfa": bool(updated.get("enforce_all_users_mfa", False))
    }


# ==============================================================
# Settings Management Endpoints (Admin Only)
# ==============================================================
@app.get("/api/settings", response_model=SettingsSchema)
async def get_settings(admin_user: UserResponse = Depends(require_admin)):
    """Retrieves active system, scanner, quality gate, and alerting settings."""
    active = storage.get_system_settings()
    return SettingsSchema(**active)


@app.put("/api/settings", response_model=SettingsSchema)
async def update_settings(
    req: SettingsUpdateRequest,
    admin_user: UserResponse = Depends(require_admin)
):
    """
    Updates system, scanner, quality gate, and alerting settings.
    Saves to storage and dynamically synchronizes scanner engine parameters.
    """
    update_data = req.model_dump(exclude_unset=True)
    updated = storage.save_system_settings(update_data)
    orchestrator.reload_scanner_settings()
    return SettingsSchema(**updated)


@app.post("/api/settings/reset", response_model=SettingsSchema)
async def reset_settings(admin_user: UserResponse = Depends(require_admin)):
    """Resets all settings back to default factory values."""
    reset_data = storage.reset_system_settings()
    orchestrator.reload_scanner_settings()
    return SettingsSchema(**reset_data)


@app.post("/api/settings/test-webhook", response_model=WebhookTestResponse)
async def test_webhook(
    req: WebhookTestRequest,
    admin_user: UserResponse = Depends(require_admin)
):
    """Dispatches a test notification ping to verify webhook connectivity."""
    target_url = (req.webhook_url or getattr(settings, "WEBHOOK_URL", "") or "").strip()
    if not target_url or not target_url.startswith("http"):
        raise HTTPException(status_code=400, detail="Valid HTTP/HTTPS Webhook URL must be provided.")

    is_safe, msg = validate_safe_url(target_url)
    if not is_safe:
        raise HTTPException(status_code=400, detail=f"SSRF Protection: {msg}")

    payload = {
        "event": "shieldci_webhook_test",
        "timestamp": datetime.utcnow().isoformat(),
        "message": "ShieldCI Webhook Alert Connectivity Test Successful",
        "service": settings.PROJECT_NAME,
        "version": settings.VERSION
    }

    try:
        import requests
        res = await asyncio.to_thread(requests.post, target_url, json=payload, timeout=8)
        return WebhookTestResponse(
            status="success" if res.status_code < 400 else "warning",
            message=f"Webhook ping responded with HTTP {res.status_code}",
            target_url=target_url,
            response_code=res.status_code
        )
    except Exception as e:
        return WebhookTestResponse(
            status="error",
            message=f"Failed to reach webhook: {str(e)}",
            target_url=target_url,
            response_code=None
        )


# Webhook CI/CD Integration
@app.post("/api/webhook/github")
async def github_webhook(
    request: Request,
    x_hub_signature_256: Optional[str] = Header(None, alias="X-Hub-Signature-256")
):
    """
    Webhook receiver for GitHub push/PR events to trigger scans automatically.
    Verifies X-Hub-Signature-256 HMAC when GITHUB_WEBHOOK_SECRET is configured.
    """
    raw_body = await request.body()
    webhook_secret = os.getenv("GITHUB_WEBHOOK_SECRET", "").strip()

    if webhook_secret:
        if not x_hub_signature_256 or not x_hub_signature_256.startswith("sha256="):
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Missing webhook signature header.")
        expected = "sha256=" + hmac.new(webhook_secret.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected, x_hub_signature_256):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Invalid GitHub webhook signature.")
    elif settings.IS_SERVERLESS or settings.APP_ENV == "production":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="GitHub webhook secret (GITHUB_WEBHOOK_SECRET) is not configured."
        )

    import json as _json
    try:
        payload = _json.loads(raw_body.decode("utf-8")) if raw_body else {}
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid JSON webhook payload.")

    repo_url = payload.get("repository", {}).get("clone_url") or payload.get("repository", {}).get("html_url")
    if not repo_url:
        return {"status": "ignored", "reason": "No repository URL found in webhook payload."}

    is_safe, msg = validate_safe_url(str(repo_url))
    if not is_safe:
        raise HTTPException(status_code=400, detail=f"SSRF Protection: {msg}")

    ref = payload.get("ref", "")
    branch = ref.split("/")[-1] if "/" in ref else None

    req = ScanRequest(
        repo_url=repo_url,
        branch=branch,
        target_type=TargetCategory.REPOSITORY,
        repo_name=payload.get("repository", {}).get("name")
    )
    
    try:
        result = await asyncio.to_thread(orchestrator.run_scan, req)
        return {
            "status": "completed",
            "scan_id": result.scan_id,
            "policy_passed": result.summary.policy_passed,
            "pes": result.summary.pipeline_exposure_score
        }
    except Exception as e:
        return {"status": "error", "error": _safe_error_detail("Webhook Scan Error", e)}


@app.get("/api/health")
async def health_check():
    db_connected = storage.check_connection()
    return {
        "status": "healthy" if db_connected else "degraded",
        "service": settings.PROJECT_NAME,
        "version": settings.VERSION,
        "environment": settings.APP_ENV,
        "scheduler_mode": "cron" if settings.IS_SERVERLESS else "background_thread",
        "repository": "https://github.com/AnishDebnath2004/cicd-exposure-manager",
        "deployed_url": "https://cicd-exposure-manager.vercel.app",
        "database": {
            "engine": storage.engine_type,
            "connected": db_connected
        },
        "features": {
            "repository_scanner": True,
            "website_scanner": True,
            "database_scanner": True,
            "attack_path_correlator": True,
            "toxic_combinations": True,
            "auto_discovery_triangulation": True,
            "autonomous_self_healing": True,
            "git_clone": True,
            "zip_upload": True,
            "scheduling": True,
            "history": True,
            "sarif_export": True,
            "user_authentication": True,
            "settings": True,
            "postgresql_support": True
        }
    }



if __name__ == "__main__":
    # pyrefly: ignore [missing-import]
    import uvicorn
    uvicorn.run("app.main:app", host=settings.HOST, port=settings.PORT, reload=settings.DEBUG)