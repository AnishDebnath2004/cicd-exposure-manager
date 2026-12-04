"""
api/index.py
Vercel Serverless Function Entry Point for ShieldCI CI/CD Exposure Manager.
Exposes the FastAPI ASGI 'app' instance to Vercel's Python runtime with
clean URL rewrite resolution and resilient error handling.
"""

import os
import sys
import traceback
import urllib.parse

# Ensure root directory is present in sys.path
ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)

try:
    from app.main import app

except Exception:
    err_tb = traceback.format_exc()
    print("CRITICAL STARTUP ERROR IN VERCEL SERVERLESS FUNCTION:\n", err_tb, file=sys.stderr)

    is_serverless = bool(os.getenv("VERCEL") or os.getenv("AWS_LAMBDA_FUNCTION_NAME") or os.getenv("LAMBDA_TASK_ROOT"))
    is_dev = (
        not is_serverless
        and os.getenv("APP_ENV", "production").lower() in ("development", "dev", "local")
        and os.getenv("DEBUG", "").lower() in ("true", "1")
    )
    detail_html = (
        f"<pre style='background:#1e293b;color:#fca5a5;padding:1.5rem;border-radius:0.75rem;overflow:auto;font-size:13px;line-height:1.5;'>{err_tb}</pre>"
        if is_dev else
        "<p style='color:#94a3b8;'>Please check Vercel deployment logs for container initialization details.</p>"
    )

    async def app(scope, receive, send):
        if scope.get("type") == "http":
            body = (
                f"<!DOCTYPE html><html><head><title>ShieldCI Service Unavailable</title></head>"
                f"<body style='font-family:sans-serif;background:#090d16;color:#f8fafc;padding:2.5rem;'>"
                f"<h2 style='color:#ef4444;'>ShieldCI Initialization Error</h2>"
                f"<p style='color:#94a3b8;'>A service startup exception occurred.</p>"
                f"{detail_html}"
                f"</body></html>"
            ).encode("utf-8")
            await send({
                "type": "http.response.start",
                "status": 500,
                "headers": [
                    (b"content-type", b"text/html; charset=utf-8"),
                    (b"content-length", str(len(body)).encode("ascii")),
                ],
            })
            await send({
                "type": "http.response.body",
                "body": body,
            })

__all__ = ["app"]
