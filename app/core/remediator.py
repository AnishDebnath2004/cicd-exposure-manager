"""
app/core/remediator.py
Autonomous Remediation & Unified Patch Engine.
Generates syntactically valid unified git diff patches (consumable via `git apply`)
for Dockerfiles, CI/CD workflows, Python requirements, and server security configurations.
"""

import os
import re
import json
import difflib
from typing import List, Dict, Optional, Tuple, Any
from app.models.schemas import Finding, FindingCategory, SeverityLevel


class AutoRemediator:
    """Generates unified git diff patches and server configurations to fix security exposures."""

    WEB_SECURITY_HEADER_DEFAULTS: Dict[str, str] = {
        "Strict-Transport-Security": "max-age=31536000; includeSubDomains; preload",
        "Content-Security-Policy": (
            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
            "object-src 'none'; frame-ancestors 'none';"
        ),
        "X-Frame-Options": "DENY",
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "strict-origin-when-cross-origin",
        "Permissions-Policy": "geolocation=(), microphone=(), camera=()",
    }

    # Recommended safe library versions for SCA bumps
    SCA_SAFE_VERSIONS = {
        "requests": "2.32.3",
        "urllib3": "2.2.2",
        "pyyaml": "6.0.1",
        "flask": "3.0.3",
        "django": "5.0.7"
    }

    @classmethod
    def generate_dockerfile_patch(cls, original_content: str, file_path: str = "Dockerfile") -> Optional[str]:
        """Generates unified diff hardening Dockerfile (adds non-root user, fixes latest tag)."""
        lines = [l.rstrip("\r\n") for l in original_content.splitlines()]
        remediated = list(lines)
        modified = False

        # 1. Check for USER directive
        has_user = any(re.match(r"^\s*USER\s+", line, re.IGNORECASE) for line in lines)
        if not has_user:
            remediated.append("# [ShieldCI Remediation] Run container as non-root user (UID 10001)")
            remediated.append("USER 10001")
            modified = True

        # 2. Check for latest tag in FROM
        new_lines = []
        for line in remediated:
            if re.match(r"^\s*FROM\s+[a-zA-Z0-9_\-\./]+(?::latest|\s*$)", line, re.IGNORECASE):
                # Replace :latest with a pinned version tag or comment
                cleaned_from = line.strip()
                if ":latest" in cleaned_from:
                    fixed_from = cleaned_from.replace(":latest", ":slim-bullseye  # Pin specific tag instead of latest")
                    new_lines.append(fixed_from)
                    modified = True
                    continue
            new_lines.append(line)

        if not modified:
            return None

        diff = difflib.unified_diff(
            lines,
            new_lines,
            fromfile=f"a/{file_path}",
            tofile=f"b/{file_path}",
            lineterm=""
        )
        return "\n".join(diff)

    @classmethod
    def generate_workflow_patch(cls, original_content: str, file_path: str) -> Optional[str]:
        """Generates unified diff for GitHub Actions (replaces pull_request_target with pull_request)."""
        lines = [l.rstrip("\r\n") for l in original_content.splitlines()]
        new_lines = []
        modified = False

        for line in lines:
            if "pull_request_target" in line:
                new_line = line.replace("pull_request_target", "pull_request  # [ShieldCI Fix] Isolated fork context")
                new_lines.append(new_line)
                modified = True
            else:
                new_lines.append(line)

        if not modified:
            return None

        diff = difflib.unified_diff(
            lines,
            new_lines,
            fromfile=f"a/{file_path}",
            tofile=f"b/{file_path}",
            lineterm=""
        )
        return "\n".join(diff)

    @classmethod
    def generate_requirements_patch(cls, original_content: str, file_path: str = "requirements.txt") -> Optional[str]:
        """Generates unified diff bumping vulnerable dependencies to safe patched versions."""
        lines = [l.rstrip("\r\n") for l in original_content.splitlines()]
        new_lines = []
        modified = False

        for line in lines:
            trimmed = line.strip()
            if not trimmed or trimmed.startswith("#"):
                new_lines.append(line)
                continue

            matched = False
            for pkg, safe_ver in cls.SCA_SAFE_VERSIONS.items():
                pattern = rf"(?i)^\s*{pkg}\s*([=><~]=?)\s*([0-9\.]+)"
                if re.match(pattern, trimmed):
                    new_lines.append(f"{pkg}>={safe_ver}  # [ShieldCI Fix] Upgraded for CVE remediation")
                    modified = True
                    matched = True
                    break

            if not matched:
                new_lines.append(line)

        if not modified:
            return None

        diff = difflib.unified_diff(
            lines,
            new_lines,
            fromfile=f"a/{file_path}",
            tofile=f"b/{file_path}",
            lineterm=""
        )
        return "\n".join(diff)

    @classmethod
    def resolve_missing_headers_from_findings(cls, findings: List[Any]) -> Tuple[List[str], Dict[str, str]]:
        """Maps web security findings to canonical missing HTTP response header names and defaults."""
        missing_headers: List[str] = []
        headers_to_inject: Dict[str, str] = {}
        header_matchers = (
            (("strict-transport-security", "hsts"), "Strict-Transport-Security"),
            (("x-frame-options", "clickjacking"), "X-Frame-Options"),
            (("x-content-type-options", "mime-type"), "X-Content-Type-Options"),
            (("referrer-policy",), "Referrer-Policy"),
            (("permissions-policy",), "Permissions-Policy"),
            (("missing content-security-policy",), "Content-Security-Policy"),
        )
        for item in findings:
            title_l = (getattr(item, "title", "") or "").lower()
            for keywords, header_name in header_matchers:
                if any(kw in title_l for kw in keywords):
                    missing_headers.append(header_name)
                    headers_to_inject[header_name] = cls.WEB_SECURITY_HEADER_DEFAULTS[header_name]
                    break
        return list(dict.fromkeys(missing_headers)), headers_to_inject

    @staticmethod
    def _is_global_vercel_source(source: str) -> bool:
        """Returns True when a Vercel header rule source applies globally to the root app."""
        src = (source or "").strip()
        return src in ("/(.*)", "/*", "/") or src.startswith("/((?!")

    @classmethod
    def merge_vercel_security_headers(
        cls,
        existing_vercel_json: str,
        headers_to_inject: Dict[str, str],
    ) -> Optional[str]:
        """Merges missing security headers into vercel.json without duplicating global header rules."""
        if not existing_vercel_json or not headers_to_inject:
            return None
        try:
            vdata = json.loads(existing_vercel_json)
        except Exception:
            return None
        if not isinstance(vdata, dict):
            return None

        existing_rules = vdata.get("headers", [])
        if not isinstance(existing_rules, list):
            existing_rules = []

        # Collect headers already present on any global/root-covering rule
        global_existing_keys = set()
        for rule in existing_rules:
            if isinstance(rule, dict) and cls._is_global_vercel_source(str(rule.get("source", ""))):
                for hdr in rule.get("headers", []) or []:
                    if isinstance(hdr, dict) and hdr.get("key"):
                        global_existing_keys.add(str(hdr["key"]).strip().lower())

        missing_to_inject = {
            h_key: h_val
            for h_key, h_val in headers_to_inject.items()
            if h_key.lower() not in global_existing_keys
        }
        if not missing_to_inject:
            return None

        catch_all_rule = next(
            (r for r in existing_rules if isinstance(r, dict) and r.get("source") == "/(.*)"),
            None,
        )
        if catch_all_rule is None:
            catch_all_rule = {"source": "/(.*)", "headers": []}
            existing_rules.append(catch_all_rule)

        rule_headers = catch_all_rule.setdefault("headers", [])
        rule_keys = {
            str(h.get("key", "")).strip().lower()
            for h in rule_headers
            if isinstance(h, dict) and h.get("key")
        }
        added_any = False
        for h_key, h_val in missing_to_inject.items():
            if h_key.lower() not in rule_keys:
                rule_headers.append({"key": h_key, "value": h_val})
                added_any = True

        if not added_any:
            return None

        vdata["headers"] = existing_rules
        return json.dumps(vdata, indent=2) + "\n"

    @classmethod
    def generate_web_security_configs(cls, missing_headers: List[str]) -> Dict[str, str]:
        """Generates ready-to-use configuration blocks for Nginx, Caddy, and Vercel."""
        csp_val = cls.WEB_SECURITY_HEADER_DEFAULTS["Content-Security-Policy"]
        headers_map = {
            "Strict-Transport-Security": f'add_header Strict-Transport-Security "{cls.WEB_SECURITY_HEADER_DEFAULTS["Strict-Transport-Security"]}" always;',
            "Content-Security-Policy": f'add_header Content-Security-Policy "{csp_val}" always;',
            "X-Frame-Options": 'add_header X-Frame-Options "DENY" always;',
            "X-Content-Type-Options": 'add_header X-Content-Type-Options "nosniff" always;',
            "Referrer-Policy": 'add_header Referrer-Policy "strict-origin-when-cross-origin" always;',
            "Permissions-Policy": 'add_header Permissions-Policy "geolocation=(), microphone=(), camera=()" always;'
        }

        caddy_map = {
            "Strict-Transport-Security": f'header Strict-Transport-Security "{cls.WEB_SECURITY_HEADER_DEFAULTS["Strict-Transport-Security"]}"',
            "Content-Security-Policy": f'header Content-Security-Policy "{csp_val}"',
            "X-Frame-Options": "header X-Frame-Options \"DENY\"",
            "X-Content-Type-Options": "header X-Content-Type-Options \"nosniff\"",
            "Referrer-Policy": "header Referrer-Policy \"strict-origin-when-cross-origin\"",
            "Permissions-Policy": "header Permissions-Policy \"camera=(), microphone=()\""
        }

        nginx_lines = [headers_map.get(h, f'add_header {h} "1" always;') for h in missing_headers if h in headers_map]
        caddy_lines = [caddy_map.get(h, f'header {h} "1"') for h in missing_headers if h in caddy_map]
        vercel_headers = [
            {"key": h, "value": cls.WEB_SECURITY_HEADER_DEFAULTS[h]}
            for h in missing_headers
            if h in cls.WEB_SECURITY_HEADER_DEFAULTS
        ]

        nginx_conf = "# ShieldCI Hardened Security Headers for Nginx\n" + "\n".join(nginx_lines)
        caddy_conf = "# ShieldCI Hardened Security Headers for Caddy\n" + "\n".join(caddy_lines)
        vercel_conf = json.dumps(
            {"headers": [{"source": "/(.*)", "headers": vercel_headers}]},
            indent=2,
        )

        return {
            "nginx": nginx_conf,
            "caddy": caddy_conf,
            "vercel": vercel_conf,
        }

    @classmethod
    def bundle_repository_patch(cls, findings: List[Finding], base_dir: Optional[str] = None) -> str:
        """
        Generates a consolidated multi-file `shieldci-remediation.patch` file
        applicable with `git apply shieldci-remediation.patch`.
        """
        patch_chunks = []

        # Process each finding that is auto_fixable
        handled_files = set()
        for f in findings:
            if not f.file_path or f.file_path in handled_files:
                continue

            full_p = os.path.join(base_dir, f.file_path) if base_dir and os.path.isdir(base_dir) else None
            content = None
            if full_p and os.path.isfile(full_p):
                try:
                    with open(full_p, "r", encoding="utf-8", errors="ignore") as fp:
                        content = fp.read()
                except Exception:
                    pass

            if f.category == FindingCategory.IAC_CONTAINER and ("dockerfile" in f.file_path.lower() or f.file_path.endswith("Dockerfile")):
                if content:
                    p = cls.generate_dockerfile_patch(content, f.file_path)
                    if p:
                        patch_chunks.append(p)
                        handled_files.add(f.file_path)

            elif f.category == FindingCategory.PIPELINE_MISCONFIG and (f.file_path.endswith(".yml") or f.file_path.endswith(".yaml")):
                if content:
                    p = cls.generate_workflow_patch(content, f.file_path)
                    if p:
                        patch_chunks.append(p)
                        handled_files.add(f.file_path)

            elif f.category == FindingCategory.SCA_VULNERABILITY and "requirements.txt" in f.file_path:
                if content:
                    p = cls.generate_requirements_patch(content, f.file_path)
                    if p:
                        patch_chunks.append(p)
                        handled_files.add(f.file_path)

        if not patch_chunks:
            # Fallback informative patch header
            return (
                "# ShieldCI Automated Remediation Patch\n"
                "# No code-level patches required or source files could not be modified automatically.\n"
                "# Please refer to the individual remediation instructions in the dashboard.\n"
            )

        header = (
            "# ====================================================================\n"
            "# ShieldCI Automated Multi-File Remediation Patch\n"
            "# Apply using: git apply shieldci-remediation.patch\n"
            "# ====================================================================\n\n"
        )
        return header + "\n\n".join(patch_chunks) + "\n"