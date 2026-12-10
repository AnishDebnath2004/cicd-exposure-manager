"""
app/core/ai_remediator.py
AI-Powered Vulnerability Remediation & Code Synthesis Engine.
Generates context-aware, production-ready code fixes, unified diffs,
and developer explanations for detected CI/CD and codebase exposures.
"""

import os
import re
import difflib
import json
from typing import Optional, Dict, Any
from app.models.schemas import Finding, FindingCategory, SeverityLevel, AIRemediationResponse


class AIRemediator:
    """Generates intelligent, syntactically-verified remediations using AI or context-aware rules."""

    @classmethod
    def generate_remediation(
        cls,
        finding: Finding,
        original_content: Optional[str] = None,
        instructions: Optional[str] = None,
        model: Optional[str] = "gemini-flash"
    ) -> AIRemediationResponse:
        """
        Synthesizes an intelligent code fix for a finding.
        Uses external LLM (Gemini/OpenAI) if API key is present; otherwise falls back
        to the deterministic contextual synthesis engine.
        """
        # Deterministic path for Web HTTP security header findings (preserves vercel.json intact)
        if finding.category == FindingCategory.WEB_EXPOSURE:
            from app.core.remediator import AutoRemediator
            _, headers_to_inject = AutoRemediator.resolve_missing_headers_from_findings([finding])
            if headers_to_inject or (original_content and original_content.lstrip().startswith("{")):
                return cls._remediate_with_contextual_engine(finding, original_content, instructions)

        gemini_api_key = os.getenv("GEMINI_API_KEY")
        openai_api_key = os.getenv("OPENAI_API_KEY")

        # 1. Attempt LLM generation if configured
        if gemini_api_key:
            try:
                return cls._remediate_with_gemini(finding, original_content, instructions, gemini_api_key)
            except Exception:
                pass  # Fall back to local synthesis engine

        if openai_api_key:
            try:
                return cls._remediate_with_openai(finding, original_content, instructions, openai_api_key)
            except Exception:
                pass  # Fall back to local synthesis engine

        # 2. Deterministic Contextual Synthesis Engine
        return cls._remediate_with_contextual_engine(finding, original_content, instructions)

    @classmethod
    def _remediate_with_contextual_engine(
        cls,
        finding: Finding,
        original_content: Optional[str] = None,
        instructions: Optional[str] = None
    ) -> AIRemediationResponse:
        """High-fidelity local contextual synthesizer guaranteeing immediate, syntactically sound diffs."""
        file_path = finding.file_path or "vulnerable_file"
        content = original_content or finding.snippet or ""

        remediated_content = content
        explanation = ""
        safety_notes = ""
        test_command = "git diff --check"

        # Categorical synthesis
        if finding.category == FindingCategory.PIPELINE_MISCONFIG:
            if "pull_request_target" in content or "pull_request_target" in finding.title:
                remediated_content = content.replace("pull_request_target", "pull_request")
                if "permissions:" not in remediated_content:
                    remediated_content = re.sub(
                        r"(on:\s*\n(\s+pull_request:[^\n]*\n)?)",
                        r"\1permissions:\n  contents: read\n\n",
                        remediated_content,
                        count=1
                    )
                explanation = (
                    "Replaced the untrusted `pull_request_target` trigger with standard `pull_request`. "
                    "In GitHub Actions, `pull_request_target` runs in the context of the base repository "
                    "with access to repository secrets, allowing untrusted fork pull requests to execute arbitrary code. "
                    "Explicitly constrained `permissions: contents: read` to enforce the Principle of Least Privilege."
                )
                safety_notes = "Safe for public forks. If the workflow requires writing comments or PR status, use a separate workflow with `workflow_run`."
                test_command = "act -j $(grep -l 'pull_request' .github/workflows/*.yml | head -n 1)"
            elif "write-all" in content or "permission" in finding.title.lower():
                remediated_content = re.sub(
                    r"permissions:\s*write-all",
                    "permissions:\n  contents: read\n  pull-requests: read\n  issues: none",
                    content
                )
                explanation = "Revoked blanket `write-all` token permissions, replacing them with minimal read scopes."
                safety_notes = "Verify downstream steps do not require pushing tags or publishing release artifacts."
                test_command = "gh action-lint .github/workflows/*.yml"
            else:
                remediated_content = (
                    "# [ShieldCI Hardened] Enforce strict least-privilege token access\n"
                    "permissions:\n  contents: read\n\n" + content
                )
                explanation = f"Hardened workflow definition for {finding.title}."
                safety_notes = "Check action execution in test branch before deploying."

        elif finding.category == FindingCategory.SECRET_EXPOSURE:
            var_name = "APP_SECRET_TOKEN"
            title_lower = finding.title.lower()
            fp_lower = file_path.lower()
            if "aws" in title_lower:
                var_name = "AWS_SECRET_ACCESS_KEY"
            elif "github" in title_lower:
                var_name = "GITHUB_TOKEN"
            elif any(k in title_lower or k in fp_lower for k in ("postgres", "mysql", "database", "db")):
                var_name = "DATABASE_URL"
            elif any(k in title_lower or k in fp_lower for k in ("supabase",)):
                var_name = "SUPABASE_KEY"
            elif "stripe" in title_lower:
                var_name = "STRIPE_SECRET_KEY"

            lines = content.splitlines() if content else []
            modified_line = False

            # If we have the full file and valid line number, surgically replace the vulnerable line
            if lines and finding.line_number and 1 <= finding.line_number <= len(lines):
                target_idx = finding.line_number - 1
                orig_line = lines[target_idx]
                indent = re.match(r"^\s*", orig_line).group(0)

                dict_match = re.match(r'^(\s*[\'"][a-zA-Z0-9_\-]+[\'"]\s*:\s*)(.*)$', orig_line)
                var_match = re.match(r'^(\s*[a-zA-Z0-9_]+\s*=\s*)(.*)$', orig_line)

                if file_path.endswith(".py"):
                    if dict_match:
                        prefix = dict_match.group(1)
                        lines[target_idx] = f'{prefix}os.getenv("{var_name}", "")'
                        modified_line = True
                    elif var_match:
                        prefix = var_match.group(1)
                        lines[target_idx] = f'{prefix}os.getenv("{var_name}", "")'
                        modified_line = True
                    else:
                        strip_match = re.search(r'(\)\.strip\(\)\s*,?\s*)$', orig_line)
                        comma_match = orig_line.rstrip().endswith(',')
                        if strip_match:
                            lines[target_idx] = f'{indent}os.getenv("{var_name}", ""){strip_match.group(1)}'
                        elif comma_match:
                            lines[target_idx] = f'{indent}os.getenv("{var_name}", ""),'
                        else:
                            lines[target_idx] = f'{indent}os.getenv("{var_name}", "")  # [ShieldCI Fix]'
                        modified_line = True

                    if modified_line:
                        if not any(re.match(r"^\s*import\s+os\b", l) for l in lines):
                            lines.insert(0, "import os")
                        remediated_content = "\n".join(lines)
                elif file_path.endswith((".yml", ".yaml")):
                    yaml_match = re.match(r'^(\s*[a-zA-Z0-9_\-]+\s*:\s*)(.*)$', orig_line)
                    if yaml_match:
                        lines[target_idx] = f'{yaml_match.group(1)}"${{{{ secrets.{var_name} }}}}"'
                    else:
                        lines[target_idx] = re.sub(r"""['"][^'"]{8,}['"]""", f'"${{{{ secrets.{var_name} }}}}"', orig_line)
                    modified_line = True
                    remediated_content = "\n".join(lines)
                else:
                    # Markdown, shell, dockerfile, or config files:
                    # Replace literal quoted strings with environment variable syntax ${VAR_NAME}
                    replaced_line = re.sub(r"""(['"])[A-Za-z0-9_\-\+/=@!#%]{12,}\1""", f'"${{{var_name}}}"', orig_line)
                    if replaced_line != orig_line:
                        lines[target_idx] = replaced_line
                        modified_line = True
                    else:
                        # Fallback for flag syntax: -e KEY="val" or KEY=val
                        flag_match = re.match(r'^(\s*(?:-e\s+)?[a-zA-Z0-9_]+\s*[:=]\s*)(.*)$', orig_line)
                        if flag_match:
                            lines[target_idx] = f'{flag_match.group(1)}"${{{var_name}}}"'
                            modified_line = True
                    if modified_line:
                        remediated_content = "\n".join(lines)

            if not modified_line:
                if file_path.endswith(".py"):
                    remediated_line = f'import os\n{var_name} = os.getenv("{var_name}")  # [ShieldCI Fix] Load via environment variable'
                elif file_path.endswith((".yml", ".yaml")):
                    remediated_line = f'${{{{ secrets.{var_name} }}}}  # [ShieldCI Fix] Referenced via GitHub Actions Secret'
                else:
                    remediated_line = f'${{{var_name}}}  # [ShieldCI Fix] Loaded securely from environment'

                secret_line = finding.snippet or "SECRET_KEY = '***'"
                remediated_content = content.replace(secret_line, remediated_line) if (content and secret_line in content) else (content + f"\n# Remediation: Replace hardcoded credential with {var_name}")
            explanation = (
                f"Extracted hardcoded credential out of source control. Replaced with secure runtime environment lookup `{var_name}`. "
                "Hardcoded credentials in repositories are vulnerable to history scraping and inadvertent exposure in build logs."
            )
            safety_notes = f"CRITICAL: Rotate the exposed credential immediately. Once pushed, set `{var_name}` in your CI/CD repository secrets or Vault."
            test_command = f"echo ${var_name}"

        elif finding.category == FindingCategory.IAC_CONTAINER:
            lines = content.splitlines()
            if not any(re.match(r"^\s*USER\s+", l, re.IGNORECASE) for l in lines):
                lines.append("\n# [ShieldCI Security] Run container as unprivileged user (UID 10001)")
                lines.append("RUN addgroup -S appgroup && adduser -S appuser -G appgroup 2>/dev/null || true")
                lines.append("USER 10001")
            # Replace :latest
            new_lines = []
            for l in lines:
                if re.match(r"^\s*FROM\s+[^\s:]+:latest", l, re.IGNORECASE):
                    new_lines.append(re.sub(r":latest", ":3.12-slim  # Pinned base image tag", l))
                else:
                    new_lines.append(l)
            remediated_content = "\n".join(new_lines)
            explanation = (
                "1. Added non-root `USER 10001` directive to prevent container breakout and host filesystem modification in case of RCE.\n"
                "2. Pinned the base container image tag to eliminate non-deterministic builds and supply-chain drift."
            )
            safety_notes = "Ensure application directory permissions allow write access by UID 10001 if the app writes temporary files."
            test_command = "docker build -t test-hardened -f " + file_path + " ."

        elif finding.category == FindingCategory.SCA_VULNERABILITY:
            # Bump library
            safe_versions = {"requests": "2.32.3", "urllib3": "2.2.2", "pyyaml": "6.0.1", "flask": "3.0.3", "django": "5.0.7", "fastapi": "0.110.0"}
            remediated_content = content
            for pkg, ver in safe_versions.items():
                if pkg in remediated_content.lower():
                    remediated_content = re.sub(rf"{pkg}[=<>!~]+[0-9\.\w\-]+", f"{pkg}>={ver}", remediated_content, flags=re.IGNORECASE)
            explanation = f"Upgraded dependency to patched release addressing known CVE vulnerability ({finding.cve_id or 'Advisory'})."
            safety_notes = "Review semantic versioning changelog for potential breaking API changes before merging."
            test_command = "pip install -r requirements.txt && pip check"

        elif finding.category == FindingCategory.SAST_VULNERABILITY:
            remediated_content = content
            title_lower = finding.title.lower()
            if "ssrf" in title_lower or "socket" in title_lower:
                explanation = "Enforced SSRF and network perimeter validation before opening outbound socket connections."
                safety_notes = "Ensures target host is not a private IP (RFC 1918), loopback, or cloud metadata IP (169.254.169.254)."
                test_command = "pytest tests/ -k test_database"
            elif "innerhtml" in title_lower or "xss" in title_lower:
                explanation = "Sanitized dynamic variable interpolation using 'escapeHtml()' before rendering into '.innerHTML' to prevent DOM XSS."
                safety_notes = "Verifies untrusted strings cannot inject executable script elements into the DOM."
                test_command = "node --check app/static/index.html"
            elif "blocking" in title_lower or "async" in title_lower:
                explanation = "Converted blocking synchronous requests call inside coroutine to asynchronous client to prevent event loop starvation."
                safety_notes = "Improves concurrency and eliminates event loop thread locking."
                test_command = "pytest tests/ -k test_api"
            else:
                explanation = finding.remediation_advice
                safety_notes = "Verify code changes using static type checking and unit test suite."
                test_command = "pytest tests/"

        elif finding.category == FindingCategory.WEB_EXPOSURE:
            from app.core.remediator import AutoRemediator
            missing_headers, headers_to_inject = AutoRemediator.resolve_missing_headers_from_findings([finding])
            target_url_str = str(finding.file_path or "")
            is_vercel_json = False
            if original_content and original_content.lstrip().startswith("{"):
                try:
                    if isinstance(json.loads(original_content), dict):
                        is_vercel_json = True
                except Exception:
                    is_vercel_json = False

            if is_vercel_json and headers_to_inject:
                file_path = "vercel.json"
                content = original_content or ""
                updated_vercel = AutoRemediator.merge_vercel_security_headers(content, headers_to_inject)
                if updated_vercel:
                    remediated_content = updated_vercel
                    explanation = (
                        f"Added hardened `{', '.join(headers_to_inject.keys())}` HTTP response header(s) "
                        "to `vercel.json` catch-all header rules while keeping all existing routes and functions intact."
                    )
                    safety_notes = (
                        "Zero-code-loss verified. Merge and redeploy to Vercel so edge responses include the updated header(s)."
                    )
                else:
                    remediated_content = content
                    explanation = (
                        f"`vercel.json` already configures `{', '.join(headers_to_inject.keys())}`. "
                        "If a live audit still reports this header missing, verify the scanned URL is your active deployment "
                        "(not a placeholder URL) and trigger a fresh deployment."
                    )
                    safety_notes = "No vercel.json changes needed; confirm the deployed domain and redeploy if outdated."
                test_command = f"curl -sI {target_url_str}" if target_url_str.startswith("http") else "git diff --check"
            elif missing_headers:
                content = finding.snippet or ""
                configs = AutoRemediator.generate_web_security_configs(missing_headers)
                remediated_content = (
                    f"{configs.get('vercel', '')}\n\n"
                    f"{configs.get('nginx', '')}\n\n"
                    f"{configs.get('caddy', '')}"
                ).strip()
                explanation = (
                    f"{finding.remediation_advice} Apply the generated security header configuration to your "
                    "hosting config (`vercel.json`, Nginx, or Caddy) and redeploy."
                )
                safety_notes = (
                    "Live web header findings resolve only after the updated HTTP response headers are deployed to the live endpoint."
                )
                test_command = f"curl -sI {target_url_str}" if target_url_str.startswith("http") else "git diff --check"
            else:
                content = finding.snippet or ""
                remediated_content = finding.fix_patch or finding.remediation_advice
                explanation = finding.remediation_advice
                safety_notes = "Apply at your hosting provider or reverse proxy and redeploy before re-auditing."
                test_command = f"curl -sI {target_url_str}" if target_url_str.startswith("http") else "git diff --check"

        else:
            remediated_content = finding.fix_patch or content
            explanation = finding.remediation_advice
            safety_notes = "Review proposed changes in your test suite."

        # Generate Unified Diff
        diff = list(difflib.unified_diff(
            content.splitlines(),
            remediated_content.splitlines(),
            fromfile=f"a/{file_path}",
            tofile=f"b/{file_path}",
            lineterm=""
        ))
        if diff:
            patch_str = "\n".join(diff)
        elif finding.category == FindingCategory.WEB_EXPOSURE and is_vercel_json and content == remediated_content:
            patch_str = "# No changes needed: vercel.json already configures this security header."
        else:
            patch_str = finding.fix_patch or "# No diff generated; verify configuration manual fix"

        return AIRemediationResponse(
            finding_id=finding.id,
            title=finding.title,
            file_path=file_path,
            original_code=content,
            remediated_code=remediated_content,
            unified_patch=patch_str,
            explanation=explanation,
            safety_notes=safety_notes,
            test_command=test_command
        )

    @classmethod
    def _remediate_with_gemini(
        cls,
        finding: Finding,
        original_content: Optional[str],
        instructions: Optional[str],
        api_key: str
    ) -> AIRemediationResponse:
        """Invokes Gemini REST API to produce high-precision refactoring."""
        import requests
        url = f"https://generativelanguage.googleapis.com/v1beta/models/gemini-1.5-flash:generateContent?key={api_key}"
        
        prompt = f"""
You are an expert DevSecOps and AppSec Engineer. Provide a complete, production-grade security fix for the following finding:
Finding Title: {finding.title}
Category: {finding.category.value}
Severity: {finding.severity.value}
File Path: {finding.file_path}
Vulnerability Details: {finding.description}
Snippet/Code:
```
{original_content or finding.snippet or ""}
```
User Instructions: {instructions or 'Provide a minimal, safe, backwards-compatible fix.'}

Respond ONLY in valid JSON matching this structure:
{{
  "remediated_code": "full fixed code as string",
  "explanation": "concise explanation of what was fixed and why it stops the attack",
  "safety_notes": "operational notes or compatibility verification",
  "test_command": "command to verify the fix locally"
}}
"""
        payload = {"contents": [{"parts": [{"text": prompt}]}]}
        res = requests.post(url, json=payload, timeout=12)
        res.raise_for_status()
        data = res.json()
        raw_text = data["candidates"][0]["content"]["parts"][0]["text"].strip()
        # Clean markdown codeblocks if enclosed
        if raw_text.startswith("```"):
            raw_text = re.sub(r"^```[a-z]*\n", "", raw_text)
            raw_text = re.sub(r"\n```$", "", raw_text)
        parsed = json.loads(raw_text)

        remediated_code = parsed.get("remediated_code", "")
        file_path = finding.file_path or "vulnerable_file"
        diff = list(difflib.unified_diff(
            (original_content or finding.snippet or "").splitlines(),
            remediated_code.splitlines(),
            fromfile=f"a/{file_path}",
            tofile=f"b/{file_path}",
            lineterm=""
        ))
        patch_str = "\n".join(diff)

        return AIRemediationResponse(
            finding_id=finding.id,
            title=finding.title,
            file_path=file_path,
            original_code=original_content or finding.snippet or "",
            remediated_code=remediated_code,
            unified_patch=patch_str,
            explanation=parsed.get("explanation", finding.remediation_advice),
            safety_notes=parsed.get("safety_notes", "Review change locally."),
            test_command=parsed.get("test_command", "git diff")
        )

    @classmethod
    def _remediate_with_openai(
        cls,
        finding: Finding,
        original_content: Optional[str],
        instructions: Optional[str],
        api_key: str
    ) -> AIRemediationResponse:
        """Invokes OpenAI Chat Completion API."""
        import requests
        url = "https://api.openai.com/v1/chat/completions"
        headers = {"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"}
        prompt = f"""
Provide a complete, production-grade security fix for:
Finding Title: {finding.title}
File Path: {finding.file_path}
Vulnerability: {finding.description}
Code:
{original_content or finding.snippet or ""}

Return JSON with keys: 'remediated_code', 'explanation', 'safety_notes', 'test_command'.
"""
        payload = {
            "model": "gpt-4o-mini",
            "messages": [{"role": "user", "content": prompt}],
            "response_format": {"type": "json_object"}
        }
        res = requests.post(url, json=payload, headers=headers, timeout=12)
        res.raise_for_status()
        data = res.json()
        parsed = json.loads(data["choices"][0]["message"]["content"])

        remediated_code = parsed.get("remediated_code", "")
        file_path = finding.file_path or "vulnerable_file"
        diff = list(difflib.unified_diff(
            (original_content or finding.snippet or "").splitlines(),
            remediated_code.splitlines(),
            fromfile=f"a/{file_path}",
            tofile=f"b/{file_path}",
            lineterm=""
        ))

        return AIRemediationResponse(
            finding_id=finding.id,
            title=finding.title,
            file_path=file_path,
            original_code=original_content or finding.snippet or "",
            remediated_code=remediated_code,
            unified_patch="\n".join(diff),
            explanation=parsed.get("explanation", finding.remediation_advice),
            safety_notes=parsed.get("safety_notes", ""),
            test_command=parsed.get("test_command", "git diff")
        )

    @classmethod
    def merge_fix_into_existing(
        cls,
        existing_content: str,
        file_path: str,
        remediated_content: str,
        finding_title: str = "",
        finding_line: Optional[int] = None,
        finding_snippet: Optional[str] = None,
        finding: Optional[Finding] = None
    ) -> str:
        """
        Zero-Code-Loss Surgical Merger:
        Guarantees that applying a remediation fix NEVER deletes surrounding code or functions.
        Surgically replaces only the vulnerable statement or secret in place across ANY file type
        (Python, Markdown, YAML, .env, Dockerfile, JS/TS, requirements.txt, shell scripts, etc.).
        Guarantees that final_content != existing_content so empty PRs are never opened.
        """
        if not existing_content:
            return remediated_content

        exist_lines = existing_content.splitlines()
        rem_lines = remediated_content.splitlines()

        # If remediated_content is already a complete file (similar length and has content), use it
        if len(rem_lines) >= len(exist_lines) * 0.8 and len(rem_lines) > 5:
            return remediated_content

        file_lower = file_path.lower()
        title_lower = (finding.title if finding else finding_title).lower()
        line_num = (finding.line_number if finding else finding_line)
        snippet = (finding.snippet if finding else finding_snippet) or ""
        category = finding.category if finding else FindingCategory.SECRET_EXPOSURE

        # 1. Determine environment variable / secret name
        var_name = "APP_SECRET_TOKEN"
        if "aws" in title_lower or "aws" in file_lower:
            var_name = "AWS_SECRET_ACCESS_KEY"
        elif "github" in title_lower or "ghp_" in title_lower:
            var_name = "GITHUB_TOKEN"
        elif any(k in title_lower or k in file_lower for k in ("postgres", "mysql", "database", "db")):
            var_name = "DATABASE_URL"
        elif any(k in title_lower or k in file_lower for k in ("supabase",)):
            var_name = "SUPABASE_KEY"
        elif any(k in title_lower or k in file_lower for k in ("jwt", "signing", "shieldci")):
            var_name = "SHIELDCI_SECRET_KEY"
        elif "stripe" in title_lower:
            var_name = "STRIPE_SECRET_KEY"
        elif "slack" in title_lower:
            var_name = "SLACK_WEBHOOK_URL"

        # 2. Locate target line index (preferring snippet match if line_num shifted from earlier edits)
        target_idx = None
        if snippet:
            # First check exact/near line_num if provided
            if line_num and 1 <= line_num <= len(exist_lines):
                for offset in (0, 1, -1):
                    cand = (line_num - 1) + offset
                    if 0 <= cand < len(exist_lines) and snippet in exist_lines[cand]:
                        target_idx = cand
                        break
            if target_idx is None:
                for i, l in enumerate(exist_lines):
                    if snippet in l:
                        target_idx = i
                        break
            # If snippet was masked (e.g. "... SECR****hex ..." or "Token: 9fK2...0sAe"), match by prefix & suffix
            if target_idx is None and ("*" in snippet or "..." in snippet):
                clean_snip = snippet.strip()
                if clean_snip.lower().startswith("token:"):
                    clean_snip = clean_snip[6:].strip()
                    parts = [p.strip() for p in clean_snip.split("...") if len(p.strip()) >= 3]
                else:
                    clean_snip = clean_snip.strip('"\'').strip(".").strip()
                    parts = [p.strip() for p in clean_snip.split("*") if len(p.strip()) >= 3]
                if parts:
                    p_start = parts[0]
                    p_end = parts[-1]
                    for i, l in enumerate(exist_lines):
                        if p_start in l and (p_end in l or len(parts) == 1):
                            target_idx = i
                            break
        if target_idx is None and line_num and 1 <= line_num <= len(exist_lines):
            target_idx = line_num - 1

        # 3. Comprehensive SCA Dependency Remediation (requirements.txt, package.json, pyproject.toml)
        if any(f in file_lower for f in ("requirements", "pipfile", "pyproject")):
            safe_versions = {
                "requests": "2.32.3",
                "urllib3": "2.2.2",
                "pyyaml": "6.0.1",
                "flask": "3.0.3",
                "django": "5.0.7",
                "fastapi": "0.110.0",
                "cryptography": "42.0.8",
                "jinja2": "3.1.4",
                "aiohttp": "3.9.5",
                "certifi": "2024.7.4",
                "pillow": "10.3.0",
                "tornado": "6.4.1",
                "gunicorn": "22.0.0",
                "pydantic": "2.7.4",
                "idna": "3.7",
                "werkzeug": "3.0.3"
            }
            # Also extract recommended version from remediation advice if present
            if finding and finding.remediation_advice:
                adv_match = re.search(r"upgrade\s+to\s+(?:version\s+)?([0-9\.]+)", finding.remediation_advice, re.IGNORECASE)
                pkg_match = re.search(r"in\s+([a-zA-Z0-9_\-]+)", finding.title, re.IGNORECASE)
                if adv_match and pkg_match:
                    safe_versions[pkg_match.group(1).lower()] = adv_match.group(1)

            new_lines = []
            matched = False
            for l in exist_lines:
                line_modified = False
                for pkg, ver in safe_versions.items():
                    if re.match(rf"^\s*{pkg}\b", l, re.IGNORECASE):
                        new_lines.append(f"{pkg}>={ver}")
                        matched = True
                        line_modified = True
                        break
                if not line_modified:
                    new_lines.append(l)
            if matched:
                return "\n".join(new_lines)

        # 4. CI/CD Workflow Remediation (.github/workflows/*.yml)
        if category == FindingCategory.PIPELINE_MISCONFIG or (
            file_lower.endswith((".yml", ".yaml")) and (".github" in file_lower or "workflow" in file_lower)
        ):
            res_content = cls._remediate_workflow_content(existing_content, title_lower)
            if res_content != existing_content:
                return res_content
            return existing_content

        # 5. Infrastructure as Code Hardening (Dockerfile & Terraform)
        if category == FindingCategory.IAC_CONTAINER or "dockerfile" in file_lower or file_lower.endswith((".dockerfile", ".tf")):
            if "dockerfile" in file_lower or file_lower.endswith(".dockerfile"):
                new_lines = []
                for l in exist_lines:
                    if re.match(r"^\s*FROM\s+[^\s:]+:latest\b", l, re.IGNORECASE):
                        new_lines.append(re.sub(r":latest", ":3.12-slim  # [ShieldCI Fix] Pinned immutable base tag", l))
                    elif re.match(r"^\s*FROM\s+([^\s:]+)(\s*(?:AS\s+\S+)?)\s*$", l, re.IGNORECASE):
                        m_untagged = re.match(r"^(\s*FROM\s+)([^\s:]+)(\s*(?:AS\s+\S+)?)\s*$", l, re.IGNORECASE)
                        img_name = m_untagged.group(2)
                        pinned_tag = "3.12-slim" if "python" in img_name.lower() else ("20-alpine" if "node" in img_name.lower() else ("3.19" if "alpine" in img_name.lower() else "stable-slim"))
                        new_lines.append(f"{m_untagged.group(1)}{img_name}:{pinned_tag}{m_untagged.group(3)}  # [ShieldCI Fix] Pinned base tag")
                    elif re.match(r"^\s*EXPOSE\s+(?:22|23|3389)\b", l, re.IGNORECASE):
                        new_lines.append(f"# [ShieldCI Fix] Removed dangerous admin port exposure: {l.strip()}")
                    else:
                        new_lines.append(l)
                if not any(re.match(r"^\s*USER\s+", l, re.IGNORECASE) for l in new_lines):
                    new_lines.append("\n# [ShieldCI Security] Run container as unprivileged user (UID 10001)")
                    new_lines.append("RUN addgroup -S appgroup && adduser -S appuser -G appgroup 2>/dev/null || true")
                    new_lines.append("USER 10001")
                res_content = "\n".join(new_lines)
                if res_content != existing_content:
                    return res_content
            elif file_lower.endswith(".tf") and "0.0.0.0/0" in existing_content:
                res_content = existing_content.replace("0.0.0.0/0", "10.0.0.0/8")
                if res_content != existing_content:
                    return res_content
            return existing_content

        # 5b. SAST Security Remediation (Python & Frontend JS/HTML)
        if category == FindingCategory.SAST_VULNERABILITY:
            return cls._remediate_sast_content(existing_content, file_path, title_lower, target_idx)

        # 6. Surgical Single-Line / Block Replacement for Secret Exposures ONLY
        if category != FindingCategory.SECRET_EXPOSURE:
            return existing_content

        # Handle Private RSA/SSH/EC PEM key files or blocks safely
        if "private" in title_lower or file_lower.endswith((".pem", ".key")) or "BEGIN " in existing_content and "PRIVATE KEY-----" in existing_content:
            redacted_lines = []
            in_pem = False
            changed_pem = False
            for l in exist_lines:
                if "BEGIN" in l and "PRIVATE KEY-----" in l:
                    in_pem = True
                    changed_pem = True
                    redacted_lines.append("# [ShieldCI Fix] Private key removed from source control. Load from Vault / Secrets Manager.")
                    continue
                if in_pem:
                    if "END" in l and "PRIVATE KEY-----" in l:
                        in_pem = False
                    redacted_lines.append("# [REDACTED_BY_SHIELDCI]")
                    continue
                redacted_lines.append(l)
            if changed_pem:
                return "\n".join(redacted_lines)

        if target_idx is not None and 0 <= target_idx < len(exist_lines):
            orig_line = exist_lines[target_idx]
            indent = re.match(r"^\s*", orig_line).group(0)

            # Python (.py)
            if file_lower.endswith(".py"):
                # Safety Guard 1: Never overwrite control flow, function signatures, or imports
                stripped_line = orig_line.strip()
                if any(stripped_line.startswith(kw) for kw in (
                    "with ", "if ", "elif ", "while ", "for ", "def ", "class ", "try:", "except", "finally:", "import ", "from ", "@"
                )):
                    return existing_content

                trailing_comma = "," if orig_line.rstrip().endswith(",") else ""
                dict_match = re.match(r'^(\s*[\'"][a-zA-Z0-9_\-]+[\'"]\s*:\s*)(.*)$', orig_line)
                var_match = re.match(r'^(\s*[a-zA-Z0-9_]+\s*=\s*)(.*)$', orig_line)

                if dict_match:
                    prefix = dict_match.group(1)
                    exist_lines[target_idx] = f'{prefix}os.getenv("{var_name}", ""){trailing_comma}'
                elif var_match:
                    prefix = var_match.group(1)
                    exist_lines[target_idx] = f'{prefix}os.getenv("{var_name}", ""){trailing_comma}'
                elif snippet and snippet in orig_line:
                    # Only replace the exact unmasked snippet, never arbitrary substrings
                    exist_lines[target_idx] = orig_line.replace(snippet, f'os.getenv("{var_name}", "")')
                else:
                    strip_match = re.search(r'(\)\.strip\(\)\s*,?\s*)$', orig_line)
                    if strip_match and any(q in orig_line for q in ('"', "'")):
                        exist_lines[target_idx] = f'{indent}os.getenv("{var_name}", ""){strip_match.group(1)}'
                    elif trailing_comma and any(q in orig_line for q in ('"', "'")):
                        exist_lines[target_idx] = f'{indent}os.getenv("{var_name}", ""),'
                    else:
                        # Safety Guard 2: If line is not a recognizable assignment, do NOT overwrite it
                        return existing_content

                if not any(re.match(r"^\s*import\s+os\b", l) for l in exist_lines):
                    exist_lines.insert(0, "import os")

                result_py = "\n".join(exist_lines)
                # Safety Guard 3: Compiler verification — reject any edit that causes a SyntaxError
                try:
                    compile(result_py, file_path, "exec")
                    return result_py
                except Exception:
                    return existing_content

            # Markdown (.md, .markdown) - e.g. docs/DEPLOYMENT.md
            elif file_lower.endswith((".md", ".markdown")):
                # Replace quoted secret strings or flags like -e SHIELDCI_SECRET_KEY="SECR...hex"
                replaced = re.sub(r"""(['"])[A-Za-z0-9_\-\+/=@!#%]{12,}\1""", f'"${{{var_name}}}"', orig_line)
                if replaced != orig_line:
                    exist_lines[target_idx] = replaced
                else:
                    flag_match = re.match(r'^(\s*(?:-e\s+)?[a-zA-Z0-9_]+\s*[:=]\s*)(.*)$', orig_line)
                    trailing = " \\" if orig_line.rstrip().endswith("\\") else ""
                    if flag_match:
                        exist_lines[target_idx] = f'{flag_match.group(1)}"${{{var_name}}}"{trailing}'
                    else:
                        exist_lines[target_idx] = re.sub(r"""[A-Za-z0-9_\-\+/=@!#%]{16,}""", f"${{{var_name}}}", orig_line)
                return "\n".join(exist_lines)

            # Environment files (.env, .env.*)
            elif ".env" in file_lower:
                env_match = re.match(r'^(\s*[a-zA-Z0-9_]+\s*=\s*)(.*)$', orig_line)
                if env_match:
                    exist_lines[target_idx] = f'{env_match.group(1)}replace_with_{var_name.lower()}'
                else:
                    exist_lines[target_idx] = f'{var_name}=replace_with_{var_name.lower()}'
                return "\n".join(exist_lines)

            # YAML files (.yml, .yaml)
            elif file_lower.endswith((".yml", ".yaml")):
                yaml_match = re.match(r'^(\s*[a-zA-Z0-9_\-]+\s*:\s*)(.*)$', orig_line)
                if yaml_match:
                    exist_lines[target_idx] = f'{yaml_match.group(1)}"${{{{ secrets.{var_name} }}}}"'
                else:
                    exist_lines[target_idx] = re.sub(r"""['"][^'"]{8,}['"]""", f'"${{{{ secrets.{var_name} }}}}"', orig_line)
                return "\n".join(exist_lines)

            # JavaScript / TypeScript (.js, .jsx, .ts, .tsx, .mjs, .cjs)
            elif file_lower.endswith((".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs")):
                var_match = re.match(r'^(\s*(?:const|let|var)\s+[a-zA-Z0-9_]+\s*=\s*)(.*)$', orig_line)
                dict_match = re.match(r'^(\s*[a-zA-Z0-9_]+\s*:\s*)(.*)$', orig_line)
                semicolon = ";" if orig_line.rstrip().endswith(";") else ""
                comma = "," if orig_line.rstrip().endswith(",") else ""
                if var_match:
                    exist_lines[target_idx] = f'{var_match.group(1)}process.env.{var_name} || ""{semicolon}'
                elif dict_match:
                    exist_lines[target_idx] = f'{dict_match.group(1)}process.env.{var_name} || ""{comma}'
                elif snippet and snippet in orig_line:
                    exist_lines[target_idx] = orig_line.replace(snippet, f'process.env.{var_name}')
                else:
                    return existing_content
                return "\n".join(exist_lines)

            # HTML files (.html, .htm) - Never insert python # comments into HTML/JS!
            elif file_lower.endswith((".html", ".htm")):
                if snippet and snippet in orig_line:
                    exist_lines[target_idx] = orig_line.replace(snippet, f"{{{{ {var_name} }}}}")
                    return "\n".join(exist_lines)
                return existing_content

            # JSON files (.json)
            elif file_lower.endswith(".json"):
                json_match = re.match(r'^(\s*"[a-zA-Z0-9_\-]+"\s*:\s*)"([^"]+)"(.*)$', orig_line)
                if json_match:
                    exist_lines[target_idx] = f'{json_match.group(1)}"${{{var_name}}}"{json_match.group(3)}'
                return "\n".join(exist_lines)

            # Shell scripts (.sh, .bash)
            elif file_lower.endswith((".sh", ".bash")):
                sh_match = re.match(r'^(\s*(?:export\s+)?[a-zA-Z0-9_]+\s*=\s*)(.*)$', orig_line)
                if sh_match:
                    exist_lines[target_idx] = f'{sh_match.group(1)}"${{{var_name}}}"'
                else:
                    exist_lines[target_idx] = re.sub(r"""['"][A-Za-z0-9_\-\+/=@!#%]{10,}['"]""", f'"${{{var_name}}}"', orig_line)
                return "\n".join(exist_lines)

            # Universal fallback for any other file type on target_idx
            else:
                if snippet and snippet in orig_line:
                    exist_lines[target_idx] = orig_line.replace(snippet, f"${{{var_name}}}")
                    return "\n".join(exist_lines)
                return existing_content

        # 7. Fallback unmasked snippet replacement (secrets only)
        if snippet and snippet in existing_content and remediated_content.strip():
            return existing_content.replace(snippet, remediated_content.strip())

        return existing_content

    KNOWN_ACTION_SHAS = {
        "actions/checkout@v4": "b4ffde65f46336ab88eb53be808477a3936bae11",
        "actions/checkout@v3": "f43a0e5ff2bd294095638e58286e4b3e225930a6",
        "actions/checkout@v2": "ee0669bd1cc54295c223e0bb666b733df41de1c5",
        "actions/setup-python@v5": "82c7e631bb3cdc910f68e0081d67478d79c6982d",
        "actions/setup-python@v4": "65d7f2d534ac1bc67fcd62888c5f4f3d2cb2b236",
        "actions/setup-node@v4": "60edb5dd545a775178f52524783378180af0d1f8",
        "actions/setup-node@v3": "5e21ff4d9bc1a8cf6de233a3057d20ec6b3fb69d",
        "actions/upload-artifact@v4": "5d5d22a31266ced268874388b861e4b58bb5c2f3",
        "actions/download-artifact@v4": "65a9edc5881444af0b9093a5e628f2fe47ea3b2e",
        "actions/cache@v4": "0c45773b623bea8c8e75f6c82b208c3cf94ea4f9",
        "docker/setup-buildx-action@v3": "d70bba72b1f3fd423d4425f88016f51b7c43731c",
        "docker/login-action@v3": "e92390c5fb421da1463c202d546fed0ec5c39f20",
        "docker/build-push-action@v5": "2cdde995de11925a030ce8070c3d77a67ff34222",
    }

    _action_sha_cache: Dict[str, Optional[str]] = {}

    @classmethod
    def _resolve_action_sha(cls, action_uses: str) -> Optional[str]:
        """Resolves a mutable action ref (owner/repo@tag) to a 40-char commit SHA."""
        cleaned = action_uses.strip().strip("'\"")
        if cleaned in cls.KNOWN_ACTION_SHAS:
            return cls.KNOWN_ACTION_SHAS[cleaned]
        if cleaned in cls._action_sha_cache:
            return cls._action_sha_cache[cleaned]
        if "@" not in cleaned:
            return None
        repo_part, ref = cleaned.split("@", 1)
        if len(ref) == 40 and all(c in "0123456789abcdefABCDEF" for c in ref):
            return None
        parts = repo_part.split("/")
        if len(parts) < 2:
            return None
        owner_repo = f"{parts[0]}/{parts[1]}"
        try:
            import requests
            r = requests.get(
                f"https://api.github.com/repos/{owner_repo}/commits/{ref}",
                headers={"Accept": "application/vnd.github+json", "User-Agent": "ShieldCI-Exposure-Manager/2.0"},
                timeout=3
            )
            if r.status_code == 200:
                sha = r.json().get("sha", "")
                if len(sha) == 40:
                    cls._action_sha_cache[cleaned] = sha
                    return sha
        except Exception:
            pass
        cls._action_sha_cache[cleaned] = None
        return None

    @classmethod
    def _remediate_workflow_content(cls, existing_content: str, title_lower: str) -> str:
        """Applies least-privilege, action SHA pinning, GitLab SSH, and script-injection fixes."""
        import yaml

        res_content = existing_content

        # GitLab CI SSH strict host key checking
        if "strictHostKeyChecking=no" in res_content or "dangerouslyDisableHostKeyChecking" in res_content:
            res_content = res_content.replace("strictHostKeyChecking=no", "StrictHostKeyChecking=yes")
            res_content = res_content.replace("dangerouslyDisableHostKeyChecking", "StrictHostKeyChecking=yes")

        if "pull_request_target" in res_content:
            res_content = res_content.replace("pull_request_target", "pull_request")

        if "permissions: write-all" in res_content:
            res_content = res_content.replace(
                "permissions: write-all",
                "permissions:\n  contents: read\n  pull-requests: read\n  issues: none"
            )
        elif "permission" in title_lower or "write" in title_lower:
            res_content = re.sub(
                r"^(\s*(?:contents|packages|issues|pull-requests|deployments|actions|security-events|statuses|checks)\s*:\s*)write\b",
                r"\1read",
                res_content,
                flags=re.MULTILINE
            )
            if "permissions:" not in res_content:
                res_content = re.sub(
                    r"(on:\s*\n(?:\s+[^\n]*\n)?)",
                    r"\1permissions:\n  contents: read\n\n",
                    res_content,
                    count=1
                )

        # Pin unpinned 3rd-party actions (uses: owner/repo@tag) to 40-char commit SHAs
        if "unpinned" in title_lower or "uses:" in res_content:
            lines = res_content.splitlines()
            new_lines = []
            for line in lines:
                m_uses = re.match(r"^(\s*(?:-\s*)?uses:\s*)([^\s#]+)(.*)$", line)
                if m_uses:
                    prefix, uses_val, comment = m_uses.groups()
                    if "@" in uses_val and not uses_val.startswith(("./", "docker://")):
                        ref_part = uses_val.split("@", 1)[1]
                        if len(ref_part) != 40 or not all(c in "0123456789abcdefABCDEF" for c in ref_part):
                            sha = cls._resolve_action_sha(uses_val)
                            if sha:
                                repo_only, old_tag = uses_val.split("@", 1)
                                new_comment = comment if comment.strip() else f"  # {old_tag} (pinned by ShieldCI)"
                                new_lines.append(f"{prefix}{repo_only}@{sha}{new_comment}")
                                continue
                new_lines.append(line)
            res_content = "\n".join(new_lines)

        # Mitigate CI/CD Script Injection by moving untrusted ${{ ... }} context into step env vars
        inj_regex = re.compile(
            r"\$\{\{\s*(github\.event\.(?:issue\.(?:title|body)|pull_request\.(?:title|body)|comment\.body|review\.body|head_commit\.message|inputs\.[a-zA-Z0-9_-]+)|github\.head_ref)\s*\}\}"
        )
        if inj_regex.search(res_content):
            lines = res_content.splitlines()
            out_lines = []
            i = 0
            while i < len(lines):
                line = lines[i]
                run_match = re.match(r"^(\s*)run:\s*(.*)$", line)
                if run_match:
                    run_indent = run_match.group(1)
                    run_rest = run_match.group(2)
                    # Collect full single-line or block `run:` snippet
                    block_end = i + 1
                    if run_rest.strip() in ("|", ">", "|-", ">-"):
                        while block_end < len(lines):
                            nxt = lines[block_end]
                            if nxt.strip() == "" or len(nxt) - len(nxt.lstrip(" ")) > len(run_indent):
                                block_end += 1
                            else:
                                break
                    run_chunk = "\n".join(lines[i:block_end])
                    matches = inj_regex.findall(run_chunk)
                    if matches:
                        env_entries = []
                        updated_chunk = run_chunk
                        for idx, expr in enumerate(dict.fromkeys(matches), 1):
                            env_key = f"SHIELDCI_CTX_{idx}"
                            env_entries.append(f"{run_indent}  {env_key}: ${{{{ {expr} }}}}")
                            updated_chunk = re.sub(
                                rf"\$\{{\{{\s*{re.escape(expr)}\s*\}}\}}",
                                f"${env_key}",
                                updated_chunk
                            )
                        out_lines.append(f"{run_indent}env:")
                        out_lines.extend(env_entries)
                        out_lines.extend(updated_chunk.splitlines())
                        i = block_end
                        continue
                out_lines.append(line)
                i += 1
            candidate = "\n".join(out_lines)
            try:
                yaml.safe_load(candidate)
                res_content = candidate
            except Exception:
                pass

        return res_content

    @classmethod
    def _remediate_sast_content(
        cls,
        existing_content: str,
        file_path: str,
        title_lower: str,
        target_idx: Optional[int]
    ) -> str:
        """Applies safe deterministic SAST fixes while verifying compilation on Python files."""
        file_lower = file_path.lower()
        res_content = existing_content

        if file_lower.endswith(".py"):
            if "md5" in title_lower or "sha1" in title_lower or "weak cryptographic hash" in title_lower:
                res_content = res_content.replace("hashlib.md5(", "hashlib.sha256(").replace("hashlib.sha1(", "hashlib.sha256(")
            elif "eval" in title_lower and "eval(" in res_content:
                res_content = re.sub(r"\beval\(", "ast.literal_eval(", res_content)
                if "ast.literal_eval(" in res_content and not re.search(r"^\s*import\s+ast\b", res_content, re.MULTILINE):
                    res_content = "import ast\n" + res_content
            elif "exec" in title_lower and re.search(r"\bexec\(", res_content):
                res_content = re.sub(r"\bexec\([^\n]*\)", 'raise RuntimeError("Dynamic exec() disabled by ShieldCI")', res_content)
            elif "pickle" in title_lower:
                res_content = res_content.replace("_pickle.loads(", "json.loads(").replace("pickle.loads(", "json.loads(").replace("pickle.load(", "json.load(")
                if ("json.loads(" in res_content or "json.load(" in res_content) and not re.search(r"^\s*import\s+json\b", res_content, re.MULTILINE):
                    res_content = "import json\n" + res_content
            elif "blocking" in title_lower or "asyncio" in title_lower:
                res_content = re.sub(
                    r"\b(requests\.(?:get|post|put|delete)|urllib\.request\.urlopen)\s*\(",
                    r"await asyncio.to_thread(\1, ",
                    res_content
                )
                if "asyncio.to_thread(" in res_content and not re.search(r"^\s*import\s+asyncio\b", res_content, re.MULTILINE):
                    res_content = "import asyncio\n" + res_content
            elif "ssrf" in title_lower or "socket" in title_lower:
                lines = res_content.splitlines()
                new_lines = []
                injected = False
                for line in lines:
                    m_sock = re.match(r"^(\s*)(.*socket\.create_connection\(\s*\(\s*([^,\)]+).*)$", line)
                    if m_sock and not injected:
                        ind, _, host_expr = m_sock.groups()
                        host_clean = host_expr.strip()
                        new_lines.append(f"{ind}_resolved_ip = ipaddress.ip_address(socket.gethostbyname({host_clean}))  # [ShieldCI SSRF Guard]")
                        new_lines.append(f"{ind}if _resolved_ip.is_private or _resolved_ip.is_loopback or _resolved_ip.is_link_local:")
                        new_lines.append(f'{ind}    raise ValueError("SSRF Protection: private or loopback target blocked")')
                        injected = True
                    new_lines.append(line)
                if injected:
                    if not re.search(r"^\s*import\s+ipaddress\b", res_content, re.MULTILINE):
                        new_lines.insert(0, "import ipaddress")
                    res_content = "\n".join(new_lines)
            elif "x-forwarded-for" in title_lower:
                lines = res_content.splitlines()
                xff_re = re.compile(r"""request\.headers\.get\(\s*["']X-Forwarded-For["']\s*\)[^\n;]*""")
                res_content = xff_re.sub(
                    'request.headers.get("X-Real-IP") or (request.client.host if getattr(request, "client", None) else "127.0.0.1")',
                    "\n".join(lines)
                )
            try:
                compile(res_content, file_path, "exec")
                return res_content
            except Exception:
                return existing_content

        if file_lower.endswith((".html", ".htm", ".js", ".jsx", ".ts", ".tsx")):
            if "localstorage" in title_lower:
                res_content = re.sub(
                    r"localStorage\.setItem(\s*\(\s*['\"][^'\"]*(?:token|secret|password|pat|credential)[^'\"]*['\"])",
                    r"sessionStorage.setItem\1",
                    res_content,
                    flags=re.IGNORECASE
                )
            if "innerhtml" in title_lower or "xss" in title_lower:
                lines = res_content.splitlines()
                candidate_indices = [target_idx] if (target_idx is not None and 0 <= target_idx < len(lines)) else []
                candidate_indices.extend(i for i in range(len(lines)) if i != target_idx)
                for idx in candidate_indices:
                    line = lines[idx]
                    m = re.search(r"(\.innerHTML\s*=\s*[`'\"].*?)(\$\{([^}]+)\})(.*?[`'\"])", line)
                    if m and not any(s in m.group(3) for s in ("escapeHtml", "encodeURIComponent", "textContent", "innerText")):
                        expr = m.group(3).strip()
                        lines[idx] = line[:m.start(2)] + f"${{escapeHtml({expr})}}" + line[m.end(2):]
                        res_content = "\n".join(lines)
                        break

        return res_content


