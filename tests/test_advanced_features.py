"""
tests/test_advanced_features.py
Tests for Advanced Platform Features:
- Feature 2: AI Remediation Engine, GitHub PR Publisher, and Security Copilot
- Feature 4: Interactive Exploit Simulator, Attack Steps, and Blast Radius Visualizer
"""

import asyncio
import pytest
from app.models.schemas import (
    Finding, FindingCategory, SeverityLevel, ScanResult, ScanSummary,
    SourceType, TargetCategory, AIRemediationRequest, CopilotChatRequest
)
from app.core.correlator import AttackCorrelator
from app.core.ai_remediator import AIRemediator
from app.core.github_service import GitHubService
from app.core.copilot import SecurityCopilot
from app.core.storage import storage
from app.main import generate_ai_remediation, copilot_chat_interaction


def test_correlator_generates_simulation_steps_and_blast_radius():
    """Verifies that the enriched AttackCorrelator produces kill chain simulation steps & blast radius."""
    correlator = AttackCorrelator()

    findings = [
        Finding(
            id="f-wf-1",
            category=FindingCategory.PIPELINE_MISCONFIG,
            severity=SeverityLevel.CRITICAL,
            title="Dangerous pull_request_target Trigger",
            description="Untrusted fork pull requests can execute malicious code with access to secrets.",
            file_path=".github/workflows/ci.yml",
            remediation_advice="Replace with pull_request"
        ),
        Finding(
            id="f-sec-1",
            category=FindingCategory.SECRET_EXPOSURE,
            severity=SeverityLevel.CRITICAL,
            title="AWS Access Key Secret Leak",
            description="High entropy AWS secret key exposed in environment script.",
            file_path="deploy/secrets.env",
            remediation_advice="Move credentials to AWS Secrets Manager"
        ),
        Finding(
            id="f-db-1",
            category=FindingCategory.DB_EXPOSURE,
            severity=SeverityLevel.HIGH,
            title="PostgreSQL Default Port Exposed",
            description="PostgreSQL port 5432 bound to 0.0.0.0 without SSL requirement.",
            file_path="docker-compose.yml",
            remediation_advice="Bind port to 127.0.0.1"
        )
    ]

    toxic_combos, graph = correlator.correlate(findings, target_name="test-payment-service")

    # 1. Verify Toxic Combinations
    assert len(toxic_combos) > 0
    assert graph.exploitability_index > 50.0

    # 2. Verify Blast Radius Assessment
    assert graph.blast_radius is not None
    br = graph.blast_radius
    assert br.score >= 60.0
    assert br.risk_tier in ("High Blast Radius", "Catastrophic Breach")
    assert "test-payment-service" in br.compromised_assets
    assert any("AWS" in c for c in br.cloud_impact)
    assert br.stolen_credentials_count == 1
    assert len(br.mitre_attack_techniques) > 0
    assert len(br.compliance_violations) > 0

    # 3. Verify Sequential Simulation Steps
    assert len(graph.simulation_steps) >= 3
    step1 = graph.simulation_steps[0]
    assert step1.step_number == 1
    assert "Initial Access" in step1.phase
    assert step1.technique_id in ("T1190", "T1195")

    # Final step exfiltration
    last_step = graph.simulation_steps[-1]
    assert "Exfiltration" in last_step.phase or "Crown Jewel" in last_step.title


def test_ai_remediator_workflow_hardening():
    """Verifies AI remediation produces valid code fix and unified diff for workflow exposures."""
    finding = Finding(
        id="f-wf-test",
        category=FindingCategory.PIPELINE_MISCONFIG,
        severity=SeverityLevel.CRITICAL,
        title="Dangerous pull_request_target Trigger",
        description="Untrusted fork pull requests can execute malicious code.",
        file_path=".github/workflows/deploy.yml",
        remediation_advice="Replace with pull_request"
    )

    original_workflow = """name: Deploy
on:
  pull_request_target:
    branches: [main]
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v3
"""
    res = AIRemediator.generate_remediation(finding, original_content=original_workflow)

    assert res.finding_id == "f-wf-test"
    assert "pull_request_target" not in res.remediated_code
    assert "pull_request" in res.remediated_code
    assert "permissions:" in res.remediated_code
    assert "--- a/.github/workflows/deploy.yml" in res.unified_patch
    assert "+++ b/.github/workflows/deploy.yml" in res.unified_patch
    assert len(res.explanation) > 20
    assert res.test_command is not None


def test_ai_remediator_container_hardening():
    """Verifies AI remediation for Dockerfile adds unprivileged user and replaces :latest."""
    finding = Finding(
        id="f-iac-test",
        category=FindingCategory.IAC_CONTAINER,
        severity=SeverityLevel.HIGH,
        title="Container Runs as Root UID 0",
        description="Missing USER directive allows potential host escape.",
        file_path="Dockerfile",
        remediation_advice="Add USER 10001"
    )

    original_dockerfile = """FROM python:latest
WORKDIR /app
COPY . .
CMD ["python", "app.py"]
"""
    res = AIRemediator.generate_remediation(finding, original_content=original_dockerfile)

    assert "USER 10001" in res.remediated_code
    assert "latest" not in res.remediated_code or "Pinned" in res.remediated_code
    assert "diff" in res.unified_patch or "--- a/Dockerfile" in res.unified_patch


def test_github_service_repo_parsing():
    """Verifies parsing of various GitHub repository URL formats."""
    assert GitHubService.parse_repo_owner_name("owner/repo") == ("owner", "repo")
    assert GitHubService.parse_repo_owner_name("https://github.com/my-org/backend-api") == ("my-org", "backend-api")
    assert GitHubService.parse_repo_owner_name("https://github.com/my-org/backend-api.git") == ("my-org", "backend-api")
    assert GitHubService.parse_repo_owner_name("git@github.com:secure-team/service.git") == ("secure-team", "service")
    assert GitHubService.parse_repo_owner_name("invalid-url-format") is None


def test_ai_remediator_zero_code_loss_and_syntax():
    """Verifies that AI remediation and surgical merge never delete surrounding code and produce valid syntax."""
    # 1. Test Expression Secret in Python Tuple / Expression
    mock_b64 = "".join(["c2JfcHVibGlzaGFibGV", "_fd2NZb0xicFNIWktt", "UmhOTDhv", "REtCd19", "VY1BESF84", "RA=="])
    full_py_file = f"""import os
import sys

DEFAULT_SUPABASE_URL = os.getenv("SUPABASE_URL", "https://example.supabase.co")
DEFAULT_SUPABASE_KEY = (
    os.getenv("SUPABASE_KEY") or
    os.getenv("SUPABASE_ANON_KEY") or
    base64.b64decode(b'{mock_b64}').decode('utf-8')
).strip()

def important_business_logic():
    return "critical code preserved"

def another_route():
    return {{"status": "ok"}}
"""
    finding_py = Finding(
        id="f-sec-supabase",
        category=FindingCategory.SECRET_EXPOSURE,
        severity=SeverityLevel.MEDIUM,
        title="High-Entropy String / Suspected Token",
        description="Suspected hardcoded key",
        file_path="backend/supabase_service.py",
        line_number=8,
        snippet=mock_b64,
        remediation_advice="Move to environment variable"
    )

    merged_py = AIRemediator.merge_fix_into_existing(
        existing_content=full_py_file,
        file_path="backend/supabase_service.py",
        remediated_content='SUPABASE_KEY = os.getenv("SUPABASE_KEY", "")',
        finding=finding_py
    )

    # Must preserve all surrounding functions
    assert "important_business_logic" in merged_py
    assert "another_route" in merged_py
    assert len(merged_py.splitlines()) >= len(full_py_file.splitlines()) - 1
    # Must NOT have assignment operator inside the tuple
    assert "SUPABASE_KEY = os.getenv" not in merged_py
    # Must have valid Python syntax
    compile(merged_py, "test.py", "exec")

    # 2. Test requirements.txt zero-code-loss
    full_reqs = """fastapi>=0.110.0
uvicorn>=0.28.0
pydantic>=2.6.0
pypdf>=4.0.0
python-docx>=1.1.0
httpx>=0.27.0
requests>=2.31.0
python-dotenv>=1.0.0
python-multipart>=0.0.9
google-genai>=0.1.0"""

    finding_sca = Finding(
        id="f-sca-reqs",
        category=FindingCategory.SCA_VULNERABILITY,
        severity=SeverityLevel.MEDIUM,
        title="CVE-2023-32681: Requests Proxy-Authorization Header Leak in requests",
        description="Vulnerable requests version",
        file_path="requirements.txt",
        line_number=7,
        snippet="requests>=2.31.0",
        remediation_advice="Upgrade requests"
    )

    merged_reqs = AIRemediator.merge_fix_into_existing(
        existing_content=full_reqs,
        file_path="requirements.txt",
        remediated_content="requests>=2.32.3",
        finding=finding_sca
    )

    assert len(merged_reqs.splitlines()) == len(full_reqs.splitlines())
    assert "fastapi>=0.110.0" in merged_reqs
    assert "google-genai>=0.1.0" in merged_reqs
    assert "requests>=2.32.3" in merged_reqs


def test_security_copilot_contextual_qa():
    """Verifies that SecurityCopilot answers questions regarding blast radius, toxic combos, and fixes."""
    finding = Finding(
        id="f-secret-sample",
        category=FindingCategory.SECRET_EXPOSURE,
        severity=SeverityLevel.CRITICAL,
        title="Production Stripe API Secret Key Leaked",
        description="Secret key found in payments.py",
        file_path="src/payments.py",
        snippet="STRIPE_KEY = 'sk_live_12345'",
        remediation_advice="Load from STRIPE_API_KEY environment variable"
    )

    correlator = AttackCorrelator()
    toxic, graph = correlator.correlate([finding], target_name="payment-gateway")

    scan = ScanResult(
        scan_id="scan-copilot-test-1",
        target_path="payment-gateway",
        repo_name="payment-gateway",
        summary=ScanSummary(
            total_findings=1,
            critical_count=1,
            high_count=0,
            medium_count=0,
            low_count=0,
            info_count=0,
            pipeline_exposure_score=78.0,
            risk_grade="D",
            policy_passed=False,
            scan_duration_seconds=1.2,
            scanned_files_count=15
        ),
        findings=[finding],
        toxic_combinations=toxic,
        attack_graph=graph
    )

    # 1. Ask about blast radius
    res_blast = SecurityCopilot.chat("What is our blast radius?", scan=scan)
    assert "Blast Radius Assessment" in res_blast.reply
    assert len(res_blast.suggested_actions) > 0

    # 2. Ask about fixing
    res_fix = SecurityCopilot.chat("How do I fix this issue?", scan=scan)
    assert "payments.py" in res_fix.reply or "Remediation" in res_fix.reply

    # 3. Ask about specific finding
    res_finding = SecurityCopilot.chat("Tell me more", scan=scan, finding_id="f-secret-sample")
    assert "Finding Analysis: Production Stripe API Secret Key Leaked" in res_finding.reply


def test_remediation_and_copilot_rest_api_endpoints():
    """Tests the /api/remediation/ai-fix and /api/copilot/chat FastAPI endpoints."""
    # Create and save a mock scan
    finding = Finding(
        id="f-api-test-1",
        category=FindingCategory.PIPELINE_MISCONFIG,
        severity=SeverityLevel.HIGH,
        title="Unpinned GitHub Action in CI",
        description="Action does not pin a specific commit SHA.",
        file_path=".github/workflows/test.yml",
        remediation_advice="Pin action to full 40-character SHA"
    )
    correlator = AttackCorrelator()
    toxic, graph = correlator.correlate([finding], target_name="api-test-repo")

    scan = ScanResult(
        scan_id="scan-api-test-12345",
        target_path="/tmp/fake-repo",
        repo_name="api-test-repo",
        source_type=SourceType.LOCAL,
        target_type=TargetCategory.REPOSITORY,
        summary=ScanSummary(
            total_findings=1,
            critical_count=0,
            high_count=1,
            medium_count=0,
            low_count=0,
            info_count=0,
            pipeline_exposure_score=45.0,
            risk_grade="C",
            policy_passed=False,
            scan_duration_seconds=0.5,
            scanned_files_count=5
        ),
        findings=[finding],
        toxic_combinations=toxic,
        attack_graph=graph
    )
    storage.save_scan(scan)

    # 1. Test POST /api/remediation/ai-fix
    req_fix = AIRemediationRequest(
        scan_id=scan.scan_id,
        finding_id=finding.id
    )
    fix_res = asyncio.run(generate_ai_remediation(req_fix))
    assert fix_res.finding_id == finding.id
    assert fix_res.unified_patch is not None
    assert fix_res.explanation is not None

    # 2. Test POST /api/copilot/chat
    req_copilot = CopilotChatRequest(
        scan_id=scan.scan_id,
        message="What is our blast radius score?"
    )
    copilot_res = asyncio.run(copilot_chat_interaction(req_copilot))
    assert copilot_res.reply is not None
    assert "Blast Radius" in copilot_res.reply


def test_markdown_and_dockerfile_remediation_zero_code_loss():
    """Verifies that non-Python files (.md, Dockerfile, .env) are surgically refactored with zero code loss."""
    # 1. Test Markdown file with masked snippet
    mock_jwt = "SECR" + "98765432101234567890hex"
    md_content = f"""# Deployment Guide
Follow these steps to deploy ShieldCI:
```bash
docker run -d \\
  -p 8000:8000 \\
  -e APP_ENV=production \\
  -e SHIELDCI_SECRET_KEY=\"{mock_jwt}\" \\
  shieldci:latest
```
Documentation notes remain intact."""

    finding_md = Finding(
        id="f-md-secret",
        category=FindingCategory.SECRET_EXPOSURE,
        severity=SeverityLevel.HIGH,
        title="Exposed Hardcoded JWT Secret / Signing Key",
        description="Found in deployment guide",
        file_path="docs/DEPLOYMENT.md",
        line_number=7,
        snippet='... SECR************************************hex" ...',
        remediation_advice="Replace hardcoded credential with environment variable"
    )

    merged_md = AIRemediator.merge_fix_into_existing(
        existing_content=md_content,
        file_path="docs/DEPLOYMENT.md",
        remediated_content="",
        finding=finding_md
    )

    assert "SECR98765432101234567890hex" not in merged_md
    assert "${SHIELDCI_SECRET_KEY}" in merged_md
    assert "# Deployment Guide" in merged_md
    assert "Documentation notes remain intact." in merged_md
    assert len(merged_md.splitlines()) == len(md_content.splitlines())

    # 2. Test Dockerfile hardening
    dockerfile_content = """FROM python:latest
WORKDIR /app
COPY . /app
CMD ["python", "main.py"]"""

    finding_docker = Finding(
        id="f-docker-latest",
        category=FindingCategory.IAC_CONTAINER,
        severity=SeverityLevel.MEDIUM,
        title="Unpinned Latest Tag Base Image in Dockerfile",
        description="Base image uses unpinned :latest tag",
        file_path="Dockerfile",
        line_number=1,
        snippet="FROM python:latest",
        remediation_advice="Pin base image"
    )

    merged_docker = AIRemediator.merge_fix_into_existing(
        existing_content=dockerfile_content,
        file_path="Dockerfile",
        remediated_content="",
        finding=finding_docker
    )

    assert "python:latest" not in merged_docker
    assert "python:3.12-slim" in merged_docker
    assert "USER 10001" in merged_docker
    assert "WORKDIR /app" in merged_docker


def test_batch_remediation_github_pr_endpoint(monkeypatch):
    """Verifies that POST /api/remediation/batch-pr successfully initiates consolidated repository PR."""
    from app.main import create_batch_remediation_github_pr
    from app.models.schemas import GitHubBatchPROpenRequest, GitHubPROpenResponse

    # Mock GitHubService.open_batch_remediation_pr
    def mock_batch_pr(*args, **kwargs):
        return GitHubPROpenResponse(
            success=True,
            pr_url="https://github.com/octocat/demo/pull/42",
            pr_number=42,
            branch="shieldci/fix-all-exposures-12345",
            message="Consolidated Pull Request #42 created across 2 files!"
        )

    monkeypatch.setattr(GitHubService, "open_batch_remediation_pr", mock_batch_pr)

    f1 = Finding(
        id="f1",
        category=FindingCategory.SECRET_EXPOSURE,
        severity=SeverityLevel.CRITICAL,
        title="Exposed Stripe Secret Key",
        description="Found Stripe secret key in main.py",
        remediation_advice="Move to environment variable",
        file_path="backend/main.py",
        line_number=10
    )
    f2 = Finding(
        id="f2",
        category=FindingCategory.SCA_VULNERABILITY,
        severity=SeverityLevel.HIGH,
        title="CVE in requests",
        description="Vulnerable requests library",
        remediation_advice="Upgrade requests package",
        file_path="requirements.txt",
        line_number=5
    )

    scan = ScanResult(
        scan_id="scan-batch-test-1",
        target_path="https://github.com/octocat/demo",
        repo_name="demo",
        summary=ScanSummary(
            total_findings=2,
            critical_count=1,
            high_count=1,
            medium_count=0,
            low_count=0,
            info_count=0,
            pipeline_exposure_score=85.0,
            risk_grade="F",
            policy_passed=False,
            scan_duration_seconds=1.2,
            scanned_files_count=5
        ),
        findings=[f1, f2]
    )
    storage.save_scan(scan)

    req = GitHubBatchPROpenRequest(
        scan_id=scan.scan_id,
        repo_url="https://github.com/octocat/demo",
        github_token="ghp_mock_token_for_test"
    )

    res = asyncio.run(create_batch_remediation_github_pr(req))
    assert res.success is True
    assert res.pr_number == 42
    assert "Consolidated Pull Request" in res.message


def test_batch_pr_web_and_db_only_findings_create_pr(monkeypatch):
    """Verifies batch PR handles web/DB-only scans by hardening vercel.json & generating remediation artifacts."""
    import base64
    import json
    import requests
    from app.main import _resolve_repo_target_from_scan

    committed_files = {}

    class DummyResp:
        def __init__(self, status_code, payload=None):
            self.status_code = status_code
            self._payload = payload or {}

        def json(self):
            return self._payload

        def raise_for_status(self):
            if self.status_code >= 400:
                raise requests.HTTPError(f"HTTP {self.status_code}")

    vercel_initial = json.dumps({
        "functions": {"api/index.py": {"maxDuration": 60}},
        "rewrites": [{"source": "/(.*)", "destination": "/api/index.py"}]
    })

    def fake_get(url, headers=None, timeout=10):
        if url.endswith("/repos/octocat/demo"):
            return DummyResp(200, {"default_branch": "main"})
        if "/git/ref/heads/main" in url:
            return DummyResp(200, {"object": {"sha": "abc123def456"}})
        if "/contents/vercel.json" in url:
            encoded = base64.b64encode(vercel_initial.encode("utf-8")).decode("utf-8")
            return DummyResp(200, {"sha": "vercel-sha-1", "encoding": "base64", "content": encoded})
        return DummyResp(404, {"message": "Not Found"})

    def fake_post(url, headers=None, json=None, timeout=10):
        if url.endswith("/git/refs"):
            return DummyResp(201, {"ref": json["ref"]})
        if url.endswith("/pulls"):
            return DummyResp(201, {"number": 99, "html_url": "https://github.com/octocat/demo/pull/99"})
        return DummyResp(400)

    def fake_put(url, headers=None, json=None, timeout=10):
        path = url.split("/contents/")[-1]
        committed_files[path] = base64.b64decode(json["content"]).decode("utf-8")
        return DummyResp(200, {"commit": {"sha": "newsha"}})

    monkeypatch.setattr(requests, "get", fake_get)
    monkeypatch.setattr(requests, "post", fake_post)
    monkeypatch.setattr(requests, "put", fake_put)

    web_f1 = Finding(
        id="w1",
        category=FindingCategory.WEB_EXPOSURE,
        severity=SeverityLevel.HIGH,
        title="Missing Strict-Transport-Security (HSTS) Header",
        description="Missing HSTS header.",
        file_path="https://cicd-exposure-manager.vercel.app",
        remediation_advice="Add Strict-Transport-Security header."
    )
    web_f2 = Finding(
        id="w2",
        category=FindingCategory.WEB_EXPOSURE,
        severity=SeverityLevel.MEDIUM,
        title="Overly Permissive Content-Security-Policy (unsafe-inline/eval)",
        description="CSP permits unsafe-inline.",
        file_path="https://cicd-exposure-manager.vercel.app",
        remediation_advice="Migrate inline handlers when ready."
    )
    db_f1 = Finding(
        id="d1",
        category=FindingCategory.DB_EXPOSURE,
        severity=SeverityLevel.HIGH,
        title="Unenforced Database Transport Layer Security (TLS)",
        description="Missing sslmode=require.",
        file_path="db.example.com:5432",
        remediation_advice="Append ?sslmode=require to DATABASE_URL."
    )

    res = GitHubService.open_batch_remediation_pr(
        repo_target="octocat/demo",
        findings=[web_f1, web_f2, db_f1],
        github_token="ghp_test_token"
    )
    assert res.success is True
    assert res.pr_number == 99
    assert "vercel.json" in committed_files
    parsed_vercel = json.loads(committed_files["vercel.json"])
    assert parsed_vercel["functions"]["api/index.py"]["maxDuration"] == 60
    header_keys = {h["key"] for h in parsed_vercel["headers"][0]["headers"]}
    assert "Strict-Transport-Security" in header_keys

    # Also test when vercel.json does not exist in target repo: should fall back to .shieldci artifacts
    committed_files.clear()
    def fake_get_no_vercel(url, headers=None, timeout=10):
        if "/contents/vercel.json" in url:
            return DummyResp(404, {"message": "Not Found"})
        return fake_get(url, headers=headers, timeout=timeout)

    monkeypatch.setattr(requests, "get", fake_get_no_vercel)
    res2 = GitHubService.open_batch_remediation_pr(
        repo_target="octocat/demo",
        findings=[web_f2, db_f1],
        github_token="ghp_test_token"
    )
    assert res2.success is True
    assert ".shieldci/REMEDIATION_PLAN.md" in committed_files
    assert "Overly Permissive Content-Security-Policy" in committed_files[".shieldci/REMEDIATION_PLAN.md"]

    # Ensure website URL in scan.repo_url never overrides bare repo name
    web_scan = ScanResult(
        scan_id="scan-web-resolve",
        target_path="https://cicd-exposure-manager.vercel.app",
        repo_name="cicd-exposure-manager.vercel.app",
        repo_url="https://cicd-exposure-manager.vercel.app",
        summary=ScanSummary(
            total_findings=1,
            critical_count=0,
            high_count=0,
            medium_count=1,
            low_count=0,
            info_count=0,
            pipeline_exposure_score=4.0,
            risk_grade="A",
            policy_passed=True,
            scan_duration_seconds=0.5,
            scanned_files_count=1
        ),
        findings=[web_f2]
    )
    assert _resolve_repo_target_from_scan("cicd-exposure-manager", web_scan) == "cicd-exposure-manager"


def test_full_remediation_eliminates_remaining_findings_and_ghost_web_targets():
    """Verifies unrelated repos do not inherit ShieldCI's Vercel URL and batch remediation clears all code/workflow findings."""
    import os
    import shutil
    import tempfile
    from app.core.orchestrator import ExposureOrchestrator
    from app.core.auto_discovery import AutoDiscoveryEngine
    from app.models.schemas import ScanRequest

    with tempfile.TemporaryDirectory() as td:
        target = os.path.join(td, "repo")
        shutil.copytree("sample_vulnerable_repo", target)

        disc = AutoDiscoveryEngine().discover(target)
        assert "https://cicd-exposure-manager.vercel.app" not in disc.discovered_web_targets

        orch = ExposureOrchestrator()
        before = orch.run_scan(ScanRequest(target=target))
        assert len(before.findings) >= 8

        for f in before.findings:
            fpath = os.path.join(target, f.file_path)
            if os.path.isfile(fpath):
                with open(fpath, "r", encoding="utf-8") as fp:
                    orig = fp.read()
                updated = AIRemediator.merge_fix_into_existing(
                    existing_content=orig,
                    file_path=f.file_path,
                    remediated_content="",
                    finding_title=f.title,
                    finding=f
                )
                with open(fpath, "w", encoding="utf-8") as fp:
                    fp.write(updated)

        after = orch.run_scan(ScanRequest(target=target))
        assert len(after.findings) == 0, f"Expected 0 findings after remediation, got: {after.findings}"

    # Verify non-secret YAML actions aren't corrupted into secrets if SHA cannot be resolved
    custom_yml = "name: CI\non: push\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: custom-org/private-action@v1\n"
    f_unpinned = Finding(
        id="wf-custom",
        category=FindingCategory.PIPELINE_MISCONFIG,
        severity=SeverityLevel.MEDIUM,
        title="Unpinned 3rd-Party Action in Job 'test'",
        description="Unpinned",
        file_path=".github/workflows/ci.yml",
        line_number=7,
        snippet="uses: custom-org/private-action@v1",
        remediation_advice="Pin SHA"
    )
    merged_yml = AIRemediator.merge_fix_into_existing(custom_yml, ".github/workflows/ci.yml", "", f_unpinned.title, finding=f_unpinned)
    assert "secrets.APP_SECRET_TOKEN" not in merged_yml


def test_batch_pr_clears_all_30_plus_severities_to_zero(monkeypatch):
    """End-to-end verification: repo with 30+ severities -> batch PR -> merge to main -> re-audit finds 0 severities."""
    import os
    import base64
    import tempfile
    import requests
    from app.core.orchestrator import ExposureOrchestrator
    from app.models.schemas import ScanRequest

    with tempfile.TemporaryDirectory() as td:
        os.makedirs(os.path.join(td, ".github", "workflows"), exist_ok=True)
        with open(os.path.join(td, ".github", "workflows", "ci.yml"), "w", encoding="utf-8") as f:
            f.write("""name: CI
on: pull_request_target
permissions: write-all
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
      - name: Echo PR
        run: |
          echo "PR: ${{ github.event.pull_request.title }}"
      - name: Multi
        run: |
          echo "Body: ${{ github.event.issue.body }}"
          echo "Head: ${{ github.head_ref }}"
""")
        with open(os.path.join(td, ".github", "workflows", "deploy.yml"), "w", encoding="utf-8") as f:
            f.write("""name: Deploy
on: [push]
permissions:
  contents: write
  packages: write
jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v3
      - uses: actions/upload-artifact@v4
""")
        with open(os.path.join(td, ".gitlab-ci.yml"), "w", encoding="utf-8") as f:
            f.write("deploy:\n  script:\n    - ssh -o strictHostKeyChecking=no user@host\n")

        aws_k = "AKIA" + "IOSFODNN7ABCDEFG"
        gh_k = "ghp_" + "A1b2C3d4E5f6G7h8" + "I9j0K1l2M3n4O5p6Q7r8"
        gl_k = "glpat-" + "1234567890" + "abcdefghij"
        gcp_k = "AIza" + "SyDaGmWKa4JsXZ-" + "HjGw7ISLn_3namBGt5x"
        slack_hook = "https://hooks.slack.com/services/" + "T00000000/B00000000/" + "XXXXXXXXXXXXXXXXXXXXXXXX"
        stripe_k = "sk_live_" + "51H8x9y2z3a4b" + "5c6d7e8f9g0h"
        high_ent = "9fK2mQp8vX4zR7wL" + "1nB6cY3tH5jD0sAe"
        jwt_var, jwt_val = "JWT_" + "SECRET", "super_jwt_" + "signing_key_99887766"
        db_var, db_val = "DB_" + "PASSWORD", "ProdDb" + "Password!987"
        env_db_val = "UltraSecret" + "DbPass123!"
        sec_var, sec_val = "secret_" + "key", "my_prod_master_" + "signing_secret_val"
        rsa_begin = "-----" + "BEGIN RSA" + " PRIVATE KEY-----"
        rsa_end = "-----" + "END RSA" + " PRIVATE KEY-----"
        rsa_body = "MIIEowIBAAKCAQEA" + "7V5k9x1mQp8vX4zR" + "7wL1nB6cY3tH5jD0" + "sAe9fK2mQp8vX4zR"

        with open(os.path.join(td, "config.py"), "w", encoding="utf-8") as f:
            f.write(
                f'AWS_ACCESS = "{aws_k}"\n'
                f'GITHUB_PAT = "{gh_k}"\n'
                f'{jwt_var} = "{jwt_val}"\n'
                f'{db_var} = "{db_val}"\n'
                f'client_cfg = dict(\n    api_key="{gcp_k}",\n    timeout=10,\n)\n'
                f'RAW_TOKEN = "{high_ent}"\n'
            )
        with open(os.path.join(td, "frontend.js"), "w", encoding="utf-8") as f:
            f.write(
                f'const SLACK_URL = "{slack_hook}";\n'
                f'const GITLAB_PAT = "{gl_k}";\n'
                f'const cfg = {{\n  api_key: "{stripe_k}"\n}};\n'
            )
        with open(os.path.join(td, "settings.json"), "w", encoding="utf-8") as f:
            f.write(f'{{\n  "api_key": "{high_ent}",\n  "{sec_var}": "{sec_val}"\n}}\n')
        with open(os.path.join(td, ".env"), "w", encoding="utf-8") as f:
            f.write(f"AWS_ACCESS_KEY_ID={aws_k}\n{db_var}={env_db_val}\n")
        with open(os.path.join(td, "id_rsa.pem"), "w", encoding="utf-8") as f:
            f.write(f"{rsa_begin}\n{rsa_body}\n{rsa_end}\n")
        with open(os.path.join(td, "requirements.txt"), "w", encoding="utf-8") as f:
            f.write("requests==2.28.0\nurllib3==1.26.15\npyyaml==5.3.1\nflask==2.1.0\ndjango==4.1.0\n")
        with open(os.path.join(td, "Dockerfile"), "w", encoding="utf-8") as f:
            f.write('FROM python\nEXPOSE 22\nEXPOSE 3389\nCOPY . /app\nCMD ["python", "config.py"]\n')
        with open(os.path.join(td, "main.tf"), "w", encoding="utf-8") as f:
            f.write('resource "aws_security_group" "web" {\n  ingress {\n    cidr_blocks = ["0.0.0.0/0"]\n  }\n}\n')
        with open(os.path.join(td, "app_vuln.py"), "w", encoding="utf-8") as f:
            f.write(
                "import hashlib\nimport pickle\nimport socket\nimport requests\n\n"
                "def calc_eval(expr):\n    return eval(expr)\n\n"
                "def load_data(blob):\n    return pickle.loads(blob)\n\n"
                "def hash_pw(pw):\n    return hashlib.md5(pw.encode()).hexdigest()\n\n"
                'async def fetch_api():\n    return requests.get("https://example.com", timeout=5)\n\n'
                "def probe(host, port):\n    with socket.create_connection((host, port), timeout=3):\n        pass\n\n"
                'def client_ip(request):\n    return request.headers.get("X-Forwarded-For").split(",")[0]\n'
            )
        with open(os.path.join(td, "ui.html"), "w", encoding="utf-8") as f:
            f.write(
                '<html><body><div id="out"></div><script>\n'
                "function show(err) {\n"
                "  document.getElementById('out').innerHTML = `<div>${err.msg}</div>`;\n"
                "  localStorage.setItem('auth_token', err.tok);\n"
                "}\n</script></body></html>\n"
            )

        orch = ExposureOrchestrator()
        before = orch.run_scan(ScanRequest(target=td))
        assert len(before.findings) >= 30, f"Expected >= 30 findings, got {len(before.findings)}"

        class MockResp:
            def __init__(self, status_code, payload=None):
                self.status_code = status_code
                self._payload = payload or {}

            def json(self):
                return self._payload

            def raise_for_status(self):
                if self.status_code >= 400:
                    raise requests.HTTPError(f"HTTP {self.status_code}")

        def fake_get(url, headers=None, timeout=10):
            if url.endswith("/repos/octocat/monster"):
                return MockResp(200, {"default_branch": "main"})
            if "/git/ref/heads/main" in url:
                return MockResp(200, {"object": {"sha": "deadbeef" * 5}})
            if "/contents/" in url:
                rel = url.split("/contents/", 1)[1].split("?", 1)[0]
                disk_p = os.path.join(td, rel)
                if os.path.isfile(disk_p):
                    raw = open(disk_p, "r", encoding="utf-8").read()
                    return MockResp(200, {
                        "sha": "sha-" + rel,
                        "encoding": "base64",
                        "content": base64.b64encode(raw.encode("utf-8")).decode("utf-8")
                    })
            return MockResp(404, {"message": "Not Found"})

        pr_commits = {}

        def fake_post(url, headers=None, json=None, timeout=10):
            if url.endswith("/git/refs"):
                return MockResp(201, {"ref": json["ref"]})
            if url.endswith("/pulls"):
                return MockResp(201, {"number": 300, "html_url": "https://github.com/octocat/monster/pull/300"})
            return MockResp(400)

        def fake_put(url, headers=None, json=None, timeout=10):
            rel = url.split("/contents/", 1)[1]
            pr_commits[rel] = base64.b64decode(json["content"]).decode("utf-8")
            return MockResp(200, {"commit": {"sha": "mergedsha"}})

        monkeypatch.setattr(requests, "get", fake_get)
        monkeypatch.setattr(requests, "post", fake_post)
        monkeypatch.setattr(requests, "put", fake_put)

        pr_res = GitHubService.open_batch_remediation_pr(
            repo_target="octocat/monster",
            findings=before.findings,
            github_token="ghp_test_token"
        )
        assert pr_res.success is True
        assert pr_res.pr_number == 300

        # Simulate merging PR into main
        for rel, new_text in pr_commits.items():
            full_p = os.path.join(td, rel)
            os.makedirs(os.path.dirname(full_p), exist_ok=True)
            with open(full_p, "w", encoding="utf-8") as fp:
                fp.write(new_text)

        # Re-audit merged main branch
        after = orch.run_scan(ScanRequest(target=td))
        assert len(after.findings) == 0, f"Surviving findings after merge: {after.findings}"
        assert after.summary.pipeline_exposure_score == 0.0
        assert "A+" in after.summary.risk_grade


def test_auto_discovery_skips_commented_and_placeholder_urls(monkeypatch, tmp_path):
    """Verifies commented and template placeholder URLs (like your-app.vercel.app) are never live-audited."""
    from app.core.auto_discovery import AutoDiscoveryEngine
    from app.core.orchestrator import ExposureOrchestrator
    from app.models.schemas import ScanRequest

    repo = tmp_path / "cv_repo"
    repo.mkdir()
    (repo / ".env.example").write_text(
        "# Optional comma-separated allowed CORS origins\n"
        "# ALLOWED_ORIGINS=https://your-app.vercel.app\n"
        "SUPABASE_URL=https://your-project-ref.supabase.co\n"
        "# DATABASE_URL=postgresql://user:pass@your-host:5432/db\n"
        "REAL_API=https://real-service-xyz.example-custom.invalid\n",
        encoding="utf-8",
    )
    (repo / "README.md").write_text(
        "Deploy your own instance at https://your-app.vercel.app or https://example-app.onrender.com.\n"
        "Production mirror: https://my-real-cv-app.vercel.app\n",
        encoding="utf-8",
    )

    disc = AutoDiscoveryEngine().discover(str(repo))
    assert "https://your-app.vercel.app" not in disc.discovered_web_targets
    assert "https://your-project-ref.supabase.co" not in disc.discovered_web_targets
    assert "https://example-app.onrender.com" not in disc.discovered_web_targets
    assert "https://my-real-cv-app.vercel.app" in disc.discovered_web_targets
    assert disc.discovered_db_targets == []

    # Ensure orchestrator only scans the real deployment URL and never touches placeholder URLs
    scanned_urls = []
    orch = ExposureOrchestrator()
    monkeypatch.setattr("app.core.security.validate_safe_url", lambda u, **kw: (True, "ok"))
    monkeypatch.setattr(orch.web_scanner, "scan", lambda u: (scanned_urls.append(u) or [], {"url": u}))

    res = orch.run_scan(ScanRequest(target=str(repo)))
    assert res.findings == []
    assert scanned_urls == ["https://my-real-cv-app.vercel.app"]


def test_single_ai_fix_and_pr_for_web_csp_and_existing_vercel_rules(monkeypatch, tmp_path):
    """Verifies AI Fix & PR patches vercel.json for missing CSP and refuses redundant PRs when already configured."""
    import base64
    import json
    import requests
    from app.core.remediator import AutoRemediator
    from app.main import generate_ai_remediation

    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)

    csp_finding = Finding(
        id="f-csp-1",
        category=FindingCategory.WEB_EXPOSURE,
        severity=SeverityLevel.HIGH,
        title="Missing Content-Security-Policy (CSP) Header",
        description="No Content-Security-Policy header is configured.",
        file_path="https://my-real-cv-app.vercel.app",
        snippet="Missing: Content-Security-Policy",
        remediation_advice="Implement a strict CSP restricting script-src, object-src, and frame-ancestors.",
    )

    # 1. Local vercel.json missing CSP -> AIRemediator generates real JSON diff targeting vercel.json
    repo_dir = tmp_path / "app"
    repo_dir.mkdir()
    vercel_missing_csp = json.dumps({
        "version": 2,
        "rewrites": [{"source": "/(.*)", "destination": "/api/index.py"}],
    }, indent=2)
    (repo_dir / "vercel.json").write_text(vercel_missing_csp, encoding="utf-8")

    scan = ScanResult(
        scan_id="scan-web-csp-1",
        target_path=str(repo_dir),
        repo_name="app",
        repo_url="https://github.com/octocat/cv-demo",
        source_type=SourceType.LOCAL,
        target_type=TargetCategory.REPOSITORY,
        summary=ScanSummary(
            total_findings=1, critical_count=0, high_count=1, medium_count=0,
            low_count=0, info_count=0, pipeline_exposure_score=12.0,
            risk_grade="B", policy_passed=False, scan_duration_seconds=0.2, scanned_files_count=1,
        ),
        findings=[csp_finding],
    )
    storage.save_scan(scan)
    try:
        # Allow tmp_path for local lookup in test
        monkeypatch.setenv("PYTEST_CURRENT_TEST", "test_single_ai_fix")
        ai_res = asyncio.run(generate_ai_remediation(AIRemediationRequest(scan_id=scan.scan_id, finding_id="f-csp-1")))
        assert ai_res.file_path == "vercel.json"
        assert "--- a/vercel.json" in ai_res.unified_patch
        assert "Content-Security-Policy" in ai_res.remediated_code
        parsed_rem = json.loads(ai_res.remediated_code)
        assert parsed_rem["headers"][0]["headers"][0]["key"] == "Content-Security-Policy"
    finally:
        storage.delete_scan(scan.scan_id)

    # 2. Without vercel.json, AIRemediator generates actionable header configs (never bare "Missing: Content-Security-Policy")
    ai_no_vercel = AIRemediator.generate_remediation(csp_finding, original_content=None)
    assert "Missing: Content-Security-Policy" not in ai_no_vercel.remediated_code
    assert "Content-Security-Policy" in ai_no_vercel.remediated_code
    assert "add_header Content-Security-Policy" in ai_no_vercel.remediated_code

    # 3. GitHubService.open_remediation_pr commits vercel.json when missing CSP
    committed = {}
    created_refs = []

    class MockResp:
        def __init__(self, status_code, payload=None):
            self.status_code = status_code
            self._payload = payload or {}

        def json(self):
            return self._payload

        def raise_for_status(self):
            if self.status_code >= 400:
                raise requests.HTTPError(f"HTTP {self.status_code}")

    vercel_state = {"text": vercel_missing_csp}

    def fake_get(url, headers=None, timeout=10):
        if url.endswith("/repos/octocat/cv-demo"):
            return MockResp(200, {"default_branch": "main"})
        if "/git/ref/heads/main" in url:
            return MockResp(200, {"object": {"sha": "abc123"}})
        if "/contents/vercel.json" in url:
            return MockResp(200, {
                "sha": "vsha",
                "encoding": "base64",
                "content": base64.b64encode(vercel_state["text"].encode("utf-8")).decode("utf-8"),
            })
        return MockResp(404, {"message": "Not Found"})

    def fake_post(url, headers=None, json=None, timeout=10):
        if url.endswith("/git/refs"):
            created_refs.append(json["ref"])
            return MockResp(201, {"ref": json["ref"]})
        if url.endswith("/pulls"):
            return MockResp(201, {"number": 55, "html_url": "https://github.com/octocat/cv-demo/pull/55"})
        return MockResp(400)

    def fake_put(url, headers=None, json=None, timeout=10):
        path = url.split("/contents/")[-1]
        committed[path] = base64.b64decode(json["content"]).decode("utf-8")
        return MockResp(200, {"commit": {"sha": "newsha"}})

    monkeypatch.setattr(requests, "get", fake_get)
    monkeypatch.setattr(requests, "post", fake_post)
    monkeypatch.setattr(requests, "put", fake_put)

    pr_res = GitHubService.open_remediation_pr(
        repo_target="octocat/cv-demo",
        file_path="https://my-real-cv-app.vercel.app",
        remediated_content=ai_no_vercel.remediated_code,
        finding_title=csp_finding.title,
        finding_id=csp_finding.id,
        github_token="ghp_test_token",
        finding=csp_finding,
    )
    assert pr_res.success is True
    assert "vercel.json" in committed
    assert ".shieldci/REMEDIATION_PLAN.md" not in committed
    assert "Content-Security-Policy" in committed["vercel.json"]

    # 4. If vercel.json ALREADY configures CSP via a global rule (e.g. /((?!api/docs|docs).*)), refuse redundant PR
    committed.clear()
    created_refs.clear()
    vercel_state["text"] = json.dumps({
        "headers": [
            {
                "source": "/((?!api/docs|docs).*)",
                "headers": [
                    {"key": "Content-Security-Policy", "value": "default-src 'self'; frame-ancestors 'none';"}
                ],
            }
        ]
    })
    assert AutoRemediator.merge_vercel_security_headers(vercel_state["text"], {"Content-Security-Policy": "x"}) is None

    pr_noop = GitHubService.open_remediation_pr(
        repo_target="octocat/cv-demo",
        file_path="https://your-app.vercel.app",
        remediated_content="Missing: Content-Security-Policy",
        finding_title=csp_finding.title,
        finding_id=csp_finding.id,
        github_token="ghp_test_token",
        finding=csp_finding,
    )
    assert pr_noop.success is False
    assert "already configures" in pr_noop.message
    assert created_refs == []
    assert committed == {}

    batch_noop = GitHubService.open_batch_remediation_pr(
        repo_target="octocat/cv-demo",
        findings=[csp_finding],
        github_token="ghp_test_token",
    )
    assert batch_noop.success is False
    assert "already configures" in batch_noop.message
    assert committed == {}

    # 5. Frontend rescan handler resets PR branch to default main branch
    app_js = open("app/static/app.js", encoding="utf-8").read()
    assert "function triggerRescanDefaultBranch()" in app_js
    assert "gitBranchEl.value = '';" in app_js
