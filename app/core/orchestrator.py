"""
app/core/orchestrator.py
Unified Tri-Vector Exposure Orchestrator combining:
1. Repository & CI/CD Posture Scanners (Workflow, Secret, SCA, IaC)
2. Live Website, SSL/TLS, and API Exposure Scanner
3. Database Posture, Credential Exposure, and Network Access Scanner
"""

import os
import re
import time
import uuid
import urllib.parse
from typing import List, Optional, Dict, Any
from datetime import datetime

from app.models.schemas import ScanResult, ScanRequest, SourceType, TargetCategory, SeverityLevel, DiscoveredService
from app.scanners.workflow_scanner import WorkflowScanner
from app.scanners.secret_scanner import SecretScanner
from app.scanners.sca_scanner import SCAScanner
from app.scanners.iac_scanner import IaCScanner
from app.scanners.sast_scanner import SASTScanner
from app.scanners.web_scanner import WebsiteScanner
from app.scanners.database_scanner import DatabaseScanner
from app.core.scoring import ExposureScorer
from app.core.repo_fetcher import RepoFetcher
from app.core.storage import storage
from app.core.auto_discovery import AutoDiscoveryEngine
from app.core.correlator import AttackCorrelator
from app.core.remediator import AutoRemediator
from app.config import settings


class ExposureOrchestrator:
    """Unified Orchestrator combining all security engines for Repositories, Websites, and Databases."""

    def __init__(self):
        # Codebase & CI/CD scanners
        self.workflow_scanner = WorkflowScanner()
        self.secret_scanner = SecretScanner()
        self.sca_scanner = SCAScanner()
        self.iac_scanner = IaCScanner()
        self.sast_scanner = SASTScanner()

        # Web & Database scanners
        self.web_scanner = WebsiteScanner()
        self.database_scanner = DatabaseScanner()

        # Advanced Posture & Attack Path Engines
        self.auto_discovery_engine = AutoDiscoveryEngine()
        self.correlator = AttackCorrelator()
        self.remediator = AutoRemediator()

    def reload_scanner_settings(self):
        """Synchronizes current settings with scanner instances."""
        self.secret_scanner.entropy_threshold = settings.scanner.SHANNON_ENTROPY_THRESHOLD
        self.secret_scanner.min_token_length = settings.scanner.MIN_TOKEN_LENGTH_FOR_ENTROPY
        self.secret_scanner.ignore_dirs = settings.scanner.IGNORED_DIRECTORIES
        self.secret_scanner.ignore_extensions = settings.scanner.IGNORED_EXTENSIONS
        self.iac_scanner.ignore_dirs = settings.scanner.IGNORED_DIRECTORIES
        self.iac_scanner.ignore_extensions = settings.scanner.IGNORED_EXTENSIONS
        self.sast_scanner.ignore_dirs = settings.scanner.IGNORED_DIRECTORIES
        self.sast_scanner.ignore_extensions = settings.scanner.IGNORED_EXTENSIONS

    def _dispatch_webhook_alert(self, scan: ScanResult):
        """Dispatches an outbound HTTP POST webhook alert if configured."""
        if not getattr(settings, "WEBHOOK_ENABLED", False):
            return
        webhook_url = getattr(settings, "WEBHOOK_URL", None)
        if not webhook_url or not str(webhook_url).strip().startswith("http"):
            return

        from app.core.security import validate_safe_url
        is_safe, _ = validate_safe_url(str(webhook_url))
        if not is_safe:
            return

        notify_only_failure = getattr(settings, "NOTIFY_ON_GATE_FAILURE_ONLY", True)
        if notify_only_failure and scan.summary.policy_passed:
            return

        payload = {
            "event": "shieldci_scan_completed",
            "timestamp": scan.timestamp.isoformat() if hasattr(scan.timestamp, "isoformat") else str(scan.timestamp),
            "scan_id": scan.scan_id,
            "target": scan.target_path,
            "target_type": scan.target_type.value if hasattr(scan.target_type, "value") else str(scan.target_type),
            "policy_passed": scan.summary.policy_passed,
            "pipeline_exposure_score": scan.summary.pipeline_exposure_score,
            "risk_grade": scan.summary.risk_grade,
            "findings_summary": {
                "total": scan.summary.total_findings,
                "critical": scan.summary.critical_count,
                "high": scan.summary.high_count,
                "medium": scan.summary.medium_count,
                "low": scan.summary.low_count
            },
            "toxic_combinations_count": len(scan.toxic_combinations),
            "user_email": scan.user_email
        }

        def _send():
            try:
                import requests
                requests.post(webhook_url, json=payload, timeout=5)
            except Exception:
                pass

        import threading
        threading.Thread(target=_send, daemon=True).start()

    def detect_target_type(self, target: str, explicit_type: Optional[TargetCategory] = None) -> TargetCategory:
        """Determines if a target is a Repository, Website, or Database."""
        if explicit_type:
            return explicit_type

        cleaned = (target or "").strip().lower()
        if not cleaned:
            return TargetCategory.REPOSITORY

        # Database signatures
        db_schemes = ("postgres://", "postgresql://", "mysql://", "mariadb://", "redis://", "mongodb://", "mongodb+srv://", "elasticsearch://", "mssql://")
        if any(cleaned.startswith(s) for s in db_schemes):
            return TargetCategory.DATABASE
        if any(port in cleaned for port in (":5432", ":3306", ":6379", ":27017", ":9200", ":1433")):
            return TargetCategory.DATABASE

        # Git repository signatures take precedence over generic web
        if RepoFetcher.is_git_url(target) or cleaned.endswith(".git"):
            return TargetCategory.REPOSITORY

        # Live Web Application signatures
        if cleaned.startswith(("http://", "https://")) or cleaned.startswith("www."):
            return TargetCategory.WEBSITE

        return TargetCategory.REPOSITORY

    def run_scan(
        self,
        request: ScanRequest,
        is_zip_upload: bool = False,
        temp_zip_path: Optional[str] = None
    ) -> ScanResult:
        """
        Routes and executes deep exposure scans across any Repository, Website, or Database.
        """
        raw_target = temp_zip_path if is_zip_upload else (request.target or request.repo_url or request.target_path or ".")
        self.reload_scanner_settings()
        target_type = self.detect_target_type(raw_target, request.target_type)

        if target_type == TargetCategory.WEBSITE:
            return self.run_website_scan(
                target_url=raw_target,
                fail_severity=request.fail_on_severity,
                max_pes=request.max_allowed_pes,
                user_email=request.user_email
            )
        elif target_type == TargetCategory.DATABASE:
            return self.run_database_scan(
                target_db=raw_target,
                explicit_engine=request.db_type,
                fail_severity=request.fail_on_severity,
                max_pes=request.max_allowed_pes,
                user_email=request.user_email
            )
        else:
            return self.run_repository_scan(
                request=request,
                is_zip_upload=is_zip_upload,
                temp_zip_path=temp_zip_path
            )

    def run_repository_scan(
        self,
        request: ScanRequest,
        is_zip_upload: bool = False,
        temp_zip_path: Optional[str] = None
    ) -> ScanResult:
        """Audits repository codebases, CI/CD pipelines, secrets, dependencies, and container IaC."""
        start_time = time.time()
        scan_id = str(uuid.uuid4())
        target_input = temp_zip_path if is_zip_upload else (request.target or request.repo_url or request.target_path or ".")

        with RepoFetcher.prepare_scan_target(target_input, branch=request.branch, is_zip_upload=is_zip_upload) as (target_dir, detected_repo_name, source_type):
            repo_name = request.repo_name or detected_repo_name

            file_count = 0
            raw_file_count = 0
            has_ignored_entries = False
            for root, dirs, files in os.walk(target_dir):
                non_git_dirs = [d for d in dirs if d != ".git"]
                raw_file_count += len(files)

                filtered_dirs = [
                    d for d in non_git_dirs
                    if d not in settings.scanner.IGNORED_DIRECTORIES
                    and not d.endswith(".dist-info")
                    and not d.endswith(".egg-info")
                ]
                if len(filtered_dirs) < len(non_git_dirs) or (not files and non_git_dirs):
                    has_ignored_entries = True
                dirs[:] = filtered_dirs

                for f in files:
                    ext = os.path.splitext(f)[1].lower()
                    if ext not in settings.scanner.IGNORED_EXTENSIONS:
                        full_f = os.path.join(root, f)
                        rel_f = os.path.relpath(full_f, target_dir).replace("\\", "/").lower()
                        if not any(part in settings.scanner.IGNORED_DIRECTORIES or part.endswith(".dist-info") or part.endswith(".egg-info") for part in rel_f.split("/")):
                            file_count += 1

            is_blank_repo = (file_count == 0)
            repo_warnings = []
            if is_blank_repo:
                if raw_file_count == 0 and not has_ignored_entries:
                    repo_warnings.append(
                        f"Warning: The repository '{repo_name}' is blank (0 files found). Push code or CI/CD workflows before relying on this audit."
                    )
                else:
                    repo_warnings.append(
                        f"Warning: The repository '{repo_name}' has no scannable source, workflow, or configuration files (0 scannable files found)."
                    )

            all_findings = []
            all_findings.extend(self.workflow_scanner.scan(target_dir))
            all_findings.extend(self.secret_scanner.scan(target_dir))

            sca_findings, sbom_components = self.sca_scanner.scan(target_dir)
            all_findings.extend(sca_findings)

            all_findings.extend(self.iac_scanner.scan(target_dir))
            all_findings.extend(self.sast_scanner.scan(target_dir))

            # Auto-Discovery Triangulation: extract web & DB footprints from repo code
            auto_disc = self.auto_discovery_engine.discover(target_dir)

            # Auto-audit discovered live production web perimeters (strict hostname suffix + SSRF check)
            from app.core.security import validate_safe_url
            allowed_host_suffixes = (".vercel.app", ".onrender.com", ".railway.app", ".fly.dev", ".herokuapp.com", ".pages.dev")
            for web_target in auto_disc.discovered_web_targets:
                if self.auto_discovery_engine.is_placeholder_url(web_target):
                    continue
                parsed_web = urllib.parse.urlparse(web_target)
                host_lower = (parsed_web.hostname or "").lower()
                if web_target.startswith("https://") and host_lower.endswith(allowed_host_suffixes):
                    ok_web, _ = validate_safe_url(web_target)
                    if not ok_web:
                        continue
                    try:
                        web_findings, _ = self.web_scanner.scan(web_target)
                        all_findings.extend(web_findings)
                    except Exception:
                        pass

            # Deduplicate findings across code and live web perimeter scans
            seen_keys = set()
            deduped_findings = []
            for f in all_findings:
                k = (f.category, f.title, f.file_path, f.line_number)
                if k not in seen_keys:
                    seen_keys.add(k)
                    deduped_findings.append(f)
            all_findings = deduped_findings

            duration = time.time() - start_time
            summary = ExposureScorer.calculate_summary(
                findings=all_findings,
                duration=duration,
                file_count=file_count,
                fail_severity=request.fail_on_severity,
                max_pes=request.max_allowed_pes
            )

            # Correlate findings into Toxic Combinations & construct visual Attack Graph
            toxic_combos, attack_graph = self.correlator.correlate(
                findings=all_findings,
                target_name=repo_name,
                auto_discovery=auto_disc
            )

            # Generate consolidated 1-click git patch
            unified_patch = self.remediator.bundle_repository_patch(
                findings=all_findings,
                base_dir=target_dir
            )

            # Quality gate enforcement: auto-fail if toxic attack combinations detected
            if getattr(settings, "AUTO_FAIL_ON_TOXIC_COMBOS", True) and len(toxic_combos) > 0:
                summary.policy_passed = False
                summary.policy_reasons = [r for r in (summary.policy_reasons or []) if not r.startswith("Passed:")]
                summary.policy_reasons.append(f"{len(toxic_combos)} compound toxic attack combination(s) detected in kill chain")

            result = ScanResult(
                scan_id=scan_id,
                target_path=target_input if not is_zip_upload else detected_repo_name,
                repo_name=repo_name,
                repo_url=request.repo_url or (target_input if source_type == SourceType.GIT else None),
                branch=request.branch,
                source_type=source_type,
                target_type=TargetCategory.REPOSITORY,
                timestamp=datetime.utcnow(),
                summary=summary,
                findings=all_findings,
                sbom_components=sbom_components,
                metadata={
                    "file_count": file_count,
                    "raw_file_count": raw_file_count,
                    "is_blank_repo": is_blank_repo,
                    "warnings": repo_warnings,
                },
                toxic_combinations=toxic_combos,
                attack_graph=attack_graph,
                auto_discovery=auto_disc,
                unified_patch=unified_patch,
                user_email=request.user_email
            )

            try:
                storage.save_scan(result)
            except Exception:
                pass

            self._dispatch_webhook_alert(result)

            return result

    def run_website_scan(
        self,
        target_url: str,
        fail_severity: SeverityLevel = SeverityLevel.HIGH,
        max_pes: float = 60.0,
        user_email: Optional[str] = None
    ) -> ScanResult:
        """Audits live website / API endpoints for TLS, security headers, CORS, and exposed paths."""
        start_time = time.time()
        scan_id = str(uuid.uuid4())

        findings, web_meta = self.web_scanner.scan(target_url)

        # -------------------------------------------------------------
        # Approach A: Auto-discover database perimeter & endpoints from target URL
        # -------------------------------------------------------------
        auto_disc = self.auto_discovery_engine.discover_from_url(target_url)

        # Merge any leaked database connection URIs found by web scanner (.env, etc.)
        for leaked_uri in web_meta.get("discovered_db_uris", []):
            if leaked_uri not in auto_disc.discovered_db_targets:
                auto_disc.discovered_db_targets.append(leaked_uri)
                auto_disc.discovered_services.append(DiscoveredService(
                    name="Leaked Database URI (.env)",
                    service_type="database",
                    ports=[],
                    connection_hint=leaked_uri
                ))

        # Automatically execute DatabaseScanner on all discovered database targets
        db_audit_metadata = []
        for db_target in auto_disc.discovered_db_targets:
            try:
                db_findings, db_info = self.database_scanner.scan(db_target)
                findings.extend(db_findings)
                db_audit_metadata.append(db_info)
            except Exception:
                pass

        if db_audit_metadata:
            web_meta["discovered_databases"] = db_audit_metadata

        # -------------------------------------------------------------
        # Bidirectional Asset Correlation: Auto-audit underlying Git repository
        # -------------------------------------------------------------
        sbom_components = []
        repo_file_count = 1 + len(auto_disc.discovered_db_targets)
        unified_patch = None
        if auto_disc.discovered_repo_url and RepoFetcher.is_git_url(auto_disc.discovered_repo_url):
            try:
                from app.core.security import validate_safe_url
                repo_candidate = auto_disc.discovered_repo_url.strip()
                if repo_candidate.startswith(("http://", "https://")):
                    ok_repo, _ = validate_safe_url(repo_candidate)
                    if not ok_repo:
                        raise ValueError("Discovered repository URL blocked by SSRF policy.")
                with RepoFetcher.prepare_scan_target(repo_candidate) as (repo_dir, detected_repo_name, src_type):
                    counted_files = 0
                    for root, dirs, files in os.walk(repo_dir):
                        dirs[:] = [
                            d for d in dirs
                            if d not in settings.scanner.IGNORED_DIRECTORIES
                            and not d.endswith(".dist-info")
                            and not d.endswith(".egg-info")
                        ]
                        for f in files:
                            ext = os.path.splitext(f)[1].lower()
                            if ext not in settings.scanner.IGNORED_EXTENSIONS:
                                counted_files += 1

                    if counted_files > 0:
                        repo_file_count = counted_files

                    findings.extend(self.workflow_scanner.scan(repo_dir))
                    findings.extend(self.secret_scanner.scan(repo_dir))
                    r_sca_findings, r_sbom = self.sca_scanner.scan(repo_dir)
                    findings.extend(r_sca_findings)
                    sbom_components.extend(r_sbom)
                    findings.extend(self.iac_scanner.scan(repo_dir))
                    findings.extend(self.sast_scanner.scan(repo_dir))

                    repo_patch = self.remediator.bundle_repository_patch(findings, base_dir=repo_dir)
                    if repo_patch and not repo_patch.startswith("# No code-level"):
                        unified_patch = repo_patch
            except Exception:
                pass

        # Deduplicate findings across web and repository scans
        seen_keys = set()
        deduped_findings = []
        for f in findings:
            k = (f.category, f.title, f.file_path, f.line_number)
            if k not in seen_keys:
                seen_keys.add(k)
                deduped_findings.append(f)
        findings = deduped_findings

        duration = time.time() - start_time

        parsed = urllib.parse.urlparse(web_meta.get("url", target_url))
        asset_name = parsed.netloc or target_url

        summary = ExposureScorer.calculate_summary(
            findings=findings,
            duration=duration,
            file_count=repo_file_count,
            fail_severity=fail_severity,
            max_pes=max_pes
        )

        toxic_combos, attack_graph = self.correlator.correlate(
            findings=findings,
            target_name=asset_name,
            auto_discovery=auto_disc
        )

        missing_headers = [f.title.replace("Missing Security Header: ", "").strip() for f in findings if "Missing Security Header" in f.title]
        web_configs = self.remediator.generate_web_security_configs(missing_headers)
        patch_str = f"# ====================================================================\n# ShieldCI Web Security Hardening Configurations\n# Target: {asset_name}\n# ====================================================================\n\n{web_configs.get('nginx', '')}\n\n{web_configs.get('caddy', '')}\n"

        final_patch = unified_patch if unified_patch else patch_str

        result = ScanResult(
            scan_id=scan_id,
            target_path=web_meta.get("url", target_url),
            repo_name=asset_name,
            repo_url=auto_disc.discovered_repo_url or web_meta.get("url", target_url),
            source_type=SourceType.WEB,
            target_type=TargetCategory.WEBSITE,
            timestamp=datetime.utcnow(),
            summary=summary,
            findings=findings,
            sbom_components=sbom_components,
            metadata=web_meta,
            toxic_combinations=toxic_combos,
            attack_graph=attack_graph,
            auto_discovery=auto_disc,
            unified_patch=final_patch,
            user_email=user_email
        )

        try:
            storage.save_scan(result)
        except Exception:
            pass

        self._dispatch_webhook_alert(result)

        return result

    def run_database_scan(
        self,
        target_db: str,
        explicit_engine: Optional[str] = None,
        fail_severity: SeverityLevel = SeverityLevel.HIGH,
        max_pes: float = 60.0,
        user_email: Optional[str] = None
    ) -> ScanResult:
        """Audits database connection strings or endpoints for network access, credentials, and TLS."""
        start_time = time.time()
        scan_id = str(uuid.uuid4())

        findings, db_meta = self.database_scanner.scan(target_db, explicit_engine)
        duration = time.time() - start_time

        engine_name = db_meta.get("engine", "database").upper()
        host = db_meta.get("host", "unknown")
        port = db_meta.get("port", "")
        asset_name = f"{engine_name} ({host}:{port})" if port else f"{engine_name} ({host})"

        summary = ExposureScorer.calculate_summary(
            findings=findings,
            duration=duration,
            file_count=1,
            fail_severity=fail_severity,
            max_pes=max_pes
        )

        toxic_combos, attack_graph = self.correlator.correlate(
            findings=findings,
            target_name=asset_name
        )

        # Mask target path password if present
        masked_target = re.sub(r"(://[^:]+):([^@]+)@", r"\1:****@", target_db)

        result = ScanResult(
            scan_id=scan_id,
            target_path=masked_target,
            repo_name=asset_name,
            repo_url=None,
            source_type=SourceType.DATABASE,
            target_type=TargetCategory.DATABASE,
            timestamp=datetime.utcnow(),
            summary=summary,
            findings=findings,
            sbom_components=[],
            metadata=db_meta,
            toxic_combinations=toxic_combos,
            attack_graph=attack_graph,
            user_email=user_email
        )

        try:
            storage.save_scan(result)
        except Exception:
            pass

        self._dispatch_webhook_alert(result)

        return result