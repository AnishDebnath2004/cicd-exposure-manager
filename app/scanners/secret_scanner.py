"""app/scanners/secret_scanner.py"""
import os
import re
import math
import uuid
from typing import List
from app.models.schemas import Finding, FindingCategory, SeverityLevel
from app.config import settings

class SecretScanner:
    """Scans for exposed credentials, tokens, and high-entropy secrets."""

    SECRET_REGEXES = {
        "AWS Access Key ID": (re.compile(r"\b(AKIA[0-9A-Z]{16})\b"), SeverityLevel.CRITICAL),
        "AWS Secret Access Key": (re.compile(r"(?i)aws_secret_access_key\s*=\s*['\"]?([A-Za-z0-9/+=]{40})['\"]?"), SeverityLevel.CRITICAL),
        "GitHub Personal Access Token": (re.compile(r"\b(ghp_[0-9a-zA-Z]{36}|github_pat_[0-9a-zA-Z_]{82})\b"), SeverityLevel.CRITICAL),
        "Generic High-Risk API Key": (re.compile(r"(?i)(api[_-]?key|secret[_-]?token|auth[_-]?token)\s*[:=]\s*['\"]([a-zA-Z0-9_\-]{24,})['\"]"), SeverityLevel.HIGH),
        "Private RSA/SSH Key": (re.compile(r"-----BEGIN (RSA |OPENSSH |EC )?PRIVATE KEY-----"), SeverityLevel.CRITICAL),
        "Slack Webhook URL": (re.compile(r"https://hooks\.slack\.com/services/T[a-zA-Z0-9_]+/B[a-zA-Z0-9_]+/[a-zA-Z0-9_]+"), SeverityLevel.HIGH),
        "Hardcoded JWT Secret / Signing Key": (re.compile(r"(?i)(?:jwt_secret|jwt_key|signing_key|secret_key|master_key)\s*[:=]\s*['\"]([A-Za-z0-9_\-\+/=@!#%]{16,})['\"]"), SeverityLevel.HIGH),
        "Hardcoded Database Password": (re.compile(r"(?i)(?:db_password|database_password|db_pass)\s*[:=]\s*['\"]([^'\"\s]{8,})['\"]"), SeverityLevel.HIGH),
        "Hardcoded Cloud / API Secret Token": (re.compile(r"\b(?:sk_live_[0-9a-zA-Z]{24}|sq0atp-[0-9A-Za-z\-_]{22}|key-[0-9a-zA-Z]{32})\b"), SeverityLevel.CRITICAL),
        "OpenAI / GenAI Secret Key": (re.compile(r"\b(?:sk-[a-zA-Z0-9]{48}|sk-proj-[a-zA-Z0-9_\-]{80,}|sk-ant-api03-[a-zA-Z0-9_\-]{93})\b"), SeverityLevel.CRITICAL),
        "Google Cloud API Key": (re.compile(r"\b(AIza[0-9A-Za-z\-_]{35})\b"), SeverityLevel.CRITICAL),
        "Slack Bot User Token": (re.compile(r"\b(xoxb-[0-9]{11,13}-[0-9]{11,13}-[a-zA-Z0-9]{24})\b"), SeverityLevel.HIGH),
        "GitLab Personal Access Token": (re.compile(r"\b(glpat-[0-9a-zA-Z\-_]{20,})\b"), SeverityLevel.CRITICAL),
    }

    LOCK_FILES = {
        "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock",
        "pipfile.lock", "composer.lock", "cargo.lock", "packages.lock.json",
        "bun.lockb"
    }

    def __init__(self):
        self.ignore_extensions = settings.scanner.IGNORED_EXTENSIONS
        self.ignore_dirs = settings.scanner.IGNORED_DIRECTORIES
        self.entropy_threshold = settings.scanner.SHANNON_ENTROPY_THRESHOLD
        self.min_token_length = settings.scanner.MIN_TOKEN_LENGTH_FOR_ENTROPY
        self.entropy_token_pattern = re.compile(rf"['\"]([A-Za-z0-9_\-\+/=]{{{self.min_token_length},}})['\"]")

    @staticmethod
    def shannon_entropy(data: str) -> float:
        """Calculates the Shannon entropy of a string (randomness metric)."""
        if not data:
            return 0.0
        entropy = 0.0
        length = len(data)
        for x in set(data):
            p_x = float(data.count(x)) / length
            if p_x > 0:
                entropy += - p_x * math.log2(p_x)
        return entropy

    def scan(self, base_path: str) -> List[Finding]:
        findings = []

        for root, dirs, files in os.walk(base_path):
            dirs[:] = [
                d for d in dirs
                if d not in self.ignore_dirs
                and not d.endswith(".dist-info")
                and not d.endswith(".egg-info")
            ]
            for file in files:
                ext = os.path.splitext(file)[1].lower()
                base_name = file.lower()

                # Bypass non-code binary or asset extensions
                if ext in self.ignore_extensions:
                    continue

                full_path = os.path.join(root, file)
                rel_path = os.path.relpath(full_path, base_path)
                norm_rel = rel_path.replace("\\", "/").lower()

                # Bypass files residing inside ignored directories
                if any(part in self.ignore_dirs or part.endswith(".dist-info") or part.endswith(".egg-info") for part in norm_rel.split("/")):
                    continue

                # Bypass package lockfiles (contain sha512 integrity hashes, audited by SCA scanner)
                if base_name in self.LOCK_FILES or base_name.endswith(".lock") or base_name.endswith(".lockb"):
                    continue

                # Bypass compiled frontend assets with content hashes (e.g. assets/*.js, dist/*.js)
                if "/assets/" in norm_rel or norm_rel.startswith("assets/") or "/static/assets/" in norm_rel:
                    if re.search(r"[-.][a-z0-9]{6,}\.(js|css)$", base_name):
                        continue

                findings.extend(self._scan_file(full_path, rel_path))

        return findings

    def _scan_file(self, file_path: str, rel_path: str) -> List[Finding]:
        findings = []
        try:
            with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
                lines = f.readlines()

            for line_idx, line in enumerate(lines, 1):
                clean_line = line.strip()
                if not clean_line or clean_line.startswith("#") or clean_line.startswith("//"):
                    continue

                # Pattern-based secret match
                for secret_type, (regex, severity) in self.SECRET_REGEXES.items():
                    match = regex.search(line)
                    if match:
                        matched_token = match.group(1) if match.groups() else match.group(0)
                        token_lower = matched_token.lower()

                        # Skip tutorial placeholders, documentation examples, and sequential hex templates
                        if any(p in token_lower for p in (
                            "replace_with", "your_", "<your", "example", "placeholder", "dummy",
                            "change_me", "changeme", "to_be_replaced", "0123456789abcdef",
                            "my_secret", "sample", "fake_"
                        )):
                            continue

                        matched_str = match.group(0)
                        masked_secret = matched_str[:4] + "*" * (len(matched_str) - 8) + matched_str[-4:] if len(matched_str) > 8 else "***"
                        findings.append(Finding(
                            id=str(uuid.uuid4()),
                            category=FindingCategory.SECRET_EXPOSURE,
                            severity=severity,
                            title=f"Exposed {secret_type}",
                            description=f"Potential credential exposure detected: {secret_type}.",
                            file_path=rel_path,
                            line_number=line_idx,
                            snippet=f"... {masked_secret} ...",
                            remediation_advice="Revoke the exposed key immediately and migrate credential storage to GitHub Secrets / HashiCorp Vault.",
                            auto_fixable=False
                        ))

                # Shannon Entropy secret match for generic high-randomness tokens
                tokens = self.entropy_token_pattern.findall(line)
                for token in tokens:
                    # Ignore known public integrity hashes (CSP / SRI hashes like sha256-...)
                    if token.startswith(("sha256-", "sha384-", "sha512-", "md5-")):
                        continue
                    # Ignore base64 data URIs and common MIME types
                    if token.startswith(("data:", "image/", "font/", "application/")):
                        continue
                    # Ignore standard UUID formats (low security risk, high entropy)
                    if len(token) == 36 and re.match(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$", token):
                        continue
                    # Ignore standard test/mock placeholder strings
                    if any(p in token.lower() for p in ("placeholder", "example", "dummy", "test_token", "sample_")):
                        continue
                    entropy = self.shannon_entropy(token)
                    if entropy > self.entropy_threshold and not any(f.file_path == rel_path and f.line_number == line_idx for f in findings):
                        findings.append(Finding(
                            id=str(uuid.uuid4()),
                            category=FindingCategory.SECRET_EXPOSURE,
                            severity=SeverityLevel.MEDIUM,
                            title="High-Entropy String / Suspected Token",
                            description=f"High Shannon entropy string detected (Entropy: {entropy:.2f}), indicating an unclassified private token or hash.",
                            file_path=rel_path,
                            line_number=line_idx,
                            snippet=f"Token: {token[:4]}...{token[-4:]}",
                            remediation_advice="Verify if this token is a secret. If so, store it in an environment secret variable.",
                            auto_fixable=False
                        ))

        except Exception:
            pass
        return findings
