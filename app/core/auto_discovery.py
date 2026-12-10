"""
app/core/auto_discovery.py
Automatic Infrastructure Footprint & Asset Discovery Engine.
Parses repositories for docker-compose, .env configs, CI/CD pipelines, and package manifests
to automatically discover live websites, database endpoints, and exposed network services.
"""

import os
import re
import socket
import urllib.parse
from concurrent.futures import ThreadPoolExecutor, as_completed
import yaml
import json
from typing import List, Dict, Set, Optional, Tuple
from app.models.schemas import AutoDiscoveryResult, DiscoveredService
from app.core.security import safe_http_get
from app.config import settings


class AutoDiscoveryEngine:
    """Discovers live websites, databases, and exposed services directly from repository code or web perimeters."""

    DB_IMAGE_PATTERNS = {
        "postgres": ("postgres", 5432, "postgresql://postgres:postgres@localhost:5432/app"),
        "postgresql": ("postgres", 5432, "postgresql://postgres:postgres@localhost:5432/app"),
        "mysql": ("mysql", 3306, "mysql://root:root@localhost:3306/app"),
        "mariadb": ("mariadb", 3306, "mysql://root:root@localhost:3306/app"),
        "mongo": ("mongodb", 27017, "mongodb://localhost:27017/app"),
        "mongodb": ("mongodb", 27017, "mongodb://localhost:27017/app"),
        "redis": ("redis", 6379, "redis://localhost:6379/0"),
        "elasticsearch": ("elasticsearch", 9200, "http://localhost:9200"),
        "mssql": ("mssql", 1433, "mssql://sa:Password123!@localhost:1433/app")
    }

    URL_REGEX = re.compile(r"https?://[a-zA-Z0-9.\-_]+(?::\d+)?(?:/[^\s'\"<>]*)?")
    DB_URI_REGEX = re.compile(r"(?:postgres|postgresql|mysql|mariadb|redis|mongodb|mongodb\+srv|elasticsearch|mssql)://[^\s'\"<>]+")

    COMMON_DB_PORTS: List[Tuple[str, int, str]] = [
        ("postgres", 5432, "postgresql"),
        ("mysql", 3306, "mysql"),
        ("redis", 6379, "redis"),
        ("mongodb", 27017, "mongodb"),
        ("elasticsearch", 9200, "http"),
        ("mssql", 1433, "mssql"),
    ]

    PLACEHOLDER_HOST_EXACT = {
        "example.com", "example.org", "example.net",
        "localhost.localdomain", "schema.org", "w3.org",
    }

    PLACEHOLDER_HOST_SUFFIXES = (
        ".example.com", ".example.org", ".example.net",
        ".example", ".test", ".invalid",
    )

    PLACEHOLDER_SUBDOMAIN_LABELS = {
        "your-app", "your_app", "yourapp",
        "your-site", "your_site", "yoursite",
        "your-domain", "your_domain", "yourdomain",
        "your-service", "your_service", "yourservice",
        "your-api", "your_api", "yourapi",
        "your-backend", "your_backend",
        "your-frontend", "your_frontend",
        "your-project", "your_project", "your-project-ref", "your_project_ref",
        "your-url", "your_url",
        "your-name", "your_name",
        "your-subdomain", "your_subdomain",
        "your-host", "your_host",
        "your-db", "your_db",
        "my-app", "my_app", "myapp",
        "app-name", "app_name",
        "project-name", "project_name",
        "site-name", "site_name",
        "service-name", "service_name",
        "demo-app", "sample-app", "example-app", "test-app",
        "placeholder", "changeme", "replace-me", "replace_me",
        "xyzproject", "ep-cool-project-123456",
    }

    PLACEHOLDER_LABEL_RE = re.compile(
        r"^(?:your[-_](?:app|site|domain|service|api|backend|frontend|project|url|name|repo|slug|host|subdomain)(?:[-_].*)?|"
        r"example[-_].*|placeholder.*|sample[-_]app.*)$"
    )

    @classmethod
    def is_placeholder_url(cls, url: str) -> bool:
        """Returns True if a URL is a documentation/template placeholder rather than a live target."""
        if not url or not isinstance(url, str):
            return True
        raw = url.strip()
        if any(tok in raw for tok in ("<", ">", "{", "}", "[", "]", "$", "*", "%7B", "%7b", "%3C", "%3c")):
            return True
        if any(ign in raw.lower() for ign in ("schema.org", "w3.org", "example.com/ns", "localhost/dummy")):
            return True

        try:
            host = (urllib.parse.urlparse(raw).hostname or "").strip().lower()
        except Exception:
            return True

        if not host:
            return True
        if host in cls.PLACEHOLDER_HOST_EXACT or host.endswith(cls.PLACEHOLDER_HOST_SUFFIXES):
            return True

        first_label = host.split(".", 1)[0]
        if first_label in cls.PLACEHOLDER_SUBDOMAIN_LABELS or cls.PLACEHOLDER_LABEL_RE.match(first_label):
            return True
        return False

    @classmethod
    def is_placeholder_db_uri(cls, uri: str) -> bool:
        """Returns True if a database URI is a documentation/template placeholder."""
        if not uri or not isinstance(uri, str):
            return True
        raw = uri.strip()
        if any(tok in raw for tok in ("<", ">", "{", "}", "[", "]", "$")):
            return True
        try:
            parsed = urllib.parse.urlparse(raw)
            host = (parsed.hostname or "").strip().lower()
        except Exception:
            return True
        if not host:
            return True
        if host in cls.PLACEHOLDER_HOST_EXACT or host.endswith(cls.PLACEHOLDER_HOST_SUFFIXES):
            return True
        first_label = host.split(".", 1)[0]
        if first_label in cls.PLACEHOLDER_SUBDOMAIN_LABELS or cls.PLACEHOLDER_LABEL_RE.match(first_label):
            return True
        if "dpg-xxx-" in host or "c123456789" in host:
            return True
        return False

    @staticmethod
    def _strip_inline_env_comment(line: str) -> str:
        """Strips unquoted trailing `# comment` fragments from an env line while preserving URL `#frag`."""
        in_quote: Optional[str] = None
        for idx, ch in enumerate(line):
            if ch in ("'", '"') and (idx == 0 or line[idx - 1] != "\\"):
                if in_quote is None:
                    in_quote = ch
                elif in_quote == ch:
                    in_quote = None
            elif ch == "#" and in_quote is None:
                if idx == 0 or line[idx - 1].isspace():
                    return line[:idx].strip()
        return line.strip()

    SUBDOMAIN_PREFIXES = [
        "db", "database", "redis", "postgres", "postgresql", "mysql", "mongo", "mongodb", "elastic", "sql", "data"
    ]

    def discover_from_url(self, target_url: str, timeout: float = 0.5) -> AutoDiscoveryResult:
        """
        Approach A: Live perimeter host & subdomain probing from a Website URL.
        1. Resolves website hostname to IP via DNS.
        2. Probes candidate database subdomains.
        3. Scans standard database ports concurrently.
        4. Returns discovered database and web targets for automated auditing.
        """
        web_targets: Set[str] = {target_url}
        db_targets: Set[str] = set()
        services: List[DiscoveredService] = []
        source_files: List[str] = [target_url]

        parsed = urllib.parse.urlparse(target_url if "://" in target_url else f"https://{target_url}")
        raw_host = parsed.hostname or target_url
        clean_host = raw_host.strip().lower()

        # Check if local/IP
        is_ip = bool(re.match(r"^\d{1,3}(\.\d{1,3}){3}$", clean_host)) or ":" in clean_host
        is_local = clean_host in ("localhost", "127.0.0.1", "::1")

        candidate_hosts: List[str] = [clean_host]

        # Only enumerate subdomains for public domain names, not IP addresses or localhost
        if not is_ip and not is_local and "." in clean_host:
            parts = clean_host.split(".")
            if len(parts) > 2 and parts[0] == "www":
                base_domain = ".".join(parts[1:])
            elif len(parts) >= 2:
                base_domain = ".".join(parts[-2:])
            else:
                base_domain = clean_host

            for prefix in self.SUBDOMAIN_PREFIXES:
                sub_host = f"{prefix}.{base_domain}"
                if sub_host != clean_host and sub_host not in candidate_hosts:
                    candidate_hosts.append(sub_host)

        def check_port(host: str, engine: str, port: int, scheme: str) -> Optional[Tuple[str, DiscoveredService]]:
            try:
                import ipaddress
                allow_private = os.getenv("SHIELDCI_ALLOW_PRIVATE_TARGETS", "").lower() in ("true", "1", "yes")
                allow_loopback_test = bool(os.getenv("PYTEST_CURRENT_TEST"))
                ip_addr = socket.gethostbyname(host)
                ip_obj = ipaddress.ip_address(ip_addr)
                if ip_obj.is_link_local or ip_obj.is_multicast or ip_obj.is_reserved or ip_obj.is_unspecified:
                    return None
                if ip_obj.is_loopback and not (allow_private or allow_loopback_test):
                    return None
                if ip_obj.is_private and not allow_private and not (ip_obj.is_loopback and allow_loopback_test):
                    return None
                with socket.create_connection((str(ip_obj), port), timeout=timeout):
                    uri = f"{scheme}://{host}:{port}"
                    svc = DiscoveredService(
                        name=f"{engine.upper()} Perimeter ({host}:{port})",
                        service_type="database",
                        image_or_source=f"tcp/{port}",
                        ports=[str(port)],
                        connection_hint=uri
                    )
                    return uri, svc
            except Exception:
                return None

        # Execute concurrent socket checks
        probe_tasks = []
        with ThreadPoolExecutor(max_workers=15) as executor:
            for host in candidate_hosts:
                is_sub = host != clean_host
                for engine, port, scheme in self.COMMON_DB_PORTS:
                    # If this is a specific subdomain (e.g. redis.example.com), prioritize that engine
                    if is_sub:
                        is_specialized = any(e in host for e in ("redis", "postgres", "mysql", "mongo", "elastic"))
                        if is_specialized and engine not in host:
                            continue
                    probe_tasks.append(executor.submit(check_port, host, engine, port, scheme))

            for future in as_completed(probe_tasks):
                res = future.result()
                if res:
                    uri, svc = res
                    db_targets.add(uri)
                    services.append(svc)

        # Probe website to discover source code repository (meta tags, link rel, or page anchors)
        discovered_repo: Optional[str] = None
        try:
            req_url = target_url if "://" in target_url else f"https://{target_url}"
            resp = safe_http_get(
                req_url,
                allow_private=True if os.getenv("PYTEST_CURRENT_TEST") else None,
                max_redirects=3,
                timeout=3,
                verify=True,
                headers={"User-Agent": "ShieldCI-AutoDiscovery/2.0"}
            )
            if resp.status_code < 500 and resp.text:
                text = resp.text
                meta_repo = re.search(r'(?i)<meta\s+name=["\']repository["\']\s+content=["\']([^"\']+)["\']', text)
                link_source = re.search(r'(?i)<link\s+rel=["\']source["\']\s+href=["\']([^"\']+)["\']', text)
                if meta_repo:
                    discovered_repo = meta_repo.group(1).strip()
                elif link_source:
                    discovered_repo = link_source.group(1).strip()
                else:
                    gh_matches = re.findall(r'https?://github\.com/([a-zA-Z0-9_\-]+/[a-zA-Z0-9_\-]+)', text)
                    ignored_repos = {
                        "owner/repo", "owner/repository", "octocat/hello-world", "example/repo",
                        "my-org/api", "features/actions", "features/security", "github/docs"
                    }
                    for match in gh_matches:
                        if match.lower() not in ignored_repos and not match.startswith(("sponsors/", "features/", "orgs/")):
                            discovered_repo = f"https://github.com/{match}"
                            break
        except Exception:
            pass

        return AutoDiscoveryResult(
            discovered_web_targets=sorted(web_targets),
            discovered_db_targets=sorted(db_targets),
            discovered_services=services,
            source_files=source_files,
            discovered_repo_url=discovered_repo
        )

    def discover(self, base_path: str) -> AutoDiscoveryResult:
        """
        Scans base_path for compose files, environment variables, workflows, and package manifests.
        Returns aggregated AutoDiscoveryResult.
        """
        web_targets: Set[str] = set()
        db_targets: Set[str] = set()
        services: List[DiscoveredService] = []
        source_files: Set[str] = set()

        # 1. Parse Docker Compose files
        compose_candidates = [
            "docker-compose.yml", "docker-compose.yaml",
            "compose.yml", "compose.yaml",
            "docker-compose.dev.yml", "docker-compose.local.yml"
        ]
        for cname in compose_candidates:
            cpath = os.path.join(base_path, cname)
            if os.path.isfile(cpath):
                source_files.add(cname)
                comp_services, comp_webs, comp_dbs = self._parse_compose(cpath)
                services.extend(comp_services)
                web_targets.update(comp_webs)
                db_targets.update(comp_dbs)

        # 2. Parse Environment files (.env, .env.example, .env.local, .env.staging)
        for root, dirs, files in os.walk(base_path):
            dirs[:] = [
                d for d in dirs
                if d not in settings.scanner.IGNORED_DIRECTORIES
                and not d.endswith(".dist-info")
                and not d.endswith(".egg-info")
            ]
            for f in files:
                if f.startswith(".env") or f in ("config.env", "app.env"):
                    full_p = os.path.join(root, f)
                    rel_p = os.path.relpath(full_p, base_path).replace("\\", "/").lower()
                    if any(part in settings.scanner.IGNORED_DIRECTORIES or part.endswith(".dist-info") or part.endswith(".egg-info") for part in rel_p.split("/")):
                        continue
                    source_files.add(rel_p)
                    env_webs, env_dbs = self._parse_env_file(full_p)
                    web_targets.update(env_webs)
                    db_targets.update(env_dbs)

        # 3. Parse GitHub Actions Workflows for service containers & deployments
        workflow_dir = os.path.join(base_path, ".github", "workflows")
        if os.path.isdir(workflow_dir):
            for f in os.listdir(workflow_dir):
                if f.endswith((".yml", ".yaml")):
                    wpath = os.path.join(workflow_dir, f)
                    rel_p = os.path.relpath(wpath, base_path)
                    w_services, w_webs, w_dbs = self._parse_workflow(wpath)
                    if w_services or w_webs or w_dbs:
                        source_files.add(rel_p)
                        services.extend(w_services)
                        web_targets.update(w_webs)
                        db_targets.update(w_dbs)

        # 4. Parse package.json or web frameworks
        pkg_path = os.path.join(base_path, "package.json")
        if os.path.isfile(pkg_path):
            source_files.add("package.json")
            pkg_webs = self._parse_package_json(pkg_path)
            web_targets.update(pkg_webs)

        # 5. Parse README.md, DEPLOYMENT.md, vercel.json, and docs for live deployed URLs
        doc_candidates = [
            "README.md", "readme.md",
            os.path.join("docs", "DEPLOYMENT.md"),
            os.path.join("docs", "deployment.md"),
            "vercel.json", "render.yaml", "fly.toml"
        ]
        for dname in doc_candidates:
            dpath = os.path.join(base_path, dname)
            if os.path.isfile(dpath):
                try:
                    with open(dpath, "r", encoding="utf-8", errors="ignore") as f:
                        text = f.read()
                    found_urls = [
                        u for u in re.findall(r'https?://[a-zA-Z0-9_\-]+\.(?:vercel\.app|onrender\.com|fly\.dev|herokuapp\.com)', text)
                        if not self.is_placeholder_url(u)
                    ]
                    if found_urls:
                        source_files.add(os.path.normpath(dname))
                        web_targets.update(found_urls)
                except Exception:
                    pass

        deployed_env = os.getenv("DEPLOYED_WEB_URL", "").strip()
        if deployed_env and deployed_env.startswith("http"):
            web_targets.add(deployed_env)

        # Detect Git repository URL
        discovered_repo: Optional[str] = None
        git_config_path = os.path.join(base_path, ".git", "config")
        if os.path.isfile(git_config_path):
            try:
                with open(git_config_path, "r", encoding="utf-8", errors="ignore") as f:
                    cfg_text = f.read()
                m = re.search(r'url\s*=\s*(https?://github\.com/[^\s]+|git@github\.com:[^\s]+)', cfg_text)
                if m:
                    u = m.group(1).strip()
                    if u.startswith("git@github.com:"):
                        u = "https://github.com/" + u[len("git@github.com:"):]
                    if u.endswith(".git"):
                        u = u[:-4]
                    discovered_repo = u
            except Exception:
                pass

        if not discovered_repo:
            readme_path = os.path.join(base_path, "README.md")
            if os.path.isfile(readme_path):
                try:
                    with open(readme_path, "r", encoding="utf-8", errors="ignore") as f:
                        rm_text = f.read()
                    m = re.search(r'https?://github\.com/([a-zA-Z0-9_\-]+/[a-zA-Z0-9_\-]+)', rm_text)
                    if m:
                        discovered_repo = f"https://github.com/{m.group(1)}"
                except Exception:
                    pass

        # Filter out obvious false positives and template/placeholder URLs
        clean_webs = [
            w for w in sorted(web_targets)
            if not self.is_placeholder_url(w)
        ]
        clean_dbs = [
            d for d in sorted(db_targets)
            if not self.is_placeholder_db_uri(d)
        ]

        return AutoDiscoveryResult(
            discovered_web_targets=clean_webs,
            discovered_db_targets=clean_dbs,
            discovered_services=services,
            source_files=sorted(source_files),
            discovered_repo_url=discovered_repo
        )

    def _parse_compose(self, file_path: str) -> Tuple[List[DiscoveredService], Set[str], Set[str]]:
        services: List[DiscoveredService] = []
        webs: Set[str] = set()
        dbs: Set[str] = set()

        try:
            with open(file_path, "r", encoding="utf-8") as f:
                data = yaml.safe_load(f)
            if not isinstance(data, dict) or "services" not in data:
                return services, webs, dbs

            for sname, sdef in data.get("services", {}).items():
                if not isinstance(sdef, dict):
                    continue

                image = sdef.get("image", "")
                raw_ports = sdef.get("ports", [])
                ports_list: List[str] = []
                for p in raw_ports:
                    if isinstance(p, (str, int)):
                        ports_list.append(str(p))

                # Identify service type
                stype = "service"
                connection_hint = None

                # Check if database
                for img_key, (db_type, default_port, default_conn) in self.DB_IMAGE_PATTERNS.items():
                    if img_key in str(image).lower() or img_key in sname.lower():
                        stype = "database"
                        connection_hint = default_conn
                        dbs.add(default_conn)
                        break

                # Check if web / frontend / api
                if any(k in sname.lower() or k in str(image).lower() for k in ("web", "front", "api", "nginx", "app", "ui")):
                    if stype != "database":
                        stype = "web"
                        for p in ports_list:
                            host_port = p.split(":")[0] if ":" in p else p
                            if host_port.isdigit():
                                webs.add(f"http://localhost:{host_port}")

                # Check environment inside service
                env_defs = sdef.get("environment", {})
                if isinstance(env_defs, dict):
                    for k, val in env_defs.items():
                        v_str = str(val or "")
                        dbs.update(self.DB_URI_REGEX.findall(v_str))
                        webs.update(self.URL_REGEX.findall(v_str))
                elif isinstance(env_defs, list):
                    for item in env_defs:
                        i_str = str(item or "")
                        dbs.update(self.DB_URI_REGEX.findall(i_str))
                        webs.update(self.URL_REGEX.findall(i_str))

                services.append(DiscoveredService(
                    name=sname,
                    service_type=stype,
                    image_or_source=str(image) if image else None,
                    ports=ports_list,
                    connection_hint=connection_hint
                ))

        except Exception:
            pass

        return services, webs, dbs

    def _parse_env_file(self, file_path: str) -> Tuple[Set[str], Set[str]]:
        webs: Set[str] = set()
        dbs: Set[str] = set()
        try:
            with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
                raw_content = f.read()

            active_lines: List[str] = []
            for raw_line in raw_content.splitlines():
                stripped = raw_line.strip()
                if not stripped or stripped.startswith("#"):
                    continue
                cleaned_line = self._strip_inline_env_comment(stripped)
                if cleaned_line:
                    active_lines.append(cleaned_line)
            content = "\n".join(active_lines)

            for db_uri in self.DB_URI_REGEX.findall(content):
                if not self.is_placeholder_db_uri(db_uri):
                    dbs.add(db_uri)
            for web_url in self.URL_REGEX.findall(content):
                if not self.is_placeholder_url(web_url):
                    webs.add(web_url)

            # Look for DB_HOST / DB_PORT combos
            host_m = re.search(r"(?i)(?:DB|DATABASE|POSTGRES|MYSQL)_HOST\s*=\s*['\"]?([a-zA-Z0-9.\-_]+)['\"]?", content)
            port_m = re.search(r"(?i)(?:DB|DATABASE|POSTGRES|MYSQL)_PORT\s*=\s*['\"]?(\d+)['\"]?", content)
            if host_m and port_m:
                h = host_m.group(1)
                p = port_m.group(1)
                if p == "5432":
                    dbs.add(f"postgresql://postgres:postgres@{h}:{p}/app")
                elif p == "3306":
                    dbs.add(f"mysql://root:root@{h}:{p}/app")
                elif p == "27017":
                    dbs.add(f"mongodb://{h}:{p}")
                elif p == "6379":
                    dbs.add(f"redis://{h}:{p}")
                else:
                    dbs.add(f"{h}:{p}")

        except Exception:
            pass
        return webs, dbs

    def _parse_workflow(self, file_path: str) -> Tuple[List[DiscoveredService], Set[str], Set[str]]:
        services: List[DiscoveredService] = []
        webs: Set[str] = set()
        dbs: Set[str] = set()
        try:
            with open(file_path, "r", encoding="utf-8") as f:
                data = yaml.safe_load(f)
            if not isinstance(data, dict):
                return services, webs, dbs

            jobs = data.get("jobs", {})
            if isinstance(jobs, dict):
                for jname, jdef in jobs.items():
                    if not isinstance(jdef, dict):
                        continue
                    job_services = jdef.get("services", {})
                    if isinstance(job_services, dict):
                        for sname, sdef in job_services.items():
                            if isinstance(sdef, dict):
                                img = sdef.get("image", "")
                                ports = [str(p) for p in sdef.get("ports", [])]
                                for db_key, (_, _, default_uri) in self.DB_IMAGE_PATTERNS.items():
                                    if db_key in img.lower() or db_key in sname.lower():
                                        dbs.add(default_uri)
                                        services.append(DiscoveredService(
                                            name=sname,
                                            service_type="database",
                                            image_or_source=img,
                                            ports=ports,
                                            connection_hint=default_uri
                                        ))
                                        break
        except Exception:
            pass
        return services, webs, dbs

    def _parse_package_json(self, file_path: str) -> Set[str]:
        webs: Set[str] = set()
        try:
            with open(file_path, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict):
                proxy = data.get("proxy")
                if proxy and isinstance(proxy, str):
                    webs.add(proxy)
                homepage = data.get("homepage")
                if homepage and isinstance(homepage, str) and homepage.startswith("http"):
                    webs.add(homepage)
        except Exception:
            pass
        return webs
