"""
Quick wins scanner — finds low-hanging fruit fast.
Targets findings that require one HTTP request to confirm.
All submissions include X-HackerOne-Research header automatically.
"""

import subprocess
import json
import os
import re
import time
from pathlib import Path


class QuickWinsScanner:
    def __init__(self, target: str, session_headers: dict = None):
        self.target = target.rstrip("/")
        if not self.target.startswith("http"):
            self.target = "https://" + self.target
        self.headers = session_headers or {}
        self.h1_user = os.getenv("H1_USERNAME", "")
        if self.h1_user:
            self.headers["X-HackerOne-Research"] = self.h1_user
        self.findings = []

    def _curl(self, url: str, extra_flags: str = "", timeout: int = 10) -> dict:
        """Make a single curl request and return status + body."""
        header_flags = " ".join(
            f'-H "{k}: {v}"' for k, v in self.headers.items()
        )
        cmd = (
            f'curl -sk --max-time {timeout} -D - '
            f'-o /tmp/qw_body.txt '
            f'{header_flags} {extra_flags} '
            f'"{url}"'
        )
        try:
            result = subprocess.run(
                cmd, shell=True, capture_output=True, text=True, timeout=timeout + 5
            )
            headers_raw = result.stdout
            body = ""
            try:
                body = Path("/tmp/qw_body.txt").read_text(errors="replace")[:5000]
            except Exception:
                pass
            # Parse status code from headers
            status = 0
            status_match = re.search(r"HTTP/[\d.]+ (\d+)", headers_raw)
            if status_match:
                status = int(status_match.group(1))
            print(f"[DEBUG] GET {url} - HTTP {status}")
            return {
                "url": url,
                "status": status,
                "headers": headers_raw[:2000],
                "body": body,
            }
        except Exception as e:
            print(f"[DEBUG] GET {url} - ERROR {e}")
            return {"url": url, "status": 0, "headers": "", "body": str(e)}

    def _add_finding(self, title: str, severity: str, url: str,
                      evidence: str, impact: str):
        self.findings.append({
            "title": title,
            "severity": severity,
            "url": url,
            "evidence": evidence[:500],
            "impact": impact,
        })

    def check_sensitive_files(self) -> list:
        """Check for commonly exposed sensitive files."""
        results = []
        paths = [
            ("/.env", "Environment file exposure", "high",
             ["DB_PASSWORD", "SECRET_KEY", "API_KEY", "AWS_"]),
            ("/.git/config", "Git repository exposure", "medium",
             ["[core]", "[remote", "repositoryformatversion"]),
            ("/robots.txt", "Robots.txt — check for hidden paths", "info",
             ["Disallow: /admin", "Disallow: /api", "Disallow: /internal"]),
            ("/sitemap.xml", "Sitemap enumeration", "info", ["<url>", "<loc>"]),
            ("/api-docs", "Swagger API docs exposed", "medium",
             ["swagger", "openapi", "paths", "definitions"]),
            ("/swagger-ui.html", "Swagger UI exposed", "medium",
             ["swagger", "Swagger"]),
            ("/api/v1/swagger.json", "API schema exposed", "medium",
             ["swagger", "paths"]),
            ("/openapi.json", "OpenAPI schema exposed", "medium",
             ["openapi", "paths"]),
            ("/.well-known/security.txt", "Security.txt check", "info",
             ["Contact:", "Policy:"]),
            ("/phpinfo.php", "PHP info page exposed", "high",
             ["PHP Version", "phpinfo()"]),
            ("/server-status", "Apache server status", "medium",
             ["Apache Server Status", "requests currently"]),
            ("/actuator", "Spring Boot Actuator exposed", "high",
             ["_links", "health", "env", "beans"]),
            ("/actuator/env", "Spring Boot env exposed", "critical",
             ["propertySources", "systemEnvironment"]),
            ("/actuator/health", "Spring Boot health check", "info",
             ["status", "UP", "DOWN"]),
            ("/.DS_Store", "DS_Store file exposed", "low",
             ["\x00\x00\x00\x01", "Bud1"]),
            ("/config.json", "Config file exposed", "high",
             ["password", "secret", "key", "token"]),
            ("/backup.sql", "SQL backup exposed", "critical",
             ["INSERT INTO", "CREATE TABLE", "DROP TABLE"]),
            ("/dump.sql", "SQL dump exposed", "critical",
             ["INSERT INTO", "CREATE TABLE"]),
            ("/wp-login.php", "WordPress login — check for misconfig", "info",
             ["WordPress", "wp-login"]),
            ("/graphql", "GraphQL endpoint", "medium",
             ["__schema", "__typename", "query"]),
        ]
        for path, title, severity, indicators in paths:
            url = self.target + path
            resp = self._curl(url)
            time.sleep(0.4)  # respect rate limits
            if resp["status"] in (200, 206):
                body_lower = resp["body"].lower()
                for indicator in indicators:
                    if indicator.lower() in body_lower:
                        self._add_finding(
                            title=title,
                            severity=severity,
                            url=url,
                            evidence=f"HTTP {resp['status']}: indicator '{indicator}' found in response",
                            impact=f"File {path} is publicly accessible and contains sensitive indicators",
                        )
                        results.append(url)
                        break
        return results

    def check_cors(self) -> list:
        """Check for CORS misconfiguration."""
        results = []
        test_urls = [
            self.target + "/api/v1/user",
            self.target + "/api/user",
            self.target + "/api/me",
            self.target + "/api/account",
            self.target,
        ]
        evil_origin = "https://evil-attacker.com"
        for url in test_urls:
            resp = self._curl(url, f'-H "Origin: {evil_origin}"')
            time.sleep(0.4)
            headers_lower = resp["headers"].lower()
            if "access-control-allow-origin" in headers_lower:
                if "evil-attacker.com" in headers_lower or "*" in headers_lower:
                    # Check if credentials are also allowed
                    creds_allowed = "access-control-allow-credentials: true" in headers_lower
                    severity = "high" if creds_allowed else "medium"
                    self._add_finding(
                        title="CORS Misconfiguration" + (" with Credentials" if creds_allowed else ""),
                        severity=severity,
                        url=url,
                        evidence=(
                            f"Origin: {evil_origin} reflected in "
                            "Access-Control-Allow-Origin" +
                            (" + Allow-Credentials: true" if creds_allowed else "")
                        ),
                        impact=(
                            "Cross-origin requests allowed from arbitrary origins. "
                            + ("With credentials — direct ATO risk." if creds_allowed else "")
                        ),
                    )
                    results.append(url)
        return results

    def check_admin_panels(self) -> list:
        """Check for exposed admin panels."""
        results = []
        paths = [
            "/admin", "/admin/login", "/administrator",
            "/admin.php", "/wp-admin", "/manager",
            "/dashboard", "/panel", "/control",
            "/console", "/backend", "/management",
        ]
        for path in paths:
            url = self.target + path
            resp = self._curl(url)
            time.sleep(0.4)
            if resp["status"] in (200, 302, 401, 403):
                # 401/403 means it exists but is protected — still worth noting
                title = "Admin Panel Exposed" if resp["status"] == 200 else "Admin Panel Detected (Protected)"
                severity = "medium" if resp["status"] == 200 else "info"
                if resp["status"] == 200:
                    self._add_finding(
                        title=title,
                        severity=severity,
                        url=url,
                        evidence=f"HTTP {resp['status']} — admin panel accessible without auth",
                        impact="Administrative interface accessible without authentication",
                    )
                    results.append(url)
        return results

    def check_api_auth(self) -> list:
        """Check for unauthenticated API endpoints."""
        results = []
        paths = [
            "/api/v1/users", "/api/v2/users", "/api/users",
            "/api/v1/admin", "/api/admin",
            "/api/v1/config", "/api/config",
            "/api/v1/health", "/api/health",
            "/api/v1/debug", "/api/debug",
            "/api/v1/internal", "/api/internal",
            "/api/v1/status", "/api/status",
        ]
        for path in paths:
            url = self.target + path
            resp = self._curl(url)
            time.sleep(0.4)
            if resp["status"] == 200:
                body = resp["body"]
                # Check if it returned actual data, not a landing page
                if (body.strip().startswith("{") or
                        body.strip().startswith("[") or
                        '"id"' in body or '"email"' in body or
                        '"user"' in body or '"admin"' in body):
                    self._add_finding(
                        title=f"Unauthenticated API Endpoint: {path}",
                        severity="medium",
                        url=url,
                        evidence=f"HTTP 200 — JSON response without authentication: {body[:200]}",
                        impact="API endpoint returns data without requiring authentication",
                    )
                    results.append(url)
        return results

    def check_version_disclosure(self) -> list:
        """Check Server header and X-Powered-By for version disclosure + CVE match."""
        results = []
        resp = self._curl(self.target)
        headers_lower = resp["headers"].lower()

        version_indicators = [
            ("server: apache/", "Apache"),
            ("server: nginx/", "Nginx"),
            ("server: iis/", "IIS"),
            ("x-powered-by: php/", "PHP"),
            ("x-powered-by: express", "Express.js"),
            ("x-generator: drupal", "Drupal"),
            ("x-drupal-cache", "Drupal"),
            ("x-wp-total", "WordPress"),
            ("x-powered-by: asp.net", "ASP.NET"),
        ]

        for indicator, software in version_indicators:
            if indicator in headers_lower:
                # Extract version number if present
                version_match = re.search(
                    rf"{re.escape(indicator)}([0-9.]+)",
                    headers_lower
                )
                version = version_match.group(1) if version_match else "unknown"
                self._add_finding(
                    title=f"{software} Version Disclosure",
                    severity="low",
                    url=self.target,
                    evidence=f"Header reveals {software} version: {version}",
                    impact=(
                        f"Attackers can fingerprint {software} version and "
                        "target known CVEs for this version"
                    ),
                )
                results.append(self.target)
        return results

    def check_ips4(self) -> list:
        """Invision Power Suite 4 specific checks."""
        results = []
        ips4_paths = [
            # Admin panel detection
            ("/admin/", "IPS4 Admin Panel", "medium",
             ["ACP", "AdminCP", "Invision", "ips_"]),
            # API
            ("/api/", "IPS4 API Endpoint", "info",
             ['"id"', '"name"', '"results"']),
            ("/api/core/me", "IPS4 Authenticated User Info", "medium",
             ['"id"', '"name"', '"email"']),
            ("/api/forums/topics", "IPS4 Forum Topics API", "info",
             ['"id"', '"title"', '"results"']),
            # Common IPS4 misconfigs
            ("/applications/core/interface/js/spacer.png", "IPS4 Fingerprint", "info",
             ["PNG", "\x89PNG"]),
            ("/uploads/", "IPS4 Uploads Directory", "high",
             ["Index of", "<a href"]),
            ("/?app=core&module=system&controller=ajax&do=totp",
             "IPS4 TOTP endpoint", "info", ["result"]),
        ]

        for path, title, severity, indicators in ips4_paths:
            url = self.target + path
            resp = self._curl(url)
            time.sleep(0.4)
            if resp["status"] in (200, 301, 302, 403):
                for indicator in indicators:
                    if indicator in resp["body"] or indicator in resp["headers"]:
                        self._add_finding(
                            title=title,
                            severity=severity,
                            url=url,
                            evidence=f"HTTP {resp['status']}: '{indicator}' found",
                            impact=f"IPS4 specific endpoint detected — check for auth bypass",
                        )
                        results.append(url)
                        break
        return results

    def run(self, checks: list = None) -> str:
        """Run all requested checks and return formatted findings."""
        if checks is None:
            checks = ["admin_panels", "sensitive_files", "api_auth",
                      "cors", "version_disclosure", "ips4"]

        check_map = {
            "sensitive_files": self.check_sensitive_files,
            "admin_panels": self.check_admin_panels,
            "api_auth": self.check_api_auth,
            "cors": self.check_cors,
            "version_disclosure": self.check_version_disclosure,
            "ips4": self.check_ips4,
        }

        results = []
        for check in checks:
            if check in check_map:
                hits = check_map[check]()
                results.extend(hits)

        if not self.findings:
            return (
                f"Quick wins scan complete on {self.target}: "
                "No immediate low-hanging fruit found. "
                "Proceed to full recon with run_recon."
            )

        output = [f"Quick wins scan on {self.target}: "
                  f"{len(self.findings)} potential finding(s)\n"]
        for i, f in enumerate(self.findings, 1):
            output.append(
                f"\n--- FINDING {i} [{f['severity'].upper()}] ---\n"
                f"Title: {f['title']}\n"
                f"URL: {f['url']}\n"
                f"Evidence: {f['evidence']}\n"
                f"Impact: {f['impact']}\n"
            )

        return "\n".join(output)
