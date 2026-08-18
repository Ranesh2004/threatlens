import urllib.parse
import re
import socket
import ssl
import httpx
from typing import Dict, Any, List
from backend.app.models.schemas import Finding, ScoreContributor

class URLAnalyzer:
    SUSPICIOUS_KEYWORDS = [
        "login", "signin", "account", "verify", "update", "secure", "banking",
        "paypal", "wallet", "admin", "credential", "auth", "confirm", "billing",
        "support", "tok", "checkpoint", "password", "reset", "oauth"
    ]

    @classmethod
    async def analyze(cls, url: str) -> Dict[str, Any]:
        # Ensure scheme for parsing
        parse_target = url if url.lower().startswith(("http://", "https://", "ftp://")) else f"http://{url}"
        parsed = urllib.parse.urlparse(parse_target)
        hostname = parsed.hostname or ""
        scheme = parsed.scheme.lower()
        path = parsed.path
        query = parsed.query

        findings: List[Finding] = []
        score_contributors: List[ScoreContributor] = []
        reasons: List[str] = []
        technical_details: Dict[str, Any] = {
            "url": url,
            "scheme": scheme,
            "hostname": hostname,
            "port": parsed.port or (443 if scheme == "https" else 80),
            "path": path,
            "query": query,
            "url_length": len(url),
            "subdomain_count": len(hostname.split(".")) - 2 if len(hostname.split(".")) > 2 else 0,
            "security_headers": {},
            "redirects": [],
            "dns": {},
            "tls": {}
        }

        # 1. Scheme Check
        if scheme != "https":
            findings.append(Finding(
                category="URL Structure",
                finding="Unencrypted HTTP protocol in use",
                severity="warning",
                score_contribution=15
            ))
            score_contributors.append(ScoreContributor(
                factor="Unencrypted HTTP Scheme",
                score=15,
                category="URL Structure"
            ))
            reasons.append("URL uses unencrypted HTTP instead of HTTPS")
        else:
            findings.append(Finding(
                category="URL Structure",
                finding="Uses HTTPS protocol",
                severity="passed",
                score_contribution=0
            ))
            score_contributors.append(ScoreContributor(
                factor="HTTPS Protocol Valid",
                score=-5,
                category="URL Structure"
            ))

        # 2. IP Address as Hostname Check
        is_ip = False
        try:
            socket.inet_aton(hostname)
            is_ip = True
        except socket.error:
            pass

        if is_ip:
            findings.append(Finding(
                category="URL Structure",
                finding="Raw IP address used instead of domain name",
                severity="failed",
                score_contribution=20
            ))
            score_contributors.append(ScoreContributor(
                factor="Raw IP Hostname",
                score=20,
                category="URL Structure"
            ))
            reasons.append("URL uses a raw IP address host instead of a domain name")
            technical_details["is_ip_hostname"] = True
        else:
            technical_details["is_ip_hostname"] = False

        # 3. Excessive Length Check
        if len(url) > 75:
            findings.append(Finding(
                category="URL Structure",
                finding=f"Excessively long URL ({len(url)} characters)",
                severity="warning",
                score_contribution=10
            ))
            score_contributors.append(ScoreContributor(
                factor="Excessive URL Length (>75 chars)",
                score=10,
                category="URL Structure"
            ))
            reasons.append(f"Excessively long URL structure ({len(url)} chars)")

        # 4. Suspicious Characters & Encoded Patterns
        encoded_count = len(re.findall(r'%[0-9a-fA-F]{2}', url))
        if encoded_count > 3:
            findings.append(Finding(
                category="URL Structure",
                finding=f"Heavy URL encoding detected ({encoded_count} encoded entities)",
                severity="warning",
                score_contribution=10
            ))
            score_contributors.append(ScoreContributor(
                factor="Heavy URL Encoding",
                score=10,
                category="URL Structure"
            ))

        if "@" in url:
            findings.append(Finding(
                category="URL Structure",
                finding="Contains '@' character (potential URL authority obfuscation)",
                severity="failed",
                score_contribution=20
            ))
            score_contributors.append(ScoreContributor(
                factor="@ Obfuscation Character",
                score=20,
                category="URL Structure"
            ))
            reasons.append("URL contains '@' user-info character used for credential harvesting/obfuscation")

        # 5. Suspicious Keywords in Path/Query
        found_keywords = [kw for kw in cls.SUSPICIOUS_KEYWORDS if kw in (path + query).lower()]
        if found_keywords:
            findings.append(Finding(
                category="Content Analysis",
                finding=f"Suspicious security/phishing keywords found: {', '.join(found_keywords)}",
                severity="warning",
                score_contribution=15
            ))
            score_contributors.append(ScoreContributor(
                factor=f"Phishing Keywords ({', '.join(found_keywords[:2])})",
                score=15,
                category="Content Analysis"
            ))
            reasons.append(f"Contains sensitive targeted keywords ({', '.join(found_keywords[:3])})")

        # 6. DNS Resolution Check
        try:
            resolved_ip = socket.gethostbyname(hostname)
            technical_details["dns"] = {"resolved_ip": resolved_ip, "status": "resolved"}
            findings.append(Finding(
                category="DNS Inspection",
                finding=f"Domain resolved to IP {resolved_ip}",
                severity="passed",
                score_contribution=0
            ))
        except Exception as e:
            technical_details["dns"] = {"status": "failed", "error": str(e)}
            findings.append(Finding(
                category="DNS Inspection",
                finding="Domain resolution failed (Non-existent or offline domain)",
                severity="warning",
                score_contribution=15
            ))
            score_contributors.append(ScoreContributor(
                factor="Unresolvable Hostname",
                score=15,
                category="DNS Inspection"
            ))
            reasons.append("Hostname failed DNS resolution")

        # 7. Safe HTTP Headers & Redirect Check
        try:
            async with httpx.AsyncClient(timeout=4.0, follow_redirects=True, max_redirects=5) as client:
                res = await client.head(parse_target)
                if res.status_code >= 400:
                    res = await client.get(parse_target)

                technical_details["http_status"] = res.status_code
                redirect_history = [str(r.url) for r in res.history]
                technical_details["redirects"] = redirect_history
                technical_details["redirect_count"] = len(redirect_history)

                if len(redirect_history) > 2:
                    findings.append(Finding(
                        category="HTTP Behavior",
                        finding=f"Multiple redirects detected ({len(redirect_history)} redirects)",
                        severity="warning",
                        score_contribution=15
                    ))
                    score_contributors.append(ScoreContributor(
                        factor=f"Multiple Redirects ({len(redirect_history)})",
                        score=15,
                        category="HTTP Behavior"
                    ))
                    reasons.append(f"URL performs multiple redirects ({len(redirect_history)} hops)")

                # Security headers check
                sec_headers = {
                    "Strict-Transport-Security": res.headers.get("Strict-Transport-Security"),
                    "Content-Security-Policy": res.headers.get("Content-Security-Policy"),
                    "X-Frame-Options": res.headers.get("X-Frame-Options"),
                    "X-Content-Type-Options": res.headers.get("X-Content-Type-Options")
                }
                technical_details["security_headers"] = sec_headers
                missing_sec_headers = [k for k, v in sec_headers.items() if not v]
                if len(missing_sec_headers) >= 3:
                    findings.append(Finding(
                        category="Security Headers",
                        finding=f"Missing essential security headers ({', '.join(missing_sec_headers[:2])})",
                        severity="info",
                        score_contribution=5
                    ))
                    score_contributors.append(ScoreContributor(
                        factor="Missing Security Headers",
                        score=5,
                        category="Security Headers"
                    ))

        except Exception as e:
            technical_details["http_error"] = str(e)
            findings.append(Finding(
                category="HTTP Behavior",
                finding="Could not complete HTTP metadata inspection",
                severity="info",
                score_contribution=0
            ))

        # 8. TLS Inspection
        if scheme == "https" and hostname and not is_ip:
            try:
                context = ssl.create_default_context()
                with socket.create_connection((hostname, 443), timeout=3.0) as sock:
                    with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                        cert = ssock.getpeercert()
                        issuer = dict(x[0] for x in cert.get('issuer', []))
                        subject = dict(x[0] for x in cert.get('subject', []))
                        technical_details["tls"] = {
                            "issuer": issuer.get("organizationName", "Unknown CA"),
                            "common_name": subject.get("commonName", hostname),
                            "valid_to": cert.get("notAfter"),
                            "status": "Valid TLS Certificate"
                        }
                        findings.append(Finding(
                            category="TLS Certificate",
                            finding=f"Valid TLS Certificate issued by {issuer.get('organizationName', 'Trusted CA')}",
                            severity="passed",
                            score_contribution=0
                        ))
            except Exception as e:
                technical_details["tls"] = {"status": "TLS Verification Error", "error": str(e)}
                findings.append(Finding(
                    category="TLS Certificate",
                    finding=f"TLS Certificate issue or mismatch: {str(e)}",
                    severity="warning",
                    score_contribution=15
                ))
                score_contributors.append(ScoreContributor(
                    factor="TLS Certificate Warning",
                    score=15,
                    category="TLS Certificate"
                ))

        return {
            "findings": findings,
            "score_contributors": score_contributors,
            "reasons": reasons,
            "technical_details": technical_details
        }
