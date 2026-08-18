import dns.resolver
import socket
import ssl
import httpx
from typing import Dict, Any, List
from backend.app.models.schemas import Finding, ScoreContributor

class DomainAnalyzer:
    @classmethod
    async def analyze(cls, domain: str) -> Dict[str, Any]:
        clean_domain = domain.lower().replace("http://", "").replace("https://", "").split("/")[0].split(":")[0]

        findings: List[Finding] = []
        score_contributors: List[ScoreContributor] = []
        reasons: List[str] = []
        technical_details: Dict[str, Any] = {
            "domain": clean_domain,
            "dns_records": {
                "A": [],
                "AAAA": [],
                "MX": [],
                "NS": [],
                "TXT": [],
                "CNAME": []
            },
            "tls": {},
            "https_available": False,
            "security_headers": {}
        }

        # 1. DNS Resolution & Records Query
        record_types = ["A", "AAAA", "MX", "NS", "TXT", "CNAME"]
        resolved_any = False

        for rtype in record_types:
            try:
                answers = dns.resolver.resolve(clean_domain, rtype, lifetime=3.0)
                records = [str(r.to_text()) for r in answers]
                technical_details["dns_records"][rtype] = records
                if records:
                    resolved_any = True
            except Exception:
                technical_details["dns_records"][rtype] = []

        if not resolved_any:
            # Fallback to basic socket lookup
            try:
                ip = socket.gethostbyname(clean_domain)
                technical_details["dns_records"]["A"] = [ip]
                resolved_any = True
            except Exception:
                pass

        if resolved_any:
            findings.append(Finding(
                category="DNS Infrastructure",
                finding=f"DNS Records resolved (A records: {len(technical_details['dns_records']['A'])}, MX: {len(technical_details['dns_records']['MX'])})",
                severity="passed",
                score_contribution=0
            ))
        else:
            findings.append(Finding(
                category="DNS Infrastructure",
                finding="No DNS records could be retrieved (Domain unresolvable or inactive)",
                severity="failed",
                score_contribution=25
            ))
            score_contributors.append(ScoreContributor(
                factor="Unresolvable Domain DNS",
                score=25,
                category="DNS Infrastructure"
            ))
            reasons.append("Domain has no valid DNS A/MX records")

        # Check MX Records presence
        if not technical_details["dns_records"]["MX"]:
            findings.append(Finding(
                category="DNS Infrastructure",
                finding="No MX (Mail Exchange) DNS records found",
                severity="info",
                score_contribution=5
            ))
            score_contributors.append(ScoreContributor(
                factor="Missing MX Records",
                score=5,
                category="DNS Infrastructure"
            ))

        # Check TXT / SPF Records
        spf_found = any("v=spf1" in txt for txt in technical_details["dns_records"]["TXT"])
        if spf_found:
            findings.append(Finding(
                category="DNS Infrastructure",
                finding="Valid SPF (Sender Policy Framework) TXT record present",
                severity="passed",
                score_contribution=0
            ))
            score_contributors.append(ScoreContributor(
                factor="SPF Record Present",
                score=-5,
                category="DNS Infrastructure"
            ))
        else:
            findings.append(Finding(
                category="DNS Infrastructure",
                finding="No SPF TXT record detected",
                severity="warning",
                score_contribution=10
            ))
            score_contributors.append(ScoreContributor(
                factor="Missing SPF Record",
                score=10,
                category="DNS Infrastructure"
            ))

        # 2. HTTPS Availability & Security Headers
        try:
            async with httpx.AsyncClient(timeout=4.0, follow_redirects=True) as client:
                res = await client.get(f"https://{clean_domain}")
                technical_details["https_available"] = True
                technical_details["http_status"] = res.status_code

                findings.append(Finding(
                    category="HTTPS & Web Service",
                    finding=f"HTTPS web service active (Status: {res.status_code})",
                    severity="passed",
                    score_contribution=0
                ))

                headers = {
                    "Strict-Transport-Security": res.headers.get("Strict-Transport-Security"),
                    "Content-Security-Policy": res.headers.get("Content-Security-Policy"),
                    "X-Frame-Options": res.headers.get("X-Frame-Options"),
                    "X-Content-Type-Options": res.headers.get("X-Content-Type-Options")
                }
                technical_details["security_headers"] = headers
                if not headers.get("Strict-Transport-Security"):
                    findings.append(Finding(
                        category="Security Headers",
                        finding="Missing HSTS (HTTP Strict Transport Security) header",
                        severity="warning",
                        score_contribution=5
                    ))
                    score_contributors.append(ScoreContributor(
                        factor="Missing HSTS Header",
                        score=5,
                        category="Security Headers"
                    ))
        except Exception as e:
            technical_details["https_available"] = False
            technical_details["https_error"] = str(e)
            findings.append(Finding(
                category="HTTPS & Web Service",
                finding="HTTPS service unavailable or connection refused",
                severity="warning",
                score_contribution=15
            ))
            score_contributors.append(ScoreContributor(
                factor="HTTPS Service Unavailable",
                score=15,
                category="HTTPS & Web Service"
            ))
            reasons.append("HTTPS web server unavailable or refused connection")

        # 3. TLS Certificate Inspection
        try:
            context = ssl.create_default_context()
            with socket.create_connection((clean_domain, 443), timeout=3.0) as sock:
                with context.wrap_socket(sock, server_hostname=clean_domain) as ssock:
                    cert = ssock.getpeercert()
                    issuer = dict(x[0] for x in cert.get('issuer', []))
                    subject = dict(x[0] for x in cert.get('subject', []))
                    technical_details["tls"] = {
                        "issuer": issuer.get("organizationName", "Unknown CA"),
                        "common_name": subject.get("commonName", clean_domain),
                        "valid_from": cert.get("notBefore"),
                        "valid_to": cert.get("notAfter"),
                        "sans": [alt[1] for alt in cert.get("subjectAltName", []) if alt[0] == "DNS"]
                    }
                    findings.append(Finding(
                        category="TLS Certificate",
                        finding=f"Valid TLS Certificate issued by {issuer.get('organizationName', 'Trusted CA')}",
                        severity="passed",
                        score_contribution=0
                    ))
                    score_contributors.append(ScoreContributor(
                        factor="Trusted TLS Certificate",
                        score=-5,
                        category="TLS Certificate"
                    ))
        except Exception as e:
            technical_details["tls"] = {"error": str(e)}
            findings.append(Finding(
                category="TLS Certificate",
                finding=f"TLS Certificate handshake error: {str(e)}",
                severity="warning",
                score_contribution=15
            ))

        return {
            "findings": findings,
            "score_contributors": score_contributors,
            "reasons": reasons,
            "technical_details": technical_details
        }
