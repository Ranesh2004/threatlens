import ipaddress
import socket
import httpx
from typing import Dict, Any, List
from backend.app.models.schemas import Finding, ScoreContributor

class IPAnalyzer:
    @classmethod
    async def analyze(cls, ip: str) -> Dict[str, Any]:
        findings: List[Finding] = []
        score_contributors: List[ScoreContributor] = []
        reasons: List[str] = []
        technical_details: Dict[str, Any] = {
            "ip": ip,
            "ip_version": None,
            "is_private": False,
            "is_loopback": False,
            "is_reserved": False,
            "reverse_dns": None,
            "asn": None,
            "isp": None,
            "country": None,
            "city": None
        }

        # 1. IP Validation & Classification
        try:
            ip_obj = ipaddress.ip_address(ip)
            technical_details["ip_version"] = f"IPv{ip_obj.version}"
            technical_details["is_private"] = ip_obj.is_private
            technical_details["is_loopback"] = ip_obj.is_loopback
            technical_details["is_reserved"] = ip_obj.is_reserved

            if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_reserved:
                findings.append(Finding(
                    category="IP Classification",
                    finding="Private or Internal / Loopback IP address",
                    severity="info",
                    score_contribution=0
                ))
                score_contributors.append(ScoreContributor(
                    factor="Private / Internal IP",
                    score=0,
                    category="IP Classification"
                ))
                reasons.append("Address is a private or internal loopback IP")
                return {
                    "findings": findings,
                    "score_contributors": score_contributors,
                    "reasons": reasons,
                    "technical_details": technical_details
                }

            findings.append(Finding(
                category="IP Classification",
                finding=f"Valid Public IPv{ip_obj.version} Address",
                severity="passed",
                score_contribution=0
            ))
        except ValueError:
            findings.append(Finding(
                category="IP Classification",
                finding="Invalid IP address format",
                severity="failed",
                score_contribution=30
            ))
            score_contributors.append(ScoreContributor(
                factor="Invalid IP Format",
                score=30,
                category="IP Classification"
            ))
            reasons.append("Invalid IP address format")
            return {
                "findings": findings,
                "score_contributors": score_contributors,
                "reasons": reasons,
                "technical_details": technical_details
            }

        # 2. Reverse DNS Lookup (PTR)
        try:
            rdns, _, _ = socket.gethostbyaddr(ip)
            technical_details["reverse_dns"] = rdns
            findings.append(Finding(
                category="Reverse DNS",
                finding=f"Reverse DNS resolved to: {rdns}",
                severity="passed",
                score_contribution=0
            ))
            score_contributors.append(ScoreContributor(
                factor="Valid Reverse DNS PTR",
                score=-5,
                category="Reverse DNS"
            ))
        except Exception:
            technical_details["reverse_dns"] = "No PTR record found"
            findings.append(Finding(
                category="Reverse DNS",
                finding="No reverse DNS (PTR) record configured for IP",
                severity="warning",
                score_contribution=10
            ))
            score_contributors.append(ScoreContributor(
                factor="Missing Reverse DNS PTR",
                score=10,
                category="Reverse DNS"
            ))

        # 3. Geolocation & ASN Metadata via safe public API (ip-api.com)
        try:
            async with httpx.AsyncClient(timeout=4.0) as client:
                res = await client.get(f"http://ip-api.com/json/{ip}?fields=status,message,country,countryCode,regionName,city,zip,lat,lon,timezone,isp,org,as,mobile,proxy,hosting")
                if res.status_code == 200:
                    geo = res.json()
                    if geo.get("status") == "success":
                        technical_details["asn"] = geo.get("as", "N/A")
                        technical_details["isp"] = geo.get("isp", "N/A")
                        technical_details["organization"] = geo.get("org", "N/A")
                        technical_details["country"] = geo.get("country", "N/A")
                        technical_details["country_code"] = geo.get("countryCode", "N/A")
                        technical_details["city"] = geo.get("city", "N/A")
                        technical_details["is_proxy_vpn"] = geo.get("proxy", False)
                        technical_details["is_datacenter_hosting"] = geo.get("hosting", False)

                        findings.append(Finding(
                            category="Autonomous System & ISP",
                            finding=f"ISP: {geo.get('isp')} | ASN: {geo.get('as')} | Country: {geo.get('country')}",
                            severity="passed",
                            score_contribution=0
                        ))

                        if geo.get("proxy"):
                            findings.append(Finding(
                                category="Network Anomaly",
                                finding="IP identified as Known Proxy / VPN / Anonymizer exit node",
                                severity="warning",
                                score_contribution=20
                            ))
                            score_contributors.append(ScoreContributor(
                                factor="Known Proxy / VPN Exit Node",
                                score=20,
                                category="Network Anomaly"
                            ))
                            reasons.append("IP address belongs to a known proxy, VPN, or anonymizer service")

                        if geo.get("hosting"):
                            findings.append(Finding(
                                category="Network Anomaly",
                                finding="IP belongs to a Datacenter / Cloud Hosting range",
                                severity="info",
                                score_contribution=5
                            ))
                            score_contributors.append(ScoreContributor(
                                factor="Datacenter / Hosting IP",
                                score=5,
                                category="Network Anomaly"
                            ))
        except Exception as e:
            technical_details["geo_error"] = str(e)

        return {
            "findings": findings,
            "score_contributors": score_contributors,
            "reasons": reasons,
            "technical_details": technical_details
        }
