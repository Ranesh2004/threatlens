import email
import email.policy
import re
import dns.resolver
from typing import Dict, Any, List, Optional
from backend.app.models.schemas import Finding, ScoreContributor

class EmailAnalyzer:
    DANGEROUS_EXTENSIONS = [".exe", ".bat", ".vbs", ".js", ".scr", ".iso", ".docm", ".xlsm", ".jar", ".ps1", ".hta", ".cmd", ".lnk"]

    @classmethod
    async def analyze_address(cls, email_address: str) -> Dict[str, Any]:
        findings: List[Finding] = []
        score_contributors: List[ScoreContributor] = []
        reasons: List[str] = []
        technical_details: Dict[str, Any] = {
            "email_address": email_address,
            "domain": None,
            "mx_records": [],
            "spf_record": None,
            "dmarc_record": None
        }

        if "@" not in email_address:
            findings.append(Finding(
                category="Email Syntax",
                finding="Invalid email address syntax (Missing '@' symbol)",
                severity="failed",
                score_contribution=30
            ))
            score_contributors.append(ScoreContributor(
                factor="Invalid Email Syntax",
                score=30,
                category="Email Syntax"
            ))
            reasons.append("Invalid email address syntax")
            return {
                "findings": findings,
                "score_contributors": score_contributors,
                "reasons": reasons,
                "technical_details": technical_details
            }

        username, domain = email_address.split("@", 1)
        technical_details["domain"] = domain.lower()

        # 1. MX Record Lookup
        try:
            mx_answers = dns.resolver.resolve(domain, "MX", lifetime=3.0)
            mx_records = [str(r.exchange) for r in mx_answers]
            technical_details["mx_records"] = mx_records
            findings.append(Finding(
                category="DNS Infrastructure",
                finding=f"Valid MX records found ({len(mx_records)} mail exchangers)",
                severity="passed",
                score_contribution=0
            ))
        except Exception:
            findings.append(Finding(
                category="DNS Infrastructure",
                finding="No MX records found for email domain",
                severity="failed",
                score_contribution=25
            ))
            score_contributors.append(ScoreContributor(
                factor="Missing MX Records",
                score=25,
                category="DNS Infrastructure"
            ))
            reasons.append(f"Domain '{domain}' cannot receive emails (No MX DNS records)")

        # 2. SPF Record Lookup
        try:
            txt_answers = dns.resolver.resolve(domain, "TXT", lifetime=3.0)
            spf = [str(r) for r in txt_answers if "v=spf1" in str(r)]
            if spf:
                technical_details["spf_record"] = spf[0]
                findings.append(Finding(
                    category="Email Authentication",
                    finding="SPF record configured for domain",
                    severity="passed",
                    score_contribution=0
                ))
                score_contributors.append(ScoreContributor(
                    factor="Valid SPF Configured",
                    score=-5,
                    category="Email Authentication"
                ))
            else:
                findings.append(Finding(
                    category="Email Authentication",
                    finding="No SPF record found for domain",
                    severity="warning",
                    score_contribution=15
                ))
                score_contributors.append(ScoreContributor(
                    factor="Missing SPF Record",
                    score=15,
                    category="Email Authentication"
                ))
        except Exception:
            findings.append(Finding(
                category="Email Authentication",
                finding="SPF TXT record query failed",
                severity="warning",
                score_contribution=15
            ))

        # 3. DMARC Record Lookup
        try:
            dmarc_domain = f"_dmarc.{domain}"
            dmarc_answers = dns.resolver.resolve(dmarc_domain, "TXT", lifetime=3.0)
            dmarc = [str(r) for r in dmarc_answers if "v=DMARC1" in str(r)]
            if dmarc:
                technical_details["dmarc_record"] = dmarc[0]
                findings.append(Finding(
                    category="Email Authentication",
                    finding="DMARC record configured for domain",
                    severity="passed",
                    score_contribution=0
                ))
                score_contributors.append(ScoreContributor(
                    factor="Valid DMARC Configured",
                    score=-5,
                    category="Email Authentication"
                ))
            else:
                findings.append(Finding(
                    category="Email Authentication",
                    finding="No DMARC record found for domain",
                    severity="warning",
                    score_contribution=10
                ))
                score_contributors.append(ScoreContributor(
                    factor="Missing DMARC Record",
                    score=10,
                    category="Email Authentication"
                ))
        except Exception:
            findings.append(Finding(
                category="Email Authentication",
                finding="No DMARC policy record found",
                severity="warning",
                score_contribution=10
            ))
            score_contributors.append(ScoreContributor(
                factor="Missing DMARC Policy",
                score=10,
                category="Email Authentication"
            ))

        return {
            "findings": findings,
            "score_contributors": score_contributors,
            "reasons": reasons,
            "technical_details": technical_details
        }

    @classmethod
    async def analyze_eml_bytes(cls, content_bytes: bytes, filename: str = "sample.eml") -> Dict[str, Any]:
        findings: List[Finding] = []
        score_contributors: List[ScoreContributor] = []
        reasons: List[str] = []

        try:
            msg = email.message_from_bytes(content_bytes, policy=email.policy.default)
        except Exception as e:
            return {
                "error": f"Failed to parse EML file: {str(e)}"
            }

        sender = str(msg.get("From", ""))
        to = str(msg.get("To", ""))
        reply_to = str(msg.get("Reply-To", ""))
        return_path = str(msg.get("Return-Path", ""))
        subject = str(msg.get("Subject", ""))
        date = str(msg.get("Date", ""))
        received_headers = msg.get_all("Received", [])
        auth_results = str(msg.get("Authentication-Results", ""))
        dkim_sig = str(msg.get("DKIM-Signature", ""))

        # Extract domains
        from_domain = sender.split("@")[-1].strip("> ").lower() if "@" in sender else ""
        reply_domain = reply_to.split("@")[-1].strip("> ").lower() if "@" in reply_to else ""
        return_domain = return_path.split("@")[-1].strip("> ").lower() if "@" in return_path else ""

        # Extract attachments and body text
        attachments = []
        body_text = ""
        embedded_urls = []

        if msg.is_multipart():
            for part in msg.walk():
                fn = part.get_filename()
                if fn:
                    attachments.append({
                        "filename": fn,
                        "content_type": part.get_content_type(),
                        "size": len(part.get_payload(decode=True) or b"")
                    })
                elif part.get_content_type() in ["text/plain", "text/html"]:
                    payload = part.get_payload(decode=True)
                    if payload:
                        body_text += payload.decode(errors="ignore")
        else:
            payload = msg.get_payload(decode=True)
            if payload:
                body_text = payload.decode(errors="ignore")

        # Extract URLs from body
        urls_found = list(set(re.findall(r'https?://[^\s<>"]+|www\.[^\s<>"]+', body_text)))
        embedded_urls = urls_found[:10]

        technical_details: Dict[str, Any] = {
            "from": sender,
            "to": to,
            "reply_to": reply_to,
            "return_path": return_path,
            "subject": subject,
            "date": date,
            "received_chain_count": len(received_headers),
            "auth_results": auth_results,
            "has_dkim": bool(dkim_sig),
            "attachment_count": len(attachments),
            "attachments": attachments,
            "embedded_url_count": len(urls_found),
            "embedded_urls_sample": embedded_urls
        }

        # 1. Check Sender / Return-Path Mismatch
        if reply_domain and from_domain and reply_domain != from_domain:
            findings.append(Finding(
                category="Header Authentication",
                finding=f"Reply-To domain mismatch (From: @{from_domain} vs Reply-To: @{reply_domain})",
                severity="failed",
                score_contribution=25
            ))
            score_contributors.append(ScoreContributor(
                factor="Reply-To Domain Mismatch",
                score=25,
                category="Header Authentication"
            ))
            reasons.append(f"Header mismatch: From domain (@{from_domain}) differs from Reply-To (@{reply_domain})")

        if return_domain and from_domain and return_domain != from_domain:
            findings.append(Finding(
                category="Header Authentication",
                finding=f"Return-Path domain mismatch (From: @{from_domain} vs Return-Path: @{return_domain})",
                severity="warning",
                score_contribution=15
            ))
            score_contributors.append(ScoreContributor(
                factor="Return-Path Domain Mismatch",
                score=15,
                category="Header Authentication"
            ))
            reasons.append("Return-Path domain does not match From address domain")

        # 2. DKIM / Authentication Check
        if not dkim_sig:
            findings.append(Finding(
                category="Header Authentication",
                finding="No DKIM signature header present in email",
                severity="warning",
                score_contribution=15
            ))
            score_contributors.append(ScoreContributor(
                factor="Missing DKIM Signature",
                score=15,
                category="Header Authentication"
            ))
        else:
            findings.append(Finding(
                category="Header Authentication",
                finding="DKIM Signature header present",
                severity="passed",
                score_contribution=0
            ))

        # 3. Check Dangerous Attachments
        suspicious_attachments = []
        for att in attachments:
            fname = att["filename"].lower()
            if any(fname.endswith(ext) for ext in cls.DANGEROUS_EXTENSIONS):
                suspicious_attachments.append(att["filename"])

        if suspicious_attachments:
            findings.append(Finding(
                category="Attachment Security",
                finding=f"Dangerous executable/script attachment detected: {', '.join(suspicious_attachments)}",
                severity="failed",
                score_contribution=30
            ))
            score_contributors.append(ScoreContributor(
                factor=f"Dangerous Attachment ({suspicious_attachments[0]})",
                score=30,
                category="Attachment Security"
            ))
            reasons.append(f"Email contains suspicious/executable attachment: {', '.join(suspicious_attachments)}")

        # 4. Check Phishing Keywords in Subject
        phishing_kw = ["urgent", "account suspended", "verify password", "security notice", "invoice overdue", "action required", "payroll", "bank transfer"]
        found_kw = [kw for kw in phishing_kw if kw in subject.lower()]
        if found_kw:
            findings.append(Finding(
                category="Content Security",
                finding=f"Phishing indicators in subject line: '{', '.join(found_kw)}'",
                severity="warning",
                score_contribution=15
            ))
            score_contributors.append(ScoreContributor(
                factor=f"Phishing Subject Pattern ({found_kw[0]})",
                score=15,
                category="Content Security"
            ))
            reasons.append(f"Subject line contains urgency/phishing phrasing ({', '.join(found_kw)})")

        return {
            "findings": findings,
            "score_contributors": score_contributors,
            "reasons": reasons,
            "technical_details": technical_details
        }
