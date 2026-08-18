import { AnalysisResponse } from '../types';

export function exportPdfReport(result: AnalysisResponse) {
  const isHigh = result.classification === 'HIGH RISK';
  const isSuspicious = result.classification === 'SUSPICIOUS';

  const statusLabel = isHigh ? 'DANGEROUS — DO NOT TRUST' : isSuspicious ? 'USE CAUTION — POTENTIAL THREAT' : 'SAFE — NO KNOWN THREATS';
  const themeColor = isHigh ? '#EF4444' : isSuspicious ? '#F59E0B' : '#10B981';
  const themeBg = isHigh ? '#FEF2F2' : isSuspicious ? '#FFFBEB' : '#ECFDF5';
  const themeBorder = isHigh ? '#FCA5A5' : isSuspicious ? '#FDE68A' : '#6EE7B7';

  const actionAdvice = isHigh
    ? 'WARNING: Do NOT enter your passwords, credit card numbers, or personal information here. Do NOT download files from this link.'
    : isSuspicious
    ? 'CAUTION: This item shows warning signs. Avoid entering sensitive information until you verify the sender or source.'
    : 'SAFE: Standard security checks passed. No malicious flags or threat warnings detected.';

  // Translate technical findings into plain-English explanations
  const simpleReasons = result.reasons.map(r => {
    let text = r;
    if (text.includes('unencrypted HTTP') || text.includes('Unencrypted HTTP')) {
      text = 'Unsecure Connection: Information sent to this website is not encrypted. Anyone on the same Wi-Fi network could see what you type.';
    } else if (text.includes('raw IP address') || text.includes('Raw IP')) {
      text = 'Fake Address Warning: This website uses a number instead of a real company website name (like example.com), which is a common trick used in online scams.';
    } else if (text.includes('targeted authentication') || text.includes('phishing keywords') || text.includes('Contains sensitive')) {
      text = 'Password Trap Warning: This web address uses words like "login" or "verify" to trick you into revealing your password or account details.';
    } else if (text.includes('RFC 1918') || text.includes('private internal IP')) {
      text = 'Local Home/Office Address: This address belongs to an internal device on a home or office private network, not the public internet.';
    } else if (text.includes('Tor Exit Node') || text.includes('anonymizer')) {
      text = 'Hidden Proxy Warning: This connection comes from a hidden anonymizing network frequently used by cyber attackers to conceal their identity.';
    } else if (text.includes('EICAR') || text.includes('malware test signature')) {
      text = 'Dangerous File Warning: This file contains a known malicious computer virus pattern designed to harm your system.';
    }
    return text;
  });

  const simpleFindings = result.findings.map(f => {
    let simpleCategory = f.category;
    let simpleFinding = f.finding;

    if (f.category === 'URL Structure') simpleCategory = 'Web Address Check';
    if (f.category === 'IP Classification') simpleCategory = 'Network Address Check';
    if (f.category === 'Content Analysis') simpleCategory = 'Scam Keyword Check';
    if (f.category === 'DNS Infrastructure') simpleCategory = 'Website Registration Check';
    if (f.category === 'TLS Certificate') simpleCategory = 'Security Lock Certificate';
    if (f.category === 'Network Anomaly') simpleCategory = 'Connection Safety Check';
    if (f.category === 'Hash Signature') simpleCategory = 'File Virus Check';

    if (f.finding.includes('Unencrypted HTTP')) simpleFinding = 'Unencrypted Connection (Hacker risk on public Wi-Fi)';
    if (f.finding.includes('Raw IP address host')) simpleFinding = 'Uses number instead of real company name';
    if (f.finding.includes('phishing keywords')) simpleFinding = 'Uses misleading words to trap passwords';
    if (f.finding.includes('Valid Public IPv4')) simpleFinding = 'Standard public internet address';
    if (f.finding.includes('PTR resolved')) simpleFinding = 'Verified official internet owner';

    return {
      category: simpleCategory,
      finding: simpleFinding,
      status: f.severity === 'passed' ? 'PASSED (SAFE)' : f.severity === 'warning' ? 'WARNING (CHECK)' : f.severity === 'failed' ? 'DANGER (BAD)' : 'INFO'
    };
  });

  const htmlContent = `
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <title>ThreatLens_Simple_Security_Report_${result.id.slice(0, 8)}</title>
  <style>
    @page { size: letter; margin: 15mm; }
    body {
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Arial, sans-serif;
      color: #1E293B;
      background: #FFFFFF;
      margin: 0;
      padding: 0;
      font-size: 13px;
      line-height: 1.6;
    }
    .header {
      border-bottom: 3px solid #06B6D4;
      padding-bottom: 12px;
      margin-bottom: 20px;
    }
    .brand {
      font-size: 26px;
      font-weight: 900;
      color: #0F172A;
      font-family: monospace;
    }
    .brand-accent { color: #06B6D4; }
    .subtitle {
      font-size: 12px;
      color: #64748B;
      font-weight: 600;
      margin-top: 2px;
    }
    .safety-banner {
      background: ${themeBg};
      border: 2px solid ${themeBorder};
      border-radius: 12px;
      padding: 20px;
      margin-bottom: 20px;
    }
    .status-tag {
      font-size: 20px;
      font-weight: 900;
      color: ${themeColor};
      text-transform: uppercase;
      margin-bottom: 8px;
    }
    .advice-title {
      font-size: 11px;
      font-weight: 800;
      text-transform: uppercase;
      color: #475569;
      margin-top: 10px;
      margin-bottom: 4px;
    }
    .advice-text {
      font-size: 13px;
      font-weight: 700;
      color: #0F172A;
    }
    .target-box {
      background: #F8FAFC;
      border: 1px solid #E2E8F0;
      border-radius: 8px;
      padding: 12px 16px;
      margin-bottom: 20px;
    }
    .target-label { font-size: 10px; font-weight: 800; color: #64748B; text-transform: uppercase; }
    .target-val { font-size: 14px; font-family: monospace; font-weight: 700; color: #0F172A; word-break: break-all; }
    
    .section-head {
      font-size: 15px;
      font-weight: 800;
      color: #0F172A;
      border-bottom: 2px solid #E2E8F0;
      padding-bottom: 6px;
      margin-top: 24px;
      margin-bottom: 12px;
    }
    .reason-card {
      background: #F1F5F9;
      border-left: 5px solid ${themeColor};
      padding: 10px 14px;
      margin-bottom: 8px;
      border-radius: 0 8px 8px 0;
      font-size: 13px;
      color: #0F172A;
    }
    table {
      width: 100%;
      border-collapse: collapse;
      margin-top: 10px;
      margin-bottom: 20px;
      font-size: 12px;
    }
    th {
      background: #1E293B;
      color: #FFFFFF;
      text-align: left;
      padding: 10px;
      font-weight: 700;
      font-size: 11px;
    }
    td {
      padding: 10px;
      border-bottom: 1px solid #E2E8F0;
    }
    tr:nth-child(even) { background: #F8FAFC; }
    .badge-passed { color: #059669; font-weight: 800; }
    .badge-warning { color: #D97706; font-weight: 800; }
    .badge-failed { color: #DC2626; font-weight: 800; }

    .footer {
      font-size: 10px;
      color: #94A3B8;
      margin-top: 35px;
      padding-top: 12px;
      border-top: 1px solid #E2E8F0;
      text-align: center;
    }
  </style>
</head>
<body>
  <div class="header">
    <div class="brand">THREAT<span class="brand-accent">LENS</span></div>
    <div class="subtitle">Easy-to-Read Safety Assessment Report</div>
  </div>

  <div class="target-box">
    <div class="target-label">Item Tested (Website / IP / File)</div>
    <div class="target-val">${result.input_value}</div>
  </div>

  <div class="safety-banner">
    <div class="status-tag">Overall Status: ${statusLabel}</div>
    <div class="advice-title">What should you do right now?</div>
    <div class="advice-text">${actionAdvice}</div>
  </div>

  <div class="section-head">1. What is the problem? (Plain English Explanation)</div>
  ${simpleReasons.map(r => `<div class="reason-card"><strong>•</strong> ${r}</div>`).join('')}

  <div class="section-head">2. Security Checks Summary</div>
  <table>
    <thead>
      <tr>
        <th>Check Type</th>
        <th>What We Looked For</th>
        <th>Result</th>
      </tr>
    </thead>
    <tbody>
      ${simpleFindings.map(f => `
        <tr>
          <td><strong>${f.category}</strong></td>
          <td>${f.finding}</td>
          <td class="${f.status.includes('SAFE') ? 'badge-passed' : f.status.includes('CHECK') ? 'badge-warning' : 'badge-failed'}">${f.status}</td>
        </tr>
      `).join('')}
    </tbody>
  </table>

  <div class="section-head">3. Antivirus & Security Tools Verdict</div>
  <table>
    <thead>
      <tr>
        <th>Security Tool</th>
        <th>Verdict</th>
        <th>Details</th>
      </tr>
    </thead>
    <tbody>
      ${result.threat_intel.map(ti => `
        <tr>
          <td><strong>${ti.provider}</strong></td>
          <td class="${ti.status === 'Malicious' ? 'badge-failed' : ti.status === 'Suspicious' ? 'badge-warning' : 'badge-passed'}">
            ${ti.status === 'Malicious' ? 'DANGEROUS' : ti.status === 'Suspicious' ? 'SUSPICIOUS' : 'CLEAN (SAFE)'}
          </td>
          <td>${ti.raw_summary}</td>
        </tr>
      `).join('')}
    </tbody>
  </table>

  <div class="footer">
    ThreatLens Defensive Security Platform • Easy-to-Read Report generated on ${new Date(result.created_at).toLocaleDateString()}
  </div>

  <script>
    window.onload = function() {
      setTimeout(function() {
        window.print();
      }, 300);
    };
  </script>
</body>
</html>
  `;

  const printWindow = window.open('', '_blank');
  if (printWindow) {
    printWindow.document.write(htmlContent);
    printWindow.document.close();
  } else {
    alert('Please allow popups in your browser to export the report.');
  }
}
