import { AnalysisResponse } from '../types';

export function exportPdfReport(result: AnalysisResponse) {
  const isHigh = result.classification === 'HIGH RISK';
  const isSuspicious = result.classification === 'SUSPICIOUS';
  const scoreColor = isHigh ? '#EF4444' : isSuspicious ? '#F59E0B' : '#10B981';
  const scoreBg = isHigh ? '#FEF2F2' : isSuspicious ? '#FFFBEB' : '#ECFDF5';
  const scoreBorder = isHigh ? '#FCA5A5' : isSuspicious ? '#FDE68A' : '#6EE7B7';

  const htmlContent = `
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <title>ThreatLens_Report_${result.id.slice(0, 8)}</title>
  <style>
    @page { size: letter; margin: 20mm; }
    body {
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
      color: #0F172A;
      background: #FFFFFF;
      margin: 0;
      padding: 0;
      font-size: 13px;
      line-height: 1.5;
    }
    .header {
      border-bottom: 2px solid #06B6D4;
      padding-bottom: 12px;
      margin-bottom: 20px;
    }
    .brand {
      font-size: 24px;
      font-weight: 800;
      color: #0F172A;
      letter-spacing: 0.5px;
      font-family: monospace;
    }
    .brand-accent { color: #06B6D4; }
    .subtitle {
      font-size: 11px;
      color: #64748B;
      margin-top: 2px;
      text-transform: uppercase;
      letter-spacing: 1px;
    }
    .meta-box {
      background: #F8FAFC;
      border: 1px solid #E2E8F0;
      border-radius: 8px;
      padding: 16px;
      margin-bottom: 20px;
      display: grid;
      grid-template-columns: 1fr 1fr;
      gap: 12px;
    }
    .meta-item { font-size: 12px; }
    .meta-label { font-weight: 700; color: #475569; text-transform: uppercase; font-size: 10px; display: block; }
    .meta-value { font-family: monospace; font-weight: 600; color: #0F172A; word-break: break-all; }
    .score-card {
      background: ${scoreBg};
      border: 2px solid ${scoreBorder};
      border-radius: 12px;
      padding: 20px;
      text-align: center;
      margin-bottom: 24px;
    }
    .score-val {
      font-size: 42px;
      font-weight: 900;
      font-family: monospace;
      color: ${scoreColor};
      line-height: 1;
    }
    .score-badge {
      display: inline-block;
      margin-top: 8px;
      padding: 4px 16px;
      background: ${scoreColor};
      color: #FFFFFF;
      font-weight: 800;
      font-size: 12px;
      border-radius: 20px;
      text-transform: uppercase;
      letter-spacing: 1px;
    }
    .section-title {
      font-size: 14px;
      font-weight: 800;
      color: #0F172A;
      text-transform: uppercase;
      letter-spacing: 0.5px;
      border-bottom: 1px solid #CBD5E1;
      padding-bottom: 6px;
      margin-top: 24px;
      margin-bottom: 12px;
    }
    .reason-item {
      background: #F1F5F9;
      border-left: 4px solid #06B6D4;
      padding: 8px 12px;
      margin-bottom: 6px;
      border-radius: 0 6px 6px 0;
      font-size: 12px;
    }
    table {
      width: 100%;
      border-collapse: collapse;
      margin-top: 8px;
      margin-bottom: 20px;
      font-size: 11px;
    }
    th {
      background: #1E293B;
      color: #FFFFFF;
      text-align: left;
      padding: 8px 10px;
      font-weight: 700;
      text-transform: uppercase;
      font-size: 10px;
    }
    td {
      padding: 8px 10px;
      border-bottom: 1px solid #E2E8F0;
    }
    tr:nth-child(even) { background: #F8FAFC; }
    .badge-passed { color: #059669; font-weight: 700; }
    .badge-warning { color: #D97706; font-weight: 700; }
    .badge-failed { color: #DC2626; font-weight: 700; }
    .disclaimer {
      font-size: 9px;
      color: #94A3B8;
      margin-top: 30px;
      padding-top: 10px;
      border-top: 1px solid #E2E8F0;
      font-style: italic;
    }
    @media print {
      body { -webkit-print-color-adjust: exact; }
    }
  </style>
</head>
<body>
  <div class="header">
    <div class="brand">THREAT<span class="brand-accent">LENS</span></div>
    <div class="subtitle">Multi-Vector Cyber Threat Analysis Security Assessment Report</div>
  </div>

  <div class="score-card">
    <div class="score-val">${result.risk_score} / 100</div>
    <div class="score-badge">${result.classification}</div>
  </div>

  <div class="meta-box">
    <div class="meta-item">
      <span class="meta-label">Target Indicator</span>
      <span class="meta-value">${result.input_value}</span>
    </div>
    <div class="meta-item">
      <span class="meta-label">Indicator Category</span>
      <span class="meta-value">${result.input_type}</span>
    </div>
    <div class="meta-item">
      <span class="meta-label">Report ID</span>
      <span class="meta-value">${result.id}</span>
    </div>
    <div class="meta-item">
      <span class="meta-label">Timestamp (UTC)</span>
      <span class="meta-value">${new Date(result.created_at).toUTCString()}</span>
    </div>
  </div>

  <div class="section-title">Assessment Reasons & Why? Breakdown</div>
  ${result.reasons.map(r => `<div class="reason-item">• ${r}</div>`).join('')}

  <div class="section-title">Threat Intelligence Integrations</div>
  <table>
    <thead>
      <tr>
        <th>Provider</th>
        <th>Status</th>
        <th>Detections</th>
        <th>Summary</th>
      </tr>
    </thead>
    <tbody>
      ${result.threat_intel.map(ti => `
        <tr>
          <td><strong>${ti.provider}</strong></td>
          <td><span class="${ti.status === 'Malicious' ? 'badge-failed' : ti.status === 'Suspicious' ? 'badge-warning' : 'badge-passed'}">${ti.status}</span></td>
          <td>${ti.total_count > 0 ? `${ti.detection_count} / ${ti.total_count}` : 'N/A'}</td>
          <td>${ti.raw_summary}</td>
        </tr>
      `).join('')}
    </tbody>
  </table>

  <div class="section-title">Technical Detection Matrix</div>
  <table>
    <thead>
      <tr>
        <th>Category</th>
        <th>Finding</th>
        <th>Status</th>
        <th style="text-align: right;">Points</th>
      </tr>
    </thead>
    <tbody>
      ${result.findings.map(f => `
        <tr>
          <td><strong>${f.category}</strong></td>
          <td>${f.finding}</td>
          <td><span class="badge-${f.severity}">${f.severity.toUpperCase()}</span></td>
          <td style="text-align: right;"><strong>${f.score_contribution > 0 ? `+${f.score_contribution}` : f.score_contribution}</strong></td>
        </tr>
      `).join('')}
    </tbody>
  </table>

  <div class="disclaimer">
    Disclaimer: This defensive security assessment report is generated automatically by ThreatLens using local static inspection and external threat intelligence indicators. Third-party reputation data may be subject to change.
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
    alert('Please allow popups to export the PDF report.');
  }
}
