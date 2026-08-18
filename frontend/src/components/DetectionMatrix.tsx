import React from 'react';
import { CheckCircle2, AlertTriangle, XCircle, Info, ShieldCheck } from 'lucide-react';
import { Finding } from '../types';

interface DetectionMatrixProps {
  findings: Finding[];
}

export const DetectionMatrix: React.FC<DetectionMatrixProps> = ({ findings }) => {
  const getSeverityBadge = (severity: string) => {
    switch (severity) {
      case 'passed':
        return {
          icon: CheckCircle2,
          color: 'text-emerald-400 bg-emerald-950/70 border-emerald-500/40',
          label: 'PASSED (SAFE)'
        };
      case 'warning':
        return {
          icon: AlertTriangle,
          color: 'text-amber-400 bg-amber-950/70 border-amber-500/40',
          label: 'WARNING (CHECK)'
        };
      case 'failed':
        return {
          icon: XCircle,
          color: 'text-rose-400 bg-rose-950/70 border-rose-500/40',
          label: 'DANGER (BAD)'
        };
      default:
        return {
          icon: Info,
          color: 'text-cyan-400 bg-cyan-950/70 border-cyan-500/40',
          label: 'INFO'
        };
    }
  };

  // Translate categories to plain English
  const getPlainCategory = (cat: string) => {
    if (cat === 'URL Structure') return 'Web Address Check';
    if (cat === 'IP Classification') return 'Network Address Check';
    if (cat === 'Content Analysis') return 'Scam Keyword Check';
    if (cat === 'DNS Infrastructure') return 'Website Registration Check';
    if (cat === 'TLS Certificate') return 'Security Lock Certificate';
    if (cat === 'Network Anomaly') return 'Connection Safety Check';
    if (cat === 'Hash Signature') return 'File Virus Check';
    return cat;
  };

  return (
    <div className="glass-panel rounded-3xl p-6 sm:p-8 border border-slate-800 bg-[#111827]/80 shadow-xl">
      <div className="flex items-center justify-between mb-6">
        <div className="flex items-center space-x-2">
          <ShieldCheck className="w-5 h-5 text-cyan-400" />
          <h3 className="text-lg font-bold text-white tracking-wide font-mono">Detailed Security Checks Summary</h3>
        </div>
        <span className="text-[10px] font-mono px-2.5 py-1 rounded-full bg-slate-900 text-slate-400 border border-slate-800">
          {findings.length} Automated Checks Completed
        </span>
      </div>

      <div className="overflow-x-auto rounded-2xl border border-slate-800">
        <table className="w-full text-left text-xs font-mono">
          <thead className="bg-slate-900/90 text-slate-400 border-b border-slate-800 uppercase tracking-wider">
            <tr>
              <th className="py-4 px-5">Security Check</th>
              <th className="py-4 px-5">What We Looked For</th>
              <th className="py-4 px-5">Result</th>
              <th className="py-4 px-5 text-right">Impact</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/60 bg-slate-950/40">
            {findings && findings.length > 0 ? (
              findings.map((f, idx) => {
                const badge = getSeverityBadge(f.severity);
                const Icon = badge.icon;
                return (
                  <tr key={idx} className="hover:bg-slate-900/70 transition-colors">
                    <td className="py-4 px-5 font-bold text-cyan-300">
                      {getPlainCategory(f.category)}
                    </td>
                    <td className="py-4 px-5 text-slate-200 leading-relaxed max-w-md">
                      {f.finding}
                    </td>
                    <td className="py-4 px-5">
                      <div className={`inline-flex items-center space-x-1.5 px-3 py-1 rounded-full border text-[10px] font-mono font-black ${badge.color}`}>
                        <Icon className="w-3.5 h-3.5" />
                        <span>{badge.label}</span>
                      </div>
                    </td>
                    <td className="py-4 px-5 text-right font-black">
                      {f.score_contribution > 0 ? (
                        <span className="px-2 py-0.5 rounded bg-rose-950/80 text-rose-400 border border-rose-500/30">
                          +{f.score_contribution} pts
                        </span>
                      ) : f.score_contribution < 0 ? (
                        <span className="px-2 py-0.5 rounded bg-emerald-950/80 text-emerald-400 border border-emerald-500/30">
                          {f.score_contribution} pts
                        </span>
                      ) : (
                        <span className="text-slate-500">0</span>
                      )}
                    </td>
                  </tr>
                );
              })
            ) : (
              <tr>
                <td colSpan={4} className="py-8 text-center text-slate-500 font-mono">
                  No detailed check records available.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
};
