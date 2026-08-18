import React from 'react';
import { CheckCircle2, AlertTriangle, XCircle, Info } from 'lucide-react';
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
          color: 'text-emerald-400 bg-emerald-950/60 border-emerald-500/30',
          label: 'Passed'
        };
      case 'warning':
        return {
          icon: AlertTriangle,
          color: 'text-amber-400 bg-amber-950/60 border-amber-500/30',
          label: 'Warning'
        };
      case 'failed':
        return {
          icon: XCircle,
          color: 'text-rose-400 bg-rose-950/60 border-rose-500/30',
          label: 'Failed'
        };
      default:
        return {
          icon: Info,
          color: 'text-cyan-400 bg-cyan-950/60 border-cyan-500/30',
          label: 'Info'
        };
    }
  };

  return (
    <div className="glass-panel rounded-2xl p-6 border border-slate-800 bg-[#111827]/80">
      <h3 className="text-lg font-bold text-white tracking-wide mb-4 flex items-center justify-between">
        <span>Technical Detection Checks Matrix</span>
        <span className="text-xs font-mono font-normal text-slate-400">{findings.length} Automated Checks Completed</span>
      </h3>

      <div className="overflow-x-auto">
        <table className="w-full text-left text-xs font-mono">
          <thead className="bg-slate-900/90 text-slate-400 border-b border-slate-800 uppercase tracking-wider">
            <tr>
              <th className="py-3 px-4">Category</th>
              <th className="py-3 px-4">Technical Finding Description</th>
              <th className="py-3 px-4">Status</th>
              <th className="py-3 px-4 text-right">Points</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/60">
            {findings && findings.length > 0 ? (
              findings.map((f, idx) => {
                const badge = getSeverityBadge(f.severity);
                const Icon = badge.icon;
                return (
                  <tr key={idx} className="hover:bg-slate-900/50 transition-colors">
                    <td className="py-3 px-4 font-semibold text-slate-300">{f.category}</td>
                    <td className="py-3 px-4 text-slate-200">{f.finding}</td>
                    <td className="py-3 px-4">
                      <div className={`inline-flex items-center space-x-1 px-2.5 py-0.5 rounded border ${badge.color}`}>
                        <Icon className="w-3 h-3" />
                        <span>{badge.label}</span>
                      </div>
                    </td>
                    <td className="py-3 px-4 text-right font-bold">
                      {f.score_contribution > 0 ? (
                        <span className="text-rose-400">+{f.score_contribution}</span>
                      ) : f.score_contribution < 0 ? (
                        <span className="text-emerald-400">{f.score_contribution}</span>
                      ) : (
                        <span className="text-slate-500">0</span>
                      )}
                    </td>
                  </tr>
                );
              })
            ) : (
              <tr>
                <td colSpan={4} className="py-6 text-center text-slate-500">
                  No technical findings recorded.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
};
