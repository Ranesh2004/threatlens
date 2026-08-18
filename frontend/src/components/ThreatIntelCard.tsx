import React from 'react';
import { Database, ShieldCheck, AlertTriangle, ShieldAlert, KeyRound, CheckCircle2 } from 'lucide-react';
import { ThreatIntelResult } from '../types';

interface ThreatIntelCardProps {
  threatIntel: ThreatIntelResult[];
}

export const ThreatIntelCard: React.FC<ThreatIntelCardProps> = ({ threatIntel }) => {
  const getBadge = (status: string) => {
    switch (status) {
      case 'Malicious':
        return {
          color: 'text-rose-400 bg-rose-950/80 border-rose-500/50 shadow-sm shadow-rose-500/20',
          dot: 'bg-rose-500 animate-pulse',
          icon: ShieldAlert,
          label: 'DANGEROUS'
        };
      case 'Suspicious':
        return {
          color: 'text-amber-400 bg-amber-950/80 border-amber-500/50 shadow-sm shadow-amber-500/20',
          dot: 'bg-amber-400 animate-pulse',
          icon: AlertTriangle,
          label: 'SUSPICIOUS'
        };
      case 'Clean':
        return {
          color: 'text-emerald-400 bg-emerald-950/80 border-emerald-500/50 shadow-sm shadow-emerald-500/20',
          dot: 'bg-emerald-400',
          icon: ShieldCheck,
          label: 'CLEAN (SAFE)'
        };
      default:
        return {
          color: 'text-slate-400 bg-slate-900 border-slate-700',
          dot: 'bg-slate-500',
          icon: KeyRound,
          label: 'Not Available'
        };
    }
  };

  return (
    <div className="glass-panel rounded-3xl p-6 sm:p-8 border border-slate-800 bg-[#111827]/80 shadow-xl">
      <div className="flex items-center justify-between mb-6">
        <div className="flex items-center space-x-2">
          <Database className="w-5 h-5 text-cyan-400" />
          <h3 className="text-lg font-bold text-white tracking-wide font-mono">Antivirus & Threat Scanner Verdicts</h3>
        </div>
        <span className="text-[10px] font-mono px-2.5 py-1 rounded-full bg-slate-900 text-slate-400 border border-slate-800">
          5 Scanner Networks
        </span>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
        {threatIntel && threatIntel.length > 0 ? (
          threatIntel.map((ti, idx) => {
            const badge = getBadge(ti.status);
            const Icon = badge.icon;
            const pct = ti.total_count > 0 ? Math.round((ti.detection_count / ti.total_count) * 100) : 0;

            return (
              <div
                key={idx}
                className="p-5 rounded-2xl bg-slate-900/90 border border-slate-800/90 hover:border-cyan-500/30 transition-all flex flex-col justify-between space-y-4 group"
              >
                <div className="flex items-center justify-between">
                  <div className="flex items-center space-x-2">
                    <span className={`w-2.5 h-2.5 rounded-full ${badge.dot}`} />
                    <span className="font-bold text-sm text-slate-100 font-mono group-hover:text-cyan-300 transition-colors">
                      {ti.provider}
                    </span>
                  </div>

                  <div className={`flex items-center space-x-1 px-2.5 py-1 rounded-full border text-[10px] font-mono font-black ${badge.color}`}>
                    <Icon className="w-3 h-3" />
                    <span>{badge.label}</span>
                  </div>
                </div>

                {ti.total_count > 0 && (
                  <div>
                    <div className="flex items-center justify-between text-[11px] font-mono text-slate-400 mb-1">
                      <span>Detection Rate</span>
                      <span className="font-bold text-slate-200">{ti.detection_count} / {ti.total_count} ({pct}%)</span>
                    </div>
                    <div className="w-full h-1.5 bg-slate-950 rounded-full overflow-hidden">
                      <div 
                        className={`h-full rounded-full transition-all duration-700 ${ti.status === 'Malicious' ? 'bg-rose-500' : ti.status === 'Suspicious' ? 'bg-amber-400' : 'bg-emerald-400'}`}
                        style={{ width: `${Math.max(pct, ti.status === 'Clean' ? 100 : 5)}%` }}
                      />
                    </div>
                  </div>
                )}

                <p className="text-xs text-slate-400 line-clamp-2 leading-relaxed">
                  {ti.raw_summary}
                </p>
              </div>
            );
          })
        ) : (
          <p className="text-xs text-slate-500 font-mono col-span-3 py-6 text-center">No threat intelligence provider results available.</p>
        )}
      </div>
    </div>
  );
};
