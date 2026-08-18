import React from 'react';
import { Database, ShieldCheck, AlertTriangle, ShieldAlert, KeyRound } from 'lucide-react';
import { ThreatIntelResult } from '../types';

interface ThreatIntelCardProps {
  threatIntel: ThreatIntelResult[];
}

export const ThreatIntelCard: React.FC<ThreatIntelCardProps> = ({ threatIntel }) => {
  const getBadge = (status: string) => {
    switch (status) {
      case 'Malicious':
        return {
          color: 'text-rose-400 bg-rose-950/60 border-rose-500/30',
          icon: ShieldAlert,
          label: 'Malicious'
        };
      case 'Suspicious':
        return {
          color: 'text-amber-400 bg-amber-950/60 border-amber-500/30',
          icon: AlertTriangle,
          label: 'Suspicious'
        };
      case 'Clean':
        return {
          color: 'text-emerald-400 bg-emerald-950/60 border-emerald-500/30',
          icon: ShieldCheck,
          label: 'Clean'
        };
      default:
        return {
          color: 'text-slate-400 bg-slate-900 border-slate-700',
          icon: KeyRound,
          label: 'Not Available'
        };
    }
  };

  return (
    <div className="glass-panel rounded-2xl p-6 border border-slate-800 bg-[#111827]/80">
      <div className="flex items-center space-x-2 mb-4">
        <Database className="w-5 h-5 text-cyan-400" />
        <h3 className="text-lg font-bold text-white tracking-wide">Threat Intelligence Integrations</h3>
      </div>

      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-4">
        {threatIntel && threatIntel.length > 0 ? (
          threatIntel.map((ti, idx) => {
            const badge = getBadge(ti.status);
            const Icon = badge.icon;
            return (
              <div
                key={idx}
                className="p-4 rounded-xl bg-slate-900/80 border border-slate-800 flex flex-col justify-between space-y-3"
              >
                <div className="flex items-center justify-between">
                  <span className="font-bold text-sm text-slate-100 font-mono">{ti.provider}</span>
                  <div className={`flex items-center space-x-1 px-2.5 py-0.5 rounded border text-[11px] font-mono font-semibold ${badge.color}`}>
                    <Icon className="w-3 h-3" />
                    <span>{badge.label}</span>
                  </div>
                </div>

                <div className="text-xs text-slate-400 font-mono">
                  {ti.total_count > 0 ? (
                    <div>Detections: <span className="font-bold text-slate-200">{ti.detection_count} / {ti.total_count}</span></div>
                  ) : null}
                  <p className="mt-1 text-slate-400 text-xs line-clamp-2">{ti.raw_summary}</p>
                </div>
              </div>
            );
          })
        ) : (
          <p className="text-xs text-slate-400 font-mono col-span-3">No threat intelligence providers configured.</p>
        )}
      </div>
    </div>
  );
};
