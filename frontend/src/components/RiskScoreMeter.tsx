import React from 'react';
import { ShieldCheck, AlertTriangle, ShieldAlert } from 'lucide-react';
import { ScoreContributor } from '../types';

interface RiskScoreMeterProps {
  score: number;
  classification: 'LOW RISK' | 'SUSPICIOUS' | 'HIGH RISK';
  contributors: ScoreContributor[];
}

export const RiskScoreMeter: React.FC<RiskScoreMeterProps> = ({ score, classification, contributors }) => {
  const getTheme = () => {
    if (classification === 'HIGH RISK') {
      return {
        color: 'text-rose-500',
        bg: 'bg-rose-500/10',
        border: 'border-rose-500/30',
        stroke: '#EF4444',
        icon: ShieldAlert,
        glow: 'shadow-rose-500/20'
      };
    }
    if (classification === 'SUSPICIOUS') {
      return {
        color: 'text-amber-400',
        bg: 'bg-amber-400/10',
        border: 'border-amber-400/30',
        stroke: '#F59E0B',
        icon: AlertTriangle,
        glow: 'shadow-amber-400/20'
      };
    }
    return {
      color: 'text-emerald-400',
      bg: 'bg-emerald-400/10',
      border: 'border-emerald-400/30',
      stroke: '#10B981',
      icon: ShieldCheck,
      glow: 'shadow-emerald-400/20'
    };
  };

  const theme = getTheme();
  const Icon = theme.icon;

  const radius = 64;
  const circumference = 2 * Math.PI * radius;
  const strokeDashoffset = circumference - (score / 100) * circumference;

  return (
    <div className="glass-panel rounded-2xl p-6 border border-slate-800 bg-[#111827]/80 flex flex-col md:flex-row items-center justify-between gap-8">
      
      {/* Gauge and Classification */}
      <div className="flex flex-col items-center justify-center text-center">
        <div className="relative w-44 h-44 flex items-center justify-center">
          <svg className="w-full h-full transform -rotate-90">
            <circle
              cx="88"
              cy="88"
              r={radius}
              className="stroke-slate-800"
              strokeWidth="12"
              fill="transparent"
            />
            <circle
              cx="88"
              cy="88"
              r={radius}
              stroke={theme.stroke}
              strokeWidth="12"
              strokeDasharray={circumference}
              strokeDashoffset={strokeDashoffset}
              strokeLinecap="round"
              fill="transparent"
              className="transition-all duration-1000 ease-out"
            />
          </svg>
          <div className="absolute inset-0 flex flex-col items-center justify-center">
            <span className="text-4xl font-extrabold font-mono text-white tracking-tight">{score}</span>
            <span className="text-xs text-slate-400 font-mono">/ 100</span>
          </div>
        </div>

        <div className={`mt-3 flex items-center space-x-2 px-4 py-1.5 rounded-full border ${theme.bg} ${theme.border} ${theme.color} shadow-lg ${theme.glow}`}>
          <Icon className="w-4 h-4" />
          <span className="text-xs font-bold font-mono tracking-wider uppercase">{classification}</span>
        </div>
      </div>

      {/* Score Contributors Breakdown */}
      <div className="flex-1 w-full border-t md:border-t-0 md:border-l border-slate-800 pt-6 md:pt-0 md:pl-8">
        <h4 className="text-xs font-mono font-bold text-slate-400 tracking-wider uppercase mb-3 flex items-center justify-between">
          <span>Score Contributors</span>
          <span className="text-[10px] text-slate-500 font-normal">Transparent Factor Model</span>
        </h4>

        <div className="space-y-2 max-h-48 overflow-y-auto pr-1">
          {contributors && contributors.length > 0 ? (
            contributors.map((c, idx) => {
              const isPositive = c.score > 0;
              return (
                <div
                  key={idx}
                  className="flex items-center justify-between p-2.5 rounded-lg bg-slate-900/70 border border-slate-800/80 text-xs font-mono"
                >
                  <span className="text-slate-300 truncate pr-2">{c.factor}</span>
                  <span className={`px-2 py-0.5 rounded font-bold ${
                    isPositive ? 'bg-rose-950/60 text-rose-400 border border-rose-500/30' : 'bg-emerald-950/60 text-emerald-400 border border-emerald-500/30'
                  }`}>
                    {isPositive ? `+${c.score}` : `${c.score}`}
                  </span>
                </div>
              );
            })
          ) : (
            <p className="text-xs text-slate-500 font-mono">No factor adjustments applied.</p>
          )}
        </div>
      </div>

    </div>
  );
};
