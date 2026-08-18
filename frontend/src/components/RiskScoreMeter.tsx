import React from 'react';
import { ShieldCheck, AlertTriangle, ShieldAlert, Sparkles, TrendingUp, AlertOctagon } from 'lucide-react';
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
        color: 'text-rose-400',
        gradientStart: '#F43F5E',
        gradientEnd: '#E11D48',
        bg: 'bg-rose-950/40',
        border: 'border-rose-500/40',
        glow: 'shadow-rose-500/20 glow-red',
        badgeBg: 'bg-gradient-to-r from-rose-600 to-red-600 text-white',
        icon: ShieldAlert,
        statusText: 'DANGEROUS — THREAT DETECTED'
      };
    }
    if (classification === 'SUSPICIOUS') {
      return {
        color: 'text-amber-400',
        gradientStart: '#F59E0B',
        gradientEnd: '#D97706',
        bg: 'bg-amber-950/40',
        border: 'border-amber-500/40',
        glow: 'shadow-amber-500/20 glow-amber',
        badgeBg: 'bg-gradient-to-r from-amber-500 to-yellow-600 text-slate-950',
        icon: AlertTriangle,
        statusText: 'SUSPICIOUS — USE CAUTION'
      };
    }
    return {
      color: 'text-emerald-400',
      gradientStart: '#10B981',
      gradientEnd: '#059669',
      bg: 'bg-emerald-950/40',
      border: 'border-emerald-500/40',
      glow: 'shadow-emerald-500/20 glow-emerald',
      badgeBg: 'bg-gradient-to-r from-emerald-500 to-teal-600 text-slate-950',
      icon: ShieldCheck,
      statusText: 'SAFE — VERIFIED CLEAN'
    };
  };

  const theme = getTheme();
  const Icon = theme.icon;

  const radius = 72;
  const circumference = 2 * Math.PI * radius;
  const strokeDashoffset = circumference - (score / 100) * circumference;

  return (
    <div className={`glass-panel rounded-3xl p-6 sm:p-8 border ${theme.border} bg-gradient-to-b from-[#111827]/90 via-[#0B0F19]/90 to-[#070A12]/90 shadow-2xl relative overflow-hidden group`}>
      
      {/* Background Radial Glow Effect */}
      <div 
        className="absolute -top-24 -left-24 w-72 h-72 rounded-full opacity-25 blur-3xl pointer-events-none transition-all duration-700 group-hover:opacity-40"
        style={{ background: theme.gradientStart }}
      />
      <div 
        className="absolute -bottom-24 -right-24 w-72 h-72 rounded-full opacity-20 blur-3xl pointer-events-none transition-all duration-700 group-hover:opacity-35"
        style={{ background: theme.gradientEnd }}
      />

      <div className="relative z-10 flex flex-col lg:flex-row items-center justify-between gap-8 sm:gap-12">
        
        {/* Animated Circular Gauge Ring */}
        <div className="flex flex-col items-center justify-center shrink-0">
          <div className="relative w-52 h-52 flex items-center justify-center">
            <svg className="w-full h-full transform -rotate-90">
              <defs>
                <linearGradient id={`gaugeGradient-${score}`} x1="0%" y1="0%" x2="100%" y2="100%">
                  <stop offset="0%" stopColor={theme.gradientStart} />
                  <stop offset="100%" stopColor={theme.gradientEnd} />
                </linearGradient>
                <filter id="glow">
                  <feGaussianBlur stdDeviation="3" result="coloredBlur"/>
                  <feMerge>
                    <feMergeNode in="coloredBlur"/>
                    <feMergeNode in="SourceGraphic"/>
                  </feMerge>
                </filter>
              </defs>

              {/* Background Track */}
              <circle
                cx="104"
                cy="104"
                r={radius}
                className="stroke-slate-800/80"
                strokeWidth="14"
                fill="transparent"
              />
              {/* Progress Ring */}
              <circle
                cx="104"
                cy="104"
                r={radius}
                stroke={`url(#gaugeGradient-${score})`}
                strokeWidth="14"
                strokeDasharray={circumference}
                strokeDashoffset={strokeDashoffset}
                strokeLinecap="round"
                fill="transparent"
                filter="url(#glow)"
                className="transition-all duration-1000 ease-out"
              />
            </svg>

            {/* Inner Ring Text */}
            <div className="absolute inset-0 flex flex-col items-center justify-center text-center">
              <span className={`text-5xl font-extrabold font-mono tracking-tight drop-shadow-md ${theme.color}`}>
                {score}
              </span>
              <span className="text-xs font-mono font-bold text-slate-400 tracking-wider mt-0.5">SCORE / 100</span>
            </div>
          </div>

          {/* Glowing Status Badge */}
          <div className={`mt-4 px-5 py-2 rounded-full font-mono font-black text-xs tracking-wider uppercase shadow-lg ${theme.badgeBg} flex items-center space-x-2 border border-white/20`}>
            <Icon className="w-4 h-4 stroke-[2.5]" />
            <span>{classification}</span>
          </div>
        </div>

        {/* Score Contributors Breakdown List */}
        <div className="flex-1 w-full border-t lg:border-t-0 lg:border-l border-slate-800/80 pt-6 lg:pt-0 lg:pl-10">
          <div className="flex items-center justify-between mb-4">
            <div className="flex items-center space-x-2">
              <Sparkles className="w-4 h-4 text-cyan-400" />
              <h4 className="text-xs font-mono font-bold text-slate-300 tracking-wider uppercase">
                Transparent Risk Scoring Factors
              </h4>
            </div>
            <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-slate-900 border border-slate-800 text-slate-400">
              Factor Weighting Engine
            </span>
          </div>

          <div className="space-y-2.5 max-h-56 overflow-y-auto pr-1">
            {contributors && contributors.length > 0 ? (
              contributors.map((c, idx) => {
                const isPositive = c.score > 0;
                return (
                  <div
                    key={idx}
                    className="flex items-center justify-between p-3 rounded-xl bg-slate-900/80 hover:bg-slate-800/80 border border-slate-800/90 text-xs font-mono transition-all group/item"
                  >
                    <div className="flex items-center space-x-2.5 min-w-0">
                      <span className={`w-2 h-2 rounded-full shrink-0 ${isPositive ? 'bg-rose-500 shadow-sm shadow-rose-500' : 'bg-emerald-400 shadow-sm shadow-emerald-400'}`} />
                      <span className="text-slate-200 font-medium truncate group-hover/item:text-cyan-300 transition-colors">
                        {c.factor}
                      </span>
                    </div>

                    <span className={`px-2.5 py-1 rounded-lg font-bold shrink-0 shadow-sm ${
                      isPositive 
                        ? 'bg-rose-950/80 text-rose-400 border border-rose-500/40' 
                        : 'bg-emerald-950/80 text-emerald-400 border border-emerald-500/40'
                    }`}>
                      {isPositive ? `+${c.score}` : `${c.score}`} pts
                    </span>
                  </div>
                );
              })
            ) : (
              <div className="p-4 rounded-xl bg-slate-900/50 border border-slate-800 text-center text-xs text-slate-500 font-mono">
                No weighted factor adjustments applied.
              </div>
            )}
          </div>
        </div>

      </div>
    </div>
  );
};
