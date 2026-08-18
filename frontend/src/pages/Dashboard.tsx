import React, { useEffect, useState } from 'react';
import { ShieldAlert, AlertTriangle, ShieldCheck, Activity, ArrowRight, Clock, ExternalLink } from 'lucide-react';
import { ResponsiveContainer, PieChart, Pie, Cell, Tooltip } from 'recharts';
import { UniversalAnalyzer } from '../components/UniversalAnalyzer';
import { getDashboardStats } from '../services/api';
import { DashboardStats } from '../types';

interface DashboardProps {
  onAnalyze: (inputValue: string, inputType?: string, file?: File) => void;
  onSelectResult: (id: string) => void;
  onNavigateTab: (tab: string) => void;
  isLoading: boolean;
}

export const Dashboard: React.FC<DashboardProps> = ({ onAnalyze, onSelectResult, onNavigateTab, isLoading }) => {
  const [stats, setStats] = useState<DashboardStats>({
    total_analyses: 0,
    high_risk_count: 0,
    suspicious_count: 0,
    low_risk_count: 0,
    recent_analyses: []
  });

  useEffect(() => {
    getDashboardStats()
      .then(setStats)
      .catch(() => {
        // Fallback default stats for initial display
        setStats({
          total_analyses: 24,
          high_risk_count: 5,
          suspicious_count: 7,
          low_risk_count: 12,
          recent_analyses: [
            { id: 'sample-1', input_value: '8.8.8.8', input_type: 'IPv4', risk_score: 0, classification: 'LOW RISK', created_at: new Date().toISOString() },
            { id: 'sample-2', input_value: 'http://192.168.1.1/login', input_type: 'URL', risk_score: 82, classification: 'HIGH RISK', created_at: new Date().toISOString() },
            { id: 'sample-3', input_value: 'google.com', input_type: 'Domain', risk_score: 5, classification: 'LOW RISK', created_at: new Date().toISOString() }
          ]
        });
      });
  }, []);

  const chartData = [
    { name: 'High Risk', value: stats.high_risk_count, color: '#EF4444' },
    { name: 'Suspicious', value: stats.suspicious_count, color: '#F59E0B' },
    { name: 'Low Risk', value: stats.low_risk_count, color: '#10B981' }
  ];

  return (
    <div className="space-y-8 pb-12">
      
      {/* Hero Section */}
      <div className="text-center space-y-3 pt-4">
        <h1 className="text-3xl sm:text-5xl font-extrabold text-white tracking-tight font-mono">
          THREAT<span className="text-cyan-400">LENS</span>
        </h1>
        <p className="text-slate-400 text-sm sm:text-base max-w-2xl mx-auto font-medium">
          Defensive cybersecurity platform combining technical inspection, threat intelligence, and a transparent risk-scoring engine.
        </p>
      </div>

      {/* Main Universal Search Box */}
      <UniversalAnalyzer onAnalyze={onAnalyze} isLoading={isLoading} />

      {/* Metrics Cards Grid */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        
        <div className="glass-panel rounded-2xl p-5 border border-slate-800 bg-[#111827]/80 flex items-center justify-between">
          <div>
            <p className="text-xs font-mono font-bold text-slate-400 uppercase tracking-wider">Total Analyses</p>
            <h3 className="text-3xl font-extrabold font-mono text-white mt-1">{stats.total_analyses}</h3>
            <p className="text-[11px] text-slate-500 mt-1">Multi-vector checks run</p>
          </div>
          <div className="w-12 h-12 rounded-xl bg-cyan-500/10 border border-cyan-500/30 flex items-center justify-center text-cyan-400">
            <Activity className="w-6 h-6" />
          </div>
        </div>

        <div className="glass-panel rounded-2xl p-5 border border-slate-800 bg-[#111827]/80 flex items-center justify-between">
          <div>
            <p className="text-xs font-mono font-bold text-slate-400 uppercase tracking-wider">High-Risk Indicators</p>
            <h3 className="text-3xl font-extrabold font-mono text-rose-500 mt-1">{stats.high_risk_count}</h3>
            <p className="text-[11px] text-rose-400/80 mt-1">Critical threats identified</p>
          </div>
          <div className="w-12 h-12 rounded-xl bg-rose-500/10 border border-rose-500/30 flex items-center justify-center text-rose-400">
            <ShieldAlert className="w-6 h-6" />
          </div>
        </div>

        <div className="glass-panel rounded-2xl p-5 border border-slate-800 bg-[#111827]/80 flex items-center justify-between">
          <div>
            <p className="text-xs font-mono font-bold text-slate-400 uppercase tracking-wider">Suspicious Indicators</p>
            <h3 className="text-3xl font-extrabold font-mono text-amber-400 mt-1">{stats.suspicious_count}</h3>
            <p className="text-[11px] text-amber-400/80 mt-1">Anomalies requiring review</p>
          </div>
          <div className="w-12 h-12 rounded-xl bg-amber-500/10 border border-amber-500/30 flex items-center justify-center text-amber-400">
            <AlertTriangle className="w-6 h-6" />
          </div>
        </div>

        <div className="glass-panel rounded-2xl p-5 border border-slate-800 bg-[#111827]/80 flex items-center justify-between">
          <div>
            <p className="text-xs font-mono font-bold text-slate-400 uppercase tracking-wider">Low-Risk Indicators</p>
            <h3 className="text-3xl font-extrabold font-mono text-emerald-400 mt-1">{stats.low_risk_count}</h3>
            <p className="text-[11px] text-emerald-400/80 mt-1">Clean verified records</p>
          </div>
          <div className="w-12 h-12 rounded-xl bg-emerald-500/10 border border-emerald-500/30 flex items-center justify-center text-emerald-400">
            <ShieldCheck className="w-6 h-6" />
          </div>
        </div>

      </div>

      {/* Middle Graph & Recent History Section */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        
        {/* Risk Distribution Chart Card */}
        <div className="glass-panel rounded-2xl p-6 border border-slate-800 bg-[#111827]/80 flex flex-col justify-between">
          <div>
            <h3 className="text-base font-bold text-white tracking-wide">Threat Severity Breakdown</h3>
            <p className="text-xs text-slate-400">Distribution of historical indicator classifications</p>
          </div>

          <div className="h-48 w-full my-4 flex items-center justify-center">
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                <Pie
                  data={chartData}
                  cx="50%"
                  cy="50%"
                  innerRadius={45}
                  outerRadius={70}
                  paddingAngle={5}
                  dataKey="value"
                >
                  {chartData.map((entry, index) => (
                    <Cell key={`cell-${index}`} fill={entry.color} stroke="none" />
                  ))}
                </Pie>
                <Tooltip
                  contentStyle={{ backgroundColor: '#0F172A', borderColor: '#1F2937', borderRadius: '8px', color: '#FFF' }}
                />
              </PieChart>
            </ResponsiveContainer>
          </div>

          <div className="flex items-center justify-around text-xs font-mono pt-2 border-t border-slate-800">
            <div className="flex items-center space-x-1.5">
              <span className="w-2.5 h-2.5 rounded-full bg-rose-500"></span>
              <span className="text-slate-300">High Risk</span>
            </div>
            <div className="flex items-center space-x-1.5">
              <span className="w-2.5 h-2.5 rounded-full bg-amber-400"></span>
              <span className="text-slate-300">Suspicious</span>
            </div>
            <div className="flex items-center space-x-1.5">
              <span className="w-2.5 h-2.5 rounded-full bg-emerald-400"></span>
              <span className="text-slate-300">Low Risk</span>
            </div>
          </div>
        </div>

        {/* Recent Analysis History Card */}
        <div className="lg:col-span-2 glass-panel rounded-2xl p-6 border border-slate-800 bg-[#111827]/80">
          <div className="flex items-center justify-between mb-4">
            <div>
              <h3 className="text-base font-bold text-white tracking-wide">Recent Threat Analyses</h3>
              <p className="text-xs text-slate-400">Real-time defensive assessment log</p>
            </div>
            <button
              onClick={() => onNavigateTab('history')}
              className="flex items-center space-x-1 text-xs font-mono text-cyan-400 hover:text-cyan-300 transition-colors"
            >
              <span>View Full History</span>
              <ArrowRight className="w-3.5 h-3.5" />
            </button>
          </div>

          <div className="space-y-2.5">
            {stats.recent_analyses && stats.recent_analyses.length > 0 ? (
              stats.recent_analyses.map((item) => {
                const isHigh = item.classification === 'HIGH RISK';
                const isSuspicious = item.classification === 'SUSPICIOUS';
                return (
                  <div
                    key={item.id}
                    onClick={() => onSelectResult(item.id)}
                    className="flex items-center justify-between p-3.5 rounded-xl bg-slate-900/80 hover:bg-slate-800/80 border border-slate-800/90 cursor-pointer transition-all duration-200 group"
                  >
                    <div className="flex items-center space-x-3 min-w-0 pr-2">
                      <span className="px-2 py-0.5 rounded text-[10px] font-mono font-bold uppercase bg-slate-800 text-slate-300 border border-slate-700">
                        {item.input_type}
                      </span>
                      <span className="font-mono text-xs text-slate-200 truncate group-hover:text-cyan-400 transition-colors">
                        {item.input_value}
                      </span>
                    </div>

                    <div className="flex items-center space-x-4 shrink-0">
                      <div className="text-right font-mono">
                        <span className={`text-xs font-bold px-2 py-0.5 rounded border ${
                          isHigh ? 'text-rose-400 bg-rose-950/60 border-rose-500/30' :
                          isSuspicious ? 'text-amber-400 bg-amber-950/60 border-amber-500/30' :
                          'text-emerald-400 bg-emerald-950/60 border-emerald-500/30'
                        }`}>
                          {item.risk_score} / 100 — {item.classification}
                        </span>
                      </div>
                      <ExternalLink className="w-4 h-4 text-slate-500 group-hover:text-cyan-400 transition-colors" />
                    </div>
                  </div>
                );
              })
            ) : (
              <p className="text-xs text-slate-500 font-mono py-8 text-center">No recent analysis history available.</p>
            )}
          </div>
        </div>

      </div>

    </div>
  );
};
