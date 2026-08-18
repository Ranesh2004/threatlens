import React, { useState, useEffect } from 'react';
import { Search, Filter, History as HistoryIcon, Calendar, ArrowUpDown, ChevronRight } from 'lucide-react';
import { getHistory } from '../services/api';
import { AnalysisSummary } from '../types';

interface HistoryPageProps {
  onSelectResult: (id: string) => void;
}

export const HistoryPage: React.FC<HistoryPageProps> = ({ onSelectResult }) => {
  const [history, setHistory] = useState<AnalysisSummary[]>([]);
  const [search, setSearch] = useState('');
  const [selectedType, setSelectedType] = useState('ALL');
  const [selectedRisk, setSelectedRisk] = useState('ALL');
  const [loading, setLoading] = useState(true);

  const fetchHistoryData = () => {
    setLoading(true);
    getHistory(search, selectedType, selectedRisk)
      .then(setHistory)
      .catch(() => setHistory([]))
      .finally(() => setLoading(false));
  };

  useEffect(() => {
    fetchHistoryData();
  }, [selectedType, selectedRisk]);

  const handleSearchSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    fetchHistoryData();
  };

  return (
    <div className="space-y-6 pb-12">
      
      <div>
        <h2 className="text-2xl font-bold text-white tracking-wide font-mono flex items-center space-x-2">
          <HistoryIcon className="w-6 h-6 text-cyan-400" />
          <span>Analysis History</span>
        </h2>
        <p className="text-slate-400 text-xs mt-1">Search, filter, and inspect past multi-vector threat assessments</p>
      </div>

      {/* Filter and Search Bar */}
      <form onSubmit={handleSearchSubmit} className="glass-panel rounded-2xl p-4 border border-slate-800 bg-[#111827]/80 flex flex-col md:flex-row gap-4 items-center">
        <div className="relative flex-1 w-full">
          <Search className="w-4 h-4 absolute left-3.5 top-1/2 -translate-y-1/2 text-slate-500" />
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search indicator history (IP, domain, URL, hash)..."
            className="w-full pl-10 pr-4 py-2.5 bg-slate-950/60 text-slate-100 placeholder-slate-500 text-xs font-mono rounded-xl border border-slate-800 focus:outline-none focus:border-cyan-500/50"
          />
        </div>

        <div className="flex flex-wrap items-center gap-3 w-full md:w-auto">
          {/* Indicator Type Filter */}
          <select
            value={selectedType}
            onChange={(e) => setSelectedType(e.target.value)}
            className="px-3 py-2.5 bg-slate-950/80 text-slate-200 border border-slate-800 rounded-xl text-xs font-mono focus:outline-none"
          >
            <option value="ALL">All Types</option>
            <option value="URL">URL</option>
            <option value="IPv4">IPv4</option>
            <option value="IPv6">IPv6</option>
            <option value="Domain">Domain</option>
            <option value="Email">Email</option>
            <option value="SHA-256">SHA-256</option>
            <option value="MD5">MD5</option>
            <option value="File">File</option>
          </select>

          {/* Risk Level Filter */}
          <select
            value={selectedRisk}
            onChange={(e) => setSelectedRisk(e.target.value)}
            className="px-3 py-2.5 bg-slate-950/80 text-slate-200 border border-slate-800 rounded-xl text-xs font-mono focus:outline-none"
          >
            <option value="ALL">All Risk Levels</option>
            <option value="HIGH RISK">HIGH RISK</option>
            <option value="SUSPICIOUS">SUSPICIOUS</option>
            <option value="LOW RISK">LOW RISK</option>
          </select>

          <button
            type="submit"
            className="px-4 py-2.5 bg-cyan-500 hover:bg-cyan-400 text-[#0B0F19] font-bold text-xs rounded-xl font-mono transition-colors"
          >
            Filter
          </button>
        </div>
      </form>

      {/* History Data Table */}
      <div className="glass-panel rounded-2xl border border-slate-800 bg-[#111827]/80 overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs font-mono">
            <thead className="bg-slate-900/90 text-slate-400 border-b border-slate-800 uppercase tracking-wider">
              <tr>
                <th className="py-3.5 px-5">Date / Time</th>
                <th className="py-3.5 px-5">Indicator Target</th>
                <th className="py-3.5 px-5">Type</th>
                <th className="py-3.5 px-5">Risk Score</th>
                <th className="py-3.5 px-5">Classification</th>
                <th className="py-3.5 px-5 text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60">
              {loading ? (
                <tr>
                  <td colSpan={6} className="py-8 text-center text-slate-500 font-mono">
                    Loading historical analysis logs...
                  </td>
                </tr>
              ) : history && history.length > 0 ? (
                history.map((row) => {
                  const isHigh = row.classification === 'HIGH RISK';
                  const isSuspicious = row.classification === 'SUSPICIOUS';
                  return (
                    <tr
                      key={row.id}
                      onClick={() => onSelectResult(row.id)}
                      className="hover:bg-slate-900/60 cursor-pointer transition-colors group"
                    >
                      <td className="py-3.5 px-5 text-slate-400 whitespace-nowrap">
                        {new Date(row.created_at).toLocaleString()}
                      </td>
                      <td className="py-3.5 px-5 text-slate-100 font-bold max-w-xs truncate group-hover:text-cyan-400 transition-colors">
                        {row.input_value}
                      </td>
                      <td className="py-3.5 px-5">
                        <span className="px-2 py-0.5 rounded text-[10px] bg-slate-800 text-slate-300 border border-slate-700">
                          {row.input_type}
                        </span>
                      </td>
                      <td className="py-3.5 px-5 font-bold text-slate-200">
                        {row.risk_score} / 100
                      </td>
                      <td className="py-3.5 px-5">
                        <span className={`px-2.5 py-0.5 rounded text-[10px] font-bold border ${
                          isHigh ? 'text-rose-400 bg-rose-950/60 border-rose-500/30' :
                          isSuspicious ? 'text-amber-400 bg-amber-950/60 border-amber-500/30' :
                          'text-emerald-400 bg-emerald-950/60 border-emerald-500/30'
                        }`}>
                          {row.classification}
                        </span>
                      </td>
                      <td className="py-3.5 px-5 text-right">
                        <ChevronRight className="w-4 h-4 text-slate-500 group-hover:text-cyan-400 inline-block transition-colors" />
                      </td>
                    </tr>
                  );
                })
              ) : (
                <tr>
                  <td colSpan={6} className="py-12 text-center text-slate-500 font-mono">
                    No matching threat analysis records found.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>

    </div>
  );
};
