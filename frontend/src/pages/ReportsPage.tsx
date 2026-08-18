import React, { useEffect, useState } from 'react';
import { FileText, Download, ShieldCheck, ExternalLink } from 'lucide-react';
import { getHistory, getAnalysisById } from '../services/api';
import { exportPdfReport } from '../services/pdfExporter';
import { AnalysisSummary } from '../types';

interface ReportsPageProps {
  onSelectResult: (id: string) => void;
}

export const ReportsPage: React.FC<ReportsPageProps> = ({ onSelectResult }) => {
  const [reports, setReports] = useState<AnalysisSummary[]>([]);

  useEffect(() => {
    getHistory()
      .then(setReports)
      .catch(() => setReports([]));
  }, []);

  const handleDownload = async (id: string) => {
    try {
      const fullReport = await getAnalysisById(id);
      exportPdfReport(fullReport);
    } catch (e) {
      alert('Could not generate PDF report.');
    }
  };

  return (
    <div className="space-y-6 pb-12">
      
      <div>
        <h2 className="text-2xl font-bold text-white tracking-wide font-mono flex items-center space-x-2">
          <FileText className="w-6 h-6 text-cyan-400" />
          <span>Security Assessment Reports</span>
        </h2>
        <p className="text-slate-400 text-xs mt-1">Generate and export official PDF threat analysis documentation</p>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
        {reports && reports.length > 0 ? (
          reports.map((r) => {
            const isHigh = r.classification === 'HIGH RISK';
            const isSuspicious = r.classification === 'SUSPICIOUS';
            return (
              <div
                key={r.id}
                className="glass-panel rounded-2xl p-5 border border-slate-800 bg-[#111827]/80 flex flex-col justify-between space-y-4 hover:border-cyan-500/40 transition-all group"
              >
                <div>
                  <div className="flex items-center justify-between mb-2">
                    <span className="px-2.5 py-0.5 rounded text-[10px] font-mono font-bold bg-slate-800 text-cyan-300 border border-slate-700 uppercase">
                      {r.input_type}
                    </span>
                    <span className={`px-2 py-0.5 rounded text-[10px] font-mono font-bold border ${
                      isHigh ? 'text-rose-400 bg-rose-950/60 border-rose-500/30' :
                      isSuspicious ? 'text-amber-400 bg-amber-950/60 border-amber-500/30' :
                      'text-emerald-400 bg-emerald-950/60 border-emerald-500/30'
                    }`}>
                      {r.classification}
                    </span>
                  </div>

                  <h4 className="font-mono text-sm font-bold text-slate-100 truncate group-hover:text-cyan-400 transition-colors" title={r.input_value}>
                    {r.input_value}
                  </h4>
                  <p className="text-[11px] text-slate-500 font-mono mt-1">
                    Generated: {new Date(r.created_at).toLocaleDateString()}
                  </p>
                </div>

                <div className="flex items-center space-x-2 pt-2 border-t border-slate-800">
                  <button
                    onClick={() => handleDownload(r.id)}
                    className="flex-1 flex items-center justify-center space-x-1.5 py-2 bg-slate-900 hover:bg-slate-800 text-cyan-400 border border-slate-700 rounded-xl text-xs font-mono font-semibold transition-colors cursor-pointer"
                  >
                    <Download className="w-3.5 h-3.5" />
                    <span>Download PDF</span>
                  </button>

                  <button
                    onClick={() => onSelectResult(r.id)}
                    className="p-2 bg-slate-900 hover:bg-slate-800 text-slate-400 hover:text-white border border-slate-700 rounded-xl text-xs transition-colors cursor-pointer"
                    title="View Interactive Report"
                  >
                    <ExternalLink className="w-4 h-4" />
                  </button>
                </div>
              </div>
            );
          })
        ) : (
          <p className="text-xs text-slate-500 font-mono col-span-3 py-12 text-center">No reports available to export.</p>
        )}
      </div>

    </div>
  );
};
