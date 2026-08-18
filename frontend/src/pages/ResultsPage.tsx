import React from 'react';
import { ArrowLeft, Download, Shield, Clock, FileCheck, CheckCircle2 } from 'lucide-react';
import { AnalysisResponse } from '../types';
import { RiskScoreMeter } from '../components/RiskScoreMeter';
import { ExplanationSection } from '../components/ExplanationSection';
import { ThreatIntelCard } from '../components/ThreatIntelCard';
import { DetectionMatrix } from '../components/DetectionMatrix';
import { TechnicalDetailsAccordion } from '../components/TechnicalDetailsAccordion';

import { exportPdfReport } from '../services/pdfExporter';

interface ResultsPageProps {
  result: AnalysisResponse;
  onBack: () => void;
}

export const ResultsPage: React.FC<ResultsPageProps> = ({ result, onBack }) => {
  const handleDownloadPdf = () => {
    exportPdfReport(result);
  };

  return (
    <div className="space-y-8 pb-16 animate-fadeIn">
      
      {/* Back button & Action Header */}
      <div className="flex flex-col sm:flex-row items-start sm:items-center justify-between gap-4 border-b border-slate-800 pb-4">
        <button
          onClick={onBack}
          className="flex items-center space-x-2 text-xs font-mono text-slate-400 hover:text-cyan-400 transition-colors"
        >
          <ArrowLeft className="w-4 h-4" />
          <span>Back to Analysis Dashboard</span>
        </button>

        <div className="flex items-center space-x-3">
          <span className="px-3 py-1 rounded-full bg-cyan-950/80 border border-cyan-500/40 text-cyan-400 text-xs font-mono font-bold flex items-center space-x-1.5">
            <CheckCircle2 className="w-3.5 h-3.5" />
            <span>Analysis Complete</span>
          </span>

          <button
            onClick={handleDownloadPdf}
            className="flex items-center space-x-2 px-4 py-2 bg-slate-900 hover:bg-slate-800 text-slate-100 border border-slate-700 rounded-xl text-xs font-mono font-bold transition-all shadow-md"
          >
            <Download className="w-4 h-4 text-cyan-400" />
            <span>Export PDF Report</span>
          </button>
        </div>
      </div>

      {/* Target Overview Banner */}
      <div className="glass-panel rounded-2xl p-6 border border-slate-800 bg-[#111827]/80">
        <div className="grid grid-cols-1 md:grid-cols-4 gap-4 font-mono text-xs">
          <div>
            <span className="text-slate-500 uppercase tracking-wider block text-[10px]">Target Indicator</span>
            <span className="text-white font-bold text-sm truncate block mt-0.5" title={result.input_value}>{result.input_value}</span>
          </div>
          <div>
            <span className="text-slate-500 uppercase tracking-wider block text-[10px]">Indicator Category</span>
            <span className="px-2 py-0.5 bg-slate-800 text-cyan-300 rounded font-semibold inline-block mt-0.5 border border-slate-700">{result.input_type}</span>
          </div>
          <div>
            <span className="text-slate-500 uppercase tracking-wider block text-[10px]">Timestamp</span>
            <span className="text-slate-300 block mt-0.5">{new Date(result.created_at).toLocaleString()}</span>
          </div>
          <div>
            <span className="text-slate-500 uppercase tracking-wider block text-[10px]">Analysis ID</span>
            <span className="text-slate-400 block mt-0.5 truncate">{result.id}</span>
          </div>
        </div>
      </div>

      {/* 1. Visual Circular Risk Score Gauge */}
      <RiskScoreMeter
        score={result.risk_score}
        classification={result.classification}
        contributors={result.score_contributors}
      />

      {/* 2. Plain English Why? Explanation Section */}
      <ExplanationSection reasons={result.reasons} classification={result.classification} />

      {/* 3. Threat Intelligence Providers Matrix */}
      <ThreatIntelCard threatIntel={result.threat_intel} />

      {/* 4. Detection Matrix */}
      <DetectionMatrix findings={result.findings} />

      {/* 5. Technical Details Tree */}
      <TechnicalDetailsAccordion details={result.technical_details} />

    </div>
  );
};
