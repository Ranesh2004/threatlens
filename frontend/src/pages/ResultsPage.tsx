import React from 'react';
import { ArrowLeft, Download, ShieldCheck, Clock, FileCheck, CheckCircle2, Copy, Check } from 'lucide-react';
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
  const [copied, setCopied] = React.useState(false);

  const handleDownloadPdf = () => {
    exportPdfReport(result);
  };

  const handleCopyTarget = () => {
    navigator.clipboard.writeText(result.input_value);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  return (
    <div className="space-y-8 pb-16 animate-fadeIn">
      
      {/* Top Header & Actions */}
      <div className="flex flex-col sm:flex-row items-start sm:items-center justify-between gap-4 border-b border-slate-800/80 pb-4">
        <button
          onClick={onBack}
          className="flex items-center space-x-2 text-xs font-mono text-slate-400 hover:text-cyan-400 transition-colors cursor-pointer group"
        >
          <ArrowLeft className="w-4 h-4 group-hover:-translate-x-1 transition-transform" />
          <span>Back to Analysis Dashboard</span>
        </button>

        <div className="flex items-center space-x-3 w-full sm:w-auto justify-between sm:justify-end">
          <span className="px-3.5 py-1.5 rounded-full bg-cyan-950/80 border border-cyan-500/40 text-cyan-300 text-xs font-mono font-extrabold flex items-center space-x-2 shadow-lg shadow-cyan-500/10">
            <CheckCircle2 className="w-4 h-4 text-cyan-400" />
            <span>Analysis Complete</span>
          </span>

          <button
            onClick={handleDownloadPdf}
            className="flex items-center space-x-2 px-5 py-2.5 bg-gradient-to-r from-cyan-500 to-blue-600 hover:from-cyan-400 hover:to-blue-500 text-[#0B0F19] font-mono font-black text-xs rounded-xl shadow-lg shadow-cyan-500/25 hover:shadow-cyan-500/40 transition-all cursor-pointer"
          >
            <Download className="w-4 h-4 stroke-[3]" />
            <span>Export PDF Report</span>
          </button>
        </div>
      </div>

      {/* Target Metadata Banner */}
      <div className="glass-panel rounded-3xl p-6 sm:p-8 border border-slate-800 bg-gradient-to-r from-[#111827]/90 via-[#0B0F19]/90 to-[#0F172A]/90 shadow-xl">
        <div className="grid grid-cols-1 md:grid-cols-4 gap-6 font-mono text-xs">
          
          <div className="md:col-span-2">
            <span className="text-slate-500 uppercase tracking-wider block text-[10px] font-bold">Tested Item (Target Indicator)</span>
            <div className="flex items-center space-x-2 mt-1">
              <span className="text-white font-bold text-base sm:text-lg truncate block font-mono" title={result.input_value}>
                {result.input_value}
              </span>
              <button
                onClick={handleCopyTarget}
                className="p-1 rounded bg-slate-800 hover:bg-slate-700 text-slate-400 hover:text-slate-200 transition-colors"
                title="Copy Target"
              >
                {copied ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
              </button>
            </div>
          </div>

          <div>
            <span className="text-slate-500 uppercase tracking-wider block text-[10px] font-bold">Indicator Type</span>
            <span className="px-3 py-1 bg-slate-900 text-cyan-300 rounded-lg font-bold inline-block mt-1 border border-slate-800">
              {result.input_type}
            </span>
          </div>

          <div>
            <span className="text-slate-500 uppercase tracking-wider block text-[10px] font-bold">Timestamp (UTC)</span>
            <span className="text-slate-300 block mt-1 font-semibold">
              {new Date(result.created_at).toLocaleString()}
            </span>
          </div>

        </div>
      </div>

      {/* 1. Visual Circular Risk Score Gauge */}
      <RiskScoreMeter
        score={result.risk_score}
        classification={result.classification}
        contributors={result.score_contributors}
      />

      {/* 2. Plain English Why? & What Should You Do Explanation Section */}
      <ExplanationSection 
        reasons={result.reasons} 
        classification={result.classification} 
      />

      {/* 3. Threat Intelligence Providers Matrix */}
      <ThreatIntelCard threatIntel={result.threat_intel} />

      {/* 4. Categorized Security Checks Matrix */}
      <DetectionMatrix findings={result.findings} />

      {/* 5. Raw Technical Details Accordion */}
      <TechnicalDetailsAccordion details={result.technical_details} />

    </div>
  );
};
