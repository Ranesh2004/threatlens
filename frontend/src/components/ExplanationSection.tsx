import React from 'react';
import { HelpCircle, AlertCircle } from 'lucide-react';

interface ExplanationSectionProps {
  reasons: string[];
}

export const ExplanationSection: React.FC<ExplanationSectionProps> = ({ reasons }) => {
  return (
    <div className="glass-panel rounded-2xl p-6 border border-slate-800 bg-[#111827]/80">
      <div className="flex items-center space-x-2 mb-4">
        <HelpCircle className="w-5 h-5 text-cyan-400" />
        <h3 className="text-lg font-bold text-white tracking-wide">Why? — Analysis Explanation</h3>
      </div>

      <p className="text-xs text-slate-400 mb-4">
        ThreatLens provides explainable security assessments detailing specific structural, technical, and reputation reasons for the assigned risk classification.
      </p>

      <div className="space-y-2.5">
        {reasons && reasons.length > 0 ? (
          reasons.map((reason, index) => (
            <div
              key={index}
              className="flex items-start space-x-3 p-3 rounded-xl bg-slate-900/80 border border-slate-800 text-sm text-slate-200"
            >
              <AlertCircle className="w-4 h-4 text-cyan-400 shrink-0 mt-0.5" />
              <span>{reason}</span>
            </div>
          ))
        ) : (
          <div className="p-4 rounded-xl bg-slate-900/60 border border-slate-800 text-sm text-slate-400 text-center font-mono">
            No active threat indicators or warning flags identified for this target.
          </div>
        )}
      </div>
    </div>
  );
};
