import React from 'react';
import { UniversalAnalyzer } from '../components/UniversalAnalyzer';
import { Shield, Globe, Network, Server, Mail, Hash, FileCode, CheckCircle2 } from 'lucide-react';

interface AnalyzePageProps {
  onAnalyze: (inputValue: string, inputType?: string, file?: File) => void;
  isLoading: boolean;
}

export const AnalyzePage: React.FC<AnalyzePageProps> = ({ onAnalyze, isLoading }) => {
  const capabilities = [
    { title: 'URL Analysis', icon: Globe, desc: 'Structure, HTTPS, redirect depth, entropy, security headers, reputation checks.' },
    { title: 'IP Address Analysis', icon: Network, desc: 'Reverse DNS PTR lookup, ASN, ISP metadata, proxy/VPN exit node detection.' },
    { title: 'Domain Analysis', icon: Server, desc: 'Full DNS records (A, MX, NS, TXT, CNAME), TLS certificate validity & issuer.' },
    { title: 'Email Analysis', icon: Mail, desc: 'Mode A: Address SPF/DMARC lookup. Mode B: .eml header chain & mismatch parsing.' },
    { title: 'Hash Analysis', icon: Hash, desc: 'MD5, SHA-1, SHA-256 threat intelligence signature lookups across VT & URLhaus.' },
    { title: 'File Analysis', icon: FileCode, desc: 'Safe non-executable static analysis: hashes, Shannon entropy, MIME & embedded links.' },
  ];

  return (
    <div className="space-y-8 pb-12">
      
      <div className="text-center space-y-2 max-w-2xl mx-auto">
        <h2 className="text-2xl sm:text-3xl font-bold text-white font-mono">Initiate Threat Analysis</h2>
        <p className="text-xs text-slate-400">Submit any cyber indicator or static file for instant security assessment</p>
      </div>

      <UniversalAnalyzer onAnalyze={onAnalyze} isLoading={isLoading} />

      {/* Capabilities Overview Grid */}
      <div className="pt-6">
        <h3 className="text-xs font-mono font-bold text-slate-400 uppercase tracking-wider mb-4 text-center">Supported Multi-Vector Inspection Capabilities</h3>
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
          {capabilities.map((cap, idx) => {
            const Icon = cap.icon;
            return (
              <div key={idx} className="glass-panel rounded-2xl p-5 border border-slate-800 bg-[#111827]/80 space-y-2">
                <div className="flex items-center space-x-2 text-cyan-400">
                  <Icon className="w-5 h-5" />
                  <h4 className="font-bold text-sm text-slate-200 font-mono">{cap.title}</h4>
                </div>
                <p className="text-xs text-slate-400">{cap.desc}</p>
              </div>
            );
          })}
        </div>
      </div>

    </div>
  );
};
