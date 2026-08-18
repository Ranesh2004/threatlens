import React, { useState, useEffect } from 'react';
import { Search, Globe, Network, Server, Mail, Hash, FileCode, Sparkles, Upload, Loader2 } from 'lucide-react';
import { detectInputType } from '../services/api';
import { IndicatorType } from '../types';

interface UniversalAnalyzerProps {
  onAnalyze: (inputValue: string, inputType?: string, file?: File) => void;
  isLoading: boolean;
}

export const UniversalAnalyzer: React.FC<UniversalAnalyzerProps> = ({ onAnalyze, isLoading }) => {
  const [selectedType, setSelectedType] = useState<string>('AUTO');
  const [inputVal, setInputVal] = useState<string>('');
  const [detectedType, setDetectedType] = useState<string>('');
  const [uploadedFile, setUploadedFile] = useState<File | null>(null);

  const tabs = [
    { id: 'AUTO', label: 'Auto Detect', icon: Sparkles },
    { id: 'URL', label: 'URL', icon: Globe },
    { id: 'IP', label: 'IP Address', icon: Network },
    { id: 'Domain', label: 'Domain', icon: Server },
    { id: 'Email', label: 'Email', icon: Mail },
    { id: 'Hash', label: 'Hash', icon: Hash },
    { id: 'File', label: 'File Upload', icon: FileCode },
  ];

  useEffect(() => {
    if (selectedType === 'File' || !inputVal.trim()) {
      setDetectedType('');
      return;
    }

    const timer = setTimeout(async () => {
      const res = await detectInputType(inputVal);
      setDetectedType(res.formatted_type);
    }, 200);

    return () => clearTimeout(timer);
  }, [inputVal, selectedType]);

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (selectedType === 'File') {
      if (uploadedFile) {
        onAnalyze(uploadedFile.name, 'File', uploadedFile);
      }
      return;
    }
    if (!inputVal.trim()) return;
    onAnalyze(inputVal, selectedType === 'AUTO' ? undefined : selectedType);
  };

  const handleSampleClick = (sampleVal: string, sampleType: string) => {
    setInputVal(sampleVal);
    setSelectedType('AUTO');
    onAnalyze(sampleVal, sampleType);
  };

  return (
    <div className="w-full max-w-4xl mx-auto">
      {/* Category Tab Selectors */}
      <div className="flex flex-wrap items-center gap-1.5 p-1.5 bg-slate-900/90 border border-slate-800 rounded-xl mb-4 backdrop-blur-md">
        {tabs.map((tab) => {
          const Icon = tab.icon;
          const isActive = selectedType === tab.id;
          return (
            <button
              key={tab.id}
              type="button"
              onClick={() => {
                setSelectedType(tab.id);
                if (tab.id === 'File') setInputVal('');
              }}
              className={`flex items-center space-x-2 px-3.5 py-2 rounded-lg text-xs font-semibold tracking-wide transition-all ${
                isActive
                  ? 'bg-cyan-500 text-[#0B0F19] shadow-lg shadow-cyan-500/25 font-bold'
                  : 'text-slate-400 hover:text-slate-200 hover:bg-slate-800/60'
              }`}
            >
              <Icon className={`w-3.5 h-3.5 ${isActive ? 'text-[#0B0F19]' : 'text-slate-400'}`} />
              <span>{tab.label}</span>
            </button>
          );
        })}
      </div>

      {/* Main Search Container */}
      <form onSubmit={handleSubmit} className="relative group">
        <div className="glass-panel glass-panel-hover rounded-2xl p-2.5 sm:p-3 flex flex-col sm:flex-row items-center gap-3 border border-slate-800 shadow-2xl bg-[#111827]/80">
          
          {selectedType === 'File' ? (
            <div className="w-full py-6 px-4 border-2 border-dashed border-slate-700 hover:border-cyan-500/60 rounded-xl bg-slate-950/40 text-center cursor-pointer transition-colors relative">
              <input
                type="file"
                onChange={(e) => setUploadedFile(e.target.files?.[0] || null)}
                className="absolute inset-0 w-full h-full opacity-0 cursor-pointer"
              />
              <Upload className="w-8 h-8 mx-auto text-cyan-400 mb-2" />
              <p className="text-sm font-medium text-slate-200">
                {uploadedFile ? uploadedFile.name : 'Click or drop safe file / .eml email for static analysis'}
              </p>
              <p className="text-xs text-slate-500 mt-1">Files are safely analyzed for metadata/entropy and auto-deleted post inspection.</p>
            </div>
          ) : (
            <div className="relative flex-1 w-full">
              <Search className="w-5 h-5 absolute left-4 top-1/2 -translate-y-1/2 text-slate-500 group-focus-within:text-cyan-400 transition-colors" />
              <input
                type="text"
                value={inputVal}
                onChange={(e) => setInputVal(e.target.value)}
                placeholder="Enter URL, IP address, domain, email address, or SHA-256/MD5 hash..."
                className="w-full pl-12 pr-36 py-4 bg-slate-950/60 text-slate-100 placeholder-slate-500 text-sm font-mono rounded-xl border border-slate-800 focus:outline-none focus:border-cyan-500/50 focus:ring-2 focus:ring-cyan-500/20 transition-all"
              />

              {/* Automatic Input Detection Indicator */}
              {detectedType && (
                <div className="absolute right-3 top-1/2 -translate-y-1/2 flex items-center space-x-1.5 px-2.5 py-1 bg-cyan-950/80 border border-cyan-500/40 rounded-lg text-[11px] font-mono font-semibold text-cyan-300 animate-fadeIn">
                  <Sparkles className="w-3 h-3 text-cyan-400 animate-pulse" />
                  <span>{detectedType}</span>
                </div>
              )}
            </div>
          )}

          {/* Primary Analyze Button */}
          <button
            type="submit"
            disabled={isLoading || (selectedType === 'File' ? !uploadedFile : !inputVal.trim())}
            className="w-full sm:w-auto px-7 py-4 bg-gradient-to-r from-cyan-500 to-blue-600 hover:from-cyan-400 hover:to-blue-500 disabled:opacity-50 text-[#0B0F19] font-bold text-sm rounded-xl shadow-lg shadow-cyan-500/25 hover:shadow-cyan-500/40 flex items-center justify-center space-x-2 transition-all duration-200 shrink-0 cursor-pointer"
          >
            {isLoading ? (
              <>
                <Loader2 className="w-4 h-4 animate-spin text-[#0B0F19]" />
                <span>Analyzing...</span>
              </>
            ) : (
              <>
                <Search className="w-4 h-4 stroke-[3]" />
                <span>Analyze</span>
              </>
            )}
          </button>
        </div>
      </form>

      {/* Quick Test Samples Bar */}
      <div className="flex items-center flex-wrap gap-2 mt-4 text-xs text-slate-400 px-1">
        <span className="font-semibold text-slate-500 font-mono">Quick Safe Samples:</span>
        <button
          onClick={() => handleSampleClick('8.8.8.8', 'IPv4')}
          className="px-2.5 py-1 bg-slate-900 hover:bg-slate-800 text-slate-300 rounded border border-slate-800 font-mono text-[11px] transition-colors"
        >
          IP: 8.8.8.8
        </button>
        <button
          onClick={() => handleSampleClick('google.com', 'Domain')}
          className="px-2.5 py-1 bg-slate-900 hover:bg-slate-800 text-slate-300 rounded border border-slate-800 font-mono text-[11px] transition-colors"
        >
          Domain: google.com
        </button>
        <button
          onClick={() => handleSampleClick('http://192.168.1.1/login.php?verify=account', 'URL')}
          className="px-2.5 py-1 bg-slate-900 hover:bg-slate-800 text-slate-300 rounded border border-slate-800 font-mono text-[11px] transition-colors"
        >
          Suspicious URL Pattern
        </button>
        <button
          onClick={() => handleSampleClick('e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855', 'SHA-256')}
          className="px-2.5 py-1 bg-slate-900 hover:bg-slate-800 text-slate-300 rounded border border-slate-800 font-mono text-[11px] transition-colors"
        >
          Empty SHA-256
        </button>
      </div>
    </div>
  );
};
