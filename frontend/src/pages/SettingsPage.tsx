import React, { useState } from 'react';
import { Settings, Key, ShieldAlert, CheckCircle2, Save } from 'lucide-react';
import { updateApiKeys } from '../services/api';

export const SettingsPage: React.FC = () => {
  const [virustotalKey, setVirustotalKey] = useState('');
  const [abuseipdbKey, setAbuseipdbKey] = useState('');
  const [googleKey, setGoogleKey] = useState('');
  const [otxKey, setOtxKey] = useState('');
  const [message, setMessage] = useState<{ text: string; type: 'success' | 'error' } | null>(null);
  const [isSaving, setIsSaving] = useState(false);

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    setIsSaving(true);
    setMessage(null);
    try {
      await updateApiKeys({
        virustotal_api_key: virustotalKey || undefined,
        abuseipdb_api_key: abuseipdbKey || undefined,
        google_safe_browsing_api_key: googleKey || undefined,
        otx_api_key: otxKey || undefined
      });
      setMessage({ text: 'Threat Intelligence API keys saved successfully!', type: 'success' });
    } catch (err) {
      setMessage({ text: 'Failed to update API key settings.', type: 'error' });
    } finally {
      setIsSaving(false);
    }
  };

  return (
    <div className="space-y-6 pb-12 max-w-4xl mx-auto">
      
      <div>
        <h2 className="text-2xl font-bold text-white tracking-wide font-mono flex items-center space-x-2">
          <Settings className="w-6 h-6 text-cyan-400" />
          <span>Platform Settings & API Configurations</span>
        </h2>
        <p className="text-slate-400 text-xs mt-1">Configure threat intelligence API credentials safely</p>
      </div>

      {/* Safety Banner */}
      <div className="glass-panel rounded-2xl p-4 border border-cyan-500/30 bg-cyan-950/20 flex items-start space-x-3 text-xs text-cyan-200 font-mono">
        <CheckCircle2 className="w-5 h-5 text-cyan-400 shrink-0 mt-0.5" />
        <div>
          <p className="font-bold text-cyan-300">Graceful Intelligence Fallback Guarantee</p>
          <p className="mt-0.5 text-slate-300">
            If any API key is unavailable, ThreatLens automatically executes deep local technical analysis and marks external checks as <span className="text-cyan-400 font-bold">"Not Available"</span> without crashing.
          </p>
        </div>
      </div>

      {message && (
        <div className={`p-4 rounded-xl text-xs font-mono font-semibold border ${
          message.type === 'success' ? 'bg-emerald-950/80 text-emerald-300 border-emerald-500/40' : 'bg-rose-950/80 text-rose-300 border-rose-500/40'
        }`}>
          {message.text}
        </div>
      )}

      <form onSubmit={handleSave} className="glass-panel rounded-2xl p-6 border border-slate-800 bg-[#111827]/80 space-y-6">
        
        <div className="space-y-4">
          <h3 className="text-sm font-mono font-bold text-slate-300 uppercase tracking-wider flex items-center space-x-2">
            <Key className="w-4 h-4 text-cyan-400" />
            <span>Threat Intelligence Provider Keys</span>
          </h3>

          <div className="space-y-4 font-mono text-xs">
            <div>
              <label className="block text-slate-400 mb-1">VirusTotal API Key (`VIRUSTOTAL_API_KEY`)</label>
              <input
                type="password"
                value={virustotalKey}
                onChange={(e) => setVirustotalKey(e.target.value)}
                placeholder="Enter 64-character VirusTotal API Key..."
                className="w-full px-3.5 py-2.5 bg-slate-950/80 text-slate-100 placeholder-slate-600 rounded-xl border border-slate-800 focus:outline-none focus:border-cyan-500/50"
              />
            </div>

            <div>
              <label className="block text-slate-400 mb-1">AbuseIPDB API Key (`ABUSEIPDB_API_KEY`)</label>
              <input
                type="password"
                value={abuseipdbKey}
                onChange={(e) => setAbuseipdbKey(e.target.value)}
                placeholder="Enter AbuseIPDB API Key..."
                className="w-full px-3.5 py-2.5 bg-slate-950/80 text-slate-100 placeholder-slate-600 rounded-xl border border-slate-800 focus:outline-none focus:border-cyan-500/50"
              />
            </div>

            <div>
              <label className="block text-slate-400 mb-1">Google Safe Browsing API Key (`GOOGLE_SAFE_BROWSING_API_KEY`)</label>
              <input
                type="password"
                value={googleKey}
                onChange={(e) => setGoogleKey(e.target.value)}
                placeholder="Enter Google Safe Browsing API Key..."
                className="w-full px-3.5 py-2.5 bg-slate-950/80 text-slate-100 placeholder-slate-600 rounded-xl border border-slate-800 focus:outline-none focus:border-cyan-500/50"
              />
            </div>

            <div>
              <label className="block text-slate-400 mb-1">AlienVault OTX API Key (`OTX_API_KEY`)</label>
              <input
                type="password"
                value={otxKey}
                onChange={(e) => setOtxKey(e.target.value)}
                placeholder="Enter AlienVault OTX API Key..."
                className="w-full px-3.5 py-2.5 bg-slate-950/80 text-slate-100 placeholder-slate-600 rounded-xl border border-slate-800 focus:outline-none focus:border-cyan-500/50"
              />
            </div>
          </div>
        </div>

        <button
          type="submit"
          disabled={isSaving}
          className="px-6 py-3 bg-gradient-to-r from-cyan-500 to-blue-600 text-[#0B0F19] font-bold text-xs font-mono rounded-xl shadow-lg shadow-cyan-500/20 hover:shadow-cyan-500/35 flex items-center space-x-2 transition-all cursor-pointer"
        >
          <Save className="w-4 h-4" />
          <span>{isSaving ? 'Saving Configurations...' : 'Save API Configurations'}</span>
        </button>

      </form>

    </div>
  );
};
