import React from 'react';
import { ShieldAlert, AlertTriangle, ShieldCheck, AlertCircle, CheckCircle2, ArrowRight } from 'lucide-react';

interface ExplanationSectionProps {
  reasons: string[];
  classification?: 'LOW RISK' | 'SUSPICIOUS' | 'HIGH RISK';
}

export const ExplanationSection: React.FC<ExplanationSectionProps> = ({ reasons, classification = 'LOW RISK' }) => {
  const isHigh = classification === 'HIGH RISK';
  const isSuspicious = classification === 'SUSPICIOUS';

  const actionAdvice = isHigh ? (
    {
      title: 'DANGEROUS — WHAT SHOULD YOU DO RIGHT NOW?',
      text: 'Do NOT enter your password, credit card details, or personal info here. Do NOT download files from this link.',
      color: 'from-rose-950/90 via-red-950/80 to-rose-950/90 border-rose-500/60 text-rose-100 shadow-rose-500/20',
      icon: ShieldAlert,
      iconColor: 'text-rose-400',
      badgeBg: 'bg-rose-500/20 text-rose-300 border-rose-500/40'
    }
  ) : isSuspicious ? (
    {
      title: 'USE CAUTION — WHAT SHOULD YOU DO RIGHT NOW?',
      text: 'This website or link shows warning signs. Avoid entering sensitive passwords or payment details until verified.',
      color: 'from-amber-950/90 via-yellow-950/80 to-amber-950/90 border-amber-500/60 text-amber-100 shadow-amber-500/20',
      icon: AlertTriangle,
      iconColor: 'text-amber-400',
      badgeBg: 'bg-amber-500/20 text-amber-300 border-amber-500/40'
    }
  ) : (
    {
      title: 'SAFE — WHAT SHOULD YOU DO RIGHT NOW?',
      text: 'Standard security checks passed. No malicious flags detected. This website or target is safe for standard use.',
      color: 'from-emerald-950/90 via-teal-950/80 to-emerald-950/90 border-emerald-500/60 text-emerald-100 shadow-emerald-500/20',
      icon: ShieldCheck,
      iconColor: 'text-emerald-400',
      badgeBg: 'bg-emerald-500/20 text-emerald-300 border-emerald-500/40'
    }
  );

  const ActionIcon = actionAdvice.icon;

  // Translate technical findings into plain everyday English
  const simpleReasons = reasons.map(r => {
    let text = r;
    if (text.includes('unencrypted HTTP') || text.includes('Unencrypted HTTP')) {
      text = 'Unsecure Connection: Information sent to this website is not encrypted. Anyone on the same Wi-Fi network could see what you type.';
    } else if (text.includes('raw IP address') || text.includes('Raw IP')) {
      text = 'Fake Address Warning: This website uses a number instead of a real company website name (like example.com), which is a common trick used in online scams.';
    } else if (text.includes('targeted authentication') || text.includes('phishing keywords') || text.includes('Contains sensitive')) {
      text = 'Password Trap Warning: This web address uses words like "login" or "verify" to trick you into revealing your password or account details.';
    } else if (text.includes('RFC 1918') || text.includes('private internal IP')) {
      text = 'Local Home/Office Address: This address belongs to an internal device on a home or office private network, not the public internet.';
    } else if (text.includes('Tor Exit Node') || text.includes('anonymizer')) {
      text = 'Hidden Proxy Warning: This connection comes from a hidden anonymizing network frequently used by cyber attackers to conceal their identity.';
    } else if (text.includes('EICAR') || text.includes('malware test signature')) {
      text = 'Dangerous File Warning: This file contains a known malicious computer virus pattern designed to harm your system.';
    }
    return text;
  });

  return (
    <div className="space-y-6">
      
      {/* High-Impact Action Banner */}
      <div className={`p-6 rounded-3xl border bg-gradient-to-r ${actionAdvice.color} shadow-2xl backdrop-blur-xl relative overflow-hidden`}>
        <div className="flex flex-col sm:flex-row items-start sm:items-center space-y-3 sm:space-y-0 sm:space-x-4">
          <div className="w-12 h-12 rounded-2xl bg-slate-950/60 border border-white/10 flex items-center justify-center shrink-0">
            <ActionIcon className={`w-7 h-7 ${actionAdvice.iconColor}`} />
          </div>

          <div className="flex-1">
            <div className="flex items-center space-x-2">
              <span className={`px-2.5 py-0.5 rounded-full text-[10px] font-mono font-extrabold uppercase border ${actionAdvice.badgeBg}`}>
                Action Advice
              </span>
              <h4 className="font-mono font-black text-xs sm:text-sm uppercase tracking-wider text-white">
                {actionAdvice.title}
              </h4>
            </div>
            <p className="text-sm font-semibold mt-1.5 leading-relaxed text-slate-100">
              {actionAdvice.text}
            </p>
          </div>
        </div>
      </div>

      {/* Plain English Problem Explanation Box */}
      <div className="glass-panel rounded-3xl p-6 sm:p-8 border border-slate-800 bg-[#111827]/80 shadow-xl">
        <div className="flex items-center justify-between mb-4">
          <div className="flex items-center space-x-2">
            <AlertCircle className="w-5 h-5 text-cyan-400" />
            <h3 className="text-lg font-bold text-white tracking-wide font-mono">What is the problem? (Plain English)</h3>
          </div>
          <span className="text-[10px] font-mono px-2.5 py-1 rounded-full bg-cyan-950/80 text-cyan-400 border border-cyan-500/30">
            Simplified Assessment
          </span>
        </div>

        <p className="text-xs text-slate-400 mb-5">
          ThreatLens translates complex security indicators into plain, easy-to-understand explanations for everyone:
        </p>

        <div className="space-y-3">
          {simpleReasons && simpleReasons.length > 0 ? (
            simpleReasons.map((reason, index) => (
              <div
                key={index}
                className="flex items-start space-x-3.5 p-4 rounded-2xl bg-slate-900/90 hover:bg-slate-800/90 border border-slate-800/90 text-sm text-slate-100 font-medium transition-all"
              >
                <div className="w-6 h-6 rounded-full bg-cyan-500/10 border border-cyan-500/30 flex items-center justify-center shrink-0 mt-0.5 text-cyan-400 font-mono text-xs font-bold">
                  {index + 1}
                </div>
                <span className="leading-relaxed">{reason}</span>
              </div>
            ))
          ) : (
            <div className="p-6 rounded-2xl bg-slate-900/50 border border-slate-800 text-sm text-slate-400 text-center font-mono">
              No security problems identified. Standard checks passed cleanly.
            </div>
          )}
        </div>
      </div>

    </div>
  );
};
