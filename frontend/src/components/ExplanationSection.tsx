import React from 'react';
import { ShieldAlert, AlertTriangle, ShieldCheck, AlertCircle } from 'lucide-react';

interface ExplanationSectionProps {
  reasons: string[];
  classification?: 'LOW RISK' | 'SUSPICIOUS' | 'HIGH RISK';
}

export const ExplanationSection: React.FC<ExplanationSectionProps> = ({ reasons, classification = 'LOW RISK' }) => {
  const isHigh = classification === 'HIGH RISK';
  const isSuspicious = classification === 'SUSPICIOUS';

  const actionAdvice = isHigh ? (
    {
      title: 'DANGEROUS — WHAT SHOULD YOU DO?',
      text: 'Do NOT enter your password, credit card details, or personal information on this site. Do NOT download files from this link.',
      color: 'bg-rose-950/80 border-rose-500/50 text-rose-200',
      icon: ShieldAlert,
      iconColor: 'text-rose-400'
    }
  ) : isSuspicious ? (
    {
      title: 'USE CAUTION — WHAT SHOULD YOU DO?',
      text: 'This website or link shows warning signs. Avoid entering sensitive passwords or payment info until you verify the sender.',
      color: 'bg-amber-950/80 border-amber-500/50 text-amber-200',
      icon: AlertTriangle,
      iconColor: 'text-amber-400'
    }
  ) : (
    {
      title: 'SAFE — WHAT SHOULD YOU DO?',
      text: 'Standard security checks passed. No malicious flags detected. This website or target is safe for standard use.',
      color: 'bg-emerald-950/80 border-emerald-500/50 text-emerald-200',
      icon: ShieldCheck,
      iconColor: 'text-emerald-400'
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
    <div className="space-y-4">
      {/* Easy-to-understand Action Advice Banner */}
      <div className={`p-4 rounded-2xl border ${actionAdvice.color} flex items-start space-x-3 shadow-lg`}>
        <ActionIcon className={`w-6 h-6 ${actionAdvice.iconColor} shrink-0 mt-0.5`} />
        <div>
          <h4 className="font-mono font-bold text-xs uppercase tracking-wider">{actionAdvice.title}</h4>
          <p className="text-sm font-semibold mt-1">{actionAdvice.text}</p>
        </div>
      </div>

      {/* Plain English Explanation */}
      <div className="glass-panel rounded-2xl p-6 border border-slate-800 bg-[#111827]/80">
        <div className="flex items-center space-x-2 mb-3">
          <AlertCircle className="w-5 h-5 text-cyan-400" />
          <h3 className="text-lg font-bold text-white tracking-wide">What is the problem? (Simple Explanation)</h3>
        </div>

        <p className="text-xs text-slate-400 mb-4">
          Here is a breakdown of why this safety rating was assigned, explained in plain English without complicated technical jargon:
        </p>

        <div className="space-y-2.5">
          {simpleReasons && simpleReasons.length > 0 ? (
            simpleReasons.map((reason, index) => (
              <div
                key={index}
                className="flex items-start space-x-3 p-3.5 rounded-xl bg-slate-900/80 border border-slate-800 text-sm text-slate-100 font-medium"
              >
                <span className="text-cyan-400 font-bold">•</span>
                <span>{reason}</span>
              </div>
            ))
          ) : (
            <div className="p-4 rounded-xl bg-slate-900/60 border border-slate-800 text-sm text-slate-400 text-center font-mono">
              No problem detected. Standard security checks passed cleanly.
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
