import React, { useState } from 'react';
import { Lock, User, Shield, ArrowRight } from 'lucide-react';

interface LoginPageProps {
  onNavigateTab: (tab: string) => void;
}

export const LoginPage: React.FC<LoginPageProps> = ({ onNavigateTab }) => {
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');

  const handleLogin = (e: React.FormEvent) => {
    e.preventDefault();
    onNavigateTab('dashboard');
  };

  return (
    <div className="max-w-md mx-auto py-12">
      <div className="glass-panel rounded-2xl p-8 border border-slate-800 bg-[#111827]/90 space-y-6">
        
        <div className="text-center space-y-2">
          <div className="w-12 h-12 rounded-2xl bg-cyan-500/10 border border-cyan-500/30 flex items-center justify-center text-cyan-400 mx-auto">
            <Shield className="w-6 h-6" />
          </div>
          <h2 className="text-2xl font-bold text-white font-mono">Analyst Login</h2>
          <p className="text-xs text-slate-400">Authenticate to access personal analysis history and reports</p>
        </div>

        <form onSubmit={handleLogin} className="space-y-4 font-mono text-xs">
          <div>
            <label className="block text-slate-400 mb-1">Username / Email</label>
            <div className="relative">
              <User className="w-4 h-4 absolute left-3.5 top-1/2 -translate-y-1/2 text-slate-500" />
              <input
                type="text"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                placeholder="analyst@threatlens.io"
                className="w-full pl-10 pr-4 py-2.5 bg-slate-950/80 text-slate-100 placeholder-slate-600 rounded-xl border border-slate-800 focus:outline-none focus:border-cyan-500/50"
              />
            </div>
          </div>

          <div>
            <label className="block text-slate-400 mb-1">Password</label>
            <div className="relative">
              <Lock className="w-4 h-4 absolute left-3.5 top-1/2 -translate-y-1/2 text-slate-500" />
              <input
                type="password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="••••••••••••"
                className="w-full pl-10 pr-4 py-2.5 bg-slate-950/80 text-slate-100 placeholder-slate-600 rounded-xl border border-slate-800 focus:outline-none focus:border-cyan-500/50"
              />
            </div>
          </div>

          <button
            type="submit"
            className="w-full py-3 bg-gradient-to-r from-cyan-500 to-blue-600 text-[#0B0F19] font-bold text-xs rounded-xl shadow-lg shadow-cyan-500/25 hover:shadow-cyan-500/40 flex items-center justify-center space-x-2 transition-all"
          >
            <span>Sign In</span>
            <ArrowRight className="w-4 h-4" />
          </button>
        </form>

        <div className="text-center pt-2 border-t border-slate-800">
          <p className="text-xs text-slate-500 font-mono">
            Need an analyst account?{' '}
            <button
              onClick={() => onNavigateTab('register')}
              className="text-cyan-400 hover:underline font-bold"
            >
              Register Account
            </button>
          </p>
        </div>

      </div>
    </div>
  );
};
