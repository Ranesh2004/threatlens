import React, { useState } from 'react';
import { Navbar } from './components/Navbar';
import { Dashboard } from './pages/Dashboard';
import { AnalyzePage } from './pages/AnalyzePage';
import { ResultsPage } from './pages/ResultsPage';
import { HistoryPage } from './pages/HistoryPage';
import { ReportsPage } from './pages/ReportsPage';
import { SettingsPage } from './pages/SettingsPage';
import { LoginPage } from './pages/LoginPage';
import { RegisterPage } from './pages/RegisterPage';
import { analyzeIndicator, analyzeFile, getAnalysisById } from './services/api';
import { AnalysisResponse } from './types';

export const App: React.FC = () => {
  const [activeTab, setActiveTab] = useState<string>('dashboard');
  const [currentResult, setCurrentResult] = useState<AnalysisResponse | null>(null);
  const [isLoading, setIsLoading] = useState<boolean>(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const handleAnalyze = async (inputValue: string, inputType?: string, file?: File) => {
    setIsLoading(true);
    setErrorMsg(null);
    try {
      let res: AnalysisResponse;
      if (file) {
        res = await analyzeFile(file);
      } else {
        res = await analyzeIndicator(inputValue, inputType);
      }
      setCurrentResult(res);
      setActiveTab('results');
    } catch (err: any) {
      setErrorMsg(err.message || 'Analysis failed. Please check network connection or input format.');
    } finally {
      setIsLoading(false);
    }
  };

  const handleSelectResult = async (id: string) => {
    setIsLoading(true);
    setErrorMsg(null);
    try {
      const res = await getAnalysisById(id);
      setCurrentResult(res);
      setActiveTab('results');
    } catch (err: any) {
      setErrorMsg('Failed to load selected analysis report.');
    } finally {
      setIsLoading(false);
    }
  };

  return (
    <div className="min-h-screen bg-[#0B0F19] text-slate-100 flex flex-col font-['Inter',sans-serif]">
      {/* Top Navbar */}
      <Navbar activeTab={activeTab} setActiveTab={setActiveTab} />

      {/* Error Alert Toast */}
      {errorMsg && (
        <div className="max-w-7xl mx-auto px-4 mt-4 w-full">
          <div className="p-4 rounded-xl bg-rose-950/80 border border-rose-500/50 text-rose-200 text-xs font-mono flex items-center justify-between">
            <span>{errorMsg}</span>
            <button onClick={() => setErrorMsg(null)} className="text-rose-400 font-bold ml-4">Dismiss</button>
          </div>
        </div>
      )}

      {/* Main Content Viewport */}
      <main className="flex-1 max-w-7xl w-full mx-auto px-4 sm:px-6 lg:px-8 pt-6">
        {activeTab === 'dashboard' && (
          <Dashboard
            onAnalyze={handleAnalyze}
            onSelectResult={handleSelectResult}
            onNavigateTab={setActiveTab}
            isLoading={isLoading}
          />
        )}

        {activeTab === 'analyze' && (
          <AnalyzePage onAnalyze={handleAnalyze} isLoading={isLoading} />
        )}

        {activeTab === 'results' && currentResult && (
          <ResultsPage result={currentResult} onBack={() => setActiveTab('dashboard')} />
        )}

        {activeTab === 'history' && (
          <HistoryPage onSelectResult={handleSelectResult} />
        )}

        {activeTab === 'reports' && (
          <ReportsPage onSelectResult={handleSelectResult} />
        )}

        {activeTab === 'settings' && (
          <SettingsPage />
        )}

        {activeTab === 'login' && (
          <LoginPage onNavigateTab={setActiveTab} />
        )}

        {activeTab === 'register' && (
          <RegisterPage onNavigateTab={setActiveTab} />
        )}
      </main>

      {/* Defensive Footer */}
      <footer className="border-t border-slate-900 bg-[#070A12] py-6 text-center text-xs text-slate-500 font-mono">
        <div className="max-w-7xl mx-auto px-4 flex flex-col sm:flex-row items-center justify-between gap-2">
          <div>
            <span className="font-bold text-slate-400">ThreatLens</span> — Multi-Vector Cyber Threat Analysis Platform
          </div>
          <div>
            Defensive Security Inspection • Non-Destructive Policy Enforced
          </div>
        </div>
      </footer>
    </div>
  );
};

export default App;
