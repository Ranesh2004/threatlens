import { AnalysisResponse, AnalysisSummary, DashboardStats, DetectionResult } from '../types';

const API_BASE = '/api/v1';

export async function detectInputType(input_value: string): Promise<DetectionResult> {
  try {
    const res = await fetch(`${API_BASE}/detect`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ input_value })
    });
    if (res.ok) return await res.json();
  } catch (err) {
    console.warn('API connection offline, using client detection fallback');
  }

  // Client-side quick regex fallback if backend unreachable
  const val = input_value.trim();
  if (/^(?:\d{1,3}\.){3}\d{1,3}$/.test(val)) return { input_value: val, detected_type: 'IPv4', confidence: 1, formatted_type: 'IPv4 Address' };
  if (/^[a-fA-F0-9]{64}$/.test(val)) return { input_value: val, detected_type: 'SHA-256', confidence: 1, formatted_type: 'SHA-256 Hash' };
  if (/^[a-fA-F0-9]{32}$/.test(val)) return { input_value: val, detected_type: 'MD5', confidence: 1, formatted_type: 'MD5 Hash' };
  if (/^[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+$/.test(val)) return { input_value: val, detected_type: 'Email', confidence: 0.95, formatted_type: 'Email Address' };
  if (val.toLowerCase().startsWith('http://') || val.toLowerCase().startsWith('https://') || val.includes('/')) return { input_value: val, detected_type: 'URL', confidence: 0.9, formatted_type: 'Web URL' };
  if (/^(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}$/.test(val)) return { input_value: val, detected_type: 'Domain', confidence: 0.85, formatted_type: 'Domain Name' };

  return { input_value: val, detected_type: 'Unknown', confidence: 0.1, formatted_type: 'Unrecognized Input' };
}

export async function analyzeIndicator(input_value: string, input_type?: string): Promise<AnalysisResponse> {
  const res = await fetch(`${API_BASE}/analyze`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ input_value, input_type })
  });
  if (!res.ok) {
    const errorData = await res.json().catch(() => ({}));
    throw new Error(errorData.detail || 'Analysis request failed');
  }
  return await res.json();
}

export async function analyzeFile(file: File): Promise<AnalysisResponse> {
  const formData = new FormData();
  formData.append('file', file);

  const res = await fetch(`${API_BASE}/analyze/file`, {
    method: 'POST',
    body: formData
  });
  if (!res.ok) {
    const errorData = await res.json().catch(() => ({}));
    throw new Error(errorData.detail || 'File analysis failed');
  }
  return await res.json();
}

export async function getDashboardStats(): Promise<DashboardStats> {
  const res = await fetch(`${API_BASE}/stats`);
  if (!res.ok) throw new Error('Failed to fetch dashboard stats');
  return await res.json();
}

export async function getHistory(q?: string, type?: string, risk?: string): Promise<AnalysisSummary[]> {
  const params = new URLSearchParams();
  if (q) params.append('q', q);
  if (type) params.append('input_type', type);
  if (risk) params.append('risk', risk);

  const res = await fetch(`${API_BASE}/history?${params.toString()}`);
  if (!res.ok) throw new Error('Failed to fetch analysis history');
  return await res.json();
}

export async function getAnalysisById(id: string): Promise<AnalysisResponse> {
  const res = await fetch(`${API_BASE}/history/${id}`);
  if (!res.ok) throw new Error('Failed to fetch analysis report');
  return await res.json();
}

export async function updateApiKeys(keys: { virustotal_api_key?: string; abuseipdb_api_key?: string; google_safe_browsing_api_key?: string; otx_api_key?: string }) {
  const res = await fetch(`${API_BASE}/settings/keys`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(keys)
  });
  if (!res.ok) throw new Error('Failed to update API keys');
  return await res.json();
}
