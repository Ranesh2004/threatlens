export type IndicatorType = 'URL' | 'IPv4' | 'IPv6' | 'Domain' | 'Email' | 'MD5' | 'SHA-1' | 'SHA-256' | 'File' | 'Unknown';

export interface DetectionResult {
  input_value: string;
  detected_type: IndicatorType;
  confidence: number;
  formatted_type: string;
}

export interface ScoreContributor {
  factor: string;
  score: number;
  category: string;
}

export interface Finding {
  category: string;
  finding: string;
  severity: 'passed' | 'warning' | 'failed' | 'info';
  score_contribution: number;
}

export interface ThreatIntelResult {
  provider: string;
  status: 'Clean' | 'Suspicious' | 'Malicious' | 'Not Available';
  detection_count: number;
  total_count: number;
  raw_summary: string;
  details: Record<string, any>;
}

export interface AnalysisResponse {
  id: string;
  input_value: string;
  input_type: string;
  risk_score: number;
  classification: 'LOW RISK' | 'SUSPICIOUS' | 'HIGH RISK';
  reasons: string[];
  score_contributors: ScoreContributor[];
  findings: Finding[];
  threat_intel: ThreatIntelResult[];
  technical_details: Record<string, any>;
  created_at: string;
}

export interface AnalysisSummary {
  id: string;
  input_value: string;
  input_type: string;
  risk_score: number;
  classification: 'LOW RISK' | 'SUSPICIOUS' | 'HIGH RISK';
  created_at: string;
}

export interface DashboardStats {
  total_analyses: number;
  high_risk_count: number;
  suspicious_count: number;
  low_risk_count: number;
  recent_analyses: AnalysisSummary[];
}

export interface User {
  id: number;
  username: string;
  email: string;
}
