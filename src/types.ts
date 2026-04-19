export type Severity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO';

export interface Threat {
  id: string;
  timestamp: string;
  source: string;
  sourceType: 'FORUM' | 'MARKETPLACE' | 'PASTE' | 'MESSAGING' | 'REGISTRY';
  title: string;
  content: string;
  severity: Severity;
  extractedAssets: string[];
  status: 'NEW' | 'ANALYZED' | 'REMEDIATED' | 'IGNORED';
  actorId?: string;
}

export interface Actor {
  id: string;
  alias: string;
  reputation: number; // 0-100
  forums: string[];
  lastSeen: string;
  leaksCount: number;
}

export interface AssetFingerprint {
  id: string;
  value: string;
  type: 'DOMAIN' | 'IP' | 'BIN' | 'VIP' | 'KEYWORD';
  label: string;
}

export interface RemediationAction {
  id: string;
  threatId: string;
  timestamp: string;
  action: string;
  status: 'PENDING' | 'COMPLETED' | 'FAILED';
}

export interface DashboardStats {
  globalRiskScore: number;
  activeThreats: number;
  leaksLast24h: number;
  remediatedThreats: number;
}
