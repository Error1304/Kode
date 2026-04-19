import { Threat, Actor, AssetFingerprint, Severity } from './types';

const SOURCES = [
  { name: 'BreachForums', type: 'FORUM' as const },
  { name: 'Russian Market', type: 'MARKETPLACE' as const },
  { name: 'Genesis Market', type: 'MARKETPLACE' as const },
  { name: 'Pastebin', type: 'PASTE' as const },
  { name: 'Telegram Logs Channel', type: 'MESSAGING' as const },
  { name: 'XSS.is', type: 'FORUM' as const },
];

const SEVERITIES: Severity[] = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'];

export const mockActors: Actor[] = [
  {
    id: 'act_1',
    alias: 'OmniScanner',
    reputation: 92,
    forums: ['BreachForums', 'XSS'],
    lastSeen: new Date().toISOString(),
    leaksCount: 42,
  },
  {
    id: 'act_2',
    alias: 'DataGhost',
    reputation: 65,
    forums: ['Dread', 'Russian Market'],
    lastSeen: new Date(Date.now() - 3600000).toISOString(),
    leaksCount: 15,
  },
];

export const mockAssets: AssetFingerprint[] = [
  { id: 'as_1', value: 'acmecorp.com', type: 'DOMAIN', label: 'Primary Domain' },
  { id: 'as_2', value: '192.168.1.0/24', type: 'IP', label: 'Corporate VPN Range' },
  { id: 'as_3', value: 'AKIA_PROD_ACCESS', type: 'KEYWORD', label: 'AWS Access Key Pattern' },
  { id: 'as_4', value: 'Project Phoenix', type: 'KEYWORD', label: 'R&D Codename' },
];

export function generateMockThreats(extended: boolean = false): Threat[] {
  const baseThreats: Threat[] = [
    {
      id: 'thr_1',
      timestamp: new Date().toISOString(),
      source: 'BreachForums',
      sourceType: 'FORUM',
      title: 'Massive DB leak - AcmeCorp Customer Profiles',
      content: 'Found a collection of 50k customer records containing names, emails, and hashed passwords. Samples included.',
      severity: 'CRITICAL',
      extractedAssets: ['acmecorp.com'],
      status: 'NEW',
      actorId: 'act_1',
    },
    {
      id: 'thr_2',
      timestamp: new Date(Date.now() - 7200000).toISOString(),
      source: 'Telegram Logs Channel',
      sourceType: 'MESSAGING',
      title: 'Stealer Logs - Developer Station',
      content: 'Dump from a RedLine stealer infection. Contains browser history and Saved Credentials of a user from sub.acmecorp.com.',
      severity: 'HIGH',
      extractedAssets: ['acmecorp.com'],
      status: 'ANALYZED',
    },
    {
      id: 'thr_3',
      timestamp: new Date(Date.now() - 14400000).toISOString(),
      source: 'Pastebin',
      sourceType: 'PASTE',
      title: 'Potential AWS Key exposed',
      content: 'Found snippet: AWS_SECRET_ACCESS_KEY=xXyYzZ... marked with #acme-deploy',
      severity: 'CRITICAL',
      extractedAssets: ['AKIA_PROD_ACCESS'],
      status: 'NEW',
    },
    {
      id: 'thr_4',
      timestamp: new Date(Date.now() - 86400000).toISOString(),
      source: 'Russian Market',
      sourceType: 'MARKETPLACE',
      title: 'RDP Access to Corporate Network - Region: EU',
      content: 'Selling dedicated access to a corp network. 10 machines available. High privileges.',
      severity: 'HIGH',
      extractedAssets: ['192.168.1.0/24'],
      status: 'IGNORED',
    },
  ];

  if (!extended) return baseThreats;

  const extraThreats: Threat[] = [
    {
      id: 'thr_5',
      timestamp: new Date(Date.now() - 1800000).toISOString(),
      source: 'XSS.is',
      sourceType: 'FORUM',
      title: 'New Malware targeting CISCO VPN',
      content: 'Actor "ShadowRoot" released a nueva variant of a CISCO-targeting rootkit. Potential Zero-Day.',
      severity: 'CRITICAL',
      extractedAssets: ['192.168.1.0/24'],
      status: 'NEW',
    },
    {
      id: 'thr_6',
      timestamp: new Date(Date.now() - 3600000).toISOString(),
      source: 'Genesis Market',
      sourceType: 'MARKETPLACE',
      title: 'Bot Logs - System Admin Profile',
      content: 'Identity bot for sale. High impact access to internal JIRA and Slack. Session cookies included.',
      severity: 'HIGH',
      extractedAssets: ['acmecorp.com'],
      status: 'NEW',
    },
    {
      id: 'thr_7',
      timestamp: new Date(Date.now() - 10800000).toISOString(),
      source: 'Pastebin',
      sourceType: 'PASTE',
      title: 'Stripe API Key Leak',
      content: 'sk_live_... exposed in public repo. Linked to Acme-Billing.',
      severity: 'CRITICAL',
      extractedAssets: ['Billing_API'],
      status: 'NEW',
    },
    {
      id: 'thr_8',
      timestamp: new Date(Date.now() - 21600000).toISOString(),
      source: 'BreachForums',
      sourceType: 'FORUM',
      title: 'SQL Injection on acmecorp.com/login',
      content: 'Proof of concept SQLi. Bypassing WAF via double encoding.',
      severity: 'HIGH',
      extractedAssets: ['acmecorp.com'],
      status: 'NEW',
    },
  ];

  return [...baseThreats, ...extraThreats];
}
