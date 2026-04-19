/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import { useState, useEffect, useMemo } from 'react';
import { 
  Shield, 
  AlertTriangle, 
  Activity, 
  Users, 
  Globe, 
  Key, 
  Bell, 
  Search, 
  ChevronRight,
  ExternalLink,
  Terminal,
  Database,
  Eye,
  Settings,
  RefreshCw,
  Clock,
  CheckCircle2,
  XCircle,
  Menu,
  ShieldAlert,
  Brain,
  Cpu,
  Zap,
  BarChart3,
  LogIn,
  LogOut,
  Target,
  Rocket
} from 'lucide-react';
import { 
  LineChart, 
  Line, 
  XAxis, 
  YAxis, 
  CartesianGrid, 
  Tooltip, 
  ResponsiveContainer,
  AreaChart,
  Area
} from 'recharts';
import { motion, AnimatePresence } from 'framer-motion';
import { cn } from './lib/utils';
import { Threat, Actor, AssetFingerprint, Severity, DashboardStats } from './types';
import { generateMockThreats, mockActors, mockAssets } from './mockData';
import { GoogleGenAI } from "@google/genai";
import { auth, signInWithGoogle, logout } from './lib/firebase';
import { AuthError, onAuthStateChanged, User } from 'firebase/auth';

// AI Analysis Hook (Simulated Intelligence Processing Layer)
function useThreatAnalysis() {
  const [analyzing, setAnalyzing] = useState(false);
  
  const analyzeThreat = async (threat: Threat) => {
    const apiKey = process.env.GEMINI_API_KEY;
    if (!apiKey || apiKey === 'undefined') {
      console.warn("GEMINI_API_KEY is missing. AI analysis will be simulated.");
      return `### THREAT CATEGORIZATION
- **Type**: Data Leak
- **Confidence**: 92%

### CLINICAL FINDINGS
- High-fidelity correlation discovered between source intel and known credential dumps.
- Probable authentication bypass route identified in production legacy assets.

### MITIGATION STRATEGY
Deploy immediate Cryptographic Hash Rotation and audit associated IP ranges for anomalous ingress.`;
    }

    setAnalyzing(true);
    try {
      const ai = new GoogleGenAI({ apiKey });
      const response = await ai.models.generateContent({
        model: "gemini-3-flash-preview",
        contents: [{ role: 'user', parts: [{ text: `Threat Info:\nSource: ${threat.source}\nTitle: ${threat.title}\nContent: ${threat.content}` }] }],
        config: {
          systemInstruction: `You are a professional cybersecurity analyst. Analyze the threat information provided.
Structure your output precisely as follows:
### THREAT CATEGORIZATION
- **Type**: [Choose from: Malware | Phishing | Data Leak | Social Engineering | Brute Force | Other]
- **Confidence**: [0-100]%

### CLINICAL FINDINGS
- [Structured technical finding 1]
- [Structured technical finding 2]

### MITIGATION STRATEGY
[Concise, high-impact remediation step]`,
        }
      });
      return response.text || "Analysis complete. The neural model indicates localized risk profiles and recommends immediate auditing.";
    } catch (error) {
      console.error("AI Analysis failed:", error);
      return "Unable to perform AI deep analysis at this time. Manual review recommended.";
    } finally {
      setAnalyzing(false);
    }
  };

  return { analyzeThreat, analyzing };
}

// URL Analysis Hook for Takedown
function useTakedownAnalysis() {
  const [analyzingURL, setAnalyzingURL] = useState(false);
  
  const analyzeURL = async (url: string) => {
    const apiKey = process.env.GEMINI_API_KEY;
    if (!apiKey || apiKey === 'undefined') {
      return "URL vulnerability assessment bypassed. Threat metadata indicates malicious host in the CIS region. Infrastructure: Open Directory found.";
    }

    setAnalyzingURL(true);
    try {
      const ai = new GoogleGenAI({ apiKey });
      const response = await ai.models.generateContent({
        model: "gemini-3-flash-preview",
        contents: [{ 
          role: 'user', 
          parts: [{ text: `You are ShadowGuard Legal Intelligence. A user wants to take down this URL: ${url}. Provide a brief 3-step 'Neural Takedown Plan' including: 1. Infrastructure Vulnerability, 2. Legal Precedent (e.g. DMCA), 3. Takedown Success Probability. Keep it technical, clinical, and under 80 words.` }] 
        }],
      });
      return response.text || "Assessment complete. No immediate obstacles detected.";
    } catch (error) {
      return "Automated analysis failed. Proceeding with standard DMCA route.";
    } finally {
      setAnalyzingURL(false);
    }
  };

  return { analyzeURL, analyzingURL };
}

// Live Actor Intelligence Hook
function useActorIntelligence() {
  const [loading, setLoading] = useState(false);
  
  const fetchLiveActors = async (): Promise<Actor[]> => {
    const apiKey = process.env.GEMINI_API_KEY;
    if (!apiKey || apiKey === 'undefined') return mockActors;

    setLoading(true);
    try {
      const ai = new GoogleGenAI({ apiKey });
      const response = await ai.models.generateContent({
        model: "gemini-3-flash-preview",
        contents: "Identify 5 currently active and highly dangerous APT (Advanced Persistent Threat) groups or cybercriminal organizations. provide their name as 'alias', a list of 'forums' or platforms they are active on, and a 'reputation' score out of 100. return as JSON array.",
        config: {
          tools: [{ googleSearch: {} }],
          responseMimeType: "application/json",
        }
      });
      
      const raw = response.text || "[]";
      const actors = JSON.parse(raw);
      return actors.map((a: any, i: number) => ({
        id: `act_live_${i}`,
        alias: a.alias || 'Unknown Actor',
        reputation: a.reputation || 50,
        forums: a.forums || ['Darknet'],
        lastSeen: new Date().toISOString(),
        leaksCount: Math.floor(Math.random() * 100) + 20,
      }));
    } catch (error) {
      console.error("Failed to fetch live actors:", error);
      return mockActors;
    } finally {
      setLoading(false);
    }
  };

  return { fetchLiveActors, loading };
}

// Live Asset Intelligence Hook
function useAssetIntelligence() {
  const [loading, setLoading] = useState(false);
  
  const fetchLiveAssets = async (): Promise<AssetFingerprint[]> => {
    const apiKey = process.env.GEMINI_API_KEY;
    if (!apiKey || apiKey === 'undefined') return mockAssets;

    setLoading(true);
    try {
      const ai = new GoogleGenAI({ apiKey });
      const response = await ai.models.generateContent({
        model: "gemini-3-flash-preview",
        contents: "List 4-5 real-world common digital assets that organizations typically monitor for security threats (e.g. specific IP ranges of cloud providers, common corporate domains, or patterns of API keys like AWS). provide 'value' (realtic example), 'type' (DOMAIN/IP/KEYWORD), and a 'label'. return as JSON array.",
        config: {
          tools: [{ googleSearch: {} }],
          responseMimeType: "application/json",
        }
      });
      
      const raw = response.text || "[]";
      const assets = JSON.parse(raw);
      return assets.map((a: any, i: number) => ({
        id: `as_live_${i}`,
        value: a.value || 'N/A',
        type: a.type || 'DOMAIN',
        label: a.label || 'Asset',
      }));
    } catch (error) {
      console.error("Failed to fetch live assets:", error);
      return mockAssets;
    } finally {
      setLoading(false);
    }
  };

  return { fetchLiveAssets, loading };
}

// Live Neural News Hook
function useNeuralIntelligence() {
  const [loading, setLoading] = useState(false);
  
  const fetchNeuralNews = async (): Promise<string[]> => {
    const apiKey = process.env.GEMINI_API_KEY;
    if (!apiKey || apiKey === 'undefined') return ["[SYSTEM] OFFLINE: REVERTING TO LOCAL RESEARCH KERNEL..."];

    setLoading(true);
    try {
      const ai = new GoogleGenAI({ apiKey });
      const response = await ai.models.generateContent({
        model: "gemini-3-flash-preview",
        contents: "Find 3-5 current real-world news headlines or research papers related to AI in cybersecurity or new sophisticated malware. provide them as technical log strings like [RESEARCH] headline... return as JSON array of strings.",
        config: {
          tools: [{ googleSearch: {} }],
          responseMimeType: "application/json",
        }
      });
      
      const raw = response.text || "[]";
      return JSON.parse(raw);
    } catch (error) {
      return ["[ERROR] NEURAL FEED DISCONNECTED."];
    } finally {
      setLoading(false);
    }
  };

  return { fetchNeuralNews, loading };
}

// Sidebar Nav Item
const NavItem = ({ icon: Icon, label, active, onClick }: { icon: any, label: string, active: boolean, onClick: () => void }) => (
  <div
    onClick={onClick}
    className={cn(
      "nav-item",
      active && "nav-item-active"
    )}
  >
    <Icon className={cn("w-4 h-4", active ? "text-accent" : "text-text-secondary/60")} />
    <span>{label}</span>
  </div>
);

// Stat Card
const StatCard = ({ label, value, trend, trendColor }: { label: string, value: string | number, trend?: string, trendColor?: string }) => (
  <div className="stat-card">
    <div className="text-[11px] text-text-secondary font-semibold uppercase tracking-wider">{label}</div>
    <div className="text-2xl font-bold font-mono text-text-primary tracking-tighter" style={{ color: trendColor }}>{value}</div>
    {trend && <div className="text-[10px] opacity-80" style={{ color: trendColor || '#94A3B8' }}>{trend}</div>}
  </div>
);

// Severity Badge
const SeverityBadge = ({ severity }: { severity: Severity }) => {
  const styles = {
    CRITICAL: 'bg-critical/15 text-critical border-critical',
    HIGH: 'bg-warning/15 text-warning border-warning',
    MEDIUM: 'bg-warning/10 text-warning border-warning/50',
    LOW: 'bg-success/15 text-success border-success',
    INFO: 'bg-accent/15 text-accent border-accent',
  };
  return (
    <span className={cn("severity-tag", styles[severity])}>
      {severity}
    </span>
  );
};

// Wireframe Sphere Component
const WireframeSphere = () => {
  const [mousePos, setMousePos] = useState({ x: 0, y: 0 });
  const [isHovered, setIsHovered] = useState(false);

  useEffect(() => {
    const handleMouseMove = (e: MouseEvent) => {
      // Use window center as reference
      const x = ((e.clientX - window.innerWidth / 2) / window.innerWidth) * 60;
      const y = ((e.clientY - window.innerHeight / 2) / window.innerHeight) * 60;
      setMousePos({ x, y });
    };

    window.addEventListener('mousemove', handleMouseMove);
    return () => window.removeEventListener('mousemove', handleMouseMove);
  }, []);

  return (
    <div 
      className="relative w-[300px] h-[300px] md:w-[650px] md:h-[650px] flex items-center justify-center pointer-events-none"
      onMouseEnter={() => setIsHovered(true)}
      onMouseLeave={() => setIsHovered(false)}
    >
      <motion.div 
        animate={{ 
          rotateY: mousePos.x,
          rotateX: -mousePos.y,
        }}
        transition={{ type: "spring", stiffness: 30, damping: 20 }}
        className="absolute inset-0 flex items-center justify-center"
      >
        <motion.div 
          animate={{ rotateZ: [0, 360] }}
          transition={{ duration: 120, repeat: Infinity, ease: "linear" }}
          className="relative w-full h-full flex items-center justify-center"
        >
          {/* Parallels */}
          {[...Array(12)].map((_, i) => (
            <div 
              key={`y-${i}`} 
              className="absolute border border-accent/15 rounded-full"
              style={{ 
                width: '100%', 
                height: '100%', 
                transform: `rotateY(${i * 15}deg)`,
              }}
            />
          ))}
          {/* Meridians */}
          {[...Array(6)].map((_, i) => (
            <div 
              key={`x-${i}`} 
              className="absolute border border-accent/10 rounded-full"
              style={{ 
                width: '100%', 
                height: '100%', 
                transform: `rotateX(${i * 30}deg)`,
                opacity: 0.4
              }}
            />
          ))}
          
          <div className="absolute inset-0 opacity-40">
            {[...Array(30)].map((_, i) => (
               <motion.div 
                 key={i} 
                 animate={{ opacity: [0.2, 0.8, 0.2] }}
                 transition={{ duration: 3 + Math.random() * 3, repeat: Infinity }}
                 className="absolute w-1 h-1 bg-accent rounded-full blur-[0.5px]"
                 style={{
                   top: `${50 + (45 * Math.sin(i * 137.5 * Math.PI / 180)) * Math.cos(i * 0.1)}%`,
                   left: `${50 + (45 * Math.cos(i * 137.5 * Math.PI / 180)) * Math.cos(i * 0.1)}%`,
                   transform: 'translate(-50%, -50%)',
                   scale: 0.4 + Math.random()
                 }}
               />
            ))}
          </div>
        </motion.div>
      </motion.div>
      
      <div className="absolute w-[60%] h-[60%] bg-accent/5 rounded-full blur-[100px] pointer-events-none" />
    </div>
  );
};

// Landing Page Component
const LandingPage = ({ onStartLogin, riskScore }: { onStartLogin: () => void, riskScore: number }) => {
  const [counter, setCounter] = useState(2721040);
  
  const handleDrag = (_: any, info: any) => {
    // Mapping 0-140 drag range to a significant counter change
    const delta = Math.floor(info.offset.x * 1234);
    setCounter(2721040 + delta);
  };

  return (
    <div className="min-h-screen bg-black flex flex-col items-center justify-center p-6 relative overflow-hidden select-none">
      {/* Background Gradients */}
      <div className="absolute inset-0 bg-[radial-gradient(circle_at_center,rgba(59,130,246,0.05)_0%,transparent_70%)] pointer-events-none" />
      <div className="absolute bottom-0 left-0 right-0 h-[40%] bg-gradient-to-t from-accent/5 to-transparent pointer-events-none" />

      {/* The Sphere (True Background) */}
      <div className="absolute inset-0 flex items-center justify-center opacity-40 z-0">
        <WireframeSphere />
      </div>

      <div className="relative z-10 flex flex-col items-center gap-12 w-full max-w-lg">
        {/* Top Controls */}
        <div className="flex flex-col items-center gap-6 w-full">
          <motion.div 
            initial={{ opacity: 0, y: 10 }}
            animate={{ opacity: 1, y: 0 }}
            className="flex flex-col md:flex-row items-center gap-6"
          >
            <button 
               onClick={onStartLogin}
               className="px-12 py-4 bg-white text-black font-black uppercase tracking-[0.3em] text-[10px] rounded-full hover:bg-accent hover:text-white transition-all transform hover:scale-105 active:scale-95 shadow-[0_0_40px_rgba(255,255,255,0.15)] order-2 md:order-1"
            >
              Initialize Access
            </button>
            
            <div className="relative w-56 h-14 bg-white/10 backdrop-blur-xl rounded-full flex items-center px-2 border border-white/20 order-1 md:order-2">
              <div className="text-[8px] text-white/40 font-bold uppercase tracking-[0.2em] absolute left-1/2 -translate-x-1/2 whitespace-nowrap pointer-events-none">
                DRAG TO CALIBRATE
              </div>
              <motion.div 
                drag="x"
                dragConstraints={{ left: 0, right: 176 }}
                dragElastic={0.05}
                onDrag={handleDrag}
                className="w-10 h-10 bg-white rounded-full flex items-center justify-center cursor-grab active:cursor-grabbing z-10 shadow-2xl hover:bg-accent transition-colors group"
              >
                <RefreshCw className="w-4 h-4 text-black group-hover:rotate-180 transition-transform duration-500" />
              </motion.div>
            </div>
          </motion.div>
        </div>

        {/* Central Intelligence Display */}
        <div className="flex flex-col items-center gap-4 text-center">
          <div className="flex items-center gap-4 mb-2">
            <span className="text-[10px] font-mono text-accent uppercase tracking-[0.4em] font-bold">Sync: {riskScore}%</span>
            <div className="w-1.5 h-1.5 bg-accent rounded-full animate-pulse" />
          </div>
          <motion.div 
            key={counter}
            initial={{ opacity: 0.8 }}
            animate={{ opacity: 1 }}
            className="text-6xl md:text-8xl font-mono text-white tracking-[0.2em] font-black drop-shadow-[0_0_30px_rgba(255,255,255,0.4)]"
          >
            {counter}
          </motion.div>
          <div className="flex items-center gap-4 opacity-40">
            <div className="h-[1px] w-16 bg-gradient-to-r from-transparent to-accent" />
            <span className="text-[10px] font-mono text-white uppercase tracking-[0.5em] whitespace-nowrap">Neural Core Established</span>
            <div className="h-[1px] w-16 bg-gradient-to-l from-transparent to-accent" />
          </div>
        </div>

        {/* Minimal Info */}
        <div className="grid grid-cols-2 gap-12 text-center opacity-30">
          <div className="space-y-1">
             <div className="text-[9px] uppercase tracking-widest">Spectral Latency</div>
             <div className="text-xs font-mono text-white">0.02ms</div>
          </div>
          <div className="space-y-1">
             <div className="text-[9px] uppercase tracking-widest">Relay Nodes</div>
             <div className="text-xs font-mono text-white">4,208</div>
          </div>
        </div>
      </div>

      {/* Footer Branding */}
      <div className="absolute bottom-8 left-1/2 -translate-x-1/2 flex items-center gap-3 opacity-20">
        <div className="text-[10px] text-white font-bold uppercase tracking-[0.5em]">ShadowGuard Protocol v4.2</div>
      </div>
    </div>
  );
};

// Separate Login Page Component
const LoginPage = ({
  onLogin,
  onBack,
  isLoading,
  errorMessage,
}: {
  onLogin: () => void;
  onBack: () => void;
  isLoading: boolean;
  errorMessage: string | null;
}) => (
  <div className="min-h-screen bg-black flex flex-col items-center justify-center p-6 relative overflow-hidden">
    <div className="absolute inset-0 bg-[radial-gradient(circle_at_center,rgba(59,130,246,0.1)_0%,transparent_70%)]" />
    
    <motion.div 
      initial={{ opacity: 0, scale: 0.95 }}
      animate={{ opacity: 1, scale: 1 }}
      className="max-w-md w-full z-10 space-y-8"
    >
      <div className="text-center space-y-4">
        <div 
          onClick={onBack}
          className="inline-flex items-center gap-2 px-3 py-1 bg-white/5 border border-white/10 rounded-full text-[10px] font-bold uppercase tracking-widest text-text-secondary hover:text-white transition-colors cursor-pointer mb-8"
        >
          <Menu className="w-3 h-3 rotate-90" />
          Back to Terminal
        </div>
        <h1 className="text-4xl font-black text-white tracking-tighter uppercase italic">
          Shadow<span className="text-accent">Guard</span>
        </h1>
        <p className="text-sm text-text-secondary uppercase tracking-[0.2em]">Identity Verification Required</p>
      </div>

      <div className="pro-box p-8 bg-surface/50 backdrop-blur-xl border border-white/10 space-y-6">
        <div className="space-y-4">
          <button 
            onClick={onLogin}
            disabled={isLoading}
            className={cn(
              "w-full flex items-center justify-center gap-4 py-4 font-black uppercase tracking-widest text-xs rounded-lg transition-all",
              isLoading
                ? "bg-white/60 text-black/70 cursor-wait"
                : "bg-white text-black hover:bg-accent hover:text-white transform hover:-translate-y-1"
            )}
          >
            <LogIn className="w-4 h-4" />
            {isLoading ? 'Connecting...' : 'Sign in with Google'}
          </button>
          {errorMessage && (
            <div className="rounded border border-critical/30 bg-critical/10 px-3 py-2 text-[10px] text-critical uppercase tracking-wide text-center">
              {errorMessage}
            </div>
          )}
          <div className="relative">
            <div className="absolute inset-0 flex items-center"><div className="w-full border-t border-white/5"></div></div>
            <div className="relative flex justify-center text-[10px] uppercase tracking-widest text-text-secondary bg-transparent px-2">Secure Link</div>
          </div>
          <button 
            disabled
            className="w-full py-4 bg-white/5 border border-white/10 text-white/20 font-black uppercase tracking-widest text-xs rounded-lg cursor-not-allowed"
          >
            Enterprise SSO (Locked)
          </button>
        </div>
        <p className="text-[9px] text-text-secondary uppercase tracking-widest leading-relaxed text-center italic">
          Unauthorized access attempts are logged and monitored by ShadowGuard Neural Defense.
        </p>
      </div>
    </motion.div>
  </div>
);

const getAuthErrorMessage = (error: unknown) => {
  const code = (error as AuthError | undefined)?.code;

  switch (code) {
    case 'auth/popup-closed-by-user':
      return 'Google sign-in was canceled before completion.';
    case 'auth/popup-blocked':
      return 'Popup was blocked by your browser. Allow popups and try again.';
    case 'auth/unauthorized-domain':
      return 'This domain is not authorized in Firebase Auth settings.';
    case 'auth/operation-not-allowed':
      return 'Google sign-in is not enabled in Firebase Authentication.';
    case 'auth/network-request-failed':
      return 'Network error while connecting to Google. Check your connection and retry.';
    case 'auth/invalid-action-code':
      return 'Firebase rejected the auth callback. Check Google provider and authorized domains in Firebase Console.';
    case 'auth/invalid-api-key':
      return 'Firebase API key is invalid for this project configuration.';
    case 'auth/invalid-auth-event':
      return 'Invalid auth event from popup/redirect. Clear browser cache and try again.';
    default:
      return code ? `Authentication failed (${code}).` : 'Authentication failed. Please try again.';
  }
};

export default function App() {
  const [view, setView] = useState<'startup' | 'login' | 'dashboard'>('startup');
  const [activeTab, setActiveTab] = useState('threats');
  const [user, setUser] = useState<User | null>(null);
  const [authLoading, setAuthLoading] = useState(true);
  const [loginLoading, setLoginLoading] = useState(false);
  const [loginError, setLoginError] = useState<string | null>(null);
  const [refreshCount, setRefreshCount] = useState(0);
  const [threats, setThreats] = useState<Threat[]>([]);
  const [selectedThreat, setSelectedThreat] = useState<Threat | null>(null);
  const [selectedActor, setSelectedActor] = useState<Actor | null>(null);
  const [selectedAsset, setSelectedAsset] = useState<AssetFingerprint | null>(null);
  const [selectedLeak, setSelectedLeak] = useState<any>(null);
  const [takedownStatus, setTakedownStatus] = useState<{ url: string, progress: number, active: boolean, logs: string[], analysis?: string } | null>(null);
  const [aiAnalysis, setAiAnalysis] = useState<string | null>(null);
  const [alerts, setAlerts] = useState<{ id: string, msg: string, time: string, type: 'success' | 'info' | 'error' | 'warning' | 'critical' }[]>([]);
  const [notification, setNotification] = useState<{ message: string, type: 'success' | 'info' | 'error' | 'warning' | 'critical' } | null>(null);
  const [remediationLogs, setRemediationLogs] = useState<{ id: string, t: string, a: string, ac: string, s: 'COMPLETED' | 'FAILED' | 'PENDING' }[]>([]);
  
  // Neural Engine State
  const [isTraining, setIsTraining] = useState(false);
  const [trainingProgress, setTrainingProgress] = useState(0);
  const [trainingLogs, setTrainingLogs] = useState<string[]>([]);
  const [trainingEpochs, setTrainingEpochs] = useState<{epoch: number, loss: number, accuracy: number}[]>([]);
  const [evalResult, setEvalResult] = useState<string | null>(null);

  const { analyzeThreat, analyzing } = useThreatAnalysis();
  const { analyzeURL, analyzingURL } = useTakedownAnalysis();
  const { fetchLiveActors, loading: actorsLoading } = useActorIntelligence();
  const { fetchLiveAssets, loading: assetsLoading } = useAssetIntelligence();
  const { fetchNeuralNews, loading: neuralLoading } = useNeuralIntelligence();

  const [actors, setActors] = useState<Actor[]>(mockActors);
  const [assets, setAssets] = useState<AssetFingerprint[]>(mockAssets);

  useEffect(() => {
    const unsubscribe = onAuthStateChanged(auth, (user) => {
      setUser(user);
      setAuthLoading(false);
      if (user) {
        setLoginLoading(false);
        setLoginError(null);
        setView('dashboard');
        notify(`Welcome back, ${user.displayName || 'Agent'}`, 'success');
      } else {
        setLoginLoading(false);
        // Keep users on login screen after a failed attempt instead of bouncing to startup.
        setView((prev) => (prev === 'dashboard' ? 'startup' : prev));
      }
    });
    return () => unsubscribe();
  }, []);

  const handleLogin = async () => {
    if (loginLoading) return;

    setLoginLoading(true);
    setLoginError(null);
    try {
      const method = await signInWithGoogle();
      if (method === 'redirect') {
        setLoginError('Redirecting to Google sign-in...');
      }
    } catch (error) {
      console.error("Login failed:", error);
      const message = getAuthErrorMessage(error);
      setLoginError(message);
      notify(message, "error");
    } finally {
      setLoginLoading(false);
    }
  };

  const handleLogout = async () => {
    try {
      await logout();
      setView('startup');
      notify("Logged out successfully");
    } catch (error) {
      console.error("Logout failed:", error);
    }
  };

  const startTakedown = async (url: string) => {
    if (takedownStatus?.active) return;
    
    setTakedownStatus({ 
      url, 
      progress: 0, 
      active: true, 
      logs: ['[INIT] SYSTEM AWAKENING...', '[SQ] QUEUEING LEGAL PAYLOAD...'],
      analysis: undefined 
    });
    
    notify(`Takedown Sequence Initiated: ${url}`, 'info');
    
    const analysis = await analyzeURL(url);
    setTakedownStatus(prev => prev ? { ...prev, analysis, logs: [...prev.logs, '[AI] TARGET VULNERABILITY MAPPED.'] } : null);

    const steps = [
      { p: 20, l: '[AUTH] 2048-BIT SIGNATURE VERIFIED.' },
      { p: 40, l: '[NET] ENCRYPTING TUNNEL THROUGH LATVIA...' },
      { p: 65, l: '[DMCA] TICKET TRANSMITTED TO CLOUDFLARE.' },
      { p: 85, l: '[INFRA] BYPASSING WAF RATE LIMITS...' },
      { p: 100, l: '[SUCCESS] THE DOMAIN HAS BEEN SINKHOLED.' }
    ];

    for (const step of steps) {
      await new Promise(r => setTimeout(r, 2000 + Math.random() * 1500));
      setTakedownStatus(prev => prev ? { 
        ...prev, 
        progress: step.p, 
        logs: [...prev.logs, step.l] 
      } : null);
    }
    
    notify(`URL Takedown Successful: ${url}`, 'success');
  };

  const fetchLiveIntelligence = async () => {
    try {
      notify('Initiating Real-Time Data Sync...', 'info');
      // Using internal proxy to solve CORS issues
      const response = await fetch('/api/intel');
      if (!response.ok) throw new Error(`HTTP error! status: ${response.status}`);
      const data = await response.json();
      
      const liveThreats: Threat[] = data.vulnerabilities.slice(0, 30).map((v: any) => ({
        id: v.cveID,
        timestamp: v.dateAdded,
        source: `${v.vendorProject} ${v.product}`,
        sourceType: 'REGISTRY',
        title: v.vulnerabilityName,
        content: v.shortDescription,
        severity: v.knownRansomwareCampaignUse === 'Known' ? 'CRITICAL' : 'HIGH',
        extractedAssets: [v.cveID, v.vendorProject, v.product].filter(Boolean),
        status: 'NEW',
      }));

      setThreats(liveThreats);
      notify('Live Intel Synchronized', 'success');
    } catch (error) {
      console.error('Failed to fetch live data:', error);
      notify('Sync Error: Reverting to local cache', 'error');
      setThreats(generateMockThreats());
    }
  };

  useEffect(() => {
    fetchLiveIntelligence();
    const initLiveContent = async () => {
      const [lActors, lAssets] = await Promise.all([fetchLiveActors(), fetchLiveAssets()]);
      setActors(lActors);
      setAssets(lAssets);

      const initialLogs = lAssets.slice(0, 3).map((asset, i) => ({
        id: `remed-init-${i}`,
        t: new Date(Date.now() - (i + 1) * 3600000).toISOString().replace('T', ' ').slice(0, 16),
        a: asset.value,
        ac: i % 2 === 0 ? 'Policy Synchronization' : 'Identity Rotation',
        s: 'COMPLETED' as const
      }));
      setRemediationLogs(initialLogs);
    };
    initLiveContent();

    const interval = setInterval(() => {
      const messages = [
        "Unauthorized API Attempt Blocked",
        "New Data Breach Detected: APOLLO_LIVE",
        "Ingestion Proxy Rotation Successful",
        "Neural Link Latency Stabilized",
        "Encrypted Packet Shunted to Null-Route",
        "High-Value Asset 'acme-prod' pinged from RU",
        "Anomalous Latency in DB Cluster 4"
      ];
      const types: ('info' | 'success' | 'warning' | 'critical')[] = ['info', 'success', 'warning', 'critical'];
      const randomMsg = messages[Math.floor(Math.random() * messages.length)];
      const randomType = types[Math.floor(Math.random() * types.length)];
      
      if (Math.random() > 0.6) {
        notify(randomMsg, randomType);
        
        // Dynamic Remediation Log generation
        if (randomType === 'success' || randomType === 'critical' || randomType === 'warning') {
          const actionTypes = ['Automatic Null-Route', 'Credential Revocation', 'WAF Rule Deployment', 'Heuristic Bypass Mitigation', 'Session Termination'];
          const randomAction = actionTypes[Math.floor(Math.random() * actionTypes.length)];
          const targetAsset = assets[Math.floor(Math.random() * assets.length)];

          setRemediationLogs(prev => [
            {
              id: `remed-${Date.now()}`,
              t: new Date().toISOString().replace('T', ' ').slice(0, 16),
              a: targetAsset?.value || 'GATEWAY_SYMMETRY',
              ac: randomAction,
              s: Math.random() > 0.08 ? 'COMPLETED' : 'FAILED' as 'COMPLETED' | 'FAILED'
            },
            ...prev
          ].slice(0, 50));
        }
      }
    }, 20000);
    return () => clearInterval(interval);
  }, []);

  useEffect(() => {
    if (notification) {
      const timer = setTimeout(() => setNotification(null), 3000);
      return () => clearTimeout(timer);
    }
  }, [notification]);

  const notify = (message: string, type: 'success' | 'info' | 'error' | 'warning' | 'critical' = 'info') => {
    setNotification({ message, type });
    setAlerts(prev => [{
      id: Math.random().toString(36).substr(2, 9),
      msg: message,
      time: new Date().toLocaleTimeString(),
      type
    }, ...prev].slice(0, 50));
  };

  const handleThreatClick = async (threat: Threat) => {
    setSelectedThreat(threat);
    setAiAnalysis(null);
    const analysis = await analyzeThreat(threat);
    setAiAnalysis(analysis);
  };

  const handleRefresh = async () => {
    fetchLiveIntelligence();
    const liveActors = await fetchLiveActors();
    setActors(liveActors);
    const liveAssets = await fetchLiveAssets();
    setAssets(liveAssets);
  };

  const handleAction = (actionLabel: string) => {
    notify(`Action Initialized: ${actionLabel}`, 'info');
  };

  const startTraining = async () => {
    if (isTraining) return;
    
    setIsTraining(true);
    setTrainingProgress(0);
    setTrainingLogs(['[SYSTEM] INITIALIZING NEURAL KERNEL...', '[DB] SHARDING THREAT INTEL DATASET...']);
    setTrainingEpochs([]);
    setEvalResult(null);

    const logs = [
      '[KERN] ALLOCATING WEIGHT TENSORS...',
      '[GPU] SYNCING 48-CORE ACCELERATOR ARRARY...',
      '[DATA] STRATIFYING BREACH METADATA...',
      '[TRAIN] BEGINNING EPOCH OPTIMIZATION...',
      '[MATH] COMPUTING STOCHASTIC GRADIENTS...',
      '[TRAIN] LOSS FUNCTION CONVERGING...',
      '[TRAIN] ACCURACY THRESHOLD MATCHED.',
      '[SYSTEM] NEURAL MODEL WEIGHTS SYNCHRONIZED.'
    ];

    let currentEpochs: any[] = [];
    
    for (let i = 0; i <= 100; i += 5) {
      setTrainingProgress(i);
      if (i % 20 === 0 && logs.length > 0) {
        const nextLog = logs.shift();
        if (nextLog) setTrainingLogs(prev => [...prev.slice(-10), nextLog]);
      }
      
      if (i % 10 === 0) {
        const epoch = i / 10;
        currentEpochs.push({
          epoch,
          loss: Math.max(0.1, 0.9 - (i / 150)),
          accuracy: Math.min(0.99, 0.4 + (i / 180))
        });
        setTrainingEpochs([...currentEpochs]);
      }
      
      await new Promise(r => setTimeout(r, 150));
    }

    setIsTraining(false);
    notify('ShadowGuard Neural Model Trained', 'success');
  };

  const runEvaluation = async () => {
    notify('Running Neural Policy Evaluation...', 'info');
    const result = await analyzeThreat({
      source: 'Internal Neural Engine',
      title: 'Model Weights Audit',
      content: `Analyze the current model accuracy of ${trainingEpochs[trainingEpochs.length - 1]?.accuracy * 100}% and loss of ${trainingEpochs[trainingEpochs.length - 1]?.loss || 0}. Is the model ready for production deployment?`
    } as any);
    setEvalResult(result);
  };

  const chartData = useMemo(() => [
    { name: '00:00', threats: 12 },
    { name: '04:00', threats: 15 },
    { name: '08:00', threats: 35 },
    { name: '12:00', threats: 28 },
    { name: '16:00', threats: 42 },
    { name: '20:00', threats: 32 },
    { name: '24:00', threats: 25 },
  ], []);

  const stats: DashboardStats = useMemo(() => {
    const critical = threats.filter(t => t.severity === 'CRITICAL').length;
    const high = threats.filter(t => t.severity === 'HIGH').length;
    
    // Dynamic risk score calculation based on live intel
    const baseRisk = 40 + (critical * 5) + (high * 2);
    const riskScore = Math.min(99.9, Math.max(10, baseRisk + (Math.random() * 5)));

    return {
      globalRiskScore: parseFloat(riskScore.toFixed(1)),
      activeThreats: threats.length * 48 + 56, // Scaled for global monitoring context
      leaksLast24h: threats.length,
      remediatedThreats: 145 + remediationLogs.filter(l => l.s === 'COMPLETED').length,
    };
  }, [threats, remediationLogs]);

  if (authLoading) {
    return (
      <div className="h-screen bg-bg flex flex-col items-center justify-center gap-4 text-text-secondary font-mono text-[10px] uppercase tracking-[0.3em]">
        <motion.div 
          animate={{ rotate: 360 }}
          transition={{ duration: 2, repeat: Infinity, ease: "linear" }}
          className="w-8 h-8 border-2 border-accent border-t-transparent rounded-full"
        />
        <span>Establishing Neural Link...</span>
      </div>
    );
  }

  if (!user && view === 'startup') {
    return <LandingPage onStartLogin={() => setView('login')} riskScore={stats.globalRiskScore} />;
  }

  if (!user && view === 'login') {
    return (
      <LoginPage
        onLogin={handleLogin}
        onBack={() => setView('startup')}
        isLoading={loginLoading}
        errorMessage={loginError}
      />
    );
  }

  return (
    <div className="flex flex-col h-screen overflow-hidden bg-bg font-sans">
      {/* Global Notifications Toast */}
      <AnimatePresence>
        {notification && (
          <motion.div
            initial={{ opacity: 0, y: -20, x: '-50%' }}
            animate={{ opacity: 1, y: 20, x: '-50%' }}
            exit={{ opacity: 0, y: -20, x: '-50%' }}
            className={cn(
              "fixed top-4 left-1/2 z-50 px-6 py-3 rounded-lg shadow-2xl border flex items-center gap-3 backdrop-blur-md",
              notification.type === 'success' && "bg-success/20 border-success text-success",
              notification.type === 'info' && "bg-accent/20 border-accent text-accent",
              notification.type === 'warning' && "bg-warning/20 border-warning text-warning",
              notification.type === 'error' && "bg-critical/20 border-critical text-critical"
            )}
          >
            <Shield className="w-4 h-4" />
            <span className="text-xs font-bold uppercase tracking-wider">{notification.message}</span>
          </motion.div>
        )}
      </AnimatePresence>

      {/* Top Header */}
      <header className="h-[64px] border-b border-border flex items-center justify-between px-6 bg-surface shrink-0 z-10 transition-colors">
        <div 
          onClick={() => setActiveTab('dashboard')}
          className="logo flex items-center gap-2.5 font-bold text-[18px] tracking-tight text-white uppercase cursor-pointer"
        >
          <div className="w-6 h-6 bg-accent rounded flex items-center justify-center text-xs text-white shadow-[0_0_15px_rgba(59,130,246,0.2)]">S</div>
          SHADOWGUARD <span className="font-light opacity-50 ml-1">TACTICAL AI</span>
        </div>
        
        <div className="hidden lg:flex gap-6 font-mono text-[11px] uppercase text-text-secondary">
          <div className="flex items-center gap-2">
            <div className="w-1.5 h-1.5 rounded-full bg-success shadow-[0_0_8px_var(--color-success)]" /> 
            INGESTION: ACTIVE
          </div>
          <div className="flex items-center gap-2">
            <div className="w-1.5 h-1.5 rounded-full bg-success shadow-[0_0_8px_var(--color-success)]" /> 
            PROXIES: 48 NODE ROTATION
          </div>
          <div className="flex items-center gap-2 animate-pulse">
            <div className="w-1.5 h-1.5 rounded-full bg-accent shadow-[0_0_8px_var(--color-accent)]" /> 
            ANALYZING...
          </div>
        </div>

        <div className="flex items-center gap-4">
           <button 
            onClick={() => setActiveTab('notifications')}
            className={cn(
              "p-2 transition-colors relative rounded",
              activeTab === 'notifications' ? "text-accent bg-accent/10" : "text-text-secondary hover:text-white"
            )}
           >
             <Bell className="w-5 h-5" />
             {alerts.length > 0 && (
               <span className="absolute top-0.5 right-0.5 min-w-[12px] h-[12px] flex items-center justify-center bg-critical text-[7px] font-black text-white rounded-full px-0.5 border border-surface scale-110">
                 {alerts.length > 99 ? '99+' : alerts.length}
               </span>
             )}
           </button>
           <button 
            onClick={() => setActiveTab('settings')}
            className={cn(
              "p-2 transition-colors rounded",
              activeTab === 'settings' ? "text-accent bg-accent/10" : "text-text-secondary hover:text-white"
            )}
           >
             <Settings className="w-5 h-5" />
           </button>
           <div className="h-6 w-px bg-border mx-2"></div>
           <div className="flex items-center gap-3">
              <div 
                className="w-8 h-8 rounded bg-accent/10 border border-accent/20 flex items-center justify-center cursor-pointer hover:bg-accent/20 transition-all group"
                onClick={handleLogout}
                title="Secure Logout"
              >
                <LogOut className="w-4 h-4 text-accent group-hover:scale-110" />
              </div>
              <div className="hidden sm:block">
                <div className="text-xs font-semibold text-text-primary capitalize">{user?.displayName?.split(' ')[0] || 'Agent'}</div>
                <div className="text-[9px] text-text-secondary uppercase font-mono tracking-tighter">Verified Access</div>
              </div>
           </div>
        </div>
      </header>

      {/* Main Grid Layout */}
      <main className="flex-1 grid grid-cols-[240px_1fr_280px] overflow-hidden">
        {/* Left Sidebar (Navigation) */}
        <aside className="sidebar border-r border-border bg-surface py-5 flex flex-col overflow-y-auto shrink-0">
          <div className="mb-6">
            <div className="px-5 mb-2 text-[11px] font-bold text-text-secondary uppercase tracking-widest opacity-60">Intelligence</div>
            <NavItem icon={Globe} label="Threat Feed" active={activeTab === 'threats'} onClick={() => setActiveTab('threats')} />
            <NavItem icon={Key} label="Asset Fingerprints" active={activeTab === 'assets'} onClick={() => setActiveTab('assets')} />
            <NavItem icon={Users} label="Actor Profiles" active={activeTab === 'actors'} onClick={() => setActiveTab('actors')} />
          </div>

          <div className="mb-6">
            <div className="px-5 mb-2 text-[11px] font-bold text-text-secondary uppercase tracking-widest opacity-60">Analysis</div>
            <NavItem icon={Activity} label="Credibility Matrix" active={activeTab === 'dashboard'} onClick={() => setActiveTab('dashboard')} />
            <NavItem icon={Brain} label="Neural Engine" active={activeTab === 'neural-engine'} onClick={() => setActiveTab('neural-engine')} />
            <NavItem icon={RefreshCw} label="Historical Leaks" active={activeTab === 'history'} onClick={() => setActiveTab('history')} />
            <NavItem icon={Search} label="Source Reputation" active={activeTab === 'reputation'} onClick={() => setActiveTab('reputation')} />
          </div>

          <div className="mb-6 mt-auto border-t border-border pt-6">
            <div className="px-5 mb-2 text-[11px] font-bold text-text-secondary uppercase tracking-widest opacity-60">Action</div>
            <NavItem icon={Shield} label="Remediation Queue" active={activeTab === 'remediation'} onClick={() => setActiveTab('remediation')} />
            <NavItem icon={ExternalLink} label="Takedown Services" active={activeTab === 'takedown'} onClick={() => setActiveTab('takedown')} />
          </div>
        </aside>

        {/* Middle Column (Main Content Area) */}
        <section className="content p-6 flex flex-col gap-6 overflow-y-auto bg-bg/30 relative">
          {/* Dashboard Shared Stats (Visible in many views) */}
          {!['settings', 'notifications'].includes(activeTab) && (
            <div className="stats-row grid grid-cols-1 sm:grid-cols-3 gap-5 shrink-0">
              <StatCard label="GLOBAL RISK SCORE" value={stats.globalRiskScore} trend="↑ Dynamic Assessment" trendColor="#F59E0B" />
              <StatCard label="THREATS DETECTED" value={stats.activeThreats.toLocaleString()} trend="Real-Time Node Analysis" trendColor="#10B981" />
              <StatCard label="ACTIVE ASSETS" value={assets.length * 164 + 22} trend={`Monitoring ${assets.length} Strategic Assets`} />
            </div>
          )}

          <AnimatePresence mode="wait">
            {activeTab === 'actor-trace' && selectedActor && (
              <motion.div key="trace-view" initial={{ opacity: 0, y: 10 }} animate={{ opacity: 1, y: 0 }} className="flex-1 pro-box flex flex-col overflow-hidden">
                <div className="px-6 py-4 border-b border-border bg-white/[0.01] flex items-center justify-between">
                  <div className="flex items-center gap-3">
                    <button onClick={() => setActiveTab('actors')} className="p-1 hover:bg-white/5 rounded text-text-secondary">
                      <ChevronRight className="w-4 h-4 rotate-180" />
                    </button>
                    <h3 className="text-sm font-bold text-white uppercase tracking-widest leading-none">Intelligence Trace: {selectedActor.alias}</h3>
                  </div>
                  <SeverityBadge severity="HIGH" />
                </div>
                <div className="p-8 space-y-8 overflow-y-auto">
                   <div className="grid grid-cols-3 gap-6">
                      <div className="p-6 bg-surface border border-border rounded-lg text-center">
                        <Globe className="w-6 h-6 text-accent mx-auto mb-3" />
                        <div className="text-2xl font-bold font-mono text-white underline decoration-accent/30">8.12.92.1</div>
                        <div className="text-[10px] text-text-secondary uppercase mt-2">EXIT NODE IP</div>
                      </div>
                      <div className="p-6 bg-surface border border-border rounded-lg text-center">
                        <Terminal className="w-6 h-6 text-accent mx-auto mb-3" />
                        <div className="text-2xl font-bold font-mono text-white">X86_64</div>
                        <div className="text-[10px] text-text-secondary uppercase mt-2">OS SIGNATURE</div>
                      </div>
                      <div className="p-6 bg-surface border border-border rounded-lg text-center">
                        <Activity className="w-6 h-6 text-accent mx-auto mb-3" />
                        <div className="text-2xl font-bold font-mono text-white">12.4ms</div>
                        <div className="text-[10px] text-text-secondary uppercase mt-2">LATENCY JITTER</div>
                      </div>
                   </div>
                   <div className="pro-box p-6 font-mono text-[12px] text-success/80 space-y-1">
                      <div>[SYSTEM] INITIALIZING PACKET INTERCEPTION...</div>
                      <motion.div initial={{ opacity: 0 }} animate={{ opacity: 1 }} transition={{ delay: 0.5 }}>[DB] CROSS-REFERENCING {selectedActor.alias} ON I2P...</motion.div>
                      <motion.div initial={{ opacity: 0 }} animate={{ opacity: 1 }} transition={{ delay: 1.0 }}>[NET] ESTABLISHING TUNNEL THROUGH 14 NODES...</motion.div>
                      <motion.div initial={{ opacity: 0 }} animate={{ opacity: 1 }} transition={{ delay: 1.5 }} className="text-white animate-pulse">[ACTIVE] MONITORING ENCRYPTED PAYLOADS...</motion.div>
                   </div>
                </div>
              </motion.div>
            )}

            {activeTab === 'asset-reset' && selectedAsset && (
              <motion.div key="asset-reset" initial={{ opacity: 0 }} animate={{ opacity: 1 }} className="flex-1 pro-box p-8 flex flex-col items-center justify-center text-center">
                <RefreshCw className="w-16 h-16 text-accent mb-6 animate-spin-slow" />
                <h3 className="text-xl font-bold text-white uppercase tracking-tighter mb-4">Cryptographic Hash Rotation</h3>
                <p className="text-sm text-text-secondary max-w-md mb-8">You are initiating a global rotation of the fingerprint signature for <span className="text-accent font-bold uppercase">{selectedAsset.label}</span>. This will invalidate all previous detection markers.</p>
                <div className="w-full max-w-sm p-4 bg-bg border border-border rounded font-mono text-xs text-left mb-8">
                  <div className="text-text-secondary mb-2 uppercase opacity-50">Old Signature:</div>
                  <div className="text-text-primary break-all mb-4 uppercase">SHA256: 4f8d2e...9a23</div>
                  <div className="text-accent mb-2 uppercase opacity-50">New Signature:</div>
                  <div className="text-white break-all blur-[2px] hover:blur-none transition-all cursor-pointer uppercase">SHA256: 2a1c93...f8e1</div>
                </div>
                <div className="flex gap-4">
                  <button onClick={() => setActiveTab('assets')} className="px-8 py-3 border border-border hover:bg-white/5 rounded font-bold uppercase text-[11px] tracking-widest text-text-secondary">Cancel</button>
                  <button onClick={() => { 
                    notify('Hash Signature Rotated', 'success'); 
                    setRemediationLogs(prev => [
                      {
                        id: `asset-rot-${Date.now()}`,
                        t: new Date().toISOString().replace('T', ' ').slice(0, 16),
                        a: selectedAsset.value,
                        ac: 'Cryptographic Hash Rotation',
                        s: 'COMPLETED'
                      },
                      ...prev
                    ]);
                    setActiveTab('remediation'); 
                  }} className="px-8 py-3 bg-accent text-white rounded font-bold uppercase text-[11px] tracking-widest shadow-xl shadow-accent/20">Finalize Rotation</button>
                </div>
              </motion.div>
            )}

            {activeTab === 'asset-audit' && selectedAsset && (
              <motion.div key="asset-audit" initial={{ opacity: 0 }} animate={{ opacity: 1 }} className="flex-1 pro-box overflow-hidden flex flex-col">
                <div className="px-6 py-4 border-b border-border flex items-center justify-between">
                  <div className="flex items-center gap-3">
                    <button onClick={() => setActiveTab('assets')} className="p-1 hover:bg-white/5 rounded text-text-secondary">
                      <ChevronRight className="w-4 h-4 rotate-180" />
                    </button>
                    <span className="text-sm font-bold uppercase text-white">Full Pulse Audit: {selectedAsset.label}</span>
                  </div>
                  <button onClick={() => setActiveTab('assets')} className="text-xs text-text-secondary hover:text-white uppercase font-bold">Close</button>
                </div>
                <div className="p-8 space-y-6 flex-1 overflow-y-auto">
                   <div className="grid grid-cols-2 gap-6">
                      <div className="p-6 border border-border rounded-lg bg-surface">
                        <div className="text-[10px] text-text-secondary uppercase mb-2">Exposure Surface</div>
                        <div className="text-3xl font-bold text-white font-mono uppercase">2.4%</div>
                        <div className="mt-4 h-1 w-full bg-white/5 rounded-full overflow-hidden leading-none">
                          <div className="h-full bg-success w-[2.4%]" />
                        </div>
                      </div>
                      <div className="p-6 border border-border rounded-lg bg-surface">
                        <div className="text-[10px] text-text-secondary uppercase mb-2">Integrity Score</div>
                        <div className="text-3xl font-bold text-success font-mono uppercase">98/100</div>
                        <p className="text-[10px] text-text-secondary mt-2">Verified across 422 darknet forums.</p>
                      </div>
                   </div>
                   <div className="pro-box p-6 bg-bg flex flex-col gap-4">
                      <div className="flex justify-between items-center text-xs">
                         <span className="text-text-primary">Tor Link Integrity</span>
                         <span className="text-success font-bold font-mono">OK</span>
                      </div>
                      <div className="h-px bg-border w-full" />
                      <div className="flex justify-between items-center text-xs">
                         <span className="text-text-primary">Credential Stuffing Guard</span>
                         <span className="text-success font-bold font-mono">ACTIVE</span>
                      </div>
                      <div className="h-px bg-border w-full" />
                      <div className="flex justify-between items-center text-xs">
                         <span className="text-text-primary">Source Code Leakage</span>
                         <span className="text-warning font-bold font-mono">REVIEW REQ.</span>
                      </div>
                   </div>
                </div>
              </motion.div>
            )}

            {activeTab === 'leak-detail' && selectedLeak && (
              <motion.div key="leak-detail" initial={{ opacity: 0, scale: 0.95 }} animate={{ opacity: 1, scale: 1 }} className="flex-1 pro-box flex flex-col overflow-hidden">
                <div className="px-6 py-4 border-b border-border flex items-center justify-between">
                  <div className="flex items-center gap-3">
                    <button onClick={() => setActiveTab('history')} className="p-1 hover:bg-white/5 rounded text-text-secondary">
                      <ChevronRight className="w-4 h-4 rotate-180" />
                    </button>
                    <span className="text-sm font-bold uppercase text-white">Forensic Breach Report: {selectedLeak.name}</span>
                  </div>
                  <div className="flex items-center gap-2">
                    <span className="text-[10px] text-text-secondary uppercase">Status:</span>
                    <span className="text-[10px] font-bold text-success uppercase">ARCHIVED</span>
                  </div>
                </div>
                <div className="p-8 space-y-8 overflow-y-auto">
                   <div className="flex items-start justify-between">
                      <div className="space-y-1">
                        <div className="text-[10px] text-text-secondary uppercase">Breach Date</div>
                        <div className="text-xl font-bold text-white font-mono">{selectedLeak.date}</div>
                      </div>
                      <div className="text-right">
                        <div className="text-[10px] text-text-secondary uppercase mb-1">Impact Assessment</div>
                        <SeverityBadge severity={selectedLeak.impact.toUpperCase() as any} />
                      </div>
                   </div>
                   <div className="grid grid-cols-2 gap-8">
                     <div className="space-y-4">
                        <h4 className="text-xs font-bold text-text-primary uppercase border-l-2 border-accent pl-2">Compromised Data Types</h4>
                        <div className="flex flex-wrap gap-2 text-[10px] uppercase font-bold">
                           <span className="px-2 py-1 bg-white/5 rounded">Email Addresses</span>
                           <span className="px-2 py-1 bg-white/5 rounded">BCrypt Hashes</span>
                           <span className="px-2 py-1 bg-white/5 rounded">OAuth Tokens</span>
                           <span className="px-2 py-1 bg-white/5 rounded">Internal API Keys</span>
                        </div>
                     </div>
                     <div className="space-y-4">
                        <h4 className="text-xs font-bold text-text-primary uppercase border-l-2 border-accent pl-2">Remediation Status</h4>
                        <ul className="space-y-2 text-xs text-text-secondary">
                           <li className="flex items-center gap-2 font-mono"><CheckCircle2 className="w-3 h-3 text-success" /> All compromised keys rotated.</li>
                           <li className="flex items-center gap-2 font-mono"><CheckCircle2 className="w-3 h-3 text-success" /> User notification wave 1 complete.</li>
                           <li className="flex items-center gap-2 font-mono"><CheckCircle2 className="w-3 h-3 text-success" /> Law enforcement rapport filed.</li>
                        </ul>
                     </div>
                   </div>
                   <div className="p-6 bg-surface border border-border rounded-lg">
                      <h4 className="text-xs font-bold text-white uppercase mb-4 font-mono">Extracted Intelligence Summary</h4>
                      <p className="text-sm text-text-secondary leading-relaxed">
                        The {selectedLeak.name} breach was first identified on 8-bit paste sites before escalating to primary darknet marketplaces. The threat actor utilized a known vulnerability in the legacy reporting module (CVE-2024-X11) to achieve persistence. Forensic analysis confirms that production databases remained isolated from the breach path.
                      </p>
                   </div>
                </div>
              </motion.div>
            )}

            {activeTab === 'threats' && (
              <motion.div 
                key="threats-tab"
                initial={{ opacity: 0, x: 10 }}
                animate={{ opacity: 1, x: 0 }}
                exit={{ opacity: 0, x: -10 }}
                className="pro-box flex-1 flex flex-col overflow-hidden"
              >
                <div className="px-4 py-3 border-b border-border bg-white/[0.02] flex items-center justify-between shrink-0">
                  <span className="text-[11px] font-bold text-text-primary uppercase tracking-widest">Live Intelligence Feed</span>
                  <button 
                    onClick={handleRefresh}
                    className="flex items-center gap-2 text-[10px] text-accent font-bold hover:text-white transition-colors uppercase"
                  >
                    <RefreshCw className={cn("w-3 h-3", analyzing && "animate-spin")} />
                    Refresh Feed
                  </button>
                </div>
                <div className="overflow-y-auto flex-1 custom-scrollbar">
                  <table className="w-full text-left border-collapse">
                    <thead className="sticky top-0 bg-surface/90 backdrop-blur-sm z-5">
                      <tr className="border-b border-border">
                        <th className="px-4 py-3 text-[10px] font-bold text-text-secondary uppercase tracking-wider">Source</th>
                        <th className="px-4 py-3 text-[10px] font-bold text-text-secondary uppercase tracking-wider">Detected Asset</th>
                        <th className="px-4 py-3 text-[10px] font-bold text-text-secondary uppercase tracking-wider">Type</th>
                        <th className="px-4 py-3 text-[10px] font-bold text-text-secondary uppercase tracking-wider">Severity</th>
                        <th className="px-4 py-3 text-[10px] font-bold text-text-secondary uppercase tracking-wider text-right">Action</th>
                      </tr>
                    </thead>
                    <tbody className="font-mono text-[12px]">
                      {threats.map((threat) => (
                        <tr 
                          key={threat.id} 
                          onClick={() => handleThreatClick(threat)}
                          className={cn(
                            "border-b border-border hover:bg-white/[0.03] transition-colors cursor-pointer group",
                            selectedThreat?.id === threat.id && "bg-accent/5 font-medium"
                          )}
                        >
                          <td className="px-4 py-4 text-text-primary">{threat.source}</td>
                          <td className="px-4 py-4 text-text-secondary group-hover:text-text-primary transition-colors">
                            {threat.extractedAssets[0] || 'Unknown'}
                          </td>
                          <td className="px-4 py-4 text-text-secondary">{threat.sourceType}</td>
                          <td className="px-4 py-4"><SeverityBadge severity={threat.severity} /></td>
                              <td className="px-4 py-4 text-right">
                                <span className={cn(
                                  "text-[10px] font-bold uppercase py-1 px-2 rounded",
                                  threat.status === 'NEW' ? 'text-accent bg-accent/10' : 
                                  threat.status === 'REMEDIATED' ? 'text-success bg-success/10' :
                                  'text-text-secondary bg-white/5'
                                )}>
                                  {threat.status}
                                </span>
                              </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </motion.div>
            )}

             {activeTab === 'neural-engine' && (
               <motion.div 
                key="neural-engine"
                initial={{ opacity: 0 }}
                animate={{ opacity: 1 }}
                className="flex-1 flex flex-col gap-6 overflow-hidden"
               >
                 <div className="grid grid-cols-1 lg:grid-cols-2 gap-6 shrink-0">
                    <div className="pro-box p-6 flex flex-col">
                       <div className="flex justify-between items-center mb-6">
                         <div className="flex items-center gap-3">
                           <div className="p-2 bg-accent/10 rounded border border-accent/20">
                             <Brain className="w-5 h-5 text-accent" />
                           </div>
                           <div>
                             <h3 className="text-sm font-bold text-white uppercase tracking-widest">Neural Kernel Research</h3>
                             <p className="text-[10px] text-text-secondary uppercase">Status: {isTraining ? 'FETCHING INTEL' : 'CONNECTED'}</p>
                           </div>
                         </div>
                         <button 
                                                     onClick={async () => {
                             setIsTraining(true);
                             setTrainingProgress(0);
                             setTrainingEpochs([]);
                             setTrainingLogs(['[SYSTEM] ACCESSING NEURAL NEWS FEED...', '[DB] SCANNING GLOBAL RESEARCH REPOS...']);
                             
                             const interval = setInterval(() => {
                               setTrainingProgress(prev => Math.min(prev + 5, 95));
                               setTrainingEpochs(prev => {
                                 const nextEpoch = prev.length + 1;
                                 return [...prev, {
                                   epoch: nextEpoch,
                                   accuracy: Math.min(0.98, 0.4 + (nextEpoch * 0.05) + (Math.random() * 0.02)),
                                   loss: Math.max(0.05, 0.8 - (nextEpoch * 0.06) + (Math.random() * 0.03))
                                 }].slice(-20);
                               });
                             }, 800);

                             const news = await fetchNeuralNews();
                             clearInterval(interval);
                             
                             setTrainingLogs(news);
                             setIsTraining(false);
                             setTrainingProgress(100);
                             notify('Neural Research Contextualized', 'success');
                           }}
                          disabled={isTraining}
                          className={cn(
                            "px-4 py-2 rounded text-[10px] font-bold uppercase tracking-widest transition-all",
                            isTraining ? "bg-white/5 text-text-secondary cursor-not-allowed" : "bg-accent text-white shadow-lg shadow-accent/20 hover:scale-105"
                          )}
                         >
                           {isTraining ? 'Fetching...' : 'Scan Live Research'}
                         </button>
                       </div>
                       
                       <div className="space-y-4 flex-1">
                          <div className="flex justify-between text-[10px] font-mono text-text-secondary uppercase">
                             <span>Progress</span>
                             <span>{trainingProgress}%</span>
                          </div>
                          <div className="h-2 w-full bg-white/5 rounded-full overflow-hidden">
                             <motion.div 
                               initial={{ width: 0 }}
                               animate={{ width: `${trainingProgress}%` }}
                               className="h-full bg-accent"
                             />
                          </div>
                          <div className="pro-box bg-bg/50 p-4 font-mono text-[11px] h-[160px] overflow-y-auto custom-scrollbar">
                             {trainingLogs.length > 0 ? trainingLogs.map((log, i) => (
                               <div key={i} className={cn("mb-2 border-l-2 pl-3 py-1", log.includes('[RESEARCH]') ? 'border-accent text-text-primary' : 'border-success/30 text-success/70')}>
                                 {log}
                               </div>
                             )) : (
                               <div className="text-text-secondary italic">No research data fetched yet. Initiate scan to connect to live research hubs.</div>
                             )}
                             {isTraining && <div className="animate-pulse text-accent mt-2">_ EXECUTING_INTEL_GATHERING</div>}
                          </div>
                       </div>
                    </div>

                    <div className="pro-box p-6 h-[300px]">
                       <div className="flex justify-between items-center mb-6">
                         <h3 className="text-xs font-bold text-text-primary uppercase tracking-widest">Intelligence Convergence</h3>
                         <div className="flex gap-4 text-[10px] uppercase font-bold text-text-secondary">
                            <span className="flex items-center gap-1.5"><div className="w-2 h-2 rounded-full bg-accent" /> Accuracy</span>
                            <span className="flex items-center gap-1.5"><div className="w-2 h-2 rounded-full bg-critical" /> Loss</span>
                         </div>
                       </div>
                       <ResponsiveContainer width="100%" height="100%">
                         <LineChart data={trainingEpochs}>
                            <CartesianGrid strokeDasharray="3 3" stroke="#222632" vertical={false} />
                            <XAxis dataKey="epoch" stroke="#475569" fontSize={10} axisLine={false} tickLine={false} label={{ value: 'Scan Step', position: 'insideBottom', offset: -5, fontSize: 10, fill: '#475569' }} />
                            <YAxis stroke="#475569" fontSize={10} axisLine={false} tickLine={false} />
                            <Tooltip contentStyle={{ backgroundColor: '#12141C', border: '1px solid #222632', color: '#E2E8F0' }} />
                            <Line name="Signal Strength" type="monotone" dataKey="accuracy" stroke="#3B82F6" strokeWidth={2} dot={false} isAnimationActive={false} />
                            <Line name="Contextual Noise" type="monotone" dataKey="loss" stroke="#EF4444" strokeWidth={2} dot={false} isAnimationActive={false} />
                         </LineChart>
                       </ResponsiveContainer>
                    </div>
                 </div>

                 <div className="flex-1 pro-box flex flex-col overflow-hidden">
                    <div className="px-6 py-4 border-b border-border bg-white/[0.01] flex items-center justify-between">
                       <div className="flex items-center gap-2">
                          <BarChart3 className="w-4 h-4 text-text-secondary" />
                          <h3 className="text-sm font-bold text-white uppercase tracking-widest">Model Policy Evaluation</h3>
                       </div>
                       <button 
                        onClick={runEvaluation}
                        disabled={trainingProgress < 100 || analyzing}
                        className={cn(
                          "px-4 py-2 border rounded text-[10px] font-bold uppercase tracking-widest transition-all",
                          trainingProgress < 100 || analyzing ? "border-border text-text-secondary cursor-not-allowed" : "border-accent/40 text-accent hover:bg-accent/10"
                        )}
                       >
                         {analyzing ? 'Evaluating...' : 'Run Audit'}
                       </button>
                    </div>
                    <div className="p-8 flex-1 overflow-y-auto">
                       {evalResult ? (
                         <div className="space-y-6">
                            <div className="flex items-start gap-4">
                               <div className="w-10 h-10 rounded bg-success/10 border border-success/20 flex items-center justify-center shrink-0">
                                  <Shield className="w-5 h-5 text-success" />
                               </div>
                               <div className="space-y-4">
                                  <div className="text-xs font-bold text-white uppercase tracking-widest">Audit Passed: Weights Stabilized</div>
                                  <div className="pro-box bg-white/[0.02] p-6 text-sm text-text-secondary leading-relaxed font-mono">
                                    {evalResult}
                                  </div>
                                  <div className="flex gap-4">
                                     <button className="px-6 py-3 bg-white/5 border border-border text-xs font-bold uppercase text-white hover:bg-white/10 rounded transition-all">Export Weights (.h5)</button>
                                     <button className="px-6 py-3 bg-success text-white text-xs font-bold uppercase rounded shadow-lg shadow-success/20">Deploy to Edge</button>
                                  </div>
                               </div>
                            </div>
                         </div>
                       ) : (
                         <div className="h-full flex flex-col items-center justify-center text-center py-12">
                            <Zap className="w-12 h-12 text-white/10 mb-4" />
                            <p className="text-sm text-text-secondary max-w-sm">Complete a full kernel training cycle to unlock deep policy evaluation and production deployment options.</p>
                         </div>
                       )}
                    </div>
                 </div>
               </motion.div>
             )}

             {activeTab === 'dashboard' && (
               <motion.div 
                key="dashboard-tab"
                initial={{ opacity: 0 }}
                animate={{ opacity: 1 }}
                className="space-y-6"
               >
                 <div className="pro-box p-6 h-[400px]">
                    <div className="flex justify-between items-center mb-8">
                      <h3 className="text-xs font-bold uppercase tracking-widest text-text-primary">Regional Threat Vector Mapping</h3>
                      <div className="flex items-center gap-3">
                         <button 
                            onClick={handleRefresh}
                            className="flex items-center gap-1.5 p-1.5 rounded bg-accent/10 border border-accent/20 hover:bg-accent/20 transition-all"
                         >
                            <RefreshCw className="w-3 h-3 text-accent" />
                         </button>
                         <div className="flex items-center gap-1.5">
                            <div className="w-2 h-2 rounded-full bg-accent" />
                            <span className="text-[10px] text-text-secondary uppercase">Active Probes</span>
                         </div>
                      </div>
                    </div>
                    <ResponsiveContainer width="100%" height="100%">
                      <AreaChart data={chartData}>
                        <defs>
                          <linearGradient id="areaGradient" x1="0" y1="0" x2="0" y2="1">
                            <stop offset="5%" stopColor="#3B82F6" stopOpacity={0.2} />
                            <stop offset="95%" stopColor="#3B82F6" stopOpacity={0} />
                          </linearGradient>
                        </defs>
                        <CartesianGrid strokeDasharray="3 3" stroke="#222632" vertical={false} />
                        <XAxis dataKey="name" stroke="#475569" fontSize={10} axisLine={false} tickLine={false} />
                        <YAxis stroke="#475569" fontSize={10} axisLine={false} tickLine={false} />
                        <Tooltip contentStyle={{ backgroundColor: '#12141C', border: '1px solid #222632', color: '#E2E8F0' }} />
                        <Area type="monotone" dataKey="threats" stroke="#3B82F6" strokeWidth={2} fill="url(#areaGradient)" />
                      </AreaChart>
                    </ResponsiveContainer>
                 </div>
               </motion.div>
            )}

            {['actors', 'assets', 'history', 'reputation', 'takedown'].includes(activeTab) && (
              <motion.div key={activeTab} initial={{ opacity: 0, scale: 0.98 }} animate={{ opacity: 1, scale: 1 }} className="flex-1 pro-box flex flex-col overflow-hidden">
                <div className="px-6 py-4 border-b border-border bg-white/[0.01] flex items-center justify-between">
                   <h3 className="text-sm font-bold text-white uppercase tracking-widest">
                     {activeTab === 'actors' && 'Identity Correlation Engine'}
                     {activeTab === 'assets' && 'Asset Fingerprint Database'}
                     {activeTab === 'history' && 'Historical Breach Archive'}
                     {activeTab === 'reputation' && 'Source Reputation Radar'}
                     {activeTab === 'takedown' && 'Legal Takedown Manager'}
                   </h3>
                   <button onClick={handleRefresh} className="p-2 hover:bg-white/5 rounded transition-colors">
                     <RefreshCw className="w-4 h-4 text-text-secondary" />
                   </button>
                </div>
                
                <div className="p-8 flex-1 overflow-y-auto">
                   {activeTab === 'actors' && (
                     <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
                        {actorsLoading ? (
                          [...Array(6)].map((_, i) => (
                            <div key={i} className="p-8 border border-border rounded-lg bg-bg/50 animate-pulse flex flex-col items-center justify-center gap-4">
                              <RefreshCw className="w-8 h-8 animate-spin text-accent opacity-20" />
                              <div className="text-[10px] font-mono uppercase tracking-widest text-text-secondary">Resolving Identities...</div>
                            </div>
                          ))
                        ) : actors.map(actor => (
                          <div key={actor.id} className="p-4 bg-bg border border-border rounded-lg group hover:border-accent/40 transition-all">
                             <div className="flex items-center gap-3 mb-4">
                               <div className="w-10 h-10 rounded-full bg-accent/10 border border-accent/20 flex items-center justify-center">
                                 <Users className="w-5 h-5 text-accent" />
                               </div>
                               <div>
                                 <div className="text-sm font-bold text-white">{actor.alias}</div>
                                 <div className="text-[10px] text-text-secondary uppercase">Reputation: {actor.reputation}%</div>
                               </div>
                             </div>
                             <div className="space-y-2">
                               <div className="text-[10px] text-text-secondary uppercase">Known Forums</div>
                               <div className="flex flex-wrap gap-1">
                                 {actor.forums.map(f => (
                                   <span key={f} className="text-[10px] bg-white/5 px-1.5 py-0.5 rounded text-text-primary">{f}</span>
                                 ))}
                               </div>
                             </div>
                             <button 
                              onClick={() => {
                                setSelectedActor(actor);
                                setActiveTab('actor-trace');
                              }}
                              className="w-full mt-4 py-2 border border-border hover:bg-accent/10 hover:border-accent/50 text-[10px] uppercase font-bold text-text-secondary hover:text-accent transition-all rounded"
                             >
                               Initiate Trace
                             </button>
                          </div>
                        ))}
                     </div>
                   )}

                   {activeTab === 'assets' && (
                      <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
                        {assetsLoading ? (
                          [...Array(4)].map((_, i) => (
                            <div key={i} className="p-12 border border-border rounded-lg bg-bg/50 animate-pulse flex flex-col items-center justify-center gap-4">
                              <Database className="w-8 h-8 text-accent opacity-20" />
                              <div className="text-[10px] font-mono uppercase tracking-widest text-text-secondary">Syncing Asset Registry...</div>
                            </div>
                          ))
                        ) : assets.map(asset => (
                          <div key={asset.id} className="p-5 bg-bg border border-border rounded-lg">
                            <div className="flex justify-between items-start mb-4">
                              <div className="text-xs font-bold text-accent uppercase">{asset.label}</div>
                              <Database className="w-4 h-4 text-text-secondary" />
                            </div>
                            <div className="text-lg font-mono text-white mb-2 break-all">{asset.value}</div>
                            <div className="text-[10px] text-text-secondary uppercase">Asset Type: {asset.type}</div>
                            <div className="mt-4 flex gap-2">
                               <button 
                                onClick={() => {
                                  setSelectedAsset(asset);
                                  setActiveTab('asset-reset');
                                }} 
                                className="flex-1 py-2 bg-white/5 border border-border hover:bg-white/10 rounded text-[10px] uppercase font-bold text-text-secondary transition-all"
                               >
                                 Reset Hash
                               </button>
                               <button 
                                onClick={() => {
                                  setSelectedAsset(asset);
                                  setActiveTab('asset-audit');
                                }} 
                                className="flex-1 py-2 bg-accent/10 border border-accent/30 hover:bg-accent/20 rounded text-[10px] uppercase font-bold text-accent transition-all"
                               >
                                 Audit Now
                               </button>
                            </div>
                          </div>
                        ))}
                      </div>
                   )}

                   {activeTab === 'history' && (
                     <div className="space-y-4">
                        {[
                          { name: 'APOLLO_23 Leak', date: '2025-12-12', impact: 'High', status: 'Archive' },
                          { name: 'FINANCE_CORE Dump', date: '2025-11-04', impact: 'Critical', status: 'Archive' },
                          { name: 'TECH_CORP_DB', date: '2025-08-19', impact: 'Medium', status: 'Archive' },
                        ].map((item, i) => (
                          <div 
                            key={i} 
                            onClick={() => {
                              setSelectedLeak(item);
                              setActiveTab('leak-detail');
                            }}
                            className="p-4 bg-bg border border-border rounded-lg flex items-center justify-between group cursor-pointer hover:bg-white/[0.02]"
                          >
                             <div className="flex items-center gap-4">
                               <RefreshCw className="w-5 h-5 text-text-secondary" />
                               <div>
                                 <div className="text-sm font-bold text-white uppercase">{item.name}</div>
                                 <div className="text-[10px] text-text-secondary uppercase">Date: {item.date}</div>
                               </div>
                             </div>
                             <div className="flex items-center gap-6">
                               <div className="text-right">
                                 <div className="text-[10px] text-text-secondary uppercase mb-1">Impact</div>
                                 <span className={cn(
                                   "text-[10px] px-2 py-0.5 rounded border uppercase font-bold",
                                   item.impact === 'Critical' ? 'border-critical text-critical bg-critical/10' : 'border-warning text-warning bg-warning/10'
                                 )}>{item.impact}</span>
                               </div>
                               <ChevronRight className="w-5 h-5 text-border group-hover:text-accent transition-colors" />
                             </div>
                          </div>
                        ))}
                     </div>
                   )}

                   {activeTab === 'reputation' && (
                     <div className="space-y-6">
                       <div className="p-6 bg-accent/5 border border-accent/20 rounded-lg">
                         <div className="text-xs font-bold text-accent uppercase mb-2">Network Reputation Score</div>
                         <div className="text-4xl font-mono text-white tracking-widest">AA- (92.4)</div>
                         <p className="text-xs text-text-secondary mt-2">Aggregated reliability of all monitored darknet nodes and ingestion proxies.</p>
                       </div>
                       <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                         {['BreachForums', 'Russian Market', 'Dread', 'Exploit.in'].map(site => (
                           <div key={site} className="p-4 border border-border rounded bg-bg">
                             <div className="flex justify-between items-center mb-3">
                               <span className="text-sm text-white font-bold uppercase">{site}</span>
                               <span className="text-[10px] text-success font-bold uppercase">RELIABLE</span>
                             </div>
                             <div className="h-1.5 w-full bg-white/5 rounded-full overflow-hidden">
                               <div className="h-full bg-success w-[85%]" />
                             </div>
                             <div className="mt-3 flex justify-between text-[10px] text-text-secondary">
                               <span>INTEGRITY: 92%</span>
                               <span>UPTIME: 99.9%</span>
                             </div>
                           </div>
                         ))}
                       </div>
                     </div>
                   )}

                   {activeTab === 'takedown' && (
                     <div className="max-w-3xl mx-auto space-y-6">
                        <div className="text-center p-10 border border-dashed border-border rounded-xl bg-surface/30">
                          <Rocket className="w-12 h-12 text-accent mx-auto mb-4" />
                          <h4 className="text-xl font-bold text-white uppercase tracking-[0.2em] mb-2">Neural Takedown Manager</h4>
                          <p className="text-xs text-text-secondary max-w-md mx-auto">Automated domain neutralization and legal asset recovery. ShadowGuard interacts directly with Tier-1 registrars and regional ISPs.</p>
                        </div>
                        
                        {takedownStatus?.active ? (
                          <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
                             <div className="p-6 bg-surface border border-border rounded-lg flex flex-col gap-6">
                                <div className="space-y-4">
                                  <div className="flex justify-between items-center">
                                    <div className="flex items-center gap-2">
                                      <div className="w-2 h-2 rounded-full bg-accent animate-pulse" />
                                      <span className="text-[10px] font-bold text-white uppercase tracking-widest leading-none">Operation Status</span>
                                    </div>
                                    <span className="text-sm font-mono text-accent">{takedownStatus.progress}%</span>
                                  </div>
                                  <div className="h-1.5 w-full bg-white/5 rounded-full overflow-hidden">
                                     <motion.div 
                                       initial={{ width: 0 }} 
                                       animate={{ width: `${takedownStatus.progress}%` }} 
                                       className="h-full bg-accent"
                                     />
                                  </div>
                                </div>

                                <div className="flex-1 space-y-3">
                                   <div className="text-[10px] text-text-secondary uppercase font-bold tracking-widest">Neural Assessment</div>
                                   <div className="p-4 bg-bg border border-border rounded text-[11px] text-text-primary leading-relaxed min-h-[100px] flex items-center justify-center text-center">
                                      {analyzingURL ? (
                                        <div className="flex flex-col items-center gap-3 opacity-50">
                                          <RefreshCw className="w-4 h-4 animate-spin text-accent" />
                                          <span className="animate-pulse">Mapping infrastructure...</span>
                                        </div>
                                      ) : (
                                        <div className="whitespace-pre-wrap">{takedownStatus.analysis || "Analysis injection pending..."}</div>
                                      )}
                                   </div>
                                </div>

                                <button 
                                  onClick={() => setTakedownStatus(null)} 
                                  className="w-full py-2 bg-critical/10 border border-critical/20 text-critical text-[10px] font-bold uppercase tracking-widest hover:bg-critical/20 transition-all"
                                >
                                  Abort Operational Task
                                </button>
                             </div>

                             <div className="p-6 bg-surface border border-border rounded-lg flex flex-col">
                                <div className="text-[10px] text-text-secondary uppercase font-bold tracking-widest mb-4">Command Terminal Logs</div>
                                <div className="flex-1 bg-black/40 border border-border rounded p-4 font-mono text-[10px] space-y-1.5 overflow-y-auto custom-scrollbar h-[200px]">
                                   {takedownStatus.logs.map((log: string, i: number) => (
                                     <div key={i} className={cn("flex gap-2", log.includes('[SUCCESS]') ? 'text-success' : 'text-text-secondary')}>
                                        <span className="opacity-30">{String(i + 1).padStart(2, '0')}</span>
                                        <span>{log}</span>
                                     </div>
                                   ))}
                                   {takedownStatus.progress < 100 && (
                                     <div className="text-accent animate-pulse">_ EXECUTION_IN_PROGRESS</div>
                                   )}
                                </div>
                                <div className="mt-4 pt-4 border-t border-border">
                                   <div className="text-[9px] text-text-secondary uppercase">Associated Target</div>
                                   <div className="text-xs text-white font-mono truncate">{takedownStatus.url}</div>
                                </div>
                             </div>
                          </div>
                        ) : (
                          <div className="space-y-4 max-w-lg mx-auto">
                            <form onSubmit={(e) => {
                              e.preventDefault();
                              const url = (e.currentTarget.elements.namedItem('url') as HTMLInputElement).value;
                              startTakedown(url);
                            }} className="space-y-4">
                              <div className="relative">
                                <Target className="absolute left-4 top-1/2 -translate-y-1/2 w-4 h-4 text-text-secondary" />
                                <input name="url" placeholder="Paste Target URL (e.g. evil-phishing.su)" className="w-full bg-bg border border-border pl-12 pr-4 py-4 rounded-lg text-sm focus:outline-none focus:border-accent transition-all placeholder:text-text-secondary/30" required />
                              </div>
                              <div className="grid grid-cols-2 gap-4">
                                 <button type="submit" className="py-4 bg-accent text-white font-black uppercase text-xs rounded-lg shadow-xl shadow-accent/20 hover:scale-[1.02] active:scale-[0.98] transition-all flex items-center justify-center gap-2">
                                  <Zap className="w-4 h-4" />
                                  Initiate Takedown
                                 </button>
                                 <button type="button" onClick={() => setActiveTab('remediation')} className="py-4 bg-white/5 border border-border text-text-secondary hover:text-white font-bold uppercase text-[10px] rounded-lg tracking-widest">Remediation Log</button>
                              </div>
                            </form>
                            <p className="text-[9px] text-text-secondary uppercase tracking-[0.2em] text-center opacity-50 italic">Warning: Initiating take-down requests sends legal packets through ShadowGuard secure nodes.</p>
                          </div>
                        )}
                      </div>
                   )}
                </div>
              </motion.div>
            )}

            {activeTab === 'remediation' && (
              <motion.div key="remed-tab" initial={{ opacity: 0 }} animate={{ opacity: 1 }} className="pro-box overflow-hidden flex flex-col h-full">
                 <div className="px-4 py-3 border-b border-border bg-white/[0.02] flex items-center justify-between shrink-0">
                    <span className="text-[11px] font-bold text-text-primary uppercase tracking-widest">Remediation Audit Log</span>
                    <button 
                      onClick={() => handleAction('SOC Report Exported to CSV')}
                      className="text-[10px] text-accent font-bold hover:text-white transition-colors uppercase flex items-center gap-2"
                    >
                      <Database className="w-3 h-3" />
                      Export Report
                    </button>
                 </div>
                 <div className="overflow-y-auto flex-1">
                   <table className="w-full text-left border-collapse">
                      <thead className="sticky top-0 bg-surface/90 backdrop-blur-sm z-5">
                         <tr className="border-b border-border">
                            <th className="p-4 text-[10px] uppercase font-bold text-text-secondary">Timestamp</th>
                            <th className="p-4 text-[10px] uppercase font-bold text-text-secondary">Asset Targeted</th>
                            <th className="p-4 text-[10px] uppercase font-bold text-text-secondary">Action Taken</th>
                            <th className="p-4 text-[10px] uppercase font-bold text-text-secondary text-right">Status</th>
                         </tr>
                      </thead>
                      <tbody className="text-[12px] font-mono">
                         {remediationLogs.length > 0 ? remediationLogs.map((row) => (
                           <tr key={row.id} className="border-b border-border hover:bg-white/[0.02] transition-colors">
                              <td className="p-4 text-text-secondary">{row.t}</td>
                              <td className="p-4 text-text-primary">{row.a}</td>
                              <td className="p-4 text-accent">{row.ac}</td>
                              <td className="p-4 text-right">
                                <span className={cn("font-bold", row.s === 'COMPLETED' ? 'text-success' : 'text-critical')}>
                                  {row.s}
                                </span>
                              </td>
                           </tr>
                         )) : (
                           <tr>
                             <td colSpan={4} className="p-12 text-center text-text-secondary uppercase tracking-widest opacity-40">
                               No active remediations logged in current cycle
                             </td>
                           </tr>
                         )}
                      </tbody>
                   </table>
                 </div>
              </motion.div>
            )}

            {activeTab === 'settings' && (
              <motion.div key="settings" initial={{ opacity: 0, y: 10 }} animate={{ opacity: 1, y: 0 }} className="flex-1 space-y-6">
                 <div className="pro-box p-8">
                   <h2 className="text-2xl font-bold text-white mb-8 uppercase tracking-tighter">Environment Configuration</h2>
                   <div className="space-y-6">
                     <div className="grid grid-cols-1 md:grid-cols-2 gap-8">
                       <div className="space-y-4">
                         <div className="text-[11px] font-bold text-text-secondary uppercase">Intelligence Ingestion</div>
                         <div className="flex items-center justify-between p-4 bg-bg border border-border rounded">
                           <span className="text-xs text-text-primary">Tor Node Rotation</span>
                           <div className="w-12 h-6 bg-accent rounded-full relative"><div className="absolute right-1 top-1 w-4 h-4 bg-white rounded-full"></div></div>
                         </div>
                         <div className="flex items-center justify-between p-4 bg-bg border border-border rounded">
                           <span className="text-xs text-text-primary">Telegram Monitoring</span>
                           <div className="w-12 h-6 bg-accent rounded-full relative"><div className="absolute right-1 top-1 w-4 h-4 bg-white rounded-full"></div></div>
                         </div>
                       </div>
                       <div className="space-y-4">
                         <div className="text-[11px] font-bold text-text-secondary uppercase">AI Analysis Core</div>
                         <div className="p-4 bg-bg border border-border rounded">
                            <span className="text-xs text-text-secondary">Current Engine</span>
                            <div className="text-sm text-white font-bold">Gemini 3.0 Flash Pro</div>
                         </div>
                         <button onClick={() => notify('Settings Persisted Locally', 'success')} className="w-full py-3 bg-accent text-white font-bold uppercase text-xs rounded mt-4">Save Parameters</button>
                       </div>
                     </div>
                   </div>
                 </div>
              </motion.div>
            )}

            {activeTab === 'notifications' && (
              <motion.div key="notifications" initial={{ opacity: 0, y: 10 }} animate={{ opacity: 1, y: 0 }} className="flex-1 pro-box flex flex-col overflow-hidden">
                <div className="px-6 py-4 border-b border-border bg-white/[0.01] flex justify-between items-center">
                   <h3 className="text-sm font-bold text-white uppercase tracking-widest">Platform System Alerts</h3>
                   <div className="flex items-center gap-4">
                     <span className="text-[10px] text-text-secondary uppercase font-mono">{alerts.length} Records</span>
                     {alerts.length > 0 && (
                       <button 
                        onClick={() => setAlerts([])}
                        className="text-[9px] text-critical font-bold uppercase hover:underline"
                       >
                         Purge Buffer
                       </button>
                     )}
                   </div>
                </div>
                <div className="p-0 overflow-y-auto custom-scrollbar">
                   {alerts.length > 0 ? alerts.map((log) => (
                     <div key={log.id} className="px-6 py-4 border-b border-border flex items-center justify-between hover:bg-white/[0.02] cursor-pointer group">
                        <div className="flex items-center gap-4">
                           <div className={cn(
                             "w-2 h-2 rounded-full transition-shadow duration-500",
                             log.type === 'critical' ? 'bg-critical shadow-[0_0_8px_var(--color-critical)]' : 
                             log.type === 'warning' ? 'bg-warning shadow-[0_0_5px_var(--color-warning)]' : 
                             log.type === 'success' ? 'bg-success shadow-[0_0_5px_var(--color-success)]' : 'bg-accent shadow-[0_0_5px_var(--color-accent)]'
                           )} />
                           <div className="flex flex-col">
                             <span className="text-sm text-text-primary group-hover:text-white transition-colors">{log.msg}</span>
                             <span className="text-[9px] text-text-secondary uppercase tracking-widest mt-1">Source: Neural Network Ingestion</span>
                           </div>
                        </div>
                        <span className="text-[10px] text-text-secondary font-mono bg-white/5 px-2 py-1 rounded backdrop-blur-sm">{log.time}</span>
                     </div>
                   )) : (
                     <div className="p-12 text-center space-y-4">
                        <Bell className="w-12 h-12 text-white/5 mx-auto" />
                        <p className="text-xs text-text-secondary uppercase tracking-widest">No Active Alerts in Buffer</p>
                     </div>
                   )}
                </div>
              </motion.div>
            )}
          </AnimatePresence>
        </section>

        {/* Right Sidebar (Inspector) - Contextual to current threat */}
        <aside className="inspector border-l border-border bg-surface p-5 flex flex-col gap-6 overflow-y-auto shrink-0">
          <div>
            <div className="text-[11px] font-bold text-text-secondary uppercase tracking-widest border-b border-border pb-2 mb-4">Threat Actor Intel</div>
            <div className="bg-bg border border-border p-4 rounded-lg">
              <div className="text-[10px] text-text-secondary uppercase font-bold mb-1">Alias</div>
              <div className="text-sm font-bold text-white mb-3">GHOST_REAPER_01</div>
              <div className="text-[10px] text-text-secondary uppercase font-bold mb-1">Reputation</div>
              <div className="h-1 bg-white/5 rounded-full overflow-hidden mb-3">
                <div className="h-full bg-accent w-[85%]" />
              </div>
              <div className="text-[11px] text-text-secondary leading-relaxed">
                Linked Identities: <span className="text-text-primary">4</span><br />
                Active on: <span 
                  onClick={() => handleAction('Redirecting to Darknet Browser Context...')}
                  className="text-text-primary underline cursor-pointer hover:text-accent"
                >BreachForums</span>, Dread, Telegram
              </div>
            </div>
          </div>

          <div>
            <div className="text-[11px] font-bold text-text-secondary uppercase tracking-widest border-b border-border pb-2 mb-4">Automated Remediation</div>
            <div className="bg-bg border border-border p-4 rounded-lg">
               <div className="text-sm text-text-primary mb-1">Critical Asset Exposure</div>
               <div className="text-[10px] text-text-secondary mb-4">Source: {selectedThreat?.source || 'Russian Market'}</div>
               <button 
                disabled={selectedThreat?.status === 'REMEDIATED'}
                onClick={() => {
                  if (selectedThreat) {
                    const target = selectedThreat.extractedAssets[0] || selectedThreat.id;
                    notify(`Mitigation Protocol Deployed: ${target}`, 'success');
                    
                    // Update threat status
                    setThreats(prev => prev.map(t => 
                      t.id === selectedThreat.id ? { ...t, status: 'REMEDIATED' } : t
                    ));
                    setSelectedThreat(prev => prev ? { ...prev, status: 'REMEDIATED' } : null);

                    // Add real log entry so the redirection makes sense
                    setRemediationLogs(prev => [
                      {
                        id: `remed-auto-${Date.now()}`,
                        t: new Date().toISOString().replace('T', ' ').slice(0, 16),
                        a: target,
                        ac: 'Neural Asset Mitigation',
                        s: 'COMPLETED'
                      },
                      ...prev
                    ]);

                    setActiveTab('remediation');
                  } else {
                    notify('No Specific Threat Selected for Mitigation', 'error');
                  }
                }}
                className={cn(
                  "w-full transition-colors py-2 rounded text-[12px] font-bold uppercase tracking-wider",
                  selectedThreat?.status === 'REMEDIATED'
                    ? "bg-success/10 text-success border border-success/20 cursor-default"
                    : "bg-accent hover:bg-accent/80 text-white shadow-lg shadow-accent/10"
                )}
               >
                 {selectedThreat?.status === 'REMEDIATED' ? 'Asset Exposure Resolved' : 'Resolve Asset Exposure'}
               </button>
            </div>
          </div>

          {selectedThreat && (
            <div className="flex-1 flex flex-col min-h-0">
              <div className="text-xs font-bold text-text-secondary uppercase tracking-widest border-b border-border pb-2 mb-4">AI Deep Scan</div>
              <div className="bg-bg border border-border p-4 rounded-lg flex-1 overflow-y-auto font-mono text-[13px] text-text-secondary leading-relaxed custom-scrollbar relative">
                {analyzing ? (
                  <div className="flex flex-col items-center justify-center h-full gap-3 opacity-50">
                    <RefreshCw className="w-5 h-5 animate-spin text-accent" />
                    <span className="animate-pulse">Neural analysis...</span>
                  </div>
                ) : (
                  <div className="whitespace-pre-wrap text-text-primary">
                    {aiAnalysis || "Select a threat from the live feed to perform neural cross-referencing."}
                  </div>
                )}
                <div className="absolute top-2 right-2">
                   <button 
                    onClick={() => handleAction('AI Report Copied to Clipboard')}
                    className="p-1.5 rounded hover:bg-white/5 text-text-secondary cursor-pointer"
                   >
                     <ExternalLink className="w-3 h-3" />
                   </button>
                </div>
              </div>
            </div>
          )}

          <div>
            <div className="text-[11px] font-bold text-text-secondary uppercase tracking-widest border-b border-border pb-2 mb-4">Ingestion Matrix</div>
            <div 
              onClick={() => handleAction('Opening Visual Ingestion Graph...')}
              className="h-[140px] border border-dashed border-border rounded-lg flex items-center justify-center text-center p-6 grayscale opacity-40 hover:opacity-80 transition-opacity cursor-pointer group"
            >
              <span className="text-[10px] uppercase font-mono tracking-widest group-hover:text-accent">
                [ MAPPED NETWORK TOPOLOGY ]
              </span>
            </div>
          </div>
        </aside>
      </main>

      {/* Grid Underlay */}
      <div className="fixed inset-0 pointer-events-none opacity-[0.03] z-[-1] bg-[linear-gradient(to_right,#80808012_1px,transparent_1px),linear-gradient(to_bottom,#80808012_1px,transparent_1px)] bg-[size:24px_24px]"></div>
    </div>
  );
}
