import { useEffect, useMemo, useState } from "react";
import {
  Activity, AlertTriangle, ArrowRight, CheckCircle2, ChevronRight,
  CircleHelp, Cpu, FileSearch, Globe, LayoutDashboard,
  LoaderCircle, LockKeyhole, Menu, MessageSquareWarning, Network,
  RefreshCw, Shield, ShieldAlert, ShieldCheck, Smartphone, Sparkles,
  X, Zap
} from "lucide-react";
import {
  aggregateResults, analyzeModule, checkBackend,
  type AggregateResult, type AnalysisResult, type ModuleName, type RiskLevel
} from "./api";
import "./App.css";

const modules: {
  id: ModuleName;
  name: string;
  description: string;
  icon: typeof Shield;
  placeholder: string;
  hint: string;
}[] = [
  {
    id: "scamshield", name: "ScamShield",
    description: "Suspicious messages and payment requests",
    icon: MessageSquareWarning,
    placeholder: "Paste a suspicious message or email here...",
    hint: "Never include passwords, OTPs, or private account details."
  },
  {
    id: "webshield", name: "WebShield",
    description: "URL structure and suspicious link indicators",
    icon: Globe,
    placeholder: "https://example.com",
    hint: "The URL is assessed locally. It is not opened or visited."
  },
  {
    id: "appshield", name: "AppShield",
    description: "App permissions and privacy-policy review",
    icon: Smartphone,
    placeholder: '{\n  "app_name": "Example App",\n  "developer": "Example Developer",\n  "description": "Example application",\n  "permissions": ["camera", "location"],\n  "privacy_policy": "Paste available policy text here"\n}',
    hint: "Enter app information as JSON. Do not include personal data."
  },
  {
    id: "cybershield", name: "CyberShield",
    description: "Potentially harmful digital interactions",
    icon: ShieldAlert,
    placeholder: "Paste the interaction you want to review...",
    hint: "Only submit text you are comfortable sharing for analysis."
  },
  {
    id: "identityshield", name: "IdentityShield",
    description: "Impersonation and account-security warning signs",
    icon: LockKeyhole,
    placeholder: "Paste a suspicious account message or support request...",
    hint: "Never submit actual passwords, OTPs, or recovery codes."
  }
];

const riskLabel: Record<RiskLevel, string> = {
  LOW_CONCERN: "Low concern",
  REVIEW: "Needs review",
  SUSPICIOUS: "Suspicious"
};

function RiskPill({ risk }: { risk: RiskLevel | null }) {
  if (!risk) return <span className="risk-pill neutral">No risk result</span>;
  return <span className={`risk-pill ${risk.toLowerCase()}`}>{riskLabel[risk]}</span>;
}

function App() {
  const [active, setActive] = useState<ModuleName>("scamshield");
  const [content, setContent] = useState("");
  const [results, setResults] = useState<AnalysisResult[]>([]);
  const [aggregate, setAggregate] = useState<AggregateResult | null>(null);
  const [current, setCurrent] = useState<AnalysisResult | null>(null);
  const [loading, setLoading] = useState(false);
  const [aggregating, setAggregating] = useState(false);
  const [error, setError] = useState("");
  const [backendOnline, setBackendOnline] = useState(false);
  const [sidebarOpen, setSidebarOpen] = useState(false);
  const [page, setPage] = useState<"overview" | "modules" | "intelligence">("overview");

  const selected = modules.find(m => m.id === active)!;

  useEffect(() => {
    let mounted = true;
    const ping = async () => {
      try {
        await checkBackend();
        if (mounted) setBackendOnline(true);
      } catch {
        if (mounted) setBackendOnline(false);
      }
    };
    void ping();
    const interval = window.setInterval(ping, 15000);
    return () => {
      mounted = false;
      window.clearInterval(interval);
    };
  }, []);

  const counts = useMemo(() => ({
    total: results.length,
    suspicious: results.filter(r => r.risk_level === "SUSPICIOUS").length,
    review: results.filter(r => r.risk_level === "REVIEW").length,
    low: results.filter(r => r.risk_level === "LOW_CONCERN").length
  }), [results]);

  function navigate(target: typeof page, module?: ModuleName) {
    setPage(target);
    if (module) setActive(module);
    setSidebarOpen(false);
    setError("");
  }

  async function runAnalysis() {
    if (!content.trim()) {
      setError("Enter content before starting an analysis.");
      return;
    }
    setLoading(true);
    setError("");
    setCurrent(null);
    setAggregate(null);
    try {
      const result = await analyzeModule(active, content.trim());
      setCurrent(result);
      if (result.status === "COMPLETED" && result.risk_level) {
        setResults(previous => [
          result,
          ...previous.filter(item => item.module !== result.module)
        ]);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Analysis failed.");
    } finally {
      setLoading(false);
    }
  }

  async function runAggregate() {
    if (!results.length) {
      setError("Complete at least one module analysis first.");
      return;
    }
    setAggregating(true);
    setError("");
    try {
      const result = await aggregateResults(results);
      setAggregate(result);
      setPage("intelligence");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Aggregation failed.");
    } finally {
      setAggregating(false);
    }
  }

  const completedModules = new Set(results.map(r => r.module));

  return (
    <div className="app-shell">
      {sidebarOpen && <button className="mobile-scrim" onClick={() => setSidebarOpen(false)} aria-label="Close navigation" />}
      <aside className={`sidebar ${sidebarOpen ? "sidebar-open" : ""}`}>
        <div className="brand">
          <div className="brand-mark"><ShieldCheck size={23}/></div>
          <div><strong>RAKSHAK<span>-AI</span></strong><small>DIGITAL SAFETY ECOSYSTEM</small></div>
          <button className="mobile-close" onClick={() => setSidebarOpen(false)} aria-label="Close"><X/></button>
        </div>
        <div className="nav-label">WORKSPACE</div>
        <button className={`nav-link ${page === "overview" ? "active" : ""}`} onClick={() => navigate("overview")}><LayoutDashboard/>Overview</button>
        <button className={`nav-link ${page === "intelligence" ? "active" : ""}`} onClick={() => navigate("intelligence")}><Network/>Intelligence</button>
        <div className="nav-label module-label">SECURITY MODULES</div>
        {modules.map(m => {
          const Icon = m.icon;
          return <button key={m.id} className={`nav-link module-nav ${page === "modules" && active === m.id ? "active" : ""}`} onClick={() => navigate("modules", m.id)}>
            <Icon/><span>{m.name}</span>{completedModules.has(m.id) && <span className="nav-done"/>}
          </button>;
        })}
        <div className="sidebar-bottom">
          <div className="privacy-card"><LockKeyhole size={16}/><div><strong>Privacy-first design</strong><p>Analysis uses only content you choose to submit.</p></div></div>
          <div className="sidebar-version"><span>RAKSHAK-AI</span><span>v0.3.0</span></div>
        </div>
      </aside>

      <main className="main-area">
        <header className="topbar">
          <div className="top-left">
            <button className="menu-button" onClick={() => setSidebarOpen(true)} aria-label="Open navigation"><Menu/></button>
            <div className="breadcrumb">Workspace <ChevronRight size={14}/><strong>{page === "overview" ? "Overview" : page === "modules" ? selected.name : "Intelligence"}</strong></div>
          </div>
          <div className="top-right">
            <span className={`connection ${backendOnline ? "online" : "offline"}`}><span className="status-dot"/>{backendOnline ? "Backend connected" : "Backend offline"}</span>
            <div className="avatar">R</div>
          </div>
        </header>

        <div className="content">
          {page === "overview" && <>
            <section className="welcome-row">
              <div><div className="eyebrow"><span/> UNIFIED DIGITAL SAFETY</div><h1>Your digital safety,<br/><span>one step ahead.</span></h1><p className="welcome-copy">A unified workspace to review suspicious digital interactions and understand potential warning signs.</p></div>
              <div className="hero-emblem"><div className="emblem-ring ring-one"/><div className="emblem-ring ring-two"/><div className="emblem-core"><ShieldCheck size={48}/></div><span className="orbit orbit-a"/><span className="orbit orbit-b"/></div>
            </section>

            <section className="stats-grid">
              <div className="stat-card"><div className="stat-icon blue"><Activity/></div><div className="stat-label">Analyses completed</div><div className="stat-value">{counts.total}</div><div className="stat-foot">This session</div></div>
              <div className="stat-card"><div className="stat-icon red"><AlertTriangle/></div><div className="stat-label">Suspicious results</div><div className="stat-value">{counts.suspicious}</div><div className="stat-foot">Require careful review</div></div>
              <div className="stat-card"><div className="stat-icon amber"><CircleHelp/></div><div className="stat-label">Needs review</div><div className="stat-value">{counts.review}</div><div className="stat-foot">Additional verification advised</div></div>
              <div className="stat-card"><div className="stat-icon green"><ShieldCheck/></div><div className="stat-label">Low concern</div><div className="stat-value">{counts.low}</div><div className="stat-foot">No major rule matched</div></div>
            </section>

            <section className="section-heading"><div><div className="eyebrow">PROTECTION LAYERS</div><h2>Security modules</h2><p>Choose a module to review a specific type of digital risk.</p></div><button className="text-action" onClick={() => navigate("modules","scamshield")}>Open workspace <ArrowRight size={16}/></button></section>
            <section className="module-grid">
              {modules.map((m,i) => {
                const Icon = m.icon;
                return <button className="module-card" key={m.id} onClick={() => navigate("modules",m.id)}>
                  <div className="module-card-top"><div className={`module-icon tone-${i}`}><Icon/></div><ArrowRight className="card-arrow" size={18}/></div>
                  <h3>{m.name}</h3><p>{m.description}</p>
                  <div className="module-card-foot"><span>{completedModules.has(m.id) ? "Analysis completed" : "Ready to analyze"}</span><span className={`module-status ${completedModules.has(m.id) ? "done" : ""}`}/></div>
                </button>;
              })}
            </section>

            <section className="bottom-grid">
              <div className="panel aggregate-panel"><div className="panel-icon"><Sparkles/></div><div><h3>Central Intelligence</h3><p>Combine completed module results into one consolidated risk overview.</p><button className="primary-button compact" onClick={() => void runAggregate()} disabled={!results.length || aggregating}>{aggregating ? <LoaderCircle className="spin"/> : <Zap size={16}/>} Generate overview <ArrowRight size={15}/></button></div></div>
              <div className="panel system-panel"><div className="panel-heading"><h3>System status</h3><RefreshCw size={16}/></div><div className="system-row"><span>Frontend</span><span className="system-good"><CheckCircle2/> Operational</span></div><div className="system-row"><span>Backend API</span><span className={backendOnline ? "system-good" : "system-bad"}><span className="status-dot"/>{backendOnline ? "Connected" : "Disconnected"}</span></div><div className="system-row"><span>Analysis engine</span><span className="system-neutral">Rule-based</span></div></div>
            </section>
          </>}

          {page === "modules" && <section className="workspace-page">
            <div className="eyebrow"><span/> SECURITY WORKSPACE</div>
            <h1>{selected.name}</h1><p className="page-subtitle">{selected.description}</p>
            <div className="module-tabs">{modules.map(m => <button key={m.id} className={active === m.id ? "selected" : ""} onClick={() => {setActive(m.id);setCurrent(null);setError("");}}>{m.name}</button>)}</div>
            <div className="analysis-layout">
              <div className="panel analysis-panel">
                <div className="panel-heading"><div><h2>Submit for analysis</h2><p>Only submit information you have permission to share.</p></div><div className="input-icon"><FileSearch/></div></div>
                <label className="field-label" htmlFor="analysis-content">{selected.name} input</label>
                <textarea id="analysis-content" value={content} onChange={e => setContent(e.target.value)} placeholder={selected.placeholder} maxLength={10000}/>
                <div className="input-meta"><span>{selected.hint}</span><span>{content.length.toLocaleString()}/10,000</span></div>
                {error && <div className="error-message"><AlertTriangle size={16}/>{error}</div>}
                <button className="primary-button analyze-button" onClick={() => void runAnalysis()} disabled={loading || !backendOnline}>{loading ? <><LoaderCircle className="spin"/> Analyzing...</> : <><Zap size={17}/> Analyze with {selected.name}<ArrowRight size={16}/></>}</button>
                {!backendOnline && <p className="offline-note">Start your FastAPI backend to enable analysis.</p>}
              </div>
              <div className="panel guidance-panel"><div className="guidance-icon"><LockKeyhole/></div><h3>Before you submit</h3><ul><li>Remove passwords, OTPs, and recovery codes.</li><li>Never share private identity or financial details.</li><li>Submit only information you are comfortable analyzing.</li></ul><div className="guidance-note"><ShieldCheck size={17}/><span>Results are indicators, not definitive security verdicts.</span></div></div>
            </div>
            {current && <div className="panel result-panel"><div className="result-heading"><div><div className="eyebrow">ANALYSIS RESULT</div><h2>{selected.name} report</h2></div><RiskPill risk={current.risk_level}/></div>
              <p className="result-explanation">{current.explanation}</p>
              {current.status !== "COMPLETED" && <p className="error-message">This module did not complete an analysis.</p>}
              <div className="result-columns"><div><h3>Indicators</h3>{current.indicators.length ? <ul>{current.indicators.map((v,i)=><li key={i}>{v}</li>)}</ul> : <p className="muted">No indicators returned.</p>}</div><div><h3>Recommended actions</h3><ul>{current.recommended_actions.map((v,i)=><li key={i}>{v}</li>)}</ul></div></div>
              {current.limitations.length > 0 && <div className="limitations"><strong>Limitations</strong><ul>{current.limitations.map((v,i)=><li key={i}>{v}</li>)}</ul></div>}
              <button className="secondary-button" onClick={() => void runAggregate()} disabled={!results.length || aggregating}>{aggregating ? "Combining..." : "Add results to central intelligence"} <ArrowRight size={15}/></button>
            </div>}
          </section>}

          {page === "intelligence" && <section className="workspace-page">
            <div className="eyebrow"><span/> CENTRAL INTELLIGENCE</div><h1>Unified intelligence</h1><p className="page-subtitle">A consolidated view of completed module analyses.</p>
            <div className="panel intelligence-panel">
              <div className="panel-heading"><div><h2>Combined assessment</h2><p>{results.length} completed module result(s) available in this session.</p></div><div className="intelligence-icon"><Network/></div></div>
              {error && <div className="error-message">{error}</div>}
              {!aggregate ? <div className="empty-state"><div className="empty-icon"><Cpu/></div><h3>No consolidated assessment yet</h3><p>Run one or more module analyses, then generate a combined overview.</p><button className="primary-button compact" onClick={() => navigate("modules","scamshield")}>Start an analysis <ArrowRight size={15}/></button></div> :
                <><div className="overall-risk"><span>Overall risk indicator</span><RiskPill risk={aggregate.overall_risk_level}/><p>{aggregate.explanation}</p></div>
                <div className="distribution"><h3>Risk distribution</h3><div className="distribution-grid">{Object.entries(aggregate.risk_distribution).map(([key,value])=><div key={key}><strong>{value}</strong><span>{riskLabel[key as RiskLevel] || key}</span></div>)}</div></div>
                <div className="result-columns"><div><h3>Combined indicators</h3><ul>{aggregate.indicators.map((v,i)=><li key={i}>{v}</li>)}</ul></div><div><h3>Recommended actions</h3><ul>{aggregate.recommended_actions.map((v,i)=><li key={i}>{v}</li>)}</ul></div></div>
                <div className="module-results"><h3>Module reports</h3>{aggregate.analyses.map(a=><div className="module-result-row" key={a.module}><span>{modules.find(m=>m.id===a.module)?.name || a.module}</span><RiskPill risk={a.risk_level}/></div>)}</div>
                {aggregate.limitations.length > 0 && <div className="limitations"><strong>Assessment limitations</strong><ul>{aggregate.limitations.map((v,i)=><li key={i}>{v}</li>)}</ul></div>}</>}
              <button className="secondary-button refresh-aggregate" onClick={() => void runAggregate()} disabled={!results.length || aggregating}>{aggregating ? "Updating..." : "Refresh combined assessment"} <RefreshCw size={15}/></button>
            </div>
          </section>}
          <footer className="footer"><span>Â© 2026 RAKSHAK-AI</span><span><Shield size={13}/> ONE GUARDIAN. EVERY DIGITAL THREAT.</span><span>Built with privacy in mind</span></footer>
        </div>
      </main>
    </div>
  );
}

export default App;
