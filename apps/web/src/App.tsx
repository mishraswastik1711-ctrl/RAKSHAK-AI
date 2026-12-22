
import { useEffect, useMemo, useState } from "react";
import {
  Activity,
  AlertTriangle,
  ArrowRight,
  BarChart3,
  CheckCircle2,
  ChevronRight,
  CircleHelp,
  Cpu,
  FileDown,
  FileSearch,
  Globe,
  LayoutDashboard,
  LoaderCircle,
  LockKeyhole,
  Menu,
  MessageSquareWarning,
  Network,
  RefreshCw,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Smartphone,
  Sparkles,
  TrendingUp,
  X,
  Zap
} from "lucide-react";

import HistoryPage from "./HistoryPage";
import { exportHistoryReport } from "./reportExport";

import {
  aggregateResults,
  analyzeModule,
  checkBackend,
  listHistory,
  saveHistory,
  type AggregateResult,
  type AnalysisResult,
  type HistoryRecord,
  type ModuleName,
  type RiskLevel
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
    id: "scamshield",
    name: "ScamShield",
    description: "Suspicious messages and payment requests",
    icon: MessageSquareWarning,
    placeholder: "Paste a suspicious message or email here...",
    hint: "Never include passwords, OTPs, or private account details."
  },
  {
    id: "webshield",
    name: "WebShield",
    description: "URL structure and suspicious link indicators",
    icon: Globe,
    placeholder: "https://example.com",
    hint: "The URL is assessed locally. It is not opened or visited."
  },
  {
    id: "appshield",
    name: "AppShield",
    description: "App permissions and privacy-policy review",
    icon: Smartphone,
    placeholder: `{
  "app_name": "Example App",
  "developer": "Example Developer",
  "description": "Example application",
  "permissions": ["camera", "location"],
  "privacy_policy": "Paste available policy text here"
}`,
    hint: "Enter app information as JSON. Do not include personal data."
  },
  {
    id: "cybershield",
    name: "CyberShield",
    description: "Potentially harmful digital interactions",
    icon: ShieldAlert,
    placeholder: "Paste the interaction you want to review...",
    hint: "Only submit text you are comfortable sharing for analysis."
  },
  {
    id: "identityshield",
    name: "IdentityShield",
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

const riskColors: Record<RiskLevel, string> = {
  LOW_CONCERN: "#5bd6aa",
  REVIEW: "#edc078",
  SUSPICIOUS: "#ff858e"
};

function RiskPill({ risk }: { risk: RiskLevel | null }) {
  if (!risk) {
    return <span className="risk-pill neutral">No risk result</span>;
  }

  return (
    <span className={`risk-pill ${risk.toLowerCase()}`}>
      {riskLabel[risk]}
    </span>
  );
}

function createModuleExportRecord(
  result: AnalysisResult
): HistoryRecord {
  if (!result.risk_level) {
    throw new Error("This result does not contain a risk assessment.");
  }

  return {
    id: `LIVE-${Date.now()}`,
    analysis_type: result.module,
    risk_level: result.risk_level,
    explanation: result.explanation,
    indicators: result.indicators,
    recommendations: result.recommended_actions,
    limitations: result.limitations,
    report_data: result,
    created_at: new Date().toISOString()
  };
}

function createAggregateExportRecord(
  result: AggregateResult
): HistoryRecord {
  return {
    id: `LIVE-${Date.now()}`,
    analysis_type: "intelligence",
    risk_level: result.overall_risk_level,
    explanation: result.explanation,
    indicators: result.indicators,
    recommendations: result.recommended_actions,
    limitations: result.limitations,
    report_data: result,
    created_at: new Date().toISOString()
  };
}

function App() {
  const [active, setActive] = useState<ModuleName>("scamshield");
  const [content, setContent] = useState("");
  const [results, setResults] = useState<AnalysisResult[]>([]);
  const [aggregate, setAggregate] = useState<AggregateResult | null>(null);
  const [current, setCurrent] = useState<AnalysisResult | null>(null);
  const [historyRecords, setHistoryRecords] = useState<HistoryRecord[]>([]);
  const [historyLoading, setHistoryLoading] = useState(false);
  const [loading, setLoading] = useState(false);
  const [aggregating, setAggregating] = useState(false);
  const [error, setError] = useState("");
  const [backendOnline, setBackendOnline] = useState(false);
  const [sidebarOpen, setSidebarOpen] = useState(false);

  const [page, setPage] = useState<
    "overview" | "modules" | "intelligence" | "history"
  >("overview");

  const selected = modules.find(m => m.id === active)!;

  async function refreshDashboardHistory() {
    if (!backendOnline) return;

    setHistoryLoading(true);

    try {
      const history = await listHistory(100, 0);
      setHistoryRecords(history.items);
    } catch {
      // Keep the last successfully loaded dashboard data.
    } finally {
      setHistoryLoading(false);
    }
  }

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

  useEffect(() => {
    if (backendOnline) {
      void refreshDashboardHistory();
    }
  }, [backendOnline]);

  const moduleRecords = useMemo(
    () => historyRecords.filter(
      record => record.analysis_type !== "intelligence"
    ),
    [historyRecords]
  );

  const counts = useMemo(() => ({
    total: moduleRecords.length,
    suspicious: moduleRecords.filter(
      record => record.risk_level === "SUSPICIOUS"
    ).length,
    review: moduleRecords.filter(
      record => record.risk_level === "REVIEW"
    ).length,
    low: moduleRecords.filter(
      record => record.risk_level === "LOW_CONCERN"
    ).length
  }), [moduleRecords]);

  const riskAnalytics = useMemo(() => {
    const total = moduleRecords.length;

    return [
      {
        key: "SUSPICIOUS" as RiskLevel,
        label: "Suspicious",
        count: counts.suspicious
      },
      {
        key: "REVIEW" as RiskLevel,
        label: "Needs review",
        count: counts.review
      },
      {
        key: "LOW_CONCERN" as RiskLevel,
        label: "Low concern",
        count: counts.low
      }
    ].map(item => ({
      ...item,
      percentage: total
        ? Math.round((item.count / total) * 100)
        : 0
    }));
  }, [moduleRecords.length, counts]);

  const moduleAnalytics = useMemo(() => {
    return modules.map(module => {
      const count = moduleRecords.filter(
        record => record.analysis_type === module.id
      ).length;

      return {
        id: module.id,
        name: module.name,
        count,
        percentage: moduleRecords.length
          ? Math.round((count / moduleRecords.length) * 100)
          : 0
      };
    });
  }, [moduleRecords]);

  const trendAnalytics = useMemo(() => {
    const today = new Date();
    const days: {
      key: string;
      label: string;
      count: number;
    }[] = [];

    for (let i = 6; i >= 0; i--) {
      const date = new Date(today);
      date.setHours(0, 0, 0, 0);
      date.setDate(today.getDate() - i);

      const key = [
        date.getFullYear(),
        String(date.getMonth() + 1).padStart(2, "0"),
        String(date.getDate()).padStart(2, "0")
      ].join("-");

      days.push({
        key,
        label: date.toLocaleDateString("en-IN", {
          weekday: "short"
        }),
        count: 0
      });
    }

    const dailyCounts = new Map(
      days.map(day => [day.key, day])
    );

    moduleRecords.forEach(record => {
      const date = new Date(record.created_at);

      if (Number.isNaN(date.getTime())) return;

      const key = [
        date.getFullYear(),
        String(date.getMonth() + 1).padStart(2, "0"),
        String(date.getDate()).padStart(2, "0")
      ].join("-");

      const day = dailyCounts.get(key);

      if (day) day.count += 1;
    });

    return days;
  }, [moduleRecords]);

  const trendMax = Math.max(
    1,
    ...trendAnalytics.map(day => day.count)
  );

  const completedModules = new Set(
    results.map(result => result.module)
  );

  function navigate(
    target: typeof page,
    module?: ModuleName
  ) {
    setPage(target);

    if (module) {
      setActive(module);
    }

    setSidebarOpen(false);
    setError("");

    if (target === "overview") {
      void refreshDashboardHistory();
    }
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

        try {
          await saveHistory(active, result);
          await refreshDashboardHistory();
        } catch {
          setError(
            "Analysis completed, but its history record could not be saved."
          );
        }
      }
    } catch (err) {
      setError(
        err instanceof Error ? err.message : "Analysis failed."
      );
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

      try {
        await saveHistory("intelligence", result);
        await refreshDashboardHistory();
      } catch {
        setError(
          "Combined assessment completed, but its history record could not be saved."
        );
      }

      setPage("intelligence");
    } catch (err) {
      setError(
        err instanceof Error ? err.message : "Aggregation failed."
      );
    } finally {
      setAggregating(false);
    }
  }

  function exportCurrentReport() {
    if (!current || current.status !== "COMPLETED" || !current.risk_level) {
      setError("There is no completed report available to export.");
      return;
    }

    try {
      exportHistoryReport(createModuleExportRecord(current));
    } catch (err) {
      setError(
        err instanceof Error ? err.message : "Could not export this report."
      );
    }
  }

  function exportAggregateReport() {
    if (!aggregate) {
      setError("Generate a combined assessment before exporting.");
      return;
    }

    try {
      exportHistoryReport(createAggregateExportRecord(aggregate));
    } catch (err) {
      setError(
        err instanceof Error ? err.message : "Could not export this report."
      );
    }
  }

  return (
    <div className="app-shell">
      {sidebarOpen && (
        <button
          className="mobile-scrim"
          onClick={() => setSidebarOpen(false)}
          aria-label="Close navigation"
        />
      )}

      <aside className={`sidebar ${sidebarOpen ? "sidebar-open" : ""}`}>
        <div className="brand">
          <div className="brand-mark">
            <ShieldCheck size={23} />
          </div>

          <div>
            <strong>
              RAKSHAK<span>-AI</span>
            </strong>
            <small>DIGITAL SAFETY ECOSYSTEM</small>
          </div>

          <button
            className="mobile-close"
            onClick={() => setSidebarOpen(false)}
            aria-label="Close"
          >
            <X />
          </button>
        </div>

        <div className="nav-label">WORKSPACE</div>

        <button
          className={`nav-link ${page === "overview" ? "active" : ""}`}
          onClick={() => navigate("overview")}
        >
          <LayoutDashboard />
          Overview
        </button>

        <button
          className={`nav-link ${page === "intelligence" ? "active" : ""}`}
          onClick={() => navigate("intelligence")}
        >
          <Network />
          Intelligence
        </button>

        <button
          className={`nav-link ${page === "history" ? "active" : ""}`}
          onClick={() => navigate("history")}
        >
          <FileSearch />
          <span>Analysis History</span>
        </button>

        <div className="nav-label module-label">
          SECURITY MODULES
        </div>

        {modules.map(module => {
          const Icon = module.icon;

          return (
            <button
              key={module.id}
              className={`nav-link module-nav ${
                page === "modules" && active === module.id ? "active" : ""
              }`}
              onClick={() => navigate("modules", module.id)}
            >
              <Icon />
              <span>{module.name}</span>

              {completedModules.has(module.id) && (
                <span className="nav-done" />
              )}
            </button>
          );
        })}

        <div className="sidebar-bottom">
          <div className="privacy-card">
            <LockKeyhole size={16} />

            <div>
              <strong>Privacy-first design</strong>
              <p>
                Analysis uses only content you choose to submit.
              </p>
            </div>
          </div>

          <div className="sidebar-version">
            <span>RAKSHAK-AI</span>
            <span>v0.3.0</span>
          </div>
        </div>
      </aside>

      <main className="main-area">
        <header className="topbar">
          <div className="top-left">
            <button
              className="menu-button"
              onClick={() => setSidebarOpen(true)}
              aria-label="Open navigation"
            >
              <Menu />
            </button>

            <div className="breadcrumb">
              Workspace
              <ChevronRight size={14} />

              <strong>
                {page === "overview"
                  ? "Overview"
                  : page === "modules"
                    ? selected.name
                    : page === "history"
                      ? "Analysis History"
                      : "Intelligence"}
              </strong>
            </div>
          </div>

          <div className="top-right">
            <span
              className={`connection ${
                backendOnline ? "online" : "offline"
              }`}
            >
              <span className="status-dot" />
              {backendOnline
                ? "Backend connected"
                : "Backend offline"}
            </span>

            <div className="avatar">R</div>
          </div>
        </header>

        <div className="content">
          {page === "overview" && (
            <>
              <section className="welcome-row">
                <div>
                  <div className="eyebrow">
                    <span />
                    UNIFIED DIGITAL SAFETY
                  </div>

                  <h1>
                    Your digital safety,
                    <br />
                    <span>one step ahead.</span>
                  </h1>

                  <p className="welcome-copy">
                    A unified workspace to review suspicious digital
                    interactions and understand potential warning signs.
                  </p>
                </div>

                <div className="hero-emblem">
                  <div className="emblem-ring ring-one" />
                  <div className="emblem-ring ring-two" />
                  <div className="emblem-core">
                    <ShieldCheck size={48} />
                  </div>
                  <span className="orbit orbit-a" />
                  <span className="orbit orbit-b" />
                </div>
              </section>

              <section className="stats-grid">
                <div className="stat-card">
                  <div className="stat-icon blue">
                    <Activity />
                  </div>
                  <div className="stat-label">Saved module analyses</div>
                  <div className="stat-value">
                    {historyLoading ? "..." : counts.total}
                  </div>
                  <div className="stat-foot">
                    Latest 100 saved reports
                  </div>
                </div>

                <div className="stat-card">
                  <div className="stat-icon red">
                    <AlertTriangle />
                  </div>
                  <div className="stat-label">Suspicious results</div>
                  <div className="stat-value">
                    {historyLoading ? "..." : counts.suspicious}
                  </div>
                  <div className="stat-foot">
                    Require careful review
                  </div>
                </div>

                <div className="stat-card">
                  <div className="stat-icon amber">
                    <CircleHelp />
                  </div>
                  <div className="stat-label">Needs review</div>
                  <div className="stat-value">
                    {historyLoading ? "..." : counts.review}
                  </div>
                  <div className="stat-foot">
                    Additional verification advised
                  </div>
                </div>

                <div className="stat-card">
                  <div className="stat-icon green">
                    <ShieldCheck />
                  </div>
                  <div className="stat-label">Low concern</div>
                  <div className="stat-value">
                    {historyLoading ? "..." : counts.low}
                  </div>
                  <div className="stat-foot">
                    No major rule matched
                  </div>
                </div>
              </section>

              <section className="section-heading">
                <div>
                  <div className="eyebrow">SECURITY INTELLIGENCE</div>
                  <h2>Risk analytics</h2>
                  <p>
                    Risk indicators calculated from saved module reports.
                  </p>
                </div>

                <button
                  className="text-action"
                  onClick={() => void refreshDashboardHistory()}
                  disabled={historyLoading || !backendOnline}
                >
                  <RefreshCw
                    size={15}
                    className={historyLoading ? "spin" : ""}
                  />
                  Refresh data
                </button>
              </section>

              <section className="bottom-grid">
                <div className="panel">
                  <div className="panel-heading">
                    <h3>Risk distribution</h3>
                    <BarChart3 size={18} />
                  </div>

                  <p className="muted">
                    Breakdown of saved module analysis results.
                  </p>

                  <div className="distribution-grid">
                    {riskAnalytics.map(item => (
                      <div key={item.key}>
                        <strong>{historyLoading ? "..." : item.count}</strong>
                        <span>{item.label}</span>
                        <span>{item.percentage}% of reports</span>
                      </div>
                    ))}
                  </div>

                  <div
                    style={{
                      display: "flex",
                      height: "10px",
                      overflow: "hidden",
                      borderRadius: "20px",
                      background: "#263449",
                      marginTop: "20px"
                    }}
                  >
                    {riskAnalytics.map(item => (
                      <div
                        key={item.key}
                        title={`${item.label}: ${item.percentage}%`}
                        style={{
                          width: `${item.percentage}%`,
                          background: riskColors[item.key],
                          transition: "width .3s ease"
                        }}
                      />
                    ))}
                  </div>

                  <p className="stat-foot">
                    {counts.total} module report(s) included.
                  </p>
                </div>

                <div className="panel">
                  <div className="panel-heading">
                    <h3>Module activity</h3>
                    <Activity size={18} />
                  </div>

                  <p className="muted">
                    Saved analyses grouped by security module.
                  </p>

                  <div style={{ marginTop: "18px" }}>
                    {moduleAnalytics.map(item => (
                      <div key={item.id} style={{ marginBottom: "17px" }}>
                        <div className="system-row" style={{ marginTop: 0, paddingTop: 0, borderTop: 0 }}>
                          <span>{item.name}</span>
                          <strong>{historyLoading ? "..." : item.count}</strong>
                        </div>

                        <div
                          style={{
                            height: "6px",
                            background: "#263449",
                            borderRadius: "20px",
                            overflow: "hidden",
                            marginTop: "9px"
                          }}
                        >
                          <div
                            style={{
                              width: `${item.percentage}%`,
                              height: "100%",
                              background: "#58ded2",
                              borderRadius: "20px",
                              transition: "width .3s ease"
                            }}
                          />
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              </section>

              <section className="panel" style={{ marginTop: "15px" }}>
                <div className="panel-heading">
                  <div>
                    <h3>Saved-report trends</h3>
                    <p className="muted">
                      Daily module analyses over the last seven days.
                    </p>
                  </div>
                  <TrendingUp size={19} />
                </div>

                <div
                  style={{
                    display: "grid",
                    gridTemplateColumns: "repeat(7, minmax(0, 1fr))",
                    gap: "12px",
                    alignItems: "end",
                    minHeight: "155px",
                    marginTop: "22px"
                  }}
                >
                  {trendAnalytics.map(day => (
                    <div
                      key={day.key}
                      style={{
                        display: "flex",
                        flexDirection: "column",
                        alignItems: "center",
                        justifyContent: "end",
                        gap: "9px",
                        height: "145px"
                      }}
                    >
                      <strong style={{ fontSize: "11px" }}>
                        {day.count}
                      </strong>

                      <div
                        style={{
                          width: "100%",
                          maxWidth: "42px",
                          height: `${Math.max(
                            5,
                            (day.count / trendMax) * 95
                          )}px`,
                          background: day.count
                            ? "linear-gradient(180deg, #58ded2, #267c88)"
                            : "#263449",
                          borderRadius: "6px 6px 2px 2px",
                          transition: "height .3s ease"
                        }}
                      />

                      <span className="muted">{day.label}</span>
                    </div>
                  ))}
                </div>

                <p className="stat-foot">
                  Based on saved report timestamps. Empty days indicate no
                  saved module reports.
                </p>
              </section>

              <section className="section-heading" style={{ marginTop: "38px" }}>
                <div>
                  <div className="eyebrow">PROTECTION LAYERS</div>
                  <h2>Security modules</h2>
                  <p>
                    Choose a module to review a specific type of digital risk.
                  </p>
                </div>

                <button
                  className="text-action"
                  onClick={() => navigate("modules", "scamshield")}
                >
                  Open workspace <ArrowRight size={16} />
                </button>
              </section>

              <section className="module-grid">
                {modules.map((module, index) => {
                  const Icon = module.icon;

                  return (
                    <button
                      className="module-card"
                      key={module.id}
                      onClick={() => navigate("modules", module.id)}
                    >
                      <div className="module-card-top">
                        <div className={`module-icon tone-${index}`}>
                          <Icon />
                        </div>
                        <ArrowRight className="card-arrow" size={18} />
                      </div>

                      <h3>{module.name}</h3>
                      <p>{module.description}</p>

                      <div className="module-card-foot">
                        <span>
                          {completedModules.has(module.id)
                            ? "Analysis completed"
                            : "Ready to analyze"}
                        </span>

                        <span
                          className={`module-status ${
                            completedModules.has(module.id) ? "done" : ""
                          }`}
                        />
                      </div>
                    </button>
                  );
                })}
              </section>

              <section className="bottom-grid">
                <div className="panel aggregate-panel">
                  <div className="panel-icon">
                    <Sparkles />
                  </div>

                  <div>
                    <h3>Central Intelligence</h3>
                    <p>
                      Combine completed module results into one consolidated
                      risk overview.
                    </p>

                    <button
                      className="primary-button compact"
                      onClick={() => void runAggregate()}
                      disabled={!results.length || aggregating}
                    >
                      {aggregating ? (
                        <LoaderCircle className="spin" />
                      ) : (
                        <Zap size={16} />
                      )}
                      Generate overview
                      <ArrowRight size={15} />
                    </button>
                  </div>
                </div>

                <div className="panel system-panel">
                  <div className="panel-heading">
                    <h3>System status</h3>
                    <RefreshCw size={16} />
                  </div>

                  <div className="system-row">
                    <span>Frontend</span>
                    <span className="system-good">
                      <CheckCircle2 /> Operational
                    </span>
                  </div>

                  <div className="system-row">
                    <span>Backend API</span>
                    <span
                      className={
                        backendOnline ? "system-good" : "system-bad"
                      }
                    >
                      <span className="status-dot" />
                      {backendOnline ? "Connected" : "Disconnected"}
                    </span>
                  </div>

                  <div className="system-row">
                    <span>Analysis engine</span>
                    <span className="system-neutral">Rule-based</span>
                  </div>
                </div>
              </section>
            </>
          )}

          {page === "modules" && (
            <section className="workspace-page">
              <div className="eyebrow">
                <span />
                SECURITY WORKSPACE
              </div>

              <h1>{selected.name}</h1>
              <p className="page-subtitle">{selected.description}</p>

              <div className="module-tabs">
                {modules.map(module => (
                  <button
                    key={module.id}
                    className={active === module.id ? "selected" : ""}
                    onClick={() => {
                      setActive(module.id);
                      setCurrent(null);
                      setError("");
                    }}
                  >
                    {module.name}
                  </button>
                ))}
              </div>

              <div className="analysis-layout">
                <div className="panel analysis-panel">
                  <div className="panel-heading">
                    <div>
                      <h2>Submit for analysis</h2>
                      <p>
                        Only submit information you have permission to share.
                      </p>
                    </div>

                    <div className="input-icon">
                      <FileSearch />
                    </div>
                  </div>

                  <label
                    className="field-label"
                    htmlFor="analysis-content"
                  >
                    {selected.name} input
                  </label>

                  <textarea
                    id="analysis-content"
                    value={content}
                    onChange={event => setContent(event.target.value)}
                    placeholder={selected.placeholder}
                    maxLength={10000}
                  />

                  <div className="input-meta">
                    <span>{selected.hint}</span>
                    <span>{content.length.toLocaleString()}/10,000</span>
                  </div>

                  {error && (
                    <div className="error-message">
                      <AlertTriangle size={16} />
                      {error}
                    </div>
                  )}

                  <button
                    className="primary-button analyze-button"
                    onClick={() => void runAnalysis()}
                    disabled={loading || !backendOnline}
                  >
                    {loading ? (
                      <>
                        <LoaderCircle className="spin" />
                        Analyzing...
                      </>
                    ) : (
                      <>
                        <Zap size={17} />
                        Analyze with {selected.name}
                        <ArrowRight size={16} />
                      </>
                    )}
                  </button>

                  {!backendOnline && (
                    <p className="offline-note">
                      Start your FastAPI backend to enable analysis.
                    </p>
                  )}
                </div>

                <div className="panel guidance-panel">
                  <div className="guidance-icon">
                    <LockKeyhole />
                  </div>

                  <h3>Before you submit</h3>

                  <ul>
                    <li>Remove passwords, OTPs, and recovery codes.</li>
                    <li>Never share private identity or financial details.</li>
                    <li>
                      Submit only information you are comfortable analyzing.
                    </li>
                  </ul>

                  <div className="guidance-note">
                    <ShieldCheck size={17} />
                    <span>
                      Results are indicators, not definitive security verdicts.
                    </span>
                  </div>
                </div>
              </div>

              {current && (
                <div className="panel result-panel">
                  <div className="result-heading">
                    <div>
                      <div className="eyebrow">ANALYSIS RESULT</div>
                      <h2>{selected.name} report</h2>
                    </div>

                    <RiskPill risk={current.risk_level} />
                  </div>

                  <p className="result-explanation">
                    {current.explanation}
                  </p>

                  {current.status !== "COMPLETED" && (
                    <p className="error-message">
                      This module did not complete an analysis.
                    </p>
                  )}

                  <div className="result-columns">
                    <div>
                      <h3>Indicators</h3>

                      {current.indicators.length ? (
                        <ul>
                          {current.indicators.map((value, index) => (
                            <li key={index}>{value}</li>
                          ))}
                        </ul>
                      ) : (
                        <p className="muted">
                          No indicators returned.
                        </p>
                      )}
                    </div>

                    <div>
                      <h3>Recommended actions</h3>
                      <ul>
                        {current.recommended_actions.map((value, index) => (
                          <li key={index}>{value}</li>
                        ))}
                      </ul>
                    </div>
                  </div>

                  {current.limitations.length > 0 && (
                    <div className="limitations">
                      <strong>Limitations</strong>
                      <ul>
                        {current.limitations.map((value, index) => (
                          <li key={index}>{value}</li>
                        ))}
                      </ul>
                    </div>
                  )}

                  <div className="result-actions">
                    {current.status === "COMPLETED" && current.risk_level && (
                      <button
                        className="primary-button compact"
                        onClick={exportCurrentReport}
                      >
                        <FileDown size={16} />
                        Export PDF
                      </button>
                    )}

                    <button
                      className="secondary-button"
                      onClick={() => void runAggregate()}
                      disabled={!results.length || aggregating}
                    >
                      Add results to central intelligence
                      <ArrowRight size={15} />
                    </button>
                  </div>
                </div>
              )}
            </section>
          )}

          {page === "intelligence" && (
            <section className="workspace-page">
              <div className="eyebrow">
                <span />
                CENTRAL INTELLIGENCE
              </div>

              <h1>Unified intelligence</h1>

              <p className="page-subtitle">
                A consolidated view of completed module analyses.
              </p>

              <div className="panel intelligence-panel">
                <div className="panel-heading">
                  <div>
                    <h2>Combined assessment</h2>
                    <p>
                      {results.length} completed module result(s) available
                      in this session.
                    </p>
                  </div>

                  <div className="intelligence-icon">
                    <Network />
                  </div>
                </div>

                {error && (
                  <div className="error-message">{error}</div>
                )}

                {!aggregate ? (
                  <div className="empty-state">
                    <div className="empty-icon">
                      <Cpu />
                    </div>

                    <h3>No consolidated assessment yet</h3>

                    <p>
                      Run one or more module analyses, then generate a
                      combined overview.
                    </p>

                    <button
                      className="primary-button compact"
                      onClick={() => navigate("modules", "scamshield")}
                    >
                      Start an analysis
                      <ArrowRight size={15} />
                    </button>
                  </div>
                ) : (
                  <>
                    <div className="overall-risk">
                      <span>Overall risk indicator</span>

                      <RiskPill risk={aggregate.overall_risk_level} />

                      <p>{aggregate.explanation}</p>
                    </div>

                    <div className="distribution">
                      <h3>Risk distribution</h3>

                      <div className="distribution-grid">
                        {Object.entries(
                          aggregate.risk_distribution
                        ).map(([key, value]) => (
                          <div key={key}>
                            <strong>{value}</strong>
                            <span>
                              {riskLabel[key as RiskLevel] || key}
                            </span>
                          </div>
                        ))}
                      </div>
                    </div>

                    <div className="result-columns">
                      <div>
                        <h3>Combined indicators</h3>
                        <ul>
                          {aggregate.indicators.map((value, index) => (
                            <li key={index}>{value}</li>
                          ))}
                        </ul>
                      </div>

                      <div>
                        <h3>Recommended actions</h3>
                        <ul>
                          {aggregate.recommended_actions.map((value, index) => (
                            <li key={index}>{value}</li>
                          ))}
                        </ul>
                      </div>
                    </div>

                    <div className="module-results">
                      <h3>Module reports</h3>

                      {aggregate.analyses.map(analysis => (
                        <div
                          className="module-result-row"
                          key={analysis.module}
                        >
                          <span>
                            {modules.find(
                              module => module.id === analysis.module
                            )?.name || analysis.module}
                          </span>

                          <RiskPill risk={analysis.risk_level} />
                        </div>
                      ))}
                    </div>

                    {aggregate.limitations.length > 0 && (
                      <div className="limitations">
                        <strong>Assessment limitations</strong>
                        <ul>
                          {aggregate.limitations.map((value, index) => (
                            <li key={index}>{value}</li>
                          ))}
                        </ul>
                      </div>
                    )}

                    <button
                      className="primary-button compact"
                      onClick={exportAggregateReport}
                    >
                      <FileDown size={16} />
                      Export combined PDF
                    </button>
                  </>
                )}

                <button
                  className="secondary-button refresh-aggregate"
                  onClick={() => void runAggregate()}
                  disabled={!results.length || aggregating}
                >
                  {aggregating
                    ? "Updating..."
                    : "Refresh combined assessment"}
                  <RefreshCw size={15} />
                </button>
              </div>
            </section>
          )}

          {page === "history" && <HistoryPage />}

          <footer className="footer">
            <span>© 2026 RAKSHAK-AI</span>

            <span>
              <Shield size={13} />
              ONE GUARDIAN. EVERY DIGITAL THREAT.
            </span>

            <span>Built with privacy in mind</span>
          </footer>
        </div>
      </main>
    </div>
  );
}

export default App;
