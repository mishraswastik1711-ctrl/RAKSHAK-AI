
import { useCallback, useEffect, useState } from "react";
import {
  AlertTriangle,
  Clock,
  FileSearch,
  LoaderCircle,
  RefreshCw,
  Trash2,
  ArrowLeft,
  FileDown,
} from "lucide-react";
import {
  deleteHistoryRecord,
  getHistoryRecord,
  listHistory,
  type HistoryRecord,
  type RiskLevel,
} from "./api";
import { exportHistoryReport } from "./reportExport";

const riskLabels: Record<RiskLevel, string> = {
  LOW_CONCERN: "Low concern",
  REVIEW: "Needs review",
  SUSPICIOUS: "Suspicious",
};

const moduleLabels: Record<string, string> = {
  scamshield: "ScamShield",
  webshield: "WebShield",
  appshield: "AppShield",
  cybershield: "CyberShield",
  identityshield: "IdentityShield",
  intelligence: "Central Intelligence",
};

function RiskPill({ risk }: { risk: RiskLevel }) {
  return (
    <span className={`risk-pill ${risk.toLowerCase()}`}>
      {riskLabels[risk]}
    </span>
  );
}

export default function HistoryPage() {
  const [records, setRecords] = useState<HistoryRecord[]>([]);
  const [total, setTotal] = useState(0);
  const [selected, setSelected] = useState<HistoryRecord | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  const refresh = useCallback(async () => {
    setLoading(true);
    setError("");

    try {
      const data = await listHistory(100, 0);
      setRecords(data.items);
      setTotal(data.total);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not load history.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  async function openRecord(id: string) {
    setError("");

    try {
      const record = await getHistoryRecord(id);
      setSelected(record);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not open report.");
    }
  }

  async function removeRecord(id: string) {
    if (!window.confirm("Delete this saved analysis permanently?")) return;

    setError("");

    try {
      await deleteHistoryRecord(id);

      if (selected?.id === id) {
        setSelected(null);
      }

      await refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not delete report.");
    }
  }

  return (
    <section className="workspace-page">
      <div className="eyebrow">
        <span />
        RECORDS & REPORTS
      </div>

      <div className="history-heading">
        <div>
          <h1>Analysis History</h1>
          <p className="page-subtitle">
            Saved reports from your completed security analyses.
          </p>
        </div>

        <button
          className="secondary-button"
          onClick={() => void refresh()}
          disabled={loading}
        >
          {loading ? (
            <LoaderCircle className="spin" />
          ) : (
            <RefreshCw size={16} />
          )}
          Refresh
        </button>
      </div>

      {error && (
        <div className="error-message">
          <AlertTriangle size={16} />
          {error}
        </div>
      )}

      {selected ? (
        <div className="panel history-detail">
          <button
            className="text-action"
            onClick={() => setSelected(null)}
          >
            <ArrowLeft size={16} />
            Back to history
          </button>

          <div className="result-heading">
            <div>
              <div className="eyebrow">SAVED REPORT</div>
              <h2>
                {moduleLabels[selected.analysis_type] ||
                  selected.analysis_type}
              </h2>
            </div>

            <RiskPill risk={selected.risk_level} />
          </div>

          <p className="result-explanation">{selected.explanation}</p>

          <div className="history-meta">
            <Clock size={15} />
            {new Date(selected.created_at).toLocaleString()}
          </div>

          <div className="result-columns">
            <div>
              <h3>Indicators</h3>

              {selected.indicators.length ? (
                <ul>
                  {selected.indicators.map((item, i) => (
                    <li key={i}>{item}</li>
                  ))}
                </ul>
              ) : (
                <p className="muted">No indicators recorded.</p>
              )}
            </div>

            <div>
              <h3>Recommended actions</h3>

              {selected.recommendations.length ? (
                <ul>
                  {selected.recommendations.map((item, i) => (
                    <li key={i}>{item}</li>
                  ))}
                </ul>
              ) : (
                <p className="muted">No recommendations recorded.</p>
              )}
            </div>
          </div>

          {selected.limitations.length > 0 && (
            <div className="limitations">
              <strong>Limitations</strong>
              <ul>
                {selected.limitations.map((item, i) => (
                  <li key={i}>{item}</li>
                ))}
              </ul>
            </div>
          )}

          <div
            style={{
              display: "flex",
              flexWrap: "wrap",
              gap: "10px",
              marginTop: "20px",
            }}
          >
            <button
              className="primary-button compact"
              onClick={() => exportHistoryReport(selected)}
            >
              <FileDown size={16} />
              Export PDF
            </button>

            <button
              className="secondary-button history-delete"
              onClick={() => void removeRecord(selected.id)}
            >
              <Trash2 size={16} />
              Delete report
            </button>
          </div>
        </div>
      ) : (
        <div className="panel history-panel">
          <div className="panel-heading">
            <div>
              <h2>Saved reports</h2>
              <p>{total} report(s) stored in the local database.</p>
            </div>

            <FileSearch size={23} />
          </div>

          {loading ? (
            <div className="empty-state">
              <LoaderCircle className="spin" />
              <p>Loading saved reports...</p>
            </div>
          ) : records.length === 0 ? (
            <div className="empty-state">
              <FileSearch size={34} />
              <h3>No saved reports yet</h3>
              <p>Completed analyses will appear here automatically.</p>
            </div>
          ) : (
            <div className="history-list">
              {records.map(record => (
                <div className="history-record" key={record.id}>
                  <button
                    className="history-record-main"
                    onClick={() => void openRecord(record.id)}
                  >
                    <div>
                      <strong>
                        {moduleLabels[record.analysis_type] ||
                          record.analysis_type}
                      </strong>

                      <span className="history-date">
                        <Clock size={13} />
                        {new Date(record.created_at).toLocaleString()}
                      </span>

                      <p>{record.explanation}</p>
                    </div>

                    <RiskPill risk={record.risk_level} />
                  </button>

                  <button
                    className="history-icon-button"
                    title="Delete report"
                    aria-label="Delete report"
                    onClick={() => void removeRecord(record.id)}
                  >
                    <Trash2 size={16} />
                  </button>
                </div>
              ))}
            </div>
          )}
        </div>
      )}
    </section>
  );
}
