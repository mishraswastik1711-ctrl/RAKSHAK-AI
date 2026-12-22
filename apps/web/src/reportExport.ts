import type {
  AggregateResult,
  AnalysisResult,
  HistoryRecord,
  RiskLevel,
} from "./api";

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

function escapeHtml(value: unknown): string {
  return String(value ?? "").replace(/[&<>"']/g, character => {
    const entities: Record<string, string> = {
      "&": "&amp;",
      "<": "&lt;",
      ">": "&gt;",
      '"': "&quot;",
      "'": "&#39;",
    };

    return entities[character];
  });
}

function listHtml(items: string[]): string {
  if (!items.length) {
    return "<p class='muted'>None recorded.</p>";
  }

  return `<ul>${items
    .map(item => `<li>${escapeHtml(item)}</li>`)
    .join("")}</ul>`;
}

function section(title: string, content: string): string {
  return `
    <section class="report-section">
      <h2>${escapeHtml(title)}</h2>
      ${content}
    </section>
  `;
}

function moduleReportHtml(data: AnalysisResult): string {
  return `
    <div class="module-meta">
      <span>Module</span>
      <strong>${escapeHtml(moduleLabels[data.module] || data.module)}</strong>
    </div>

    ${
      data.confidence !== null
        ? `<div class="module-meta">
            <span>Engine confidence</span>
            <strong>${escapeHtml(data.confidence)}</strong>
          </div>`
        : ""
    }

    ${section("Analysis explanation", `<p>${escapeHtml(data.explanation)}</p>`)}
    ${section("Risk indicators", listHtml(data.indicators))}
    ${section("Recommended actions", listHtml(data.recommended_actions))}
    ${section("Assessment limitations", listHtml(data.limitations))}
  `;
}

function aggregateReportHtml(data: AggregateResult): string {
  const moduleReports = data.analyses.map(analysis => `
    <div class="module-card">
      <div>
        <strong>${escapeHtml(
          moduleLabels[analysis.module] || analysis.module
        )}</strong>
        <span>${escapeHtml(analysis.status)}</span>
      </div>
      <span class="risk-badge ${analysis.risk_level?.toLowerCase() || ""}">
        ${escapeHtml(
          analysis.risk_level
            ? riskLabels[analysis.risk_level]
            : "No risk result"
        )}
      </span>
      <p>${escapeHtml(analysis.explanation)}</p>
    </div>
  `).join("");

  const distribution = Object.entries(data.risk_distribution)
    .map(([risk, count]) => `
      <div class="module-meta">
        <span>${escapeHtml(
          riskLabels[risk as RiskLevel] || risk
        )}</span>
        <strong>${escapeHtml(count)}</strong>
      </div>
    `).join("");

  return `
    <div class="module-meta">
      <span>Modules assessed</span>
      <strong>${escapeHtml(data.module_count)}</strong>
    </div>

    ${section("Combined explanation", `<p>${escapeHtml(data.explanation)}</p>`)}
    ${section("Risk distribution", distribution)}
    ${section("Combined indicators", listHtml(data.indicators))}
    ${section("Recommended actions", listHtml(data.recommended_actions))}
    ${section("Module assessments", moduleReports || "<p>None recorded.</p>")}
    ${section("Assessment limitations", listHtml(data.limitations))}
  `;
}

export function exportHistoryReport(record: HistoryRecord): void {
  const printWindow = window.open("", "_blank");

  if (!printWindow) {
    window.alert(
      "The report window was blocked. Allow pop-ups for this site and try again."
    );
    return;
  }

  const isAggregate =
    record.analysis_type === "intelligence" &&
    "overall_risk_level" in record.report_data;

  const data = record.report_data;
  const reportTitle =
    moduleLabels[record.analysis_type] || record.analysis_type;

  const risk = record.risk_level;
  const reportContent = isAggregate
    ? aggregateReportHtml(data as AggregateResult)
    : moduleReportHtml(data as AnalysisResult);

  const date = new Date(record.created_at);

  const dateText = Number.isNaN(date.getTime())
    ? record.created_at
    : date.toLocaleString("en-IN", {
        dateStyle: "long",
        timeStyle: "short",
      });

  const html = `
    <!DOCTYPE html>
    <html lang="en">
    <head>
      <meta charset="UTF-8" />
      <meta name="viewport" content="width=device-width, initial-scale=1.0" />
      <title>${escapeHtml(reportTitle)} - RAKSHAK-AI</title>

      <style>
        * { box-sizing: border-box; }

        body {
          font-family: Arial, Helvetica, sans-serif;
          color: #182338;
          background: #ffffff;
          margin: 0;
          padding: 40px;
          line-height: 1.6;
        }

        .report {
          max-width: 850px;
          margin: 0 auto;
        }

        .brand {
          border-bottom: 3px solid #167d86;
          padding-bottom: 20px;
          margin-bottom: 28px;
        }

        .brand-name {
          font-size: 27px;
          font-weight: 800;
          letter-spacing: 1px;
          color: #14243a;
        }

        .brand-name span { color: #168b91; }

        .tagline {
          color: #66748a;
          font-size: 11px;
          letter-spacing: 2px;
          margin-top: 3px;
        }

        .eyebrow {
          color: #168b91;
          font-size: 11px;
          font-weight: bold;
          letter-spacing: 1.8px;
          margin-bottom: 7px;
        }

        h1 {
          font-size: 27px;
          margin: 0 0 18px;
          color: #17263b;
        }

        h2 {
          font-size: 16px;
          margin: 0 0 12px;
          color: #17263b;
        }

        p { margin: 7px 0; }

        .metadata {
          display: grid;
          grid-template-columns: 1fr 1fr;
          gap: 12px;
          background: #f3f7fa;
          border: 1px solid #e0e7ee;
          padding: 16px;
          border-radius: 9px;
          margin: 20px 0;
        }

        .metadata div,
        .module-meta {
          display: flex;
          justify-content: space-between;
          gap: 12px;
          padding: 7px 0;
        }

        .metadata span,
        .module-meta span {
          color: #65748a;
          font-size: 12px;
        }

        .metadata strong,
        .module-meta strong {
          font-size: 12px;
          text-align: right;
        }

        .risk-badge {
          display: inline-block;
          padding: 6px 12px;
          border-radius: 20px;
          font-size: 12px;
          font-weight: bold;
          background: #e9eff5;
          color: #34445a;
        }

        .risk-badge.suspicious {
          background: #ffebed;
          color: #a62d3c;
        }

        .risk-badge.review {
          background: #fff3dd;
          color: #875a13;
        }

        .risk-badge.low_concern {
          background: #e4f7ee;
          color: #18734d;
        }

        .report-section {
          margin-top: 25px;
          page-break-inside: avoid;
        }

        .report-section h2 {
          border-bottom: 1px solid #dce5ed;
          padding-bottom: 8px;
        }

        ul {
          padding-left: 22px;
          margin: 8px 0;
        }

        li {
          margin: 6px 0;
          overflow-wrap: anywhere;
        }

        .module-card {
          border: 1px solid #e0e7ee;
          border-radius: 8px;
          padding: 13px;
          margin: 12px 0;
          page-break-inside: avoid;
        }

        .module-card > div {
          display: flex;
          align-items: center;
          justify-content: space-between;
          gap: 10px;
        }

        .module-card > div > span:not(.risk-badge) {
          color: #65748a;
          font-size: 11px;
        }

        .module-card p {
          font-size: 13px;
          color: #526176;
        }

        .muted {
          color: #7a8797;
          font-size: 13px;
        }

        .footer {
          border-top: 1px solid #dce5ed;
          margin-top: 40px;
          padding-top: 15px;
          color: #778497;
          font-size: 10px;
          text-align: center;
        }

        .print-note {
          background: #f3f7fa;
          border-left: 3px solid #168b91;
          padding: 12px;
          font-size: 11px;
          color: #526176;
          margin-top: 25px;
        }

        @media print {
          body { padding: 0; }
          .report { max-width: none; }
          .report-section { page-break-inside: avoid; }
          .module-card { page-break-inside: avoid; }
          @page { margin: 17mm; }
        }
      </style>
    </head>

    <body>
      <main class="report">
        <header class="brand">
          <div class="brand-name">RAKSHAK<span>-AI</span></div>
          <div class="tagline">ONE GUARDIAN. EVERY DIGITAL THREAT.</div>
        </header>

        <div class="eyebrow">DIGITAL SAFETY ASSESSMENT</div>
        <h1>${escapeHtml(reportTitle)}</h1>

        <div class="metadata">
          <div>
            <span>Report ID</span>
            <strong>${escapeHtml(record.id)}</strong>
          </div>
          <div>
            <span>Generated from saved record</span>
            <strong>${escapeHtml(dateText)}</strong>
          </div>
          <div>
            <span>Assessment type</span>
            <strong>${isAggregate ? "Combined assessment" : "Module assessment"}</strong>
          </div>
          <div>
            <span>Risk indicator</span>
            <strong>
              <span class="risk-badge ${risk.toLowerCase()}">
                ${escapeHtml(riskLabels[risk])}
              </span>
            </strong>
          </div>
        </div>

        ${reportContent}

        <div class="print-note">
          This report presents indicators generated by the RAKSHAK-AI
          assessment engine. Indicators are not proof of malicious activity
          or a guarantee that an interaction is safe. Verify important
          decisions through trusted sources.
        </div>

        <footer class="footer">
          RAKSHAK-AI · Digital Safety Ecosystem · Confidential user-generated report
        </footer>
      </main>

      <script>
        window.addEventListener("load", () => {
          setTimeout(() => window.print(), 300);
        });
      </script>
    </body>
    </html>
  `;

  printWindow.document.open();
  printWindow.document.write(html);
  printWindow.document.close();
}
