// Boab Branded A4 PDF / HTML executive report generator & CycloneDX 1.6 CBOM exporter.
// Matches the exact Kimberley / Ocean / Light / High-Contrast stylesheets and
// ASD 2026 / 2028 / 2030 narrative structure from src/report/pdf.rs.

import { isValidPast2030 } from "./scoring.js";

export const REPO_URL = "https://github.com/jusso-dev/Boab";
const REPO_LABEL = "github.com/jusso-dev/Boab";
const BOAB_VERSION = "0.1.0 (Web)";

const MONTHS = [
  "January", "February", "March", "April", "May", "June",
  "July", "August", "September", "October", "November", "December",
];
const SHORT_MONTHS = [
  "Jan", "Feb", "Mar", "Apr", "May", "Jun",
  "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

export function esc(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

export function groupNum(n) {
  return Number(n || 0).toLocaleString("en-AU");
}

export function plural(n, singular, pluralWord) {
  return n === 1 ? `1 ${singular}` : `${groupNum(n)} ${pluralWord}`;
}

export function humanDate(date) {
  const d = date instanceof Date ? date : new Date(date);
  return `${d.getUTCDate()} ${MONTHS[d.getUTCMonth()]} ${d.getUTCFullYear()}`;
}

export function shortDate(isoOrUnix) {
  if (!isoOrUnix) return "-";
  const d =
    typeof isoOrUnix === "number"
      ? new Date(isoOrUnix * 1000)
      : new Date(isoOrUnix);
  if (Number.isNaN(d.getTime())) return "-";
  const dd = String(d.getUTCDate()).padStart(2, "0");
  return `${dd} ${SHORT_MONTHS[d.getUTCMonth()]} ${d.getUTCFullYear()}`;
}

const BASE_PDF_CSS = `:root{
  color-scheme:light;
  --page:#faf5ee;
  --surface:#fffdf9;
  --ink:#231812;
  --ink-2:#544035;
  --muted:#7e6759;
  --line:#e7dacb;
  --track:#f2e7d9;
  --brand:#3d1b10;
  --brand-2:#8c3817;
  --accent:#e88d2a;
  --critical:#c9332b;
  --serious:#dd6b20;
  --warning:#d69e2e;
  --good:#1a7f5a;
  --neutral:#8d7b70;
  --hybrid:#147a74;
  --symmetric:#1e6091;
}
*{box-sizing:border-box}
html{-webkit-text-size-adjust:100%}
body{
  margin:0;
  background:#ffffff;
  color:var(--ink);
  font:11px/1.46 system-ui,-apple-system,"Segoe UI",Roboto,"Helvetica Neue",Arial,sans-serif;
  -webkit-print-color-adjust:exact;
  print-color-adjust:exact;
}
@page{
  size:A4 portrait;
  margin:13mm 12mm 14mm 12mm;
}
@page :first{margin-top:9mm}
a{color:var(--brand-2);text-decoration:none;font-weight:600}
a:hover{text-decoration:underline}
code{font:0.87em/1.4 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;overflow-wrap:break-word}
.header-shell{border:1px solid var(--line);border-radius:10px;overflow:hidden;margin-bottom:11px;break-inside:avoid}
.brand-bar{background:#ffffff;padding:10px 18px 8px;display:flex;align-items:center;justify-content:space-between;gap:16px}
.brand-logo{height:56px;width:auto;display:block}
.brand-meta{text-align:right;color:var(--muted);font-size:9.3px;line-height:1.45}
.brand-meta strong{display:block;color:var(--brand);font-size:11px;letter-spacing:0.02em}
.masthead{background:radial-gradient(circle at 84% 20%,rgba(232,141,42,.32),transparent 46%),linear-gradient(135deg,var(--brand) 0%,var(--brand-2) 100%);color:#ffffff;padding:14px 20px 15px;border-top:3px solid var(--accent)}
.masthead h1{margin:0 0 4px;font-size:20px;line-height:1.18;font-weight:700;letter-spacing:-0.01em}
.masthead .meta{margin:2px 0 0;color:#f3dfd0;font-size:10px}
main{padding:0}
.card,.hero,.kpi{background:var(--surface);border:1px solid var(--line);border-radius:10px}
.card{padding:11px 15px;margin:0 0 9px}
.card-avoid{break-inside:avoid}
.card h2{margin:0 0 2px;font-size:13.2px;line-height:1.3;color:var(--brand);break-after:avoid}
.sub{margin:0 0 9px;color:var(--muted);font-size:9.8px;break-after:avoid}
.hero{display:flex;gap:18px;align-items:center;justify-content:space-between;padding:13px 17px;margin:0 0 10px;border-left:7px solid var(--tone);break-inside:avoid}
.tone-critical{--tone:var(--critical)}
.tone-serious{--tone:var(--serious)}
.tone-warning{--tone:var(--warning)}
.tone-good{--tone:var(--good)}
.tone-hybrid{--tone:var(--hybrid)}
.tone-neutral{--tone:var(--neutral)}
.eyebrow{margin:0;color:var(--muted);font-size:9px;text-transform:uppercase;letter-spacing:0.1em;font-weight:700}
.posture{margin:2px 0 5px;font-size:17.5px;font-weight:700;display:flex;align-items:center;gap:8px;color:var(--ink)}
.posture .pip{width:10px;height:10px;border-radius:50%;background:var(--tone);flex:none}
.headline{margin:0;color:var(--ink-2);font-size:10.4px;line-height:1.46;max-width:485px}
.hero-figure{flex:none;text-align:right;max-width:162px}
.hero-figure .big{display:block;font-size:36px;line-height:1;font-weight:700;color:var(--brand);font-variant-numeric:tabular-nums}
.hero-figure .cap{display:block;margin-top:5px;color:var(--muted);font-size:9.3px;line-height:1.3}
.kpis{display:grid;grid-template-columns:repeat(5,minmax(0,1fr));gap:9px;margin:0 0 10px;break-inside:avoid}
.kpi{padding:9px 11px;display:flex;flex-direction:column;gap:2px;border-top:3px solid var(--accent)}
.kl{color:var(--muted);font-size:8.4px;text-transform:uppercase;letter-spacing:0.06em;font-weight:700}
.kv{font-size:20px;font-weight:700;line-height:1.12;color:var(--ink);font-variant-numeric:tabular-nums}
.ks{color:var(--ink-2);font-size:9px;line-height:1.28}
.actions{margin:4px 0 0;padding-left:17px}
.actions li{margin:0 0 5px;padding-left:3px;color:var(--ink-2);font-size:10.1px;line-height:1.4}
.actions li:last-child{margin-bottom:0}
.actions li::marker{color:var(--accent);font-weight:700}
.actions strong{color:var(--ink)}
.grid2{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:11px;margin:0 0 10px;break-inside:avoid}
.grid2 .card{margin:0}
.stack{display:flex;gap:2px;height:15px;border-radius:5px;overflow:hidden;margin:0 0 10px;background:var(--track)}
.seg{display:block;min-width:4px}
.s-vulnerable{background:var(--critical)}
.s-unknown{background:var(--warning)}
.s-hybrid{background:var(--hybrid)}
.s-resistant{background:var(--good)}
.s-symmetric{background:var(--symmetric)}
.legend,.bars,.milestones{list-style:none;margin:0;padding:0}
.legend li{display:grid;grid-template-columns:11px 1fr auto;column-gap:8px;align-items:center;padding:4px 0;border-top:1px solid var(--line)}
.legend li:first-child{border-top:0}
.key{display:inline-block;width:10px;height:10px;border-radius:3px}
.lk{font-weight:600;font-size:9.8px;color:var(--ink)}
.lv{font-weight:700;text-align:right;font-variant-numeric:tabular-nums;font-size:9.8px;color:var(--ink)}
.ld{grid-column:2 / 4;color:var(--muted);font-size:8.8px}
.bars li{display:grid;grid-template-columns:138px 1fr 26px;gap:9px;align-items:center;padding:4px 0;border-top:1px solid var(--line)}
.bars li:first-child{border-top:0}
.bl{display:flex;flex-direction:column;line-height:1.22;font-size:9.6px}
.bl span{color:var(--muted);font-size:8.5px}
.track{display:block;height:12px;background:var(--track);border-radius:4px;overflow:hidden}
.fill{display:block;height:100%;border-radius:0 4px 4px 0;min-width:2px}
.t-1{background:var(--critical)}
.t-2{background:var(--serious)}
.t-3{background:var(--warning)}
.t-4{background:var(--neutral)}
.t-hybrid{background:var(--hybrid)}
.bv{text-align:right;font-weight:700;font-variant-numeric:tabular-nums;font-size:9.8px}
.milestones{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:10px}
.milestones li{border:1px solid var(--line);border-top:4px solid var(--hybrid);border-radius:8px;padding:9px 11px;display:flex;flex-direction:column;gap:4px;align-items:flex-start;break-inside:avoid}
.year{font-size:18px;font-weight:700;line-height:1;color:var(--brand)}
.mt{font-weight:600;font-size:10.3px;color:var(--ink)}
.md{color:var(--ink-2);font-size:9.2px;line-height:1.38;flex:1}
.badge{display:inline-flex;align-items:center;gap:5px;padding:2px 7px 2px 6px;border:1px solid var(--line);border-radius:999px;font-size:8.6px;font-weight:600;white-space:nowrap;background:#ffffff;color:var(--ink)}
.badge .pip{width:6.5px;height:6.5px;border-radius:50%;flex:none}
.b-vulnerable .pip,.b-t1 .pip{background:var(--critical)}
.b-unknown .pip,.b-warning .pip,.b-t3 .pip{background:var(--warning)}
.b-hybrid .pip{background:var(--hybrid)}
.b-resistant .pip,.b-good .pip{background:var(--good)}
.b-symmetric .pip{background:var(--symmetric)}
.b-t2 .pip{background:var(--serious)}
.b-t4 .pip,.b-neutral .pip{background:var(--neutral)}
.tag{display:inline-block;margin-left:4px;padding:0 5px;border-radius:4px;background:var(--brand-2);color:#ffffff;font-size:7.8px;font-weight:700;letter-spacing:0.03em;vertical-align:1px}
.tag-broken{background:var(--critical)}
.tag-warn{background:var(--accent);color:#231812}
.tag-ok{background:var(--good)}
table{width:100%;border-collapse:collapse;font-size:9.2px}
thead{display:table-header-group}
th{text-align:left;color:var(--muted);font-size:8px;text-transform:uppercase;letter-spacing:0.05em;font-weight:700;padding:5px 6px;border-bottom:2px solid var(--line);white-space:nowrap}
td{padding:4.5px 6px;border-bottom:1px solid var(--line);vertical-align:top}
tbody tr{break-inside:avoid}
tbody tr:last-child td{border-bottom:0}
.num{text-align:right;font-variant-numeric:tabular-nums}
.nowrap{white-space:nowrap}
.an-host{display:block;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-weight:600;font-size:8.4px;color:var(--brand);overflow-wrap:anywhere}
.aa{display:block;color:var(--muted);font-size:8px;margin-top:1px;overflow-wrap:anywhere}
.dns-grid{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:8px;margin-top:6px}
.dns-box{border:1px solid var(--line);border-radius:7px;padding:7px 9px;background:#ffffff}
.dns-box .dl{font-size:8px;text-transform:uppercase;letter-spacing:0.05em;color:var(--muted);font-weight:700}
.dns-box .dv{font-size:11px;font-weight:700;color:var(--ink);margin:2px 0}
.dns-box .ds{font-size:8.4px;color:var(--ink-2);overflow-wrap:anywhere}
.method p{color:var(--ink-2);font-size:9.1px;line-height:1.38;margin:0 0 5px}
.method h3{margin:0 0 3px;font-size:10.2px;color:var(--brand)}
.method-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:14px}
.repo-footer{margin-top:8px;padding-top:6px;border-top:1px solid var(--line);font-size:8.6px;color:var(--muted);display:flex;justify-content:space-between;align-items:center}
@media screen{
  body{background:var(--page);padding:18px}
  .doc-wrap{max-width:794px;margin:0 auto;background:#ffffff;padding:18px;border-radius:12px;box-shadow:0 8px 30px rgba(0,0,0,0.08)}
}
@media print{
  body{background:#ffffff;padding:0}
  .doc-wrap{max-width:none;margin:0;padding:0;box-shadow:none;border-radius:0}
}
`;

const THEME_OVERRIDES = {
  kimberley: "",
  ocean: `:root{--page:#f0f6fb;--surface:#ffffff;--ink:#0b1f33;--ink-2:#334e68;--muted:#627d98;--line:#d6e4f0;--track:#e6f0f8;--brand:#08203e;--brand-2:#144675;--accent:#0ea5e9;--critical:#dc2626;--serious:#ea580c;--warning:#d97706;--good:#059669;--neutral:#64748b;--hybrid:#0284c7;--symmetric:#1d4ed8}
.masthead{background:radial-gradient(circle at 86% 18%,rgba(14,165,233,.28),transparent 44%),linear-gradient(135deg,var(--brand) 0%,var(--brand-2) 100%)}
.masthead .meta{color:#cfe3f7}`,
  light: `:root{--page:#f4f6f9;--surface:#ffffff;--ink:#0f172a;--ink-2:#334155;--muted:#64748b;--line:#e2e8f0;--track:#eef2f6;--brand:#10233d;--brand-2:#1d3b66;--accent:#d9622b;--critical:#d03b3b;--serious:#ec835a;--warning:#fab219;--good:#0ca30c;--neutral:#8a94a6;--hybrid:#2563eb;--symmetric:#1d4ed8}
.masthead{background:linear-gradient(135deg,var(--brand) 0%,var(--brand-2) 100%)}
.masthead .meta{color:#c8d3e1}`,
  "high-contrast": `:root{--page:#ffffff;--surface:#ffffff;--ink:#000000;--ink-2:#111111;--muted:#222222;--line:#000000;--track:#e5e5e5;--brand:#000000;--brand-2:#111111;--accent:#ffbf00;--critical:#b00020;--serious:#b84300;--warning:#8a5a00;--good:#006400;--neutral:#404040;--hybrid:#0044cc;--symmetric:#003380}
.masthead{background:#000000}
.masthead .meta{color:#ffffff}
.card,.hero,.kpi,.badge,.milestones li,.header-shell{border:2px solid #000000}`,
};

function badge(cls, text) {
  return `<span class="badge ${cls}"><span class="pip"></span>${esc(text)}</span>`;
}

function statusBadge(status) {
  switch (status) {
    case "vulnerable":
      return badge("b-vulnerable", "Vulnerable");
    case "hybrid":
      return badge("b-hybrid", "Hybrid PQ/T");
    case "resistant":
      return badge("b-resistant", "Resistant");
    case "symmetric_ok":
      return badge("b-symmetric", "Symmetric OK");
    default:
      return badge("b-unknown", "Unknown");
  }
}

function tierBadge(tier) {
  switch (tier) {
    case 1:
      return badge("b-t1", "Tier 1");
    case 2:
      return badge("b-t2", "Tier 2");
    case 3:
      return badge("b-t3", "Tier 3");
    default:
      return badge("b-t4", "Tier 4");
  }
}

function buildRecommendedActions(assessment) {
  const { summary, dnsApex, domain } = assessment;
  const actions = [];
  const t1 = summary.tierCounts[0];
  const t2 = summary.tierCounts[1];

  if (summary.brokenCount > 0) {
    actions.push(
      `<strong>Replace ${plural(summary.brokenCount, "classically broken certificate", "classically broken certificates")} immediately.</strong> Certificates using MD5, SHA-1, or 1024-bit RSA/DSA keys are weak today even without a quantum computer.`
    );
  }
  if (summary.expiringSoonCount > 0) {
    actions.push(
      `<strong>Renew ${plural(summary.expiringSoonCount, "certificate", "certificates")} expiring within 30 days</strong> and verify automated ACME/CA renewal workflows are ready for future FIPS 204 (ML-DSA) chains.`
    );
  }
  if ((summary.past2030Count || 0) > 0) {
    actions.push(
      `<strong>Plan rotation for ${plural(summary.past2030Count, "quantum-vulnerable certificate", "quantum-vulnerable certificates")} valid past ASD's 2030 deadline</strong> (ASD ISM controls <code>ISM-1917</code> and <code>ISM-1991</code>): shorten validity lifetimes and prepare FIPS 204 (ML-DSA) reissuance before 2031.`
    );
  }
  if (t1 + t2 > 0) {
    actions.push(
      `<strong>Prioritise ${plural(t1 + t2, "certificate", "certificates")} inside the ASD 2028 transition window</strong> (Tier 1: ${groupNum(t1)}, Tier 2: ${groupNum(t2)}). Confirm CA roadmaps for NIST FIPS 204 (ML-DSA) WebPKI leaf and intermediate issuance.`
    );
  }
  if (domain) {
    actions.push(
      `<strong>Verify live TLS 1.3 &amp; PQ hybrid key exchange (<code>X25519MLKEM768</code>).</strong> Passive Certificate Transparency checks inspect X.509 certificates only; run <code>boab scan tls</code> and OpenSSL 3.5+ against your ${groupNum(summary.liveHostCount || summary.totalHosts)} discovered endpoints to verify negotiated TLS 1.3 ciphers and hybrid ML-KEM transport protection.`
    );
  }
  if (dnsApex) {
    if (!dnsApex.dnssecSigned) {
      actions.push(
        `<strong>Enable DNSSEC signing on <code>${esc(domain)}</code>.</strong> No DS or DNSKEY records were observed; DNSSEC protects domain validation and future DANE/TLSA adoption.`
      );
    }
    if (dnsApex.caaRecords.length === 0) {
      actions.push(
        `<strong>Publish DNS CAA records for <code>${esc(domain)}</code>.</strong> Restrict certificate issuance to authorised Certificate Authorities to strengthen WebPKI governance ahead of PQC CA transitions.`
      );
    }
  }
  actions.push(
    `<strong>Complete your ASD 2026 cryptographic inventory</strong> by combining this external certificate baseline with internal <code>boab scan codebase</code>, <code>boab scan host</code>, <code>boab scan certs</code>, and <code>boab scan kms</code> runs.`
  );
  return actions;
}

/**
 * Render the complete self-contained Boab A4 PDF/HTML report string.
 */
export function renderReportHtml(assessment, { theme = "kimberley", logoDataUri = "" } = {}) {
  const safeTheme = THEME_OVERRIDES[theme] !== undefined ? theme : "kimberley";
  const now = new Date(assessment.generatedAt);
  const dateStr = humanDate(now);
  const { summary, dnsApex, domain } = assessment;
  const t1 = summary.tierCounts[0];
  const t2 = summary.tierCounts[1];

  const docTitle = `${assessment.subjectTitle} - Post-Quantum Cryptography Readiness`;
  const subtitle = domain
    ? "External Certificate Transparency & PQC Readiness"
    : "X.509 Certificate PQC Readiness";

  let heroTone = "tone-good";
  let heroPosture = "Low exposure";
  let heroHeadline = "";
  if (summary.totalCerts === 0) {
    heroTone = "tone-neutral";
    heroPosture = "No certificates observed";
    heroHeadline =
      "No unexpired certificates were found for this scope. Try enabling expired certificates, uploading PEM files, or importing a crt.sh JSON export.";
  } else if (summary.brokenCount > 0 || t1 > 0) {
    heroTone = "tone-critical";
    heroPosture =
      summary.brokenCount > 0 ? "Classically weak & quantum-vulnerable" : "Critical quantum exposure";
    heroHeadline = `<strong>${groupNum(summary.exposedCerts)} of ${groupNum(summary.totalCerts)} (${summary.exposedPct.toFixed(1)}%)</strong> observed certificates rely on quantum-vulnerable or unclassified public-key cryptography. ${summary.brokenCount > 0 ? `<strong>${plural(summary.brokenCount, "certificate uses", "certificates use")} classically broken primitives</strong> requiring immediate replacement. ` : ""}${t1 + t2 > 0 ? `<strong>${plural(t1 + t2, "certificate falls", "certificates fall")}</strong> inside the ASD 2028 migration window.` : ""}`;
  } else if (t2 > 0 || summary.exposedCerts * 2 >= summary.totalCerts) {
    heroTone = "tone-serious";
    heroPosture = "Classical WebPKI baseline";
    heroHeadline = `<strong>${groupNum(summary.exposedCerts)} of ${groupNum(summary.totalCerts)} (${summary.exposedPct.toFixed(1)}%)</strong> observed certificates use classical RSA or ECDSA keys pending public CA ML-DSA (FIPS 204) rollout. ${domain ? `Discovered <strong>${plural(summary.totalHosts, "hostname", "hostnames")}</strong> (${groupNum(summary.liveHostCount)} resolving publicly via DNS).` : ""}`;
  } else if (summary.exposedCerts > 0) {
    heroTone = "tone-warning";
    heroPosture = "Moderate exposure";
    heroHeadline = `<strong>${groupNum(summary.exposedCerts)} of ${groupNum(summary.totalCerts)} (${summary.exposedPct.toFixed(1)}%)</strong> observed certificates require migration planning ahead of ASD 2030.`;
  } else {
    heroHeadline = `All <strong>${groupNum(summary.totalCerts)}</strong> observed certificates use post-quantum resistant algorithms.`;
  }

  const scopeParts = [];
  if (domain) scopeParts.push(`Domain: ${esc(domain)}`);
  if (assessment.sourcesUsed.length > 0) {
    scopeParts.push(`Sources: ${esc(assessment.sourcesUsed.join(", "))}`);
  }
  scopeParts.push(`${plural(summary.totalCerts, "certificate", "certificates")}`);
  if (summary.totalHosts > 0) {
    scopeParts.push(`${plural(summary.totalHosts, "hostname", "hostnames")}`);
  }

  const logoHtml = logoDataUri
    ? `<a href="${REPO_URL}"><img class="brand-logo" src="${logoDataUri}" alt="Boab - Transitioning to Post-Quantum Security"></a>`
    : `<div style="font-weight:800;font-size:20px;color:var(--brand)">Boab</div>`;

  // Stacked status bar
  const statusDefs = [
    ["vulnerable", "Vulnerable", "Breakable by a future quantum computer", "s-vulnerable"],
    ["unknown", "Unknown", "Not yet classified or metadata-only", "s-unknown"],
    ["hybrid", "Hybrid PQ/T", "Classical plus post-quantum hybrid", "s-hybrid"],
    ["resistant", "Quantum-resistant", "NIST FIPS 203 / 204 / 205 standard", "s-resistant"],
    ["symmetric_ok", "Symmetric OK", "Strong symmetric cipher or hash", "s-symmetric"],
  ];

  const stackSegs =
    summary.totalCerts > 0
      ? statusDefs
          .filter(([k]) => (summary.statusCounts[k] || 0) > 0)
          .map(([k, , , cls]) => {
            const pct = ((summary.statusCounts[k] || 0) * 100) / summary.totalCerts;
            return `<span class="seg ${cls}" style="width:${pct.toFixed(2)}%"></span>`;
          })
          .join("")
      : "";

  const legendItems = statusDefs
    .map(([k, label, desc, cls]) => {
      const cnt = summary.statusCounts[k] || 0;
      const pct = summary.totalCerts > 0 ? ((cnt * 100) / summary.totalCerts).toFixed(1) : "0.0";
      return `<li><span class="key ${cls}"></span><span class="lk">${esc(label)}</span><span class="lv">${groupNum(cnt)} (${pct}%)</span><span class="ld">${esc(desc)}</span></li>`;
    })
    .join("\n");

  const maxTier = Math.max(1, ...summary.tierCounts);
  const tierDefs = [
    ["Tier 1", "Migrate before 2028", "t-1", summary.tierCounts[0]],
    ["Tier 2", "Inside the 2028 window", "t-2", summary.tierCounts[1]],
    ["Tier 3", "Replace 2029–2030", "t-3", summary.tierCounts[2]],
    ["Tier 4", "Monitor", "t-4", summary.tierCounts[3]],
  ];
  const tierBars = tierDefs
    .map(([lbl, sub, cls, cnt]) => {
      const pct = ((cnt * 100) / maxTier).toFixed(1);
      return `<li><div class="bl"><strong>${lbl}</strong><span>${sub}</span></div><span class="track"><span class="fill ${cls}" style="width:${pct}%"></span></span><span class="bv">${groupNum(cnt)}</span></li>`;
    })
    .join("\n");

  const actionsHtml = buildRecommendedActions(assessment)
    .map((a) => `<li>${a}</li>`)
    .join("\n");

  // DNS posture section (if available)
  const dnsSection = dnsApex
    ? `<section class="card card-avoid">
  <h2>Public DNS &amp; trust posture (${esc(dnsApex.domain)})</h2>
  <p class="sub">Passive public DNS-over-HTTPS verification of CAA, DNSSEC, mail, and DMARC controls</p>
  <div class="dns-grid">
    <div class="dns-box">
      <div class="dl">DNSSEC</div>
      <div class="dv">${dnsApex.dnssecSigned ? "Signed" : "Not signed"} ${dnsApex.dnssecValidated ? '<span class="tag tag-ok">AD</span>' : ""}</div>
      <div class="ds">${dnsApex.dsCount} DS &middot; ${dnsApex.dnskeyCount} DNSKEY</div>
    </div>
    <div class="dns-box">
      <div class="dl">CAA policy</div>
      <div class="dv">${dnsApex.caaRecords.length > 0 ? `${dnsApex.caaRecords.length} record(s)` : "None"}</div>
      <div class="ds">${dnsApex.caaRecords.length > 0 ? esc(dnsApex.caaRecords.slice(0, 3).join("; ")) : "Any public CA may issue"}</div>
    </div>
    <div class="dns-box">
      <div class="dl">Mail (MX)</div>
      <div class="dv">${dnsApex.mxRecords.length > 0 ? `${dnsApex.mxRecords.length} MX` : "None"}</div>
      <div class="ds">${dnsApex.mxRecords.length > 0 ? esc(dnsApex.mxRecords.slice(0, 2).join(", ")) : "No MX records"}</div>
    </div>
    <div class="dns-box">
      <div class="dl">SPF / DMARC</div>
      <div class="dv">${dnsApex.dmarcRecords.length > 0 ? "DMARC active" : "No DMARC"}</div>
      <div class="ds">${dnsApex.spfRecords.length > 0 ? "SPF published" : "No SPF"} ${dnsApex.dmarcRecords[0] ? "&middot; " + esc(dnsApex.dmarcRecords[0].slice(0, 48)) : ""}</div>
    </div>
  </div>
</section>`
    : "";

  // Subdomain table (if domain mode)
  const hostRowsHtml =
    assessment.hosts.length > 0
      ? assessment.hosts
          .slice(0, 120)
          .map((h) => {
            const c = h.primaryCert;
            const dnsCell = h.dns
              ? h.dns.resolves
                ? `${badge("b-good", "Live")}${h.dns.cdnEdge ? `<span class="aa">${esc(h.dns.cdnEdge)}</span>` : `<span class="aa">${esc(h.dns.ips.slice(0, 2).join(", "))}</span>`}`
                : h.dns.nxdomain
                  ? badge("b-neutral", "NXDOMAIN")
                  : badge("b-warning", "No A/AAAA")
              : badge("b-neutral", "Unchecked");
            return `<tr>
  <td><span class="an-host">${esc(h.host)}${h.hasWildcardCert ? ' <span class="tag">wildcard</span>' : ""}</span></td>
  <td>${dnsCell}</td>
  <td>${c ? `<code>${esc(c.keyLabel)}</code><span class="aa">${esc(c.signatureAlgorithm)}</span>` : "-"}</td>
  <td>${c ? `${esc(c.issuerCn)}<span class="aa">${shortDate(c.notAfter)}${c.expired ? ' <span class="tag tag-broken">Expired</span>' : ""}${isValidPast2030(c) ? ' <span class="tag tag-warn">POST-2030</span>' : ""}</span>` : "-"}</td>
  <td>${c ? statusBadge(c.pqcStatus) : "-"}</td>
  <td>${c ? tierBadge(c.scores.triageTier) : "-"}</td>
</tr>`;
          })
          .join("\n")
      : "";

  const hostTableSection =
    assessment.hosts.length > 0
      ? `<section class="card">
  <h2>Discovered domains &amp; subdomains (${groupNum(assessment.hosts.length)})</h2>
  <p class="sub">Passive CT log discovery paired with public DNS resolution${assessment.hosts.length > 120 ? " (showing first 120 hostnames)" : ""}</p>
  <table>
    <thead>
      <tr>
        <th>Hostname</th>
        <th>Public DNS / Edge</th>
        <th>Public key &amp; signature</th>
        <th>Issuer CA &amp; expiry</th>
        <th>PQC status</th>
        <th>LATICE tier</th>
      </tr>
    </thead>
    <tbody>
      ${hostRowsHtml}
    </tbody>
  </table>
</section>`
      : "";

  // Certificate inventory table
  const certRowsHtml = assessment.certs
    .slice(0, 100)
    .map((c) => {
      const sanPreview =
        c.sans.length > 2
          ? `${c.sans.slice(0, 2).join(", ")} (+${c.sans.length - 2} more)`
          : c.sans.join(", ");
      const flags = [];
      if (c.classicallyBroken) flags.push('<span class="tag tag-broken">BROKEN</span>');
      if (c.revoked) flags.push('<span class="tag tag-broken">REVOKED</span>');
      if (c.expired) flags.push('<span class="tag tag-warn">EXPIRED</span>');
      if (isValidPast2030(c)) flags.push('<span class="tag tag-warn">POST-2030</span>');
      return `<tr>
  <td><span class="an-host">${esc(c.subjectCn)} ${flags.join(" ")}</span><span class="aa">${esc(sanPreview)}</span></td>
  <td><code>${esc(c.keyLabel)}</code><span class="aa">${esc(c.signatureAlgorithm)}</span></td>
  <td>${esc(c.issuerCn)}<span class="aa">${esc(c.ctSource || c.source)}</span></td>
  <td class="nowrap">${shortDate(c.notAfter)}<span class="aa">${c.daysToExpiry !== null ? (c.daysToExpiry < 0 ? `${Math.abs(c.daysToExpiry)}d ago` : `${c.daysToExpiry}d left`) : ""}</span></td>
  <td>${statusBadge(c.pqcStatus)}</td>
  <td class="nowrap">${tierBadge(c.scores.triageTier)}<span class="aa">Score ${c.scores.priority.toFixed(1)}</span></td>
</tr>`;
    })
    .join("\n");

  const certTableSection =
    assessment.certs.length > 0
      ? `<section class="card">
  <h2>Certificate inventory (${groupNum(assessment.certs.length)})</h2>
  <p class="sub">Deduplicated X.509 certificates scored under the ASD LATICE rubric${assessment.certs.length > 100 ? " (showing top 100 by priority)" : ""}</p>
  <table>
    <thead>
      <tr>
        <th>Subject / SANs</th>
        <th>Public key &amp; signature</th>
        <th>Issuer CA</th>
        <th>Expires</th>
        <th>PQC status</th>
        <th>LATICE tier</th>
      </tr>
    </thead>
    <tbody>
      ${certRowsHtml}
    </tbody>
  </table>
</section>`
      : "";

  // CA & Key distribution
  const caRows = summary.caBreakdown
    .slice(0, 8)
    .map(
      ([ca, cnt]) =>
        `<li><div class="bl"><strong>${esc(ca)}</strong><span>${plural(cnt, "certificate", "certificates")}</span></div><span class="track"><span class="fill t-hybrid" style="width:${((cnt * 100) / Math.max(1, summary.caBreakdown[0]?.[1] || 1)).toFixed(1)}%"></span></span><span class="bv">${groupNum(cnt)}</span></li>`
    )
    .join("\n");

  const keyRows = summary.keyAlgoBreakdown
    .slice(0, 8)
    .map(
      ([k, cnt]) =>
        `<li><div class="bl"><strong>${esc(k)}</strong><span>${plural(cnt, "certificate", "certificates")}</span></div><span class="track"><span class="fill t-2" style="width:${((cnt * 100) / Math.max(1, summary.keyAlgoBreakdown[0]?.[1] || 1)).toFixed(1)}%"></span></span><span class="bv">${groupNum(cnt)}</span></li>`
    )
    .join("\n");

  const kpiHostValue = domain ? groupNum(summary.totalHosts) : groupNum(summary.uniqueCaCount);
  const kpiHostLabel = domain ? "Discovered hosts" : "Unique CAs";
  const kpiHostSub = domain
    ? `${groupNum(summary.liveHostCount)} live via public DNS`
    : summary.earliestActiveExpiry
      ? `next exp ${shortDate(summary.earliestActiveExpiry)}`
      : "no active expiries";

  const kpiDnsVal = dnsApex
    ? dnsApex.dnssecSigned
      ? "DNSSEC On"
      : "No DNSSEC"
    : groupNum(summary.uniqueCaCount);
  const kpiDnsLabel = dnsApex ? "DNS trust" : "Certificate Authorities";
  const kpiDnsSub = dnsApex
    ? `${dnsApex.caaRecords.length} CAA &middot; ${dnsApex.dmarcRecords.length > 0 ? "DMARC set" : "No DMARC"}`
    : summary.earliestActiveExpiry
      ? `earliest exp ${shortDate(summary.earliestActiveExpiry)}`
      : "observed issuers";

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>${esc(docTitle)}</title>
<style>
${BASE_PDF_CSS}
${THEME_OVERRIDES[safeTheme]}
@page{@bottom-left{content:"Generated with Boab ${BOAB_VERSION} (${REPO_URL}) \\00b7 ${dateStr}";font:8pt system-ui,-apple-system,"Segoe UI",sans-serif;color:var(--muted)}@bottom-right{content:"Page " counter(page) " of " counter(pages);font:600 8pt system-ui,-apple-system,"Segoe UI",sans-serif;color:var(--ink-2)}}
</style>
</head>
<body>
<div class="doc-wrap">
<div class="header-shell">
  <div class="brand-bar">
    ${logoHtml}
    <div class="brand-meta">
      <strong>${esc(subtitle)}</strong>
      Prepared ${dateStr} &middot; Aligned to ASD 2026, 2028 &amp; 2030<br>
      Generated with Boab ${BOAB_VERSION} &middot; <a href="${REPO_URL}">${REPO_LABEL}</a>
    </div>
  </div>
  <header class="masthead">
    <h1>${esc(docTitle)}</h1>
    <p class="meta">Assessment scope: ${scopeParts.join(" &middot; ")}</p>
  </header>
</div>

<main>
<section class="hero ${heroTone}">
  <div>
    <p class="eyebrow">Overall posture &middot; ${esc(assessment.subjectTitle)}</p>
    <p class="posture"><span class="pip"></span>${esc(heroPosture)}</p>
    <p class="headline">${heroHeadline}</p>
  </div>
  <div class="hero-figure">
    <span class="big">${summary.exposedPct.toFixed(1)}%</span>
    <span class="cap">of observed certificates are quantum-vulnerable or unclassified</span>
  </div>
</section>

<section class="kpis">
  <div class="kpi"><span class="kl">${kpiHostLabel}</span><span class="kv">${kpiHostValue}</span><span class="ks">${kpiHostSub}</span></div>
  <div class="kpi"><span class="kl">Certificates</span><span class="kv">${groupNum(summary.totalCerts)}</span><span class="ks">${summary.expiredCount > 0 ? `${groupNum(summary.expiredCount)} expired included` : "unexpired / active"}</span></div>
  <div class="kpi"><span class="kl">Quantum-vulnerable</span><span class="kv">${groupNum(summary.exposedCerts)}</span><span class="ks">${summary.exposedPct.toFixed(1)}% of certificates</span></div>
  <div class="kpi"><span class="kl">Migrate by 2028</span><span class="kv">${groupNum(t1 + t2)}</span><span class="ks">Tier 1: ${groupNum(t1)} &middot; Tier 2: ${groupNum(t2)}</span></div>
  <div class="kpi"><span class="kl">${kpiDnsLabel}</span><span class="kv">${kpiDnsVal}</span><span class="ks">${kpiDnsSub}</span></div>
</section>

<section class="card card-avoid">
  <h2>Recommended actions</h2>
  <p class="sub">Prioritised next steps aligned to ASD post-quantum transition milestones</p>
  <ol class="actions">
    ${actionsHtml}
  </ol>
</section>

<section class="grid2">
  <div class="card">
    <h2>Quantum readiness distribution</h2>
    <p class="sub">Breakdown of observed certificates by PQC classification</p>
    <div class="stack">${stackSegs}</div>
    <ul class="legend">
      ${legendItems}
    </ul>
  </div>
  <div class="card">
    <h2>ASD LATICE triage tiers</h2>
    <p class="sub">Migration urgency weighted by vulnerability, HNDL, sensitivity &amp; criticality</p>
    <ul class="bars">
      ${tierBars}
    </ul>
  </div>
</section>

<section class="card card-avoid">
  <h2>ASD post-quantum transition milestones</h2>
  <p class="sub">Australian Signals Directorate Information Security Manual (ISM) timeline</p>
  <ul class="milestones">
    <li>
      <span class="year">2026</span>
      <span class="mt">Inventory &amp; transition plan</span>
      <span class="md">Complete cryptographic inventory (external TLS, internal certificates, hosts, codebases, KMS) and publish a prioritised PQC transition plan.</span>
      ${badge("b-hybrid", "Baseline active")}
    </li>
    <li>
      <span class="year">2028</span>
      <span class="mt">High-priority PQC adoption</span>
      <span class="md">Adopt NIST FIPS 203 (ML-KEM) hybrid TLS and migrate Tier 1 &amp; Tier 2 high-value systems and long-retention data services.</span>
      ${t1 + t2 > 0 ? badge("b-t1", `${groupNum(t1 + t2)} in scope`) : badge("b-good", "0 in scope")}
    </li>
    <li>
      <span class="year">2030</span>
      <span class="mt">Classical asymmetric retirement</span>
      <span class="md">Cease reliance on classical RSA, ECDSA, ECDH, and DH across government and critical infrastructure systems.</span>
      ${summary.exposedCerts > 0 ? badge("b-t3", `${groupNum(summary.exposedCerts)} classical`) : badge("b-good", "Ready")}
    </li>
  </ul>
</section>

${dnsSection}

${
  caRows || keyRows
    ? `<section class="grid2">
  <div class="card">
    <h2>Certificate Authorities</h2>
    <p class="sub">Issuers observed across discovered certificates</p>
    <ul class="bars">${caRows}</ul>
  </div>
  <div class="card">
    <h2>Public key algorithms</h2>
    <p class="sub">Key families and bit lengths parsed from X.509 SPKI</p>
    <ul class="bars">${keyRows}</ul>
  </div>
</section>`
    : ""
}

${hostTableSection}
${certTableSection}

<section class="card card-avoid method">
  <h2>Methodology &amp; browser assessment scope</h2>
  <div class="method-grid">
    <div>
      <h3>Passive discovery &amp; scoring</h3>
      <p>Certificates were parsed entirely inside your browser using Boab&rsquo;s ASN.1/X.509 parser and scored under the ASD LATICE rubric (30% algorithm vulnerability, 30% HNDL horizon, 15% classification, 15% criticality, 10% migration difficulty). No private keys or assessment results are transmitted to any Boab server.</p>
    </div>
    <div>
      <h3>Browser TLS caveat</h3>
      <p>Browsers cannot inspect live TLS handshakes (TLS 1.2 vs 1.3, negotiated cipher suite, or <code>X25519MLKEM768</code> PQ hybrid key exchange). To verify live transport PQC support on CDN-fronted or origin endpoints, run <code>boab scan tls</code> and verify ML-KEM negotiation with OpenSSL 3.5+.</p>
    </div>
  </div>
  <div class="repo-footer">
    <span>Boab &middot; Air-gapped Post-Quantum Cryptography Readiness</span>
    <span><a href="${REPO_URL}">${REPO_LABEL}</a> &middot; Prepared ${dateStr}</span>
  </div>
</section>
</main>
</div>
</body>
</html>`;
}

/**
 * Classical strength in bits (NIST SP 800-57) and NIST post-quantum category
 * of a certificate's public key. Either is undefined when it is not known: a
 * category of 0 says that none is met.
 */
function securityLevels({ publicKeyAlgorithm = "", publicKeyBits: bits, pqcStatus }) {
  const pq = /^(?:ML-DSA-(44|65|87)|SLH-DSA-\w+-(128|192|256)|(?:FN-DSA|Falcon)-(512|1024)|ML-KEM-(512|768|1024)|HQC-(128|192|256))/i.exec(
    publicKeyAlgorithm
  );
  if (pq) {
    const category = {
      44: 2,
      65: 3,
      87: 5,
      128: 1,
      192: 3,
      256: 5,
      512: 1,
      768: 3,
      1024: 5,
    }[pq[1] || pq[2] || pq[3] || pq[4] || pq[5]];
    return {
      classical: { 1: 128, 2: 128, 3: 192, 5: 256 }[category],
      quantum: pqcStatus === "resistant" ? category : undefined,
    };
  }
  if (/^x-?wing$/i.test(publicKeyAlgorithm)) {
    return {
      classical: 192,
      quantum: pqcStatus === "hybrid" || pqcStatus === "resistant" ? 3 : undefined,
    };
  }
  if (/^(?:XMSS|LMS|HSS)\b/i.test(publicKeyAlgorithm)) {
    return { classical: 128, quantum: undefined };
  }
  let classical;
  if (publicKeyAlgorithm === "RSA" || publicKeyAlgorithm === "DSA") {
    const step = [[15360, 256], [7680, 192], [3072, 128], [2048, 112], [1024, 80]].find(([min]) => bits >= min);
    classical = step ? step[1] : bits ? 0 : undefined;
  } else if (publicKeyAlgorithm === "Ed448") {
    classical = 224;
  } else if (bits) {
    classical = Math.min(256, Math.floor(bits / 2));
  }
  return { classical, quantum: pqcStatus === "vulnerable" ? 0 : undefined };
}

/**
 * Export a CycloneDX 1.6 Cryptographic Bill of Materials (CBOM) JSON object.
 */
export function buildCycloneDxCbom(assessment) {
  const components = assessment.certs.map((c, idx) => ({
    type: "cryptographic-asset",
    "bom-ref": `boab-cert-${idx + 1}-${c.fingerprintSha256.slice(0, 12)}`,
    name: c.subjectCn,
    description: `X.509 certificate for ${c.subjectCn} issued by ${c.issuerCn}`,
    cryptoProperties: {
      assetType: "certificate",
      certificateProperties: {
        subjectName: c.subject,
        issuerName: c.issuer,
        notValidBefore: c.notBefore,
        notValidAfter: c.notAfter,
        signatureAlgorithmRef: c.signatureAlgorithm,
        certificateFormat: "X.509",
      },
      algorithmProperties: {
        primitive: "signature",
        parameterSetIdentifier: c.keyLabel,
        // Both are omitted from the JSON when they are not known.
        classicalSecurityLevel: securityLevels(c).classical,
        nistQuantumSecurityLevel: securityLevels(c).quantum,
      },
    },
    properties: [
      { name: "boab:pqc_status", value: c.pqcStatus },
      { name: "boab:latice_tier", value: String(c.scores.triageTier) },
      { name: "boab:latice_priority", value: String(c.scores.priority) },
      { name: "boab:sha256", value: c.fingerprintSha256 },
      { name: "boab:sans", value: c.sans.join(", ") },
    ],
  }));

  return {
    bomFormat: "CycloneDX",
    specVersion: "1.6",
    version: 1,
    metadata: {
      timestamp: assessment.generatedAt,
      tools: {
        components: [
          {
            type: "application",
            name: "Boab Web Scanner",
            version: "0.1.0",
            externalReferences: [{ type: "vcs", url: REPO_URL }],
          },
        ],
      },
      component: {
        type: "application",
        name: assessment.subjectTitle,
      },
    },
    components,
  };
}

/**
 * Export an OASIS SARIF 2.1.0 JSON report for CI security dashboards.
 */
export function buildSarifReport(assessment) {
  const ASD_ISM_CRYPTO_URL =
    "https://www.cyber.gov.au/resources-business-and-government/essential-cyber-security/ism/cyber-security-guidelines/guidelines-cryptography";
  const ASD_PLANNING_PQC_URL =
    "https://www.cyber.gov.au/resources-business-and-government/governance-and-user-education/governance/planning-post-quantum-cryptography";
  const NIST_IR_8547_URL = "https://csrc.nist.gov/pubs/ir/8547/ipd";
  const ASD_VENDOR_URL =
    "https://www.cyber.gov.au/publication/post-quantum-questions-to-ask-your-vendors";
  const nowMs = Date.now();

  const rules = [
    {
      id: "BOAB-PQC-001",
      name: "ClassicallyBrokenCryptography",
      shortDescription: { text: "Classically broken or prohibited cryptographic primitive" },
      helpUri: ASD_ISM_CRYPTO_URL,
      defaultConfiguration: { level: "error" },
      properties: { "security-severity": "9.0", tags: ["security", "cryptography", "pqc", "asd-ism", "ISM-0471", "NIST-SP-800-131A"] },
    },
    {
      id: "BOAB-PQC-002",
      name: "ExpiredOrPost2030Certificate",
      shortDescription: { text: "Expired or post-2030 quantum-vulnerable certificate" },
      helpUri: ASD_PLANNING_PQC_URL,
      defaultConfiguration: { level: "error" },
      properties: { "security-severity": "8.0", tags: ["security", "cryptography", "pqc", "certificates", "asd-ism", "ISM-1917", "ISM-1991"] },
    },
    {
      id: "BOAB-PQC-003",
      name: "HighPriorityQuantumVulnerableAsset",
      shortDescription: { text: "High-priority quantum-vulnerable certificate (Tier 1 or 2)" },
      helpUri: NIST_IR_8547_URL,
      defaultConfiguration: { level: "error" },
      properties: { "security-severity": "7.5", tags: ["security", "cryptography", "pqc", "asd-ism", "ISM-1917", "ISM-1991", "ISM-1995", "nist-ir-8547"] },
    },
    {
      id: "BOAB-PQC-004",
      name: "QuantumVulnerableAsset",
      shortDescription: { text: "Quantum-vulnerable certificate requiring migration by 2030" },
      helpUri: NIST_IR_8547_URL,
      defaultConfiguration: { level: "warning" },
      properties: { "security-severity": "5.0", tags: ["security", "cryptography", "pqc", "asd-ism", "ISM-0471", "ISM-1917", "nist-ir-8547"] },
    },
    {
      id: "BOAB-PQC-005",
      name: "TransitionalOrUnclassifiedCryptoAsset",
      shortDescription: { text: "Transitional PQ/T hybrid or unclassified certificate" },
      helpUri: ASD_VENDOR_URL,
      defaultConfiguration: { level: "note" },
      properties: { "security-severity": "3.0", tags: ["security", "cryptography", "pqc", "asd-ism", "ISM-1917", "ISM-1990"] },
    },
  ];

  const results = [];
  for (const c of assessment.certs || []) {
    const algoVuln = c.scores?.algoVuln ?? 0;
    const tier = c.scores?.triageTier ?? 4;
    const priority = c.scores?.priority ?? 0;
    const broken = algoVuln >= 10;
    if (!broken && (c.pqcStatus === "resistant" || c.pqcStatus === "symmetric_ok")) {
      continue;
    }

    const notAfterMs = c.notAfter ? Date.parse(c.notAfter) : NaN;
    const certDeadline =
      !Number.isNaN(notAfterMs) &&
      (notAfterMs < nowMs || isValidPast2030(c));

    let ruleId = "BOAB-PQC-005";
    let level = "note";
    if (broken) {
      ruleId = "BOAB-PQC-001";
      level = "error";
    } else if (certDeadline) {
      ruleId = "BOAB-PQC-002";
      level = "error";
    } else if (c.pqcStatus === "vulnerable" && tier <= 2) {
      ruleId = "BOAB-PQC-003";
      level = "error";
    } else if (c.pqcStatus === "vulnerable") {
      ruleId = "BOAB-PQC-004";
      level = "warning";
    }

    const safeSubject = encodeURIComponent(String(c.subjectCn || "certificate").replace(/[\\/:]/g, "_"));
    results.push({
      ruleId,
      level,
      message: {
        text: `${c.subjectCn} (${c.keyLabel || c.publicKeyAlgorithm}, ${c.pqcStatus}, Tier ${tier}, score ${Number(priority).toFixed(1)}): ${c.scores?.recommendedAction || "Plan PQC migration"}`,
      },
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri: `certificates/${safeSubject}` },
          },
        },
      ],
      partialFingerprints: {
        "boab/certSha256/v1": c.fingerprintSha256 || "",
      },
      properties: {
        subjectCn: c.subjectCn,
        issuerCn: c.issuerCn,
        keyLabel: c.keyLabel,
        pqcStatus: c.pqcStatus,
        triageTier: tier,
        priority,
      },
    });
  }

  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "Boab Web Scanner",
            version: "0.1.0",
            informationUri: REPO_URL,
            rules,
          },
        },
        results,
      },
    ],
  };
}

/**
 * RFC 4180 CSV cell with spreadsheet formula-injection neutralisation.
 */
export function csvCell(raw) {
  let value = String(raw ?? "");
  if (value.length > 0 && "=+-@\t\r".includes(value[0])) {
    value = "'" + value;
  }
  if (/[,"\n\r]/.test(value)) {
    return `"${value.replace(/"/g, '""')}"`;
  }
  return value;
}

/**
 * Applicable verified ASD ISM cryptography controls for a discovered X.509 certificate.
 */
export function ismControlsForCert(cert) {
  const controls = ["ISM-0471", "ISM-1917"];
  if (cert.pqcStatus === "vulnerable" || cert.pqcStatus === "unknown" || cert.pqcStatus === "hybrid") {
    controls.push("ISM-1991");
  }
  if (cert.pqcStatus === "resistant") {
    controls.push("ISM-1990", "ISM-1991");
  }
  return controls;
}

/**
 * Build a formula-safe RFC 4180 CSV inventory of discovered X.509 certificates.
 */
export function buildCsvInventory(assessment) {
  const header =
    "subject_cn,sans,issuer_cn,public_key,key_bits,signature_algorithm,not_before,not_after,expired,valid_past_2030,pqc_status,triage_tier,priority,ism_controls,fingerprint_sha256";
  const lines = [header];
  for (const c of assessment.certs || []) {
    const fields = [
      csvCell(c.subjectCn || ""),
      csvCell((c.sans || []).join("; ")),
      csvCell(c.issuerCn || ""),
      csvCell(c.keyLabel || c.publicKeyAlgorithm || ""),
      c.publicKeyBits != null ? String(c.publicKeyBits) : "",
      csvCell(c.signatureAlgorithm || ""),
      c.notBefore || "",
      c.notAfter || "",
      c.expired ? "true" : "false",
      isValidPast2030(c) ? "true" : "false",
      c.pqcStatus || "unknown",
      String(c.scores?.triageTier ?? 4),
      Number(c.scores?.priority ?? 0).toFixed(1),
      csvCell(ismControlsForCert(c).join("; ")),
      c.fingerprintSha256 || "",
    ];
    lines.push(fields.join(","));
  }
  return lines.join("\n") + "\n";
}

/**
 * Generate ready-to-run Boab CLI commands for live TLS verification of discovered hosts.
 */
export function buildCliCommands(assessment) {
  // Names come from certificates, which anyone can issue for their own domain.
  // Only plain hostnames and IP addresses may reach a command the user pastes.
  const liveHosts = assessment.hosts
    .filter((h) => !h.dns || h.dns.resolves)
    .map((h) => h.host)
    .filter((h) => /^[a-z0-9_]([a-z0-9._-]*[a-z0-9])?$/i.test(h))
    .slice(0, 30);

  if (liveHosts.length === 0) {
    return "# No live public hostnames found to scan with boab scan tls.";
  }

  const slug = (assessment.domain || "scan").replace(/[^a-z0-9.-]/gi, "-");
  const targets = liveHosts.map((h) => `${h}:443`).join(" \\\n  ");
  const title = `'${String(assessment.subjectTitle).replace(/[\x00-\x1f\x7f]/g, " ").replace(/'/g, "'\\''")}'`;

  return `# 1. Run live TLS handshakes in a separate workspace (respects 1 req/sec rate limit)
mkdir -p ./boab-${slug}
boab --workspace ./boab-${slug} init
boab --workspace ./boab-${slug} scan tls \\
  ${targets}

# 2. Check posture against ASD ISM guidance and export A4 PDF + SARIF 2.1.0
boab --workspace ./boab-${slug} check --guidance asd-pqc
boab --workspace ./boab-${slug} report --format pdf --theme kimberley --title ${title} -o ${slug}-pqc-readiness.pdf
boab --workspace ./boab-${slug} report --format sarif -o ${slug}.sarif.json

# 3. Verify PQ hybrid key exchange (X25519MLKEM768) with OpenSSL 3.5+
openssl s_client -connect ${liveHosts[0]}:443 -servername ${liveHosts[0]} -groups X25519MLKEM768 </dev/null 2>/dev/null | grep -E "Protocol|Cipher|Peer temp key"`;
}
