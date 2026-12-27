// Main browser controller for Boab Web Scanner.

import { parsePemCertificates, parseX509Der, stripPrivateKeys } from "./x509.js";
import {
  normaliseDomain,
  fetchCertSpotter,
  parseCrtShJson,
  assessDomainDns,
  resolveSubdomains,
  buildAssessment,
} from "./discovery.js";
import {
  esc,
  groupNum,
  plural,
  shortDate,
  renderReportHtml,
  buildCycloneDxCbom,
  buildSarifReport,
  buildCsvInventory,
  ismControlsForCert,
  buildCliCommands,
} from "./report.js";

const state = {
  mode: "domain",
  theme: "kimberley",
  assessment: null,
  inventoryView: "hosts",
  logoDataUri: null,
};

// Elements
const themeSelect = document.getElementById("themeSelect");
const tabs = document.querySelectorAll(".tab[data-mode]");
const panes = document.querySelectorAll(".mode-pane");

const domainForm = document.getElementById("domainForm");
const domainInput = document.getElementById("domainInput");
const optCheckDns = document.getElementById("optCheckDns");
const optIncludeExpired = document.getElementById("optIncludeExpired");
const optMaxHosts = document.getElementById("optMaxHosts");
const jumpToCrtshBtn = document.getElementById("jumpToCrtshBtn");

const crtshForm = document.getElementById("crtshForm");
const crtshDomainInput = document.getElementById("crtshDomainInput");
const crtshCurlPreview = document.getElementById("crtshCurlPreview");
const copyCrtshCmdBtn = document.getElementById("copyCrtshCmdBtn");
const crtshDropzone = document.getElementById("crtshDropzone");
const crtshFileInput = document.getElementById("crtshFileInput");
const browseCrtshBtn = document.getElementById("browseCrtshBtn");
const crtshTextarea = document.getElementById("crtshTextarea");
const optCrtshAlsoCertspotter = document.getElementById("optCrtshAlsoCertspotter");
const optCrtshAlsoDns = document.getElementById("optCrtshAlsoDns");
const optCrtshExpired = document.getElementById("optCrtshExpired");

const pemForm = document.getElementById("pemForm");
const pemTitleInput = document.getElementById("pemTitleInput");
const pemDropzone = document.getElementById("pemDropzone");
const pemFileInput = document.getElementById("pemFileInput");
const browsePemBtn = document.getElementById("browsePemBtn");
const pemTextarea = document.getElementById("pemTextarea");

const ctxClassification = document.getElementById("ctxClassification");
const ctxCriticality = document.getElementById("ctxCriticality");
const ctxRetention = document.getElementById("ctxRetention");
const ctxMigDiff = document.getElementById("ctxMigDiff");
const optCertspotterToken = document.getElementById("optCertspotterToken");

const progressArea = document.getElementById("progressArea");
const progressFill = document.getElementById("progressFill");
const progressText = document.getElementById("progressText");
const alertArea = document.getElementById("alertArea");

const resultsRoot = document.getElementById("resultsRoot");
const resTitle = document.getElementById("resTitle");
const resMeta = document.getElementById("resMeta");
const warningsBanner = document.getElementById("warningsBanner");
const postureHero = document.getElementById("postureHero");
const kpiStrip = document.getElementById("kpiStrip");
const dnsCard = document.getElementById("dnsCard");
const statusStack = document.getElementById("statusStack");
const statusLegend = document.getElementById("statusLegend");
const tierBars = document.getElementById("tierBars");

const subtabHosts = document.getElementById("subtabHosts");
const subtabCerts = document.getElementById("subtabCerts");
const inventorySearch = document.getElementById("inventorySearch");
const inventoryFilter = document.getElementById("inventoryFilter");
const inventoryThead = document.getElementById("inventoryThead");
const inventoryTbody = document.getElementById("inventoryTbody");
const inventoryEmpty = document.getElementById("inventoryEmpty");
const cliCommandsPre = document.getElementById("cliCommandsPre");

const btnPrintPdf = document.getElementById("btnPrintPdf");
const btnPreviewReport = document.getElementById("btnPreviewReport");
const btnDownloadHtml = document.getElementById("btnDownloadHtml");
const btnDownloadCbom = document.getElementById("btnDownloadCbom");
const btnDownloadSarif = document.getElementById("btnDownloadSarif");
const btnDownloadCsv = document.getElementById("btnDownloadCsv");
const btnCopyCli = document.getElementById("btnCopyCli");

const certModal = document.getElementById("certModal");
const modalTitle = document.getElementById("modalTitle");
const modalBody = document.getElementById("modalBody");
const modalCloseBtn = document.getElementById("modalCloseBtn");

const CT_TRUNCATED_WARNING =
  "CertSpotter returned more certificates than Boab fetched, so newer certificates may be missing. Add an API token in Advanced Options or import crt.sh JSON for full coverage.";

// Pending dropped binary DER files for PEM/DER mode
let droppedDerFiles = [];
const pemDropzoneHint = pemDropzone.querySelector("p").innerHTML;

// Inspected files must not be added to the next, unrelated assessment.
function clearDerQueue() {
  droppedDerFiles = [];
  pemDropzone.querySelector("p").innerHTML = pemDropzoneHint;
}

function getContext() {
  const critVal = ctxCriticality.value;
  return {
    classification: ctxClassification.value,
    criticality: critVal,
    isSoci: critVal === "mission_critical",
    retentionYears: Number(ctxRetention.value),
    migrationDifficulty: ctxMigDiff.value,
  };
}

function setMode(mode) {
  state.mode = mode;
  tabs.forEach((btn) => {
    const active = btn.dataset.mode === mode;
    btn.classList.toggle("active", active);
    btn.setAttribute("aria-selected", String(active));
  });
  panes.forEach((pane) => {
    const active = pane.dataset.pane === mode;
    pane.hidden = !active;
    pane.classList.toggle("active", active);
  });
  hideAlert();
}

function showProgress(pct, text) {
  progressArea.hidden = false;
  progressFill.style.width = `${Math.max(4, Math.min(100, pct))}%`;
  progressText.textContent = text;
}

function hideProgress() {
  progressArea.hidden = true;
}

function showAlert(message) {
  alertArea.hidden = false;
  alertArea.textContent = message;
}

function hideAlert() {
  alertArea.hidden = true;
  alertArea.textContent = "";
}

function updateCrtshCurlPreview() {
  const raw = (crtshDomainInput.value || domainInput.value || "example.gov.au").trim();
  const safe = raw.replace(/[^a-zA-Z0-9.-]/g, "") || "example.gov.au";
  const exp = optCrtshExpired.checked ? "" : "&exclude=expired";
  crtshCurlPreview.textContent = `curl -fsSL "https://crt.sh/?q=%25.${safe}&output=json${exp}" -o crtsh.json`;
}

async function loadLogoDataUri() {
  if (state.logoDataUri) return state.logoDataUri;
  try {
    const resp = await fetch("assets/boab-logo-banner.png");
    if (!resp.ok) return "";
    const blob = await resp.blob();
    const uri = await new Promise((resolve, reject) => {
      const reader = new FileReader();
      reader.onload = () => resolve(String(reader.result || ""));
      reader.onerror = () => reject(new Error("logo read failed"));
      reader.readAsDataURL(blob);
    });
    state.logoDataUri = uri;
    return uri;
  } catch {
    return "";
  }
}

function setBusy(busy) {
  document.getElementById("runDomainBtn").disabled = busy;
  document.getElementById("runCrtshBtn").disabled = busy;
  document.getElementById("runPemBtn").disabled = busy;
}

// ---------------------------------------------------------------------------
// Mode 1: Domain Scan (CertSpotter CT + DoH)
// ---------------------------------------------------------------------------
async function handleDomainScan(e) {
  e.preventDefault();
  hideAlert();

  let domain;
  try {
    domain = normaliseDomain(domainInput.value);
  } catch (err) {
    showAlert(err.message);
    return;
  }

  setBusy(true);
  const warnings = [];
  const sourcesUsed = [];

  try {
    showProgress(15, `Querying CertSpotter Certificate Transparency logs for ${domain}…`);
    const ctRes = await fetchCertSpotter(domain, {
      apiToken: optCertspotterToken.value,
      includeExpired: optIncludeExpired.checked,
      onStatus: (msg) => showProgress(25, msg),
    });
    sourcesUsed.push("CertSpotter CT");
    if (ctRes.parseErrors.length > 0) {
      warnings.push(`${ctRes.parseErrors.length} CT certificate(s) could not be parsed.`);
    }

    if (ctRes.truncated) warnings.push(CT_TRUNCATED_WARNING);

    let dnsApex = null;
    let dnsHosts = null;

    if (optCheckDns.checked) {
      showProgress(50, `Checking public DNSSEC, CAA, MX, and DMARC records for ${domain}…`);
      dnsApex = await assessDomainDns(domain);
      sourcesUsed.push("DNS-over-HTTPS");

      // Collect discovered hostnames to resolve
      const hostSet = new Set([domain]);
      for (const cert of ctRes.certs) {
        for (const san of cert.sans) {
          const clean = san.replace(/^\*\./, "").toLowerCase();
          if (clean === domain || clean.endsWith(`.${domain}`)) {
            hostSet.add(clean);
          }
        }
      }

      const maxHosts = Number(optMaxHosts.value) || 40;
      const list = Array.from(hostSet).sort();
      showProgress(60, `Resolving ${Math.min(list.length, maxHosts)} discovered hostnames via DoH…`);
      dnsHosts = await resolveSubdomains(list, {
        maxHosts,
        onProgress: (done, total, host) => {
          const pct = 60 + Math.round((done / Math.max(1, total)) * 35);
          showProgress(pct, `Resolving public DNS (${done}/${total}): ${host}`);
        },
      });
      if (dnsHosts.truncated) {
        warnings.push(
          `Resolved the first ${dnsHosts.checkedCount} of ${dnsHosts.totalUnique} CT hostnames to stay polite to public DoH resolvers. Increase "Max subdomains to resolve" if needed.`
        );
      }
    }

    showProgress(98, "Scoring certificates against ASD LATICE rubric…");
    state.assessment = buildAssessment({
      subjectTitle: domain,
      domain,
      mode: "domain",
      certs: ctRes.certs,
      dnsApex,
      dnsHosts,
      context: getContext(),
      sourcesUsed,
      warnings,
    });
    state.inventoryView = "hosts";
    renderResults();
  } catch (err) {
    showAlert(err.message || "Scan failed.");
  } finally {
    hideProgress();
    setBusy(false);
  }
}

// ---------------------------------------------------------------------------
// Mode 2: crt.sh JSON Import
// ---------------------------------------------------------------------------
async function handleCrtshScan(e) {
  e.preventDefault();
  hideAlert();

  const rawJson = crtshTextarea.value.trim();
  if (!rawJson) {
    showAlert("Paste a crt.sh JSON array or drop a crtsh.json file first.");
    return;
  }

  let domain = null;
  if (crtshDomainInput.value.trim()) {
    try {
      domain = normaliseDomain(crtshDomainInput.value);
    } catch (err) {
      showAlert(err.message);
      return;
    }
  }

  setBusy(true);
  const warnings = [];
  const sourcesUsed = ["crt.sh JSON"];

  try {
    showProgress(20, "Parsing crt.sh JSON export…");
    const crtEntries = parseCrtShJson(rawJson, domain, {
      includeExpired: optCrtshExpired.checked,
    });

    if (crtEntries.length === 0) {
      throw new Error(
        "No matching certificates found in the crt.sh JSON (check the domain filter or enable 'Include expired')."
      );
    }

    // Infer domain from first entry if user didn't enter one
    if (!domain && crtEntries[0]?.subjectCn) {
      const candidate = crtEntries[0].subjectCn.replace(/^\*\./, "");
      if (candidate.includes(".")) {
        domain = candidate;
      }
    }

    let mergedCerts = [...crtEntries];

    if (domain && optCrtshAlsoCertspotter.checked) {
      try {
        showProgress(40, `Enriching with CertSpotter X.509 certificates for ${domain}…`);
        const cs = await fetchCertSpotter(domain, {
          apiToken: optCertspotterToken.value,
          includeExpired: optCrtshExpired.checked,
        });
        sourcesUsed.push("CertSpotter CT");
        if (cs.truncated) warnings.push(CT_TRUNCATED_WARNING);
        // Prefer full DER-parsed CertSpotter certs; keep crt.sh entries whose SANs aren't already covered
        const coveredNames = new Set();
        for (const c of cs.certs) {
          for (const n of c.sans) coveredNames.add(n.toLowerCase());
        }
        const extraCrt = crtEntries.filter(
          (entry) => !entry.sans.every((n) => coveredNames.has(n.toLowerCase()))
        );
        mergedCerts = [...cs.certs, ...extraCrt];
      } catch (err) {
        warnings.push(`CertSpotter enrichment skipped: ${err.message}`);
      }
    }

    let dnsApex = null;
    let dnsHosts = null;
    if (domain && optCrtshAlsoDns.checked) {
      showProgress(60, `Checking public DNSSEC, CAA, MX, and DMARC for ${domain}…`);
      dnsApex = await assessDomainDns(domain);
      sourcesUsed.push("DNS-over-HTTPS");

      const hostSet = new Set([domain]);
      for (const cert of mergedCerts) {
        for (const san of cert.sans) {
          const clean = san.replace(/^\*\./, "").toLowerCase();
          if (clean === domain || clean.endsWith(`.${domain}`)) {
            hostSet.add(clean);
          }
        }
      }
      const maxHosts = Number(optMaxHosts.value) || 40;
      const list = Array.from(hostSet).sort();
      dnsHosts = await resolveSubdomains(list, {
        maxHosts,
        onProgress: (done, total, host) => {
          const pct = 65 + Math.round((done / Math.max(1, total)) * 30);
          showProgress(pct, `Resolving public DNS (${done}/${total}): ${host}`);
        },
      });
    }

    if (mergedCerts.some((c) => c.metadataOnly)) {
      warnings.push(
        "Note: crt.sh JSON exports omit raw DER certificate bytes, so key sizes for crt.sh-only rows show as Unknown unless matched by CertSpotter or PEM upload."
      );
    }

    state.assessment = buildAssessment({
      subjectTitle: domain || "crt.sh Import",
      domain,
      mode: "crtsh",
      certs: mergedCerts,
      dnsApex,
      dnsHosts,
      context: getContext(),
      sourcesUsed,
      warnings,
    });
    state.inventoryView = "hosts";
    renderResults();
  } catch (err) {
    showAlert(err.message || "Failed to parse crt.sh JSON.");
  } finally {
    hideProgress();
    setBusy(false);
  }
}

// ---------------------------------------------------------------------------
// Mode 3: Offline PEM / DER Inspection
// ---------------------------------------------------------------------------
async function handlePemScan(e) {
  e.preventDefault();
  hideAlert();

  const pemText = pemTextarea.value.trim();
  if (!pemText && droppedDerFiles.length === 0) {
    showAlert("Paste at least one PEM certificate block or drop .pem/.crt/.der files.");
    return;
  }

  // Do not leave key material on the page either.
  pemTextarea.value = stripPrivateKeys(pemText);

  setBusy(true);
  const warnings = [];
  const certs = [];
  const seenFp = new Set();

  try {
    showProgress(30, "Parsing X.509 certificates offline in browser…");

    if (pemText) {
      const parsed = await parsePemCertificates(pemText, "pasted-pem");
      if (parsed.privateKeyDetected) {
        warnings.push(
          "Private key block detected in pasted input; Boab stripped it immediately and never parsed or retained private key material."
        );
      }
      for (const err of parsed.errors) warnings.push(err);
      for (const c of parsed.certs) {
        if (!seenFp.has(c.fingerprintSha256)) {
          seenFp.add(c.fingerprintSha256);
          certs.push(c);
        }
      }
    }

    for (const file of droppedDerFiles) {
      try {
        const c = await parseX509Der(file.bytes, file.name);
        if (!seenFp.has(c.fingerprintSha256)) {
          seenFp.add(c.fingerprintSha256);
          certs.push(c);
        }
      } catch (err) {
        warnings.push(`${file.name}: ${err.message}`);
      }
    }

    if (certs.length === 0) {
      throw new Error(
        "No valid X.509 certificates were found. Ensure PEM blocks include -----BEGIN CERTIFICATE----- headers."
      );
    }

    const title =
      pemTitleInput.value.trim() ||
      (certs.length === 1 ? certs[0].subjectCn : "Offline X.509 Certificate Audit");

    state.assessment = buildAssessment({
      subjectTitle: title,
      domain: null,
      mode: "pem",
      certs,
      dnsApex: null,
      dnsHosts: null,
      context: getContext(),
      sourcesUsed: ["Offline X.509 PEM/DER"],
      warnings,
    });
    state.inventoryView = "certs";
    renderResults();
    clearDerQueue();
  } catch (err) {
    showAlert(err.message || "Certificate parsing failed.");
  } finally {
    hideProgress();
    setBusy(false);
  }
}

// ---------------------------------------------------------------------------
// Dashboard Rendering
// ---------------------------------------------------------------------------
function badgeHtml(cls, text) {
  return `<span class="badge ${cls}"><span class="pip"></span>${esc(text)}</span>`;
}

function statusBadgeHtml(status) {
  switch (status) {
    case "vulnerable":
      return badgeHtml("b-vulnerable", "Vulnerable");
    case "hybrid":
      return badgeHtml("b-hybrid", "Hybrid PQ/T");
    case "resistant":
      return badgeHtml("b-resistant", "Resistant");
    case "symmetric_ok":
      return badgeHtml("b-symmetric", "Symmetric OK");
    default:
      return badgeHtml("b-unknown", "Unknown");
  }
}

function tierBadgeHtml(tier) {
  switch (tier) {
    case 1:
      return badgeHtml("b-t1", "Tier 1");
    case 2:
      return badgeHtml("b-t2", "Tier 2");
    case 3:
      return badgeHtml("b-t3", "Tier 3");
    default:
      return badgeHtml("b-t4", "Tier 4");
  }
}

function renderResults() {
  const a = state.assessment;
  if (!a) return;

  resultsRoot.hidden = false;
  const { summary, dnsApex, domain } = a;
  const t1 = summary.tierCounts[0];
  const t2 = summary.tierCounts[1];

  resTitle.textContent = `${a.subjectTitle} - PQC Readiness`;
  resMeta.textContent = `Sources: ${a.sourcesUsed.join(" · ")} · ${plural(summary.totalCerts, "certificate", "certificates")}${domain ? ` · ${plural(summary.totalHosts, "hostname", "hostnames")}` : ""}`;

  // Warnings
  if (a.warnings.length > 0) {
    warningsBanner.hidden = false;
    warningsBanner.innerHTML = a.warnings.map((w) => `<div>&bull; ${esc(w)}</div>`).join("");
  } else {
    warningsBanner.hidden = true;
  }

  // Hero
  let tone = "tone-good";
  let posture = "Low exposure";
  let headline = "";
  if (summary.totalCerts === 0) {
    tone = "tone-neutral";
    posture = "No active certificates found";
    headline =
      "No unexpired certificates were returned. Try ticking 'Include expired certificates', importing a crt.sh JSON export, or uploading PEM certificates directly.";
  } else if (summary.brokenCount > 0 || t1 > 0) {
    tone = "tone-critical";
    posture = summary.brokenCount > 0 ? "Classically weak & quantum-vulnerable" : "Critical quantum exposure";
    headline = `<strong>${groupNum(summary.exposedCerts)} of ${groupNum(summary.totalCerts)} (${summary.exposedPct.toFixed(1)}%)</strong> observed certificates use quantum-vulnerable or unclassified cryptography.${summary.brokenCount > 0 ? ` <strong>${plural(summary.brokenCount, "certificate uses", "certificates use")} classically broken primitives</strong> requiring immediate replacement.` : ""}`;
  } else if (t2 > 0 || summary.exposedCerts * 2 >= summary.totalCerts) {
    tone = "tone-serious";
    posture = "Classical WebPKI baseline";
    headline = `<strong>${groupNum(summary.exposedCerts)} of ${groupNum(summary.totalCerts)} (${summary.exposedPct.toFixed(1)}%)</strong> observed certificates rely on classical RSA or ECDSA keys pending public CA ML-DSA (FIPS 204) rollout.`;
  } else {
    tone = summary.exposedCerts > 0 ? "tone-warning" : "tone-good";
    posture = summary.exposedCerts > 0 ? "Moderate exposure" : "Post-quantum ready";
    headline = `<strong>${groupNum(summary.exposedCerts)} of ${groupNum(summary.totalCerts)}</strong> certificates require PQC migration planning.`;
  }

  postureHero.className = `posture-hero ${tone}`;
  postureHero.innerHTML = `
    <div>
      <p class="hero-eyebrow">Overall posture &middot; ${esc(a.subjectTitle)}</p>
      <p class="hero-posture-title"><span class="hero-pip"></span>${esc(posture)}</p>
      <p class="hero-headline">${headline}</p>
    </div>
    <div class="hero-stat">
      <span class="hero-big">${summary.exposedPct.toFixed(1)}%</span>
      <span class="hero-cap">of observed certificates are quantum-vulnerable or unclassified</span>
    </div>
  `;

  // KPI strip
  const kpis = [
    domain
      ? {
          label: "Discovered hosts",
          val: groupNum(summary.totalHosts),
          sub: `${groupNum(summary.liveHostCount)} live via public DNS`,
        }
      : {
          label: "Unique CAs",
          val: groupNum(summary.uniqueCaCount),
          sub: summary.earliestActiveExpiry
            ? `next exp ${shortDate(summary.earliestActiveExpiry)}`
            : "observed issuers",
        },
    {
      label: "Certificates",
      val: groupNum(summary.totalCerts),
      sub: summary.expiringSoonCount > 0
        ? `${groupNum(summary.expiringSoonCount)} expiring ≤ 30d`
        : "deduplicated X.509",
    },
    {
      label: "Quantum-vulnerable",
      val: groupNum(summary.exposedCerts),
      sub: `${summary.exposedPct.toFixed(1)}% of inventory`,
    },
    {
      label: "Migrate by 2028",
      val: groupNum(t1 + t2),
      sub: `Tier 1: ${groupNum(t1)} · Tier 2: ${groupNum(t2)}`,
    },
    dnsApex
      ? {
          label: "DNS trust",
          val: dnsApex.dnssecSigned ? "DNSSEC On" : "No DNSSEC",
          sub: `${dnsApex.caaRecords.length} CAA · ${dnsApex.dmarcRecords.length > 0 ? "DMARC set" : "No DMARC"}`,
        }
      : {
          label: "Classically broken",
          val: groupNum(summary.brokenCount),
          sub: "SHA-1 / MD5 / RSA-1024",
        },
  ];
  kpiStrip.innerHTML = kpis
    .map(
      (k) => `<div class="kpi-tile">
      <span class="kpi-label">${esc(k.label)}</span>
      <span class="kpi-val">${esc(k.val)}</span>
      <span class="kpi-sub">${esc(k.sub)}</span>
    </div>`
    )
    .join("");

  // DNS posture card
  if (dnsApex) {
    dnsCard.hidden = false;
    dnsCard.innerHTML = `
      <h2>Public DNS &amp; trust posture (${esc(dnsApex.domain)})</h2>
      <p class="panel-sub">Passive DNS-over-HTTPS checks for DNSSEC, CAA, MX, SPF, and DMARC</p>
      <div class="dns-grid">
        <div class="dns-tile">
          <div class="dl">DNSSEC</div>
          <div class="dv">${dnsApex.dnssecSigned ? "Signed" : "Not signed"}${dnsApex.dnssecValidated ? ' <span class="tag tag-ok">AD</span>' : ""}</div>
          <div class="ds">${dnsApex.dsCount} DS &middot; ${dnsApex.dnskeyCount} DNSKEY</div>
        </div>
        <div class="dns-tile">
          <div class="dl">CAA policy</div>
          <div class="dv">${dnsApex.caaRecords.length > 0 ? `${dnsApex.caaRecords.length} record(s)` : "None published"}</div>
          <div class="ds">${dnsApex.caaRecords.length > 0 ? esc(dnsApex.caaRecords.slice(0, 3).join("; ")) : "Any public CA may issue"}</div>
        </div>
        <div class="dns-tile">
          <div class="dl">Mail (MX)</div>
          <div class="dv">${dnsApex.mxRecords.length > 0 ? `${dnsApex.mxRecords.length} MX` : "None"}</div>
          <div class="ds">${dnsApex.mxRecords.length > 0 ? esc(dnsApex.mxRecords.slice(0, 2).join(", ")) : "No MX records"}</div>
        </div>
        <div class="dns-tile">
          <div class="dl">SPF / DMARC</div>
          <div class="dv">${dnsApex.dmarcRecords.length > 0 ? "DMARC active" : "No DMARC"}</div>
          <div class="ds">${dnsApex.spfRecords.length > 0 ? "SPF set" : "No SPF"}${dnsApex.dmarcRecords[0] ? " · " + esc(dnsApex.dmarcRecords[0].slice(0, 56)) : ""}</div>
        </div>
      </div>
    `;
  } else {
    dnsCard.hidden = true;
  }

  // Charts
  const statusDefs = [
    ["vulnerable", "Vulnerable", "Breakable by a future quantum computer", "s-vulnerable"],
    ["unknown", "Unknown", "Not yet classified or metadata-only", "s-unknown"],
    ["hybrid", "Hybrid PQ/T", "Classical plus post-quantum hybrid", "s-hybrid"],
    ["resistant", "Quantum-resistant", "NIST FIPS 203 / 204 / 205 standard", "s-resistant"],
    ["symmetric_ok", "Symmetric OK", "Strong symmetric cipher or hash", "s-symmetric"],
  ];

  statusStack.innerHTML =
    summary.totalCerts > 0
      ? statusDefs
          .filter(([k]) => (summary.statusCounts[k] || 0) > 0)
          .map(([k, , , cls]) => {
            const pct = ((summary.statusCounts[k] || 0) * 100) / summary.totalCerts;
            return `<span class="seg ${cls}" style="width:${pct.toFixed(2)}%"></span>`;
          })
          .join("")
      : "";

  statusLegend.innerHTML = statusDefs
    .map(([k, lbl, desc, cls]) => {
      const cnt = summary.statusCounts[k] || 0;
      const pct = summary.totalCerts > 0 ? ((cnt * 100) / summary.totalCerts).toFixed(1) : "0.0";
      return `<li>
        <span class="swatch ${cls}"></span>
        <span class="leg-k">${esc(lbl)}</span>
        <span class="leg-v">${groupNum(cnt)} (${pct}%)</span>
        <span class="leg-d">${esc(desc)}</span>
      </li>`;
    })
    .join("");

  const maxTier = Math.max(1, ...summary.tierCounts);
  const tierDefs = [
    ["Tier 1", "Migrate before 2028", "t-1", summary.tierCounts[0]],
    ["Tier 2", "Inside the 2028 window", "t-2", summary.tierCounts[1]],
    ["Tier 3", "Replace 2029–2030", "t-3", summary.tierCounts[2]],
    ["Tier 4", "Monitor", "t-4", summary.tierCounts[3]],
  ];
  tierBars.innerHTML = tierDefs
    .map(([lbl, sub, cls, cnt]) => {
      const pct = ((cnt * 100) / maxTier).toFixed(1);
      return `<li>
        <div class="bar-lbl"><strong>${lbl}</strong><span>${sub}</span></div>
        <span class="track"><span class="fill ${cls}" style="width:${pct}%"></span></span>
        <span class="bar-val">${groupNum(cnt)}</span>
      </li>`;
    })
    .join("");

  // Toggle Hosts vs Certs subtab availability
  subtabHosts.hidden = a.hosts.length === 0;
  if (a.hosts.length === 0) state.inventoryView = "certs";
  updateSubtabButtons();
  renderInventoryTable();

  // CLI Commands
  cliCommandsPre.textContent = buildCliCommands(a);
}

function updateSubtabButtons() {
  subtabHosts.classList.toggle("active", state.inventoryView === "hosts");
  subtabCerts.classList.toggle("active", state.inventoryView === "certs");
}

function renderInventoryTable() {
  const a = state.assessment;
  if (!a) return;

  const q = inventorySearch.value.trim().toLowerCase();
  const filter = inventoryFilter.value;

  if (state.inventoryView === "hosts") {
    inventoryThead.innerHTML = `<tr>
      <th>Hostname</th>
      <th>Public DNS / Edge</th>
      <th>Public Key &amp; Signature</th>
      <th>Issuer CA &amp; Expiry</th>
      <th>PQC Status</th>
      <th>LATICE Tier</th>
    </tr>`;

    const END_OF_2030_MS = Date.UTC(2031, 0, 1);
    const isPast2030Vuln = (cert) => {
      if (!cert || !cert.notAfter) return false;
      const ms = Date.parse(cert.notAfter);
      return !Number.isNaN(ms) && ms >= END_OF_2030_MS && (cert.pqcStatus === "vulnerable" || cert.pqcStatus === "unknown");
    };
    const rows = a.hosts.filter((h) => {
      const c = h.primaryCert;
      if (filter === "live" && !h.dns?.resolves) return false;
      if (filter === "expiring" && (!c || c.expired || c.daysToExpiry === null || c.daysToExpiry > 30)) return false;
      if (filter === "broken" && (!c || !c.classicallyBroken)) return false;
      if (filter === "expired" && (!c || !c.expired)) return false;
      if (filter === "past2030" && !isPast2030Vuln(c)) return false;
      if (q) {
        const hay = `${h.host} ${c?.keyLabel || ""} ${c?.issuerCn || ""} ${h.dns?.cdnEdge || ""}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    inventoryEmpty.hidden = rows.length > 0;
    inventoryTbody.innerHTML = rows
      .map((h) => {
        const c = h.primaryCert;
        const dnsCell = h.dns
          ? h.dns.resolves
            ? `${badgeHtml("b-good", "Live")}<span class="cell-sub">${esc(h.dns.cdnEdge || h.dns.ips.slice(0, 2).join(", "))}</span>`
            : h.dns.nxdomain
              ? badgeHtml("b-neutral", "NXDOMAIN")
              : badgeHtml("b-warning", "No A/AAAA")
          : badgeHtml("b-neutral", "Unchecked");
        const certIdx = c ? a.certs.indexOf(c) : -1;
        return `<tr data-cert-index="${certIdx}">
          <td><span class="host-name">${esc(h.host)}${h.hasWildcardCert ? ' <span class="tag">wildcard</span>' : ""}</span><span class="cell-sub">${plural(h.certCount, "cert", "certs")}</span></td>
          <td>${dnsCell}</td>
          <td>${c ? `<code>${esc(c.keyLabel)}</code><span class="cell-sub">${esc(c.signatureAlgorithm)}</span>` : "-"}</td>
          <td>${c ? `${esc(c.issuerCn)}<span class="cell-sub">${shortDate(c.notAfter)}${c.expired ? ' <span class="tag tag-broken">Expired</span>' : ""}</span>` : "-"}</td>
          <td>${c ? statusBadgeHtml(c.pqcStatus) : "-"}</td>
          <td>${c ? `${tierBadgeHtml(c.scores.triageTier)}<span class="cell-sub">Score ${c.scores.priority.toFixed(1)}</span>` : "-"}</td>
        </tr>`;
      })
      .join("");
  } else {
    inventoryThead.innerHTML = `<tr>
      <th>Subject / SANs</th>
      <th>Public Key &amp; Signature</th>
      <th>Issuer CA</th>
      <th>Expires</th>
      <th>PQC Status</th>
      <th>LATICE Tier</th>
    </tr>`;

    const END_OF_2030_MS = Date.UTC(2031, 0, 1);
    const rows = a.certs
      .map((c, idx) => ({ c, idx }))
      .filter(({ c }) => {
        if (filter === "expiring" && (c.expired || c.daysToExpiry === null || c.daysToExpiry > 30)) return false;
        if (filter === "broken" && !c.classicallyBroken) return false;
        if (filter === "expired" && !c.expired) return false;
        if (filter === "past2030") {
          const ms = c.notAfter ? Date.parse(c.notAfter) : NaN;
          if (Number.isNaN(ms) || ms < END_OF_2030_MS || (c.pqcStatus !== "vulnerable" && c.pqcStatus !== "unknown")) {
            return false;
          }
        }
        if (q) {
          const hay = `${c.subjectCn} ${c.sans.join(" ")} ${c.keyLabel} ${c.issuerCn} ${c.signatureAlgorithm}`.toLowerCase();
          if (!hay.includes(q)) return false;
        }
        return true;
      });

    inventoryEmpty.hidden = rows.length > 0;
    inventoryTbody.innerHTML = rows
      .map(({ c, idx }) => {
        const flags = [];
        if (c.classicallyBroken) flags.push('<span class="tag tag-broken">BROKEN</span>');
        if (c.revoked) flags.push('<span class="tag tag-broken">REVOKED</span>');
        if (c.expired) flags.push('<span class="tag tag-warn">EXPIRED</span>');
        const sanSub =
          c.sans.length > 3
            ? `${c.sans.slice(0, 3).join(", ")} (+${c.sans.length - 3} more)`
            : c.sans.join(", ");
        return `<tr data-cert-index="${idx}">
          <td><span class="host-name">${esc(c.subjectCn)} ${flags.join(" ")}</span><span class="cell-sub">${esc(sanSub)}</span></td>
          <td><code>${esc(c.keyLabel)}</code><span class="cell-sub">${esc(c.signatureAlgorithm)}</span></td>
          <td>${esc(c.issuerCn)}<span class="cell-sub">${esc(c.ctSource || c.source)}</span></td>
          <td>${shortDate(c.notAfter)}<span class="cell-sub">${c.daysToExpiry !== null ? (c.daysToExpiry < 0 ? `${Math.abs(c.daysToExpiry)}d ago` : `${c.daysToExpiry}d left`) : ""}</span></td>
          <td>${statusBadgeHtml(c.pqcStatus)}</td>
          <td>${tierBadgeHtml(c.scores.triageTier)}<span class="cell-sub">Score ${c.scores.priority.toFixed(1)}</span></td>
        </tr>`;
      })
      .join("");
  }
}

function openCertModal(cert) {
  if (!cert) return;
  modalTitle.textContent = cert.subjectCn || "Certificate Details";
  const s = cert.scores;
  modalBody.innerHTML = `
    <dl class="detail-dl">
      <dt>Subject</dt><dd><code>${esc(cert.subject)}</code></dd>
      <dt>Issuer</dt><dd><code>${esc(cert.issuer)}</code></dd>
      <dt>Public key</dt><dd><code>${esc(cert.keyLabel)}</code> ${cert.publicKeyBits ? `(${cert.publicKeyBits} bits)` : ""}</dd>
      <dt>Signature algorithm</dt><dd><code>${esc(cert.signatureAlgorithm)}</code></dd>
      <dt>Validity</dt><dd>${shortDate(cert.notBefore)} &rarr; ${shortDate(cert.notAfter)} ${cert.expired ? '<span class="tag tag-broken">EXPIRED</span>' : cert.daysToExpiry !== null ? `(${cert.daysToExpiry} days remaining)` : ""}</dd>
      <dt>SHA-256 fingerprint</dt><dd><code>${esc(cert.fingerprintSha256)}</code></dd>
      <dt>Serial (hex)</dt><dd><code>${esc(cert.serialHex || "-")}</code></dd>
      <dt>PQC status</dt><dd>${statusBadgeHtml(cert.pqcStatus)} ${tierBadgeHtml(s.triageTier)}</dd>
      <dt>LATICE score</dt><dd><strong>${s.priority.toFixed(1)} / 10</strong> (Algo ${s.algorithmVulnerability} · HNDL ${s.harvestNowDecryptLater} · Data ${s.dataSensitivity} · Crit ${s.systemCriticality} · Mig ${s.migrationDifficulty})</dd>
      <dt>ASD ISM controls</dt><dd>${ismControlsForCert(cert).map((id) => `<code>${esc(id)}</code>`).join(" ")}</dd>
      <dt>Recommended action</dt><dd>${esc(cert.recommendedAction)}</dd>
      <dt>SANs (${cert.sans.length})</dt>
      <dd><div class="san-pills">${cert.sans.map((n) => `<span class="san-pill">${esc(n)}</span>`).join("") || "-"}</div></dd>
    </dl>
  `;
  certModal.showModal();
}

// ---------------------------------------------------------------------------
// Export Handlers (Branded A4 PDF, Preview, HTML Download, CBOM 1.6)
// ---------------------------------------------------------------------------
async function generateCurrentReportHtml() {
  const logoDataUri = await loadLogoDataUri();
  return renderReportHtml(state.assessment, {
    theme: state.theme,
    logoDataUri,
  });
}

async function handlePrintPdf() {
  if (!state.assessment) return;
  const html = await generateCurrentReportHtml();
  const iframe = document.createElement("iframe");
  iframe.style.position = "fixed";
  iframe.style.right = "0";
  iframe.style.bottom = "0";
  iframe.style.width = "0";
  iframe.style.height = "0";
  iframe.style.border = "0";
  document.body.appendChild(iframe);

  const doc = iframe.contentWindow.document;
  doc.open();
  doc.write(html);
  doc.close();

  // Wait briefly for the embedded data-URI logo to decode before invoking print
  const triggerPrint = () => {
    try {
      iframe.contentWindow.focus();
      iframe.contentWindow.print();
    } finally {
      setTimeout(() => iframe.remove(), 2000);
    }
  };
  setTimeout(triggerPrint, 250);
}

async function handlePreviewReport() {
  if (!state.assessment) return;
  const html = await generateCurrentReportHtml();
  const blob = new Blob([html], { type: "text/html;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  window.open(url, "_blank", "noopener");
  setTimeout(() => URL.revokeObjectURL(url), 60_000);
}

function downloadBlob(blob, filename) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 10_000);
}

function fileSlug() {
  return (state.assessment?.subjectTitle || "boab-report")
    .toLowerCase()
    .replace(/[^a-z0-9.-]+/g, "-")
    .replace(/^-|-$/g, "");
}

async function handleDownloadHtml() {
  if (!state.assessment) return;
  const html = await generateCurrentReportHtml();
  downloadBlob(new Blob([html], { type: "text/html;charset=utf-8" }), `${fileSlug()}-pqc-readiness.html`);
}

function handleDownloadCbom() {
  if (!state.assessment) return;
  const cbom = buildCycloneDxCbom(state.assessment);
  downloadBlob(
    new Blob([JSON.stringify(cbom, null, 2)], { type: "application/vnd.cyclonedx+json;charset=utf-8" }),
    `${fileSlug()}-cbom-1.6.cdx.json`
  );
}

function handleDownloadSarif() {
  if (!state.assessment) return;
  const sarif = buildSarifReport(state.assessment);
  downloadBlob(
    new Blob([JSON.stringify(sarif, null, 2)], { type: "application/sarif+json;charset=utf-8" }),
    `${fileSlug()}.sarif.json`
  );
}

function handleDownloadCsv() {
  if (!state.assessment) return;
  const csv = buildCsvInventory(state.assessment);
  downloadBlob(
    new Blob([csv], { type: "text/csv;charset=utf-8" }),
    `${fileSlug()}-certificates.csv`
  );
}

// ---------------------------------------------------------------------------
// File Drop & Event Wiring
// ---------------------------------------------------------------------------
function wireDropzone(zone, input, onFiles) {
  zone.addEventListener("dragover", (e) => {
    e.preventDefault();
    zone.classList.add("dragover");
  });
  zone.addEventListener("dragleave", () => zone.classList.remove("dragover"));
  zone.addEventListener("drop", (e) => {
    e.preventDefault();
    zone.classList.remove("dragover");
    if (e.dataTransfer?.files?.length) {
      onFiles(e.dataTransfer.files);
    }
  });
  input.addEventListener("change", () => {
    if (input.files?.length) {
      onFiles(input.files);
      input.value = "";
    }
  });
}

async function handlePemFiles(fileList) {
  const pemChunks = [];
  for (const file of Array.from(fileList)) {
    const buf = await file.arrayBuffer();
    const bytes = new Uint8Array(buf);
    const asText = new TextDecoder("utf-8", { fatal: false }).decode(bytes);
    if (asText.includes("-----BEGIN CERTIFICATE-----")) {
      const safe = stripPrivateKeys(asText);
      if (safe !== asText) showAlert(`${file.name}: a private key block was removed before loading.`);
      pemChunks.push(safe.trim());
    } else if (bytes[0] === 0x30) {
      // ASN.1 SEQUENCE -> binary DER certificate
      droppedDerFiles.push({ name: file.name, bytes });
    } else {
      showAlert(`Unrecognised file format: ${file.name} (expected PEM or DER X.509 certificate).`);
    }
  }
  if (pemChunks.length > 0) {
    pemTextarea.value = [pemTextarea.value.trim(), ...pemChunks].filter(Boolean).join("\n\n");
  }
  if (droppedDerFiles.length > 0) {
    pemDropzone.querySelector("p").innerHTML = `<strong>${droppedDerFiles.length} binary DER certificate(s) queued</strong> &middot; Drop more or click Inspect Certificates Offline.`;
  }
}

async function handleCrtshFiles(fileList) {
  const file = fileList[0];
  if (!file) return;
  crtshTextarea.value = await file.text();
}

// Attach listeners
themeSelect.addEventListener("change", () => {
  state.theme = themeSelect.value;
  document.documentElement.setAttribute("data-theme", state.theme);
});

tabs.forEach((btn) => btn.addEventListener("click", () => setMode(btn.dataset.mode)));
jumpToCrtshBtn.addEventListener("click", () => {
  if (domainInput.value.trim() && !crtshDomainInput.value.trim()) {
    crtshDomainInput.value = domainInput.value.trim();
    updateCrtshCurlPreview();
  }
  setMode("crtsh");
});

domainForm.addEventListener("submit", handleDomainScan);
crtshForm.addEventListener("submit", handleCrtshScan);
pemForm.addEventListener("submit", handlePemScan);

crtshDomainInput.addEventListener("input", updateCrtshCurlPreview);
domainInput.addEventListener("input", updateCrtshCurlPreview);
optCrtshExpired.addEventListener("change", updateCrtshCurlPreview);

copyCrtshCmdBtn.addEventListener("click", async () => {
  try {
    await navigator.clipboard.writeText(crtshCurlPreview.textContent);
    copyCrtshCmdBtn.textContent = "Copied!";
    setTimeout(() => {
      copyCrtshCmdBtn.innerHTML = "Copy <code>curl</code> command";
    }, 1500);
  } catch {
    showAlert("Clipboard permission denied; copy the curl command manually.");
  }
});

browseCrtshBtn.addEventListener("click", () => crtshFileInput.click());
browsePemBtn.addEventListener("click", () => pemFileInput.click());
wireDropzone(crtshDropzone, crtshFileInput, handleCrtshFiles);
wireDropzone(pemDropzone, pemFileInput, handlePemFiles);

subtabHosts.addEventListener("click", () => {
  state.inventoryView = "hosts";
  updateSubtabButtons();
  renderInventoryTable();
});
subtabCerts.addEventListener("click", () => {
  state.inventoryView = "certs";
  updateSubtabButtons();
  renderInventoryTable();
});

inventorySearch.addEventListener("input", renderInventoryTable);
inventoryFilter.addEventListener("change", renderInventoryTable);

inventoryTbody.addEventListener("click", (e) => {
  const tr = e.target.closest("tr[data-cert-index]");
  if (!tr || !state.assessment) return;
  const idx = Number(tr.dataset.certIndex);
  if (idx >= 0 && state.assessment.certs[idx]) {
    openCertModal(state.assessment.certs[idx]);
  }
});

modalCloseBtn.addEventListener("click", () => certModal.close());
certModal.addEventListener("click", (e) => {
  if (e.target === certModal) certModal.close();
});

btnPrintPdf.addEventListener("click", handlePrintPdf);
btnPreviewReport.addEventListener("click", handlePreviewReport);
btnDownloadHtml.addEventListener("click", handleDownloadHtml);
btnDownloadCbom.addEventListener("click", handleDownloadCbom);
btnDownloadSarif.addEventListener("click", handleDownloadSarif);
btnDownloadCsv.addEventListener("click", handleDownloadCsv);

btnCopyCli.addEventListener("click", async () => {
  try {
    await navigator.clipboard.writeText(cliCommandsPre.textContent);
    btnCopyCli.textContent = "Copied!";
    setTimeout(() => {
      btnCopyCli.textContent = "Copy CLI commands";
    }, 1500);
  } catch {
    showAlert("Clipboard permission denied; select and copy the CLI block manually.");
  }
});

// Support optional `?domain=example.gov.au` query parameter for deep-linking
const params = new URLSearchParams(window.location.search);
const prefillDomain = params.get("domain");
if (prefillDomain) {
  domainInput.value = prefillDomain;
  crtshDomainInput.value = prefillDomain;
  updateCrtshCurlPreview();
}
