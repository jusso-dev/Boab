// Passive Certificate Transparency (CertSpotter + crt.sh JSON import) and
// public DNS-over-HTTPS (Cloudflare / Google DoH) discovery.
// Zero active subdomain brute-forcing, zero zone transfers.

import { base64ToBytes, parseX509Der } from "./x509.js";
import { isValidPast2030, scoreCertificate, PQC_STATUS } from "./scoring.js";

const DOMAIN_RE = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;

export function normaliseDomain(input) {
  let s = String(input || "").trim().toLowerCase();
  s = s.replace(/^[a-z]+:\/\//, "");
  s = s.split(/[/?#]/)[0];
  s = s.replace(/:\d+$/, "");
  s = s.replace(/^\*\./, "");
  s = s.replace(/\.$/, "");
  if (!DOMAIN_RE.test(s)) {
    throw new Error(
      "Enter a valid public domain name (for example: example.gov.au or csiro.au)."
    );
  }
  return s;
}

export function cleanHostname(name) {
  return String(name || "")
    .trim()
    .toLowerCase()
    .replace(/^\*\./, "")
    .replace(/\.$/, "");
}

export function isSubdomainOf(host, domain) {
  const h = cleanHostname(host);
  const d = cleanHostname(domain);
  return h === d || h.endsWith(`.${d}`);
}

export function detectCdnEdge(cnames = []) {
  const joined = cnames.join(" ").toLowerCase();
  if (!joined) return null;
  if (joined.includes("cloudflare")) return "Cloudflare";
  if (joined.includes("cloudfront.net")) return "AWS CloudFront";
  if (joined.includes("fastly")) return "Fastly";
  if (joined.includes("akamai") || joined.includes("edgekey.net") || joined.includes("edgesuite.net")) {
    return "Akamai";
  }
  if (joined.includes("azurefd.net") || joined.includes("azureedge.net")) return "Azure Front Door";
  if (joined.includes("ghs.googlehosted.com") || joined.includes("googleusercontent.com")) {
    return "Google Cloud";
  }
  if (joined.includes("github.io")) return "GitHub Pages";
  if (joined.includes("netlify")) return "Netlify";
  if (joined.includes("vercel")) return "Vercel";
  if (joined.includes("impervadns.net") || joined.includes("incapdns.net")) return "Imperva";
  if (joined.includes("elb.amazonaws.com") || joined.includes("awsglobalaccelerator.com")) {
    return "AWS ELB/GA";
  }
  return null;
}

/**
 * Query SSLMate CertSpotter CT API directly from the browser (CORS *).
 * Returns parsed X.509 certificates + raw issuance metadata.
 */
export async function fetchCertSpotter(
  domain,
  { apiToken = "", includeExpired = false, maxCerts = 150, maxPages = 10, fetchImpl = fetch, onStatus = () => {} } = {}
) {
  const url = new URL("https://api.certspotter.com/v1/issuances");
  url.searchParams.set("domain", domain);
  url.searchParams.set("include_subdomains", "true");
  url.searchParams.set("match_wildcards", "true");
  url.searchParams.append("expand", "dns_names");
  url.searchParams.append("expand", "issuer");
  url.searchParams.append("expand", "cert_der");
  url.searchParams.append("expand", "revocation");

  const headers = { Accept: "application/json" };
  if (apiToken && apiToken.trim()) {
    headers.Authorization = `Bearer ${apiToken.trim()}`;
  }

  onStatus(`Querying CertSpotter Certificate Transparency logs for ${domain}…`);
  const nowMs = Date.now();
  const parsedCerts = [];
  const parseErrors = [];
  const seenFp = new Set();
  let totalIssuancesReturned = 0;
  let truncated = false;

  // Issuances arrive oldest first, a limited number per response, until an empty
  // array. Stopping after one page would drop the newest certificates.
  for (let page = 1; ; page++) {
    const resp = await fetchImpl(url.toString(), { headers });

    if (page > 1 && !resp.ok) {
      truncated = true; // keep what was already fetched
      break;
    }
    if (resp.status === 429) {
      throw new Error(
        "CertSpotter public rate limit reached for your IP. Add a free CertSpotter API token in Advanced Options, or import crt.sh JSON directly."
      );
    }
    if (resp.status === 401 || resp.status === 403) {
      throw new Error("CertSpotter rejected the provided API token (HTTP " + resp.status + ").");
    }
    if (!resp.ok) {
      throw new Error(`CertSpotter CT API returned HTTP ${resp.status}.`);
    }

    const issuances = await resp.json();
    if (!Array.isArray(issuances)) {
      throw new Error("Unexpected response shape from CertSpotter CT API.");
    }

    if (issuances.length === 0) break;
    totalIssuancesReturned += issuances.length;

    for (const item of issuances) {
      if (parsedCerts.length >= maxCerts) {
        truncated = true;
        break;
      }

      const notAfterMs = item.not_after ? Date.parse(item.not_after) : null;
      const expired = notAfterMs !== null && !Number.isNaN(notAfterMs) && notAfterMs < nowMs;
      if (expired && !includeExpired) continue;

      if (item.cert_sha256 && seenFp.has(item.cert_sha256.toLowerCase())) {
        continue;
      }

      if (item.cert_der) {
        try {
          const derBytes = base64ToBytes(item.cert_der);
          const cert = await parseX509Der(derBytes, `certspotter:${item.id}`);
          cert.ctId = String(item.id || "");
          cert.ctSource = "certspotter";
          cert.revoked = Boolean(item.revoked);
          cert.revocationReason = item.revocation?.reason || null;
          if (item.issuer?.friendly_name) {
            cert.issuerFriendly = item.issuer.friendly_name;
          }
          // Ensure CertSpotter dns_names are merged with parsed SANs
          if (Array.isArray(item.dns_names)) {
            cert.sans = Array.from(
              new Set([
                ...cert.sans,
                ...item.dns_names.map((n) => String(n).trim().toLowerCase()).filter(Boolean),
              ])
            );
          }
          seenFp.add(cert.fingerprintSha256.toLowerCase());
          parsedCerts.push(cert);
        } catch (err) {
          parseErrors.push(`CT issuance ${item.id}: ${err.message}`);
        }
      }
    }

    const lastId = issuances[issuances.length - 1]?.id;
    if (truncated || lastId === undefined || lastId === null) break;
    if (page >= maxPages) {
      truncated = true;
      break;
    }
    url.searchParams.set("after", String(lastId));
    onStatus(`Fetching more CertSpotter results for ${domain} (${totalIssuancesReturned} so far)…`);
  }

  return {
    totalIssuancesReturned,
    truncated,
    certs: parsedCerts,
    parseErrors,
  };
}

/**
 * Parse a JSON export from `https://crt.sh/?q=%25.<domain>&output=json`.
 * Note: crt.sh JSON provides metadata (DNS names, issuer, validity, serial)
 * without DER certificate bytes, so key sizes are marked Unknown unless matched
 * by another certificate source (CertSpotter or PEM upload).
 */
export function parseCrtShJson(jsonText, filterDomain = null, { includeExpired = false } = {}) {
  let raw;
  try {
    raw = JSON.parse(jsonText);
  } catch (err) {
    throw new Error(`Invalid JSON: ${err.message}`);
  }
  if (!Array.isArray(raw)) {
    throw new Error("Expected a JSON array from crt.sh (?output=json).");
  }

  const nowMs = Date.now();
  const entries = [];
  const seen = new Set();

  for (const row of raw) {
    if (!row || typeof row !== "object") continue;
    const names = String(row.name_value || row.common_name || "")
      .split(/\r?\n/)
      .map((n) => n.trim().toLowerCase())
      .filter(Boolean);
    if (names.length === 0) continue;

    const notAfterStr = row.not_after || null;
    const notBeforeStr = row.not_before || null;
    const notAfterMs = notAfterStr ? Date.parse(notAfterStr.endsWith("Z") ? notAfterStr : `${notAfterStr}Z`) : null;
    const notBeforeMs = notBeforeStr ? Date.parse(notBeforeStr.endsWith("Z") ? notBeforeStr : `${notBeforeStr}Z`) : null;

    if (!includeExpired && notAfterMs !== null && !Number.isNaN(notAfterMs) && notAfterMs < nowMs) {
      continue;
    }

    const filteredNames = filterDomain
      ? names.filter((n) => isSubdomainOf(n, filterDomain))
      : names;
    if (filteredNames.length === 0) continue;

    const dedupKey = String(row.serial_number || row.id || `${filteredNames.join(",")}:${notAfterStr}`);
    if (seen.has(dedupKey)) continue;
    seen.add(dedupKey);

    const issuerFull = String(row.issuer_name || "Unknown CA");
    const cnMatch = /CN=([^,]+)/.exec(issuerFull);
    const oMatch = /O=([^,]+)/.exec(issuerFull);

    entries.push({
      source: `crt.sh:${row.id || dedupKey}`,
      ctSource: "crt.sh",
      ctId: String(row.id || ""),
      serialHex: String(row.serial_number || ""),
      fingerprintSha256: `crtsh-${row.id || dedupKey}`,
      subject: `CN=${row.common_name || filteredNames[0]}`,
      subjectCn: String(row.common_name || filteredNames[0]),
      issuer: issuerFull,
      issuerCn: cnMatch ? cnMatch[1].trim() : oMatch ? oMatch[1].trim() : issuerFull,
      issuerOrg: oMatch ? oMatch[1].trim() : issuerFull,
      notBefore: notBeforeMs && !Number.isNaN(notBeforeMs) ? new Date(notBeforeMs).toISOString() : null,
      notAfter: notAfterMs && !Number.isNaN(notAfterMs) ? new Date(notAfterMs).toISOString() : null,
      notBeforeUnix: notBeforeMs && !Number.isNaN(notBeforeMs) ? Math.floor(notBeforeMs / 1000) : null,
      notAfterUnix: notAfterMs && !Number.isNaN(notAfterMs) ? Math.floor(notAfterMs / 1000) : null,
      publicKeyAlgorithm: "Unknown (crt.sh metadata only)",
      publicKeyBits: null,
      publicKeyCurve: null,
      signatureAlgorithm: "Unknown (no DER in crt.sh JSON)",
      sans: Array.from(new Set(names)),
      isCa: false,
      metadataOnly: true,
    });
  }

  return entries;
}

/**
 * Passive DNS-over-HTTPS query using Cloudflare DoH with Google DoH fallback.
 */
export async function queryDoH(name, type = "A", { fetchImpl = fetch } = {}) {
  const endpoints = [
    {
      url: `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(name)}&type=${encodeURIComponent(type)}`,
      headers: { Accept: "application/dns-json" },
    },
    {
      url: `https://dns.google/resolve?name=${encodeURIComponent(name)}&type=${encodeURIComponent(type)}`,
      headers: { Accept: "application/json" },
    },
  ];

  let lastErr = null;
  for (const ep of endpoints) {
    try {
      const resp = await fetchImpl(ep.url, { headers: ep.headers });
      if (!resp.ok) {
        lastErr = new Error(`DoH HTTP ${resp.status}`);
        continue;
      }
      const data = await resp.json();
      return {
        status: data.Status ?? 0, // 0 = NOERROR, 3 = NXDOMAIN
        ad: Boolean(data.AD), // Authenticated Data (DNSSEC validated)
        answers: Array.isArray(data.Answer) ? data.Answer : [],
      };
    } catch (err) {
      lastErr = err;
    }
  }
  throw lastErr || new Error("DoH query failed");
}

function cleanTxt(s) {
  return String(s || "").replace(/^"|"$/g, "").replace(/"\s*"/g, "");
}

/**
 * Query passive public DNS trust signals for the apex domain:
 * CAA, DS, DNSKEY (DNSSEC), MX, TXT (SPF), and _dmarc.<domain>.
 */
export async function assessDomainDns(domain, { fetchImpl = fetch } = {}) {
  const safe = async (name, type) => {
    try {
      return await queryDoH(name, type, { fetchImpl });
    } catch {
      return { status: -1, ad: false, answers: [] };
    }
  };

  const [aRes, aaaaRes, caaRes, dsRes, dnskeyRes, mxRes, txtRes, dmarcRes] = await Promise.all([
    safe(domain, "A"),
    safe(domain, "AAAA"),
    safe(domain, "CAA"),
    safe(domain, "DS"),
    safe(domain, "DNSKEY"),
    safe(domain, "MX"),
    safe(domain, "TXT"),
    safe(`_dmarc.${domain}`, "TXT"),
  ]);

  const caaRecords = caaRes.answers
    .filter((a) => a.type === 257)
    .map((a) => String(a.data || "").trim());
  const dsRecords = dsRes.answers
    .filter((a) => a.type === 43)
    .map((a) => String(a.data || "").trim());
  const dnskeyRecords = dnskeyRes.answers
    .filter((a) => a.type === 48)
    .map((a) => String(a.data || "").trim());
  const mxRecords = mxRes.answers
    .filter((a) => a.type === 15)
    .map((a) => String(a.data || "").trim());
  const spfRecords = txtRes.answers
    .filter((a) => a.type === 16)
    .map((a) => cleanTxt(a.data))
    .filter((t) => t.toLowerCase().startsWith("v=spf1"));
  const dmarcRecords = dmarcRes.answers
    .filter((a) => a.type === 16)
    .map((a) => cleanTxt(a.data))
    .filter((t) => t.toLowerCase().startsWith("v=dmarc1"));

  return {
    domain,
    hasA: aRes.answers.some((a) => a.type === 1),
    hasAAAA: aaaaRes.answers.some((a) => a.type === 28),
    dnssecSigned: dsRecords.length > 0 || dnskeyRecords.length > 0,
    dnssecValidated: Boolean(aRes.ad || dsRes.ad || dnskeyRes.ad),
    dsCount: dsRecords.length,
    dnskeyCount: dnskeyRecords.length,
    caaRecords,
    mxRecords,
    spfRecords,
    dmarcRecords,
  };
}

/**
 * Resolve public A/AAAA/CNAME records for discovered hostnames via DoH with polite concurrency.
 */
export async function resolveSubdomains(
  hostnames,
  { concurrency = 4, maxHosts = 50, onProgress = () => {}, fetchImpl = fetch } = {}
) {
  const unique = Array.from(new Set(hostnames.map(cleanHostname).filter(Boolean)));
  const targets = unique.slice(0, maxHosts);
  const results = new Map();
  let completed = 0;

  let cursor = 0;
  async function worker() {
    while (cursor < targets.length) {
      const host = targets[cursor++];
      try {
        const [aRes, aaaaRes] = await Promise.all([
          queryDoH(host, "A", { fetchImpl }),
          queryDoH(host, "AAAA", { fetchImpl }),
        ]);
        const cnames = [];
        const ips = [];
        for (const ans of [...aRes.answers, ...aaaaRes.answers]) {
          if (ans.type === 5) {
            cnames.push(String(ans.data || "").replace(/\.$/, ""));
          } else if (ans.type === 1 || ans.type === 28) {
            ips.push(String(ans.data || ""));
          }
        }
        const uniqueCnames = Array.from(new Set(cnames));
        const uniqueIps = Array.from(new Set(ips));
        const resolves = uniqueIps.length > 0 || uniqueCnames.length > 0;
        results.set(host, {
          host,
          checked: true,
          resolves,
          nxdomain: aRes.status === 3 && aaaaRes.status === 3,
          ips: uniqueIps,
          cnames: uniqueCnames,
          cdnEdge: detectCdnEdge(uniqueCnames),
        });
      } catch {
        results.set(host, {
          host,
          checked: true,
          resolves: false,
          nxdomain: false,
          ips: [],
          cnames: [],
          cdnEdge: null,
          error: "DoH lookup failed",
        });
      }
      completed++;
      onProgress(completed, targets.length, host);
    }
  }

  const workers = Array.from({ length: Math.min(concurrency, targets.length || 1) }, () => worker());
  await Promise.all(workers);

  return {
    checkedCount: targets.length,
    totalUnique: unique.length,
    truncated: unique.length > maxHosts,
    records: results,
  };
}

/**
 * Aggregate certificates, crt.sh entries, and DNS posture into a unified Boab assessment.
 */
export function buildAssessment({
  subjectTitle,
  domain = null,
  mode = "domain",
  certs = [],
  dnsApex = null,
  dnsHosts = null,
  context = {},
  sourcesUsed = [],
  warnings = [],
  now = new Date(),
}) {
  const nowUnix = Math.floor(now.getTime() / 1000);
  const scoredCerts = certs.map((cert) => {
    const evaluation = cert.metadataOnly
      ? {
          algorithmName: "Unknown",
          keyLabel: "Unknown (crt.sh metadata)",
          pqcStatus: PQC_STATUS.UNKNOWN,
          classicallyBroken: false,
          scores: {
            algorithmVulnerability: 7,
            dataSensitivity: 2,
            harvestNowDecryptLater: 5,
            systemCriticality: 4,
            migrationDifficulty: 3,
            priority: 4.8,
            triageTier: 3,
          },
          recommendedAction:
            "Inspect leaf certificate via CertSpotter or `boab scan tls` to confirm public key size and signature algorithm",
        }
      : scoreCertificate(cert, context);

    const expired = cert.notAfterUnix !== null && cert.notAfterUnix < nowUnix;
    const daysToExpiry =
      cert.notAfterUnix !== null ? Math.floor((cert.notAfterUnix - nowUnix) / 86400) : null;
    const validPast2030 = isValidPast2030({ ...cert, ...evaluation });

    return {
      ...cert,
      ...evaluation,
      expired,
      validPast2030,
      daysToExpiry,
    };
  });

  // Sort certificates: highest priority / lowest tier first, then soonest expiry
  scoredCerts.sort((a, b) => {
    if (a.scores.triageTier !== b.scores.triageTier) {
      return a.scores.triageTier - b.scores.triageTier;
    }
    if (b.scores.priority !== a.scores.priority) {
      return b.scores.priority - a.scores.priority;
    }
    return (a.notAfterUnix || Infinity) - (b.notAfterUnix || Infinity);
  });

  // Build subdomain rows from all SANs (plus apex domain if scanned)
  const hostMap = new Map();
  const ensureHost = (rawName) => {
    const isWildcard = String(rawName).trim().startsWith("*.");
    const host = cleanHostname(rawName);
    if (!host) return null;
    if (domain && !isSubdomainOf(host, domain)) return null;
    if (!hostMap.has(host)) {
      hostMap.set(host, {
        host,
        hasWildcardCert: false,
        certs: [],
        dns: dnsHosts?.records?.get(host) || null,
      });
    }
    const row = hostMap.get(host);
    if (isWildcard) row.hasWildcardCert = true;
    return row;
  };

  if (domain) {
    ensureHost(domain);
  }

  for (const cert of scoredCerts) {
    const names = cert.sans.length > 0 ? cert.sans : [cert.subjectCn];
    for (const rawName of names) {
      const row = ensureHost(rawName);
      if (row) {
        row.certs.push(cert);
      }
    }
  }

  const hosts = Array.from(hostMap.values()).map((row) => {
    // Pick the freshest non-expired, non-metadata-only cert if available
    const sorted = [...row.certs].sort((a, b) => {
      if (Boolean(a.metadataOnly) !== Boolean(b.metadataOnly)) {
        return a.metadataOnly ? 1 : -1;
      }
      if (a.expired !== b.expired) return a.expired ? 1 : -1;
      return (b.notAfterUnix || 0) - (a.notAfterUnix || 0);
    });
    const primaryCert = sorted[0] || null;
    return {
      host: row.host,
      hasWildcardCert: row.hasWildcardCert,
      certCount: row.certs.length,
      primaryCert,
      dns: row.dns,
    };
  });

  hosts.sort((a, b) => {
    const aLive = a.dns?.resolves ? 0 : 1;
    const bLive = b.dns?.resolves ? 0 : 1;
    if (aLive !== bLive) return aLive - bLive;
    return a.host.localeCompare(b.host);
  });

  // Aggregate metrics
  const statusCounts = {
    vulnerable: 0,
    unknown: 0,
    hybrid: 0,
    resistant: 0,
    symmetric_ok: 0,
  };
  const tierCounts = [0, 0, 0, 0];
  const caCounts = new Map();
  const keyAlgoCounts = new Map();
  let brokenCount = 0;
  let expiredCount = 0;
  let expiringSoonCount = 0;
  let past2030Count = 0;
  let earliestActiveExpiry = null;

  for (const c of scoredCerts) {
    statusCounts[c.pqcStatus] = (statusCounts[c.pqcStatus] || 0) + 1;
    const tIdx = Math.min(Math.max((c.scores.triageTier || 4) - 1, 0), 3);
    tierCounts[tIdx]++;
    if (c.classicallyBroken) brokenCount++;
    if (c.validPast2030) past2030Count++;
    if (c.expired) expiredCount++;
    else {
      if (c.daysToExpiry !== null && c.daysToExpiry <= 30) expiringSoonCount++;
      if (c.notAfterUnix !== null && (earliestActiveExpiry === null || c.notAfterUnix < earliestActiveExpiry)) {
        earliestActiveExpiry = c.notAfterUnix;
      }
    }
    const caLabel = c.issuerCn || c.issuerOrg || "Unknown CA";
    caCounts.set(caLabel, (caCounts.get(caLabel) || 0) + 1);
    keyAlgoCounts.set(c.keyLabel, (keyAlgoCounts.get(c.keyLabel) || 0) + 1);
  }

  const totalCerts = scoredCerts.length;
  const exposedCerts = statusCounts.vulnerable + statusCounts.unknown;
  const exposedPct = totalCerts === 0 ? 0 : Math.round((exposedCerts * 1000) / totalCerts) / 10;
  const liveHostCount = hosts.filter((h) => h.dns?.resolves).length;

  return {
    generatedAt: now.toISOString(),
    subjectTitle: subjectTitle || domain || "Certificate Assessment",
    domain,
    mode,
    context,
    sourcesUsed,
    warnings,
    dnsApex,
    dnsTruncated: Boolean(dnsHosts?.truncated),
    dnsCheckedCount: dnsHosts?.checkedCount || 0,
    certs: scoredCerts,
    hosts,
    summary: {
      totalCerts,
      exposedCerts,
      exposedPct,
      statusCounts,
      tierCounts,
      brokenCount,
      expiredCount,
      expiringSoonCount,
      past2030Count,
      earliestActiveExpiry,
      totalHosts: hosts.length,
      liveHostCount,
      uniqueCaCount: caCounts.size,
      caBreakdown: Array.from(caCounts.entries()).sort((a, b) => b[1] - a[1]),
      keyAlgoBreakdown: Array.from(keyAlgoCounts.entries()).sort((a, b) => b[1] - a[1]),
    },
  };
}
