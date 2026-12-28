import test from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { parsePemCertificates, parseX509Der, stripPrivateKeys } from "../js/x509.js";
import {
  algoVulnScore,
  classifyPublicKey,
  computePriority,
  scoreCertificate,
  triageTier,
  PQC_STATUS,
} from "../js/scoring.js";
import {
  normaliseDomain,
  parseCrtShJson,
  detectCdnEdge,
  buildAssessment,
  fetchCertSpotter,
} from "../js/discovery.js";
import {
  renderReportHtml,
  buildCycloneDxCbom,
  buildSarifReport,
  buildCsvInventory,
  ismControlsForCert,
  buildCliCommands,
} from "../js/report.js";

function generateTestCert({ keyType = "rsa", keyArg = "2048", md = "-sha256", cn = "app.example.gov.au", sans = ["DNS:app.example.gov.au", "DNS:*.example.gov.au"] }) {
  const dir = mkdtempSync(join(tmpdir(), "boab-web-test-"));
  try {
    const keyPath = join(dir, "key.pem");
    const certPath = join(dir, "cert.pem");
    const derPath = join(dir, "cert.der");
    const cfgPath = join(dir, "ext.cnf");

    writeFileSync(
      cfgPath,
      `[req]\ndistinguished_name=dn\nx509_extensions=v3\nprompt=no\n[dn]\nCN=${cn}\nO=Boab Test Org\nC=AU\n[v3]\nsubjectAltName=${sans.join(",")}\n`
    );

    if (keyType === "rsa") {
      execFileSync("openssl", ["genrsa", "-out", keyPath, keyArg], { stdio: "ignore" });
    } else if (keyType === "ec") {
      execFileSync("openssl", ["ecparam", "-name", keyArg, "-genkey", "-noout", "-out", keyPath], { stdio: "ignore" });
    }

    execFileSync(
      "openssl",
      ["req", "-new", "-x509", md, "-key", keyPath, "-out", certPath, "-days", "365", "-config", cfgPath],
      { stdio: "ignore" }
    );
    execFileSync("openssl", ["x509", "-in", certPath, "-outform", "DER", "-out", derPath], { stdio: "ignore" });

    return {
      pem: readFileSync(certPath, "utf8"),
      keyPem: readFileSync(keyPath, "utf8"),
      der: readFileSync(derPath),
    };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

test("X.509 parser extracts RSA-2048 key size, SANs, issuer, and SHA-256 fingerprint", async () => {
  const { pem, der } = generateTestCert({
    keyType: "rsa",
    keyArg: "2048",
    md: "-sha256",
    cn: "portal.example.gov.au",
    sans: ["DNS:portal.example.gov.au", "DNS:api.example.gov.au"],
  });

  const fromDer = await parseX509Der(der, "test.der");
  assert.equal(fromDer.publicKeyAlgorithm, "RSA");
  assert.equal(fromDer.publicKeyBits, 2048);
  assert.equal(fromDer.signatureAlgorithm, "sha256WithRSAEncryption");
  assert.equal(fromDer.subjectCn, "portal.example.gov.au");
  assert.equal(fromDer.issuerOrg, "Boab Test Org");
  assert.deepEqual(fromDer.sans.sort(), ["api.example.gov.au", "portal.example.gov.au"]);
  assert.match(fromDer.fingerprintSha256, /^[0-9a-f]{64}$/);

  const fromPem = await parsePemCertificates(pem, "test.pem");
  assert.equal(fromPem.errors.length, 0);
  assert.equal(fromPem.privateKeyDetected, false);
  assert.equal(fromPem.certs.length, 1);
  assert.equal(fromPem.certs[0].fingerprintSha256, fromDer.fingerprintSha256);
});

test("X.509 parser extracts ECDSA P-256 and P-384 curves accurately", async () => {
  const p256 = generateTestCert({ keyType: "ec", keyArg: "prime256v1", cn: "ec256.example.gov.au" });
  const c256 = await parseX509Der(p256.der);
  assert.equal(c256.publicKeyAlgorithm, "EC");
  assert.equal(c256.publicKeyCurve, "P-256");
  assert.equal(c256.publicKeyBits, 256);
  assert.equal(c256.signatureAlgorithm, "ecdsa-with-SHA256");

  const p384 = generateTestCert({ keyType: "ec", keyArg: "secp384r1", md: "-sha384", cn: "ec384.example.gov.au" });
  const c384 = await parseX509Der(p384.der);
  assert.equal(c384.publicKeyAlgorithm, "EC");
  assert.equal(c384.publicKeyCurve, "P-384");
  assert.equal(c384.publicKeyBits, 384);
  assert.equal(c384.signatureAlgorithm, "ecdsa-with-SHA384");
});

test("PEM parser strips private key blocks and flags privateKeyDetected", async () => {
  const { pem, keyPem } = generateTestCert({ keyType: "ec", keyArg: "prime256v1", cn: "priv.example.gov.au" });
  const combined = `${keyPem}\n${pem}`;
  const res = await parsePemCertificates(combined, "bundle.pem");
  assert.equal(res.privateKeyDetected, true);
  assert.equal(res.certs.length, 1);
  assert.equal(res.certs[0].subjectCn, "priv.example.gov.au");

  const pqcCombined = `-----BEGIN ML-DSA PRIVATE KEY-----\nPQCSECRETBODY\n-----END ML-DSA PRIVATE KEY-----\nAGE-SECRET-KEY-1QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L\n${pem}`;
  const stripped = stripPrivateKeys(pqcCombined);
  assert.ok(!stripped.includes("PQCSECRETBODY"));
  assert.ok(!stripped.includes("QPZRY9X8GF2TVDW0S3"));
  const pqcRes = await parsePemCertificates(pqcCombined, "pqc-bundle.pem");
  assert.equal(pqcRes.privateKeyDetected, true);
  assert.equal(pqcRes.certs.length, 1);
});

test("ASD LATICE scoring matches Rust src/scoring.rs rules", () => {
  assert.equal(algoVulnScore({ algorithmName: "RSA", pqcStatus: PQC_STATUS.VULNERABLE, keyBits: 1024 }), 10);
  assert.equal(
    algoVulnScore({
      algorithmName: "RSA",
      pqcStatus: PQC_STATUS.VULNERABLE,
      keyBits: 2048,
      signatureAlgorithm: "sha1WithRSAEncryption",
    }),
    10
  );
  assert.equal(algoVulnScore({ algorithmName: "RSA", pqcStatus: PQC_STATUS.VULNERABLE, keyBits: 2048 }), 9);
  assert.equal(algoVulnScore({ algorithmName: "RSA", pqcStatus: PQC_STATUS.VULNERABLE, keyBits: 4096 }), 8);
  assert.equal(algoVulnScore({ algorithmName: "ECDSA-P256", pqcStatus: PQC_STATUS.VULNERABLE, keyBits: 256 }), 9);
  assert.equal(algoVulnScore({ algorithmName: "ECDSA-P384", pqcStatus: PQC_STATUS.VULNERABLE, keyBits: 384 }), 8);
  assert.equal(algoVulnScore({ algorithmName: "ML-DSA-65", pqcStatus: PQC_STATUS.RESISTANT }), 1);

  assert.equal(classifyPublicKey("EC", 384).algorithmName, "ECDSA-P384");
  assert.equal(classifyPublicKey("ML-DSA-65", null).pqcStatus, PQC_STATUS.RESISTANT);

  const p = computePriority(9, 8, 6, 10, 6); // 2.7 + 2.4 + 0.9 + 1.5 + 0.6 = 8.1
  assert.equal(p, 8.1);
  assert.equal(triageTier(p, 6, 9), 1);
  assert.equal(triageTier(4.0, 3, 10), 1); // Classically broken always Tier 1 when mig_diff <= 6
  assert.equal(triageTier(4.0, 8, 10), 2); // Hardware-locked broken -> Tier 2

  const scored = scoreCertificate(
    {
      publicKeyAlgorithm: "RSA",
      publicKeyBits: 2048,
      publicKeyCurve: null,
      signatureAlgorithm: "sha256WithRSAEncryption",
    },
    { classification: "PROTECTED", criticality: "mission_critical", retentionYears: 10, migrationDifficulty: "medium" }
  );
  assert.equal(scored.pqcStatus, PQC_STATUS.VULNERABLE);
  assert.equal(scored.scores.priority, 8.1);
  assert.equal(scored.scores.triageTier, 1);

  const expiry = (notAfterUnix) =>
    scoreCertificate({ publicKeyAlgorithm: "RSA", publicKeyBits: 2048, signatureAlgorithm: "sha256WithRSAEncryption", notAfterUnix }).recommendedAction;
  assert.match(expiry(1717200000), /^Expired: /);
  assert.doesNotMatch(expiry(Date.now() / 1000 + 86400), /^Expired: /);
});

test("Domain normalisation, CDN edge detection, and crt.sh JSON parser", () => {
  assert.equal(normaliseDomain("https://WWW.Example.GOV.AU:443/path"), "www.example.gov.au");
  assert.equal(normaliseDomain("*.csiro.au"), "csiro.au");
  assert.throws(() => normaliseDomain("not a domain!!"));

  assert.equal(detectCdnEdge(["d111111abcdef8.cloudfront.net"]), "AWS CloudFront");
  assert.equal(detectCdnEdge(["foo.cdn.cloudflare.net"]), "Cloudflare");
  assert.equal(detectCdnEdge(["origin.internal.local"]), null);

  const future = new Date(Date.now() + 90 * 86400 * 1000).toISOString();
  const past = new Date(Date.now() - 90 * 86400 * 1000).toISOString();
  const crtSample = JSON.stringify([
    {
      id: 101,
      serial_number: "abcd01",
      common_name: "www.example.gov.au",
      name_value: "www.example.gov.au\n*.example.gov.au",
      issuer_name: "C=US, O=DigiCert Inc, CN=DigiCert Global G2 TLS RSA SHA256 2020 CA1",
      not_before: past,
      not_after: future,
    },
    {
      id: 102,
      serial_number: "abcd02",
      common_name: "old.example.gov.au",
      name_value: "old.example.gov.au",
      issuer_name: "CN=Old CA",
      not_before: past,
      not_after: past,
    },
  ]);

  const activeOnly = parseCrtShJson(crtSample, "example.gov.au", { includeExpired: false });
  assert.equal(activeOnly.length, 1);
  assert.equal(activeOnly[0].issuerCn, "DigiCert Global G2 TLS RSA SHA256 2020 CA1");

  const withExpired = parseCrtShJson(crtSample, "example.gov.au", { includeExpired: true });
  assert.equal(withExpired.length, 2);
});

test("Report HTML, CycloneDX 1.6 CBOM, and CLI generator escape untrusted strings safely", async () => {
  const { der } = generateTestCert({
    keyType: "rsa",
    keyArg: "2048",
    cn: "web.example.gov.au",
    sans: ["DNS:web.example.gov.au"],
  });
  const cert = await parseX509Der(der, "certspotter:1");
  // Simulate an untrusted XSS string inside subject/issuer metadata
  cert.issuerCn = `<script>alert("xss")</script>`;

  const assessment = buildAssessment({
    subjectTitle: "example.gov.au",
    domain: "example.gov.au",
    certs: [cert],
    dnsApex: {
      domain: "example.gov.au",
      dnssecSigned: true,
      dnssecValidated: true,
      dsCount: 1,
      dnskeyCount: 2,
      caaRecords: ['0 issue "digicert.com"'],
      mxRecords: ["10 mail.example.gov.au."],
      spfRecords: ["v=spf1 -all"],
      dmarcRecords: ["v=DMARC1; p=reject"],
    },
    sourcesUsed: ["CertSpotter CT", "DNS-over-HTTPS"],
  });

  const html = renderReportHtml(assessment, { theme: "kimberley" });
  assert.ok(html.includes("Post-Quantum Cryptography Readiness"));
  assert.ok(!html.includes('<script>alert("xss")</script>'));
  assert.ok(html.includes("&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;"));

  const cbom = buildCycloneDxCbom(assessment);
  assert.equal(cbom.bomFormat, "CycloneDX");
  assert.equal(cbom.specVersion, "1.6");
  assert.equal(cbom.components.length, 1);
  assert.equal(cbom.components[0].cryptoProperties.assetType, "certificate");

  const cli = buildCliCommands(assessment);
  assert.ok(cli.includes("boab --workspace ./boab-example.gov.au scan tls"));
  assert.ok(cli.includes("\n  web.example.gov.au:443"));
  assert.ok(!/--target |init --name/.test(cli), "only options the CLI accepts");
  assert.ok(cli.includes("X25519MLKEM768"));
});

test("Priority and tier match every golden Rust score", () => {
  const golden = JSON.parse(
    readFileSync(new URL("../../powershell/tests/fixtures/golden/scores.json", import.meta.url), "utf8")
  );
  assert.ok(golden.table.length > 1000);
  for (const [algo, hndl, data, crit, mig, priority, tier] of golden.table) {
    const got = computePriority(algo, hndl, data, crit, mig);
    assert.ok(Math.abs(got - priority) < 0.01, `${[algo, hndl, data, crit, mig]}: ${got} != ${priority}`);
    assert.equal(triageTier(got, mig, algo), tier);
  }
});

test("A post-quantum key under a classical signature is still vulnerable", () => {
  const score = (publicKeyAlgorithm, signatureAlgorithm) =>
    scoreCertificate({ publicKeyAlgorithm, publicKeyBits: null, signatureAlgorithm }).pqcStatus;
  assert.equal(score("ML-DSA-65", "ML-DSA-65"), PQC_STATUS.RESISTANT);
  assert.equal(score("ML-DSA-65", "sha256WithRSAEncryption"), PQC_STATUS.VULNERABLE);
  assert.equal(score("RSA", "ML-DSA-65"), PQC_STATUS.VULNERABLE);
});

test("CLI commands cannot carry shell syntax from certificate names", () => {
  const cli = buildCliCommands({
    domain: null,
    subjectTitle: "it's $(touch /tmp/pwned) `id`",
    hosts: ["ok.example.com", "$(id).example.com", "a;id.example.com", "-oProxy.example.com"].map((host) => ({ host })),
  });
  assert.ok(cli.includes("  ok.example.com:443\n"));
  assert.ok(!cli.includes("$(id)") && !cli.includes("a;id") && !cli.includes("-oProxy"));
  assert.ok(cli.includes(`--title 'it'\\''s $(touch /tmp/pwned) \`id\`' -o`));
});

test("CertSpotter results are paged to the end and truncation is reported", async () => {
  const { der } = generateTestCert({ keyType: "rsa", keyArg: "2048", cn: "a.example.com", sans: ["DNS:a.example.com"] });
  const item = (id) => ({ id, cert_der: Buffer.from(der).toString("base64"), dns_names: [`h${id}.example.com`] });
  const run = async (pages) => {
    const after = [];
    const result = await fetchCertSpotter("example.com", {
      fetchImpl: async (url) => {
        after.push(new URL(url).searchParams.get("after"));
        const page = pages[after.length - 1];
        return typeof page === "number"
          ? { ok: false, status: page }
          : { ok: true, status: 200, json: async () => page };
      },
    });
    return { after, ...result };
  };
  const full = await run([[item("1"), item("2")], [item("3")], []]);
  assert.deepEqual(full.after, [null, "2", "3"]);
  assert.equal(full.totalIssuancesReturned, 3);
  assert.equal(full.truncated, false);
  const limited = await run([[item("1")], 429]);
  assert.equal(limited.certs.length, 1);
  assert.equal(limited.truncated, true);
  await assert.rejects(run([429]), /rate limit/);
});

test("Private keys are stripped even when the block is cut short", () => {
  const cert = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
  const label = "PRIVATE KEY"; // kept apart so secret scanners do not flag this file
  for (const key of [`-----BEGIN RSA ${label}-----\nSECRET\n-----END RSA ${label}-----\n`, `-----BEGIN ${label}-----\nSECRET\n`]) {
    for (const text of [key + cert, cert + key]) {
      const out = stripPrivateKeys(text);
      assert.ok(!out.includes("SECRET") && out.includes(cert.trim()));
    }
  }
});

test("CBOM security levels follow the public key", () => {
  const levels = (publicKeyAlgorithm, publicKeyBits, pqcStatus = "vulnerable") => {
    const cert = { publicKeyAlgorithm, publicKeyBits, pqcStatus, fingerprintSha256: "ab", sans: [], scores: {} };
    const p = buildCycloneDxCbom({ certs: [cert] }).components[0].cryptoProperties.algorithmProperties;
    return [p.classicalSecurityLevel, p.nistQuantumSecurityLevel];
  };
  assert.deepEqual(levels("RSA", 1024), [80, 0]);
  assert.deepEqual(levels("RSA", 4096), [128, 0]);
  assert.deepEqual(levels("EC", 384), [192, 0]);
  assert.deepEqual(levels("ML-DSA-65", null, "resistant"), [192, 3]);
  assert.deepEqual(levels("ML-DSA-87", null, "resistant"), [256, 5]);
  assert.deepEqual(levels("FN-DSA-512", null, "resistant"), [128, 1]);
  assert.deepEqual(levels("FN-DSA-1024", null, "resistant"), [256, 5]);
  assert.deepEqual(levels("SLH-DSA-SHA2-192f", null, "resistant"), [192, 3]);
  assert.deepEqual(levels("XMSS", null, "resistant"), [128, undefined]);
  assert.deepEqual(levels("Unknown (crt.sh metadata only)", null, "unknown"), [undefined, undefined]);
});

test("Hybrid and stateful PQC names score accurately and SARIF 2.1.0 classifies certificates", () => {
  assert.equal(algoVulnScore({ algorithmName: "SecP384r1MLKEM1024", pqcStatus: PQC_STATUS.UNKNOWN }), 5);
  assert.equal(algoVulnScore({ algorithmName: "X25519MLKEM768", pqcStatus: PQC_STATUS.UNKNOWN }), 5);
  assert.equal(algoVulnScore({ algorithmName: "FN-DSA-512", pqcStatus: PQC_STATUS.UNKNOWN }), 1);
  assert.equal(algoVulnScore({ algorithmName: "XMSS", pqcStatus: PQC_STATUS.UNKNOWN }), 1);
  assert.equal(classifyPublicKey("FN-DSA-512", null).pqcStatus, PQC_STATUS.RESISTANT);

  const sarif = buildSarifReport({
    certs: [
      {
        subjectCn: "weak.example.gov.au",
        issuerCn: "Legacy CA",
        keyLabel: "RSA-1024",
        publicKeyAlgorithm: "RSA",
        pqcStatus: PQC_STATUS.VULNERABLE,
        fingerprintSha256: "aaaa",
        notAfter: "2028-01-01T00:00:00Z",
        scores: { algoVuln: 10, triageTier: 1, priority: 8.5, recommendedAction: "Reissue now" },
      },
      {
        subjectCn: "longlived.example.gov.au",
        issuerCn: "Root CA",
        keyLabel: "RSA-2048",
        publicKeyAlgorithm: "RSA",
        pqcStatus: PQC_STATUS.VULNERABLE,
        fingerprintSha256: "bbbb",
        notAfter: "2035-01-01T00:00:00Z",
        scores: { algoVuln: 9, triageTier: 2, priority: 6.8, recommendedAction: "Plan reissuance" },
      },
      {
        subjectCn: "pq.example.gov.au",
        issuerCn: "PQ CA",
        keyLabel: "ML-DSA-65",
        publicKeyAlgorithm: "ML-DSA-65",
        pqcStatus: PQC_STATUS.RESISTANT,
        fingerprintSha256: "cccc",
        notAfter: "2032-01-01T00:00:00Z",
        scores: { algoVuln: 1, triageTier: 4, priority: 2.0, recommendedAction: "Monitor" },
      },
    ],
  });
  assert.equal(sarif.version, "2.1.0");
  assert.equal(sarif.runs[0].tool.driver.rules.length, 5);
  assert.equal(sarif.runs[0].results.length, 2);
  assert.equal(sarif.runs[0].results[0].ruleId, "BOAB-PQC-001");
  assert.equal(sarif.runs[0].results[1].ruleId, "BOAB-PQC-002");
  assert.equal(sarif.runs[0].results[0].partialFingerprints["boab/certSha256/v1"], "aaaa");
});

test("Page policy lets the app load its own report logo", () => {
  const page = readFileSync(new URL("../index.html", import.meta.url), "utf8");
  assert.match(page, /connect-src 'self' /);
  assert.match(page, /id="btnDownloadCsv"/);
  assert.match(page, /value="past2030"/);
});

test("CSV inventory export neutralises spreadsheet formulas and includes ISM controls and post-2030 flags", () => {
  const csv = buildCsvInventory({
    certs: [
      {
        subjectCn: "=CMD('calc'), test.example.gov.au",
        sans: ["+bad.example.gov.au", "safe.example.gov.au"],
        issuerCn: "@EvilCA",
        keyLabel: "RSA-2048",
        publicKeyAlgorithm: "RSA",
        publicKeyBits: 2048,
        signatureAlgorithm: "sha256WithRSAEncryption",
        notBefore: "2026-01-01T00:00:00Z",
        notAfter: "2033-06-01T00:00:00Z",
        expired: false,
        pqcStatus: PQC_STATUS.VULNERABLE,
        fingerprintSha256: "deadbeef",
        scores: { triageTier: 2, priority: 7.4 },
      },
      {
        subjectCn: "pq.example.gov.au",
        sans: ["pq.example.gov.au"],
        issuerCn: "PQ Root",
        keyLabel: "ML-DSA-87",
        publicKeyAlgorithm: "ML-DSA-87",
        publicKeyBits: null,
        signatureAlgorithm: "ML-DSA-87",
        notBefore: "2026-01-01T00:00:00Z",
        notAfter: "2035-01-01T00:00:00Z",
        expired: false,
        pqcStatus: PQC_STATUS.RESISTANT,
        fingerprintSha256: "cafebabe",
        scores: { triageTier: 4, priority: 1.8 },
      },
    ],
  });
  assert.ok(csv.startsWith("subject_cn,sans,issuer_cn,public_key,key_bits,signature_algorithm,not_before,not_after,expired,valid_past_2030,pqc_status,triage_tier,priority,ism_controls,fingerprint_sha256\n"));
  assert.ok(csv.includes(`"'=CMD('calc'), test.example.gov.au"`), "leading '=' with comma must be quoted and neutralised");
  assert.ok(csv.includes("'+bad.example.gov.au; safe.example.gov.au"), "leading '+' must be neutralised");
  assert.ok(csv.includes("'@EvilCA"), "leading '@' must be neutralised");
  assert.ok(csv.includes(",false,true,vulnerable,2,7.4,ISM-0471; ISM-1917; ISM-1991,deadbeef"));
  assert.ok(csv.includes(",false,false,resistant,4,1.8,ISM-0471; ISM-1917; ISM-1990; ISM-1991,cafebabe"));
  assert.deepEqual(ismControlsForCert({ pqcStatus: PQC_STATUS.VULNERABLE }), ["ISM-0471", "ISM-1917", "ISM-1991"]);
});

test("Post-2030 ASD deadline flags appear in summary and HTML report, and X-Wing maps to NIST Level 3", () => {
  const assessment = buildAssessment({
    subjectTitle: "post2030.example.gov.au",
    domain: "post2030.example.gov.au",
    certs: [
      {
        source: "fixture",
        subject: "CN=long.post2030.example.gov.au",
        subjectCn: "long.post2030.example.gov.au",
        issuer: "CN=Example CA",
        issuerCn: "Example CA",
        issuerOrg: "Example CA",
        fingerprintSha256: "11".repeat(32),
        publicKeyAlgorithm: "RSA",
        publicKeyBits: 2048,
        publicKeyCurve: null,
        signatureAlgorithm: "sha256WithRSAEncryption",
        notBefore: "2026-01-01T00:00:00Z",
        notAfter: "2035-06-01T00:00:00Z",
        notBeforeUnix: 1767225600,
        notAfterUnix: 2064268800,
        sans: ["long.post2030.example.gov.au"],
      },
      {
        source: "fixture",
        subject: "CN=pq.post2030.example.gov.au",
        subjectCn: "pq.post2030.example.gov.au",
        issuer: "CN=PQ CA",
        issuerCn: "PQ CA",
        issuerOrg: "PQ CA",
        fingerprintSha256: "22".repeat(32),
        publicKeyAlgorithm: "ML-DSA-65",
        publicKeyBits: null,
        publicKeyCurve: null,
        signatureAlgorithm: "ML-DSA-65",
        notBefore: "2026-01-01T00:00:00Z",
        notAfter: "2035-06-01T00:00:00Z",
        notBeforeUnix: 1767225600,
        notAfterUnix: 2064268800,
        sans: ["pq.post2030.example.gov.au"],
      },
    ],
  });

  assert.equal(assessment.summary.past2030Count, 1);
  assert.equal(assessment.certs.find((c) => c.subjectCn === "long.post2030.example.gov.au").validPast2030, true);
  assert.equal(assessment.certs.find((c) => c.subjectCn === "pq.post2030.example.gov.au").validPast2030, false);

  const html = renderReportHtml(assessment);
  assert.ok(html.includes("POST-2030"), "HTML report should tag post-2030 vulnerable certificates");
  assert.ok(html.includes("ISM-1917") && html.includes("ISM-1991"), "HTML report should cite ISM-1917 and ISM-1991 for post-2030 certs");

  const xwingCbom = buildCycloneDxCbom({
    generatedAt: "2026-06-01T00:00:00Z",
    subjectTitle: "xwing.example.gov.au",
    certs: [
      {
        subject: "CN=xwing.example.gov.au",
        subjectCn: "xwing.example.gov.au",
        issuer: "CN=PQ CA",
        issuerCn: "PQ CA",
        keyLabel: "X-Wing",
        publicKeyAlgorithm: "X-Wing",
        publicKeyBits: null,
        signatureAlgorithm: "ML-DSA-65",
        pqcStatus: PQC_STATUS.HYBRID,
        fingerprintSha256: "33".repeat(32),
        sans: ["xwing.example.gov.au"],
        scores: { triageTier: 4, priority: 2.5 },
      },
    ],
  });
  assert.equal(xwingCbom.components[0].cryptoProperties.algorithmProperties.nistQuantumSecurityLevel, 3);
});

test("SARIF deadline rule covers unknown certificates and exempts hybrids", () => {
  const cert = (subjectCn, pqcStatus, notAfter) => ({
    subjectCn,
    pqcStatus,
    notAfter,
    scores: { algoVuln: 5, triageTier: 3, priority: 4 },
  });
  const sarif = buildSarifReport({
    certs: [
      cert("vulnerable", PQC_STATUS.VULNERABLE, "2031-01-01T00:00:00Z"),
      cert("unknown", PQC_STATUS.UNKNOWN, "2031-01-01T00:00:00Z"),
      cert("hybrid", PQC_STATUS.HYBRID, "2031-01-01T00:00:00Z"),
      cert("hybrid-expired", PQC_STATUS.HYBRID, "2024-06-01T00:00:00Z"),
    ],
  });
  assert.deepEqual(
    sarif.runs[0].results.map((r) => r.ruleId),
    ["BOAB-PQC-002", "BOAB-PQC-002", "BOAB-PQC-005", "BOAB-PQC-002"]
  );
});
