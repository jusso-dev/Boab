// Pure ASD LATICE scoring engine; mirrors src/scoring.rs and
// src/scanners/mod.rs (classify_public_key) verbatim.

export const CLASSICALLY_BROKEN = 10;
const ALGO_UNKNOWN_DEFAULT = 7;
const HNDL_NO_HORIZON_DEFAULT = 5;

export const PQC_STATUS = {
  VULNERABLE: "vulnerable",
  UNKNOWN: "unknown",
  HYBRID: "hybrid",
  RESISTANT: "resistant",
  SYMMETRIC_OK: "symmetric_ok",
};

/** 2031-01-01T00:00:00Z, immediately after ASD's end-of-2030 deadline. */
export const END_OF_2030_MS = Date.UTC(2031, 0, 1);

/** True when a vulnerable or unclassified certificate outlives ASD's end-of-2030 deadline. */
export function isValidPast2030(cert) {
  if (!cert?.notAfter) return false;
  return (
    Date.parse(cert.notAfter) >= END_OF_2030_MS &&
    (cert.pqcStatus === PQC_STATUS.VULNERABLE || cert.pqcStatus === PQC_STATUS.UNKNOWN)
  );
}

export function normaliseAlgorithm(name) {
  return String(name || "")
    .toLowerCase()
    .replace(/[ _/]/g, "-")
    .replace(/--+/g, "-");
}

export function containsSha1(algo) {
  if (algo.includes("sha-1")) return true;
  let i = 0;
  while (true) {
    const pos = algo.indexOf("sha1", i);
    if (pos === -1) return false;
    const end = pos + 4;
    if (end === algo.length || !/[0-9]/.test(algo[end])) {
      return true;
    }
    i = end;
  }
}

/**
 * Mirrors src/scanners/mod.rs::classify_public_key
 */
export function classifyPublicKey(pkAlgorithm, keyBits) {
  const lower = String(pkAlgorithm || "").toLowerCase();
  if (lower === "rsa") {
    return { algorithmName: "RSA", pqcStatus: PQC_STATUS.VULNERABLE, primitive: "signature" };
  }
  if (lower === "dsa") {
    return { algorithmName: "DSA", pqcStatus: PQC_STATUS.VULNERABLE, primitive: "signature" };
  }
  if (lower === "ec" || lower === "ecdsa") {
    let name = "ECDSA";
    if (keyBits === 256) name = "ECDSA-P256";
    else if (keyBits === 384) name = "ECDSA-P384";
    else if (keyBits === 521) name = "ECDSA-P521";
    return { algorithmName: name, pqcStatus: PQC_STATUS.VULNERABLE, primitive: "signature" };
  }
  if (lower === "ed25519" || lower === "ed448") {
    return { algorithmName: pkAlgorithm, pqcStatus: PQC_STATUS.VULNERABLE, primitive: "signature" };
  }
  if (
    lower.includes("ml-dsa") ||
    lower.includes("mldsa") ||
    lower.includes("slh-dsa") ||
    lower.includes("slhdsa") ||
    lower.includes("fn-dsa") ||
    lower.includes("fndsa") ||
    lower.includes("falcon") ||
    lower.includes("xmss") ||
    lower === "lms" ||
    lower.startsWith("lms-") ||
    lower === "hss" ||
    lower.startsWith("hss-")
  ) {
    return { algorithmName: pkAlgorithm, pqcStatus: PQC_STATUS.RESISTANT, primitive: "signature" };
  }
  return {
    algorithmName: pkAlgorithm || "Unknown",
    pqcStatus: PQC_STATUS.UNKNOWN,
    primitive: "signature",
  };
}

/**
 * Mirrors src/scoring.rs::algo_vuln_score
 */
export function algoVulnScore({ algorithmName, pqcStatus, keyBits = null, signatureAlgorithm = "" }) {
  if (pqcStatus === PQC_STATUS.HYBRID) return 5;
  if (pqcStatus === PQC_STATUS.RESISTANT) return 1;
  if (pqcStatus === PQC_STATUS.SYMMETRIC_OK) return 0;

  const algo = normaliseAlgorithm(algorithmName);
  const sig = normaliseAlgorithm(signatureAlgorithm);

  // Check if either the key algorithm OR signature algorithm is classically broken.
  const isBrokenName = (s) =>
    s.includes("md5") ||
    s.includes("md4") ||
    s.includes("md2") ||
    s.includes("sha-0") ||
    s.includes("sha0") ||
    containsSha1(s) ||
    s.includes("rc4") ||
    s.includes("rc2") ||
    s.includes("blowfish") ||
    s.includes("3des") ||
    s.includes("des-") ||
    s === "des" ||
    s === "none";

  if (
    isBrokenName(algo) ||
    isBrokenName(sig) ||
    (algo.includes("rsa") && keyBits !== null && keyBits <= 1024) ||
    (algo.includes("dsa") &&
      !algo.includes("ecdsa") &&
      !algo.includes("eddsa") &&
      !algo.includes("ml-dsa") &&
      !algo.includes("mldsa") &&
      !algo.includes("slh-dsa") &&
      !algo.includes("slhdsa") &&
      !algo.includes("fn-dsa") &&
      !algo.includes("fndsa") &&
      keyBits !== null &&
      keyBits <= 1024)
  ) {
    return 10;
  }

  // PQ/T hybrids must be checked before classical P-256/P-384/X25519 checks.
  if (
    algo.includes("x25519mlkem") ||
    algo.includes("mlkem768x25519") ||
    algo.includes("secp256r1mlkem") ||
    algo.includes("secp384r1mlkem") ||
    algo.includes("x25519kyber") ||
    algo.includes("sntrup761") ||
    algo.includes("x-wing") ||
    algo.includes("xwing") ||
    (algo.includes("mlkem") && (algo.includes("x25519") || algo.includes("p256") || algo.includes("p384"))) ||
    (algo.includes("ml-kem") && algo.includes("hybrid"))
  ) {
    return 5;
  }

  // PQC-ready primitives by name
  if (
    algo.startsWith("ml-kem") ||
    algo.startsWith("mlkem") ||
    algo.startsWith("kyber") ||
    algo.startsWith("ml-dsa") ||
    algo.startsWith("mldsa") ||
    algo.startsWith("dilithium") ||
    algo.startsWith("slh-dsa") ||
    algo.startsWith("slhdsa") ||
    algo.startsWith("sphincs") ||
    algo.startsWith("fn-dsa") ||
    algo.startsWith("fndsa") ||
    algo.includes("falcon") ||
    algo.startsWith("hqc") ||
    algo.startsWith("xmss") ||
    algo === "lms" ||
    algo.startsWith("lms-") ||
    algo === "hss" ||
    algo.startsWith("hss-")
  ) {
    return 1;
  }

  // RSA-2048, ECDSA P-256, DH-2048, ECDH P-256
  if (
    (algo.includes("rsa") && keyBits === 2048) ||
    algo.includes("ecdsa-p256") ||
    algo.includes("ecdsa-p-256") ||
    algo === "p-256" ||
    (algo.includes("ecdsa") && algo.includes("256")) ||
    (algo.includes("ecdh") && algo.includes("256")) ||
    (algo === "dh" && keyBits === 2048) ||
    (algo.includes("dh-") && keyBits === 2048)
  ) {
    return 9;
  }

  // RSA-3072, RSA-4096, ECDSA P-384, ECDSA P-521
  if (
    (algo.includes("rsa") && (keyBits === 3072 || keyBits === 4096 || keyBits === 8192)) ||
    algo.includes("p-384") ||
    algo.includes("p384") ||
    algo.includes("p-521") ||
    algo.includes("p521") ||
    (algo.includes("ecdsa") && (algo.includes("384") || algo.includes("521")))
  ) {
    return 8;
  }

  // Asymmetric fallback
  if (
    algo.includes("rsa") ||
    algo.includes("ecdsa") ||
    algo.includes("ecdh") ||
    algo.includes("dh") ||
    algo.includes("dsa") ||
    algo.includes("ed25519") ||
    algo.includes("ed448") ||
    algo.includes("x25519") ||
    algo.includes("x448")
  ) {
    if (algo.includes("ed25519") || algo.includes("x25519") || algo.includes("ed448") || algo.includes("x448")) {
      return 8;
    }
    return 9;
  }

  return ALGO_UNKNOWN_DEFAULT;
}

export function dataSensScore(classification) {
  switch (classification) {
    case "TOP_SECRET":
      return 10;
    case "SECRET":
      return 8;
    case "PROTECTED":
      return 6;
    case "OFFICIAL_SENSITIVE":
      return 4;
    case "OFFICIAL":
      return 2;
    case "UNOFFICIAL":
    default:
      return 0;
  }
}

export function hndlScore(retentionYears) {
  if (retentionYears === null || retentionYears === undefined || Number.isNaN(Number(retentionYears))) {
    return HNDL_NO_HORIZON_DEFAULT;
  }
  const y = Number(retentionYears);
  if (y >= 15) return 10;
  if (y >= 10) return 8;
  if (y >= 5) return 6;
  if (y >= 2) return 3;
  return 0;
}

export function systemCritScore(criticality, isSoci = false) {
  if (criticality === "mission_critical" || isSoci) return 10;
  if (criticality === "essential") return 7;
  if (criticality === "standard") return 4;
  if (criticality === "low") return 1;
  return 4;
}

export function migDiffScore(difficulty = "medium") {
  switch (difficulty) {
    case "hardware_locked":
      return 10;
    case "high":
      return 8;
    case "medium":
      return 6;
    case "low":
      return 3;
    case "trivial":
      return 1;
    default:
      return 6;
  }
}

export function computePriority(algoVuln, hndl, dataSens, sysCrit, migDiff) {
  // 32-bit arithmetic, as in src/scoring.rs: doubles round ties differently
  // and can change the triage tier.
  const f32 = Math.fround;
  const raw = [
    [algoVuln, 0.3],
    [hndl, 0.3],
    [dataSens, 0.15],
    [sysCrit, 0.15],
    [migDiff, 0.1],
  ].reduce((sum, [score, weight]) => f32(sum + f32(score * f32(weight))), 0);
  return Math.round(f32(raw * 10)) / 10;
}

export function triageTier(priorityVal, migDiff, algoVuln) {
  if ((priorityVal >= 7.0 || algoVuln >= CLASSICALLY_BROKEN) && migDiff <= 6) {
    return 1;
  }
  if (priorityVal >= 6.0 || (migDiff >= 7 && algoVuln >= 8)) {
    return 2;
  }
  if (algoVuln >= 7) {
    return 3;
  }
  return 4;
}

export function recommendedCertificateAction(tier, algoVuln, expired = false) {
  // A certificate that has expired is not waiting for a milestone.
  if (expired) return "Expired: retire it, or reissue it now";
  if (algoVuln >= CLASSICALLY_BROKEN) {
    return "Reissue now: signature or key is classically broken; use ML-DSA-65, or RSA-3072+ with SHA-256 as an interim";
  }
  switch (tier) {
    case 1:
      return "Reissue with ML-DSA-65 before end of 2028";
    case 2:
      return "Plan certificate reissuance with ML-DSA before end of 2028";
    case 3:
      return "Track certificate for replacement during the 2029 to 2030 rollout window";
    default:
      return "Monitor; reassess if classification or retention changes";
  }
}

/**
 * Score a parsed X.509 certificate under the ASD LATICE rubric.
 */
export function scoreCertificate(cert, context = {}) {
  const {
    classification = "OFFICIAL",
    criticality = "standard",
    isSoci = false,
    retentionYears = 5,
    migrationDifficulty = "low",
  } = context;

  const classified = classifyPublicKey(cert.publicKeyAlgorithm, cert.publicKeyBits);
  // A post-quantum key under a classical signature is still forgeable
  // (mirrors src/scanners/mod.rs::certificate_pqc_status).
  if (
    classified.pqcStatus === PQC_STATUS.RESISTANT &&
    /rsa|ecdsa|dsa-with|ed25519|ed448/i.test(cert.signatureAlgorithm || "")
  ) {
    classified.pqcStatus = PQC_STATUS.VULNERABLE;
    classified.algorithmName = cert.signatureAlgorithm;
  }
  const algoVuln = algoVulnScore({
    algorithmName: classified.algorithmName,
    pqcStatus: classified.pqcStatus,
    keyBits: cert.publicKeyBits,
    signatureAlgorithm: cert.signatureAlgorithm,
  });

  const dataSens = dataSensScore(classification);
  const hndl = hndlScore(retentionYears);
  const sysCrit = systemCritScore(criticality, isSoci);
  const migDiff = migDiffScore(migrationDifficulty);
  const priority = computePriority(algoVuln, hndl, dataSens, sysCrit, migDiff);
  const tier = triageTier(priority, migDiff, algoVuln);
  const recommendedAction = recommendedCertificateAction(
    tier,
    algoVuln,
    cert.notAfterUnix != null && cert.notAfterUnix < Date.now() / 1000
  );

  const keyLabel = cert.publicKeyCurve
    ? `${cert.publicKeyAlgorithm} (${cert.publicKeyCurve})`
    : cert.publicKeyBits
      ? `${cert.publicKeyAlgorithm}-${cert.publicKeyBits}`
      : cert.publicKeyAlgorithm || "Unknown";

  return {
    algorithmName: classified.algorithmName,
    keyLabel,
    pqcStatus: classified.pqcStatus,
    classicallyBroken: algoVuln >= CLASSICALLY_BROKEN,
    scores: {
      algorithmVulnerability: algoVuln,
      dataSensitivity: dataSens,
      harvestNowDecryptLater: hndl,
      systemCriticality: sysCrit,
      migrationDifficulty: migDiff,
      priority,
      triageTier: tier,
    },
    recommendedAction,
  };
}
