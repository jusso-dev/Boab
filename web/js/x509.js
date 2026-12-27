// Pure JavaScript ASN.1 DER and X.509 v1/v3 certificate parser.
// Zero external dependencies. Runs identically in modern browsers and Node.js.
// Security invariant: private key PEM blocks are actively stripped and never
// parsed, retained, or logged.

const OID_NAMES = {
  // Public key algorithms
  "1.2.840.113549.1.1.1": "RSA",
  "1.2.840.113549.1.1.10": "RSASSA-PSS",
  "1.2.840.10045.2.1": "EC",
  "1.2.840.10040.4.1": "DSA",
  "1.3.101.110": "X25519",
  "1.3.101.111": "X448",
  "1.3.101.112": "Ed25519",
  "1.3.101.113": "Ed448",

  // NIST FIPS 204 / 205 post-quantum signature OIDs
  "2.16.840.1.101.3.4.3.17": "ML-DSA-44",
  "2.16.840.1.101.3.4.3.18": "ML-DSA-65",
  "2.16.840.1.101.3.4.3.19": "ML-DSA-87",
  "2.16.840.1.101.3.4.3.20": "SLH-DSA-SHA2-128s",
  "2.16.840.1.101.3.4.3.21": "SLH-DSA-SHA2-128f",
  "2.16.840.1.101.3.4.3.22": "SLH-DSA-SHA2-192s",
  "2.16.840.1.101.3.4.3.23": "SLH-DSA-SHA2-192f",
  "2.16.840.1.101.3.4.3.24": "SLH-DSA-SHA2-256s",
  "2.16.840.1.101.3.4.3.25": "SLH-DSA-SHA2-256f",
  "2.16.840.1.101.3.4.3.26": "SLH-DSA-SHAKE-128s",
  "2.16.840.1.101.3.4.3.27": "SLH-DSA-SHAKE-128f",
  "2.16.840.1.101.3.4.3.28": "SLH-DSA-SHAKE-192s",
  "2.16.840.1.101.3.4.3.29": "SLH-DSA-SHAKE-192f",
  "2.16.840.1.101.3.4.3.30": "SLH-DSA-SHAKE-256s",
  "2.16.840.1.101.3.4.3.31": "SLH-DSA-SHAKE-256f",
  "2.16.840.1.101.3.4.4.1": "ML-KEM-512",
  "2.16.840.1.101.3.4.4.2": "ML-KEM-768",
  "2.16.840.1.101.3.4.4.3": "ML-KEM-1024",
  "1.2.840.113549.1.9.16.3.17": "HSS-LMS",
  "1.3.6.1.5.5.7.6.34": "XMSS",
  "1.2.156.10197.1.301": "SM2",

  // Signature algorithms
  "1.2.840.113549.1.1.2": "md2WithRSAEncryption",
  "1.2.840.113549.1.1.4": "md5WithRSAEncryption",
  "1.2.840.113549.1.1.5": "sha1WithRSAEncryption",
  "1.2.840.113549.1.1.11": "sha256WithRSAEncryption",
  "1.2.840.113549.1.1.12": "sha384WithRSAEncryption",
  "1.2.840.113549.1.1.13": "sha512WithRSAEncryption",
  "1.2.840.113549.1.1.14": "sha224WithRSAEncryption",
  "1.2.840.10045.4.1": "ecdsa-with-SHA1",
  "1.2.840.10045.4.3.1": "ecdsa-with-SHA224",
  "1.2.840.10045.4.3.2": "ecdsa-with-SHA256",
  "1.2.840.10045.4.3.3": "ecdsa-with-SHA384",
  "1.2.840.10045.4.3.4": "ecdsa-with-SHA512",
  "1.2.840.10040.4.3": "dsa-with-SHA1",
  "2.16.840.1.101.3.4.3.1": "dsa-with-SHA224",
  "2.16.840.1.101.3.4.3.2": "dsa-with-SHA256",
  "2.16.840.1.101.3.4.3.3": "dsa-with-SHA384",
  "2.16.840.1.101.3.4.3.4": "dsa-with-SHA512",
  "2.16.840.1.101.3.4.3.9": "ecdsa-with-SHA3-224",
  "2.16.840.1.101.3.4.3.10": "ecdsa-with-SHA3-256",
  "2.16.840.1.101.3.4.3.11": "ecdsa-with-SHA3-384",
  "2.16.840.1.101.3.4.3.12": "ecdsa-with-SHA3-512",
  "2.16.840.1.101.3.4.3.13": "rsa-with-SHA3-224",
  "2.16.840.1.101.3.4.3.14": "rsa-with-SHA3-256",
  "2.16.840.1.101.3.4.3.15": "rsa-with-SHA3-384",
  "2.16.840.1.101.3.4.3.16": "rsa-with-SHA3-512",
  "1.2.156.10197.1.501": "SM2-with-SM3",
};

const CURVE_OIDS = {
  "1.2.840.10045.3.1.7": { name: "P-256", bits: 256 },
  "1.3.132.0.34": { name: "P-384", bits: 384 },
  "1.3.132.0.35": { name: "P-521", bits: 521 },
  "1.3.132.0.10": { name: "secp256k1", bits: 256 },
  "1.2.840.10045.3.1.1": { name: "P-192", bits: 192 },
  "1.3.132.0.33": { name: "P-224", bits: 224 },
  "1.3.36.3.3.2.8.1.1.7": { name: "brainpoolP256r1", bits: 256 },
  "1.3.36.3.3.2.8.1.1.11": { name: "brainpoolP384r1", bits: 384 },
  "1.3.36.3.3.2.8.1.1.13": { name: "brainpoolP512r1", bits: 512 },
  "1.2.156.10197.1.301": { name: "SM2", bits: 256 },
};

const DN_ATTR_OIDS = {
  "2.5.4.3": "CN",
  "2.5.4.6": "C",
  "2.5.4.7": "L",
  "2.5.4.8": "ST",
  "2.5.4.10": "O",
  "2.5.4.11": "OU",
  "2.5.4.5": "serialNumber",
  "1.2.840.113549.1.9.1": "emailAddress",
  "0.9.2342.19200300.100.1.25": "DC",
};

const EXT_SAN_OID = "2.5.29.17";
const EXT_BASIC_CONSTRAINTS_OID = "2.5.29.19";

const textDecoder = new TextDecoder("utf-8", { fatal: false });
const latin1Decoder = new TextDecoder("latin1");

export function base64ToBytes(b64) {
  const clean = b64.replace(/[\r\n\s]/g, "");
  if (typeof Buffer !== "undefined") {
    return new Uint8Array(Buffer.from(clean, "base64"));
  }
  const bin = atob(clean);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    out[i] = bin.charCodeAt(i);
  }
  return out;
}

export function bytesToHex(bytes) {
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

export async function sha256Hex(bytes) {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    throw new Error("WebCrypto subtle API unavailable");
  }
  const digest = await subtle.digest("SHA-256", bytes);
  return bytesToHex(new Uint8Array(digest));
}

/**
 * Decode a single ASN.1 DER TLV node starting at `offset` within `end`.
 */
export function parseAsn1(bytes, offset = 0, end = bytes.length) {
  if (offset >= end) {
    throw new Error(`ASN.1 unexpected end of input at offset ${offset}`);
  }
  const start = offset;
  const tagByte = bytes[offset++];
  const tagClass = (tagByte & 0xc0) >> 6; // 0=universal, 1=app, 2=context, 3=private
  const constructed = (tagByte & 0x20) !== 0;
  let tagNumber = tagByte & 0x1f;
  if (tagNumber === 0x1f) {
    tagNumber = 0;
    let b;
    let guard = 0;
    do {
      if (offset >= end || guard++ > 6) {
        throw new Error("ASN.1 malformed high-tag number");
      }
      b = bytes[offset++];
      tagNumber = (tagNumber << 7) | (b & 0x7f);
    } while ((b & 0x80) !== 0);
  }

  if (offset >= end) {
    throw new Error("ASN.1 missing length byte");
  }
  const lenByte = bytes[offset++];
  let length;
  if (lenByte < 0x80) {
    length = lenByte;
  } else if (lenByte === 0x80) {
    throw new Error("ASN.1 indefinite length is not supported in DER");
  } else {
    const numOctets = lenByte & 0x7f;
    if (numOctets > 4 || offset + numOctets > end) {
      throw new Error("ASN.1 invalid length encoding");
    }
    length = 0;
    for (let i = 0; i < numOctets; i++) {
      length = length * 256 + bytes[offset++];
    }
  }

  const valueStart = offset;
  const valueEnd = valueStart + length;
  if (valueEnd > end) {
    throw new Error(
      `ASN.1 element length ${length} exceeds bounds (${end - valueStart} remaining)`
    );
  }

  let children = null;
  if (constructed) {
    children = [];
    let pos = valueStart;
    while (pos < valueEnd) {
      const child = parseAsn1(bytes, pos, valueEnd);
      children.push(child);
      pos = child.end;
    }
  }

  return {
    tagByte,
    tagClass,
    constructed,
    tagNumber,
    start,
    valueStart,
    valueEnd,
    end: valueEnd,
    length,
    children,
  };
}

function decodeOid(bytes, node) {
  if (node.length === 0) return "";
  const first = bytes[node.valueStart];
  const arcs = [Math.floor(first / 40), first % 40];
  let val = 0;
  for (let i = node.valueStart + 1; i < node.valueEnd; i++) {
    const b = bytes[i];
    val = val * 128 + (b & 0x7f);
    if ((b & 0x80) === 0) {
      arcs.push(val);
      val = 0;
    }
  }
  return arcs.join(".");
}

function decodeString(bytes, node) {
  const slice = bytes.subarray(node.valueStart, node.valueEnd);
  if (node.tagNumber === 30) {
    // BMPString (UTF-16BE)
    let out = "";
    for (let i = 0; i + 1 < slice.length; i += 2) {
      out += String.fromCharCode((slice[i] << 8) | slice[i + 1]);
    }
    return out;
  }
  if (node.tagNumber === 12) {
    return textDecoder.decode(slice);
  }
  return latin1Decoder.decode(slice);
}

function decodeTime(bytes, node) {
  const str = latin1Decoder.decode(bytes.subarray(node.valueStart, node.valueEnd)).trim();
  // UTCTime (tag 23): YYMMDDHHMMSSZ
  // GeneralizedTime (tag 24): YYYYMMDDHHMMSSZ
  let year, month, day, hour, minute, second;
  if (node.tagNumber === 23) {
    const m = /^(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})?Z$/.exec(str);
    if (!m) return null;
    const yy = parseInt(m[1], 10);
    year = yy >= 50 ? 1900 + yy : 2000 + yy;
    month = parseInt(m[2], 10);
    day = parseInt(m[3], 10);
    hour = parseInt(m[4], 10);
    minute = parseInt(m[5], 10);
    second = m[6] ? parseInt(m[6], 10) : 0;
  } else if (node.tagNumber === 24) {
    const m = /^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})?(?:\.\d+)?Z$/.exec(str);
    if (!m) return null;
    year = parseInt(m[1], 10);
    month = parseInt(m[2], 10);
    day = parseInt(m[3], 10);
    hour = parseInt(m[4], 10);
    minute = parseInt(m[5], 10);
    second = m[6] ? parseInt(m[6], 10) : 0;
  } else {
    return null;
  }
  return new Date(Date.UTC(year, month - 1, day, hour, minute, second));
}

function decodeName(bytes, nameNode) {
  const parts = [];
  const attrs = {};
  for (const rdn of nameNode.children || []) {
    for (const atv of rdn.children || []) {
      const kids = atv.children || [];
      if (kids.length < 2) continue;
      const oid = decodeOid(bytes, kids[0]);
      const label = DN_ATTR_OIDS[oid] || oid;
      const value = decodeString(bytes, kids[1]);
      parts.push(`${label}=${value}`);
      if (!attrs[label]) {
        attrs[label] = value;
      }
    }
  }
  return {
    full: parts.join(", "),
    cn: attrs.CN || null,
    o: attrs.O || null,
    ou: attrs.OU || null,
    c: attrs.C || null,
    attrs,
  };
}

function integerBitLength(bytes, intNode) {
  let start = intNode.valueStart;
  const end = intNode.valueEnd;
  while (start < end && bytes[start] === 0x00) {
    start++;
  }
  if (start >= end) return 0;
  const msb = bytes[start];
  const leadingBits = 32 - Math.clz32(msb);
  return (end - start - 1) * 8 + leadingBits;
}

function decodeSubjectPublicKeyInfo(bytes, spkiNode) {
  const kids = spkiNode.children || [];
  if (kids.length < 2) {
    return { algorithm: "Unknown", bits: null, curve: null, oid: "" };
  }
  const algSeq = kids[0].children || [];
  const algOid = algSeq.length > 0 ? decodeOid(bytes, algSeq[0]) : "";
  const algParam = algSeq.length > 1 ? algSeq[1] : null;
  const bitString = kids[1];

  const algName = OID_NAMES[algOid] || algOid || "Unknown";

  // Bit string payload skips the 1st byte (unused-bits count).
  const keyStart = bitString.valueStart + 1;
  const keyEnd = bitString.valueEnd;

  if (algName === "RSA" || algName === "RSASSA-PSS") {
    let bits = null;
    try {
      const rsaKey = parseAsn1(bytes, keyStart, keyEnd);
      if (rsaKey.children && rsaKey.children.length >= 1) {
        bits = integerBitLength(bytes, rsaKey.children[0]);
      }
    } catch {
      bits = null;
    }
    return { algorithm: "RSA", bits, curve: null, oid: algOid };
  }

  if (algName === "EC") {
    let curve = null;
    let bits = null;
    if (algParam && algParam.tagClass === 0 && algParam.tagNumber === 6) {
      const curveOid = decodeOid(bytes, algParam);
      const info = CURVE_OIDS[curveOid];
      if (info) {
        curve = info.name;
        bits = info.bits;
      } else {
        curve = curveOid;
      }
    }
    return { algorithm: "EC", bits, curve, oid: algOid };
  }

  if (algName === "DSA") {
    let bits = null;
    if (algParam && algParam.children && algParam.children.length >= 1) {
      bits = integerBitLength(bytes, algParam.children[0]);
    }
    return { algorithm: "DSA", bits, curve: null, oid: algOid };
  }

  if (algName === "Ed25519") {
    return { algorithm: "Ed25519", bits: 256, curve: "Ed25519", oid: algOid };
  }
  if (algName === "Ed448") {
    return { algorithm: "Ed448", bits: 456, curve: "Ed448", oid: algOid };
  }
  if (algName === "X25519") {
    return { algorithm: "X25519", bits: 256, curve: "X25519", oid: algOid };
  }
  if (algName === "X448") {
    return { algorithm: "X448", bits: 448, curve: "X448", oid: algOid };
  }

  return { algorithm: algName, bits: null, curve: null, oid: algOid };
}

function decodeExtensions(bytes, extsContainer) {
  const sans = [];
  let isCa = false;
  const seq = extsContainer.children?.[0];
  if (!seq || !seq.children) {
    return { sans, isCa };
  }

  for (const ext of seq.children) {
    const kids = ext.children || [];
    if (kids.length < 2) continue;
    const oid = decodeOid(bytes, kids[0]);
    // Optional critical boolean sits at index 1 if present
    const extnValueNode = kids[kids.length - 1];
    if (extnValueNode.tagClass !== 0 || extnValueNode.tagNumber !== 4) {
      continue;
    }

    if (oid === EXT_SAN_OID) {
      try {
        const sanSeq = parseAsn1(bytes, extnValueNode.valueStart, extnValueNode.valueEnd);
        for (const gn of sanSeq.children || []) {
          if (gn.tagClass === 2 && gn.tagNumber === 2) {
            // dNSName [2] IA5String
            const dns = latin1Decoder
              .decode(bytes.subarray(gn.valueStart, gn.valueEnd))
              .trim()
              .toLowerCase();
            if (dns) sans.push(dns);
          } else if (gn.tagClass === 2 && gn.tagNumber === 7) {
            // iPAddress [7] OCTET STRING
            const ipBytes = bytes.subarray(gn.valueStart, gn.valueEnd);
            if (ipBytes.length === 4) {
              sans.push(Array.from(ipBytes).join("."));
            } else if (ipBytes.length === 16) {
              const groups = [];
              for (let i = 0; i < 16; i += 2) {
                groups.push(((ipBytes[i] << 8) | ipBytes[i + 1]).toString(16));
              }
              sans.push(groups.join(":"));
            }
          }
        }
      } catch {
        // Ignore malformed SAN extension
      }
    } else if (oid === EXT_BASIC_CONSTRAINTS_OID) {
      try {
        const bc = parseAsn1(bytes, extnValueNode.valueStart, extnValueNode.valueEnd);
        const first = bc.children?.[0];
        if (first && first.tagClass === 0 && first.tagNumber === 1) {
          isCa = bytes[first.valueStart] !== 0;
        }
      } catch {
        // Ignore malformed BasicConstraints
      }
    }
  }

  return { sans: Array.from(new Set(sans)), isCa };
}

/**
 * Parse a DER-encoded X.509 certificate into a structured Boab certificate object.
 */
export async function parseX509Der(derBytes, source = "der") {
  const bytes = derBytes instanceof Uint8Array ? derBytes : new Uint8Array(derBytes);
  const root = parseAsn1(bytes, 0, bytes.length);
  if (root.tagClass !== 0 || root.tagNumber !== 16 || !root.children || root.children.length < 2) {
    throw new Error("Invalid X.509 certificate: outer SEQUENCE expected");
  }

  const tbs = root.children[0];
  const sigAlgNode = root.children[1];
  const tbsKids = tbs.children || [];
  if (tbsKids.length < 6) {
    throw new Error("Invalid X.509 certificate: truncated TBSCertificate");
  }

  let idx = 0;
  let version = 1;
  // Optional [0] EXPLICIT version
  if (tbsKids[0].tagClass === 2 && tbsKids[0].tagNumber === 0) {
    const verNode = tbsKids[0].children?.[0];
    if (verNode && verNode.length >= 1) {
      version = bytes[verNode.valueStart] + 1;
    }
    idx = 1;
  }

  const serialNode = tbsKids[idx++];
  const tbsSigNode = tbsKids[idx++];
  const issuerNode = tbsKids[idx++];
  const validityNode = tbsKids[idx++];
  const subjectNode = tbsKids[idx++];
  const spkiNode = tbsKids[idx++];

  const serialHex = bytesToHex(bytes.subarray(serialNode.valueStart, serialNode.valueEnd));

  const sigOidNode = (sigAlgNode.children?.[0]) || (tbsSigNode.children?.[0]);
  const signatureAlgorithmOid = sigOidNode ? decodeOid(bytes, sigOidNode) : "";
  const signatureAlgorithm = OID_NAMES[signatureAlgorithmOid] || signatureAlgorithmOid || "unknown";

  const issuer = decodeName(bytes, issuerNode);
  const subject = decodeName(bytes, subjectNode);

  const valKids = validityNode.children || [];
  const notBefore = valKids[0] ? decodeTime(bytes, valKids[0]) : null;
  const notAfter = valKids[1] ? decodeTime(bytes, valKids[1]) : null;

  const publicKey = decodeSubjectPublicKeyInfo(bytes, spkiNode);

  let sans = [];
  let isCa = false;
  for (let i = idx; i < tbsKids.length; i++) {
    const field = tbsKids[i];
    if (field.tagClass === 2 && field.tagNumber === 3) {
      const ext = decodeExtensions(bytes, field);
      sans = ext.sans;
      isCa = ext.isCa;
    }
  }

  // Fallback to CN when SANs are absent
  if (sans.length === 0 && subject.cn && subject.cn.includes(".")) {
    sans = [subject.cn.toLowerCase()];
  }

  const fingerprintSha256 = await sha256Hex(bytes);

  return {
    source,
    version,
    serialHex,
    fingerprintSha256,
    subject: subject.full,
    subjectCn: subject.cn || sans[0] || "(unnamed)",
    issuer: issuer.full,
    issuerCn: issuer.cn || issuer.o || issuer.full || "Unknown CA",
    issuerOrg: issuer.o || issuer.cn || "Unknown CA",
    notBefore: notBefore ? notBefore.toISOString() : null,
    notAfter: notAfter ? notAfter.toISOString() : null,
    notBeforeUnix: notBefore ? Math.floor(notBefore.getTime() / 1000) : null,
    notAfterUnix: notAfter ? Math.floor(notAfter.getTime() / 1000) : null,
    publicKeyAlgorithm: publicKey.algorithm,
    publicKeyBits: publicKey.bits,
    publicKeyCurve: publicKey.curve,
    publicKeyOid: publicKey.oid,
    signatureAlgorithm,
    signatureAlgorithmOid,
    sans,
    isCa,
  };
}

/**
 * Remove private key blocks (including hyphenated PQC headers such as ML-DSA,
 * PGP private key blocks, truncated blocks without an END line, and age secret
 * keys) so key material is never parsed, stored, or logged.
 */
export function stripPrivateKeys(pemText) {
  return pemText
    .replace(
      /-----BEGIN [A-Z0-9 -]*PRIVATE KEY(?: BLOCK)?-----[\s\S]*?(?:-----END [A-Z0-9 -]*PRIVATE KEY(?: BLOCK)?-----|(?=-----BEGIN )|$)/g,
      ""
    )
    .replace(/AGE-SECRET-KEY-1[A-Z0-9]{16,}/g, "");
}

/**
 * Extract all `-----BEGIN CERTIFICATE-----` blocks from PEM text.
 * Actively strips and detects private key blocks so key material is never
 * parsed, stored, or logged.
 */
export async function parsePemCertificates(pemText, source = "pem") {
  const privateKeyDetected =
    /-----BEGIN [A-Z0-9 -]*PRIVATE KEY(?: BLOCK)?-----/.test(pemText) ||
    /AGE-SECRET-KEY-1[A-Z0-9]{16,}/.test(pemText);
  // Strip any private key blocks immediately before further processing.
  const sanitised = stripPrivateKeys(pemText);

  const re = /-----BEGIN CERTIFICATE-----([\s\S]*?)-----END CERTIFICATE-----/g;
  const certs = [];
  const errors = [];
  let match;
  let index = 0;

  while ((match = re.exec(sanitised)) !== null) {
    index++;
    try {
      const der = base64ToBytes(match[1]);
      const parsed = await parseX509Der(der, `${source}#${index}`);
      certs.push(parsed);
    } catch (err) {
      errors.push(`Certificate block #${index}: ${err.message}`);
    }
  }

  return { certs, errors, privateKeyDetected };
}
