//! Per-language regex packs for the codebase scanner.

use once_cell::sync::Lazy;
use regex::Regex;

use crate::model::asset::PqcStatus;
use crate::model::finding::Confidence;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Language {
    Rust,
    Go,
    Python,
    JavaScript,
    Java,
    DotNet,
    Generic,
}

/// File extensions and the language whose library patterns apply to them.
/// `Generic` files are searched for algorithm names only.
pub const LANGUAGE_EXTENSIONS: &[(&str, Language)] = &[
    ("rs", Language::Rust),
    ("go", Language::Go),
    ("py", Language::Python),
    ("js", Language::JavaScript),
    ("mjs", Language::JavaScript),
    ("cjs", Language::JavaScript),
    ("ts", Language::JavaScript),
    ("tsx", Language::JavaScript),
    ("jsx", Language::JavaScript),
    ("java", Language::Java),
    ("kt", Language::Java),
    ("kts", Language::Java),
    ("cs", Language::DotNet),
    ("vb", Language::DotNet),
    ("fs", Language::DotNet),
];

impl Language {
    pub fn from_path(path: &std::path::Path) -> Option<Self> {
        let ext = path
            .extension()
            .and_then(|s| s.to_str())?
            .to_ascii_lowercase();
        LANGUAGE_EXTENSIONS
            .iter()
            .find(|(e, _)| *e == ext)
            .map(|(_, language)| *language)
    }
}

/// A matchable pattern with the algorithm it represents.
#[derive(Debug, Clone)]
pub struct AlgorithmPattern {
    pub regex: Regex,
    pub algorithm_name: &'static str,
    pub pqc_status: PqcStatus,
    pub confidence: Confidence,
    pub primitive: Option<&'static str>,
    pub key_size_bits: Option<u32>,
}

fn rx(s: &str) -> Regex {
    Regex::new(s).expect("invalid built-in regex")
}

/// Patterns shared across every language (algorithm names in literal strings).
pub static GENERIC: Lazy<Vec<AlgorithmPattern>> = Lazy::new(|| {
    vec![
        // Broken hashes.
        AlgorithmPattern {
            regex: rx(r#"(?i)\bMD5\b"#),
            algorithm_name: "MD5",
            pqc_status: PqcStatus::Vulnerable,
            confidence: Confidence::High,
            primitive: Some("hash"),
            key_size_bits: None,
        },
        AlgorithmPattern {
            regex: rx(r#"(?i)\bSHA[-_]?1\b"#),
            algorithm_name: "SHA-1",
            pqc_status: PqcStatus::Vulnerable,
            confidence: Confidence::High,
            primitive: Some("hash"),
            key_size_bits: None,
        },
        // RSA sizes.
        AlgorithmPattern {
            regex: rx(r#"(?i)\bRSA[-_]?1024\b"#),
            algorithm_name: "RSA",
            pqc_status: PqcStatus::Vulnerable,
            confidence: Confidence::High,
            primitive: Some("signature"),
            key_size_bits: Some(1024),
        },
        AlgorithmPattern {
            regex: rx(r#"(?i)\bRSA[-_]?2048\b"#),
            algorithm_name: "RSA",
            pqc_status: PqcStatus::Vulnerable,
            confidence: Confidence::High,
            primitive: Some("signature"),
            key_size_bits: Some(2048),
        },
        AlgorithmPattern {
            regex: rx(r#"(?i)\bRSA[-_]?3072\b"#),
            algorithm_name: "RSA",
            pqc_status: PqcStatus::Vulnerable,
            confidence: Confidence::High,
            primitive: Some("signature"),
            key_size_bits: Some(3072),
        },
        AlgorithmPattern {
            regex: rx(r#"(?i)\bRSA[-_]?4096\b"#),
            algorithm_name: "RSA",
            pqc_status: PqcStatus::Vulnerable,
            confidence: Confidence::High,
            primitive: Some("signature"),
            key_size_bits: Some(4096),
        },
        // Elliptic.
        AlgorithmPattern {
            regex: rx(r#"(?i)\bECDSA[-_]?P[-_]?256\b"#),
            algorithm_name: "ECDSA-P-256",
            pqc_status: PqcStatus::Vulnerable,
            confidence: Confidence::High,
            primitive: Some("signature"),
            key_size_bits: Some(256),
        },
        AlgorithmPattern {
            regex: rx(r#"(?i)\bECDSA[-_]?P[-_]?384\b"#),
            algorithm_name: "ECDSA-P-384",
            pqc_status: PqcStatus::Vulnerable,
            confidence: Confidence::High,
            primitive: Some("signature"),
            key_size_bits: Some(384),
        },
        AlgorithmPattern {
            regex: rx(r#"(?i)\bECDSA[-_]?P[-_]?521\b"#),
            algorithm_name: "ECDSA-P-521",
            pqc_status: PqcStatus::Vulnerable,
            confidence: Confidence::High,
            primitive: Some("signature"),
            key_size_bits: Some(521),
        },
        AlgorithmPattern {
            regex: rx(r#"(?i)\bED25519\b"#),
            algorithm_name: "Ed25519",
            pqc_status: PqcStatus::Vulnerable,
            confidence: Confidence::High,
            primitive: Some("signature"),
            key_size_bits: Some(255),
        },
        AlgorithmPattern {
            regex: rx(r#"(?i)\bED448\b"#),
            algorithm_name: "Ed448",
            pqc_status: PqcStatus::Vulnerable,
            confidence: Confidence::High,
            primitive: Some("signature"),
            key_size_bits: Some(456),
        },
        AlgorithmPattern {
            regex: rx(r#"(?i)\bX25519\b"#),
            algorithm_name: "X25519",
            pqc_status: PqcStatus::Vulnerable,
            confidence: Confidence::High,
            primitive: Some("key_agreement"),
            key_size_bits: Some(255),
        },
        AlgorithmPattern {
            // Generated field arithmetic has variables called x448, so in lower
            // case it must be quoted, qualified or called.
            regex: rx(r#"\bX448\b|["'`/:.,=]x448\b|\bx448(?:::|["'`(.-])"#),
            algorithm_name: "X448",
            pqc_status: PqcStatus::Vulnerable,
            confidence: Confidence::High,
            primitive: Some("key_agreement"),
            key_size_bits: Some(448),
        },
        // DSA sizes.
        AlgorithmPattern {
            regex: rx(r#"(?i)\bDSA[-_]?1024\b"#),
            algorithm_name: "DSA",
            pqc_status: PqcStatus::Vulnerable,
            confidence: Confidence::High,
            primitive: Some("signature"),
            key_size_bits: Some(1024),
        },
        AlgorithmPattern {
            regex: rx(r#"(?i)\bDSA[-_]?2048\b"#),
            algorithm_name: "DSA",
            pqc_status: PqcStatus::Vulnerable,
            confidence: Confidence::High,
            primitive: Some("signature"),
            key_size_bits: Some(2048),
        },
        // Symmetric ok.
        AlgorithmPattern {
            regex: rx(r#"(?i)\bAES[-_]?256(?:[-_]?(?:GCM|CBC|CCM|CTR))?\b"#),
            algorithm_name: "AES-256",
            pqc_status: PqcStatus::SymmetricOk,
            confidence: Confidence::High,
            primitive: Some("block_cipher"),
            key_size_bits: Some(256),
        },
        AlgorithmPattern {
            regex: rx(r#"(?i)\bAES[-_]?128(?:[-_]?(?:GCM|CBC|CCM|CTR))?\b"#),
            algorithm_name: "AES-128",
            pqc_status: PqcStatus::SymmetricOk,
            confidence: Confidence::High,
            primitive: Some("block_cipher"),
            key_size_bits: Some(128),
        },
        AlgorithmPattern {
            regex: rx(r#"(?i)\bChaCha20(?:[-_]?Poly1305)?\b"#),
            algorithm_name: "ChaCha20-Poly1305",
            pqc_status: PqcStatus::SymmetricOk,
            confidence: Confidence::High,
            primitive: Some("stream_cipher"),
            key_size_bits: Some(256),
        },
        AlgorithmPattern {
            regex: rx(r#"(?i)\bSHA[-_]?256\b"#),
            algorithm_name: "SHA-256",
            pqc_status: PqcStatus::SymmetricOk,
            confidence: Confidence::High,
            primitive: Some("hash"),
            key_size_bits: None,
        },
        AlgorithmPattern {
            regex: rx(r#"(?i)\bSHA[-_]?384\b"#),
            algorithm_name: "SHA-384",
            pqc_status: PqcStatus::SymmetricOk,
            confidence: Confidence::High,
            primitive: Some("hash"),
            key_size_bits: None,
        },
        AlgorithmPattern {
            regex: rx(r#"(?i)\bSHA[-_]?512\b"#),
            algorithm_name: "SHA-512",
            pqc_status: PqcStatus::SymmetricOk,
            confidence: Confidence::High,
            primitive: Some("hash"),
            key_size_bits: None,
        },
        AlgorithmPattern {
            regex: rx(r#"(?i)\bSHA3[-_]?256\b"#),
            algorithm_name: "SHA3-256",
            pqc_status: PqcStatus::SymmetricOk,
            confidence: Confidence::High,
            primitive: Some("hash"),
            key_size_bits: None,
        },
        AlgorithmPattern {
            regex: rx(r#"(?i)\bSHA3[-_]?384\b"#),
            algorithm_name: "SHA3-384",
            pqc_status: PqcStatus::SymmetricOk,
            confidence: Confidence::High,
            primitive: Some("hash"),
            key_size_bits: None,
        },
        AlgorithmPattern {
            regex: rx(r#"(?i)\bSHA3[-_]?512\b"#),
            algorithm_name: "SHA3-512",
            pqc_status: PqcStatus::SymmetricOk,
            confidence: Confidence::High,
            primitive: Some("hash"),
            key_size_bits: None,
        },
        // PQC.
        AlgorithmPattern {
            regex: rx(r#"(?i)\bML[-_]?KEM[-_]?(?:512|768|1024)?\b"#),
            algorithm_name: "ML-KEM",
            pqc_status: PqcStatus::Resistant,
            confidence: Confidence::High,
            primitive: Some("kem"),
            key_size_bits: None,
        },
        AlgorithmPattern {
            regex: rx(r#"(?i)\bML[-_]?DSA[-_]?(?:44|65|87)?\b"#),
            algorithm_name: "ML-DSA",
            pqc_status: PqcStatus::Resistant,
            confidence: Confidence::High,
            primitive: Some("signature"),
            key_size_bits: None,
        },
        AlgorithmPattern {
            regex: rx(r#"(?i)\bSLH[-_]?DSA\b"#),
            algorithm_name: "SLH-DSA",
            pqc_status: PqcStatus::Resistant,
            confidence: Confidence::High,
            primitive: Some("signature"),
            key_size_bits: None,
        },
        AlgorithmPattern {
            regex: rx(r#"(?i)\bKyber(?:512|768|1024)?\b"#),
            algorithm_name: "Kyber",
            pqc_status: PqcStatus::Resistant,
            confidence: Confidence::High,
            primitive: Some("kem"),
            key_size_bits: None,
        },
        AlgorithmPattern {
            regex: rx(r#"(?i)\bDilithium[2-5]?\b"#),
            algorithm_name: "Dilithium",
            pqc_status: PqcStatus::Resistant,
            confidence: Confidence::High,
            primitive: Some("signature"),
            key_size_bits: None,
        },
        AlgorithmPattern {
            regex: rx(r#"(?i)\bXMSS\b"#),
            algorithm_name: "XMSS",
            pqc_status: PqcStatus::Resistant,
            confidence: Confidence::High,
            primitive: Some("signature"),
            key_size_bits: None,
        },
        AlgorithmPattern {
            regex: rx(r#"(?i)\bFN[-_]?DSA\b"#),
            algorithm_name: "FN-DSA",
            pqc_status: PqcStatus::Resistant,
            confidence: Confidence::High,
            primitive: Some("signature"),
            key_size_bits: None,
        },
        // Hybrid signal.
        AlgorithmPattern {
            regex: rx(r#"(?i)\bX25519MLKEM768\b"#),
            algorithm_name: "X25519MLKEM768",
            pqc_status: PqcStatus::Hybrid,
            confidence: Confidence::High,
            primitive: Some("kem"),
            key_size_bits: None,
        },
        AlgorithmPattern {
            regex: rx(r#"(?i)\bSecP256r1MLKEM768\b"#),
            algorithm_name: "SecP256r1MLKEM768",
            pqc_status: PqcStatus::Hybrid,
            confidence: Confidence::High,
            primitive: Some("kem"),
            key_size_bits: None,
        },
        AlgorithmPattern {
            regex: rx(r#"(?i)\bSecP384r1MLKEM1024\b"#),
            algorithm_name: "SecP384r1MLKEM1024",
            pqc_status: PqcStatus::Hybrid,
            confidence: Confidence::High,
            primitive: Some("kem"),
            key_size_bits: None,
        },
        // Other broken or weak primitives.
        AlgorithmPattern {
            regex: rx(r#"(?i)\b3DES\b|\bTripleDES\b|\bDES[-_]EDE3?\b"#),
            algorithm_name: "3DES",
            pqc_status: PqcStatus::Vulnerable,
            confidence: Confidence::High,
            primitive: Some("block_cipher"),
            key_size_bits: Some(168),
        },
        AlgorithmPattern {
            regex: rx(r#"(?i)\bRC4\b"#),
            algorithm_name: "RC4",
            pqc_status: PqcStatus::Vulnerable,
            confidence: Confidence::High,
            primitive: Some("stream_cipher"),
            key_size_bits: None,
        },
        // JWT alg tokens (often appear inside JSON or code).
        AlgorithmPattern {
            regex: rx(r#""alg"\s*:\s*"(?:RS|PS)(?:256|384|512)""#),
            algorithm_name: "RSA",
            pqc_status: PqcStatus::Vulnerable,
            confidence: Confidence::High,
            primitive: Some("signature"),
            key_size_bits: Some(2048),
        },
        AlgorithmPattern {
            regex: rx(r#""alg"\s*:\s*"ES256""#),
            algorithm_name: "ECDSA-P-256",
            pqc_status: PqcStatus::Vulnerable,
            confidence: Confidence::High,
            primitive: Some("signature"),
            key_size_bits: Some(256),
        },
        AlgorithmPattern {
            regex: rx(r#""alg"\s*:\s*"ES384""#),
            algorithm_name: "ECDSA-P-384",
            pqc_status: PqcStatus::Vulnerable,
            confidence: Confidence::High,
            primitive: Some("signature"),
            key_size_bits: Some(384),
        },
        AlgorithmPattern {
            regex: rx(r#""alg"\s*:\s*"ES512""#),
            algorithm_name: "ECDSA-P-521",
            pqc_status: PqcStatus::Vulnerable,
            confidence: Confidence::High,
            primitive: Some("signature"),
            key_size_bits: Some(521),
        },
        AlgorithmPattern {
            regex: rx(r#""alg"\s*:\s*"EdDSA""#),
            algorithm_name: "Ed25519",
            pqc_status: PqcStatus::Vulnerable,
            confidence: Confidence::High,
            primitive: Some("signature"),
            key_size_bits: Some(255),
        },
        AlgorithmPattern {
            regex: rx(r#""alg"\s*:\s*"HS256""#),
            algorithm_name: "HMAC-SHA256",
            pqc_status: PqcStatus::SymmetricOk,
            confidence: Confidence::High,
            primitive: Some("mac"),
            key_size_bits: None,
        },
        AlgorithmPattern {
            regex: rx(r#""alg"\s*:\s*"HS384""#),
            algorithm_name: "HMAC-SHA384",
            pqc_status: PqcStatus::SymmetricOk,
            confidence: Confidence::High,
            primitive: Some("mac"),
            key_size_bits: None,
        },
        AlgorithmPattern {
            regex: rx(r#""alg"\s*:\s*"HS512""#),
            algorithm_name: "HMAC-SHA512",
            pqc_status: PqcStatus::SymmetricOk,
            confidence: Confidence::High,
            primitive: Some("mac"),
            key_size_bits: None,
        },
        // Names that identify an algorithm other than by its usual spelling.
        AlgorithmPattern {
            regex: rx(r#"(?i)\bAES[-_]?192(?:[-_]?(?:GCM|CBC|CCM|CTR))?\b"#),
            algorithm_name: "AES-192",
            pqc_status: PqcStatus::SymmetricOk,
            confidence: Confidence::High,
            primitive: Some("block_cipher"),
            key_size_bits: Some(192),
        },
        AlgorithmPattern {
            regex: rx(r#"(?i)\b(?:secp256r1|prime256v1)\b"#),
            algorithm_name: "ECDSA-P-256",
            pqc_status: PqcStatus::Vulnerable,
            confidence: Confidence::High,
            primitive: Some("signature"),
            key_size_bits: Some(256),
        },
        AlgorithmPattern {
            regex: rx(r#"(?i)\bsecp384r1\b"#),
            algorithm_name: "ECDSA-P-384",
            pqc_status: PqcStatus::Vulnerable,
            confidence: Confidence::High,
            primitive: Some("signature"),
            key_size_bits: Some(384),
        },
        AlgorithmPattern {
            regex: rx(r#"(?i)\bsecp521r1\b"#),
            algorithm_name: "ECDSA-P-521",
            pqc_status: PqcStatus::Vulnerable,
            confidence: Confidence::High,
            primitive: Some("signature"),
            key_size_bits: Some(521),
        },
        AlgorithmPattern {
            regex: rx(r#"(?i)\bsecp256k1\b|\bES256K\b"#),
            algorithm_name: "ECDSA-secp256k1",
            pqc_status: PqcStatus::Vulnerable,
            confidence: Confidence::High,
            primitive: Some("signature"),
            key_size_bits: Some(256),
        },
        AlgorithmPattern {
            regex: rx(r#"(?i)\bARC4\b|\bARCFOUR\b"#),
            algorithm_name: "RC4",
            pqc_status: PqcStatus::Vulnerable,
            confidence: Confidence::High,
            primitive: Some("stream_cipher"),
            key_size_bits: None,
        },
        AlgorithmPattern {
            regex: rx(r#"(?i)\bDESede\b"#),
            algorithm_name: "3DES",
            pqc_status: PqcStatus::Vulnerable,
            confidence: Confidence::High,
            primitive: Some("block_cipher"),
            key_size_bits: Some(168),
        },
        AlgorithmPattern {
            regex: rx(r#"(?i)\bX-?Wing\b"#),
            algorithm_name: "X-Wing",
            pqc_status: PqcStatus::Hybrid,
            confidence: Confidence::High,
            primitive: Some("kem"),
            key_size_bits: None,
        },
        AlgorithmPattern {
            regex: rx(r#"(?i)\bHSS[-_/]?LMS\b|\bLMS[-_/]?HSS\b"#),
            algorithm_name: "HSS-LMS",
            pqc_status: PqcStatus::Resistant,
            confidence: Confidence::High,
            primitive: Some("signature"),
            key_size_bits: None,
        },
        AlgorithmPattern {
            regex: rx(r#"(?i)\bXMSS[-_]?MT\b"#),
            algorithm_name: "XMSS",
            pqc_status: PqcStatus::Resistant,
            confidence: Confidence::High,
            primitive: Some("signature"),
            key_size_bits: None,
        },
        AlgorithmPattern {
            regex: rx(r#"(?i)\bFalcon[-_]?(?:512|1024)\b"#),
            algorithm_name: "FN-DSA",
            pqc_status: PqcStatus::Resistant,
            confidence: Confidence::High,
            primitive: Some("signature"),
            key_size_bits: None,
        },
        // Key generation calls. The size is often a variable, so it is not guessed.
        AlgorithmPattern {
            regex: rx(
                r#"\bRSA\.(?:Create|generate)\b|\brsa\.(?:GenerateKey|generate_private_key)\b|\bgenerateKeyPair(?:Sync)?\(\s*["']rsa["']|\bKeyPairGenerator\.getInstance\(\s*"RSA""#,
            ),
            algorithm_name: "RSA",
            pqc_status: PqcStatus::Vulnerable,
            confidence: Confidence::High,
            primitive: Some("signature"),
            key_size_bits: None,
        },
        AlgorithmPattern {
            regex: rx(
                r#"\bECDsa\.Create\b|\becdsa\.GenerateKey\b|\bec\.generate_private_key\b|\bgenerateKeyPair(?:Sync)?\(\s*["']ec["']|\bKeyPairGenerator\.getInstance\(\s*"EC""#,
            ),
            algorithm_name: "ECDSA",
            pqc_status: PqcStatus::Vulnerable,
            confidence: Confidence::High,
            primitive: Some("signature"),
            key_size_bits: None,
        },
    ]
});

/// Lower-confidence library import patterns. Detect that crypto is in use,
/// even when we cannot infer the algorithm.
#[derive(Debug, Clone)]
pub struct LibraryPattern {
    pub regex: Regex,
    pub library_name: &'static str,
    pub language: Language,
    pub confidence: Confidence,
}

pub static LIBRARIES: Lazy<Vec<LibraryPattern>> = Lazy::new(|| {
    vec![
        // Rust.
        LibraryPattern {
            regex: rx(r#"\buse\s+ring(?:::|;)"#),
            library_name: "ring",
            language: Language::Rust,
            confidence: Confidence::Medium,
        },
        LibraryPattern {
            regex: rx(r#"\buse\s+rustls(?:::|;)"#),
            library_name: "rustls",
            language: Language::Rust,
            confidence: Confidence::Medium,
        },
        LibraryPattern {
            regex: rx(r#"\buse\s+openssl(?:::|;)"#),
            library_name: "openssl",
            language: Language::Rust,
            confidence: Confidence::Medium,
        },
        LibraryPattern {
            regex: rx(r#"\buse\s+sha2(?:::|;)"#),
            library_name: "sha2",
            language: Language::Rust,
            confidence: Confidence::Medium,
        },
        LibraryPattern {
            regex: rx(r#"\buse\s+rsa(?:::|;)"#),
            library_name: "rsa",
            language: Language::Rust,
            confidence: Confidence::Medium,
        },
        LibraryPattern {
            regex: rx(r#"\buse\s+ed25519_dalek(?:::|;)"#),
            library_name: "ed25519-dalek",
            language: Language::Rust,
            confidence: Confidence::Medium,
        },
        LibraryPattern {
            regex: rx(r#"\buse\s+aws_lc_rs(?:::|;)"#),
            library_name: "aws-lc-rs",
            language: Language::Rust,
            confidence: Confidence::Medium,
        },
        // Go.
        LibraryPattern {
            regex: rx(r#""crypto/[a-z0-9]+""#),
            library_name: "stdlib crypto",
            language: Language::Go,
            confidence: Confidence::Medium,
        },
        LibraryPattern {
            regex: rx(r#""golang\.org/x/crypto/[a-z0-9]+""#),
            library_name: "x/crypto",
            language: Language::Go,
            confidence: Confidence::Medium,
        },
        // Python.
        LibraryPattern {
            regex: rx(r#"(?m)^\s*(?:from|import)\s+cryptography(?:\.|\s|$)"#),
            library_name: "cryptography",
            language: Language::Python,
            confidence: Confidence::Medium,
        },
        LibraryPattern {
            regex: rx(r#"(?m)^\s*(?:from|import)\s+Crypto(?:\.|\s|$)"#),
            library_name: "pycryptodome",
            language: Language::Python,
            confidence: Confidence::Medium,
        },
        LibraryPattern {
            regex: rx(r#"(?m)^\s*(?:from|import)\s+hashlib"#),
            library_name: "hashlib",
            language: Language::Python,
            confidence: Confidence::Medium,
        },
        LibraryPattern {
            regex: rx(r#"(?m)^\s*(?:from|import)\s+ssl"#),
            library_name: "ssl",
            language: Language::Python,
            confidence: Confidence::Medium,
        },
        LibraryPattern {
            regex: rx(r#"(?m)^\s*(?:from|import)\s+jwt"#),
            library_name: "pyjwt",
            language: Language::Python,
            confidence: Confidence::Medium,
        },
        // JavaScript.
        LibraryPattern {
            regex: rx(r#"require\(\s*["'](?:node:)?crypto["']\s*\)"#),
            library_name: "node:crypto",
            language: Language::JavaScript,
            confidence: Confidence::Medium,
        },
        LibraryPattern {
            regex: rx(r#"from\s+["'](?:node:)?crypto["']"#),
            library_name: "node:crypto",
            language: Language::JavaScript,
            confidence: Confidence::Medium,
        },
        LibraryPattern {
            regex: rx(r#"require\(\s*["']node-forge["']\s*\)"#),
            library_name: "node-forge",
            language: Language::JavaScript,
            confidence: Confidence::Medium,
        },
        LibraryPattern {
            regex: rx(r#"require\(\s*["']tweetnacl["']\s*\)"#),
            library_name: "tweetnacl",
            language: Language::JavaScript,
            confidence: Confidence::Medium,
        },
        LibraryPattern {
            regex: rx(r#"require\(\s*["']jsonwebtoken["']\s*\)"#),
            library_name: "jsonwebtoken",
            language: Language::JavaScript,
            confidence: Confidence::Medium,
        },
        // Java.
        LibraryPattern {
            regex: rx(r#"\bimport\s+javax\.crypto\."#),
            library_name: "javax.crypto",
            language: Language::Java,
            confidence: Confidence::Medium,
        },
        LibraryPattern {
            regex: rx(r#"\bimport\s+java\.security\."#),
            library_name: "java.security",
            language: Language::Java,
            confidence: Confidence::Medium,
        },
        LibraryPattern {
            regex: rx(r#"\bimport\s+org\.bouncycastle\."#),
            library_name: "BouncyCastle",
            language: Language::Java,
            confidence: Confidence::Medium,
        },
        // .NET.
        LibraryPattern {
            regex: rx(r#"\busing\s+System\.Security\.Cryptography\b"#),
            library_name: "System.Security.Cryptography",
            language: Language::DotNet,
            confidence: Confidence::Medium,
        },
    ]
});

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// The .NET edition embeds this file, and the PowerShell tests compare
    /// their tables with it. Set `BOAB_UPDATE_GOLDEN=1` to rewrite it.
    #[test]
    fn shared_pattern_file_is_current() {
        let algorithms: Vec<_> = GENERIC
            .iter()
            .map(|p| {
                json!({
                    "regex": p.regex.as_str(),
                    "algorithm_name": p.algorithm_name,
                    "pqc_status": p.pqc_status,
                    "confidence": p.confidence,
                    "primitive": p.primitive,
                    "key_size_bits": p.key_size_bits,
                })
            })
            .collect();
        let libraries: Vec<_> = LIBRARIES
            .iter()
            .map(|p| {
                json!({
                    "regex": p.regex.as_str(),
                    "library_name": p.library_name,
                    "language": format!("{:?}", p.language),
                    "confidence": p.confidence,
                })
            })
            .collect();
        let extensions: std::collections::BTreeMap<_, _> = LANGUAGE_EXTENSIONS
            .iter()
            .map(|(ext, language)| (*ext, format!("{language:?}")))
            .collect();
        let current = json!({
            "algorithms": algorithms,
            "libraries": libraries,
            "extensions": extensions,
        });
        let path =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("data/codebase-patterns.json");
        if std::env::var_os("BOAB_UPDATE_GOLDEN").is_some() {
            let text = serde_json::to_string_pretty(&current).unwrap() + "\n";
            std::fs::write(&path, text).unwrap();
        }
        let stored: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(stored, current, "run with BOAB_UPDATE_GOLDEN=1");
    }

    #[test]
    fn alternative_spellings_and_key_generation_calls_are_found() {
        let found = |text: &str| -> Vec<(&str, Option<u32>)> {
            GENERIC
                .iter()
                .filter(|p| p.regex.is_match(text))
                .map(|p| (p.algorithm_name, p.key_size_bits))
                .collect()
        };
        for (text, expected) in [
            ("AES-192-GCM", ("AES-192", Some(192))),
            ("ssl_ecdh_curve prime256v1;", ("ECDSA-P-256", Some(256))),
            ("secp384r1", ("ECDSA-P-384", Some(384))),
            ("secp521r1", ("ECDSA-P-521", Some(521))),
            ("secp256k1", ("ECDSA-secp256k1", Some(256))),
            ("Cipher.getInstance(\"DESede\")", ("3DES", Some(168))),
            ("ARCFOUR", ("RC4", None)),
            ("X-Wing", ("X-Wing", None)),
            ("HSS/LMS", ("HSS-LMS", None)),
            ("XMSSMT", ("XMSS", None)),
            ("falcon-512", ("FN-DSA", None)),
            ("RSA.Create(bits)", ("RSA", None)),
            ("rsa.GenerateKey(rand.Reader, bits)", ("RSA", None)),
            ("generateKeyPairSync('rsa', opts)", ("RSA", None)),
            ("KeyPairGenerator.getInstance(\"EC\")", ("ECDSA", None)),
            ("ec.generate_private_key(curve)", ("ECDSA", None)),
            ("NID_X448, X448", ("X448", Some(448))),
            ("crypto.diffieHellman('x448')", ("X448", Some(448))),
            (
                "ssl_conf_command Groups secp521r1x:x448;",
                ("X448", Some(448)),
            ),
            ("x448::PublicKey", ("X448", Some(448))),
        ] {
            assert_eq!(found(text), [expected], "{text}");
        }
        for text in [
            "codec.generate_private_key",
            "SecP256r1MLKEM768X",
            "xwings",
            "falconry512",
            "fiat_p384_addcarryx_u32(&x448, &x449, x447, x376, x423);",
            "uint32_t x448;",
        ] {
            assert!(found(text).is_empty(), "{text}");
        }
        // Naming the size still wins over the call, and does not hide it.
        assert_eq!(
            found("RSA.Create(4096); // RSA-4096"),
            [("RSA", Some(4096)), ("RSA", None)]
        );
    }

    #[test]
    fn node_prefixed_crypto_imports_are_found() {
        for text in [
            "require('node:crypto')",
            "from \"node:crypto\"",
            "require('crypto')",
        ] {
            assert!(
                LIBRARIES
                    .iter()
                    .any(|p| p.library_name == "node:crypto" && p.regex.is_match(text)),
                "{text}"
            );
        }
    }
}
