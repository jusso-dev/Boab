//! Per-language regex packs for the codebase scanner.

use std::collections::{BTreeMap, HashMap};

use once_cell::sync::Lazy;
use regex::{Match, Regex};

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
    C,
    Ruby,
    Php,
    Swift,
    Dart,
    Perl,
    PowerShell,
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
    ("scala", Language::Java),
    ("groovy", Language::Java),
    ("cs", Language::DotNet),
    ("vb", Language::DotNet),
    ("fs", Language::DotNet),
    ("c", Language::C),
    ("h", Language::C),
    ("cc", Language::C),
    ("cpp", Language::C),
    ("cxx", Language::C),
    ("hh", Language::C),
    ("hpp", Language::C),
    ("m", Language::C),
    ("mm", Language::C),
    ("rb", Language::Ruby),
    ("php", Language::Php),
    ("swift", Language::Swift),
    ("dart", Language::Dart),
    ("pl", Language::Perl),
    ("pm", Language::Perl),
    ("ps1", Language::PowerShell),
    ("psm1", Language::PowerShell),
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
    /// Skip this pattern in a file where an algorithm whose name starts with this
    /// was found, because that says more.
    pub unless: Option<&'static str>,
    /// Set for a TLS setting: the version it allows, or stops at.
    pub protocol_version: Option<&'static str>,
}

fn rx(s: &str) -> Regex {
    Regex::new(s).expect("invalid built-in regex")
}

/// Patterns shared across every language: algorithm names, then the ways that
/// libraries, configuration and command lines spell them. Where two match the
/// same text for the same algorithm, the first is used, so names with a key size
/// come first.
pub static GENERIC: Lazy<Vec<AlgorithmPattern>> = Lazy::new(|| {
    let mut patterns = key_sizes();
    patterns.extend(names());
    patterns.extend(USES.iter().map(
        |&(algorithm_name, pqc_status, primitive, key_size_bits, regex)| AlgorithmPattern {
            regex: rx(regex),
            algorithm_name,
            pqc_status,
            confidence: Confidence::High,
            primitive: Some(primitive),
            key_size_bits,
            unless: None,
            protocol_version: None,
        },
    ));
    patterns.extend(post_quantum());
    patterns.extend(tls_settings());
    patterns
});

/// Key generation that gives the size as an argument or in the setting beside it.
/// It decides how urgent the finding is: RSA-1024 is broken today, RSA-2048 is not.
/// Each form covers the text that the patterns without a size match, so a use is
/// not reported twice.
fn key_sizes() -> Vec<AlgorithmPattern> {
    const RSA: &[&str] = &[
        r"\brsa\.GenerateKey\([^)\n]{0,60}?,\s*{bits}\s*\)",
        r"\brsa\.generate_private_key\([^)]{0,120}?\b{bits}\b",
        r"\bRSA(?:Key)?\.(?:generate|new|Create)\(\s*(?:bits\s*=\s*)?{bits}\b",
        r"\bRSA(?:CryptoServiceProvider|Cng|OpenSsl)\(\s*{bits}\b",
        r#"["'](?:rsa|RSA(?:SSA-PKCS1-v1_5|-PSS|-OAEP))["'][^}]{0,120}?\bmodulusLength\s*:\s*{bits}\b"#,
        r"\bmodulusLength\s*:\s*{bits}\b",
        r"\bssh-keygen\s[^\n]{0,80}?-t\s*rsa\s[^\n]{0,80}?-b\s*{bits}\b",
        r"\bssh-keygen\s[^\n]{0,80}?-b\s*{bits}\s[^\n]{0,80}?-t\s*rsa\b",
        r"\bopenssl\s+genrsa\s(?:[^\n]{0,80}?\s)?{bits}\b",
        r"-algorithm\s+RSA\s[^\n]{0,80}?\brsa_keygen_bits:{bits}\b|\brsa_keygen_bits:{bits}\b",
        r"-keyalg\s+RSA\s[^\n]{0,80}?-keysize\s+{bits}\b|-keysize\s+{bits}\s[^\n]{0,80}?-keyalg\s+RSA\b",
        r"-KeyAlgorithm\s+RSA\s[^\n]{0,80}?-KeyLength\s+{bits}\b|-KeyLength\s+{bits}\s[^\n]{0,80}?-KeyAlgorithm\s+RSA\b",
        r#"\balgorithm\s*=\s*"RSA"\s+rsa_bits\s*=\s*{bits}\b|\brsa_bits\s*=\s*{bits}\b"#,
        r"\balgorithm:\s*RSA\s+(?:encoding:\s*\w+\s+)?size:\s*{bits}\b|\bsize:\s*{bits}\s+algorithm:\s*RSA\b",
        r#"\bgetInstance\(\s*"RSA"[^)]{0,40}\)[^{}]{0,120}?\.initialize\(\s*{bits}\b"#,
        r"\bRSAKeyGenParameterSpec\(\s*{bits}\b",
        r"\bRsaPrivateKey::new\([^,)]{0,40},\s*{bits}\b|\bRsa::generate\(\s*{bits}\b",
        r"\bRSA_generate_key(?:_ex)?\([^;]{0,60}?\b{bits}\b|\bEVP_RSA_gen\(\s*{bits}\b|\bset_rsa_keygen_bits\([^)]{0,40},\s*{bits}\b",
        r#"["']private_key_bits["']\s*=>\s*{bits}\b(?:[^\])]{0,80}?\bOPENSSL_KEYTYPE_RSA\b)?"#,
        r#"\bkey_type\s*=\s*"?rsa"?\s+key_bits\s*=\s*"?{bits}\b"#,
        r"\bdefault_bits\s*=\s*{bits}\b",
        r"(?:--key-type\s+rsa\s+)?--rsa-key-size[ =]{bits}\b(?:\s+--key-type\s+rsa\b)?|--keylength\s+{bits}\b",
        r"--kty[ =]RSA\s[^\n]{0,80}?--size[ =]{bits}\b",
        r"\bmbedtls_rsa_gen_key\([^;]{0,60}?\b{bits}\b|\bwc_MakeRsaKey\([^,;]{0,30},\s*{bits}\b",
        r#""algo"\s*:\s*"rsa"\s*,\s*"size"\s*:\s*{bits}\b"#,
    ];
    const DH: &[&str] = &[
        r"\bopenssl\s+dhparam\s(?:[^\n]{0,80}?\s)?{bits}\b",
        r"\bdh\.generate_parameters\([^)]{0,80}?\b{bits}\b",
        r"\bDH_generate_parameters(?:_ex)?\([^;]{0,40}?\b{bits}\b",
    ];
    const DSA: &[&str] = &[
        r"\bdsa\.generate_private_key\([^)]{0,60}?\b{bits}\b",
        r"\bDSA\.(?:generate|new|Create)\(\s*{bits}\b",
        r"\bopenssl\s+dsaparam\s(?:[^\n]{0,80}?\s)?{bits}\b",
    ];
    let mut patterns = Vec::new();
    for (algorithm_name, primitive, forms, sizes) in [
        (
            "RSA",
            "signature",
            RSA,
            &[512, 1024, 2048, 3072, 4096, 8192][..],
        ),
        ("DH", "key_agreement", DH, &[512, 1024, 2048, 3072, 4096]),
        ("DSA", "signature", DSA, &[1024, 2048, 3072]),
    ] {
        for bits in sizes {
            patterns.push(AlgorithmPattern {
                regex: rx(&forms.join("|").replace("{bits}", &bits.to_string())),
                algorithm_name,
                pqc_status: PqcStatus::Vulnerable,
                confidence: Confidence::High,
                primitive: Some(primitive),
                key_size_bits: Some(*bits),
                unless: None,
                protocol_version: None,
            });
        }
    }
    patterns
}

/// ML-KEM and ML-DSA with their parameter set, which decides whether a use meets
/// the guidance, then without. Underscores count as the edge of a name, as in
/// `NID_ML_KEM_768`.
fn post_quantum() -> Vec<AlgorithmPattern> {
    const SIZED: &[(&str, &str, &str, &str)] = &[
        ("ML-KEM-512", "kem", "KEM", "512"),
        ("ML-KEM-768", "kem", "KEM", "768"),
        ("ML-KEM-1024", "kem", "KEM", "1024"),
        ("ML-DSA-44", "signature", "DSA", "44"),
        ("ML-DSA-65", "signature", "DSA", "65"),
        ("ML-DSA-87", "signature", "DSA", "87"),
    ];
    let pattern = |algorithm_name, primitive, regex: String, unless| AlgorithmPattern {
        regex: rx(&regex),
        algorithm_name,
        pqc_status: PqcStatus::Resistant,
        confidence: Confidence::High,
        primitive: Some(primitive),
        key_size_bits: None,
        unless,
        protocol_version: None,
    };
    let mut patterns: Vec<_> = SIZED
        .iter()
        .map(|(name, primitive, kind, size)| {
            let end = r"(?:\b|_|Priv|Pub|Param|Key|Encap|Decap|Cipher|Sign|Verif|Algorithm|Spec)";
            let mut regex = format!(r"(?i)(?:\b|_)ML[-_]?{kind}[-_]?{size}{end}");
            if *kind == "KEM" {
                // Go puts the size in the function name.
                regex.push_str(&format!(r"|\bmlkem\.(?:Generate|New)\w*Key{size}\b"));
            }
            pattern(*name, *primitive, regex, None)
        })
        .collect();
    for (name, primitive, kind, sized) in [
        ("ML-KEM", "kem", "KEM", "ML-KEM-"),
        ("ML-DSA", "signature", "DSA", "ML-DSA-"),
    ] {
        let regex = format!(r"(?i)(?:\b|_)ML[-_]?{kind}(?:\b|_)");
        patterns.push(pattern(name, primitive, regex, Some(sized)));
    }
    patterns
}

/// Settings that allow TLS 1.1 or older, or that stop at TLS 1.2. Post-quantum
/// key exchange needs TLS 1.3. Other version settings are not reported. AWS load
/// balancer policies also say whether they have post-quantum key exchange.
fn tls_settings() -> Vec<AlgorithmPattern> {
    // The end of a version, so that `TLSv1` is not found in `TLSv1.2`.
    const END: &str = r#"(?:["'`\s;,)}\]|]|$)"#;
    const SET: &str = r#"["']?\s*(?:=>|[:=])\s*["'`]?(?:ssl\.TLSVersion\.|(?:\w+\.)?SecurityPolicyProtocol\.|Version)?["'`]?"#;
    // Settings that take a list, in ingress-nginx, Java, Spring, Kafka and MySQL.
    // `tls_version` is left out here: with one value, it may be a fact and not a setting.
    const ONLY_KEY: &str = r#"(?i:\bssl[-_]?protocols?|\bhttps\.protocols|\bssl\.enabled[-.]protocols)["']?\s*[:=,]\s*["'\[]*"#;
    const LIST_KEY: &str = r#"(?i:\bssl[-_]?protocols?|\bhttps\.protocols|\bssl\.enabled[-.]protocols|\btls_version)["']?\s*[:=,]\s*["'\[]*"#;
    // Names that say they are about TLS can be followed by a bare `1.0`.
    let tls_key = |limit: &str| {
        format!(
            r"(?i:{limit}(?:imum|imal)?[-_]?(?:tls|ssl|protocol)[-_]?(?:version|protocol)?(?:_enforced)?|(?:tls|ssl)[-_]?{limit}(?:imum)?[-_]?(?:protocol)?[-_]?version)"
        )
    };
    let any_key = |limit: &str| format!(r"\b(?i:{limit}(?:imum)?[-_]?version)");
    let pattern = |algorithm_name, version, regex: String| AlgorithmPattern {
        regex: rx(&regex),
        algorithm_name,
        pqc_status: PqcStatus::Vulnerable,
        confidence: Confidence::High,
        primitive: None,
        key_size_bits: None,
        unless: None,
        protocol_version: Some(version),
    };
    // Name, stored version, how settings spell it, the bare number, its names in
    // Go, .NET and OpenSSL, then the AWS load balancer policies that allow it.
    let old = [
        (
            "SSL 3.0",
            "SSLv3",
            r"SSL[_ ]?v?3(?:[._]0)?",
            r"3\.0",
            "SSL30",
            "Ssl3",
            "SSLv3",
            "SSL3",
            None,
        ),
        (
            "TLS 1.0",
            "TLSv1",
            r"TLS[_ ]?v?1(?:[._]?0)?(?:_2016)?",
            r"1\.0",
            "TLS10",
            "Tls",
            "TLSv1",
            "TLS1",
            Some("2016-08|TLS13-1-0-|FS-2018-06"),
        ),
        (
            "TLS 1.1",
            "TLSv1.1",
            r"TLS[_ ]?v?1[._]?1(?:_2016)?",
            r"1\.1",
            "TLS11",
            "Tls11",
            "TLSv1_1",
            "TLS1_1",
            Some("TLS-1-1-|TLS13-1-1-|FS-1-1-"),
        ),
    ];
    let mut patterns: Vec<_> = old
        .into_iter()
        .map(|(name, version, spelled, bare, go, dotnet, method, openssl, aws)| {
            let listed = version.replace('.', r"\.");
            let mut regex = vec![
                format!("{}{SET}(?i:{spelled}|{bare}){END}", tls_key("min")),
                format!("{}{SET}(?i:{spelled}){END}", any_key("min")),
                format!(r"\bMinVersion\s*[:=]\s*tls\.Version{go}\b"),
                format!(r"(?i:\bssl_?protocols?)(?:[ \t]+[^\s;#]+)*?[ \t]+\+?{listed}{END}"),
                format!(r"\b(?:SslProtocols|SecurityProtocolType)\]?(?:\.|::){dotnet}\b"),
                format!(r"\bPROTOCOL_{method}\b|\b{method}_(?:(?:client|server)_)?method\b"),
                format!(r#"\b(?:SSLContext\.getInstance|set(?:Enabled)?Protocols?)\s*\([^)\n]*"{listed}""#),
                format!(r"\bSSL_(?:CTX_)?set_min_proto_version\s*\([^)\n]*\b{openssl}_VERSION\b"),
            ];
            // Lists such as `ssl.enabled.protocols=TLSv1.2,TLSv1.1`.
            regex.push(format!(
                r#"{LIST_KEY}(?:(?:TLS|SSL)v[0-9.]+["']?[ ,]+["']?)*{listed}{END}"#
            ));
            regex.extend(aws.map(|names| format!(r"\bELBSecurityPolicy-(?:{names})")));
            pattern(name, version, regex.join("|"))
        })
        .collect();
    // Apart from the rest, because a pattern with too many different beginnings
    // cannot be searched for quickly.
    for (name, version, minor, suffix) in
        [("TLS 1.0", "TLSv1", 0, ""), ("TLS 1.1", "TLSv1.1", 1, "_1")]
    {
        // Elasticsearch, then Erlang, which RabbitMQ is written in.
        let erlang = if minor == 0 { r"tlsv1" } else { r"tlsv1\.1" };
        let regex = [
            format!(
                r#"\bsupported_protocols["']?\s*[:=]\s*\[?["' ]*(?:TLSv[0-9.]+["']?[ ,]+["']?)*TLSv1{}{END}"#,
                if minor == 0 { "" } else { r"\.1" }
            ),
            format!(r"\bssl_options\.versions\.\d+\s*=\s*{erlang}{END}"),
            format!(r"\{{versions,\s*\[[^\]]{{0,80}}?'{erlang}'"),
            format!(r"\bprotocols\s+tls1\.{minor}\b"),
            format!(r"\b(?:SecurityPolicy|securityPolicy|security_policy){SET}TLS_1_{minor}{END}"),
            format!(r"\bPolicy-Min-TLS-1-{minor}-"),
            format!(r"\bssl-min-ver\s+TLSv1\.{minor}\b"),
            format!(r"\bmin_tls_version\([^)\n]{{0,30}}\bTLS_1_{minor}\b"),
            format!(r"\bssl_version\s*=\s*:TLSv1{suffix}\b"),
            format!(r"\bCURL_SSLVERSION_TLSv1_{minor}\b|--tlsv1\.{minor}\b"),
        ];
        patterns.push(pattern(name, version, regex.join("|")));
    }
    // OpenShift's name for a profile that starts at TLS 1.0.
    let openshift = r#"\btlsSecurityProfile["']?\s*:\s*\{?\s*["']?type["']?\s*:\s*["']?Old\b"#;
    patterns.push(pattern("TLS 1.0", "TLSv1", openshift.into()));
    let spelled = r"TLS[_ ]?v?1[._]?2";
    let regex = [
        format!(r"{}{SET}(?i:{spelled}|1\.2){END}", tls_key("max")),
        format!("{}{SET}(?i:{spelled}){END}", any_key("max")),
        r"\bMaxVersion\s*[:=]\s*tls\.VersionTLS12\b".to_string(),
        r"\bSSL_(?:CTX_)?set_max_proto_version\s*\([^)\n]*\bTLS1_2_VERSION\b".to_string(),
        r"\bssl_protocols[ \t]+TLSv1\.2[ \t]*;".to_string(),
        r"\bELBSecurityPolicy-(?:TLS|FS)-1-2-".to_string(),
        r"\bprotocols\s+tls1\.[0-2]\s+tls1\.2\b".to_string(),
        r"\bssl-max-ver\s+TLSv1\.2\b|\bno-tlsv13\b".to_string(),
        r"\bmax_tls_version\([^)\n]{0,30}\bTLS_1_2\b".to_string(),
        r"\bCURL_SSLVERSION_MAX_TLSv1_2\b|--tls-max\s+1\.2\b".to_string(),
        format!(r#"{ONLY_KEY}TLSv1\.2["'\]]*[ \t]*(?m:\r?$)"#),
    ];
    patterns.push(pattern("TLS 1.2 maximum", "TLSv1.2", regex.join("|")));
    // An AWS policy offers ML-KEM when it has PQ in its name, and only then.
    const AWS: &str =
        r"\bELBSecurityPolicy-TLS13-1-[23](?:-(?:Res|Ext[0-9]|FIPS|RFC9151|CNSA2|INTEROP[0-9]))*";
    let classical = format!(r"{AWS}-20[0-9]{{2}}-[0-9]{{2}}\b");
    patterns.push(pattern("Classical AWS TLS policy", "TLSv1.3", classical));
    patterns.push(AlgorithmPattern {
        pqc_status: PqcStatus::Hybrid,
        ..pattern(
            "Post-quantum AWS TLS policy",
            "TLSv1.3",
            format!(r"{AWS}-PQ-20"),
        )
    });
    patterns
}

/// Visit each use of an algorithm in `content`, until `visit` returns false. It
/// is told whether the use is the first that this pattern found. Text already
/// taken by an earlier pattern for the same algorithm is skipped, and so are the
/// parts of a hybrid's name: `X25519_MLKEM768` is not a use of ML-KEM alone.
pub fn for_each_algorithm(
    content: &str,
    mut visit: impl FnMut(&'static AlgorithmPattern, bool, Match<'_>) -> bool,
) {
    let mut taken: HashMap<&str, BTreeMap<usize, usize>> = HashMap::new();
    let mut hybrids: BTreeMap<usize, usize> = BTreeMap::new();
    let overlaps = |uses: &BTreeMap<usize, usize>, m: &Match<'_>| {
        let before = uses.range(..m.end()).next_back();
        before.is_some_and(|(_, end)| *end > m.start())
    };
    // One at a time: each pattern starts with literals that make it quick to
    // rule out, and a single automaton for all of them is 30 times slower.
    for pattern in GENERIC.iter() {
        let more_precise = |prefix: &str| {
            taken
                .iter()
                .any(|(name, uses)| name.starts_with(prefix) && !uses.is_empty())
        };
        if pattern.unless.is_some_and(more_precise) {
            continue;
        }
        let taken = taken.entry(pattern.algorithm_name).or_default();
        let mut first = true;
        for m in pattern.regex.find_iter(content) {
            if overlaps(taken, &m) || overlaps(&hybrids, &m) {
                continue;
            }
            taken.insert(m.start(), m.end());
            if pattern.pqc_status == PqcStatus::Hybrid {
                hybrids.insert(m.start(), m.end());
            }
            if !visit(pattern, first, m) {
                return;
            }
            first = false;
        }
    }
}

type Use = (
    &'static str,
    PqcStatus,
    &'static str,
    Option<u32>,
    &'static str,
);

#[rustfmt::skip]
const USES: &[Use] = {
    use PqcStatus::{Hybrid, SymmetricOk, Vulnerable};
    &[
        // Keys that Terraform, CloudFormation and SDKs create in AWS and Google Cloud
        // KMS, with the size in the name.
        ("RSA", Vulnerable, "signature", Some(2048), r#"\bRSA_(?:SIGN_(?:PSS|PKCS1|RAW_PKCS1)|DECRYPT_OAEP)_2048(?:\b|_)|\bKeySpecRsa2048\b"#),
        ("RSA", Vulnerable, "signature", Some(3072), r#"\bRSA_(?:SIGN_(?:PSS|PKCS1|RAW_PKCS1)|DECRYPT_OAEP)_3072(?:\b|_)|\bKeySpecRsa3072\b"#),
        ("RSA", Vulnerable, "signature", Some(4096), r#"\bRSA_(?:SIGN_(?:PSS|PKCS1|RAW_PKCS1)|DECRYPT_OAEP)_4096(?:\b|_)|\bKeySpecRsa4096\b"#),
        ("ECDSA-P-256", Vulnerable, "signature", Some(256), r#"\bECC_NIST_P256\b|\bKeySpecEccNistP256\b|\bEC_SIGN_P256_SHA256\b|\becdsa_curve\s*=\s*"P256""#),
        ("ECDSA-P-384", Vulnerable, "signature", Some(384), r#"\bECC_NIST_P384\b|\bKeySpecEccNistP384\b|\bEC_SIGN_P384_SHA384\b|\becdsa_curve\s*=\s*"P384""#),
        ("ECDSA-P-521", Vulnerable, "signature", Some(521), r#"\bECC_NIST_P521\b|\bKeySpecEccNistP521\b|\becdsa_curve\s*=\s*"P521""#),
        ("ECDSA-secp256k1", Vulnerable, "signature", Some(256), r#"\bECC_SECG_P256K1\b|\bKeySpecEccSecgP256k1\b|\bEC_SIGN_SECP256K1_SHA256\b"#),
        ("Ed25519", Vulnerable, "signature", Some(255), r#"\bECC_NIST_EDWARDS25519\b|\bEC_SIGN_ED25519\b"#),
        ("ECDH", Vulnerable, "key_agreement", Some(256), r#"\bKEM_ECDH_P256\b"#),
        ("ECDH", Vulnerable, "key_agreement", Some(384), r#"\bKEM_ECDH_P384\b"#),
        ("ECDSA", Vulnerable, "signature", None, r#"(?i)\bkey[-_]?type["']?\s*[:=]\s*["']?EC(?:-HSM)?(?:["'\s,;]|$)"#),
        // Certificate tools: certbot, acme.sh, lego, Caddy and step. Then curves in Go and Traefik.
        ("ECDSA-P-256", Vulnerable, "signature", Some(256), r#"--keylength\s+ec-256\b|--kty[ =]EC\s[^\n]{0,80}?--(?:curve|crv)[ =]P-256\b|(?i:\bkey[-_]?type["']?\s*[:=]?\s*["']?(?:p|ec)256\b)"#),
        ("ECDSA-P-384", Vulnerable, "signature", Some(384), r#"--keylength\s+ec-384\b|--kty[ =]EC\s[^\n]{0,80}?--(?:curve|crv)[ =]P-384\b|(?i:\bkey[-_]?type["']?\s*[:=]?\s*["']?(?:p|ec)384\b)"#),
        ("ECDSA-P-521", Vulnerable, "signature", Some(521), r#"--keylength\s+ec-521\b|--kty[ =]EC\s[^\n]{0,80}?--(?:curve|crv)[ =]P-521\b"#),
        ("ECDH", Vulnerable, "key_agreement", Some(256), r#"\bCurveP256\b"#),
        ("ECDH", Vulnerable, "key_agreement", Some(384), r#"\bCurveP384\b"#),
        ("ECDH", Vulnerable, "key_agreement", Some(521), r#"\bCurveP521\b"#),
        ("RSA", Vulnerable, "signature", None, r#"--key-type\s+rsa\b|--kty[ =]RSA\b|\b[Kk]ey[-_]?[Aa]lgorithm["']?\s*[:=]\s*["']?RSA\b"#),
        ("ECDSA", Vulnerable, "signature", None, r#"\b[Kk]ey[-_]?[Aa]lgorithm["']?\s*[:=]\s*["']?ECDSA\b"#),
        ("AES-128", SymmetricOk, "block_cipher", Some(128), r#"\bAES(?:GCM|CCM|SIV|GCMSIV|OCB3)\.generate_key\(\s*(?:bit_length\s*=\s*)?128\b|["']AES-(?:GCM|CBC|CTR|KW)["']\s*,\s*length\s*:\s*128\b|\bgetInstance\(\s*"AES"[^)]{0,40}\)[^{}]{0,120}?\.init\(\s*128\b|\b[Aa]es\w{0,12}\.KeySize\s*=\s*128\b"#),
        ("AES-192", SymmetricOk, "block_cipher", Some(192), r#"\bAES(?:GCM|CCM|SIV|GCMSIV|OCB3)\.generate_key\(\s*(?:bit_length\s*=\s*)?192\b|["']AES-(?:GCM|CBC|CTR|KW)["']\s*,\s*length\s*:\s*192\b|\bgetInstance\(\s*"AES"[^)]{0,40}\)[^{}]{0,120}?\.init\(\s*192\b|\b[Aa]es\w{0,12}\.KeySize\s*=\s*192\b"#),
        ("AES-256", SymmetricOk, "block_cipher", Some(256), r#"\bAES(?:GCM|CCM|SIV|GCMSIV|OCB3)\.generate_key\(\s*(?:bit_length\s*=\s*)?256\b|["']AES-(?:GCM|CBC|CTR|KW)["']\s*,\s*length\s*:\s*256\b|\bgetInstance\(\s*"AES"[^)]{0,40}\)[^{}]{0,120}?\.init\(\s*256\b|\b[Aa]es\w{0,12}\.KeySize\s*=\s*256\b"#),
        ("ECDSA-P-256", Vulnerable, "signature", Some(256), r#"\bssh-keygen\s[^\n]{0,80}?-t\s*ecdsa\s[^\n]{0,80}?-b\s*256\b"#),
        ("ECDSA-P-384", Vulnerable, "signature", Some(384), r#"\bssh-keygen\s[^\n]{0,80}?-t\s*ecdsa\s[^\n]{0,80}?-b\s*384\b"#),
        ("ECDSA-P-521", Vulnerable, "signature", Some(521), r#"\bssh-keygen\s[^\n]{0,80}?-t\s*ecdsa\s[^\n]{0,80}?-b\s*521\b"#),
        ("AES", SymmetricOk, "block_cipher", None, r#"\bAES(?:GCM|CCM|SIV|GCMSIV|OCB3)\b"#),
        // VPN settings: strongSwan and Libreswan proposals, then the group names and
        // numbers in Azure and AWS infrastructure code. Group 2 has 1024 bits.
        ("DH", Vulnerable, "key_agreement", Some(768), r#"\bmodp768\b|\bDHGroup(?:1)\b|\bpfs_group["']?\s*[:=]\s*["']PFS(?:1)["']"#),
        ("DH", Vulnerable, "key_agreement", Some(1024), r#"\bmodp1024\b|\bDHGroup(?:2)\b|\bpfs_group["']?\s*[:=]\s*["']PFS(?:2)["']|\bphase[12]_dh_group_numbers\s*=\s*\[[^\]]{0,60}?\b2\b"#),
        ("DH", Vulnerable, "key_agreement", Some(1536), r#"\bmodp1536\b|\bphase[12]_dh_group_numbers\s*=\s*\[[^\]]{0,60}?\b5\b"#),
        ("DH", Vulnerable, "key_agreement", Some(2048), r#"\bmodp2048\b|\bDHGroup(?:14|24|2048)\b|\bpfs_group["']?\s*[:=]\s*["']PFS(?:14|24|2048)["']|\bphase[12]_dh_group_numbers\s*=\s*\[[^\]]{0,60}?\b14\b"#),
        ("DH", Vulnerable, "key_agreement", Some(3072), r#"\bmodp3072\b|\bphase[12]_dh_group_numbers\s*=\s*\[[^\]]{0,60}?\b15\b"#),
        ("DH", Vulnerable, "key_agreement", Some(4096), r#"\bmodp4096\b|\bphase[12]_dh_group_numbers\s*=\s*\[[^\]]{0,60}?\b16\b"#),
        ("DH", Vulnerable, "key_agreement", Some(6144), r#"\bmodp6144\b|\bphase[12]_dh_group_numbers\s*=\s*\[[^\]]{0,60}?\b17\b"#),
        ("DH", Vulnerable, "key_agreement", Some(8192), r#"\bmodp8192\b|\bphase[12]_dh_group_numbers\s*=\s*\[[^\]]{0,60}?\b18\b"#),
        ("ECDH", Vulnerable, "key_agreement", Some(256), r#"\becp256\b|\b(?:dh|pfs)_group["']?\s*[:=]\s*["']ECP256["']"#),
        ("ECDH", Vulnerable, "key_agreement", Some(384), r#"\becp384\b|\b(?:dh|pfs)_group["']?\s*[:=]\s*["']ECP384["']"#),
        ("ECDH", Vulnerable, "key_agreement", Some(521), r#"\becp521\b|\b(?:dh|pfs)_group["']?\s*[:=]\s*["']ECP521["']"#),
        ("3DES", Vulnerable, "block_cipher", Some(168), r#"\b(?:ike|ipsec)_encryption["']?\s*[:=]\s*["']DES3["']"#),
        ("DES", Vulnerable, "block_cipher", Some(56), r#"\b(?:ike|ipsec)_encryption["']?\s*[:=]\s*["']DES["']"#),
        ("RC4", Vulnerable, "stream_cipher", None, r#"\barcfour(?:128|256)\b"#),
        // Kerberos, Oracle network encryption, SAML, MySQL accounts and Kubernetes secrets.
        ("DES", Vulnerable, "block_cipher", Some(56), r#"\bdes-cbc-(?:crc|md4|md5)\b"#),
        ("3DES", Vulnerable, "block_cipher", Some(168), r#"\b3DES(?:112|168)\b"#),
        ("RSA", Vulnerable, "pke", None, r#"\bxmlenc(?:11)?#rsa-(?:1_5|oaep)"#),
        ("SHA-1", Vulnerable, "hash", None, r#"\bmysql_native_password\b"#),
        ("AES", SymmetricOk, "block_cipher", None, r#"\baes(?:cbc|gcm):"#),
        // Native interfaces: PKCS#11 for hardware security modules, Windows CNG and CryptoAPI,
        // mbedTLS, PSA, wolfSSL and libgcrypt. Then the HPKE and Rust names of the curves.
        ("RSA", Vulnerable, "signature", None, r#"\bCKM_(?:\w+_)?RSA(?:_\w+)?\b|\bCKK_RSA\b|\b(?:BCRYPT|NCRYPT)_RSA(?:_SIGN)?_ALG(?:ORITHM|_HANDLE)\b|\bCALG_RSA_(?:KEYX|SIGN)\b"#),
        ("RSA", Vulnerable, "signature", None, r#"\bmbedtls_rsa_\w+|\bMBEDTLS_PK_RSA\w*|\bPSA_(?:ALG|KEY_TYPE)_RSA_\w+|\bwc_(?:MakeRsaKey|Rsa\w+)\b|\bGCRY_PK_RSA\b"#),
        ("ECDSA", Vulnerable, "signature", None, r#"\bCKM_ECDSA(?:_\w+)?\b|\bCKM_EC_KEY_PAIR_GEN\w*|\bCKK_EC(?:DSA)?\b|\b(?:BCRYPT|NCRYPT)_ECDSA_ALG(?:ORITHM|_HANDLE)\b|\bCALG_ECDSA\b"#),
        ("ECDSA", Vulnerable, "signature", None, r#"\bmbedtls_ecdsa_\w+|\bMBEDTLS_PK_EC(?:KEY|DSA)\b|\bPSA_ALG_(?:DETERMINISTIC_)?ECDSA\w*|\bPSA_KEY_TYPE_ECC_\w+|\bwc_ecc_(?:make_key|sign|verify)\w*|\bGCRY_PK_EC(?:C|DSA)\b|\bkSecAttrKeyTypeEC(?:SECPrimeRandom)?\b"#),
        ("ECDSA-P-256", Vulnerable, "signature", Some(256), r#"\b(?:BCRYPT|NCRYPT)_ECDSA_P256_ALG(?:ORITHM|_HANDLE)\b"#),
        ("ECDH", Vulnerable, "key_agreement", Some(256), r#"\b(?:BCRYPT|NCRYPT)_ECDH_P256_ALG(?:ORITHM|_HANDLE)\b|\bDHKEM_P256_\w+"#),
        ("ECDSA-P-384", Vulnerable, "signature", Some(384), r#"\b(?:BCRYPT|NCRYPT)_ECDSA_P384_ALG(?:ORITHM|_HANDLE)\b"#),
        ("ECDH", Vulnerable, "key_agreement", Some(384), r#"\b(?:BCRYPT|NCRYPT)_ECDH_P384_ALG(?:ORITHM|_HANDLE)\b|\bDHKEM_P384_\w+"#),
        ("ECDSA-P-521", Vulnerable, "signature", Some(521), r#"\b(?:BCRYPT|NCRYPT)_ECDSA_P521_ALG(?:ORITHM|_HANDLE)\b"#),
        ("ECDH", Vulnerable, "key_agreement", Some(521), r#"\b(?:BCRYPT|NCRYPT)_ECDH_P521_ALG(?:ORITHM|_HANDLE)\b|\bDHKEM_P521_\w+"#),
        ("ECDH", Vulnerable, "key_agreement", None, r#"\bCKM_ECDH\w+|\b(?:BCRYPT|NCRYPT)_ECDH_ALG(?:ORITHM|_HANDLE)\b|\bCALG_ECDH(?:_EPHEM)?\b|\bmbedtls_ecdh_\w+|\bPSA_ALG_ECDH\b|\bwc_ecc_shared_secret\w*|\bGCRY_PK_ECDH\b"#),
        ("Ed25519", Vulnerable, "signature", Some(255), r#"\bCKM_EDDSA\b|\bCK[MK]_EC_EDWARDS\w*|\bwc_ed25519_\w+|\bGCRY_PK_EDDSA\b|\bed25519_dalek\b"#),
        ("X25519", Vulnerable, "key_agreement", Some(255), r#"\bCK[MK]_EC_MONTGOMERY\w*|\bwc_curve25519_\w+|\bDHKEM_X25519_\w+|\bx25519_dalek\b"#),
        ("DH", Vulnerable, "key_agreement", None, r#"\bCKM_(?:DH_PKCS|X9_42_DH)_\w+|\bCKK_(?:X9_42_)?DH\b|\b(?:BCRYPT|NCRYPT)_DH_ALG(?:ORITHM|_HANDLE)\b|\bCALG_DH_(?:SF|EPHEM)\b|\bmbedtls_dhm_\w+|\bPSA_ALG_FFDH\b|\bwc_Dh\w+"#),
        ("DSA", Vulnerable, "signature", None, r#"\bCKM_DSA(?:_\w+)?\b|\bCKK_DSA\b|\b(?:BCRYPT|NCRYPT)_DSA_ALG(?:ORITHM|_HANDLE)\b|\bCALG_DSS_SIGN\b|\bGCRY_PK_DSA\b|\bwc_Dsa\w+"#),
        ("3DES", Vulnerable, "block_cipher", Some(168), r#"\bCKM_(?:PBE_SHA1_)?DES[23]_\w+|\bCKK_DES[23]\b|\b(?:BCRYPT|NCRYPT)_3DES_(?:\w+_)?ALG(?:ORITHM|_HANDLE)\b|\bCALG_3DES(?:_112)?\b|\bmbedtls_des3_\w+|\bwc_Des3_?\w+"#),
        ("DES", Vulnerable, "block_cipher", Some(56), r#"\bCKM_(?:PBE_MD[25]_)?DES_\w+|\bCKK_DES\b|\b(?:BCRYPT|NCRYPT)_DES_(?:\w+_)?ALG(?:ORITHM|_HANDLE)\b|\bCALG_DES\b|\bmbedtls_des_\w+|\bwc_Des_\w+|\bGCRY_CIPHER_DES\b"#),
        ("RC4", Vulnerable, "stream_cipher", None, r#"\bCKM_(?:PBE_SHA1_)?RC4\w*|\bCKK_RC4\b|\b(?:BCRYPT|NCRYPT)_RC4_ALG(?:ORITHM|_HANDLE)\b|\bCALG_RC4\b|\bmbedtls_arc4_\w+|\bGCRY_CIPHER_ARCFOUR\b"#),
        ("RC2", Vulnerable, "block_cipher", None, r#"\bCKM_(?:PBE_SHA1_)?RC2_\w+|\bCKK_RC2\b|\b(?:BCRYPT|NCRYPT)_RC2_(?:\w+_)?ALG(?:ORITHM|_HANDLE)\b|\bCALG_RC2\b"#),
        ("MD5", Vulnerable, "hash", None, r#"\bCKM_(?:\w+_)?MD5(?:_\w+)?\b|\b(?:BCRYPT|NCRYPT)_(?:HMAC_)?MD5_ALG(?:ORITHM|_HANDLE)\b|\bCALG_MD5\b|\bmbedtls_md5\w*|\bMBEDTLS_MD_MD5\b|\bPSA_ALG_MD5\b|\bGCRY_MD_MD5\b|\bwc_(?:Init)?Md5\w*"#),
        ("SHA-1", Vulnerable, "hash", None, r#"\bCKM_(?:\w+_)?SHA_?1(?:_\w+)?\b|\b(?:BCRYPT|NCRYPT)_(?:HMAC_)?SHA1_ALG(?:ORITHM|_HANDLE)\b|\bCALG_SHA1?\b|\bmbedtls_sha1\w*|\bMBEDTLS_MD_SHA1\b|\bPSA_ALG_SHA_1\b|\bGCRY_MD_SHA1\b|\bwc_(?:InitSha|Sha(?:Update|Final|Hash))\b"#),
        ("SHA-256", SymmetricOk, "hash", None, r#"\bCKM_(?:\w+_)?SHA256(?:_(?:HMAC|KEY|RSA)\w*)?\b|\b(?:BCRYPT|NCRYPT)_(?:HMAC_)?SHA256_ALG(?:ORITHM|_HANDLE)\b|\bCALG_SHA_256\b|\bmbedtls_sha256\w*|\bMBEDTLS_MD_SHA256\b|\bPSA_ALG_SHA_256\b|\bGCRY_MD_SHA256\b"#),
        ("SHA-384", SymmetricOk, "hash", None, r#"\bCKM_(?:\w+_)?SHA384(?:_(?:HMAC|KEY|RSA)\w*)?\b|\b(?:BCRYPT|NCRYPT)_(?:HMAC_)?SHA384_ALG(?:ORITHM|_HANDLE)\b|\bCALG_SHA_384\b|\bmbedtls_sha384\w*|\bMBEDTLS_MD_SHA384\b|\bPSA_ALG_SHA_384\b|\bGCRY_MD_SHA384\b"#),
        ("SHA-512", SymmetricOk, "hash", None, r#"\bCKM_(?:\w+_)?SHA512(?:_(?:HMAC|KEY|RSA)\w*)?\b|\b(?:BCRYPT|NCRYPT)_(?:HMAC_)?SHA512_ALG(?:ORITHM|_HANDLE)\b|\bCALG_SHA_512\b|\bmbedtls_sha512\w*|\bMBEDTLS_MD_SHA512\b|\bPSA_ALG_SHA_512\b|\bGCRY_MD_SHA512\b"#),
        ("AES", SymmetricOk, "block_cipher", None, r#"\bCK[MK]_AES(?:_\w+)?\b|\b(?:BCRYPT|NCRYPT)_(?:XTS_)?AES_(?:\w+_)?ALG(?:ORITHM|_HANDLE)\b|\bCALG_AES\b|\bmbedtls_aes_\w+|\bPSA_KEY_TYPE_AES\b|\bGCRY_CIPHER_AES\b|\bwc_Aes\w+"#),
        // Java, Go and X.509 names such as SHA256withRSA.
        ("RSA", Vulnerable, "signature", None, r#"(?i)\b(?:NONE|MD[245]|SHA[-_]?(?:1|224|256|384|512)|RIPEMD[-_]?160)_?with_?RSA(?:and_?MGF1|_?PSS|_?Encryption)?\b"#),
        ("RSA", Vulnerable, "signature", None, r#"["'`](?:RSA|rsa)["'`/]"#),
        ("RSA", Vulnerable, "signature", None, r#"(?i)\bRSA(?:SSA)?[-_](?:PSS|OAEP|PKCS1|SHA|SSA)|\bRSA(?:SSA|ES)\b"#),
        ("RSA", Vulnerable, "signature", None, r#"\bRSA(?:CryptoServiceProvider|Cng|OpenSsl|Key|KeyPair|PrivateKey|PublicKey|Parameters)\b|\bRsa(?:KeyPair|PrivateKey|PublicKey|SecurityKey)\b|\bRsaS(?:ha(?:256|384|512)|saPss)"#),
        ("RSA", Vulnerable, "signature", None, r#"\bRSA_(?:generate_key|new|sign|verify|private_|public_)|\b(?:EVP_PKEY|OPENSSL_KEYTYPE|KEY_ALGORITHM|kSecAttrKeyType)_?RSA|\bPKey::RSA\b"#),
        ("RSA", Vulnerable, "signature", None, r#"\bRsa::generate\("#),
        ("RSA", Vulnerable, "signature", None, r#"\brsa\.(?:Sign|Verify|Encrypt|Decrypt)(?:PKCS1v15|PSS|OAEP)\b"#),
        ("RSA", Vulnerable, "signature", None, r#"(?i)\bssh-keygen\b[^\n]{0,200}-t\s*rsa\b|\bopenssl\s+genrsa\b|\bssh-rsa\b|-(?:algorithm|keyalg|KeyAlgorithm)\s+RSA\b"#),
        ("RSA", Vulnerable, "signature", None, r#"(?i)(?:\b|_)(?:alg|algorithm|key[-_]?type|kty)["']?\s*[:=]\s*["']?RSA\b"#),
        ("RSA", Vulnerable, "signature", None, r#"["'`](?:RS|PS)(?:256|384|512)["'`]|(?i:alg|algorithms?)\s*[:=]\s*(?:RS|PS)(?:256|384|512)\b|\bSignatureAlgorithm\.(?:RS|PS)(?:256|384|512)\b"#),
        // Cipher suites, in the OpenSSL and IANA spellings. Matching case is faster.
        ("RSA", Vulnerable, "signature", None, r#"\b(?:TLS_)?(?:ECDHE|ECDH|DHE)[-_]RSA[-_](?:WITH|AES|CHACHA|CAMELLIA|ARIA|SEED|DES|3DES|RC4|NULL)|\bTLS_(?:DH_)?RSA_(?:WITH|PSK|EXPORT)"#),
        ("ECDH", Vulnerable, "key_agreement", None, r#"\b(?:TLS_)?ECDHE?[-_](?:RSA|ECDSA|PSK|ANON)[-_]"#),
        ("DH", Vulnerable, "key_agreement", None, r#"\b(?:TLS_)?(?:DHE|EDH)[-_](?:RSA|DSS|PSK)[-_]|\bTLS_DH_(?:RSA|DSS|ANON)_"#),
        ("ECDSA", Vulnerable, "signature", None, r#"\b(?:TLS_)?ECDHE?[-_]ECDSA[-_](?:WITH|AES|CHACHA|CAMELLIA|ARIA|DES|3DES|RC4|NULL)"#),
        ("ECDSA", Vulnerable, "signature", None, r#"(?i)\b(?:NONE|SHA[-_]?(?:1|224|256|384|512))_?with_?ECDSA(?:inP1363Format)?\b|\becdsa-with-SHA\d+\b"#),
        ("ECDSA", Vulnerable, "signature", None, r#"["'`](?:ECDSA|ecdsa)["'`/]"#),
        ("ECDSA", Vulnerable, "signature", None, r#"\bECDSA_(?:sign|verify|do_|SIG_|SHA)|\bEcdsaS(?:ha(?:256|384|512)|ecurityKey)|\bECDsa(?:Cng|OpenSsl|SecurityKey)\b|\bPKey::EC\b|\b(?:EVP_PKEY|OPENSSL_KEYTYPE|KEY_ALGORITHM)_EC\b"#),
        ("ECDSA", Vulnerable, "signature", None, r#"(?i)\bssh-keygen\b[^\n]{0,200}-t\s*ecdsa\b|\becdsa-sha2-nistp"#),
        ("ECDSA", Vulnerable, "signature", None, r#"(?i)(?:\b|_)(?:alg|algorithm|key[-_]?type)["']?\s*[:=]\s*["']?ECDSA\b"#),
        ("ECDSA-P-256", Vulnerable, "signature", Some(256), r#"["'`]ES256["'`]|(?i:alg|algorithms?)\s*[:=]\s*ES256\b|\bSignatureAlgorithm\.ES256\b"#),
        ("ECDSA-P-384", Vulnerable, "signature", Some(384), r#"["'`]ES384["'`]|(?i:alg|algorithms?)\s*[:=]\s*ES384\b|\bSignatureAlgorithm\.ES384\b"#),
        ("ECDSA-P-521", Vulnerable, "signature", Some(521), r#"["'`]ES512["'`]|(?i:alg|algorithms?)\s*[:=]\s*ES512\b|\bSignatureAlgorithm\.ES512\b"#),
        ("Ed25519", Vulnerable, "signature", Some(255), r#"["'`]EdDSA["'`]|(?i:alg|algorithms?)\s*[:=]\s*EdDSA\b"#),
        ("X25519", Vulnerable, "key_agreement", Some(255), r#"\b(?i:Curve25519)(?:\.KeyAgreement\b|[^.\w]|\.(?:[^Ss]|$)|$)"#),
        ("Ed25519", Vulnerable, "signature", Some(255), r#"\bCurve25519\.Signing\b"#),
        // NaCl and libsodium name what a function does, not the curve.
        ("Ed25519", Vulnerable, "signature", Some(255), r#"(?:\b|_)crypto_sign_(?:seed_)?keypair\b|\bnacl\.sign(?:\.(?:keyPair|detached|open)\b|\()|\bnacl\.signing\b|\bcrypto_sign_detached\b"#),
        ("X25519", Vulnerable, "key_agreement", Some(255), r#"(?:\b|_)crypto_(?:box|kx)_(?:seed_)?(?:keypair|seal|easy)\b|\bnacl\.box(?:\.(?:keyPair|before|open)\b|\()|\bnacl\.public\b"#),
        ("AES", SymmetricOk, "block_cipher", None, r#"\bAES\.(?:GCM|KeyWrap)\.(?:seal|open|wrap|unwrap|SealedBox|Nonce)\b"#),
        ("DES", Vulnerable, "block_cipher", Some(56), r#"\bopenssl\s[^\n]{0,80}?\s-des(?:-(?:cbc|ecb|cfb|ofb))?(?:\s|$)"#),
        ("sntrup761x25519", Hybrid, "kem", None, r#"\bsntrup761x25519-sha512\b"#),
        ("ECDH", Vulnerable, "key_agreement", None, r#"["'`](?:ECDHE?|ecdhe?)["'`]|\bECDH-ES\b|\bECDiffieHellman(?:Cng|OpenSsl)?\b|\bcreateECDH\b|\bec\.ECDH\b|\bECDH_compute_key\b|\becdh\.P(?:256|384|521)\b|\bp(?:256|384|521)::ecdh\b|\bP(?:256|384|521)\.KeyAgreement\b|\becdh-sha2-nistp"#),
        ("DH", Vulnerable, "key_agreement", None, r#"\bgetInstance\(\s*"DH"|["'`]Diffie-?Hellman["'`]|\b(?:create|get)DiffieHellman|\bDH_(?:generate_|compute_key|new\b|get_)|\bdh\.generate_parameters\b|\bDH(?:Parameter|PublicKey|PrivateKey)Spec\b|\bopenssl\s+dhparam\b|\bssl_dhparam\b|\bffdhe\d{4}\b|\bdiffie-hellman-group"#),
        ("DSA", Vulnerable, "signature", None, r#"(?i:\b(?:NONE|SHA[-_]?(?:1|224|256|384|512))_?with_?DSA\b)|\bgetInstance\(\s*"DSA"|\bDSA\.(?:Create|generate)\b|\bDSACryptoServiceProvider\b|\bdsa\.(?:GenerateKey|GenerateParameters|generate_private_key)\b|\bDSA_(?:generate_|sign\b|verify\b|do_)|\bssh-dss\b|\bopenssl\s+(?:dsaparam|gendsa)\b|\bEVP_PKEY_DSA\b|\bPKey::DSA\b|\bssh-keygen\b[^\n]{0,200}-t\s*dsa\b"#),
        // 64-bit block ciphers, broken by key search or by birthday attacks.
        ("DES", Vulnerable, "block_cipher", Some(56), r#"\bgetInstance\(\s*"DES["/]|\bDES\.(?:Create|new|MODE_)|\bdes\.NewCipher\b|\bEVP_des_(?:cbc|ecb|cfb|ofb)|["'`](?:DES|des)-(?:CBC|ECB|CFB|OFB|cbc|ecb|cfb|ofb)\b|\bDES(?:CryptoServiceProvider|KeySpec)\b|\bDES_(?:set_key|key_sched|ecb_|cbc_|ncbc_)"#),
        ("RC2", Vulnerable, "block_cipher", None, r#"["'`](?:RC2|rc2)["'`/-]|\bEVP_rc2_|\bRC2(?:CryptoServiceProvider|\.Create)\b"#),
        ("Blowfish", Vulnerable, "block_cipher", None, r#"["'`](?i:blowfish)["'`/]|\bBlowfish\.new\b|\bEVP_bf_|["'`](?:bf|BF)-(?:cbc|ecb|cfb|ofb|CBC|ECB|CFB|OFB)\b"#),
        ("AES", SymmetricOk, "block_cipher", None, r#"["'`](?:AES|aes)["'`/]|["'`]AES-(?:GCM|CBC|CTR|KW|CCM)["'`]|\bAES\.(?:new|MODE_)|\bAes(?:\.Create|Gcm|Ccm|Cng|Managed|CryptoServiceProvider)\b|\balgorithms\.AES\b|\baes\.NewCipher\b|\bRijndael(?:Managed)?\b"#),
        ("HMAC-SHA256", SymmetricOk, "mac", None, r#"["'`]HS256["'`]|(?i:alg|algorithms?)\s*[:=]\s*HS256\b|\bSignatureAlgorithm\.HS256\b"#),
        ("HMAC-SHA384", SymmetricOk, "mac", None, r#"["'`]HS384["'`]|(?i:alg|algorithms?)\s*[:=]\s*HS384\b|\bSignatureAlgorithm\.HS384\b"#),
        ("HMAC-SHA512", SymmetricOk, "mac", None, r#"["'`]HS512["'`]|(?i:alg|algorithms?)\s*[:=]\s*HS512\b|\bSignatureAlgorithm\.HS512\b"#),
    ]
};

/// Names in text, with a key size where the name has one.
fn names() -> Vec<AlgorithmPattern> {
    vec![
        // Broken hashes.
        AlgorithmPattern {
            regex: rx(
                r#"(?i)(?:\b|EVP_|Hmac)MD5(?:\b|_(?:Init|Update|Final|CTX|DIGEST)|With|CryptoServiceProvider|Managed|Cng)"#,
            ),
            algorithm_name: "MD5",
            pqc_status: PqcStatus::Vulnerable,
            confidence: Confidence::High,
            primitive: Some("hash"),
            key_size_bits: None,
            unless: None,
            protocol_version: None,
        },
        AlgorithmPattern {
            regex: rx(
                r#"(?i)(?:\b|EVP_|Hmac)SHA[-_]?1(?:\b|_(?:Init|Update|Final|CTX|DIGEST)|With|CryptoServiceProvider|Managed|Cng)"#,
            ),
            algorithm_name: "SHA-1",
            pqc_status: PqcStatus::Vulnerable,
            confidence: Confidence::High,
            primitive: Some("hash"),
            key_size_bits: None,
            unless: None,
            protocol_version: None,
        },
        // RSA sizes.
        AlgorithmPattern {
            regex: rx(r#"(?i)\bRSA[-_:]?1024\b"#),
            algorithm_name: "RSA",
            pqc_status: PqcStatus::Vulnerable,
            confidence: Confidence::High,
            primitive: Some("signature"),
            key_size_bits: Some(1024),
            unless: None,
            protocol_version: None,
        },
        AlgorithmPattern {
            regex: rx(r#"(?i)\bRSA[-_:]?2048\b"#),
            algorithm_name: "RSA",
            pqc_status: PqcStatus::Vulnerable,
            confidence: Confidence::High,
            primitive: Some("signature"),
            key_size_bits: Some(2048),
            unless: None,
            protocol_version: None,
        },
        AlgorithmPattern {
            regex: rx(r#"(?i)\bRSA[-_:]?3072\b"#),
            algorithm_name: "RSA",
            pqc_status: PqcStatus::Vulnerable,
            confidence: Confidence::High,
            primitive: Some("signature"),
            key_size_bits: Some(3072),
            unless: None,
            protocol_version: None,
        },
        AlgorithmPattern {
            regex: rx(r#"(?i)\bRSA[-_:]?4096\b"#),
            algorithm_name: "RSA",
            pqc_status: PqcStatus::Vulnerable,
            confidence: Confidence::High,
            primitive: Some("signature"),
            key_size_bits: Some(4096),
            unless: None,
            protocol_version: None,
        },
        // Elliptic.
        AlgorithmPattern {
            regex: rx(r#"(?i)\bECDSA[-_]?P[-_]?256(?:\b|_)"#),
            algorithm_name: "ECDSA-P-256",
            pqc_status: PqcStatus::Vulnerable,
            confidence: Confidence::High,
            primitive: Some("signature"),
            key_size_bits: Some(256),
            unless: None,
            protocol_version: None,
        },
        AlgorithmPattern {
            regex: rx(r#"(?i)\bECDSA[-_]?P[-_]?384(?:\b|_)"#),
            algorithm_name: "ECDSA-P-384",
            pqc_status: PqcStatus::Vulnerable,
            confidence: Confidence::High,
            primitive: Some("signature"),
            key_size_bits: Some(384),
            unless: None,
            protocol_version: None,
        },
        AlgorithmPattern {
            regex: rx(r#"(?i)\bECDSA[-_]?P[-_]?521(?:\b|_)"#),
            algorithm_name: "ECDSA-P-521",
            pqc_status: PqcStatus::Vulnerable,
            confidence: Confidence::High,
            primitive: Some("signature"),
            key_size_bits: Some(521),
            unless: None,
            protocol_version: None,
        },
        AlgorithmPattern {
            regex: rx(r#"(?i)\bED25519\b"#),
            algorithm_name: "Ed25519",
            pqc_status: PqcStatus::Vulnerable,
            confidence: Confidence::High,
            primitive: Some("signature"),
            key_size_bits: Some(255),
            unless: None,
            protocol_version: None,
        },
        AlgorithmPattern {
            regex: rx(r#"(?i)\bED448\b"#),
            algorithm_name: "Ed448",
            pqc_status: PqcStatus::Vulnerable,
            confidence: Confidence::High,
            primitive: Some("signature"),
            key_size_bits: Some(456),
            unless: None,
            protocol_version: None,
        },
        AlgorithmPattern {
            regex: rx(r#"(?i)\bX25519\b"#),
            algorithm_name: "X25519",
            pqc_status: PqcStatus::Vulnerable,
            confidence: Confidence::High,
            primitive: Some("key_agreement"),
            key_size_bits: Some(255),
            unless: None,
            protocol_version: None,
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
            unless: None,
            protocol_version: None,
        },
        // DSA sizes.
        AlgorithmPattern {
            regex: rx(r#"(?i)\bDSA[-_]?1024\b"#),
            algorithm_name: "DSA",
            pqc_status: PqcStatus::Vulnerable,
            confidence: Confidence::High,
            primitive: Some("signature"),
            key_size_bits: Some(1024),
            unless: None,
            protocol_version: None,
        },
        AlgorithmPattern {
            regex: rx(r#"(?i)\bDSA[-_]?2048\b"#),
            algorithm_name: "DSA",
            pqc_status: PqcStatus::Vulnerable,
            confidence: Confidence::High,
            primitive: Some("signature"),
            key_size_bits: Some(2048),
            unless: None,
            protocol_version: None,
        },
        // Symmetric ok.
        AlgorithmPattern {
            regex: rx(r#"(?i)(?:\b|_)AES[-_]?256(?:[-_]?(?:GCM|CBC|CCM|CTR))?(?:\b|_)"#),
            algorithm_name: "AES-256",
            pqc_status: PqcStatus::SymmetricOk,
            confidence: Confidence::High,
            primitive: Some("block_cipher"),
            key_size_bits: Some(256),
            unless: None,
            protocol_version: None,
        },
        AlgorithmPattern {
            regex: rx(r#"(?i)(?:\b|_)AES[-_]?128(?:[-_]?(?:GCM|CBC|CCM|CTR))?(?:\b|_)"#),
            algorithm_name: "AES-128",
            pqc_status: PqcStatus::SymmetricOk,
            confidence: Confidence::High,
            primitive: Some("block_cipher"),
            key_size_bits: Some(128),
            unless: None,
            protocol_version: None,
        },
        AlgorithmPattern {
            regex: rx(r#"(?i)\bChaCha20(?:[-_]?Poly1305)?\b"#),
            algorithm_name: "ChaCha20-Poly1305",
            pqc_status: PqcStatus::SymmetricOk,
            confidence: Confidence::High,
            primitive: Some("stream_cipher"),
            key_size_bits: Some(256),
            unless: None,
            protocol_version: None,
        },
        AlgorithmPattern {
            regex: rx(
                r#"(?i)(?:\b|EVP_|Hmac)SHA[-_]?256(?:\b|_(?:Init|Update|Final|CTX|DIGEST)|With|CryptoServiceProvider|Managed|Cng)"#,
            ),
            algorithm_name: "SHA-256",
            pqc_status: PqcStatus::SymmetricOk,
            confidence: Confidence::High,
            primitive: Some("hash"),
            key_size_bits: None,
            unless: None,
            protocol_version: None,
        },
        AlgorithmPattern {
            regex: rx(
                r#"(?i)(?:\b|EVP_|Hmac)SHA[-_]?384(?:\b|_(?:Init|Update|Final|CTX|DIGEST)|With|CryptoServiceProvider|Managed|Cng)"#,
            ),
            algorithm_name: "SHA-384",
            pqc_status: PqcStatus::SymmetricOk,
            confidence: Confidence::High,
            primitive: Some("hash"),
            key_size_bits: None,
            unless: None,
            protocol_version: None,
        },
        AlgorithmPattern {
            regex: rx(
                r#"(?i)(?:\b|EVP_|Hmac)SHA[-_]?512(?:\b|_(?:Init|Update|Final|CTX|DIGEST)|With|CryptoServiceProvider|Managed|Cng)"#,
            ),
            algorithm_name: "SHA-512",
            pqc_status: PqcStatus::SymmetricOk,
            confidence: Confidence::High,
            primitive: Some("hash"),
            key_size_bits: None,
            unless: None,
            protocol_version: None,
        },
        AlgorithmPattern {
            regex: rx(r#"(?i)\bSHA3[-_]?256\b"#),
            algorithm_name: "SHA3-256",
            pqc_status: PqcStatus::SymmetricOk,
            confidence: Confidence::High,
            primitive: Some("hash"),
            key_size_bits: None,
            unless: None,
            protocol_version: None,
        },
        AlgorithmPattern {
            regex: rx(r#"(?i)\bSHA3[-_]?384\b"#),
            algorithm_name: "SHA3-384",
            pqc_status: PqcStatus::SymmetricOk,
            confidence: Confidence::High,
            primitive: Some("hash"),
            key_size_bits: None,
            unless: None,
            protocol_version: None,
        },
        AlgorithmPattern {
            regex: rx(r#"(?i)\bSHA3[-_]?512\b"#),
            algorithm_name: "SHA3-512",
            pqc_status: PqcStatus::SymmetricOk,
            confidence: Confidence::High,
            primitive: Some("hash"),
            key_size_bits: None,
            unless: None,
            protocol_version: None,
        },
        // PQC.
        AlgorithmPattern {
            regex: rx(r#"(?i)(?:\b|_)SLH[-_]?DSA(?:\b|_)"#),
            algorithm_name: "SLH-DSA",
            pqc_status: PqcStatus::Resistant,
            confidence: Confidence::High,
            primitive: Some("signature"),
            key_size_bits: None,
            unless: None,
            protocol_version: None,
        },
        AlgorithmPattern {
            regex: rx(r#"(?i)\bKyber(?:512|768|1024)?\b"#),
            algorithm_name: "Kyber",
            pqc_status: PqcStatus::Resistant,
            confidence: Confidence::High,
            primitive: Some("kem"),
            key_size_bits: None,
            unless: None,
            protocol_version: None,
        },
        AlgorithmPattern {
            regex: rx(r#"(?i)\bDilithium[2-5]?\b"#),
            algorithm_name: "Dilithium",
            pqc_status: PqcStatus::Resistant,
            confidence: Confidence::High,
            primitive: Some("signature"),
            key_size_bits: None,
            unless: None,
            protocol_version: None,
        },
        AlgorithmPattern {
            regex: rx(r#"(?i)\bXMSS\b"#),
            algorithm_name: "XMSS",
            pqc_status: PqcStatus::Resistant,
            confidence: Confidence::High,
            primitive: Some("signature"),
            key_size_bits: None,
            unless: None,
            protocol_version: None,
        },
        AlgorithmPattern {
            regex: rx(r#"(?i)\bFN[-_]?DSA\b"#),
            algorithm_name: "FN-DSA",
            pqc_status: PqcStatus::Resistant,
            confidence: Confidence::High,
            primitive: Some("signature"),
            key_size_bits: None,
            unless: None,
            protocol_version: None,
        },
        // Hybrid signal.
        AlgorithmPattern {
            regex: rx(r#"(?i)(?:\b|_)X25519_?MLKEM768(?:\b|_)|\bmlkem768x25519-sha256\b"#),
            algorithm_name: "X25519MLKEM768",
            pqc_status: PqcStatus::Hybrid,
            confidence: Confidence::High,
            primitive: Some("kem"),
            key_size_bits: None,
            unless: None,
            protocol_version: None,
        },
        AlgorithmPattern {
            regex: rx(r#"(?i)(?:\b|_)SecP256r1_?MLKEM768(?:\b|_)|\bmlkem768nistp256-sha256\b"#),
            algorithm_name: "SecP256r1MLKEM768",
            pqc_status: PqcStatus::Hybrid,
            confidence: Confidence::High,
            primitive: Some("kem"),
            key_size_bits: None,
            unless: None,
            protocol_version: None,
        },
        AlgorithmPattern {
            regex: rx(r#"(?i)(?:\b|_)SecP384r1_?MLKEM1024(?:\b|_)|\bmlkem1024nistp384-sha384\b"#),
            algorithm_name: "SecP384r1MLKEM1024",
            pqc_status: PqcStatus::Hybrid,
            confidence: Confidence::High,
            primitive: Some("kem"),
            key_size_bits: None,
            unless: None,
            protocol_version: None,
        },
        // Other broken or weak primitives.
        AlgorithmPattern {
            regex: rx(
                r#"(?i)(?:\b|_)3DES(?:\b|_)|\b(?:New)?TripleDES(?:\b|Cipher|CryptoServiceProvider|Cng)|(?:\b|EVP_)DES[-_]EDE3?(?:\b|_)|\bDES[-_]CBC3(?:\b|[-_])"#,
            ),
            algorithm_name: "3DES",
            pqc_status: PqcStatus::Vulnerable,
            confidence: Confidence::High,
            primitive: Some("block_cipher"),
            key_size_bits: Some(168),
            unless: None,
            protocol_version: None,
        },
        AlgorithmPattern {
            regex: rx(r#"(?i)(?:\b|_)RC4(?:\b|_)"#),
            algorithm_name: "RC4",
            pqc_status: PqcStatus::Vulnerable,
            confidence: Confidence::High,
            primitive: Some("stream_cipher"),
            key_size_bits: None,
            unless: None,
            protocol_version: None,
        },
        // JWT alg tokens (often appear inside JSON or code).
        AlgorithmPattern {
            regex: rx(r#""alg"\s*:\s*"(?:RS|PS)(?:256|384|512)""#),
            algorithm_name: "RSA",
            pqc_status: PqcStatus::Vulnerable,
            confidence: Confidence::High,
            primitive: Some("signature"),
            key_size_bits: Some(2048),
            unless: None,
            protocol_version: None,
        },
        AlgorithmPattern {
            regex: rx(r#""alg"\s*:\s*"ES256""#),
            algorithm_name: "ECDSA-P-256",
            pqc_status: PqcStatus::Vulnerable,
            confidence: Confidence::High,
            primitive: Some("signature"),
            key_size_bits: Some(256),
            unless: None,
            protocol_version: None,
        },
        AlgorithmPattern {
            regex: rx(r#""alg"\s*:\s*"ES384""#),
            algorithm_name: "ECDSA-P-384",
            pqc_status: PqcStatus::Vulnerable,
            confidence: Confidence::High,
            primitive: Some("signature"),
            key_size_bits: Some(384),
            unless: None,
            protocol_version: None,
        },
        AlgorithmPattern {
            regex: rx(r#""alg"\s*:\s*"ES512""#),
            algorithm_name: "ECDSA-P-521",
            pqc_status: PqcStatus::Vulnerable,
            confidence: Confidence::High,
            primitive: Some("signature"),
            key_size_bits: Some(521),
            unless: None,
            protocol_version: None,
        },
        AlgorithmPattern {
            regex: rx(r#""alg"\s*:\s*"EdDSA""#),
            algorithm_name: "Ed25519",
            pqc_status: PqcStatus::Vulnerable,
            confidence: Confidence::High,
            primitive: Some("signature"),
            key_size_bits: Some(255),
            unless: None,
            protocol_version: None,
        },
        AlgorithmPattern {
            regex: rx(r#""alg"\s*:\s*"HS256""#),
            algorithm_name: "HMAC-SHA256",
            pqc_status: PqcStatus::SymmetricOk,
            confidence: Confidence::High,
            primitive: Some("mac"),
            key_size_bits: None,
            unless: None,
            protocol_version: None,
        },
        AlgorithmPattern {
            regex: rx(r#""alg"\s*:\s*"HS384""#),
            algorithm_name: "HMAC-SHA384",
            pqc_status: PqcStatus::SymmetricOk,
            confidence: Confidence::High,
            primitive: Some("mac"),
            key_size_bits: None,
            unless: None,
            protocol_version: None,
        },
        AlgorithmPattern {
            regex: rx(r#""alg"\s*:\s*"HS512""#),
            algorithm_name: "HMAC-SHA512",
            pqc_status: PqcStatus::SymmetricOk,
            confidence: Confidence::High,
            primitive: Some("mac"),
            key_size_bits: None,
            unless: None,
            protocol_version: None,
        },
        // Names that identify an algorithm other than by its usual spelling.
        AlgorithmPattern {
            regex: rx(r#"(?i)(?:\b|_)AES[-_]?192(?:[-_]?(?:GCM|CBC|CCM|CTR))?(?:\b|_)"#),
            algorithm_name: "AES-192",
            pqc_status: PqcStatus::SymmetricOk,
            confidence: Confidence::High,
            primitive: Some("block_cipher"),
            key_size_bits: Some(192),
            unless: None,
            protocol_version: None,
        },
        AlgorithmPattern {
            regex: rx(
                r#"(?i)(?:\b|_)(?:secp256r1|prime256v1)\b|["'`]P-256["'`]|- P-256\b|\bnistP256\b|\belliptic\.P256\b|\bp256::ecdsa\b|\bP256\.Signing\b"#,
            ),
            algorithm_name: "ECDSA-P-256",
            pqc_status: PqcStatus::Vulnerable,
            confidence: Confidence::High,
            primitive: Some("signature"),
            key_size_bits: Some(256),
            unless: None,
            protocol_version: None,
        },
        AlgorithmPattern {
            regex: rx(
                r#"(?i)(?:\b|_)(?:secp384r1)\b|["'`]P-384["'`]|- P-384\b|\bnistP384\b|\belliptic\.P384\b|\bp384::ecdsa\b|\bP384\.Signing\b"#,
            ),
            algorithm_name: "ECDSA-P-384",
            pqc_status: PqcStatus::Vulnerable,
            confidence: Confidence::High,
            primitive: Some("signature"),
            key_size_bits: Some(384),
            unless: None,
            protocol_version: None,
        },
        AlgorithmPattern {
            regex: rx(
                r#"(?i)(?:\b|_)(?:secp521r1)\b|["'`]P-521["'`]|- P-521\b|\bnistP521\b|\belliptic\.P521\b|\bp521::ecdsa\b|\bP521\.Signing\b"#,
            ),
            algorithm_name: "ECDSA-P-521",
            pqc_status: PqcStatus::Vulnerable,
            confidence: Confidence::High,
            primitive: Some("signature"),
            key_size_bits: Some(521),
            unless: None,
            protocol_version: None,
        },
        AlgorithmPattern {
            regex: rx(r#"(?i)\bsecp256k1\b|\bES256K\b"#),
            algorithm_name: "ECDSA-secp256k1",
            pqc_status: PqcStatus::Vulnerable,
            confidence: Confidence::High,
            primitive: Some("signature"),
            key_size_bits: Some(256),
            unless: None,
            protocol_version: None,
        },
        AlgorithmPattern {
            regex: rx(r#"(?i)\bARC4\b|\bARCFOUR\b"#),
            algorithm_name: "RC4",
            pqc_status: PqcStatus::Vulnerable,
            confidence: Confidence::High,
            primitive: Some("stream_cipher"),
            key_size_bits: None,
            unless: None,
            protocol_version: None,
        },
        AlgorithmPattern {
            regex: rx(r#"(?i)\bDESede(?:KeySpec)?\b"#),
            algorithm_name: "3DES",
            pqc_status: PqcStatus::Vulnerable,
            confidence: Confidence::High,
            primitive: Some("block_cipher"),
            key_size_bits: Some(168),
            unless: None,
            protocol_version: None,
        },
        AlgorithmPattern {
            regex: rx(r#"(?i)(?:\b|_)X-?Wing(?:MLKEM768X25519)?\b"#),
            algorithm_name: "X-Wing",
            pqc_status: PqcStatus::Hybrid,
            confidence: Confidence::High,
            primitive: Some("kem"),
            key_size_bits: None,
            unless: None,
            protocol_version: None,
        },
        AlgorithmPattern {
            regex: rx(r#"(?i)\bHSS[-_/]?LMS\b|\bLMS[-_/]?HSS\b"#),
            algorithm_name: "HSS-LMS",
            pqc_status: PqcStatus::Resistant,
            confidence: Confidence::High,
            primitive: Some("signature"),
            key_size_bits: None,
            unless: None,
            protocol_version: None,
        },
        AlgorithmPattern {
            regex: rx(r#"(?i)\bXMSS[-_]?MT\b"#),
            algorithm_name: "XMSS",
            pqc_status: PqcStatus::Resistant,
            confidence: Confidence::High,
            primitive: Some("signature"),
            key_size_bits: None,
            unless: None,
            protocol_version: None,
        },
        AlgorithmPattern {
            regex: rx(r#"(?i)\bFalcon[-_]?(?:512|1024)\b"#),
            algorithm_name: "FN-DSA",
            pqc_status: PqcStatus::Resistant,
            confidence: Confidence::High,
            primitive: Some("signature"),
            key_size_bits: None,
            unless: None,
            protocol_version: None,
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
            unless: None,
            protocol_version: None,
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
            unless: None,
            protocol_version: None,
        },
    ]
}

/// Lower-confidence library import patterns. Detect that crypto is in use,
/// even when we cannot infer the algorithm.
#[derive(Debug, Clone)]
pub struct LibraryPattern {
    pub regex: Regex,
    pub library_name: &'static str,
    pub language: Language,
    pub confidence: Confidence,
}

/// Library imports. They show that cryptography is in use even when the algorithm
/// cannot be inferred. Password hashing libraries are left out: they are not part
/// of a post-quantum migration.
pub static LIBRARIES: Lazy<Vec<LibraryPattern>> = Lazy::new(|| {
    IMPORTS
        .iter()
        .map(|&(library_name, language, regex)| LibraryPattern {
            regex: rx(regex),
            library_name,
            language,
            confidence: Confidence::Medium,
        })
        .collect()
});

#[rustfmt::skip]
const IMPORTS: &[(&str, Language, &str)] = &[
    ("ring", Language::Rust, r#"\buse\s+(?:ring)(?:::|;)"#),
    ("rustls", Language::Rust, r#"\buse\s+(?:rustls)(?:::|;)"#),
    ("openssl", Language::Rust, r#"\buse\s+(?:openssl)(?:::|;)"#),
    ("sha2", Language::Rust, r#"\buse\s+(?:sha2)(?:::|;)"#),
    ("rsa", Language::Rust, r#"\buse\s+(?:rsa)(?:::|;)"#),
    ("ed25519-dalek", Language::Rust, r#"\buse\s+(?:ed25519_dalek)(?:::|;)"#),
    ("aws-lc-rs", Language::Rust, r#"\buse\s+(?:aws_lc_rs)(?:::|;)"#),
    ("p256", Language::Rust, r#"\buse\s+(?:p256)(?:::|;)"#),
    ("p384", Language::Rust, r#"\buse\s+(?:p384)(?:::|;)"#),
    ("p521", Language::Rust, r#"\buse\s+(?:p521)(?:::|;)"#),
    ("k256", Language::Rust, r#"\buse\s+(?:k256)(?:::|;)"#),
    ("x25519-dalek", Language::Rust, r#"\buse\s+(?:x25519_dalek)(?:::|;)"#),
    ("curve25519-dalek", Language::Rust, r#"\buse\s+(?:curve25519_dalek)(?:::|;)"#),
    ("aes", Language::Rust, r#"\buse\s+(?:aes|aes_gcm|aes_gcm_siv|aes_siv)(?:::|;)"#),
    ("chacha20poly1305", Language::Rust, r#"\buse\s+(?:chacha20poly1305)(?:::|;)"#),
    ("md5", Language::Rust, r#"\buse\s+(?:md5|md_5)(?:::|;)"#),
    ("sha1", Language::Rust, r#"\buse\s+(?:sha1)(?:::|;)"#),
    ("sha3", Language::Rust, r#"\buse\s+(?:sha3)(?:::|;)"#),
    ("native-tls", Language::Rust, r#"\buse\s+(?:native_tls)(?:::|;)"#),
    ("boring", Language::Rust, r#"\buse\s+(?:boring)(?:::|;)"#),
    ("jsonwebtoken", Language::Rust, r#"\buse\s+(?:jsonwebtoken)(?:::|;)"#),
    ("ml-kem", Language::Rust, r#"\buse\s+(?:ml_kem)(?:::|;)"#),
    ("ml-dsa", Language::Rust, r#"\buse\s+(?:ml_dsa)(?:::|;)"#),
    ("slh-dsa", Language::Rust, r#"\buse\s+(?:slh_dsa)(?:::|;)"#),
    ("pqcrypto", Language::Rust, r#"\buse\s+(?:pqcrypto\w*)(?:::|;)"#),
    ("oqs", Language::Rust, r#"\buse\s+(?:oqs)(?:::|;)"#),
    ("orion", Language::Rust, r#"\buse\s+(?:orion)(?:::|;)"#),
    ("sodiumoxide", Language::Rust, r#"\buse\s+(?:sodiumoxide)(?:::|;)"#),
    ("hpke", Language::Rust, r#"\buse\s+(?:hpke)(?:::|;)"#),
    ("PKCS#11", Language::Rust, r#"\buse\s+(?:cryptoki|pkcs11)(?:::|;)"#),
    ("ecdsa", Language::Rust, r#"\buse\s+(?:ecdsa)(?:::|;)"#),
    ("des", Language::Rust, r#"\buse\s+(?:des)(?:::|;)"#),
    ("russh", Language::Rust, r#"\buse\s+(?:russh)(?:::|;)"#),
    ("snow", Language::Rust, r#"\buse\s+(?:snow)(?:::|;)"#),
    ("sequoia-openpgp", Language::Rust, r#"\buse\s+(?:sequoia_openpgp)(?:::|;)"#),
    ("josekit", Language::Rust, r#"\buse\s+(?:josekit)(?:::|;)"#),
    ("stdlib crypto", Language::Go, r#""crypto(?:/[a-z0-9]+)+""#),
    ("x/crypto", Language::Go, r#""golang\.org/x/crypto(?:/[a-z0-9_]+)+""#),
    ("circl", Language::Go, r#""github\.com/cloudflare/circl/"#),
    ("golang-jwt", Language::Go, r#""github\.com/(?:golang-jwt/jwt|dgrijalva/jwt-go)"#),
    ("go-jose", Language::Go, r#""github\.com/(?:go-jose/go-jose|lestrrat-go/jwx)"#),
    ("age", Language::Go, r#""filippo\.io/age"#),
    ("PKCS#11", Language::Go, r#""github\.com/(?:miekg/pkcs11|ThalesGroup/crypto11|ThalesIgnite/crypto11)"#),
    ("go-crypto", Language::Go, r#""github\.com/ProtonMail/go-crypto/"#),
    ("liboqs-go", Language::Go, r#""github\.com/open-quantum-safe/liboqs-go/"#),
    ("Tink", Language::Go, r#""github\.com/(?:tink-crypto/tink-go|google/tink/go)"#),
    ("cryptography", Language::Python, r#"(?m)^[ \t]*(?:from|import)\s+(?:cryptography)\b"#),
    ("pycryptodome", Language::Python, r#"(?m)^[ \t]*(?:from|import)\s+(?:Crypto|Cryptodome)\b"#),
    ("hashlib", Language::Python, r#"(?m)^[ \t]*(?:from|import)\s+(?:hashlib)\b"#),
    ("ssl", Language::Python, r#"(?m)^[ \t]*(?:from|import)\s+(?:ssl)\b"#),
    ("pyjwt", Language::Python, r#"(?m)^[ \t]*(?:from|import)\s+(?:jwt)\b"#),
    ("PyNaCl", Language::Python, r#"(?m)^[ \t]*(?:from|import)\s+(?:nacl)\b"#),
    ("paramiko", Language::Python, r#"(?m)^[ \t]*(?:from|import)\s+(?:paramiko)\b"#),
    ("python-jose", Language::Python, r#"(?m)^[ \t]*(?:from|import)\s+(?:jose)\b"#),
    ("Authlib", Language::Python, r#"(?m)^[ \t]*(?:from|import)\s+(?:authlib)\b"#),
    ("rsa", Language::Python, r#"(?m)^[ \t]*(?:from|import)\s+(?:rsa)\b"#),
    ("ecdsa", Language::Python, r#"(?m)^[ \t]*(?:from|import)\s+(?:ecdsa)\b"#),
    ("pyOpenSSL", Language::Python, r#"(?m)^[ \t]*(?:from|import)\s+(?:OpenSSL)\b"#),
    ("M2Crypto", Language::Python, r#"(?m)^[ \t]*(?:from|import)\s+(?:M2Crypto)\b"#),
    ("liboqs-python", Language::Python, r#"(?m)^[ \t]*(?:from|import)\s+(?:oqs)\b"#),
    ("PKCS#11", Language::Python, r#"(?m)^[ \t]*(?:from|import)\s+(?:pkcs11|PyKCS11)\b"#),
    ("python-gnupg", Language::Python, r#"(?m)^[ \t]*(?:from|import)\s+(?:gnupg)\b"#),
    ("Tink", Language::Python, r#"(?m)^[ \t]*(?:from|import)\s+(?:tink)\b"#),
    ("asyncssh", Language::Python, r#"(?m)^[ \t]*(?:from|import)\s+(?:asyncssh)\b"#),
    ("node:crypto", Language::JavaScript, r#"(?:\brequire\(\s*|\bfrom\s+|\bimport\s*\(?\s*)["'](?:(?:node:)?crypto)["']"#),
    ("node-forge", Language::JavaScript, r#"(?:\brequire\(\s*|\bfrom\s+|\bimport\s*\(?\s*)["'](?:node-forge)["']"#),
    ("tweetnacl", Language::JavaScript, r#"(?:\brequire\(\s*|\bfrom\s+|\bimport\s*\(?\s*)["'](?:tweetnacl)["']"#),
    ("jsonwebtoken", Language::JavaScript, r#"(?:\brequire\(\s*|\bfrom\s+|\bimport\s*\(?\s*)["'](?:jsonwebtoken)["']"#),
    ("crypto-js", Language::JavaScript, r#"(?:\brequire\(\s*|\bfrom\s+|\bimport\s*\(?\s*)["'](?:crypto-js(?:/[^"\']*)?)["']"#),
    ("jose", Language::JavaScript, r#"(?:\brequire\(\s*|\bfrom\s+|\bimport\s*\(?\s*)["'](?:jose|node-jose)["']"#),
    ("elliptic", Language::JavaScript, r#"(?:\brequire\(\s*|\bfrom\s+|\bimport\s*\(?\s*)["'](?:elliptic)["']"#),
    ("noble", Language::JavaScript, r#"(?:\brequire\(\s*|\bfrom\s+|\bimport\s*\(?\s*)["'](?:@noble/[^"\']+)["']"#),
    ("libsodium", Language::JavaScript, r#"(?:\brequire\(\s*|\bfrom\s+|\bimport\s*\(?\s*)["'](?:libsodium-wrappers(?:-sumo)?|sodium-native)["']"#),
    ("jsrsasign", Language::JavaScript, r#"(?:\brequire\(\s*|\bfrom\s+|\bimport\s*\(?\s*)["'](?:jsrsasign)["']"#),
    ("openpgp", Language::JavaScript, r#"(?:\brequire\(\s*|\bfrom\s+|\bimport\s*\(?\s*)["'](?:openpgp)["']"#),
    ("PKCS#11", Language::JavaScript, r#"(?:\brequire\(\s*|\bfrom\s+|\bimport\s*\(?\s*)["'](?:graphene-pk11|pkcs11js)["']"#),
    ("node:tls", Language::JavaScript, r#"(?:\brequire\(\s*|\bfrom\s+|\bimport\s*\(?\s*)["'](?:(?:node:)?tls)["']"#),
    ("ssh2", Language::JavaScript, r#"(?:\brequire\(\s*|\bfrom\s+|\bimport\s*\(?\s*)["'](?:ssh2)["']"#),
    ("WebCrypto", Language::JavaScript, r#"\bcrypto\.subtle\."#),
    ("javax.crypto", Language::Java, r#"\bimport\s+(?:static\s+)?(?:javax\.crypto)\."#),
    ("java.security", Language::Java, r#"\bimport\s+(?:static\s+)?(?:java\.security)\."#),
    ("javax.net.ssl", Language::Java, r#"\bimport\s+(?:static\s+)?(?:javax\.net\.ssl)\."#),
    ("BouncyCastle", Language::Java, r#"\bimport\s+(?:static\s+)?(?:org\.bouncycastle)\."#),
    ("jjwt", Language::Java, r#"\bimport\s+(?:static\s+)?(?:io\.jsonwebtoken)\."#),
    ("nimbus-jose-jwt", Language::Java, r#"\bimport\s+(?:static\s+)?(?:com\.nimbusds\.jose)\."#),
    ("java-jwt", Language::Java, r#"\bimport\s+(?:static\s+)?(?:com\.auth0\.jwt)\."#),
    ("Tink", Language::Java, r#"\bimport\s+(?:static\s+)?(?:com\.google\.crypto\.tink)\."#),
    ("commons-codec", Language::Java, r#"\bimport\s+(?:static\s+)?(?:org\.apache\.commons\.codec\.digest)\."#),
    ("Conscrypt", Language::Java, r#"\bimport\s+(?:static\s+)?(?:org\.conscrypt)\."#),
    ("Android Keystore", Language::Java, r#"\bimport\s+(?:static\s+)?(?:android\.security\.keystore)\."#),
    ("PKCS#11", Language::Java, r#"\bimport\s+(?:static\s+)?(?:iaik\.pkcs\.pkcs11|sun\.security\.pkcs11)\."#),
    ("Jasypt", Language::Java, r#"\bimport\s+(?:static\s+)?(?:org\.jasypt)\."#),
    ("jose4j", Language::Java, r#"\bimport\s+(?:static\s+)?(?:org\.jose4j)\."#),
    ("Spring Security Crypto", Language::Java, r#"\bimport\s+(?:static\s+)?(?:org\.springframework\.security\.crypto)\."#),
    ("JSch", Language::Java, r#"\bimport\s+(?:static\s+)?(?:com\.jcraft\.jsch)\."#),
    ("Apache MINA SSHD", Language::Java, r#"\bimport\s+(?:static\s+)?(?:org\.apache\.sshd)\."#),
    ("System.Security.Cryptography", Language::DotNet, r#"\b(?:using|Imports|open)\s+(?:static\s+)?(?:System\.Security\.Cryptography)\b"#),
    ("System.Net.Security", Language::DotNet, r#"\b(?:using|Imports|open)\s+(?:static\s+)?(?:System\.Net\.Security)\b"#),
    ("BouncyCastle", Language::DotNet, r#"\b(?:using|Imports|open)\s+(?:static\s+)?(?:Org\.BouncyCastle)\b"#),
    ("Microsoft.IdentityModel", Language::DotNet, r#"\b(?:using|Imports|open)\s+(?:static\s+)?(?:Microsoft\.IdentityModel|System\.IdentityModel\.Tokens\.Jwt)\b"#),
    ("NSec", Language::DotNet, r#"\b(?:using|Imports|open)\s+(?:static\s+)?(?:NSec\.Cryptography)\b"#),
    ("PKCS#11", Language::DotNet, r#"\b(?:using|Imports|open)\s+(?:static\s+)?(?:Net\.Pkcs11Interop)\b"#),
    ("SSH.NET", Language::DotNet, r#"\b(?:using|Imports|open)\s+(?:static\s+)?(?:Renci\.SshNet)\b"#),
    ("openssl", Language::C, r#"(?m)^[ \t]*#\s*(?:include|import)\s*[<"](?:openssl/)"#),
    ("mbedtls", Language::C, r#"(?m)^[ \t]*#\s*(?:include|import)\s*[<"](?:mbedtls/|psa/crypto)"#),
    ("wolfssl", Language::C, r#"(?m)^[ \t]*#\s*(?:include|import)\s*[<"](?:wolfssl/|wolfcrypt/)"#),
    ("libsodium", Language::C, r#"(?m)^[ \t]*#\s*(?:include|import)\s*[<"](?:sodium\.h|sodium/)"#),
    ("libgcrypt", Language::C, r#"(?m)^[ \t]*#\s*(?:include|import)\s*[<"](?:gcrypt\.h)"#),
    ("gnutls", Language::C, r#"(?m)^[ \t]*#\s*(?:include|import)\s*[<"](?:gnutls/|nettle/)"#),
    ("cryptopp", Language::C, r#"(?m)^[ \t]*#\s*(?:include|import)\s*[<"](?:cryptopp/|crypto\+\+/)"#),
    ("botan", Language::C, r#"(?m)^[ \t]*#\s*(?:include|import)\s*[<"](?:botan/)"#),
    ("liboqs", Language::C, r#"(?m)^[ \t]*#\s*(?:include|import)\s*[<"](?:oqs/)"#),
    ("CommonCrypto", Language::C, r#"(?m)^[ \t]*#\s*(?:include|import)\s*[<"](?:CommonCrypto/)"#),
    ("Windows CNG", Language::C, r#"(?m)^[ \t]*#\s*(?:include|import)\s*[<"](?:(?i:bcrypt|ncrypt|wincrypt)\.h)"#),
    ("s2n-tls", Language::C, r#"(?m)^[ \t]*#\s*(?:include|import)\s*[<"](?:s2n\.h)"#),
    ("nss", Language::C, r#"(?m)^[ \t]*#\s*(?:include|import)\s*[<"](?:nss/)?(?:pk11pub\.h|nss\.h)"#),
    ("PKCS#11", Language::C, r#"(?m)^[ \t]*#\s*(?:include|import)\s*[<"](?:(?:(?:pkcs11|p11-kit|cryptoki)/)?(?:pkcs11|cryptoki)\w*\.h)"#),
    ("libssh", Language::C, r#"(?m)^[ \t]*#\s*(?:include|import)\s*[<"](?:libssh/)"#),
    ("libssh2", Language::C, r#"(?m)^[ \t]*#\s*(?:include|import)\s*[<"](?:libssh2\.h)"#),
    ("libtomcrypt", Language::C, r#"(?m)^[ \t]*#\s*(?:include|import)\s*[<"](?:tomcrypt\.h)"#),
    ("GPGME", Language::C, r#"(?m)^[ \t]*#\s*(?:include|import)\s*[<"](?:gpgme\.h)"#),
    ("openssl", Language::Ruby, r#"(?m)^[ \t]*require\s+["'](?:openssl)["'/]"#),
    ("digest", Language::Ruby, r#"(?m)^[ \t]*require\s+["'](?:digest)["'/]"#),
    ("ruby-jwt", Language::Ruby, r#"(?m)^[ \t]*require\s+["'](?:jwt)["'/]"#),
    ("rbnacl", Language::Ruby, r#"(?m)^[ \t]*require\s+["'](?:rbnacl)["'/]"#),
    ("net-ssh", Language::Ruby, r#"(?m)^[ \t]*require\s+["'](?:net/ssh)["'/]"#),
    ("ed25519", Language::Ruby, r#"(?m)^[ \t]*require\s+["'](?:ed25519)["'/]"#),
    ("openssl", Language::Php, r#"\bopenssl_[a-z0-9_]+\s*\("#),
    ("libsodium", Language::Php, r#"\bsodium_crypto_"#),
    ("phpseclib", Language::Php, r#"\bphpseclib\d?\\"#),
    ("php-jwt", Language::Php, r#"\bFirebase\\JWT\\"#),
    ("lcobucci/jwt", Language::Php, r#"\bLcobucci\\JWT\\"#),
    ("CryptoKit", Language::Swift, r#"(?m)^[ \t]*(?:@\w+\s+)?import\s+(?:CryptoKit|Crypto)\b"#),
    ("CommonCrypto", Language::Swift, r#"(?m)^[ \t]*(?:@\w+\s+)?import\s+CommonCrypto\b"#),
    ("CryptoSwift", Language::Swift, r#"(?m)^[ \t]*(?:@\w+\s+)?import\s+CryptoSwift\b"#),
    ("SwiftNIO SSL", Language::Swift, r#"(?m)^[ \t]*(?:@\w+\s+)?import\s+NIOSSL\b"#),
    ("pointycastle", Language::Dart, r#"\bimport\s+["']package:pointycastle/"#),
    ("crypto", Language::Dart, r#"\bimport\s+["']package:(?:crypto|cryptography)/"#),
    ("encrypt", Language::Dart, r#"\bimport\s+["']package:encrypt/"#),
    ("Digest", Language::Perl, r#"(?m)^[ \t]*use\s+Digest::"#),
    ("Crypt", Language::Perl, r#"(?m)^[ \t]*use\s+Crypt::"#),
    ("System.Security.Cryptography", Language::PowerShell, r#"\bSecurity\.Cryptography\b"#),
];

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// The .NET edition embeds this file, and the PowerShell module has a copy. Set `BOAB_UPDATE_GOLDEN=1` to rewrite it.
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
                    "unless": p.unless,
                    "protocol_version": p.protocol_version,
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
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let path = root.join("data/codebase-patterns.json");
        let module = root.join("powershell/Boab/Data/codebase-patterns.json");
        if std::env::var_os("BOAB_UPDATE_GOLDEN").is_some() {
            let text = serde_json::to_string_pretty(&current).unwrap() + "\n";
            std::fs::write(&path, &text).unwrap();
            std::fs::write(&module, &text).unwrap();
        }
        for path in [path, module] {
            let stored: serde_json::Value =
                serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
            assert_eq!(stored, current, "run with BOAB_UPDATE_GOLDEN=1");
        }
    }

    /// The regex engine first searches for the text that a match can start with.
    /// With a character class in front, or too many beginnings, it cannot, and
    /// every scan becomes ten times slower. Move a new spelling that breaks this
    /// into a pattern of its own.
    #[test]
    fn patterns_start_with_text_to_search_for() {
        use regex_syntax::hir::literal::Extractor;
        let searchable = |regex: &str| {
            let parsed = regex_syntax::parse(regex).unwrap();
            let mut starts = Extractor::new().extract(&parsed);
            starts.optimize_for_prefix_by_preference();
            starts.literals().is_some_and(|l| l.len() <= 64)
        };
        for p in GENERIC.iter() {
            assert!(searchable(p.regex.as_str()), "{}", p.regex);
        }
        for slow in [
            r"(?:\b|[A-Z_])MLKEM",
            r#"(?i)(?:\b|_)(?:alg|algorithm|key[-_]?(?:type|algorithm)|kty)["']?\s*[:=]\s*["']?RSA\b"#,
        ] {
            assert!(!searchable(slow), "{slow}");
        }
    }

    /// Recording a hybrid as ML-KEM alone would hide that it is one.
    #[test]
    fn a_hybrid_is_not_also_ml_kem() {
        for text in [
            "X25519_MLKEM768",
            "SSL_GROUP_X25519_MLKEM768",
            "X25519MLKEM768",
        ] {
            let mut found = Vec::new();
            for_each_algorithm(text, |p, _, _| {
                found.push(p.algorithm_name);
                true
            });
            assert_eq!(found, ["X25519MLKEM768"], "{text}");
        }
    }

    #[test]
    fn signing_with_curve25519_is_ed25519() {
        let mut found = Vec::new();
        for_each_algorithm("Curve25519.Signing.PrivateKey()", |p, _, _| {
            found.push(p.algorithm_name);
            true
        });
        assert_eq!(found, ["Ed25519"]);
    }

    /// The other editions check the same file.
    #[test]
    fn library_calls_configuration_and_commands_are_found() {
        let cases = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures/crypto-calls.txt"),
        )
        .unwrap();
        let mut problems = Vec::new();
        for case in cases.lines().filter(|l| !l.starts_with('#')) {
            let (algorithm, text) = case.split_once('|').unwrap();
            let mut found = Vec::new();
            for_each_algorithm(text, |p, _, _| {
                found.push(p.algorithm_name);
                true
            });
            // A curve or key size named in the text is more precise.
            let algorithm = algorithm.trim();
            let ok = found
                .iter()
                .any(|f| *f == algorithm || f.starts_with(&format!("{algorithm}-")));
            if ok == algorithm.is_empty() || (algorithm.is_empty() && !found.is_empty()) {
                problems.push(format!("{case}: found {found:?}"));
            }
        }
        assert!(problems.is_empty(), "{problems:#?}");
    }

    /// The other editions check the same file.
    #[test]
    fn key_sizes_beside_the_algorithm_are_recorded() {
        let path =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/key-sizes.txt");
        let mut problems = Vec::new();
        for case in std::fs::read_to_string(path).unwrap().lines() {
            if case.starts_with('#') {
                continue;
            }
            let parts: Vec<&str> = case.splitn(3, '|').map(str::trim).collect();
            let mut found = Vec::new();
            for_each_algorithm(&parts[2].replace("\\n", "\n"), |p, _, _| {
                if p.algorithm_name == parts[0] {
                    found.push(p.key_size_bits);
                }
                true
            });
            let bits = parts[1].parse().ok();
            if found.is_empty() || found.iter().any(|f| *f != bits) {
                problems.push(format!("{case}: found {found:?}"));
            }
        }
        assert!(problems.is_empty(), "{problems:#?}");
    }

    /// The other editions check the same file.
    #[test]
    fn crypto_libraries_are_recognised_in_each_language() {
        let cases = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures/crypto-imports.txt"),
        )
        .unwrap();
        for case in cases.lines().filter(|l| !l.starts_with('#')) {
            let [extension, library, text] = case.splitn(3, '|').collect::<Vec<_>>()[..] else {
                panic!("{case}");
            };
            let file = format!("x.{}", extension.trim());
            let language =
                Language::from_path(std::path::Path::new(&file)).unwrap_or(Language::Generic);
            let found: Vec<_> = LIBRARIES
                .iter()
                .filter(|p| p.language == language && p.regex.is_match(text.trim_start()))
                .map(|p| p.library_name)
                .collect();
            let expected: Vec<_> = Some(library.trim())
                .filter(|l| !l.is_empty())
                .into_iter()
                .collect();
            assert_eq!(found, expected, "{case}");
        }
    }

    #[test]
    fn alternative_spellings_and_key_generation_calls_are_found() {
        let found = |text: &str| -> Vec<(&str, Option<u32>)> {
            let mut found = Vec::new();
            for_each_algorithm(text, |p, _, _| {
                found.push((p.algorithm_name, p.key_size_bits));
                true
            });
            found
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
        // The call and the comment both name the size.
        assert_eq!(
            found("RSA.Create(4096); // RSA-4096"),
            [("RSA", Some(4096)), ("RSA", Some(4096))]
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
