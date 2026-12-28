//! Codebase scanner: walks a directory, applies per-language pattern packs,
//! and emits findings.

use once_cell::sync::Lazy;
use regex::Regex;
use sha2::{Digest, Sha256};
use std::borrow::Cow;
use std::collections::HashSet;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use ignore::WalkBuilder;
use serde_json::json;
use uuid::Uuid;

use crate::model::finding::{Confidence, Finding, SourceType};
use crate::model::scan::{Scan, ScanStatus, ScanType};
use time::OffsetDateTime;

mod manifests;
pub mod patterns;

use patterns::{for_each_algorithm, Language, LIBRARIES};

/// A TLS version set in code or configuration, as opposed to one negotiated.
pub const KIND_TLS_SETTING: &str = "tls_setting";

const DEFAULT_EXCLUDES: &[&str] = &[
    "node_modules",
    "vendor",
    ".venv",
    "venv",
    "target",
    "dist",
    "build",
    ".git",
];

/// Files matching these extensions are bytes-only and treated as crypto material findings.
const CERT_KEY_EXTS: &[&str] = &[
    "pem", "crt", "cer", "der", "p7b", "p12", "pfx", "jks", "jceks", "key",
];

/// Maximum source text file size read into memory (4 MiB).
const MAX_CODEBASE_FILE_BYTES: u64 = 4 * 1024 * 1024;

/// Options for the codebase scanner.
#[derive(Debug, Clone, Default)]
pub struct CodebaseOptions {
    pub include: Vec<String>,
    pub exclude: Vec<String>,
    pub name: Option<String>,
}

/// Scan a path on disk.
pub fn scan_path(path: &Path, options: &CodebaseOptions) -> Result<Scan> {
    let root = path
        .canonicalize()
        .with_context(|| format!("could not resolve scan path {}", path.display()))?;
    let mut scan = Scan::new(
        options
            .name
            .clone()
            .unwrap_or_else(|| format!("codebase:{}", root.display())),
        ScanType::Codebase,
        root.display().to_string(),
    );
    scan.config = json!({
        "include": options.include,
        "exclude": options.exclude,
        "default_excludes": DEFAULT_EXCLUDES,
    });
    scan.status = ScanStatus::Running;

    let mut builder = WalkBuilder::new(&root);
    builder
        .standard_filters(true)
        .git_ignore(true)
        .git_exclude(true)
        .git_global(true)
        .hidden(true)
        .require_git(false)
        // The same order on every machine, so the same places are listed.
        .sort_by_file_name(|a, b| a.cmp(b));

    let mut overrides = ignore::overrides::OverrideBuilder::new(&root);
    // The last matching glob wins: --include can bring back a default exclude,
    // and --exclude beats --include.
    let mut globs: Vec<(String, &str)> = Vec::new();
    for ex in DEFAULT_EXCLUDES {
        globs.push((format!("!{ex}/"), ex));
        globs.push((format!("!**/{ex}/**"), ex));
    }
    for inc in &options.include {
        globs.push((inc.clone(), inc));
    }
    for raw in &options.exclude {
        let ex = raw.trim_start_matches("./").trim_end_matches('/');
        if ex.is_empty() {
            anyhow::bail!("invalid exclude pattern '{raw}'");
        }
        // Without a trailing slash the glob matches files as well as directories.
        globs.push((format!("!{ex}"), raw));
        globs.push((format!("!**/{ex}/**"), raw));
    }
    for (glob, given) in &globs {
        overrides
            .add(glob)
            .with_context(|| format!("invalid include or exclude pattern '{given}'"))?;
    }
    let ov = overrides
        .build()
        .context("build codebase include/exclude glob overrides")?;
    builder.overrides(ov);

    let walker = builder.build();
    let scan_id = scan.id;
    let mut skipped = 0;
    let mut recorder = Recorder::default();
    let mut clipped = 0usize;
    for entry in walker {
        let dent = match entry {
            Ok(dent) => dent,
            Err(_) => {
                skipped += 1;
                continue;
            }
        };
        if recorder.full() {
            break;
        }
        let path = dent.path();
        if !dent.file_type().map(|t| t.is_file()).unwrap_or(false) {
            continue;
        }
        match scan_file(scan_id, path, &root, &mut recorder, &mut clipped) {
            Ok(mut new_findings) => scan.findings.append(&mut new_findings),
            Err(e) => {
                skipped += 1;
                tracing::debug!("skip {}: {}", path.display(), e);
            }
        }
    }

    manifests::drop_irrelevant(&mut scan.findings);

    if recorder.full() {
        scan.error_message = Some(format!(
            "incomplete collection: more than {MAX_FINDINGS} findings"
        ));
    } else if skipped > 0 {
        scan.error_message = Some(format!(
            "incomplete collection: {skipped} file(s) or folder(s) could not be read"
        ));
    }
    if recorder.omitted > 0 {
        scan.config["omitted_findings"] = json!(recorder.omitted);
    }
    if clipped > 0 {
        scan.config["clipped_snippets"] = json!(clipped);
    }
    scan.config["coverage_complete"] = json!(scan.error_message.is_none());
    scan.status = ScanStatus::Completed;
    scan.completed_at = Some(OffsetDateTime::now_utc());
    Ok(scan)
}

/// Places listed for each scan. Past this, only the first use of each algorithm
/// in each top-level folder is, so the inventory stays complete however large
/// the repository is.
const LISTED_FINDINGS: usize = 16_384;
/// Where a scan stops, to bound memory.
const MAX_FINDINGS: usize = 262_144;

#[derive(Default)]
struct Recorder {
    recorded: usize,
    omitted: usize,
    /// Name, key size and top-level folder of what has been recorded, which is
    /// what makes an asset distinct.
    seen: HashSet<(String, Option<u32>, String)>,
}

impl Recorder {
    fn full(&self) -> bool {
        self.recorded >= MAX_FINDINGS
    }

    /// Whether to record another use, given whether it is the first of its kind
    /// in this file.
    fn wants(&mut self, first: bool, name: &str, bits: Option<u32>, folder: &str) -> bool {
        let new = first
            && self
                .seen
                .insert((name.to_string(), bits, folder.to_string()));
        if new || self.recorded < LISTED_FINDINGS {
            self.recorded += 1;
            return true;
        }
        self.omitted += 1;
        false
    }
}

fn relative(root: &Path, file: &Path) -> PathBuf {
    file.strip_prefix(root)
        .map(PathBuf::from)
        .unwrap_or_else(|_| file.to_path_buf())
}

fn scan_file(
    scan_id: Uuid,
    file: &Path,
    root: &Path,
    recorder: &mut Recorder,
    clipped: &mut usize,
) -> Result<Vec<Finding>> {
    let rel = relative(root, file).display().to_string();
    let mut out = Vec::new();

    // Cert/key/keystore files: emit a finding directly.
    if let Some(ext) = file
        .extension()
        .and_then(|s| s.to_str())
        .map(|s| s.to_ascii_lowercase())
    {
        if CERT_KEY_EXTS.contains(&ext.as_str()) {
            let metadata = fs::metadata(file).ok();
            let size = metadata.map(|m| m.len()).unwrap_or(0);
            let mut evidence = json!({
                "kind": "cert_or_keystore_file",
                "extension": ext,
                "size_bytes": size,
            });
            if size <= 32 * 1024 * 1024 {
                let mut reader = fs::File::open(file)?.take(32 * 1024 * 1024 + 1);
                let mut hash = Sha256::new();
                let mut buf = [0u8; 8192];
                let mut total = 0u64;
                loop {
                    let n = reader.read(&mut buf)?;
                    if n == 0 {
                        break;
                    }
                    total += n as u64;
                    hash.update(&buf[..n]);
                }
                if total <= 32 * 1024 * 1024 {
                    evidence["fingerprint_sha256"] = json!(hex::encode(hash.finalize()));
                }
            }
            recorder.recorded += 1;
            out.push(Finding::new(
                scan_id,
                SourceType::File,
                rel.clone(),
                evidence,
                Confidence::Low,
            ));
            return Ok(out);
        }
    }

    // Skip files above a sane threshold using a bounded reader (avoids TOCTOU
    // size races and huge memory spikes).
    let mut raw = Vec::new();
    fs::File::open(file)
        .context("open")?
        .take(MAX_CODEBASE_FILE_BYTES.saturating_add(1))
        .read_to_end(&mut raw)
        .context("read")?;
    if (raw.len() as u64) > MAX_CODEBASE_FILE_BYTES {
        return Ok(out);
    }

    let Some(content) = decode_text(raw) else {
        return Ok(out);
    };

    let language = Language::from_path(file).unwrap_or(Language::Generic);

    let starts: Vec<usize> = std::iter::once(0)
        .chain(content.match_indices('\n').map(|(i, _)| i + 1))
        .collect();
    let folder = rel.split(['/', '\\']).next().unwrap_or_default();
    let name = file.file_name().unwrap_or_default().to_string_lossy();
    // Algorithm-name patterns (generic, language-agnostic).
    let text = if manifests::is_lock_file(&name) {
        Cow::Borrowed("")
    } else if is_markdown(&name) {
        Cow::Owned(fenced_code(&content))
    } else {
        Cow::Borrowed(content.as_str())
    };
    for_each_algorithm(&text, |pat, first, m| {
        if recorder.full() {
            return false;
        }
        if !recorder.wants(first, pat.algorithm_name, pat.key_size_bits, folder) {
            return true;
        }
        let (line, snippet) = line_and_snippet(&content, &starts, m.start(), clipped);
        let mut params = serde_json::Map::new();
        if let Some(bits) = pat.key_size_bits {
            params.insert("key_size_bits".to_string(), json!(bits));
        }
        if let Some(p) = pat.primitive {
            params.insert("primitive".to_string(), json!(p));
        }
        if let Some(version) = pat.protocol_version {
            params.insert("kind".to_string(), json!(KIND_TLS_SETTING));
            params.insert("protocol_version".to_string(), json!(version));
        }
        let evidence = json!({
            "kind": "algorithm_match",
            "algorithm_name": pat.algorithm_name,
            "pqc_status": pat.pqc_status,
            "parameter_set": params,
            "language": format!("{:?}", language),
            "match": m.as_str(),
            "line": line,
            "snippet": snippet,
        });
        out.push(Finding::new(
            scan_id,
            SourceType::File,
            format!("{}:{}", rel, line),
            evidence,
            pat.confidence,
        ));
        true
    });

    // Versions that a lock file or project file pins. No snippet is kept: package
    // files can hold addresses with credentials in them.
    for mut pinned in manifests::find(&name, &content) {
        if recorder.full() {
            return Ok(out);
        }
        recorder.recorded += 1;
        let line = starts.partition_point(|offset| *offset <= pinned.offset);
        pinned.evidence["line"] = json!(line);
        out.push(Finding::new(
            scan_id,
            SourceType::File,
            format!("{rel}:{line}"),
            pinned.evidence,
            Confidence::High,
        ));
    }

    // Library-import patterns: only those matching the language.
    for pat in LIBRARIES.iter() {
        if pat.language != language {
            continue;
        }
        for (n, m) in pat.regex.find_iter(&content).enumerate() {
            if recorder.full() {
                return Ok(out);
            }
            if !recorder.wants(n == 0, pat.library_name, None, folder) {
                continue;
            }
            let (line, snippet) = line_and_snippet(&content, &starts, m.start(), clipped);
            let evidence = json!({
                "kind": "library_import",
                "library_name": pat.library_name,
                "language": format!("{:?}", language),
                "match": m.as_str(),
                "line": line,
                "snippet": snippet,
            });
            out.push(Finding::new(
                scan_id,
                SourceType::File,
                format!("{}:{}", rel, line),
                evidence,
                pat.confidence,
            ));
        }
    }

    Ok(out)
}

fn is_markdown(file_name: &str) -> bool {
    let name = file_name.to_ascii_lowercase();
    [".md", ".mdx", ".markdown"]
        .iter()
        .any(|ext| name.ends_with(ext))
}

/// The fenced code blocks of a Markdown file, with everything else blanked out so
/// that offsets and line numbers stay the same. "SHA-1 is not accepted" is not a
/// use of SHA-1, but a command in a runbook is.
fn fenced_code(content: &str) -> String {
    let mut out = String::with_capacity(content.len());
    // The character and length of the fence that opened the current block.
    let mut open: Option<(char, usize)> = None;
    for line in content.split_inclusive('\n') {
        let fence = fence_of(line);
        let keep = match (open, fence) {
            (None, Some((mark, length, rest))) if mark == '~' || !rest.contains('`') => {
                open = Some((mark, length));
                false
            }
            (Some((mark, length)), Some((m, l, rest)))
                if m == mark && l >= length && rest.trim().is_empty() =>
            {
                open = None;
                false
            }
            _ => open.is_some(),
        };
        if keep {
            out.push_str(line);
        } else {
            let blank = |c| if c == '\n' { '\n' } else { ' ' };
            out.extend(line.bytes().map(|b| blank(char::from(b))));
        }
    }
    out
}

/// The character, length and remainder of a code fence, which can be in a quote or
/// at the start of a list item.
fn fence_of(line: &str) -> Option<(char, usize, &str)> {
    let mut text = line.trim_start_matches([' ', '\t', '>']);
    let digits = text.len() - text.trim_start_matches(|c: char| c.is_ascii_digit()).len();
    let marker = match text[digits..].chars().next() {
        Some('-' | '*' | '+') if digits == 0 => Some(1),
        Some('.' | ')') if digits > 0 => Some(digits + 1),
        _ => None,
    };
    if let Some(rest) = marker.map(|end| &text[end..]) {
        if rest.starts_with([' ', '\t']) {
            text = rest.trim_start_matches([' ', '\t']);
        }
    }
    let mark = text.chars().next().filter(|c| matches!(c, '`' | '~'))?;
    let rest = text.trim_start_matches(mark);
    let length = text.len() - rest.len();
    (length >= 3).then_some((mark, length, rest))
}

/// Source text, or `None` for binary content. Older Windows and legacy sources
/// are often UTF-16 or Latin-1; skipping them would hide their cryptography.
fn decode_text(bytes: Vec<u8>) -> Option<String> {
    let bytes = match String::from_utf8(bytes) {
        Ok(text) => return Some(text),
        Err(e) => e.into_bytes(),
    };
    if let Some(text) = crate::storage::decode_utf16(&bytes) {
        return Some(text);
    }
    (!bytes.contains(&0)).then(|| String::from_utf8_lossy(&bytes).into_owned())
}

/// Snippets are written to `.boab/scans/`, so private key material that sits
/// next to a match must not go with them. The second pattern covers a snippet
/// window that opens part way through a key.
fn redact_private_keys(snippet: &str) -> String {
    static WHOLE: Lazy<Regex> = Lazy::new(|| {
        Regex::new(
            r"(?s)-----BEGIN [A-Z0-9 -]*PRIVATE KEY(?: BLOCK)?-----.*?(?:-----END [A-Z0-9 -]*PRIVATE KEY(?: BLOCK)?-----|\z)",
        )
        .expect("invalid built-in regex")
    });
    static TAIL: Lazy<Regex> = Lazy::new(|| {
        Regex::new(r"(?s)\A.*-----END [A-Z0-9 -]*PRIVATE KEY(?: BLOCK)?-----")
            .expect("invalid built-in regex")
    });
    static AGE_KEY: Lazy<Regex> =
        Lazy::new(|| Regex::new(r"AGE-SECRET-KEY-1[A-Z0-9]{16,}").expect("invalid built-in regex"));
    let whole = WHOLE.replace_all(snippet, "[REDACTED PRIVATE KEY]");
    let tail = TAIL.replace(&whole, "[REDACTED PRIVATE KEY]");
    AGE_KEY
        .replace_all(&tail, "[REDACTED PRIVATE KEY]")
        .into_owned()
}

fn line_and_snippet(
    content: &str,
    starts: &[usize],
    start: usize,
    clipped: &mut usize,
) -> (u32, String) {
    let line = starts.partition_point(|offset| *offset <= start);
    let lo = starts[line.saturating_sub(2)];
    let hi = starts.get(line + 1).copied().unwrap_or(content.len());
    let mut left = lo.max(start.saturating_sub(512));
    let mut right = hi.min(left + 1024);
    while !content.is_char_boundary(left) {
        left += 1;
    }
    while !content.is_char_boundary(right) {
        right -= 1;
    }
    *clipped += usize::from(left != lo || right != hi);
    (
        line as u32,
        redact_private_keys(&content[left..right].lines().collect::<Vec<_>>().join("\n")),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn detects_md5_in_rust() {
        let dir = TempDir::new().unwrap();
        let f = dir.path().join("a.rs");
        std::fs::write(&f, "use sha2;\n// MD5 is dangerous\nlet h = md5();\n").unwrap();
        let scan = scan_path(dir.path(), &CodebaseOptions::default()).unwrap();
        assert!(scan.findings.iter().any(|f| f
            .evidence
            .get("algorithm_name")
            .and_then(|v| v.as_str())
            == Some("MD5")));
    }

    #[test]
    fn detects_python_import() {
        let dir = TempDir::new().unwrap();
        let f = dir.path().join("a.py");
        std::fs::write(&f, "from cryptography.hazmat import primitives\n").unwrap();
        let scan = scan_path(dir.path(), &CodebaseOptions::default()).unwrap();
        assert!(scan.findings.iter().any(|f| f
            .evidence
            .get("library_name")
            .and_then(|v| v.as_str())
            == Some("cryptography")));
    }

    #[test]
    fn detects_ml_kem_resistant() {
        let dir = TempDir::new().unwrap();
        let f = dir.path().join("a.go");
        std::fs::write(&f, "// switching to ML-KEM-768 next quarter\n").unwrap();
        let scan = scan_path(dir.path(), &CodebaseOptions::default()).unwrap();
        assert!(scan.findings.iter().any(|f| f
            .evidence
            .get("algorithm_name")
            .and_then(|v| v.as_str())
            == Some("ML-KEM-768")));
    }

    #[test]
    fn detects_cert_file_extension() {
        let dir = TempDir::new().unwrap();
        let f = dir.path().join("server.pem");
        std::fs::write(&f, "-----BEGIN CERTIFICATE-----\n").unwrap();
        let scan = scan_path(dir.path(), &CodebaseOptions::default()).unwrap();
        assert!(scan
            .findings
            .iter()
            .any(|f| f.evidence.get("kind").and_then(|v| v.as_str())
                == Some("cert_or_keystore_file")));
    }

    fn scanned(options: &CodebaseOptions, files: &[(&str, &[u8])]) -> (Scan, Vec<String>) {
        let dir = TempDir::new().unwrap();
        for (name, body) in files {
            let path = dir.path().join(name);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, body).unwrap();
        }
        let scan = scan_path(dir.path(), options).unwrap();
        let mut seen: Vec<String> = scan
            .findings
            .iter()
            .map(|f| f.source_location.replace('\\', "/"))
            .collect();
        seen.sort();
        (scan, seen)
    }

    #[test]
    fn excludes_match_files_and_beat_includes() {
        let files: &[(&str, &[u8])] = &[
            ("src/a.py", b"MD5"),
            ("src/gen.py", b"MD5"),
            ("src/tests/t.py", b"MD5"),
            ("src/b.js", b"MD5"),
            ("vendor/v.py", b"MD5"),
        ];
        let options = |include: &[&str], exclude: &[&str]| CodebaseOptions {
            include: include.iter().map(|s| s.to_string()).collect(),
            exclude: exclude.iter().map(|s| s.to_string()).collect(),
            name: None,
        };
        assert_eq!(scanned(&options(&[], &["*.py"]), files).1, ["src/b.js:1"]);
        assert_eq!(
            scanned(&options(&["*.py"], &["gen.py", "tests/"]), files).1,
            ["src/a.py:1"]
        );
        assert!(scan_path(Path::new("."), &options(&[], &["/"])).is_err());
    }

    #[test]
    fn scans_utf16_and_latin1_sources_but_not_binaries() {
        let utf16le: Vec<u8> = [0xff, 0xfe]
            .into_iter()
            .chain("x = MD5".encode_utf16().flat_map(u16::to_le_bytes))
            .collect();
        let (_, seen) = scanned(
            &CodebaseOptions::default(),
            &[
                ("latin1.cs", b"// caf\xe9\nMD5"),
                ("utf16.cs", &utf16le),
                ("blob.bin", b"\xff\x00 MD5"),
            ],
        );
        assert_eq!(seen, ["latin1.cs:2", "utf16.cs:1"]);
    }

    #[test]
    fn private_keys_beside_a_match_are_redacted() {
        let body = "MIIEvSECRET".repeat(120);
        // Kept apart so secret scanners do not flag this file.
        let label = "PRIVATE KEY";
        let key = format!("-----BEGIN {label}-----\\n{body}\\n-----END {label}-----");
        for source in [
            format!(r#"{{"alg":"RS256","key":"{key}"}}"#),
            format!(r#"{{"key":"{key}","alg":"RS256"}}"#),
            format!("hash: MD5\n-----BEGIN RSA {label}-----\n{body}\n"),
        ] {
            let (scan, seen) = scanned(
                &CodebaseOptions::default(),
                &[("c.json", source.as_bytes())],
            );
            assert_eq!(seen.len(), 1);
            let record = serde_json::to_string(&scan).unwrap();
            assert!(!record.contains("SECRET"), "{record}");
            assert!(record.contains("[REDACTED PRIVATE KEY]"));
        }

        // Hyphenated PQC PEM headers (e.g. ML-DSA) and age secret keys must also be redacted.
        let pqc_key =
            format!("-----BEGIN ML-DSA {label}-----\nPQCSECRETBODY\n-----END ML-DSA {label}-----");
        let age_key = "AGE-SECRET-KEY-1QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L";
        let redacted_pqc = redact_private_keys(&format!("alg=ML-DSA-65\n{pqc_key}"));
        assert!(!redacted_pqc.contains("PQCSECRETBODY"), "{redacted_pqc}");
        assert!(redacted_pqc.contains("[REDACTED PRIVATE KEY]"));
        let redacted_age = redact_private_keys(&format!("X25519 key: {age_key}"));
        assert!(
            !redacted_age.contains("QPZRY9X8GF2TVDW0S3"),
            "{redacted_age}"
        );
        assert!(redacted_age.contains("[REDACTED PRIVATE KEY]"));
    }

    #[test]
    fn default_excludes_skip_node_modules() {
        let dir = TempDir::new().unwrap();
        let inner = dir.path().join("node_modules").join("forge");
        std::fs::create_dir_all(&inner).unwrap();
        std::fs::write(inner.join("index.js"), "const md5 = require('crypto');\n").unwrap();
        let scan = scan_path(dir.path(), &CodebaseOptions::default()).unwrap();
        assert!(scan.findings.is_empty(), "node_modules should be excluded");
    }

    #[test]
    fn skips_source_files_above_max_size_without_error() {
        let dir = TempDir::new().unwrap();
        let mut big = vec![b' '; (MAX_CODEBASE_FILE_BYTES as usize) + 64];
        big[..10].copy_from_slice(b"// MD5    ");
        std::fs::write(dir.path().join("huge.rs"), &big).unwrap();
        std::fs::write(dir.path().join("small.rs"), "// SHA-1\n").unwrap();

        let scan = scan_path(dir.path(), &CodebaseOptions::default()).unwrap();
        assert!(scan.error_message.is_none());
        assert_eq!(scan.findings.len(), 1);
        assert_eq!(
            scan.findings[0].evidence["algorithm_name"].as_str(),
            Some("SHA-1")
        );
    }
}
