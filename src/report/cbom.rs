//! CycloneDX 1.6 CBOM JSON report.
//!
//! Conforms to CycloneDX 1.6: `bomFormat`, `specVersion`, `serialNumber`,
//! `metadata`, `components[].type = "cryptographic-asset"` with the
//! `cryptoProperties` sub-object populated for each asset type.

use std::collections::HashMap;
use std::path::Path;

use anyhow::{Context, Result};
use serde_json::{json, Value};
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::code_places::{self, Place};
use crate::model::asset::{AssetType, CryptoAsset, PqcStatus};
use crate::storage;
use crate::workspace::Workspace;

pub fn write(ws: &Workspace, out: &Path) -> Result<()> {
    let inventory = storage::load_inventory(ws)?;
    let root = ws.root().display().to_string();
    let mut bom = build_bom(&inventory, &code_places::find(ws)?, &root)?;
    let coverage = storage::coverage(ws, &storage::list_scan_summaries(ws)?)?;
    bom["metadata"]["properties"] = json!([{"name":"boab:coverage","value":coverage.label()}]);
    let s = serde_json::to_string_pretty(&bom).context("serialise CBOM")?;
    storage::write_bytes_atomic(out, s.as_bytes())
}

/// `places` says where in source code each asset was found. Paths under `root`,
/// the workspace, are made relative.
fn build_bom(
    inventory: &[CryptoAsset],
    places: &HashMap<Uuid, Vec<Place>>,
    root: &str,
) -> Result<Value> {
    let now = OffsetDateTime::now_utc()
        .format(&Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_string());
    let mut components = Vec::with_capacity(inventory.len());
    for asset in inventory {
        let found = places.get(&asset.id).map_or(&[][..], Vec::as_slice);
        components.push(component_for(asset, found, root));
    }
    Ok(json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": format!("urn:uuid:{}", Uuid::new_v4()),
        "version": 1,
        "metadata": {
            "timestamp": now,
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": "boab",
                        "version": env!("CARGO_PKG_VERSION")
                    }
                ]
            }
        },
        "components": components
    }))
}

fn component_for(asset: &CryptoAsset, places: &[Place], root: &str) -> Value {
    if let Some(kind) = host_crypto_kind(asset) {
        return host_crypto_component(asset, kind);
    }
    let bom_ref = format!("boab:{}", asset.id);
    let mut crypto_props = serde_json::Map::new();
    match asset.asset_type {
        AssetType::Algorithm => {
            crypto_props.insert("assetType".into(), Value::String("algorithm".into()));
            crypto_props.insert("algorithmProperties".into(), algorithm_properties(asset));
        }
        AssetType::Certificate => {
            crypto_props.insert("assetType".into(), Value::String("certificate".into()));
            crypto_props.insert(
                "certificateProperties".into(),
                certificate_properties(asset),
            );
        }
        AssetType::Key => {
            crypto_props.insert(
                "assetType".into(),
                Value::String("related-crypto-material".into()),
            );
            crypto_props.insert(
                "relatedCryptoMaterialProperties".into(),
                related_material_properties(asset),
            );
        }
        AssetType::ProtocolEndpoint => {
            crypto_props.insert("assetType".into(), Value::String("protocol".into()));
            crypto_props.insert("protocolProperties".into(), protocol_properties(asset));
        }
        AssetType::LibraryDependency => {
            crypto_props.insert("assetType".into(), Value::String("algorithm".into()));
            crypto_props.insert("algorithmProperties".into(), algorithm_properties(asset));
        }
    }
    if let Some(oid) = asset.algorithm_oid.as_deref().filter(|o| !o.is_empty()) {
        crypto_props.insert("oid".into(), json!(oid));
    }
    let mut component = serde_json::Map::new();
    component.insert("type".into(), json!("cryptographic-asset"));
    component.insert("bom-ref".into(), json!(bom_ref));
    component.insert("name".into(), json!(asset.name));
    // CycloneDX requires a string; omit rather than write null.
    if let Some(d) = &asset.description {
        component.insert("description".into(), json!(d));
    }
    component.insert("cryptoProperties".into(), Value::Object(crypto_props));
    // Code is listed line by line. A certificate or endpoint has one address.
    let location = if places.is_empty() {
        location_of(asset, root)
    } else {
        None
    };
    let mut occurrences: Vec<Value> = places
        .iter()
        .map(|p| match p.line {
            Some(line) => json!({ "location": p.path, "line": line }),
            None => json!({ "location": p.path }),
        })
        .collect();
    occurrences.extend(location.as_ref().map(|l| json!({ "location": l })));
    if !occurrences.is_empty() {
        component.insert("evidence".into(), json!({ "occurrences": occurrences }));
    }
    component.insert(
        "properties".into(),
        boab_properties(asset, None, None, location.as_deref()),
    );
    Value::Object(component)
}

/// The file or `host:port` an asset was read from, relative to the workspace.
fn location_of(asset: &CryptoAsset, root: &str) -> Option<String> {
    let raw = param_str(asset, "location").or_else(|| param_str(asset, "target"))?;
    let path = raw.split('|').next()?.trim().replace('\\', "/");
    let root = root.replace('\\', "/");
    let inside = path
        .strip_prefix(root.trim_end_matches('/'))
        .and_then(|p| p.strip_prefix('/'))
        .unwrap_or(&path)
        .trim_start_matches("./");
    (!inside.is_empty()).then(|| inside.to_string())
}

fn primitive_str(p: Option<crate::model::asset::Primitive>) -> &'static str {
    use crate::model::asset::Primitive::*;
    match p {
        Some(BlockCipher) => "block-cipher",
        Some(StreamCipher) => "stream-cipher",
        Some(Hash) => "hash",
        Some(Signature) => "signature",
        Some(KeyAgreement) => "key-agree",
        Some(Kem) => "kem",
        Some(Pke) => "pke",
        Some(Mac) => "mac",
        Some(Drbg) => "drbg",
        None => "unknown",
    }
}

/// What each kind of algorithm does, in CycloneDX terms.
fn crypto_functions(p: Option<crate::model::asset::Primitive>) -> &'static [&'static str] {
    use crate::model::asset::Primitive::*;
    match p {
        Some(BlockCipher | StreamCipher) => &["encrypt", "decrypt"],
        Some(Hash) => &["digest"],
        Some(Signature) => &["keygen", "sign", "verify"],
        Some(KeyAgreement) => &["keygen", "keyderive"],
        Some(Kem) => &["keygen", "encapsulate", "decapsulate"],
        Some(Pke) => &["keygen", "encrypt", "decrypt"],
        Some(Mac) => &["tag", "verify"],
        Some(Drbg) => &["generate"],
        None => &["unknown"],
    }
}

/// NIST defines its categories by the cost of breaking AES-128, SHA-256, AES-192,
/// SHA-384 and AES-256, so ciphers and hashes have a level of their own.
fn symmetric_security_level(asset: &CryptoAsset, algo: &str) -> Option<u32> {
    use crate::model::asset::Primitive::*;
    match asset.primitive {
        Some(Hash) => {
            // SHA-512/256 has a 256-bit digest.
            let digest = algo.rsplit('/').next().unwrap_or(algo);
            if digest.contains("512") {
                Some(5)
            } else if digest.contains("384") {
                Some(4)
            } else if digest.contains("256") {
                Some(2)
            } else {
                None
            }
        }
        Some(BlockCipher | StreamCipher) => {
            let bits = asset
                .parameter_set
                .get("key_size_bits")
                .and_then(Value::as_u64);
            if bits == Some(256)
                || (bits.is_none() && (algo.contains("256") || algo.contains("chacha20")))
            {
                Some(5)
            } else if bits == Some(192) || (bits.is_none() && algo.contains("192")) {
                Some(3)
            } else {
                Some(1)
            }
        }
        _ => None,
    }
}

/// `None` when it is not known. A level of 0 says that no category is met.
fn nist_quantum_security_level(asset: &CryptoAsset) -> Option<u32> {
    match asset.pqc_status {
        PqcStatus::Vulnerable => return Some(0),
        PqcStatus::Unknown => return None,
        _ => {}
    }
    let algo = asset.algorithm_name.to_ascii_lowercase();
    if algo.contains("ml-kem-512")
        || algo.contains("mlkem-512")
        || algo.contains("mlkem512")
        || algo.contains("kyber512")
    {
        return Some(1);
    }
    if algo.contains("ml-kem-768")
        || algo.contains("mlkem-768")
        || algo.contains("mlkem768")
        || algo.contains("kyber768")
        || algo.contains("x-wing")
        || algo.contains("xwing")
    {
        return Some(3);
    }
    if algo.contains("ml-kem-1024")
        || algo.contains("mlkem-1024")
        || algo.contains("mlkem1024")
        || algo.contains("kyber1024")
    {
        return Some(5);
    }
    if algo.contains("ml-dsa-44")
        || algo.contains("mldsa-44")
        || algo.contains("mldsa44")
        || algo.contains("dilithium2")
    {
        return Some(2);
    }
    if algo.contains("ml-dsa-65")
        || algo.contains("mldsa-65")
        || algo.contains("mldsa65")
        || algo.contains("dilithium3")
    {
        return Some(3);
    }
    if algo.contains("ml-dsa-87")
        || algo.contains("mldsa-87")
        || algo.contains("mldsa87")
        || algo.contains("dilithium5")
    {
        return Some(5);
    }
    if algo.contains("slh-dsa") || algo.contains("slhdsa") || algo.contains("sphincs") {
        if algo.contains("256") {
            return Some(5);
        }
        if algo.contains("192") {
            return Some(3);
        }
        if algo.contains("128") {
            return Some(1);
        }
    }
    if algo.contains("fn-dsa") || algo.contains("fndsa") || algo.contains("falcon") {
        if algo.contains("1024") {
            return Some(5);
        }
        if algo.contains("512") {
            return Some(1);
        }
    }
    if algo.contains("hqc") {
        if algo.contains("256") {
            return Some(5);
        }
        if algo.contains("192") {
            return Some(3);
        }
        if algo.contains("128") {
            return Some(1);
        }
    }
    if matches!(asset.pqc_status, PqcStatus::SymmetricOk) {
        return symmetric_security_level(asset, &algo);
    }
    None
}

fn algorithm_properties(asset: &CryptoAsset) -> Value {
    let primitive = primitive_str(asset.primitive);
    let parameter_set = asset
        .parameter_set
        .get("key_size_bits")
        .map(|b| format!("{} bits", b))
        .unwrap_or_else(|| asset.algorithm_name.clone());
    let mut properties = json!({
        "primitive": primitive,
        "parameterSetIdentifier": parameter_set,
        // Boab sees that an algorithm is used, not where it runs or whether the
        // module is validated. `none` would claim that it is not.
        "executionEnvironment": "unknown",
        "implementationPlatform": "unknown",
        "certificationLevel": ["unknown"],
        "cryptoFunctions": crypto_functions(asset.primitive),
    });
    if let Some(level) = nist_quantum_security_level(asset) {
        properties["nistQuantumSecurityLevel"] = json!(level);
    }
    properties
}

/// Unknown values are left out: an empty date is not a valid CycloneDX date, and
/// a code scan records certificates it has only seen by name.
fn certificate_properties(asset: &CryptoAsset) -> Value {
    let text = |key: &str| {
        asset
            .parameter_set
            .get(key)
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
    };
    let date = |key: &str| {
        asset
            .parameter_set
            .get(key)
            .and_then(Value::as_i64)
            .and_then(|t| OffsetDateTime::from_unix_timestamp(t).ok())
            .and_then(|d| d.format(&Rfc3339).ok())
    };
    let mut c = serde_json::Map::new();
    c.insert(
        "subjectName".into(),
        json!(text("subject").unwrap_or(&asset.name)),
    );
    if let Some(issuer) = text("issuer") {
        c.insert("issuerName".into(), json!(issuer));
    }
    if let Some(at) = date("not_before_unix") {
        c.insert("notValidBefore".into(), json!(at));
    }
    if let Some(at) = date("not_after_unix") {
        c.insert("notValidAfter".into(), json!(at));
    }
    c.insert("signatureAlgorithmRef".into(), json!(asset.algorithm_name));
    c.insert("certificateFormat".into(), json!("X.509"));
    Value::Object(c)
}

fn related_material_properties(asset: &CryptoAsset) -> Value {
    let mut m = serde_json::Map::new();
    m.insert("type".into(), json!("key"));
    m.insert("format".into(), json!("raw"));
    if let Some(bits) = asset
        .parameter_set
        .get("key_size_bits")
        .and_then(Value::as_u64)
    {
        m.insert("size".into(), json!(bits));
    }
    Value::Object(m)
}

fn protocol_properties(asset: &CryptoAsset) -> Value {
    if let Some(version) = param_str(asset, "protocol_version") {
        return json!({ "type": "tls", "version": version });
    }
    let version = asset
        .parameter_set
        .get("tls_version")
        .and_then(|v| v.as_str())
        .unwrap_or("unknown");
    json!({
        "type": "tls",
        "version": version,
        "cipherSuites": [
            { "name": asset.algorithm_name }
        ]
    })
}

// --- Host crypto, keystore and KMS assets -----------------------------------------
//
// The `boab:` properties and `evidence.occurrences[0].location` of these components
// are the GRiCk import contract documented in docs/cbom.md; change both together.

fn host_crypto_kind(asset: &CryptoAsset) -> Option<&str> {
    asset
        .parameter_set
        .get("kind")
        .and_then(|v| v.as_str())
        .filter(|k| crate::scanners::HOST_CRYPTO_KINDS.contains(k))
}

fn param_str<'a>(asset: &'a CryptoAsset, key: &str) -> Option<&'a str> {
    asset
        .parameter_set
        .get(key)
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
}

fn rfc3339(value: &str) -> Option<String> {
    OffsetDateTime::parse(value, &Rfc3339)
        .ok()
        .and_then(|t| t.format(&Rfc3339).ok())
}

fn unix_rfc3339(asset: &CryptoAsset, key: &str) -> Option<String> {
    asset
        .parameter_set
        .get(key)
        .and_then(|v| v.as_i64())
        .and_then(|t| OffsetDateTime::from_unix_timestamp(t).ok())
        .and_then(|d| d.format(&Rfc3339).ok())
}

/// CycloneDX `relatedCryptoMaterialProperties.type` for a key asset.
fn material_type(asset: &CryptoAsset, kind: &str) -> &'static str {
    match kind {
        crate::scanners::KIND_SSH_HOST_KEY | crate::scanners::KIND_SSH_AUTHORIZED_KEY => {
            "public-key"
        }
        crate::scanners::KIND_KEYSTORE_ENTRY => match param_str(asset, "entry_type") {
            Some("private_key") => "private-key",
            Some("secret_key") => "secret-key",
            _ => "public-key",
        },
        crate::scanners::KIND_KMS_KEY => {
            if asset
                .parameter_set
                .get("symmetric")
                .and_then(|v| v.as_bool())
                == Some(true)
            {
                "secret-key"
            } else {
                "private-key"
            }
        }
        _ => "key",
    }
}

/// CycloneDX key state for a provider's key state string.
fn material_state(asset: &CryptoAsset) -> Option<&'static str> {
    let state = param_str(asset, "key_state")?.to_ascii_lowercase();
    Some(match state.as_str() {
        "enabled" => "active",
        "disabled" => "suspended",
        "pendingimport" | "pending_import" | "pending_generation" | "creating" => "pre-activation",
        "pendingdeletion" | "pendingreplicadeletion" | "destroy_scheduled" | "unavailable" => {
            "deactivated"
        }
        "destroyed" => "destroyed",
        _ => return None,
    })
}

fn host_crypto_component(asset: &CryptoAsset, kind: &str) -> Value {
    let mut crypto = serde_json::Map::new();
    match asset.asset_type {
        AssetType::Key => {
            crypto.insert("assetType".into(), json!("related-crypto-material"));
            let mut m = serde_json::Map::new();
            m.insert("type".into(), json!(material_type(asset, kind)));
            let id = match kind {
                crate::scanners::KIND_KMS_KEY => param_str(asset, "key_ref"),
                crate::scanners::KIND_SSH_HOST_KEY | crate::scanners::KIND_SSH_AUTHORIZED_KEY => {
                    param_str(asset, "fingerprint_sha256")
                }
                _ => param_str(asset, "certificate_sha256"),
            };
            if let Some(id) = id {
                m.insert("id".into(), json!(id));
            }
            if let Some(state) = material_state(asset) {
                m.insert("state".into(), json!(state));
            }
            let created = match kind {
                crate::scanners::KIND_KMS_KEY => param_str(asset, "created").and_then(rfc3339),
                _ => unix_rfc3339(asset, "not_before_unix"),
            };
            let expires = match kind {
                crate::scanners::KIND_KMS_KEY => param_str(asset, "expires").and_then(rfc3339),
                _ => unix_rfc3339(asset, "not_after_unix"),
            };
            if let Some(c) = created {
                m.insert("creationDate".into(), json!(c));
            }
            if let Some(e) = expires {
                m.insert("expirationDate".into(), json!(e));
            }
            if let Some(size) = asset
                .parameter_set
                .get("key_size_bits")
                .and_then(|v| v.as_u64())
            {
                m.insert("size".into(), json!(size));
            }
            let format = match kind {
                crate::scanners::KIND_SSH_HOST_KEY | crate::scanners::KIND_SSH_AUTHORIZED_KEY => {
                    Some("OpenSSH")
                }
                crate::scanners::KIND_KEYSTORE_ENTRY => param_str(asset, "store_type"),
                _ => None,
            };
            if let Some(f) = format {
                m.insert("format".into(), json!(f));
            }
            crypto.insert("relatedCryptoMaterialProperties".into(), Value::Object(m));
        }
        AssetType::ProtocolEndpoint => {
            crypto.insert("assetType".into(), json!("protocol"));
            let mut suites: Vec<Value> = Vec::new();
            if let Some(list) = asset
                .parameter_set
                .get("ciphersuites")
                .and_then(|v| v.as_array())
            {
                suites.extend(
                    list.iter()
                        .filter_map(|v| v.as_str())
                        .map(|n| json!({ "name": n })),
                );
            }
            if let Some(cs) = param_str(asset, "cipher_string") {
                suites.push(json!({ "name": cs }));
            }
            let version = param_str(asset, "min_protocol").unwrap_or("unknown");
            crypto.insert(
                "protocolProperties".into(),
                json!({
                    "type": if kind == crate::scanners::KIND_OS_CRYPTO_POLICY { "other" } else { "tls" },
                    "version": version,
                    "cipherSuites": suites,
                }),
            );
        }
        _ => {
            crypto.insert("assetType".into(), json!("algorithm"));
            crypto.insert("algorithmProperties".into(), algorithm_properties(asset));
        }
    }
    if let Some(oid) = asset
        .algorithm_oid
        .as_deref()
        .or_else(|| param_str(asset, "public_key_algorithm_oid"))
    {
        crypto.insert("oid".into(), json!(oid));
    }

    let location = param_str(asset, "location").unwrap_or_default();
    let mut c = serde_json::Map::new();
    c.insert("type".into(), json!("cryptographic-asset"));
    c.insert("bom-ref".into(), json!(format!("boab:{}", asset.id)));
    c.insert("name".into(), json!(asset.name));
    // CycloneDX requires a string; omit rather than write null.
    if let Some(d) = &asset.description {
        c.insert("description".into(), json!(d));
    }
    c.insert("cryptoProperties".into(), Value::Object(crypto));
    c.insert(
        "evidence".into(),
        json!({ "occurrences": [ { "location": location } ] }),
    );
    let host = param_str(asset, "host").unwrap_or_default();
    c.insert(
        "properties".into(),
        boab_properties(asset, Some(kind), Some(host), Some(location)),
    );
    Value::Object(c)
}

/// `boab:` properties, in a fixed order. Absent values are omitted. This is the
/// list GRiCk maps; see docs/cbom.md.
const PROPERTY_FIELDS: &[&str] = &[
    // kind-specific parameter_set fields, copied as strings when present
    "provider",
    "key_id",
    "key_ref",
    "key_spec",
    "key_usage",
    "key_state",
    "protection_level",
    "key_manager",
    "alias",
    "store_type",
    "entry_type",
    "subject",
    "ssh_key_type",
    "fingerprint_sha256",
    "directive",
    "ssh_name",
    "policy",
    "min_protocol",
    "max_protocol",
    "cipher_string",
    "protocol",
    "connection",
    "server_software",
    "server_name",
    "ike_version",
    "negotiated_group",
    "pqc_probe",
    "ecosystem",
    "package",
    "library_version",
    "post_quantum_since",
    "protocol_version",
];

fn boab_properties(
    asset: &CryptoAsset,
    kind: Option<&str>,
    host: Option<&str>,
    location: Option<&str>,
) -> Value {
    let mut props: Vec<Value> = Vec::new();
    let mut push = |name: &str, value: String| {
        props.push(json!({ "name": format!("boab:{}", name), "value": value }));
    };
    let asset_type = serde_json::to_value(asset.asset_type)
        .ok()
        .and_then(|v| v.as_str().map(str::to_string))
        .unwrap_or_default();
    push("asset_type", asset_type);
    for (name, value) in [("kind", kind), ("host", host), ("location", location)] {
        if let Some(value) = value {
            push(name, value.to_string());
        }
    }
    push("algorithm", asset.algorithm_name.clone());
    push(
        "pqc_status",
        crate::scanners::pqc_status_str(asset.pqc_status).to_string(),
    );
    push("quantum_vulnerable", asset.quantum_vulnerable.to_string());
    if let Some(b) = asset
        .parameter_set
        .get("key_size_bits")
        .and_then(|v| v.as_u64())
    {
        push("key_size_bits", b.to_string());
    }
    if let Some(k) = param_str(asset, "asset_key") {
        push("asset_key", k.to_string());
    }
    for field in PROPERTY_FIELDS {
        if let Some(v) = param_str(asset, field) {
            push(field, v.to_string());
        }
    }
    for list in [
        "allowed_protocols",
        "groups",
        "ciphersuites",
        "subpolicies",
        "key_exchanges",
    ] {
        if let Some(a) = asset.parameter_set.get(list).and_then(|v| v.as_array()) {
            let joined: Vec<&str> = a.iter().filter_map(|v| v.as_str()).collect();
            if !joined.is_empty() {
                push(list, joined.join(","));
            }
        }
    }
    Value::Array(props)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The PowerShell and .NET suites check the same file, so all editions stay in
    /// step. Set `BOAB_UPDATE_GOLDEN=1` to rewrite it after an intended change.
    #[test]
    fn cbom_matches_the_golden_file_shared_with_the_other_editions() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/reports");
        let read = |name: &str| std::fs::read_to_string(dir.join(name)).unwrap();
        let inventory: Vec<CryptoAsset> = serde_json::from_str(&read("inventory.json")).unwrap();
        // Code findings are listed line by line, so they need a scan.
        let root = tempfile::tempdir().unwrap();
        let (ws, _) = Workspace::init(root.path(), false).unwrap();
        storage::save_scan(&ws, &serde_json::from_str(&read("code-scan.json")).unwrap()).unwrap();
        let places = code_places::find(&ws).unwrap();
        let mut bom = build_bom(&inventory, &places, &root.path().display().to_string()).unwrap();
        let components = bom["components"].take();
        if std::env::var_os("BOAB_UPDATE_GOLDEN").is_some() {
            let text = serde_json::to_string_pretty(&components).unwrap() + "\n";
            std::fs::write(dir.join("cbom.golden.json"), text).unwrap();
        }
        let expected: Value = serde_json::from_str(&read("cbom.golden.json")).unwrap();
        assert_eq!(components, expected);
    }

    fn algo_asset(name: &str, status: PqcStatus) -> CryptoAsset {
        CryptoAsset::new(
            AssetType::Algorithm,
            name.to_string(),
            name.to_string(),
            status,
            matches!(status, PqcStatus::Vulnerable | PqcStatus::Unknown),
            crate::model::asset::MigrationDifficulty::Medium,
        )
    }

    #[test]
    fn nist_quantum_security_levels_match_standards() {
        let cases = [
            ("RSA-2048", PqcStatus::Vulnerable, Some(0)),
            ("unknown", PqcStatus::Unknown, None),
            ("ML-KEM-512", PqcStatus::Resistant, Some(1)),
            ("ML-KEM-768", PqcStatus::Resistant, Some(3)),
            ("X25519MLKEM768", PqcStatus::Hybrid, Some(3)),
            ("SecP256r1MLKEM768", PqcStatus::Hybrid, Some(3)),
            ("X-Wing", PqcStatus::Hybrid, Some(3)),
            ("xwing", PqcStatus::Hybrid, Some(3)),
            ("ML-KEM-1024", PqcStatus::Resistant, Some(5)),
            ("SecP384r1MLKEM1024", PqcStatus::Hybrid, Some(5)),
            ("ML-DSA-44", PqcStatus::Resistant, Some(2)),
            ("mldsa44", PqcStatus::Resistant, Some(2)),
            ("ML-DSA-65", PqcStatus::Resistant, Some(3)),
            ("ML-DSA-87", PqcStatus::Resistant, Some(5)),
            ("SLH-DSA-SHA2-128s", PqcStatus::Resistant, Some(1)),
            ("SLH-DSA-SHAKE-192f", PqcStatus::Resistant, Some(3)),
            ("SLH-DSA-SHA2-256f", PqcStatus::Resistant, Some(5)),
            ("SPHINCS+-256s", PqcStatus::Resistant, Some(5)),
            ("FN-DSA-512", PqcStatus::Resistant, Some(1)),
            ("FN-DSA-1024", PqcStatus::Resistant, Some(5)),
            ("Falcon-1024", PqcStatus::Resistant, Some(5)),
            ("HQC-128", PqcStatus::Resistant, Some(1)),
            ("HQC-192", PqcStatus::Resistant, Some(3)),
            ("HQC-256", PqcStatus::Resistant, Some(5)),
            // The parameter set is not recorded, or NIST gives no category.
            ("ML-DSA", PqcStatus::Resistant, None),
            ("LMS", PqcStatus::Resistant, None),
            ("sntrup761x25519", PqcStatus::Hybrid, None),
        ];
        for (name, status, expected) in cases {
            let asset = algo_asset(name, status);
            assert_eq!(
                nist_quantum_security_level(&asset),
                expected,
                "unexpected NIST quantum security level for {name}"
            );
        }
    }

    #[test]
    fn symmetric_levels_follow_the_nist_categories() {
        use crate::model::asset::Primitive::{self, *};
        let cases: [(&str, Primitive, Option<u64>, Option<u32>); 12] = [
            ("AES-128-GCM", BlockCipher, None, Some(1)),
            ("AES-192", BlockCipher, None, Some(3)),
            ("AES-256-GCM", BlockCipher, None, Some(5)),
            ("AES", BlockCipher, Some(256), Some(5)),
            ("AES", BlockCipher, None, Some(1)),
            ("ChaCha20-Poly1305", StreamCipher, None, Some(5)),
            ("SHA-256", Hash, None, Some(2)),
            ("SHA-384", Hash, None, Some(4)),
            ("SHA3-512", Hash, None, Some(5)),
            ("SHA-512/256", Hash, None, Some(2)),
            ("BLAKE2b", Hash, None, None),
            ("HMAC-SHA256", Mac, Some(256), None),
        ];
        for (name, primitive, bits, expected) in cases {
            let mut asset = algo_asset(name, PqcStatus::SymmetricOk);
            asset.primitive = Some(primitive);
            if let Some(bits) = bits {
                asset.parameter_set = json!({ "key_size_bits": bits });
            }
            assert_eq!(nist_quantum_security_level(&asset), expected, "{name}");
        }
    }

    #[test]
    fn paths_in_the_workspace_are_relative() {
        let mut asset = algo_asset("x509", PqcStatus::Vulnerable);
        for (target, want) in [
            ("/work/repo/certs/a.pem", Some("certs/a.pem")),
            ("/work/repo2/a.pem", Some("/work/repo2/a.pem")),
            ("./certs/a.pem|CN=a", Some("certs/a.pem")),
            ("example.com:443", Some("example.com:443")),
            ("", None),
        ] {
            asset.parameter_set = json!({ "target": target });
            assert_eq!(
                location_of(&asset, "/work/repo/").as_deref(),
                want,
                "{target}"
            );
        }
    }

    /// An empty date makes a whole CBOM fail schema validation.
    #[test]
    fn unparsed_certificates_have_no_empty_fields() {
        let mut asset = algo_asset("x509", PqcStatus::Unknown);
        asset.asset_type = AssetType::Certificate;
        let c = component_for(&asset, &[], "");
        let certificate = &c["cryptoProperties"]["certificateProperties"];
        assert_eq!(
            *certificate,
            json!({"subjectName": "x509", "signatureAlgorithmRef": "x509", "certificateFormat": "X.509"})
        );
        assert!(c["cryptoProperties"].get("oid").is_none());
    }
}
