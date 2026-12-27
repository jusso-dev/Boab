//! JSON file-backed storage for workspace artefacts.

use std::fs;
use std::io::{Read, Write};
use std::path::Path;

use anyhow::{bail, Context, Result};
use serde::de::DeserializeOwned;
use serde::Serialize;
use uuid::Uuid;

use crate::model::asset::CryptoAsset;
use crate::model::plan::Plan;
use crate::model::scan::Scan;
use crate::model::system::System;
use crate::model::vendor::VendorRegistry;
use crate::workspace::Workspace;

/// Atomically write bytes to `path` by writing to a unique sibling temporary
/// file in the same directory, flushing it to disk, and renaming it into place.
/// Prevents partial/corrupted state files on interruption.
pub fn write_bytes_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if !meta.is_file() && !meta.is_symlink() {
            anyhow::bail!("expected a regular output file: {}", path.display());
        }
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).with_context(|| format!("create {}", parent.display()))?;
    let file_name = path.file_name().and_then(|s| s.to_str()).unwrap_or("boab");
    let tmp_path = parent.join(format!(".{}.{}.tmp", file_name, Uuid::new_v4()));
    let write_res: Result<()> = (|| {
        let mut f = private_temp(&tmp_path)
            .with_context(|| format!("create temp file {}", tmp_path.display()))?;
        f.write_all(bytes)
            .with_context(|| format!("write temp file {}", tmp_path.display()))?;
        #[cfg(unix)]
        if let Ok(meta) = fs::metadata(path) {
            use std::os::unix::fs::PermissionsExt;
            // Preserve owner restrictions. Never grant new group/other access.
            f.set_permissions(fs::Permissions::from_mode(
                meta.permissions().mode() & 0o600,
            ))?;
        }
        f.sync_all()
            .with_context(|| format!("sync temp file {}", tmp_path.display()))?;
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }
    if let Err(e) = replace_file(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(e).with_context(|| format!("replace {}", path.display()));
    }
    #[cfg(unix)]
    fs::File::open(parent)?.sync_all()?;
    Ok(())
}

#[cfg(unix)]
fn private_temp(path: &Path) -> std::io::Result<fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
}

#[cfg(unix)]
fn replace_file(temp: &Path, destination: &Path) -> std::io::Result<()> {
    fs::rename(temp, destination)
}

#[cfg(windows)]
fn wide_path(path: &Path) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    path.as_os_str().encode_wide().chain(Some(0)).collect()
}

#[cfg(windows)]
fn private_temp(path: &Path) -> std::io::Result<fs::File> {
    use std::os::windows::io::FromRawHandle;
    use windows_sys::Win32::{
        Foundation::{LocalFree, GENERIC_WRITE, INVALID_HANDLE_VALUE},
        Security::{
            Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW,
            SECURITY_ATTRIBUTES,
        },
        Storage::FileSystem::{CreateFileW, CREATE_NEW, FILE_ATTRIBUTE_NORMAL},
    };
    let mut descriptor = std::ptr::null_mut();
    // Owner and SYSTEM only, including the interval preceding ReplaceFileW.
    let acl = windows_sys::core::w!("D:P(A;;FA;;;OW)(A;;FA;;;SY)");
    // SAFETY: the OS allocates the descriptor, which stays alive through CreateFileW.
    unsafe {
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(
            acl,
            1,
            &mut descriptor,
            std::ptr::null_mut(),
        ) == 0
        {
            return Err(std::io::Error::last_os_error());
        }
        let attributes = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: descriptor,
            bInheritHandle: 0,
        };
        let handle = CreateFileW(
            wide_path(path).as_ptr(),
            GENERIC_WRITE,
            0,
            &attributes,
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL,
            std::ptr::null_mut(),
        );
        let result = if handle == INVALID_HANDLE_VALUE {
            Err(std::io::Error::last_os_error())
        } else {
            Ok(fs::File::from_raw_handle(handle))
        };
        LocalFree(descriptor);
        result
    }
}

#[cfg(windows)]
fn replace_file(temp: &Path, destination: &Path) -> std::io::Result<()> {
    use windows_sys::Win32::Storage::FileSystem::ReplaceFileW;
    if !destination.try_exists()? {
        return fs::rename(temp, destination);
    }
    // SAFETY: both paths are nul-terminated, and the optional backup and reserved pointers are null.
    if unsafe {
        ReplaceFileW(
            wide_path(destination).as_ptr(),
            wide_path(temp).as_ptr(),
            std::ptr::null(),
            0,
            std::ptr::null(),
            std::ptr::null(),
        )
    } == 0
    {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// FileShare.None in .NET uses flock on Unix and exclusive sharing on Windows.
pub fn lock_workspace(root: &Path) -> Result<fs::File> {
    let path = root.join(".boab.lock");
    let mut options = fs::OpenOptions::new();
    options.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let file = options.mode(0o600).open(path)?;
        file.lock()?;
        Ok(file)
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.share_mode(0);
        loop {
            match options.open(&path) {
                Err(e) if e.raw_os_error() == Some(32) => {
                    std::thread::sleep(std::time::Duration::from_millis(25))
                }
                result => return Ok(result?),
            }
        }
    }
}

/// Maximum workspace JSON file size read into memory (64 MiB).
pub const MAX_JSON_BYTES: u64 = 64 * 1024 * 1024;

/// Read a file up to `max_bytes` using a bounded reader (avoiding TOCTOU size
/// races or unbounded reads from special files).
pub fn read_bytes_bounded(path: &Path, max_bytes: u64) -> Result<Vec<u8>> {
    let file = fs::File::open(path).with_context(|| format!("read {}", path.display()))?;
    let mut buf = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .with_context(|| format!("read {}", path.display()))?;
    if (buf.len() as u64) > max_bytes {
        bail!(
            "{} exceeds maximum size of {} bytes",
            path.display(),
            max_bytes
        );
    }
    Ok(buf)
}

/// Text written by a person or another tool: UTF-8, or UTF-16 with a byte order
/// mark, which is what `>` writes in Windows PowerShell. The mark is removed.
pub fn read_text(path: &Path, max_bytes: u64) -> Result<String> {
    let bytes = zeroize::Zeroizing::new(read_bytes_bounded(path, max_bytes)?);
    if let Some(text) = decode_utf16(&bytes) {
        return Ok(text);
    }
    let text = std::str::from_utf8(&bytes)
        .with_context(|| format!("{} is not valid UTF-8 or UTF-16 text", path.display()))?;
    Ok(text.strip_prefix('\u{feff}').unwrap_or(text).to_string())
}

/// UTF-16 text that starts with a byte order mark, or `None`.
pub(crate) fn decode_utf16(bytes: &[u8]) -> Option<String> {
    let unit = match bytes.get(..2)? {
        [0xff, 0xfe] => u16::from_le_bytes,
        [0xfe, 0xff] => u16::from_be_bytes,
        _ => return None,
    };
    let units: Vec<u16> = bytes[2..]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| unit(*pair))
        .collect();
    Some(String::from_utf16_lossy(&units))
}

pub fn read_json<T: DeserializeOwned>(path: &Path) -> Result<T> {
    let bytes = read_bytes_bounded(path, MAX_JSON_BYTES)?;
    serde_json::from_slice(&bytes).with_context(|| format!("parse JSON from {}", path.display()))
}

pub fn write_json<T: Serialize>(path: &Path, value: &T) -> Result<()> {
    let s = serde_json::to_string_pretty(value)
        .with_context(|| format!("serialise JSON for {}", path.display()))?;
    write_bytes_atomic(path, s.as_bytes()).with_context(|| format!("write {}", path.display()))?;
    Ok(())
}

// Systems -------------------------------------------------------------------

pub fn load_systems(ws: &Workspace) -> Result<Vec<System>> {
    let path = ws.systems_path();
    if !path.exists() {
        return Ok(Vec::new());
    }
    read_json(&path)
}

pub fn save_systems(ws: &Workspace, systems: &[System]) -> Result<()> {
    write_json(&ws.systems_path(), &systems)
}

// Inventory -----------------------------------------------------------------

pub fn load_inventory(ws: &Workspace) -> Result<Vec<CryptoAsset>> {
    let path = ws.inventory_path();
    if !path.exists() {
        return Ok(Vec::new());
    }
    let mut inventory: Vec<CryptoAsset> = read_json(&path)?;
    for asset in &mut inventory {
        if crate::scoring::is_tls_endpoint(asset)
            && asset.pqc_status == crate::model::asset::PqcStatus::SymmetricOk
        {
            // Early collectors inferred endpoint safety from the bulk cipher.
            asset.pqc_status = crate::model::asset::PqcStatus::Unknown;
            asset.quantum_vulnerable = true;
        }
    }
    Ok(inventory)
}

pub fn save_inventory(ws: &Workspace, inventory: &[CryptoAsset]) -> Result<()> {
    write_json(&ws.inventory_path(), &inventory)
}

// Scans ---------------------------------------------------------------------

pub fn save_scan(ws: &Workspace, scan: &Scan) -> Result<()> {
    let path = ws.scans_dir().join(format!("{}.json", scan.id));
    write_json(&path, scan)?;
    write_json(
        &ws.dir()
            .join("scan-summaries")
            .join(format!("{}.json", scan.id)),
        &ScanSummary::with_count(scan, scan.findings.len()),
    )
}

pub fn load_scan(ws: &Workspace, id: Uuid) -> Result<Scan> {
    read_json(&ws.scans_dir().join(format!("{}.json", id)))
}

pub fn list_scans(ws: &Workspace) -> Result<Vec<Scan>> {
    let dir = ws.scans_dir();
    if !dir.exists() {
        return Ok(Vec::new());
    }
    let mut scans = Vec::new();
    for entry in fs::read_dir(&dir)? {
        let entry = entry?;
        let path = entry.path();
        if path.extension().and_then(|s| s.to_str()) == Some("json") {
            scans.push(read_json::<Scan>(&path)?);
        }
    }
    scans.sort_by_key(|s| s.started_at);
    Ok(scans)
}

/// Published first, the journal makes interrupted multi-file commits replayable by either runtime.
#[derive(serde::Deserialize)]
struct Journal {
    scan: Scan,
    inventory: Vec<CryptoAsset>,
    observations: crate::observations::Observations,
}

pub(crate) fn commit_scan(
    ws: &Workspace,
    scan: &Scan,
    inventory: &[CryptoAsset],
    observations: &crate::observations::Observations,
) -> Result<()> {
    #[derive(Serialize)]
    struct Pending<'a> {
        scan: &'a Scan,
        inventory: &'a [CryptoAsset],
        observations: &'a crate::observations::Observations,
    }
    write_json(
        &ws.dir().join("pending.json"),
        &Pending {
            scan,
            inventory,
            observations,
        },
    )?;
    publish(ws, scan, inventory, observations)
}

fn publish(
    ws: &Workspace,
    scan: &Scan,
    inventory: &[CryptoAsset],
    observations: &crate::observations::Observations,
) -> Result<()> {
    save_scan(ws, scan)?;
    save_inventory(ws, inventory)?;
    write_json(&ws.dir().join("observations.json"), observations)?;
    fs::remove_file(ws.dir().join("pending.json"))?;
    Ok(())
}

pub(crate) fn recover(ws: &Workspace) -> Result<()> {
    let path = ws.dir().join("pending.json");
    if path.try_exists()? {
        let j: Journal = read_json(&path)?;
        publish(ws, &j.scan, &j.inventory, &j.observations)?;
    }
    Ok(())
}

#[derive(Debug, serde::Deserialize, Serialize)]
pub struct ScanSummary {
    pub id: Uuid,
    pub name: String,
    pub scan_type: crate::model::scan::ScanType,
    pub status: crate::model::scan::ScanStatus,
    pub target: String,
    #[serde(with = "time::serde::rfc3339")]
    pub started_at: time::OffsetDateTime,
    pub finding_count: usize,
    pub scope: String,
    pub complete: bool,
}

// Legacy report reads discard each finding as it arrives from the JSON reader.
struct FindingCount(usize);

impl<'de> serde::Deserialize<'de> for FindingCount {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Count;
        impl<'de> serde::de::Visitor<'de> for Count {
            type Value = FindingCount;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("an array of findings")
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<FindingCount, A::Error> {
                let mut count = 0;
                while seq.next_element::<serde::de::IgnoredAny>()?.is_some() {
                    count += 1;
                }
                Ok(FindingCount(count))
            }
        }
        deserializer.deserialize_seq(Count)
    }
}

impl ScanSummary {
    fn with_count<F>(s: &Scan<F>, finding_count: usize) -> Self {
        Self {
            id: s.id,
            name: s.name.clone(),
            scan_type: s.scan_type,
            status: s.status,
            target: s.target.clone(),
            started_at: s.started_at,
            finding_count,
            scope: crate::observations::scope(s),
            complete: s.status == crate::model::scan::ScanStatus::Completed
                && s.error_message.is_none()
                && s.config["coverage_complete"].as_bool() != Some(false),
        }
    }
}

pub fn list_scan_summaries(ws: &Workspace) -> Result<Vec<ScanSummary>> {
    let mut summaries = Vec::new();
    for entry in fs::read_dir(ws.scans_dir())? {
        let entry = entry?;
        if entry.path().extension().is_none_or(|x| x != "json") {
            continue;
        }
        let summary_path = ws.dir().join("scan-summaries").join(entry.file_name());
        let summary = if summary_path.try_exists()? {
            read_json(&summary_path)?
        } else {
            // Legacy scan, backfill once under the workspace lock.
            let file = fs::File::open(entry.path())?;
            let scan: Scan<FindingCount> =
                serde_json::from_reader(std::io::BufReader::new(file))
                    .with_context(|| format!("summarise {}", entry.path().display()))?;
            let summary = ScanSummary::with_count(&scan, scan.findings.0);
            write_json(&summary_path, &summary)?;
            summary
        };
        summaries.push(summary);
    }
    summaries.sort_by_key(|s| (s.started_at, s.id));
    Ok(summaries)
}

#[derive(serde::Deserialize, Serialize, Debug, Clone, Default, PartialEq, Eq)]
pub struct Coverage {
    pub assessed: usize,
    pub incomplete: usize,
}

impl Coverage {
    pub fn label(&self) -> &'static str {
        if self.assessed == 0 {
            "unassessed"
        } else if self.incomplete > 0 {
            "incomplete"
        } else {
            "assessed"
        }
    }
}

#[derive(serde::Deserialize, Serialize)]
struct RunOutcome {
    #[serde(with = "time::serde::rfc3339")]
    started_at: time::OffsetDateTime,
    failed: bool,
}

type RunOutcomes = std::collections::BTreeMap<String, RunOutcome>;

fn run_outcomes(ws: &Workspace) -> Result<RunOutcomes> {
    let path = ws.dir().join("run-failures.json");
    if !path.try_exists()? {
        return Ok(RunOutcomes::new());
    }
    read_json(&path)
}

/// Called with the workspace lock after collection. An earlier run finishing
/// late cannot clear or replace a newer target result.
pub(crate) fn finish_run(
    ws: &Workspace,
    manifest: &Path,
    configured: &[crate::targets::ScanTarget],
    started_at: time::OffsetDateTime,
    outcomes: Vec<(String, bool)>,
) -> Result<()> {
    let mut stored = run_outcomes(ws)?;
    retain_configured(&mut stored, manifest, configured);
    for (name, covered) in outcomes {
        let key = serde_json::to_string(&(manifest.to_string_lossy(), name))?;
        if stored
            .get(&key)
            .is_none_or(|old| old.started_at <= started_at)
        {
            stored.insert(
                key,
                RunOutcome {
                    started_at,
                    failed: !covered,
                },
            );
        }
    }
    write_json(&ws.dir().join("run-failures.json"), &stored)
}

/// A target that is no longer in its manifest cannot be re-run, so an old
/// failure must not hold coverage at "incomplete" forever.
fn retain_configured(
    stored: &mut RunOutcomes,
    manifest: &Path,
    configured: &[crate::targets::ScanTarget],
) {
    let manifest = manifest.to_string_lossy();
    stored.retain(|key, _| {
        let Ok((path, name)) = serde_json::from_str::<(String, String)>(key) else {
            return true;
        };
        path != manifest || configured.iter().any(|t| t.name == name)
    });
}

/// Drop recorded outcomes for targets removed from `manifest`.
pub(crate) fn forget_removed_targets(
    ws: &Workspace,
    manifest: &Path,
    configured: &[crate::targets::ScanTarget],
) -> Result<()> {
    let mut stored = run_outcomes(ws)?;
    let before = stored.len();
    retain_configured(&mut stored, manifest, configured);
    if stored.len() != before {
        write_json(&ws.dir().join("run-failures.json"), &stored)?;
    }
    Ok(())
}

pub fn coverage(ws: &Workspace, scans: &[ScanSummary]) -> Result<Coverage> {
    let mut latest = std::collections::BTreeMap::new();
    for s in scans {
        latest.insert(&s.scope, s.complete);
    }
    let failed = latest.values().filter(|v| !**v).count();
    let mut result = Coverage {
        assessed: latest.len() - failed,
        incomplete: failed,
    };
    result.incomplete += run_outcomes(ws)?
        .values()
        .filter(|outcome| outcome.failed)
        .count();
    Ok(result)
}

// Plans ---------------------------------------------------------------------

pub fn save_plan(ws: &Workspace, plan: &Plan) -> Result<()> {
    let path = ws.plans_dir().join(format!("{}.json", plan.id));
    write_json(&path, plan)
}

pub fn load_plan(ws: &Workspace, id: Uuid) -> Result<Plan> {
    read_json(&ws.plans_dir().join(format!("{}.json", id)))
}

pub fn list_plans(ws: &Workspace) -> Result<Vec<Plan>> {
    let dir = ws.plans_dir();
    if !dir.exists() {
        return Ok(Vec::new());
    }
    let mut plans = Vec::new();
    for entry in fs::read_dir(&dir)? {
        let entry = entry?;
        let path = entry.path();
        if path.extension().and_then(|s| s.to_str()) == Some("json") {
            plans.push(read_json::<Plan>(&path)?);
        }
    }
    plans.sort_by_key(|p| p.generated_at);
    Ok(plans)
}

// Vendor overrides ----------------------------------------------------------

pub fn load_vendor_overrides(ws: &Workspace) -> Result<VendorRegistry> {
    let path = ws.vendor_overrides_path();
    if !path.exists() {
        return Ok(VendorRegistry::default());
    }
    read_json(&path)
}

pub fn save_vendor_overrides(ws: &Workspace, registry: &VendorRegistry) -> Result<()> {
    write_json(&ws.vendor_overrides_path(), registry)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn overlapping_manifest_runs_retain_the_newest_target_result() {
        let dir = tempfile::tempdir().unwrap();
        let (ws, _) = Workspace::init(dir.path(), false).unwrap();
        let ws = ws.locked().unwrap();
        let manifest = dir.path().join("boab.toml");
        fs::write(
            &manifest,
            "[[target]]\nname = \"required\"\nkind = \"codebase\"\npath = \".\"\n",
        )
        .unwrap();
        let targets = crate::targets::load(&manifest).unwrap().targets;
        let first = time::OffsetDateTime::UNIX_EPOCH;
        let second = first + time::Duration::seconds(1);
        finish_run(
            &ws,
            &manifest,
            &targets,
            second,
            vec![("required".into(), false)],
        )
        .unwrap();
        finish_run(
            &ws,
            &manifest,
            &targets,
            first,
            vec![("required".into(), true)],
        )
        .unwrap();
        assert_eq!(coverage(&ws, &[]).unwrap().incomplete, 1);
        forget_removed_targets(&ws, Path::new("other.toml"), &[]).unwrap();
        assert_eq!(coverage(&ws, &[]).unwrap().incomplete, 1);
        finish_run(
            &ws,
            &manifest,
            &targets,
            second + time::Duration::seconds(1),
            vec![("required".into(), true)],
        )
        .unwrap();
        assert_eq!(coverage(&ws, &[]).unwrap().incomplete, 0);
        let third = second + time::Duration::seconds(2);
        finish_run(
            &ws,
            &manifest,
            &targets,
            third,
            vec![("required".into(), false)],
        )
        .unwrap();
        forget_removed_targets(&ws, &manifest, &[]).unwrap();
        assert_eq!(coverage(&ws, &[]).unwrap().incomplete, 0);
    }

    #[test]
    fn read_text_accepts_what_windows_tools_write() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("text");
        let text = "caf\u{e9} \u{1f511}\n";
        let units = |f: fn(u16) -> [u8; 2]| text.encode_utf16().flat_map(f).collect::<Vec<u8>>();
        for bytes in [
            text.as_bytes().to_vec(),
            [b"\xef\xbb\xbf", text.as_bytes()].concat(),
            [&b"\xff\xfe"[..], &units(u16::to_le_bytes)].concat(),
            [&b"\xfe\xff"[..], &units(u16::to_be_bytes)].concat(),
        ] {
            fs::write(&path, bytes).unwrap();
            assert_eq!(read_text(&path, 64).unwrap(), text);
        }
        fs::write(&path, b"caf\xe9").unwrap();
        let err = read_text(&path, 64).unwrap_err().to_string();
        assert!(err.ends_with("is not valid UTF-8 or UTF-16 text"), "{err}");
    }

    #[test]
    fn read_bytes_bounded_enforces_exact_limit() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sample.json");
        fs::write(&path, b"0123456789").unwrap();

        assert_eq!(read_bytes_bounded(&path, 10).unwrap(), b"0123456789");
        let err = read_bytes_bounded(&path, 9).unwrap_err();
        assert!(
            err.to_string().contains("exceeds maximum size of 9 bytes"),
            "unexpected error: {err}"
        );
    }
}
