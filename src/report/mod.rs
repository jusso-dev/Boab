//! Report writers. JSON, CycloneDX 1.6 CBOM, Markdown, self-contained HTML, styled PDF, and SARIF 2.1.0.

pub mod cbom;
pub mod html;
pub mod json;
pub mod markdown;
pub mod pdf;
pub mod sarif;

use time::{Date, OffsetDateTime, UtcOffset};

use crate::model::asset::CryptoAsset;

/// The date where the report is made. In Sydney the UTC date is yesterday's
/// until 10 or 11 am. Falls back to UTC when the time zone is unknown.
pub(crate) fn local_date(at: OffsetDateTime) -> Date {
    UtcOffset::local_offset_at(at)
        .map_or(at, |offset| at.to_offset(offset))
        .date()
}

/// Where a finding in source code is: the scanned folder and the top-level
/// folder or file inside it, such as `payments/src`. These assets are named after
/// their algorithm, so a list of them says nothing without it. `None` for assets
/// whose name already says where they are.
pub(crate) fn code_location(asset: &CryptoAsset) -> Option<String> {
    let text = |key: &str| asset.parameter_set.get(key).and_then(|v| v.as_str());
    text("local_key")?;
    let folder = text("scan_target")?
        .trim_end_matches(['/', '\\'])
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or_default();
    let parts = [folder, text("source_root").unwrap_or_default()];
    let place = parts
        .into_iter()
        .filter(|p| !matches!(*p, "" | "_" | "." | "/"))
        .collect::<Vec<_>>()
        .join("/");
    (!place.is_empty()).then_some(place)
}
