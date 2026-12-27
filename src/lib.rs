//! Boab library surface.
//!
//! Boab is a standalone command-line tool for assessing post-quantum
//! cryptography readiness against the ASD LATICE framework. The library
//! exposes the same code paths that the `boab` binary calls into.

#![deny(rust_2018_idioms)]

pub mod cli;
mod code_places;
pub mod config;
pub mod dedup;
pub mod guidance;
pub mod model;
pub mod plan;
pub mod push;
pub mod report;
pub mod scanners;
pub mod scoring;
pub mod snapshot;
pub mod storage;
pub mod targets;
pub mod vendor;
pub mod workspace;

mod runner;

pub use runner::run;

/// Exit code for a CLI command that is not yet implemented (also used by the PowerShell port).
pub const EXIT_NOT_IMPLEMENTED: i32 = 64;
/// Reserved exit code constant for "workspace not initialised" (the CLI currently exits 1 on runtime errors).
pub const EXIT_NO_WORKSPACE: i32 = 3;
/// Reserved exit code constant for a scanner failure (the CLI currently exits 1 on scan failures).
pub const EXIT_SCANNER: i32 = 4;
/// Reserved exit code constant for a report failure (the CLI currently exits 1 on report errors).
pub const EXIT_REPORT: i32 = 5;

mod observations;
mod toml_keys;
