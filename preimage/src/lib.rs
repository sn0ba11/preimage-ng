// Preimage NG fork. This file is part of a modified distribution of upstream Preimage.

// Include the crate README so its Rust examples run as doctests.
#![doc = include_str!("../README.md")]

pub mod cloudap;
mod cloudap_ordinal;
mod compact_ntlm;
mod index;
mod oracle;

// Re-export everything from allthehashes
pub use allthehashes::*;

/// Re-exported because it is part of this crate's public API: `IndexSorter::sort` and
/// `sort_ram_only` take `Option<&indicatif::ProgressBar>`. Without this a caller has to
/// depend on `indicatif` directly and keep its version in lockstep with ours, and a
/// mismatch produces a type error about two `ProgressBar`s that look identical.
pub use indicatif;

pub use cloudap::{
    cloudap_cuda_compiled, cloudap_cuda_device_count, CloudapBuildBackend, CloudapBuildStats,
    CloudapCache, CloudapMatch, CloudapTarget, DEFAULT_CLOUDAP_ITERATIONS,
};
pub use compact_ntlm::{
    build as build_compact_ntlm, BuildOptions as CompactBuildOptions,
    BuildStats as CompactBuildStats, CompactNtlmTable,
};
pub use index::entry;
pub use index::lookup::{LookupMatch, LookupOutcome, LookupTable};
pub use index::IndexFile;
pub use oracle::{HashResult, OracleMatch, PreimageOracle};
