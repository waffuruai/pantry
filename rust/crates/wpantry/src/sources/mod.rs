// SPDX-FileCopyrightText: Waffuru AI, Inc.
// SPDX-License-Identifier: MIT
//! Where wpantry's data comes from: one file per remote API or list, each
//! cached and refetched only when stale. A source that can't be reached
//! with nothing cached is `Offline`, so the check that asked reports
//! "not checked" instead of clean. The checks that judge this data are in
//! [`crate::checks`].

pub mod breaches;
pub mod cve_records;
pub mod cve_scores;
pub mod distros;
pub mod endoflife;
pub mod epss;
pub mod extensions;
pub mod fetch;
pub mod file;
pub mod hash_lookups;
pub mod homebrew_advisories;
pub mod homebrew_formulae;
pub mod indicator_lists;
pub mod indicator_store;
pub mod kev;
pub mod local;
pub mod malicious_packages;
#[cfg(test)]
mod mutate;
pub mod osv;
pub mod osv_changes;
pub mod osv_dir;
pub mod package_licenses;
pub mod releases;
#[cfg(test)]
pub(crate) mod testing;
pub mod user;
pub mod wordfence;
