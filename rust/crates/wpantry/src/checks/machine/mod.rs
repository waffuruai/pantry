// SPDX-FileCopyrightText: Waffuru AI, Inc.
// SPDX-License-Identifier: MIT
//! Checks for this machine: tools, runtimes and their packages, apps and
//! browsers, OS updates and OS packages, Homebrew formulae, and the
//! certificate authorities it trusts.
//!
//! One file per behaviour: the inventory (`tools`, `catalog`, `packages`,
//! `dotnet`, `apps`, `browsers` (Linux), `servers`, `editors`, `harnesses`,
//! `images`, `os_packages`, `cellar`, `programs` on Windows), what is
//! judged of it (`components`, `app_updates`, `exploited` over
//! `kev_catalog`, `os_updates`, `brew_vulns`, `brew_cves`, `ca_trust`, `clipper`,
//! `downloads`, `software_cves`), and the security settings (`settings`
//! over `any/`, `macos/` and `linux/`, persistence included). This file is
//! the index: [`run`], the probes in order.

use crate::checks::Scan;
use crate::component::Component;
use crate::error::Result;
use crate::utils::process;
use any::persistence::findings::persistence;
use apps as apps_mod;
use brew_vulns::brew;
use catalog::TOOLS;
use settings::posture;

pub mod any;
pub mod app_updates;
pub mod apps;
pub mod brew_cves;
pub mod brew_vulns;
pub mod browsers;
pub mod ca_trust;
pub mod catalog;
pub mod cellar;
pub mod clipper;
pub mod components;
pub mod desktop_apps;
pub mod dotnet;
pub mod downloads;
pub mod editors;
pub mod erlang;
pub mod exploited;
pub mod harnesses;
pub mod images;
pub mod kev_catalog;
pub mod linux;
pub mod macos;
pub mod os_packages;
pub mod os_updates;
pub mod packages;
pub mod programs;
pub mod python_layout;
pub mod servers;
pub mod settings;
pub mod software_cves;
#[cfg(test)]
pub(crate) mod testing;
pub mod tools;
pub mod uv_pythons;

/// A browser release younger than this only warns.
pub const GRACE: f64 = 3.0 * 86400.0;

/// Formulae `wpantry fix` must not upgrade either: their catalog fix.
pub(crate) fn manual(formula: &str) -> Option<&'static str> {
    TOOLS.iter().find(|t| t.name == formula && !t.fix.is_empty()).map(|t| t.fix)
}

/// The machine checks; returns what the inventory found, for the
/// supply-chain sweep.
pub fn run(scan: &mut Scan) -> Result<Vec<Component>> {
    if cfg!(windows) {
        windows(scan, &|argv: &[&str]| process::run(argv, std::time::Duration::from_secs(60)))?;
        return Ok(Vec::new());
    }
    // The probes that need nothing from the scan run beside it: the trust
    // stores and Software Update's last scan, seconds of subprocesses each.
    // brew vulns takes minutes on a first run: it starts now, beside the
    // inventory and the OSV round trips, and is read at the end.
    let brew_job = brew_vulns::brew_job(&scan.cache, scan.opts.refresh, scan.opts.offline)?;
    std::thread::scope(|s| {
        let trust = s.spawn(ca_trust::check);
        let updates = s.spawn(apps_mod::macos_updates);
        let home = scan.home.clone();
        let persist = s.spawn(move || {
            crate::checks::machine::any::persistence::gather(&crate::checks::machine::any::persistence::Roots::real(
                home,
            ))
        });
        let brew_ran = brew_job.as_ref().filter(|j| j.stale).map(|j| s.spawn(move || brew_vulns::brew_scan(j)));
        let found = inventory(scan);
        let osv = components::components(scan, &found)?;
        software_cves::tools(scan, &found, &osv)?;
        desktop_apps::check(scan, &settings::real_runner)?;
        app_updates::apps(scan)?;
        os_updates::os_updates(scan, joined(updates))?;
        brew(scan, brew_job.as_ref(), brew_ran.map(joined))?;
        // After brew vulns and the inventory's OSV answers, so a CVE they
        // reported for a formula isn't repeated.
        brew_cves::run(scan)?;
        downloads::downloads(scan);
        ca_trust::ca_trust(scan, joined(trust));
        if !scan.opts.no_posture {
            posture(scan);
        }
        persistence(scan, joined(persist));
        clipper::clipper(scan);
        Ok(found)
    })
}

/// Windows' machine checks: the installed programs (the registry's
/// Uninstall keys) against CVE records. The rest of the inventory isn't
/// read yet (#11): winget, Scoop and Chocolatey packages, Windows Update
/// and the certificate store. Say so, rather than report a clean machine;
/// the repo checks still run.
pub(crate) fn windows(scan: &mut Scan, run: settings::Runner) -> Result<()> {
    scan.status("Reading installed programs from the registry");
    match programs::programs(run) {
        Some(found) => programs::check(scan, &found)?,
        None => scan.unchecked("installed programs on Windows", "the registry's Uninstall keys couldn't be read"),
    }
    scan.unchecked(
        "machine inventory on Windows",
        "winget, Scoop and Chocolatey packages, Windows Update and the certificate store aren't read yet",
    );
    Ok(())
}

/// A probe's result; its panic, if it had one, carries on here.
fn joined<T>(probe: std::thread::ScopedJoinHandle<'_, T>) -> T {
    probe.join().unwrap_or_else(|panic| std::panic::resume_unwind(panic))
}

pub fn inventory(scan: &mut Scan) -> Vec<Component> {
    std::thread::scope(|s| {
        let docker = s.spawn(|| {
            let mut found = apps_mod::docker();
            found.extend(servers::servers());
            found
        });
        let mut found = inventory_local(scan);
        scan.status("Asking Docker for its engine version and running servers");
        found.extend(joined(docker));
        scan.count("tools, runtimes and packages", found.len() as i64);
        found
    })
}

/// What the machine has installed, without Docker's engine and the servers
/// in its containers.
fn inventory_local(scan: &mut Scan) -> Vec<Component> {
    scan.status("Finding installed tools, runtimes and package managers");
    let mut found = tools::tools();
    scan.status("Reading Erlang/OTP release files");
    let (otp, unread) = erlang::installs();
    found.extend(otp);
    for (erl, why) in unread {
        scan.unchecked(&format!("Erlang/OTP at {erl}"), &why);
    }
    // Bottles poured without the `brew` command (mise's brew: engine): read
    // from the Cellar, since `brew vulns` can't run and `tools` leaves
    // Cellar-owned binaries to it. With brew present, brew vulns covers them.
    if process::find_tool("brew").is_none() {
        scan.status("Reading the Homebrew Cellar (no brew)");
        if let Some((cellar, inv)) = cellar::inventory() {
            scan.count("Homebrew formulae (Cellar, no brew)", inv.components.len() as i64);
            if !inv.unmapped.is_empty() {
                let shown: Vec<&str> = inv.unmapped.iter().take(6).map(String::as_str).collect();
                let more = if inv.unmapped.len() > 6 { ", …" } else { "" };
                scan.unchecked(
                    "Homebrew formulae wpantry can't map to OSV",
                    &format!(
                        "{} formulae in {} ({}{more}) have no catalog entry",
                        inv.unmapped.len(),
                        cellar.display(),
                        shown.join(", ")
                    ),
                );
            }
            found.extend(inv.components);
        }
    }
    scan.status("Listing Python installs and their pip packages");
    let (pythons, unread) = packages::pythons();
    found.extend(pythons);
    for (py, why) in unread {
        scan.unchecked(&format!("pip packages of {py}"), &why.join("; "));
    }
    scan.status("Listing global npm packages");
    let npm = packages::node_packages(&found);
    found.extend(npm);
    scan.status("Listing Ruby gems, cargo installs and pipx tools");
    let gems = packages::gems(&found);
    found.extend(gems);
    found.extend(packages::cargo_installs());
    found.extend(packages::pipx_packages());
    scan.status("Reading .NET runtimes and SDKs");
    found.extend(dotnet::installs());
    found
}

#[cfg(test)]
mod tests;
