// SPDX-FileCopyrightText: Waffuru AI, Inc.
// SPDX-License-Identifier: MIT
//! The scan: gather the inventory, ask each source only about what is here,
//! and turn the answers into findings. Areas live in [`machine`] and
//! [`supply_chain`]; the CLI prints the findings and the update plan.
//!
//! A finding fails when it applies to something on this machine or in a
//! scanned repo and a released version fixes it, when the component is past
//! end of life, or when it's a known malicious package (whose fix is
//! removing it). Everything else that applies is a warning. A source that
//! can't be reached is reported "not checked", never clean. Nothing that
//! isn't installed is reported.

pub mod changes;
pub mod documents;
pub mod ecosystems;
pub mod email;
pub mod files;
pub mod hidden;
pub mod ignore;
pub mod ignore_edit;
pub mod lockfiles;
pub mod machine;
pub mod malware;
pub mod models;
pub mod project;
pub mod secrets;
pub mod severity;
pub mod supply_chain;
pub mod suspects;
pub mod watch;

use crate::component::Component;
use crate::component::Status;
use crate::db::{Cache, severity_of};
use crate::error::{Error, Result};
use crate::finding::Finding;
use crate::sources::endoflife;
use crate::sources::kev;
use crate::sources::osv::{self, Item};
use crate::utils::json::str_at;
use crate::utils::net::Net;
use ecosystems::versions;
use serde_json::Value;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use supply_chain::repos::{self, Repo};

pub const REMOVE: &str = "Remove {} now, then rotate any credentials this machine holds";

/// The policy files a scan reads; the bundled defaults unless the caller
/// passes its own (`--secret-rules`, `--licenses`, `--install-scripts`,
/// `--repo-hooks`, `--posture-policy`, `--suspect-policy`, `--hooks-policy`).
#[derive(Clone, Debug, Default)]
pub struct Policy {
    /// The user's own secret rules, YARA (`--secret-rules`), added to the bundled ones.
    pub secret_rules: Option<PathBuf>,
    pub licenses: Option<PathBuf>,
    pub install_scripts: Option<PathBuf>,
    /// Indicators of hijacked repos (`--repo-hooks`); the bundled list by default.
    pub repo_hooks: Option<PathBuf>,
    /// Posture checks to skip (`--posture-policy`); the bundled, empty list by default.
    pub posture: Option<PathBuf>,
    /// Suspicious-code exemptions (`--suspect-policy`): ids and paths that
    /// only warn; the bundled, empty list by default.
    pub suspect: Option<PathBuf>,
    /// Repo hooks a person has read and accepted (`--hooks-policy`); the
    /// bundled, empty list by default.
    pub hooks: Option<PathBuf>,
}

impl Policy {
    pub fn install_scripts(&self) -> Vec<String> {
        listed(self.install_scripts.as_deref(), crate::defaults::INSTALL_SCRIPTS, "allow")
    }

    pub fn licenses(&self) -> Vec<String> {
        listed(self.licenses.as_deref(), crate::defaults::LICENSES, "allow")
    }

    pub fn suspect_policy(&self) -> crate::checks::suspects::Policy {
        crate::checks::suspects::Policy::parse(&match &self.suspect {
            Some(p) => std::fs::read_to_string(p).unwrap_or_default(),
            None => crate::defaults::SUSPECT.to_string(),
        })
    }

    /// The accepted repo hooks (see `hooks::Accepted`).
    pub fn hooks_policy(&self) -> crate::checks::supply_chain::hooks::Accepted {
        crate::checks::supply_chain::hooks::Accepted::parse(&match &self.hooks {
            Some(p) => std::fs::read_to_string(p).unwrap_or_default(),
            None => crate::defaults::HOOKS.to_string(),
        })
    }

    /// The repo-hook indicator list's text (see `hooks::Indicators::parse`).
    pub fn repo_hooks(&self) -> String {
        match &self.repo_hooks {
            Some(p) => std::fs::read_to_string(p).unwrap_or_default(),
            None => crate::defaults::REPO_HOOKS.to_string(),
        }
    }

    pub fn posture_skip(&self) -> Vec<String> {
        listed(self.posture.as_deref(), crate::defaults::POSTURE, "skip")
    }

    /// The user's own secret rules (`--secret-rules`), when there are any.
    pub fn secret_rules(&self) -> Result<Option<String>> {
        self.secret_rules.as_deref().map(|p| Ok(std::fs::read_to_string(p)?)).transpose()
    }
}

/// The list `key` of a policy file (TOML), or of `bundled` when no file is
/// given; nothing when it can't be read (the CLI checks a file before the
/// scan: [`policy_error`]).
pub fn listed(path: Option<&Path>, bundled: &str, key: &str) -> Vec<String> {
    let text = match path {
        Some(p) => std::fs::read_to_string(p).unwrap_or_default(),
        None => bundled.to_string(),
    };
    crate::utils::toml::list(&text, "", key).unwrap_or_default().into_iter().map(|e| e.trim().to_string()).collect()
}

/// The user's own policy file `name` (`suspect.toml`, …) in the config
/// folder ([`crate::sources::file::config_dir`]), when there is one: used
/// when its option isn't given.
pub fn user_policy(name: &str) -> Option<PathBuf> {
    Some(crate::sources::file::config_dir().join(name)).filter(|p| p.is_file())
}

/// Why a policy file can't be used, or None: it must be TOML (a list from
/// before, one entry a line, isn't).
pub fn policy_error(path: &Path) -> Option<String> {
    let text = std::fs::read_to_string(path).map_err(|e| e.to_string()).ok()?;
    crate::utils::toml::parse(&text).err().map(|e| format!("not a TOML policy file ({e})"))
}

/// The id a report shows: a CVE alias when there is one.
pub fn display_id(rec: &Value) -> String {
    let id = str_at(rec, "id");
    std::iter::once(id.to_string())
        .chain(crate::utils::json::strs_at(rec, "aliases"))
        .find(|a| a.starts_with("CVE-"))
        .unwrap_or_else(|| id.to_string())
}

/// The step for an advisory with no fix released, from the bundled
/// mitigations (`[mitigations]`, by id).
pub fn mitigation(id: &str) -> Option<String> {
    mitigation_in(crate::defaults::MITIGATIONS, id)
}

pub fn mitigation_in(text: &str, id: &str) -> Option<String> {
    let tables = crate::utils::toml::parse(text).ok()?;
    let t = tables.iter().find(|t| t.name == "mitigations")?;
    t.entries
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(id))
        .and_then(|(_, v)| v.as_str())
        .map(|v| v.trim().to_string())
}

/// Severities worth a warning even with no fix to apply.
pub fn high_impact(severity: &str) -> bool {
    matches!(severity, "CRITICAL" | "HIGH")
}

pub fn is_kev(rec: &Value, kev: &HashSet<String>) -> bool {
    osv::ids_of(rec).iter().any(|a| kev.contains(a))
}

/// OpenSSF malicious-package reports (MAL-…).
/// An advisory finding's note, naming the user's source when a record of
/// the group came from a folder of OSV records on this machine
/// ([`crate::sources::osv_dir`]): `(from your source ID: LINK)` when the
/// finding's own record did (its link, or none: never an OSV.dev one it
/// doesn't give), `(also in your source ID)` when another of the group did.
///
/// ```ignore
/// // "widget overflow (from your source team-advisories: https://example.com/TEAM-2026-0001)"
/// ```
pub fn local_note(note: &str, main: &Value, group: &[Value]) -> String {
    use crate::sources::osv_dir::{SOURCE_KEY, link};
    let source = |r: &Value| r.get(SOURCE_KEY).and_then(Value::as_str).map(str::to_string);
    let tail = match source(main) {
        Some(id) => match link(main) {
            Some(url) => format!("(from your source {id}: {url})"),
            None => format!("(from your source {id})"),
        },
        None => match group.iter().find_map(source) {
            Some(id) => format!("(also in your source {id})"),
            None => return note.to_string(),
        },
    };
    if note.is_empty() { tail } else { format!("{note} {tail}") }
}

/// What a finding carries as fields when its own record came from a folder
/// on this machine: that source's id and the record's https link ("" for
/// none); both "" for any other record. The report reads these and never the
/// note, which starts with the record's free text and could carry anything.
pub fn local_fields(rec: &Value) -> (String, String) {
    use crate::sources::osv_dir::{SOURCE_KEY, link};
    match rec.get(SOURCE_KEY).and_then(Value::as_str) {
        Some(id) => (id.to_string(), link(rec).unwrap_or_default()),
        None => (String::new(), String::new()),
    }
}

pub fn is_malicious(rec: &Value) -> bool {
    osv::ids_of(rec).iter().any(|i| i.starts_with("MAL-"))
}

/// The records of an alias group that decide what its finding says: the
/// upstream ones when there are any, else all of them (a group of records
/// from folders on this machine only is judged as it always was).
///
/// ```ignore
/// // [upstream GHSA-x, local TEAM-1 aliasing it] -> [GHSA-x]
/// // [local TEAM-1]                              -> [TEAM-1]
/// ```
fn deciding(group: &[Value]) -> Vec<&Value> {
    let upstream: Vec<&Value> = group.iter().filter(|r| !crate::sources::osv_dir::is_local(r)).collect();
    if upstream.is_empty() { group.iter().collect() } else { upstream }
}

/// The `Component::extra` key naming what a component's OSV release tags
/// put before its version (`OTP-` for Erlang/OTP's `OTP-27.3.3`), taken off
/// the fix version an advisory reports.
pub const TAG_PREFIX: &str = "tag_prefix";

pub fn fill(cmd: &str, safe: &str) -> String {
    cmd.replace("{safe}", if safe.is_empty() { "latest" } else { safe })
}

/// The fix command and whether it may run unattended, for a version a feed
/// named: a version that isn't one plain token never reaches a command.
pub fn fix_with(c: &Component, safe: &str) -> (String, bool) {
    if safe.is_empty() || versions::is_safe_token(safe) {
        let (cmd, auto) = machine::tools::with_uninstall(c, fill(&c.fix, safe), c.auto);
        // `uv python upgrade` only when this uv can install a fixing release.
        machine::uv_pythons::adjust(c, safe, cmd, auto)
    } else {
        ("Review the advisory: the fix version it names isn't a version, so no command is offered".to_string(), false)
    }
}

/// What a scan covers and how.
#[derive(Clone, Debug, Default)]
pub struct Options {
    /// Limit the repo checks to these directories (None: every git repo under $HOME).
    pub paths: Option<Vec<PathBuf>>,
    /// Run the machine inventory, not only the repo checks.
    pub machine: bool,
    /// `scan project`: the repo checks over `paths`, and of the machine
    /// only the runtimes the project uses ([`project`]). Never with `machine`.
    pub project: bool,
    /// Skip the machine's security settings (`--no-posture`); they run
    /// with the machine inventory otherwise.
    pub no_posture: bool,
    /// Leave Downloads, Desktop and Documents out of a machine scan's
    /// document and malware passes (`--no-personal-files`): on macOS,
    /// opening them can wait on a permission prompt no one will answer.
    pub no_personal_files: bool,
    pub policy: Policy,
    /// Check dependency licenses against the allowlist (`--licenses`); off
    /// by default, it's noisy.
    pub licenses: bool,
    pub refresh: bool,
    pub offline: bool,
    /// How many CPU-bound scans (the secret scans) run at once (`--jobs`); None
    /// picks from the machine's cores.
    pub jobs: Option<usize>,
    /// Whether the scan may ask the user something (the breach consent);
    /// the question goes to [`Scan::with_ask`]'s answerer.
    pub ask: bool,
    /// Skip the malware scan (`--no-malware`).
    pub no_malware: bool,
    /// `--deep`: every file of the computer this user can read, `~` first: the
    /// malware scan with every system's rules, and the secret scan of files
    /// as well as history.
    pub deep: bool,
    /// Never look up a flagged file's hash online (`--no-online-hash`).
    pub no_online_hash: bool,
    /// The user's sources file for this run (`--sources FILE`); None reads
    /// `~/.config/wpantry/sources.toml` when it exists.
    pub sources: Option<PathBuf>,
    /// Sources files whose sources are added to the user's for this run
    /// (`--add-sources FILE`, repeatable), in order.
    pub add_sources: Vec<PathBuf>,
}

impl Options {
    /// Whether `--path` limits the scan to some folders: then it reads
    /// files only there, and of the machine only its inventory.
    pub fn scoped(&self) -> bool {
        self.paths.as_ref().is_some_and(|p| !p.is_empty())
    }

    /// Whether the scan reads Downloads, Desktop and Documents: a machine
    /// scan, not limited by `--path`, without `--no-personal-files`.
    pub fn personal_files(&self) -> bool {
        self.machine && !self.no_personal_files && !self.scoped()
    }
}

/// What a finished scan found.
#[derive(Clone, Debug, Default)]
pub struct Outcome {
    /// This scan's row in the cache's `scans` table.
    pub scan_id: i64,
    pub findings: Vec<Finding>,
    /// What was checked and how many, in the order first counted.
    pub counts: Vec<(String, i64)>,
    pub unfixed: i64,
    pub unknown_licenses: i64,
}

/// One scan.
/// The most of an error's first line a not-checked row keeps.
const MAX_ERROR: usize = 300;

pub struct Scan<'a> {
    pub opts: Options,
    pub cache: Cache,
    pub net: &'a dyn Net,
    /// Progress for a human (the report's stdout; nothing under --json).
    pub log: &'a dyn Fn(&str),
    /// One-line notes that always go to stderr.
    pub note: &'a dyn Fn(&str),
    /// What the scan is doing right now (see [`Scan::with_status`]).
    pub status: Status<'a>,
    /// Asks the user a yes/no question (see [`Scan::with_ask`]).
    pub asker: Option<crate::checks::email::Ask<'a>>,
    /// Who follows the scan's steps and findings (see [`Scan::with_watch`]).
    pub watch: &'a dyn watch::Watch,
    /// How many of `findings` the watch has been told about.
    watched: std::cell::Cell<usize>,
    pub home: PathBuf,
    pub repos: Vec<Repo>,
    pub findings: Vec<Finding>,
    pub counts: Vec<(String, i64)>,
    pub unfixed: i64,
    pub unknown_licenses: i64,
    pub kev: HashSet<String>,
    /// The KEV list's entries with their vendor and product, for naming the
    /// exploited CVEs behind an outdated finding; empty without the list.
    pub kev_entries: Vec<kev::Entry>,
    /// The files pass's findings ([`Scan::read_files`]).
    pub(crate) files: Option<files::Results>,
    /// The malware scan's rules, compiled before the files are read.
    pub(crate) malware: Option<malware::Prepared>,
    /// The secrets the history scan found, by file, rule and line: the
    /// deep scan of files doesn't report them again.
    pub(crate) history_secrets: HashSet<(PathBuf, String, usize)>,
    /// The folders this scan never opens (`--no-personal-files`), left out
    /// of every walk and lookup while the scan lives ([`crate::utils::privacy`]).
    pub(crate) left_out: Option<crate::utils::privacy::Guard>,
}

impl<'a> Scan<'a> {
    pub fn new(
        opts: Options,
        cache: Cache,
        net: &'a dyn Net,
        log: &'a dyn Fn(&str),
        note: &'a dyn Fn(&str),
    ) -> Scan<'a> {
        Scan {
            opts,
            cache,
            net,
            log,
            note,
            status: &crate::component::quiet,
            asker: None,
            watch: &watch::Quiet,
            watched: std::cell::Cell::new(0),
            home: crate::utils::files::home(),
            repos: Vec::new(),
            findings: Vec::new(),
            counts: Vec::new(),
            unfixed: 0,
            unknown_licenses: 0,
            kev: HashSet::new(),
            kev_entries: Vec::new(),
            files: None,
            malware: None,
            history_secrets: HashSet::new(),
            left_out: None,
        }
    }

    /// The sources this run uses: the bundled ones, and the user's file's
    /// tiers and sources, each of the user's asked about once
    /// ([`crate::sources::user`]). One that can't be used is unchecked; the
    /// ones used are named in the counts.
    fn use_sources(&mut self) {
        use crate::sources::{file, user};
        // A file that can't be read leaves the bundled sources in effect,
        // as one that can't be used does.
        let files = match file::read_files(self.opts.sources.as_deref(), &self.opts.add_sources) {
            Ok(f) => f,
            Err((name, why)) => {
                self.unchecked(&name, &why);
                Vec::new()
            }
        };
        if let Err(e) = file::configure_files(&files, self.opts.deep) {
            self.unchecked("your sources file", &e.to_string());
        }
        let effective = file::effective();
        let ask = if self.opts.ask { self.asker } else { None };
        for s in effective.sources.iter().filter(|s| effective.user.contains(&s.id) && file::active(&s.id)) {
            match user::consent(&self.cache, ask, s) {
                Ok(Ok(())) => {
                    if let Some(h) = s.host() {
                        crate::utils::net::allow(&h);
                    }
                    self.count(&format!("user source {}", s.id), 1);
                }
                Ok(Err(why)) => {
                    file::turn_off(&s.id);
                    self.unchecked(&format!("the source {} (your sources file)", s.id), &why);
                }
                Err(e) => {
                    file::turn_off(&s.id);
                    self.unchecked(&format!("the source {} (your sources file)", s.id), &e.to_string());
                }
            }
        }
        // The user's folders of OSV records, read when they changed; a
        // source that is off or kept for --deep keeps its records.
        let effective = file::effective();
        let declared: Vec<file::Source> =
            effective.sources.iter().filter(|s| effective.user.contains(&s.id)).cloned().collect();
        let mine: Vec<file::Source> = declared.iter().filter(|s| file::active(&s.id)).cloned().collect();
        match crate::sources::osv_dir::load(&self.cache, &mine, &declared) {
            Ok(failed) => {
                for (id, why) in failed {
                    self.unchecked(&format!("the source {id} (your sources file)"), &why);
                }
            }
            Err(e) => self.unchecked("your sources file's advisories", &e.to_string()),
        }
    }

    /// The content checks' findings (hidden text, suspect code, MPTCP,
    /// documents, malware): one files pass over every repo and, on a machine
    /// scan, the installed extensions and plugins, Downloads, Desktop and
    /// Documents, and the places malware lands, run the first time a check
    /// asks. The malware rules are compiled first, so they read the files
    /// with the rest.
    pub(crate) fn read_files(&mut self) -> &files::Results {
        if self.files.is_none() {
            if !self.opts.no_malware && self.malware.is_none() {
                self.malware = Some(malware::prepare(self));
            }
            self.status("Reading files");
            let jobs = self.file_jobs();
            let engines = files::pass::Engines {
                yara: self.malware.as_ref().map(|m| m.loaded.clone()),
                secrets: self.secret_engine(),
            };
            self.files = Some(files::pass::run_watched(&jobs, Some(&self.cache), &engines, self.watch));
        }
        self.files.as_ref().expect("the files pass just ran")
    }

    fn file_jobs(&self) -> Vec<files::Job> {
        use files::{Check, Job};
        let mut jobs = Vec::new();
        for (_, root) in &self.repos {
            if repos::is_git(root) {
                jobs.push(Job::new(Check::Hidden, root, hidden::DEPTH));
                jobs.push(Job::new(Check::Suspects(suspects::Kind::Repo), root, suspects::DEPTH));
                jobs.push(Job::new(Check::Blobs, root, 0));
            }
            jobs.push(Job::new(Check::Mptcp, root, supply_chain::mptcp::DEPTH));
            jobs.push(Job::new(Check::Documents, root, 6));
        }
        if self.opts.machine {
            for (_, dir) in supply_chain::suspect_code::installed_code() {
                jobs.push(Job::new(Check::Suspects(suspects::Kind::Installed), &dir, suspects::DEPTH));
            }
            if self.opts.personal_files() {
                for dir in machine::downloads::dirs() {
                    jobs.push(Job::new(Check::Documents, &dir, 1));
                }
            }
        }
        if !self.opts.no_malware {
            let repos: Vec<PathBuf> = self.repos.iter().map(|(_, r)| r.clone()).collect();
            jobs.extend(malware::targets::jobs(
                &self.home,
                &repos,
                self.opts.machine,
                self.opts.deep,
                self.opts.personal_files(),
                self.opts.scoped(),
            ));
        }
        let repos: Vec<PathBuf> = self.repos.iter().map(|(_, r)| r.clone()).collect();
        jobs.extend(models::jobs(&repos, self.opts.machine && !self.opts.scoped(), &self.home));
        jobs.extend(self.secret_file_jobs());
        jobs
    }

    /// `--deep`'s secret scan of files: all of the computer this user can
    /// read, `~` first; with `--path` or `--no-machine`, each folder in scope.
    pub(crate) fn secret_file_jobs(&self) -> Vec<files::Job> {
        use files::{Check, Job};
        if !self.opts.deep {
            return Vec::new();
        }
        if self.opts.machine && self.opts.personal_files() && !self.opts.scoped() {
            files::roots::deep(&self.home).into_iter().map(|r| Job::new(Check::Secrets, &r.path, r.depth)).collect()
        } else {
            self.repos.iter().map(|(_, r)| Job::new(Check::Secrets, r, files::roots::DEPTH)).collect()
        }
    }

    /// The secret scanner for files, with the user's rules: only `--deep` reads files.
    fn secret_engine(&self) -> Option<std::sync::Arc<crate::checks::secrets::files::Engine>> {
        if !self.opts.deep {
            return None;
        }
        let extra = self.opts.policy.secret_rules().ok().flatten();
        let rules = supply_chain::leaks::Rules::new(extra);
        let scanner = rules.scanner().ok()?;
        Some(std::sync::Arc::new(crate::checks::secrets::files::Engine { scanner, fingerprint: rules.fingerprint }))
    }

    /// Report each step, directory and file as the scan reaches it (the
    /// CLI's progress line). Off by default.
    pub fn with_status(mut self, status: Status<'a>) -> Scan<'a> {
        self.status = status;
        self
    }

    /// How to ask the user a yes/no question (the breach check's consent),
    /// when `opts.ask` allows asking at all.
    pub fn with_ask(mut self, ask: crate::checks::email::Ask<'a>) -> Scan<'a> {
        self.asker = Some(ask);
        self
    }

    /// Tell `watch` each step as it begins, what is being read, and each
    /// finding as its step makes it (the CLI's `scan --events`). Off by
    /// default.
    pub fn with_watch(mut self, watch: &'a dyn watch::Watch) -> Scan<'a> {
        self.watch = watch;
        self
    }

    /// Say what the scan is doing now; the findings made since the last
    /// time go to the watch.
    pub fn status(&self, what: &str) {
        self.tell_findings();
        (self.status)(what);
    }

    /// The next step begins: the findings the last one made go to the
    /// watch first. `step` is one of [`watch::steps`].
    pub fn step(&self, step: watch::Step) {
        self.tell_findings();
        self.watch.step(step.id);
    }

    /// The scan is reading this file or looking in this folder now.
    pub fn at(&self, path: &Path, what: watch::At) {
        self.watch.at(path, what);
    }

    /// The findings the watch hasn't been told about yet. Called only
    /// between checks, so a check that amends what it just added (a
    /// Gradle declaration's note) is done with it.
    fn tell_findings(&self) {
        let from = self.watched.get().min(self.findings.len());
        for f in &self.findings[from..] {
            self.watch.finding(f);
        }
        self.watched.set(self.findings.len());
    }

    // helpers ---------------------------------------------------------------

    pub fn add(&mut self, f: Finding) {
        self.findings.push(f);
    }

    /// Something that couldn't be checked: say so, rather than report it
    /// clean.
    pub fn unchecked(&mut self, what: &str, why: &str) {
        self.gap(what, why, "UNCHECKED", "");
    }

    /// [`Self::unchecked`], with the command that checks it (its `fix_cmd`).
    pub fn unchecked_until(&mut self, what: &str, why: &str, run: &str) {
        self.gap(what, why, "UNCHECKED", run);
    }

    /// A source that couldn't be reached (offline, refused, timed out).
    pub fn unreachable(&mut self, what: &str, why: &str) {
        self.gap(what, why, "UNREACHABLE", "");
    }

    /// A source's error: [`Self::unreachable`] when it couldn't be reached,
    /// else [`Self::unchecked`].
    pub fn missed(&mut self, what: &str, e: &Error) {
        // An error's text can be a whole response: its first line, cut.
        let why = e.to_string();
        let first = why.lines().next().unwrap_or("");
        let cut = first.chars().count() > MAX_ERROR;
        let why =
            if cut { format!("{}…", first.chars().take(MAX_ERROR).collect::<String>()) } else { first.to_string() };
        self.gap(what, &why, if matches!(e, Error::Offline(_)) { "UNREACHABLE" } else { "UNCHECKED" }, "");
    }

    fn gap(&mut self, what: &str, why: &str, marker: &str, run: &str) {
        if self.findings.iter().any(|f| f.kind == "unchecked" && f.component == what) {
            return;
        }
        let note = why.lines().next().filter(|l| !l.is_empty()).unwrap_or("unavailable").to_string();
        self.add(Finding {
            kind: "unchecked".into(),
            component: what.into(),
            vuln_id: marker.into(),
            status: "warn".into(),
            note,
            fix_cmd: run.into(),
            ..Default::default()
        });
    }

    /// An area the user chose to leave out of this scan (a scope flag such
    /// as `--no-personal-files`): reported `unchecked` so it is never read
    /// as clean, but marked `excluded`, so it doesn't count as a source
    /// that failed. The note says it was skipped by the user's choice.
    ///
    /// ```ignore
    /// scan.excluded("Safari settings", "--no-personal-files", "Include personal folders to check it.");
    /// ```
    pub fn excluded(&mut self, what: &str, flag: &str, how_to_include: &str) {
        if self.findings.iter().any(|f| f.kind == "unchecked" && f.component == what) {
            return;
        }
        self.add(Finding {
            kind: "unchecked".into(),
            component: what.into(),
            vuln_id: "UNCHECKED".into(),
            status: "warn".into(),
            note: format!("Skipped by your choice ({flag}). {how_to_include}"),
            excluded: true,
            ..Default::default()
        });
    }

    /// `r`'s value, or `default` with the source reported unchecked; only
    /// an internal error (the cache, the filesystem) passes through.
    pub fn guard<T>(&mut self, what: &str, r: Result<T>, default: T) -> Result<T> {
        match r {
            Ok(v) => Ok(v),
            Err(e) if e.is_source() => {
                self.missed(what, &e);
                Ok(default)
            }
            Err(e) => Err(e),
        }
    }

    pub fn count(&mut self, what: &str, n: i64) {
        if what.is_empty() || n == 0 {
            return;
        }
        match self.counts.iter_mut().find(|(k, _)| k == what) {
            Some((_, have)) => *have += n,
            None => self.counts.push((what.to_string(), n)),
        }
    }

    /// OSV answers for (ecosystem, package, version) items; any it can't
    /// answer, and anything that makes the answers incomplete (stale, or an
    /// advisory OSV named but couldn't serve), are reported unchecked.
    pub fn lookup(&mut self, items: &[Item], what: &str) -> Result<HashMap<Item, Vec<Value>>> {
        let (log, status) = (self.log, self.status);
        if !items.is_empty() {
            status(&format!("Checking {} {what}", items.len()));
        }
        let answers = osv::lookup(&self.cache, self.net, items, self.opts.refresh, self.opts.offline, log, status)?;
        let mut why = answers.gaps;
        let unreached = items.iter().any(|it| !answers.found.contains_key(it) || answers.unanswered.contains(it));
        if unreached {
            why.insert(0, "OSV unreachable and not cached".into());
        }
        if unreached {
            self.unreachable(what, &why.join("; "));
        } else if !why.is_empty() {
            self.unchecked(what, &why.join("; "));
        }
        Ok(answers.found)
    }

    // the scan --------------------------------------------------------------

    /// CISA's KEV list: the ids that mark findings, and the entries that
    /// name an outdated product's exploited CVEs. Unreachable with nothing
    /// cached, both stay empty and the list is reported unchecked.
    pub fn load_kev(&mut self) -> Result<()> {
        self.status("Fetching CISA's known-exploited list");
        let kev = kev::kev(&self.cache, self.net, self.opts.offline);
        self.kev = self.guard("CISA KEV (exploited-in-the-wild marks)", kev, HashSet::new())?;
        if !self.kev.is_empty() {
            self.kev_entries = kev::entries(&self.cache)?;
        }
        Ok(())
    }

    /// The repos in scope ([`repos::scan_scope`]), each walked without the
    /// personal folders under `--no-personal-files`.
    pub(crate) fn scope_repos(&mut self) {
        let (log, note, status) = (self.log, self.note, self.status);
        // --no-personal-files: the folders macOS guards with a prompt are
        // left out by path before anything lists them, for the whole scan
        // (the repo search, every walk, the persistence checks, PATH
        // lookups). A --path inside one of them is scanned as asked, but
        // only that path and its subtree: the folder stays left out for
        // every other pass, so a persistence or PATH entry beside the named
        // project is still not touched.
        self.left_out = None;
        if self.opts.no_personal_files {
            let mut named: Vec<PathBuf> = Vec::new();
            for p in self.opts.paths.iter().flatten() {
                let typed = self.home_path(p);
                // The search root is the canonical path (`repos::scan_scope`), so the
                // exception is too: `--path .`, a symlink, `a/../b` or another letter
                // case all name the folder the search then walks. Only the named path
                // is resolved, and the search resolves it as well.
                if let Ok(canon) = std::fs::canonicalize(&typed) {
                    named.push(canon);
                }
                named.push(typed);
            }
            // The same path in the home folder's other spelling (the
            // canonical one), as `privacy::folders` does for the folders.
            if let Ok(canon) = std::fs::canonicalize(&self.home)
                && canon != self.home
            {
                let more: Vec<PathBuf> =
                    named.iter().filter_map(|p| p.strip_prefix(&self.home).ok().map(|rest| canon.join(rest))).collect();
                named.extend(more);
            }
            let left = crate::utils::privacy::folders(&self.home, cfg!(target_os = "macos"));
            // Only a named path inside a left-out folder is an exception:
            // `--path ~` names a folder that holds them, which must not
            // let them back in.
            named.retain(|p| left.iter().any(|f| crate::utils::privacy::within(p, f)));
            if !left.is_empty() {
                note(&format!(
                    "· left out of this scan (--no-personal-files): {}; repos there are not scanned",
                    left_out_names(&self.home, &left)
                ));
                self.excluded(
                    "Repositories in personal folders",
                    "--no-personal-files",
                    "Repos under Downloads, Desktop and Documents (and on macOS the other folders it asks permission for) were not looked for. Scan without --no-personal-files, or name one with --path, to check them.",
                );
            }
            self.left_out = Some(crate::utils::privacy::leave_out(left, named));
        }
        self.repos =
            repos::scan_scope(self.opts.paths.as_deref(), &self.home, self.opts.no_personal_files, log, note, status);
        self.flag_named_roots_left_out();
        self.flag_path_folders_left_out();
        // --no-personal-files keeps Downloads, Desktop and Documents out of
        // every walk, on any scan: a repo or --path root that holds them (a
        // home that is a git checkout, `--path ~` with no repo) is walked
        // without them, so no files-pass, lockfile or malware job opens them.
        for (_, root) in &self.repos {
            let dirs = if self.opts.no_personal_files { repos::personal_under(&self.home, root) } else { Vec::new() };
            crate::utils::walk::exclude_under(root, dirs);
        }
    }

    /// A root the user named with `--path` that ended up left out is read as
    /// nothing, so say it: a not-checked finding that names it, never a clean
    /// scan of a folder nothing opened. It should not happen (the named path
    /// is let in by its canonical spelling); this is what keeps a spelling
    /// that slips through from reading as clean.
    pub(crate) fn flag_named_roots_left_out(&mut self) {
        if self.opts.paths.is_none() {
            return;
        }
        let lost: Vec<String> = self
            .repos
            .iter()
            .filter(|(_, root)| crate::utils::privacy::is_left_out(root))
            .map(|(name, _)| name.clone())
            .collect();
        for name in lost {
            self.unchecked_until(
                &format!("--path {name}"),
                "it lies in a folder this scan leaves out (--no-personal-files), so nothing in it was read",
                &format!("wpantry scan --path {name}"),
            );
        }
    }

    /// A PATH folder this scan leaves out, or that is a link into one, is not
    /// searched for programs (`utils::process`): name each as not checked, so a
    /// tool that lives there never reads as missing or clean. Only the PATH
    /// entry's own spelling is shown; nothing in the folder is opened.
    pub(crate) fn flag_path_folders_left_out(&mut self) {
        self.flag_path_folders_left_out_in(std::env::var_os("PATH").as_deref());
    }

    /// [`Self::flag_path_folders_left_out`] for the PATH value `path`.
    pub(crate) fn flag_path_folders_left_out_in(&mut self, path: Option<&std::ffi::OsStr>) {
        if !self.opts.no_personal_files || !self.opts.machine {
            return;
        }
        for dir in std::env::split_paths(path.unwrap_or_default()) {
            if !dir.as_os_str().is_empty() && crate::utils::privacy::reaches_left_out(&dir) {
                self.unchecked_until(
                    &format!("PATH folder {}", crate::utils::files::short(&dir.to_string_lossy())),
                    "it lies in, or is a link into, a folder this scan leaves out (--no-personal-files), so the programs in it were not looked for",
                    "wpantry scan",
                );
            }
        }
    }

    /// A `--path` as the repo search reads it: `~/x` under this scan's home.
    fn home_path(&self, p: &Path) -> PathBuf {
        match p.strip_prefix("~") {
            Ok(rest) => self.home.join(rest),
            Err(_) => p.to_path_buf(),
        }
    }

    pub fn run(mut self) -> Result<Outcome> {
        let started_at = crate::utils::os::now();
        crate::history::scan_started(&self.cache, &self.opts, started_at)?;
        crate::utils::walk::forget_walks();
        self.step(watch::SOURCES);
        self.use_sources();
        self.load_kev()?;
        self.status("Fetching EPSS's exploit predictions");
        let epss = crate::sources::epss::refresh(&self.cache, self.net, self.opts.offline);
        self.guard("EPSS (exploit predictions)", epss, 0)?;
        self.step(watch::REPOS);
        match self.opts.paths.as_deref() {
            Some(paths) => paths.iter().for_each(|p| self.at(p, watch::At::Dir)),
            None => self.at(&self.home, watch::At::Dir),
        }
        self.scope_repos();
        self.watch.repos(self.repos.len());
        let git = self.repos.iter().filter(|(_, r)| repos::is_git(r)).count() as i64;
        self.count("git repos", git);
        self.status("Listing the repos' files");
        let w = self.watch;
        let seen = |dir: &Path, files: usize| {
            w.at(dir, watch::At::Dir);
            w.listed(files);
        };
        crate::utils::walk::prewalk_seen(&self.repos.iter().map(|(_, r)| r.clone()).collect::<Vec<_>>(), &seen);
        let found: Vec<Component> = if self.opts.machine {
            self.step(watch::MACHINE);
            machine::run(&mut self)?
        } else if self.opts.project {
            project::run(&mut self)?
        } else {
            Vec::new()
        };
        supply_chain::run(&mut self, &found)?;
        if !self.opts.no_malware {
            self.step(watch::MALWARE);
            crate::checks::malware::run(&mut self);
        }
        if self.opts.deep {
            self.step(watch::FILE_SECRETS);
            crate::checks::secrets::files::report(&mut self);
        }
        // Before the ignore files: the watch was told every finding as it
        // was made, and the report says which stayed.
        self.step(watch::RATING);
        crate::checks::ignore::apply(&mut self);
        self.status("Rating the findings (CVSS for the CVEs without one: OSV, then CVE.org)");
        crate::checks::severity::enrich(&self.cache, self.net, self.opts.offline, &mut self.findings);
        self.status("Saving the findings");
        let totals = (self.unfixed, self.unknown_licenses);
        // One transaction for the scan's result (the findings, its row and the
        // end of its running mark), and the only long hold of the write lock.
        let scan_id = self.cache.atomically(|| {
            self.cache.replace_findings(&self.findings)?;
            let id = crate::history::record_scan_totals(
                &self.cache,
                started_at,
                &self.findings,
                &self.counts,
                totals,
                &self.opts,
            )?;
            crate::history::scan_finished(&self.cache)?;
            Ok(id)
        })?;
        self.cache.close()?;
        Ok(Outcome {
            findings: self.findings,
            counts: self.counts,
            unfixed: self.unfixed,
            unknown_licenses: self.unknown_licenses,
            scan_id,
        })
    }

    // shared by the areas ---------------------------------------------------

    /// Findings for one component from its OSV records; returns whether any
    /// failed. `groups` bundles records that are aliases of one
    /// vulnerability; otherwise each record is its own, deduplicated by CVE
    /// id. `newer` (upstream repos) maps later release tags to the
    /// advisories OSV still reports for them. A record's fix and range come
    /// from whichever of the component's OSV packages it names
    /// (`osv`, then `osv_also`).
    pub fn advisories(
        &mut self,
        c: &Component,
        recs: &[Value],
        newer: Option<&BTreeMap<String, Vec<String>>>,
        status: &str,
        groups: Option<Vec<Vec<Value>>>,
    ) -> bool {
        let (eco, pkg, qver) = c.osv.clone().unwrap_or_default();
        let mut asked = vec![(eco.clone(), pkg.clone(), qver.clone())];
        asked.extend(c.osv_also.iter().cloned());
        let order = ecosystems::order(&eco);
        let groups = groups.unwrap_or_else(|| recs.iter().map(|r| vec![r.clone()]).collect());
        let mut failing = false;
        let mut seen = HashSet::new();
        for group in groups.iter().filter(|g| !g.is_empty()) {
            // What the finding says comes from the upstream records when the
            // group holds any: a record from a folder on this machine may be
            // added to a group (its note, its link) but never decides its id,
            // severity, fix or malicious status, so it cannot lower a severity,
            // mark something fixed or hide an upstream finding.
            let decide = deciding(group);
            let main = *decide.iter().find(|r| display_id(r).starts_with("CVE-")).unwrap_or(&decide[0]);
            if !seen.insert(display_id(main)) {
                continue; // the same CVE from two databases
            }
            if let Some(bad) = decide.iter().find(|r| is_malicious(r)) {
                failing = true;
                let who = c.osv.as_ref().map(|o| o.1.as_str()).unwrap_or(&c.name);
                let summary = str_at(bad, "summary");
                self.add(Finding {
                    vuln_id: str_at(bad, "id").into(),
                    status: "fail".into(),
                    kev: true,
                    severity: "MALICIOUS".into(),
                    note: local_note(if summary.is_empty() { "known malicious package" } else { summary }, bad, group),
                    fix_cmd: REMOVE.replace("{}", who),
                    local_source: local_fields(bad).0,
                    local_link: local_fields(bad).1,
                    ..Finding::of(c)
                });
                continue;
            }
            // Only a fix newer than what's installed repairs it. Fixes that are
            // all older end an earlier interval: the installed version's own
            // (reintroduced) interval has none, so it counts as unfixed rather
            // than recommending a downgrade. Each record names its own fix, and
            // only the highest of them repairs the group: a distro's first,
            // incomplete update and its CVE record are aliases with different
            // fixes (Ubuntu's USN-8477-1 for tar, then UBUNTU-CVE-2026-5704).
            let safe = decide
                .iter()
                .filter_map(|r| {
                    let fixes: Vec<String> = asked
                        .iter()
                        .flat_map(|(e, p, v)| osv::fixed_versions(r, e, p, newer.map(|m| (v.as_str(), m))))
                        .collect();
                    versions::pick_safe_by(&qver, &fixes, |a, b| order.cmp(a, b))
                })
                .max_by(|a, b| order.cmp(a, b));
            let Some(safe) = safe else {
                self.unfixed += 1;
                // No released fix: still worth knowing when it is Critical,
                // High or exploited in the wild. A warning with the
                // mitigation, and `wpantry watch` asks again often.
                let severity = severity_of(main);
                let kev = decide.iter().any(|r| is_kev(r, &self.kev));
                if high_impact(&severity) || kev {
                    let id = display_id(main);
                    let step = mitigation(&id).unwrap_or_else(|| {
                        "No fix released for this package yet: keep checking (wpantry watch, or an hourly schedule) and reduce exposure where you can".into()
                    });
                    self.add(Finding {
                        vuln_id: id,
                        status: "warn".into(),
                        kev,
                        severity,
                        note: local_note(
                            &format!(
                                "{} (no fix released for {} yet)",
                                str_at(main, "summary"),
                                if eco.is_empty() { "it" } else { &eco }
                            ),
                            main,
                            group,
                        ),
                        fix_cmd: step,
                        local_source: local_fields(main).0,
                        local_link: local_fields(main).1,
                        ..Finding::of(c)
                    });
                }
                continue;
            };
            failing = failing || status == "fail";
            let kev = decide.iter().any(|r| is_kev(r, &self.kev));
            // The range the installed version fell in, from whichever
            // deciding record of the group names one.
            let affected_range = decide
                .iter()
                .flat_map(|r| asked.iter().map(move |(e, p, v)| (r, e, p, v)))
                .map(|(r, e, p, v)| osv::affected_range(r, e, p, v, |a, b| order.cmp(a, b)))
                .find(|s| !s.is_empty())
                .unwrap_or_default();
            // A release tag that isn't the version (`OTP-27.3.3`): the finding
            // and the version manager's command want the version.
            let safe = match c.extra.get(TAG_PREFIX) {
                Some(p) => safe.strip_prefix(p.as_str()).map(str::to_string).unwrap_or(safe),
                None => safe,
            };
            // A git tag's `v` (`v3.14.10`, python's release tags) is not part
            // of the version a person reads ("update to 3.14.10") or a
            // version manager's documentation writes. (Whether mise refuses
            // `python@v3.14.10` is not documented; the failure that was
            // reported was mise not being found: #330.) The one place that
            // wants a `v` (`go get mod@v1.2.3`) spells it itself.
            let safe = versions::bare(&safe).to_string();
            let (fix_cmd, fix_auto) = fix_with(c, &safe);
            let mut note = local_note(str_at(main, "summary"), main, group);
            if let Some(why) = machine::uv_pythons::bundled_note(c, &fix_cmd, fix_auto) {
                note = format!("{note} ({why})");
            }
            self.add(Finding {
                vuln_id: display_id(main),
                status: status.into(),
                fixed: safe.clone(),
                kev,
                severity: severity_of(main),
                note,
                fix_cmd,
                fix_auto,
                affected_range,
                local_source: local_fields(main).0,
                local_link: local_fields(main).1,
                ..Finding::of(c)
            });
        }
        failing
    }

    /// End-of-life (fails) and behind-the-latest-release (warns) findings
    /// for a component endoflife.date knows.
    pub fn eol(&mut self, c: &Component, failing: bool) -> Result<()> {
        let Some((product, cycle)) = c.eol.clone() else { return Ok(()) };
        let r = endoflife::eol(&self.cache, self.net, &product, &cycle, self.opts.offline);
        let Some(res) = self.guard(&format!("end of life for {product}"), r, None)? else { return Ok(()) };
        if let Some(ended) = &res.ended {
            let first = res.supported.first().cloned().unwrap_or_default();
            let shown: Vec<&str> = res.supported.iter().take(4).map(String::as_str).collect();
            let (fix_cmd, _) = fix_with(c, &first);
            self.add(Finding {
                vuln_id: "EOL".into(),
                status: "fail".into(),
                fix_cmd,
                note: format!("{product} {cycle} reached end of life on {ended}; supported: {}", shown.join(", ")),
                ..Finding::of(c)
            });
        } else if !res.latest.is_empty() && !failing && !versions::current(&c.name, &c.version, &res.latest) {
            let (fix_cmd, fix_auto) = fix_with(c, &res.latest);
            let mut f = Finding {
                vuln_id: "OUTDATED".into(),
                status: "warn".into(),
                fixed: versions::bare(&res.latest).to_string(),
                fix_cmd,
                fix_auto,
                note: format!("behind {}, the latest {product} {cycle} release", res.latest),
                ..Finding::of(c)
            };
            // endoflife.date doesn't say when this version was superseded,
            // only when its cycle came out.
            let gap = machine::exploited::Gap { line_released: res.released, ..Default::default() };
            machine::exploited::escalate(&mut f, c, &self.kev_entries, gap);
            self.add(f);
        }
        Ok(())
    }
}

/// Wraps an I/O error reading one input as a source failure: the input is
/// reported unchecked rather than ending the scan.
pub fn as_source(e: Error) -> Error {
    match e {
        Error::Io(io) => Error::Invalid(io.to_string()),
        e => e,
    }
}

/// The left-out folders as `~/Documents, ~/Desktop, ...`, each once (the
/// list holds the home folder's canonical spelling too).
///
/// Example: home `/h`, folders `/h/Downloads`, `/private/h/Downloads`
/// give `~/Downloads`.
fn left_out_names(home: &Path, folders: &[PathBuf]) -> String {
    let canon = std::fs::canonicalize(home).ok();
    let mut names: Vec<String> = Vec::new();
    for f in folders {
        let rel = f.strip_prefix(home).ok().or_else(|| canon.as_deref().and_then(|c| f.strip_prefix(c).ok()));
        let name = rel.map_or_else(|| f.display().to_string(), |r| format!("~/{}", r.display()));
        if !names.contains(&name) {
            names.push(name);
        }
    }
    names.join(", ")
}

#[cfg(test)]
mod tests;
