// SPDX-FileCopyrightText: Waffuru AI, Inc.
// SPDX-License-Identifier: MIT
//! The files pass's cache: each check's result for each file, kept while
//! the file is unchanged (its device, inode, size and modification time)
//! and the check's code is the same, so a scan reads only what changed.
//!
//! One record per root, read in one query and written back only when it
//! changed: the files by folder, each with a fingerprint of its identity
//! and each check's result under it. A repo of a hundred thousand files is
//! a few megabytes, not a row per file and check.

use super::pass::{Check, Job, Out};
use super::{Read, Stat};
use crate::checks::documents::Doc;
use crate::checks::hidden::Hidden;
use crate::checks::malware::targets::{Scanned, Scope};
use crate::checks::malware::yara::Hit;
use crate::checks::secrets::files::Secret;
use crate::checks::supply_chain::mptcp::Facts;
use crate::checks::suspects::{FileResult, Kind, Suspect};
use crate::db::{Cache, DAY};
use rusqlite::{OptionalExtension, params};
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{LazyLock, Mutex};

pub const SCHEMA: &str = "
DROP TABLE IF EXISTS file_results;
CREATE TABLE IF NOT EXISTS file_cache (root TEXT PRIMARY KEY, seen REAL, data TEXT);
";

/// How long a file's results are kept once no scan sees it.
const KEEP: f64 = 30.0 * DAY;

/// The check's name in the cache.
fn name(check: Check) -> &'static str {
    match check {
        Check::Hidden => "hidden",
        Check::Suspects(Kind::Repo) => "suspects:repo",
        Check::Suspects(Kind::Installed) => "suspects:installed",
        Check::Mptcp => "mptcp",
        Check::Documents => "documents",
        Check::Malware(Scope::Programs) => "malware:programs",
        Check::Malware(Scope::All) => "malware:all",
        Check::Malware(Scope::File) => "malware:file",
        Check::Blobs => "blobs",
        Check::Secrets => "secrets",
        Check::Models(crate::checks::models::Where::Tree) => "models:tree",
        Check::Models(crate::checks::models::Where::Hub) => "models:hub",
        Check::Models(crate::checks::models::Where::Ollama) => "models:ollama",
    }
}

/// The source a check's per-file step is built from: a change to any of
/// it changes the check's version, and with it every kept result. Suspect
/// code's comes from its rule table ([`crate::checks::suspects::RULES`]).
fn sources(check: Check) -> Vec<&'static str> {
    match check {
        Check::Hidden => vec![
            include_str!("../hidden/mod.rs"),
            include_str!("../hidden/bait.rs"),
            include_str!("../hidden/html.rs"),
            include_str!("../hidden/instructions.rs"),
            include_str!("../hidden/links.rs"),
            include_str!("../hidden/names.rs"),
            include_str!("../hidden/unicode.rs"),
            include_str!("../../../assets/defaults/bait.toml"),
        ],
        Check::Suspects(_) | Check::Blobs => crate::checks::suspects::RULES
            .iter()
            .map(|r| r.source)
            .chain([
                include_str!("../suspects/mod.rs"),
                include_str!("../suspects/blobs.rs"),
                include_str!("../suspects/scripts.rs"),
                include_str!("../../utils/addresses.rs"),
                include_str!("../../../assets/defaults/weak-passwords.toml"),
            ])
            .collect(),
        Check::Mptcp => vec![include_str!("../supply_chain/mptcp.rs")],
        Check::Documents => vec![
            include_str!("../documents/mod.rs"),
            include_str!("../documents/image.rs"),
            include_str!("../documents/ole.rs"),
            include_str!("../documents/ooxml.rs"),
            include_str!("../documents/pdf.rs"),
            include_str!("../documents/rtf.rs"),
            include_str!("../documents/svg.rs"),
            include_str!("../../utils/archive/mod.rs"),
            include_str!("../../utils/archive/zip.rs"),
            include_str!("../../utils/archive/deflate.rs"),
        ],
        Check::Secrets => vec![
            include_str!("../secrets/files.rs"),
            include_str!("../secrets/mod.rs"),
            include_str!("../secrets/decode.rs"),
            include_str!("../secrets/fragments.rs"),
            include_str!("../secrets/expr.rs"),
            include_str!("../secrets/rules.rs"),
        ],
        Check::Models(_) => vec![
            include_str!("../models/mod.rs"),
            include_str!("../models/gguf.rs"),
            include_str!("../models/template.rs"),
            include_str!("../models/sidecars.rs"),
            include_str!("../../../assets/defaults/model-templates.toml"),
            include_str!("../hidden/mod.rs"),
            include_str!("../hidden/unicode.rs"),
        ],
        Check::Malware(_) => vec![
            include_str!("../malware/targets.rs"),
            include_str!("../malware/yara.rs"),
            include_str!("../malware/observe.rs"),
            include_str!("../../sources/indicator_store.rs"),
        ],
    }
}

/// What the rules a check runs give its kept results: the malware rules'
/// hash, and the secret rules' fingerprint.
#[derive(Clone, Debug, Default)]
pub struct Salts {
    pub malware: String,
    pub secrets: String,
}

impl Salts {
    /// The salt of `check`'s version.
    pub fn of(&self, check: Check) -> &str {
        match check {
            Check::Malware(_) => &self.malware,
            Check::Secrets => &self.secrets,
            _ => "",
        }
    }
}

/// The check's version: wpantry's, a hash of its source and the pass's,
/// and `salt` (the rules it runs: the malware scan's, or the secret scan's).
pub fn version(check: Check, salt: &str) -> String {
    let base = base_version(check);
    if matches!(check, Check::Malware(_) | Check::Secrets) { format!("{base}:{salt}") } else { base }
}

fn base_version(check: Check) -> String {
    static VERSIONS: LazyLock<Mutex<std::collections::HashMap<&'static str, String>>> = LazyLock::new(Default::default);
    VERSIONS
        .lock()
        .expect("lock")
        .entry(name(check))
        .or_insert_with(|| {
            let mut h = crate::utils::sha256::Sha256::new();
            h.update(crate::VERSION.as_bytes());
            for s in sources(check)
                .iter()
                .chain([include_str!("pass.rs"), include_str!("view.rs"), include_str!("mod.rs")].iter())
            {
                h.update(s.as_bytes());
            }
            h.hex()
        })
        .clone()
}

/// A file's identity as the cache keeps it: a hash of its device, inode,
/// size and modification time.
fn fingerprint(stat: &Stat) -> u64 {
    let (dev, ino, size, mtime) = stat.id;
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in [dev.to_le_bytes(), ino.to_le_bytes(), size.to_le_bytes(), mtime.to_bits().to_le_bytes()].concat() {
        h = (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3);
    }
    h
}

/// One file's results, all under one fingerprint: `(check, role, JSON)`.
#[derive(Clone, Debug, Default, PartialEq)]
struct Entry {
    print: u64,
    results: Vec<(String, u8, String)>,
}

/// One root's record: each check's version, and each file (by folder,
/// then name, relative to the root) with its results.
#[derive(Clone, Debug, Default, PartialEq)]
struct Record {
    versions: BTreeMap<String, String>,
    files: BTreeMap<String, BTreeMap<String, Entry>>,
}

const MAGIC: &str = "wpantry-files 1";

impl Record {
    fn text(&self) -> String {
        let mut out = String::from(MAGIC);
        out.push('\n');
        for (check, v) in &self.versions {
            out.push_str(&format!("c\t{check}\t{v}\n"));
        }
        for (dir, files) in &self.files {
            out.push_str(&format!("d\t{}\n", json!(dir)));
            for (name, e) in files {
                out.push_str(&format!("{}\t{:016x}", json!(name), e.print));
                for (check, role, result) in &e.results {
                    out.push_str(&format!("\t{check}/{role}={result}"));
                }
                out.push('\n');
            }
        }
        out
    }

    /// A record read back; an unreadable one is empty.
    fn parse(text: &str) -> Record {
        let mut lines = text.lines();
        let mut r = Record::default();
        if lines.next() != Some(MAGIC) {
            return r;
        }
        let mut dir = String::new();
        for line in lines {
            let mut parts = line.split('\t');
            let first = parts.next().unwrap_or("");
            match first {
                "c" => {
                    if let (Some(check), Some(v)) = (parts.next(), parts.next()) {
                        r.versions.insert(check.into(), v.into());
                    }
                }
                "d" => dir = parts.next().and_then(|d| serde_json::from_str(d).ok()).unwrap_or_default(),
                name => {
                    let Some(name) = serde_json::from_str::<String>(name).ok() else { return Record::default() };
                    let Some(print) = parts.next().and_then(|p| u64::from_str_radix(p, 16).ok()) else {
                        return Record::default();
                    };
                    let results = parts
                        .filter_map(|p| {
                            let (key, result) = p.split_once('=')?;
                            let (check, role) = key.split_once('/')?;
                            Some((check.to_string(), role.parse().ok()?, result.to_string()))
                        })
                        .collect();
                    r.files.entry(dir.clone()).or_default().insert(name, Entry { print, results });
                }
            }
        }
        r
    }
}

/// Where a file sits in its root's record: (folder, name).
fn place(root: &Path, path: &Path) -> (String, String) {
    let rel = path.strip_prefix(root).unwrap_or(path);
    let dir = rel.parent().map(|d| d.to_string_lossy().into_owned()).unwrap_or_default();
    let name = rel.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    (dir, name)
}

/// The records of the roots a pass reads, and what it found this time.
pub(super) struct Store {
    /// The rules' hashes, part of the malware and secret scans' versions.
    salts: Salts,
    old: HashMap<PathBuf, (String, Record)>,
    new: HashMap<PathBuf, Record>,
    /// The checks each root ran this time.
    ran: HashMap<PathBuf, HashSet<String>>,
    /// The roots whose record holds just what this time found.
    unchanged: HashSet<PathBuf>,
}

impl Store {
    /// The records of `jobs`' roots.
    pub fn load(cache: &Cache, jobs: &[Job], salts: &Salts) -> Store {
        let mut old = HashMap::new();
        let mut ran: HashMap<PathBuf, HashSet<String>> = HashMap::new();
        for job in jobs {
            ran.entry(job.root.clone()).or_default().insert(name(job.check).into());
            if old.contains_key(&job.root) {
                continue;
            }
            let text: Option<String> = cache
                .conn
                .query_row("SELECT data FROM file_cache WHERE root=?", params![job.root.to_string_lossy()], |r| {
                    r.get(0)
                })
                .optional()
                .ok()
                .flatten();
            let text = text.unwrap_or_default();
            let record = Record::parse(&text);
            old.insert(job.root.clone(), (text, record));
        }
        Store { salts: salts.clone(), old, new: HashMap::new(), ran, unchanged: HashSet::new() }
    }

    /// How many results `root`'s record holds for the checks it ran this
    /// time.
    pub fn old_count(&self, root: &Path) -> usize {
        let (Some((_, record)), Some(ran)) = (self.old.get(root), self.ran.get(root)) else { return 0 };
        record
            .files
            .values()
            .flat_map(|f| f.values())
            .flat_map(|e| &e.results)
            .filter(|(c, _, _)| ran.contains(c))
            .count()
    }

    /// `root`'s record holds just what this time found: keep it.
    pub fn unchanged(&mut self, root: &Path) {
        self.unchanged.insert(root.to_path_buf());
    }

    /// `read`'s cached result in `job`, while the file and the check are
    /// unchanged.
    pub fn get(&self, job: &Job, read: &Read, stat: &Stat) -> Option<Out> {
        let (_, record) = self.old.get(&job.root)?;
        let check = name(job.check);
        if record.versions.get(check)? != &version(job.check, self.salts.of(job.check)) {
            return None;
        }
        let (dir, file) = place(&job.root, &read.path);
        let entry = record.files.get(&dir)?.get(&file)?;
        if entry.print != fingerprint(stat) {
            return None;
        }
        let (_, _, result) = entry.results.iter().find(|(c, r, _)| c == check && *r == read.role)?;
        // Most files' results: nothing found, read without a JSON parser.
        match (job.check, result.as_str()) {
            (Check::Malware(_), "false" | "true") => {
                return Some(Out::Malware(Scanned { target: result == "true", hits: Vec::new(), seen: None }));
            }
            (Check::Hidden, "[]") => return Some(Out::Hidden(Vec::new())),
            (Check::Documents, "[]") => return Some(Out::Documents(Vec::new())),
            (Check::Mptcp, "null") => return Some(Out::Mptcp(None)),
            (Check::Blobs, "null") => return Some(Out::Blob(None)),
            (Check::Secrets, "[]") => return Some(Out::Secrets(Vec::new())),
            (Check::Models(_), "null") => return Some(Out::Models(None)),
            _ => {}
        }
        from_json(job.check, &serde_json::from_str(result).ok()?, &read.path)
    }

    /// Keep `out` as `read`'s result in `job` this time.
    pub fn put(&mut self, job: &Job, read: &Read, stat: &Stat, out: &Out) {
        let check = name(job.check);
        let record = self.new.entry(job.root.clone()).or_default();
        record.versions.insert(check.into(), version(job.check, self.salts.of(job.check)));
        let (dir, file) = place(&job.root, &read.path);
        let entry = record.files.entry(dir).or_default().entry(file).or_default();
        let print = fingerprint(stat);
        if entry.print != print {
            *entry = Entry { print, results: Vec::new() };
        }
        entry.results.push((check.into(), read.role, to_json(out).to_string()));
    }

    /// Write back each root's record that changed: this time's results,
    /// and the results of checks that didn't run this time for files that
    /// haven't changed. Every root read is marked seen; a root no scan has
    /// seen for [`KEEP`] is dropped.
    pub fn save(mut self, cache: &Cache, started: f64) {
        for (root, (text, old)) in self.old {
            if self.unchanged.contains(&root) && !self.new.contains_key(&root) {
                let _ = cache
                    .conn
                    .execute("UPDATE file_cache SET seen=? WHERE root=?", params![started, root.to_string_lossy()]);
                continue;
            }
            let mut record = self.new.remove(&root).unwrap_or_default();
            let ran = self.ran.get(&root).cloned().unwrap_or_default();
            for (check, v) in &old.versions {
                if !ran.contains(check) {
                    record.versions.entry(check.clone()).or_insert_with(|| v.clone());
                }
            }
            for (dir, files) in &old.files {
                for (name, e) in files {
                    let kept: Vec<_> = e.results.iter().filter(|(c, _, _)| !ran.contains(c)).cloned().collect();
                    if kept.is_empty() {
                        continue;
                    }
                    let entry = record
                        .files
                        .entry(dir.clone())
                        .or_default()
                        .entry(name.clone())
                        .or_insert_with(|| Entry { print: e.print, results: Vec::new() });
                    if entry.print == e.print {
                        entry.results.extend(kept);
                    }
                }
            }
            let new = record.text();
            let _ = if new != text {
                cache.conn.execute(
                    "INSERT OR REPLACE INTO file_cache VALUES (?, ?, ?)",
                    params![root.to_string_lossy(), started, new],
                )
            } else {
                cache
                    .conn
                    .execute("UPDATE file_cache SET seen=? WHERE root=?", params![started, root.to_string_lossy()])
            };
        }
        let _ = cache.conn.execute("DELETE FROM file_cache WHERE seen < ?", params![started - KEEP]);
        let _ = cache.commit();
    }
}

/// A `&'static str` for an id read back from the cache: each distinct
/// one is allocated once.
fn intern(s: &str) -> &'static str {
    static SEEN: LazyLock<Mutex<HashSet<&'static str>>> = LazyLock::new(Default::default);
    let mut seen = SEEN.lock().expect("lock");
    if let Some(&s) = seen.get(s) {
        return s;
    }
    let s: &'static str = Box::leak(s.to_owned().into_boxed_str());
    seen.insert(s);
    s
}

fn str_of(v: &Value, k: &str) -> String {
    v.get(k).and_then(Value::as_str).unwrap_or_default().to_string()
}

fn hidden_json(h: &Hidden) -> Value {
    json!({"file": h.file, "id": h.id, "note": h.note, "line": h.line, "hard": h.hard})
}

fn hidden_of(v: &Value) -> Hidden {
    Hidden {
        file: str_of(v, "file"),
        id: intern(&str_of(v, "id")),
        note: str_of(v, "note"),
        line: v.get("line").and_then(Value::as_u64).unwrap_or(0) as usize,
        hard: v.get("hard").and_then(Value::as_bool).unwrap_or(false),
    }
}

fn suspect_json(s: &Suspect) -> Value {
    json!({"file": s.file, "id": s.id, "line": s.line, "note": s.note, "hard": s.hard})
}

fn suspect_of(v: &Value) -> Suspect {
    Suspect {
        file: str_of(v, "file"),
        id: intern(&str_of(v, "id")),
        line: v.get("line").and_then(Value::as_u64).unwrap_or(0) as usize,
        note: str_of(v, "note"),
        hard: v.get("hard").and_then(Value::as_bool).unwrap_or(false),
    }
}

fn suspects_of(v: Option<&Value>) -> Vec<Suspect> {
    v.and_then(Value::as_array).map(|a| a.iter().map(suspect_of).collect()).unwrap_or_default()
}

fn doc_json(d: &Doc) -> Value {
    json!({"file": d.file, "id": d.id, "note": d.note, "hard": d.hard})
}

fn doc_of(v: &Value) -> Doc {
    Doc {
        file: str_of(v, "file"),
        id: intern(&str_of(v, "id")),
        note: str_of(v, "note"),
        hard: v.get("hard").and_then(Value::as_bool).unwrap_or(false),
    }
}

/// A needle and its line (`["net.Listen(", 12]`).
fn found_json(f: &Option<(&'static str, usize)>) -> Value {
    f.map_or(Value::Null, |(n, l)| json!([n, l]))
}

fn found_of(v: Option<&Value>) -> Option<(&'static str, usize)> {
    let a = v?.as_array()?;
    Some((intern(a.first()?.as_str()?), a.get(1)?.as_u64()? as usize))
}

fn to_json(out: &Out) -> Value {
    match out {
        Out::Hidden(v) => Value::Array(v.iter().map(hidden_json).collect()),
        Out::Suspects(f) => json!({
            "found": f.found.iter().map(suspect_json).collect::<Vec<_>>(),
            "wallet": f.wallet,
            "scripts": f.scripts.as_ref().map(|(a, b)| json!([
                a.iter().map(suspect_json).collect::<Vec<_>>(),
                b.iter().map(suspect_json).collect::<Vec<_>>()
            ])),
            "not_binary": f.not_binary,
        }),
        Out::Mptcp(None) => Value::Null,
        Out::Mptcp(Some(f)) => json!({
            "opts_out": f.opts_out,
            "go": f.go.as_ref().map(|(a, b, l)| json!([a, b, l])),
            "opt_in": found_json(&f.opt_in),
            "listen": found_json(&f.listen),
        }),
        Out::Documents(v) => Value::Array(v.iter().map(doc_json).collect()),
        Out::Models(r) => crate::checks::models::to_json(r),
        Out::Secrets(v) => {
            Value::Array(v.iter().map(|s| json!([s.rule, s.description, s.line, s.confidence, s.decoded])).collect())
        }
        // Nearly every file: the bare `target`, nothing found.
        Out::Blob(why) => json!(why),
        Out::Malware(s) if s.hits.is_empty() && s.seen.is_none() => Value::Bool(s.target),
        Out::Malware(s) => json!({
            "target": s.target,
            "hits": s.hits.iter().map(|h| json!([h.namespace, h.rule, h.category, h.description, h.sha256])).collect::<Vec<_>>(),
            "seen": s.seen.as_ref().map(|w| json!([
                w.sha256,
                w.md5,
                w.sha1,
                w.keys.iter().map(|k| format!("{k:016x}")).collect::<String>(),
            ])),
        }),
    }
}

/// What a file holds for the indicators, as [`to_json`] keeps it:
/// `[sha256, md5, sha1, keys]`, the keys as 16 hex digits each.
fn seen_of(v: Option<&Value>) -> Option<crate::checks::malware::observe::Seen> {
    let a = v?.as_array()?;
    let s = |i: usize| a.get(i).and_then(Value::as_str).map(str::to_string);
    let hex = s(3)?;
    let keys = hex
        .as_bytes()
        .chunks(16)
        .map(|c| std::str::from_utf8(c).ok().and_then(|c| u64::from_str_radix(c, 16).ok()))
        .collect::<Option<Vec<u64>>>()?;
    Some(crate::checks::malware::observe::Seen { sha256: s(0)?, md5: s(1)?, sha1: s(2)?, keys })
}

fn from_json(check: Check, v: &Value, path: &std::path::Path) -> Option<Out> {
    Some(match check {
        Check::Hidden => Out::Hidden(v.as_array()?.iter().map(hidden_of).collect()),
        Check::Suspects(_) => Out::Suspects(FileResult {
            found: suspects_of(v.get("found")),
            wallet: v.get("wallet")?.as_bool()?,
            scripts: v
                .get("scripts")
                .and_then(Value::as_array)
                .map(|a| (suspects_of(a.first()), suspects_of(a.get(1)))),
            not_binary: v.get("not_binary").and_then(Value::as_str).map(str::to_string),
        }),
        Check::Mptcp if v.is_null() => Out::Mptcp(None),
        Check::Mptcp => Out::Mptcp(Some(Facts {
            opts_out: v.get("opts_out")?.as_bool()?,
            go: v
                .get("go")
                .and_then(Value::as_array)
                .and_then(|a| Some((a.first()?.as_u64()?, a.get(1)?.as_u64()?, a.get(2)?.as_str()?.to_string()))),
            opt_in: found_of(v.get("opt_in")),
            listen: found_of(v.get("listen")),
        })),
        Check::Documents => Out::Documents(v.as_array()?.iter().map(doc_of).collect()),
        Check::Blobs => Out::Blob(v.as_str().map(str::to_string)),
        Check::Models(_) => Out::Models(crate::checks::models::from_json(v)?),
        Check::Secrets => Out::Secrets(
            v.as_array()?
                .iter()
                .map(|s| {
                    Some(Secret {
                        rule: s.get(0)?.as_str()?.into(),
                        description: s.get(1)?.as_str()?.into(),
                        line: s.get(2)?.as_u64()? as usize,
                        confidence: s.get(3)?.as_str()?.into(),
                        decoded: s.get(4).and_then(Value::as_str).map(String::from),
                    })
                })
                .collect::<Option<_>>()?,
        ),
        Check::Malware(_) if v.is_boolean() => {
            Out::Malware(Scanned { target: v.as_bool()?, hits: Vec::new(), seen: None })
        }
        Check::Malware(_) => Out::Malware(Scanned {
            seen: seen_of(v.get("seen")),
            target: v.get("target")?.as_bool()?,
            hits: v
                .get("hits")?
                .as_array()?
                .iter()
                .map(|h| {
                    let s = |i: usize| h.get(i).and_then(Value::as_str).unwrap_or_default().to_string();
                    Hit {
                        path: path.to_path_buf(),
                        namespace: s(0),
                        rule: s(1),
                        category: s(2),
                        description: s(3),
                        sha256: s(4),
                    }
                })
                .collect(),
        }),
    })
}

/// How many files `root`'s record holds a result of `check` for (for tests).
#[cfg(test)]
pub(super) fn rows(cache: &Cache, check: Check, root: &Path) -> usize {
    let text: String = cache
        .conn
        .query_row("SELECT data FROM file_cache WHERE root=?", params![root.to_string_lossy()], |r| r.get(0))
        .unwrap_or_default();
    Record::parse(&text)
        .files
        .values()
        .flat_map(|f| f.values())
        .filter(|e| e.results.iter().any(|(c, _, _)| c == name(check)))
        .count()
}

#[cfg(test)]
#[path = "cache_tests.rs"]
mod tests;
