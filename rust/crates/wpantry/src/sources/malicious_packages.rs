// SPDX-FileCopyrightText: Waffuru AI, Inc.
// SPDX-License-Identifier: MIT
//! The OpenSSF malicious-packages index: a blob-less clone of
//! github.com/ossf/malicious-packages beside the cache, kept current with
//! `git fetch`, its report paths (osv/malicious/<ecosystem>/<package>/MAL-….json)
//! read into the cache as names. Works offline once cloned. Each
//! ecosystem's directory is [`crate::checks::ecosystems::openssf`].

use crate::db::Cache;
use crate::error::{Error, Result};
use crate::sources::file::source;
use crate::sources::file::url;
use crate::utils::process::exec;
use rusqlite::params;
use std::ffi::OsStr;
use std::time::Duration;

fn git(args: &[&OsStr], timeout: u64) -> Result<String> {
    let mut argv: Vec<&OsStr> = vec![OsStr::new("git")];
    argv.extend_from_slice(args);
    let out = exec(&argv, &[("GIT_TERMINAL_PROMPT", "0")], Duration::from_secs(timeout))
        .map_err(|e| Error::Offline(e.to_string()))?;
    if out.code != Some(0) {
        return Err(Error::Offline(format!(
            "couldn't fetch {}: {}",
            url("openssf-malicious-packages"),
            out.stderr.trim()
        )));
    }
    Ok(out.stdout)
}

/// Refresh the index at most daily; the number of reports indexed. Offline
/// only when it can't be refreshed and there is no earlier index.
pub fn sync(cache: &Cache, offline: bool) -> Result<i64> {
    let have: i64 = cache.conn.query_row("SELECT COUNT(*) FROM malicious", [], |r| r.get(0))?;
    if have > 0 && (offline || cache.fresh("malicious_at", source("openssf-malicious-packages").refresh)?) {
        return Ok(have);
    }
    if offline {
        return Err(Error::Offline("the malicious-package index is offline and not cached".into()));
    }
    let clone =
        cache.file().parent().map(|p| p.join("malicious-packages")).unwrap_or_else(|| "malicious-packages".into());
    let c = clone.as_os_str();
    let fetched = if clone.join(".git").exists() {
        git(
            &[
                OsStr::new("-C"),
                c,
                "fetch".as_ref(),
                "-q".as_ref(),
                "--depth".as_ref(),
                "1".as_ref(),
                "--filter=blob:none".as_ref(),
                "origin".as_ref(),
                "HEAD".as_ref(),
            ],
            300,
        )
        .map(|_| "FETCH_HEAD")
    } else {
        git(
            &[
                "clone".as_ref(),
                "-q".as_ref(),
                "--filter=blob:none".as_ref(),
                "--no-checkout".as_ref(),
                "--depth".as_ref(),
                "1".as_ref(),
                url("openssf-malicious-packages").as_ref(),
                c,
            ],
            300,
        )
        .map(|_| "HEAD")
    };
    crate::sources::fetch::note("openssf-malicious-packages", &fetched);
    let listing = fetched.and_then(|r#ref| {
        git(
            &[
                OsStr::new("-C"),
                c,
                "ls-tree".as_ref(),
                "-r".as_ref(),
                "--name-only".as_ref(),
                r#ref.as_ref(),
                "osv/malicious".as_ref(),
            ],
            120,
        )
    });
    let listing = match listing {
        Ok(l) => l,
        Err(_) if have > 0 => return Ok(have),
        Err(e) => return Err(e),
    };
    let mut rows = Vec::new();
    for path in listing.lines() {
        let parts: Vec<&str> = path.split('/').collect();
        if parts.len() >= 5 && parts[parts.len() - 1].starts_with("MAL-") {
            let file = parts[parts.len() - 1];
            let name = parts[3..parts.len() - 1].join("/"); // npm scopes add a level: @scope/name
            rows.push((
                parts[2].to_string(),
                name.to_lowercase(),
                file.strip_suffix(".json").unwrap_or(file).to_string(),
            ));
        }
    }
    // One transaction: the old index or the new, never part of one.
    cache.atomically(|| {
        cache.conn.execute("DELETE FROM malicious", [])?;
        let mut stmt = cache.conn.prepare("INSERT INTO malicious VALUES (?, ?, ?)")?;
        for (e, n, i) in &rows {
            stmt.execute(params![e, n, i])?;
        }
        drop(stmt);
        cache.touch("malicious_at")
    })?;
    cache.commit()?;
    Ok(rows.len() as i64)
}

/// A clone of the index beside `db` whose origin is a local repository
/// holding `files` (paths under osv/malicious), so [`sync`] fetches from
/// disk; the origin's path, for adding to it.
#[cfg(test)]
pub(crate) fn seed_clone(db: &std::path::Path, files: &[&str]) -> std::path::PathBuf {
    let parent = db.parent().expect("a cache file has a directory");
    let origin = parent.join("origin");
    let sh = |dir: &std::path::Path, args: &[&str]| {
        let mut argv = vec![OsStr::new("git"), OsStr::new("-C"), dir.as_os_str()];
        argv.extend(args.iter().map(OsStr::new));
        let out = exec(&argv, &[("GIT_TERMINAL_PROMPT", "0")], Duration::from_secs(60)).expect("git runs");
        assert_eq!(out.code, Some(0), "git {args:?}: {}", out.stderr);
    };
    std::fs::create_dir_all(&origin).unwrap();
    sh(&origin, &["init", "-q"]);
    for f in files {
        let p = origin.join(f);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, "{}").unwrap();
    }
    sh(&origin, &["add", "-A"]);
    sh(&origin, &["-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false", "commit", "-qm", "index"]);
    let clone = parent.join("malicious-packages");
    std::fs::create_dir_all(&clone).unwrap();
    sh(&clone, &["init", "-q"]);
    sh(&clone, &["remote", "add", "origin", origin.to_str().unwrap()]);
    origin
}

#[cfg(test)]
#[path = "malicious_packages_tests.rs"]
mod tests;
