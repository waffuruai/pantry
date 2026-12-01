// SPDX-FileCopyrightText: Waffuru AI, Inc.
// SPDX-License-Identifier: MIT
//! Release feeds: the Homebrew cask catalog, Chrome's and Firefox's
//! release histories, PostgreSQL's security table and GitHub's latest
//! releases. Each is cached and refetched only when stale; one that can't be
//! reached with nothing cached is `Offline`, so the caller reports it
//! unchecked instead of clean.

use crate::db::Cache;
use crate::error::{Error, Result};
use crate::sources::fetch;
use crate::sources::file::url;
use crate::utils::dates::epoch;
use crate::utils::json::{self, str_at};
use crate::utils::net::{self, Net};
use rusqlite::params;
use serde_json::Value;

/// {app bundle name: (cask token, latest version)} from the public cask
/// catalog, refreshed weekly.
pub fn casks(
    cache: &Cache,
    net: &dyn Net,
    offline: bool,
) -> Result<std::collections::BTreeMap<String, (String, String)>> {
    if let Some(body) = fetch::file(cache, net, "homebrew-casks", "casks", offline)? {
        let data = json::parse(&body, json::MAX_DOCUMENT).unwrap_or_else(|e| {
            fetch::rejected("homebrew-casks", &e.to_string());
            Value::Null
        });
        let mut rows: Vec<(String, String, String)> = Vec::new();
        for c in data.as_array().map(Vec::as_slice).unwrap_or(&[]) {
            let version = match c.get("version") {
                Some(Value::String(v)) => v.clone(),
                Some(Value::Null) | None => String::new(),
                Some(o) => o.to_string(),
            };
            if version.is_empty() || version == "latest" {
                continue;
            }
            for art in json::arr_at(c, "artifacts") {
                for app in json::arr_at(art, "app") {
                    if let Some(a) = app.as_str().filter(|a| a.ends_with(".app"))
                        && !rows.iter().any(|(x, _, _)| x == a)
                    {
                        rows.push((
                            a.to_string(),
                            str_at(c, "token").to_string(),
                            version.split(',').next().unwrap_or("").to_string(),
                        ));
                    }
                }
            }
        }
        // A catalog with no apps in it is refused: the last good one stays.
        if rows.is_empty() {
            fetch::rejected("homebrew-casks", "no apps in the catalog");
        } else {
            cache.conn.execute("DELETE FROM casks", [])?;
            let mut stmt = cache.conn.prepare("INSERT INTO casks VALUES (?, ?, ?)")?;
            for (a, t, v) in &rows {
                stmt.execute(params![a, t, v])?;
            }
            drop(stmt);
            cache.commit()?;
        }
    }
    let mut stmt = cache.conn.prepare("SELECT app, token, version FROM casks")?;
    let out: std::collections::BTreeMap<String, (String, String)> = stmt
        .query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                (
                    r.get::<_, Option<String>>(1)?.unwrap_or_default(),
                    r.get::<_, Option<String>>(2)?.unwrap_or_default(),
                ),
            ))
        })?
        .collect::<rusqlite::Result<_>>()?;
    if out.is_empty() {
        return Err(Error::Offline("the Homebrew cask catalog is unreachable and not cached".into()));
    }
    Ok(out)
}

/// [(version, first served epoch)] for every release Chrome's stable
/// channel has served, past ones included, so that the release that first
/// superseded an install is in the list. A version served more than once
/// (a staged rollout) keeps its earliest start; 0.0 when none is dated.
///
/// Example: `{"releases": [{"version": "142.0.1", "serving": {"startTime":
/// "2026-10-02T00:00:00Z"}}, {"version": "142.0.1", "serving": {"startTime":
/// "2026-10-01T00:00:00Z", "endTime": "..."}}]}` gives
/// `[("142.0.1", <2026-10-01>)]`.
pub fn chrome(cache: &Cache, net: &dyn Net, platform: &str, offline: bool) -> Result<Vec<(String, f64)>> {
    let fetch = || -> Result<Value> {
        let data = fetch::get_json(net, "chrome-releases", &url("chrome-releases").replace("{}", platform), &[])?
            .unwrap_or(Value::Null);
        // The feed's order (newest first), each version once.
        let mut first: Vec<(String, f64)> = Vec::new();
        let mut at: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
        for r in json::arr_at(&data, "releases") {
            let (version, start) =
                (str_at(r, "version"), epoch(r.get("serving").map(|s| str_at(s, "startTime")).unwrap_or("")));
            if version.is_empty() {
                continue;
            }
            match at.get(version) {
                Some(&i) if start > 0.0 && (first[i].1 == 0.0 || start < first[i].1) => first[i].1 = start,
                Some(_) => {}
                None => {
                    at.insert(version.to_string(), first.len());
                    first.push((version.to_string(), start));
                }
            }
        }
        let rows: Vec<Value> = first.into_iter().map(|(v, t)| serde_json::json!([v, t])).collect();
        if rows.is_empty() {
            return Err(fetch::invalid("chrome-releases", "no releases"));
        }
        Ok(Value::Array(rows))
    };
    let v = fetch::memo(cache, "chrome-releases", &format!("chrome:{platform}"), fetch, "", false, offline)?;
    Ok(v.as_array()
        .map(|a| a.iter().map(|r| (r[0].as_str().unwrap_or("").to_string(), r[1].as_f64().unwrap_or(0.0))).collect())
        .unwrap_or_default())
}

/// Firefox: (latest, ESR versions, {version: release epoch}).
pub struct Firefox {
    pub latest: String,
    pub esr: Vec<String>,
    pub dates: std::collections::BTreeMap<String, f64>,
}

pub fn firefox(cache: &Cache, net: &dyn Net, offline: bool) -> Result<Firefox> {
    let fetch = || -> Result<Value> {
        let v = fetch::get_json(
            net,
            "firefox-releases",
            &format!("{}firefox_versions.json", url("firefox-releases")),
            &[],
        )?
        .unwrap_or(Value::Null);
        let mut dates = serde_json::Map::new();
        for name in ["firefox_history_major_releases.json", "firefox_history_stability_releases.json"] {
            if let Some(Value::Object(m)) =
                fetch::get_json(net, "firefox-releases", &format!("{}{name}", url("firefox-releases")), &[])?
            {
                for (ver, day) in m {
                    dates.insert(ver, serde_json::json!(epoch(day.as_str().unwrap_or(""))));
                }
            }
        }
        let esr: Vec<Value> = v
            .as_object()
            .map(|o| {
                o.iter()
                    .filter(|(k, val)| k.starts_with("FIREFOX_ESR") && val.as_str().is_some_and(|s| !s.is_empty()))
                    .map(|(_, val)| Value::String(val.as_str().unwrap_or("").replace("esr", "")))
                    .collect()
            })
            .unwrap_or_default();
        if str_at(&v, "LATEST_FIREFOX_VERSION").is_empty() {
            return Err(fetch::invalid("firefox-releases", "no latest version"));
        }
        Ok(serde_json::json!({"latest": str_at(&v, "LATEST_FIREFOX_VERSION"), "esr": esr, "dates": dates}))
    };
    let v = fetch::memo(cache, "firefox-releases", "firefox", fetch, "", false, offline)?;
    Ok(Firefox {
        latest: str_at(&v, "latest").to_string(),
        esr: json::strs_at(&v, "esr"),
        dates: v
            .get("dates")
            .and_then(Value::as_object)
            .map(|m| m.iter().map(|(k, d)| (k.clone(), d.as_f64().unwrap_or(0.0))).collect())
            .unwrap_or_default(),
    })
}

/// The version of `repo`'s latest GitHub release (its tag without a leading
/// v), refreshed daily.
pub fn github_latest(cache: &Cache, net: &dyn Net, repo: &str, offline: bool) -> Result<String> {
    github_release(cache, net, repo, offline).map(|(v, _)| v)
}

/// `repo`'s latest GitHub release: its version (as [`github_latest`]) and
/// when it was published (`published_at`, an epoch; 0.0 when GitHub gives
/// none, or the cache holds only the version from before dates were kept).
///
/// Example: `{"tag_name": "v1.11.3", "published_at": "2026-08-28T10:00:00Z"}`
/// gives `("1.11.3", <2026-08-28>)`.
pub fn github_release(cache: &Cache, net: &dyn Net, repo: &str, offline: bool) -> Result<(String, f64)> {
    let v = github_release_info(cache, net, repo, offline)?;
    Ok(github_parts(&v))
}

/// [`github_latest`] asked of GitHub now, past the day's copy, which it
/// replaces. Unlike the memo, an unreachable GitHub is an error here, never
/// the last copy: it is for a command that must not answer from an old one.
pub fn github_latest_now(cache: &Cache, net: &dyn Net, repo: &str) -> Result<String> {
    Ok(github_parts(&github_release_now(cache, net, repo)?).0)
}

/// [`github_release_info`] asked of GitHub now, as [`github_latest_now`]:
/// the answer replaces the stored copy, and an unreachable GitHub is an
/// error, never the last copy.
pub fn github_release_now(cache: &Cache, net: &dyn Net, repo: &str) -> Result<Value> {
    fetch::on("github-releases")?;
    let v = github_fetch(net, repo)?;
    cache.put_run(&github_key(repo), "", &v)?;
    cache.commit()?;
    Ok(v)
}

/// How fresh a [`github_release_info_dated`] answer is.
#[derive(Clone, Debug, PartialEq)]
pub struct Freshness {
    /// When the answer was fetched (epoch seconds); None when the cache
    /// holds no row for it (an answer that was never stored).
    pub checked_at: Option<f64>,
    /// The answer is a stored copy past the source's refresh age (or dated
    /// in the future). Only an offline answer can be: online asks GitHub
    /// now, so its answer is fresh or an error.
    pub stale: bool,
}

/// The latest release as [`github_release_info`] gives it, with when it was
/// fetched and whether it is stale.
///
/// Online it is asked of GitHub now ([`github_release_now`]): the stored
/// copy is replaced, and an unreachable GitHub is an error, never the last
/// copy. Offline it is the last copy of any age, which is stale when it is
/// outside the refresh window the memo uses.
///
/// Example: offline, a cached `"9.9.9"` stored 10 days ago gives
/// `("9.9.9", Freshness { checked_at: Some(<10 days ago>), stale: true })`.
pub fn github_release_info_dated(
    cache: &Cache,
    net: &dyn Net,
    repo: &str,
    offline: bool,
) -> Result<(Value, Freshness)> {
    let info =
        if offline { github_release_info(cache, net, repo, true)? } else { github_release_now(cache, net, repo)? };
    let checked_at = cache.run(&github_key(repo))?.filter(|(fp, _, _)| fp.is_empty()).map(|(_, at, _)| at);
    let now = crate::utils::os::now();
    let max_age = fetch::refresh_of("github-releases");
    let stale = match checked_at {
        Some(at) => !(at > now - max_age && at <= now + crate::db::CLOCK_SKEW),
        None => false,
    };
    Ok((info, Freshness { checked_at, stale }))
}

/// The latest release's tag, publication time and uploaded asset names,
/// refreshed daily. Older cache entries can hold only the tag or omit the
/// asset names.
pub fn github_release_info(cache: &Cache, net: &dyn Net, repo: &str, offline: bool) -> Result<Value> {
    fetch::memo(cache, "github-releases", &github_key(repo), || github_fetch(net, repo), "", false, offline)
}

fn github_key(repo: &str) -> String {
    format!("github-latest:{repo}")
}

fn github_fetch(net: &dyn Net, repo: &str) -> Result<Value> {
    let headers = net::github_headers();
    let h: Vec<(&str, &str)> = headers.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    let data = fetch::get_json(net, "github-releases", &url("github-releases").replace("{}", repo), &h)?
        .unwrap_or(Value::Null);
    let tag = str_at(&data, "tag_name");
    if tag.is_empty() {
        return Err(Error::Offline(format!("{repo} has no latest release")));
    }
    let v = if tag.len() > 1 && tag.starts_with('v') && tag.as_bytes()[1].is_ascii_digit() { &tag[1..] } else { tag };
    let assets: Vec<&str> = data
        .get("assets")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|asset| asset.get("name").and_then(Value::as_str))
        .collect();
    Ok(serde_json::json!({"version": v, "published": epoch(str_at(&data, "published_at")), "assets": assets}))
}

/// A cached answer as (version, published); a bare string is from before
/// dates were kept.
fn github_parts(v: &Value) -> (String, f64) {
    match v {
        Value::String(s) => (s.clone(), 0.0),
        o => (str_at(o, "version").to_string(), o.get("published").and_then(Value::as_f64).unwrap_or(0.0)),
    }
}

/// One row of PostgreSQL's security table.
#[derive(Clone, Debug, PartialEq)]
pub struct PgAdvisory {
    pub cve: String,
    pub majors: Vec<String>,
    pub fixed: Vec<String>,
    pub component: String,
    pub score: f64,
    pub vector: String,
    pub summary: String,
}

/// HTML entities as `html.unescape` reads the common ones.
pub fn unescape_html(s: &str) -> String {
    let re = crate::utils::re::Regex::new(r"&(#[0-9]+|#[xX][0-9a-fA-F]+|[a-zA-Z]+);");
    let chars: Vec<char> = s.chars().collect();
    let mut out = String::new();
    let mut last = 0;
    for m in re.find_all(s) {
        out.extend(&chars[last..m.start]);
        let e = m.get(1);
        let c = if let Some(hex) = e.strip_prefix("#x").or_else(|| e.strip_prefix("#X")) {
            u32::from_str_radix(hex, 16).ok().and_then(char::from_u32)
        } else if let Some(dec) = e.strip_prefix('#') {
            dec.parse().ok().and_then(char::from_u32)
        } else {
            match e {
                "amp" => Some('&'),
                "lt" => Some('<'),
                "gt" => Some('>'),
                "quot" => Some('"'),
                "apos" => Some('\''),
                "nbsp" => Some('\u{a0}'),
                _ => None,
            }
        };
        match c {
            Some(c) => out.push(c),
            None => out.extend(&chars[m.start..m.end]),
        }
        last = m.end;
    }
    out.extend(&chars[last..]);
    out
}

/// The rows of the table at postgresql.org/support/security/.
pub fn parse_postgres(page: &str) -> Vec<PgAdvisory> {
    use crate::utils::re::Regex;
    let (row_re, cell_re) = (Regex::with_flags("<tr>(.*?)</tr>", "s"), Regex::with_flags("<td[^>]*>(.*?)</td>", "s"));
    let (tags, spaces) = (Regex::new("<[^>]+>"), Regex::new(r"\s+"));
    let (cve, meta, more) =
        (Regex::new(r"CVE-\d{4}-\d+"), Regex::new(r"(.*?)\s+([\d.]+)\s+(AV:\S+)?"), Regex::new(r"\s*more details$"));
    let mut out = Vec::new();
    for row in row_re.find_all(page) {
        let cells: Vec<String> = cell_re
            .find_all(row.get(1))
            .iter()
            .map(|c| unescape_html(&spaces.replace_all(&tags.replace_all(c.get(1), " "), " ")).trim().to_string())
            .collect();
        if cells.len() < 5 || cve.match_start(&cells[0]).is_none() {
            continue;
        }
        let m = meta.match_start(&cells[3]);
        let split =
            |s: &str| s.split(',').map(str::trim).filter(|x| !x.is_empty()).map(str::to_string).collect::<Vec<_>>();
        out.push(PgAdvisory {
            cve: cells[0].split_whitespace().next().unwrap_or("").to_string(),
            majors: split(&cells[1]),
            fixed: split(&cells[2]),
            component: m.as_ref().map(|m| m.get(1).to_string()).unwrap_or_else(|| cells[3].clone()),
            score: m.as_ref().and_then(|m| m.get(2).parse().ok()).unwrap_or(0.0),
            vector: m.as_ref().map(|m| m.get(3).to_string()).unwrap_or_default(),
            summary: more.replace_all(&cells[4], ""),
        });
    }
    out
}

/// Whether PostgreSQL's security page was ever read here (PostgreSQL was found).
pub fn postgres_fetched(cache: &Cache) -> Result<bool> {
    Ok(cache.run("postgres")?.is_some())
}

/// The PostgreSQL project's own security table (OSV has no PostgreSQL
/// release data) for every supported major.
pub fn postgres(cache: &Cache, net: &dyn Net, offline: bool) -> Result<Vec<PgAdvisory>> {
    let fetch = || -> Result<Value> {
        let resp = fetch::request(
            net,
            "postgresql-security",
            url("postgresql-security"),
            None,
            &[("Accept", "text/html")],
            None,
        )?;
        let rows: Vec<Value> = parse_postgres(&String::from_utf8_lossy(&resp.body))
            .into_iter()
            .map(|a| serde_json::json!({"cve": a.cve, "majors": a.majors, "fixed": a.fixed, "component": a.component, "score": a.score, "vector": a.vector, "summary": a.summary}))
            .collect();
        if rows.is_empty() {
            return Err(fetch::invalid("postgresql-security", "no advisories in the page"));
        }
        Ok(Value::Array(rows))
    };
    let v = fetch::memo(cache, "postgresql-security", "postgres", fetch, "", false, offline)?;
    Ok(v.as_array()
        .map(Vec::as_slice)
        .unwrap_or(&[])
        .iter()
        .map(|a| PgAdvisory {
            cve: str_at(a, "cve").into(),
            majors: json::strs_at(a, "majors"),
            fixed: json::strs_at(a, "fixed"),
            component: str_at(a, "component").into(),
            score: a.get("score").and_then(Value::as_f64).unwrap_or(0.0),
            vector: str_at(a, "vector").into(),
            summary: str_at(a, "summary").into(),
        })
        .collect())
}

#[cfg(test)]
#[path = "releases_tests.rs"]
mod tests;
