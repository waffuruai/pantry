// SPDX-FileCopyrightText: Waffuru AI, Inc.
// SPDX-License-Identifier: MIT
use super::*;
use crate::utils::net::Fake;
use serde_json::json;

fn scan<'a>(net: &'a Fake, dir: &crate::utils::temp::TempDir) -> Scan<'a> {
    let cache = Cache::open(Some(&dir.path().join("w.db"))).unwrap();
    Scan::new(Options::default(), cache, net, &|_| {}, &|_| {})
}

/// A fix version from a feed that isn't one version token never becomes
/// part of a command, let alone an unattended one.
#[test]
fn a_hostile_fix_version_never_reaches_a_command() {
    let mut c = Component::new("package", "npm:lodash", "4.17.20", "/usr/local/bin/npm");
    c.fix = "/usr/local/bin/npm install -g lodash@{safe}".into();
    c.auto = true;
    assert_eq!(fix_with(&c, "4.17.21"), ("/usr/local/bin/npm install -g lodash@4.17.21".to_string(), true));
    for bad in ["4.17.21 evil-pkg", "--registry=https://evil", "1' evil '", "4.17.21\nrm -rf /"] {
        let (cmd, auto) = fix_with(&c, bad);
        assert!(!auto, "{bad:?}");
        assert!(!cmd.contains("npm install"), "{cmd}");
    }
    let net = Fake::offline();
    let dir = crate::utils::temp::TempDir::new("check").unwrap();
    let mut s = scan(&net, &dir);
    c.osv = Some(("npm".into(), "lodash".into(), "4.17.20".into()));
    let rec = json!({"id": "GHSA-h", "affected": [{"package": {"ecosystem": "npm", "name": "lodash"},
        "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "4.17.21 evil-pkg"}]}]}]});
    s.advisories(&c, &[rec], None, "fail", None);
    assert_eq!(s.findings.len(), 1);
    assert!(!s.findings[0].fix_auto);
    assert!(!s.findings[0].fix_cmd.contains("evil-pkg"), "{}", s.findings[0].fix_cmd);
}

#[test]
fn malicious_needs_no_fix_to_fail() {
    assert!(is_malicious(&json!({"id": "MAL-2026-1"})));
    assert!(is_malicious(&json!({"id": "GHSA-x", "aliases": ["MAL-2026-2"]})));
    assert!(!is_malicious(&json!({"id": "GHSA-x", "aliases": ["CVE-2026-1"]})));
}

#[test]
fn advisories_pick_the_closest_fix_and_dedupe_cves() {
    let net = Fake::offline();
    let dir = crate::utils::temp::TempDir::new("check").unwrap();
    let mut s = scan(&net, &dir);
    s.kev.insert("CVE-2026-9".into());
    let mut c = Component::new("project", "rustls", "0.23.10", "/w/Cargo.lock");
    c.osv = Some(("crates.io".into(), "rustls".into(), "0.23.10".into()));
    c.fix = "cargo update -p rustls --precise {safe}".into();
    let fixed = |f: &str| json!([{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": f}]}]);
    let recs = vec![
        json!({"id": "GHSA-1", "aliases": ["CVE-2026-9"], "summary": "bad", "database_specific": {"severity": "HIGH"},
               "affected": [{"package": {"ecosystem": "crates.io", "name": "rustls"}, "ranges": fixed("0.23.18")}]}),
        json!({"id": "RUSTSEC-1", "aliases": ["CVE-2026-9"],
               "affected": [{"package": {"ecosystem": "crates.io", "name": "rustls"}, "ranges": fixed("0.23.18")}]}),
        json!({"id": "GHSA-2", "affected": [{"package": {"ecosystem": "crates.io", "name": "rustls"}, "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}]}]}]}),
        json!({"id": "MAL-1", "summary": "", "affected": []}),
    ];
    assert!(s.advisories(&c, &recs, None, "fail", Some(osv::group_by_alias(&recs))));
    assert_eq!(s.unfixed, 1);
    assert_eq!(s.findings.len(), 2);
    let f = &s.findings[0];
    assert_eq!(
        (f.vuln_id.as_str(), f.fixed.as_str(), f.kev, f.severity.as_str()),
        ("CVE-2026-9", "0.23.18", true, "HIGH")
    );
    assert_eq!(f.fix_cmd, "cargo update -p rustls --precise 0.23.18");
    assert_eq!(f.affected_range, "<0.23.18", "introduced 0 reads as an open lower bound");
    assert_eq!((f.dep_scope.as_str(), f.dep_direct), ("", None), "a component says nothing about scope");
    let m = &s.findings[1];
    assert_eq!(
        (m.vuln_id.as_str(), m.severity.as_str(), m.note.as_str()),
        ("MAL-1", "MALICIOUS", "known malicious package")
    );
    assert_eq!(m.fix_cmd, "Remove rustls now, then rotate any credentials this machine holds");
}

/// Ubuntu's first tar update for CVE-2026-5704 (USN-8477-1, 0ubuntu0.1)
/// was incomplete; the CVE's own record, an alias, is fixed in 0ubuntu0.4.
/// The group's fix is the one that repairs both records.
#[test]
fn a_group_is_fixed_by_the_version_that_fixes_every_record() {
    let net = Fake::offline();
    let dir = crate::utils::temp::TempDir::new("check").unwrap();
    let mut s = scan(&net, &dir);
    let (eco, installed) = ("Ubuntu:24.04:LTS", "1.35+dfsg-3build1");
    let mut c = Component::new("os", "tar", installed, "/var/lib/dpkg/status");
    c.osv = Some((eco.into(), "tar".into(), installed.into()));
    let rec = |id: &str, upstream: &str, fixed: &str| {
        json!({"id": id, "upstream": [upstream], "affected": [{"package": {"ecosystem": eco, "name": "tar"},
            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": fixed}]}]}]})
    };
    let recs = vec![
        rec("USN-8477-1", "UBUNTU-CVE-2026-5704", "1.35+dfsg-3ubuntu0.1"),
        rec("UBUNTU-CVE-2026-5704", "CVE-2026-5704", "1.35+dfsg-3ubuntu0.4"),
    ];
    let groups = osv::group_by_alias(&recs);
    assert_eq!(groups.len(), 1);
    assert!(s.advisories(&c, &[], None, "fail", Some(groups)));
    assert_eq!(s.findings.len(), 1);
    assert_eq!(s.findings[0].fixed, "1.35+dfsg-3ubuntu0.4");
}

/// Installed 2.0.0, where an advisory was fixed in 1.5.0 and came back
/// in 2.0.0 with no fix yet: no downgrade is offered as the repair.
#[test]
fn a_reintroduced_interval_with_no_fix_is_unfixed() {
    let net = Fake::offline();
    let dir = crate::utils::temp::TempDir::new("check").unwrap();
    let mut s = scan(&net, &dir);
    let mut c = Component::new("project", "x", "2.0.0", "/w/Cargo.lock");
    c.osv = Some(("crates.io".into(), "x".into(), "2.0.0".into()));
    let rec = json!({"id": "GHSA-3", "affected": [{"package": {"ecosystem": "crates.io", "name": "x"},
        "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.5.0"}, {"introduced": "2.0.0"}]}]}]});
    assert!(!s.advisories(&c, &[rec], None, "fail", None));
    assert!(s.findings.is_empty(), "{:?}", s.findings);
    assert_eq!(s.unfixed, 1);
}

/// A Critical advisory with no fix anywhere still appears, as a warning
/// with the mitigation as its step; a Moderate one only counts.
#[test]
fn unfixed_high_impact_advisories_warn_with_a_mitigation() {
    let net = Fake::offline();
    let dir = crate::utils::temp::TempDir::new("check").unwrap();
    let mut s = scan(&net, &dir);
    let mut c = Component::new("os", "linux-image", "6.8.0-45.45", "/var/lib/dpkg/status");
    c.osv = Some(("Ubuntu:24.04:LTS".into(), "linux-image".into(), "6.8.0-45.45".into()));
    let open = json!([{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}]);
    let recs = vec![
        json!({"id": "UBUNTU-CVE-2026-98432", "aliases": ["CVE-2026-98432"], "summary": "TCP use-after-free",
               "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
               "affected": [{"package": {"ecosystem": "Ubuntu:24.04:LTS", "name": "linux-image"}, "ranges": open}]}),
        json!({"id": "UBUNTU-CVE-2026-1", "aliases": ["CVE-2026-1"], "summary": "minor",
               "database_specific": {"severity": "MODERATE"},
               "affected": [{"package": {"ecosystem": "Ubuntu:24.04:LTS", "name": "linux-image"}, "ranges": open}]}),
    ];
    assert!(!s.advisories(&c, &recs, None, "fail", Some(osv::group_by_alias(&recs))), "a warning doesn't fail");
    assert_eq!(s.unfixed, 2);
    assert_eq!(s.findings.len(), 1);
    let f = &s.findings[0];
    assert_eq!(
        (f.vuln_id.as_str(), f.status.as_str(), f.fixed.as_str(), f.severity.as_str()),
        ("CVE-2026-98432", "warn", "", "CRITICAL")
    );
    assert!(f.note.contains("no fix released"), "{}", f.note);
    assert!(f.fix_cmd.contains("hdrlength"), "{}", f.fix_cmd);
    assert!(!f.fix_auto);
}

#[test]
fn mitigations_are_looked_up_by_id() {
    assert!(mitigation("CVE-2026-98432").unwrap().contains("mptcp"));
    assert!(mitigation("cve-2026-98432").is_some());
    assert_eq!(mitigation("CVE-2000-1"), None);
    assert_eq!(mitigation_in("# c\n[mitigations]\n\"X-1\" = \"do this\"\n", "x-1").as_deref(), Some("do this"));
}

#[test]
fn unchecked_is_reported_once() {
    let net = Fake::offline();
    let dir = crate::utils::temp::TempDir::new("check").unwrap();
    let mut s = scan(&net, &dir);
    let r: Result<i32> = Err(Error::Offline("a: down\nmore".into()));
    assert_eq!(s.guard("feed", r, 7).unwrap(), 7);
    s.unchecked("feed", "again");
    assert_eq!(s.findings.len(), 1);
    assert_eq!((s.findings[0].note.as_str(), s.findings[0].status.as_str()), ("a: down", "warn"));
    let internal: Result<i32> = Err(Error::Io(std::io::Error::other("disk")));
    assert!(s.guard("x", internal, 0).is_err(), "internal errors pass through");
    assert_eq!(s.findings[0].vuln_id, "UNREACHABLE", "an offline source is marked unreachable");
    let bad: Result<i32> = Err(Error::Invalid("nonsense".into()));
    s.guard("other", bad, 0).unwrap();
    assert_eq!(s.findings[1].vuln_id, "UNCHECKED", "one that answered nonsense was reached");
}

#[test]
fn listed_files_and_bundled_defaults() {
    assert!(listed(None, crate::defaults::INSTALL_SCRIPTS, "allow").iter().any(|l| l.starts_with("esbuild@")));
    assert!(listed(Some(Path::new("/nonexistent")), "x", "allow").is_empty());
    let d = crate::utils::temp::TempDir::new("policy").unwrap();
    let (toml, old) = (d.path().join("p.toml"), d.path().join("p.txt"));
    std::fs::write(&toml, "# mine\nallow = [\"MIT\"]\n").unwrap();
    std::fs::write(&old, "MIT\nApache-2.0\n").unwrap();
    assert_eq!(listed(Some(&toml), "", "allow"), ["MIT"]);
    assert_eq!(policy_error(&toml), None);
    assert!(policy_error(&old).unwrap().contains("not a TOML policy file"), "a list from before TOML is refused");
}

#[test]
fn excluding_personal_files_keeps_their_folders_out_of_the_file_pass() {
    let home = crate::utils::files::test_home();
    let dl = crate::utils::files::home().join("Downloads");
    std::fs::create_dir_all(&dl).unwrap();
    let net = Fake::offline();
    let dir = crate::utils::temp::TempDir::new("check").unwrap();
    let mut s = scan(&net, &dir);
    s.opts.machine = true;
    s.opts.no_malware = true;
    let reads_downloads = |s: &Scan| s.file_jobs().iter().any(|j| j.root.starts_with(&dl));
    assert!(reads_downloads(&s));
    s.opts.no_personal_files = true;
    assert!(!reads_downloads(&s));
    // The malware scan's landing places leave the personal folders out too.
    s.opts.no_malware = false;
    assert!(!reads_downloads(&s));
    s.opts.no_personal_files = false;
    assert!(reads_downloads(&s));
    drop(home);
}

/// Oracle: `scan --no-machine --no-personal-files` keeps
/// Downloads, Desktop and Documents out of every walk: no repo under them
/// is in scope, and a root that holds them (a home that is a git checkout)
/// is walked without them, so no files-pass job reads a file there. Without
/// the flag both are read. Known bad: before the fix the repo walk applied
/// the flag only with the machine inventory, so the Documents repo was
/// scanned.
#[test]
fn no_personal_files_keeps_documents_out_of_a_repo_only_scan() {
    let home = crate::utils::files::test_home();
    let h = crate::utils::files::home();
    // A `.git` with a HEAD: an empty `.git` is not a repo.
    let git = |d: &Path| {
        std::fs::create_dir_all(d.join(".git")).unwrap();
        std::fs::write(d.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
    };
    for d in ["code/a", "Documents/b"] {
        git(&h.join(d));
    }
    let net = Fake::offline();
    let dir = crate::utils::temp::TempDir::new("check").unwrap();
    let mut s = scan(&net, &dir);
    s.opts.machine = false;
    s.opts.no_malware = true;
    s.opts.no_personal_files = true;
    s.scope_repos();
    let docs = h.join("Documents");
    assert!(s.repos.iter().all(|(_, r)| !r.starts_with(&docs)), "{:?}", s.repos);
    assert_eq!(s.repos.len(), 1, "{:?}", s.repos);
    s.opts.no_personal_files = false;
    s.scope_repos();
    assert_eq!(s.repos.len(), 2, "without the flag Documents is walked: {:?}", s.repos);

    // A home that is itself a checkout: one root, walked without Documents.
    git(&h);
    std::fs::write(docs.join("b/notes.txt"), "x").unwrap();
    s.opts.no_personal_files = true;
    s.scope_repos();
    let roots: Vec<PathBuf> = s.repos.iter().map(|(_, r)| r.clone()).collect();
    assert_eq!(roots, std::slice::from_ref(&h));
    let walked = |root: &Path| crate::utils::walk::walk(root, 6).into_iter().any(|(d, _)| d.starts_with(&docs));
    assert!(!walked(&h), "Documents walked under --no-personal-files");
    assert!(s.file_jobs().iter().all(|j| !j.root.starts_with(&docs)));
    s.opts.no_personal_files = false;
    s.scope_repos();
    assert!(walked(&h), "the flag off walks it again");
    crate::utils::walk::exclude_under(&h, Vec::new());
    drop(home);
}

/// A `.git` with a HEAD under `d`: a repo the search finds.
fn repo_at(d: &Path) {
    std::fs::create_dir_all(d.join(".git")).unwrap();
    std::fs::write(d.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
}

/// `mode` on `d` (Unix): 0o000 makes any listing or open of it fail, as
/// the privacy system's denial does.
#[cfg(unix)]
fn chmod(d: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(d, std::fs::Permissions::from_mode(mode)).unwrap();
}

/// Oracle: with `--no-personal-files` no file-system call lists or opens
/// Downloads, Desktop or Documents in the repo search or any walk. The
/// witness: Desktop and Downloads are mode 000, so listing either would be
/// recorded by the walk as unreadable (and would fail outright for the
/// repo search), and the search's status lines name every folder it
/// enters; with the flag neither names them, the readable Documents repo is
/// not scanned, the scan says once what it left out (one excluded
/// `unchecked` finding, one note) and nothing errs. Without the flag the
/// Documents repo is scanned and the walk records the 000 folders as
/// unreadable: the witness sees a touch when there is one.
/// Known bad: a search that descends into Documents with the flag (the
/// mutation the PR names) puts its repo in scope.
#[cfg(unix)]
#[test]
fn an_unattended_scan_never_lists_the_personal_folders() {
    let home = crate::utils::files::test_home();
    let h = crate::utils::files::home();
    for d in ["code/a", "Documents/b", "Desktop/c", "Downloads/d"] {
        repo_at(&h.join(d));
    }
    let locked = [h.join("Desktop"), h.join("Downloads")];
    locked.iter().for_each(|d| chmod(d, 0o000));
    // Running as root reads a 000 folder anyway: the witness can't work.
    let enforced = std::fs::read_dir(&locked[0]).is_err();
    let net = Fake::offline();
    let dir = crate::utils::temp::TempDir::new("check").unwrap();
    let cache = Cache::open(Some(&dir.path().join("w.db"))).unwrap();
    let notes = std::sync::Mutex::new(Vec::<String>::new());
    let note = |m: &str| notes.lock().unwrap().push(m.to_string());
    let statuses = std::sync::Mutex::new(Vec::<String>::new());
    let status = |m: &str| statuses.lock().unwrap().push(m.to_string());
    let mut s = Scan::new(Options::default(), cache, &net, &|_| {}, &note);
    s.status = &status;
    s.opts.machine = false;
    s.opts.no_malware = true;
    s.opts.no_personal_files = true;
    s.scope_repos();
    let roots: Vec<PathBuf> = s.repos.iter().map(|(_, r)| r.clone()).collect();
    assert_eq!(roots, [h.join("code/a")]);
    let personal =
        |line: &String| ["Documents", "Desktop", "Downloads"].iter().any(|p| line.contains(&format!("/{p}")));
    assert!(!statuses.lock().unwrap().iter().any(personal), "{:?}", statuses.lock().unwrap());
    let left: Vec<&Finding> = s.findings.iter().filter(|f| f.component == "Repositories in personal folders").collect();
    assert_eq!(left.len(), 1, "{:?}", s.findings);
    assert!(left[0].excluded && left[0].kind == "unchecked", "{:?}", left[0]);
    let said: Vec<String> = notes.lock().unwrap().clone();
    assert_eq!(said.iter().filter(|n| n.contains("left out of this scan")).count(), 1, "{said:?}");
    assert!(
        said[0].contains("~/Documents") && said[0].contains("~/Desktop") && said[0].contains("~/Downloads"),
        "{said:?}"
    );

    // A home that is a checkout: walked whole, the 000 folders never listed.
    repo_at(&h);
    s.scope_repos();
    assert!(crate::utils::walk::walk(&h, 6).iter().all(|(d, _)| !d.starts_with(h.join("Documents"))));
    assert_eq!(crate::utils::walk::unreadable(&h), Vec::<PathBuf>::new(), "a left-out folder was listed");
    assert!(s.file_jobs().iter().all(|j| !crate::utils::privacy::is_left_out(&j.root)));

    // The witness: without the flag the folders are walked, so the 000 ones
    // are recorded as unreadable, quietly, and the Documents repo is in.
    s.opts.no_personal_files = false;
    crate::utils::walk::forget_walks();
    s.scope_repos();
    let walked = crate::utils::walk::walk(&h, 6);
    assert!(walked.iter().any(|(d, _)| d.starts_with(h.join("Documents"))));
    if enforced {
        let mut unreadable = crate::utils::walk::unreadable(&h);
        unreadable.sort();
        assert_eq!(unreadable, locked.to_vec(), "the witness sees a listing");
    }
    locked.iter().for_each(|d| chmod(d, 0o755));
    crate::utils::walk::exclude_under(&h, Vec::new());
    crate::utils::walk::forget_walks();
    drop(home);
}

/// Oracle: a `--path` inside a personal folder is scanned as asked, with
/// the flag; the other personal folders stay left out.
#[test]
fn a_named_path_inside_a_personal_folder_is_still_scanned() {
    let home = crate::utils::files::test_home();
    let h = crate::utils::files::home();
    repo_at(&h.join("Documents/x"));
    repo_at(&h.join("Desktop/y"));
    let net = Fake::offline();
    let dir = crate::utils::temp::TempDir::new("check").unwrap();
    let mut s = scan(&net, &dir);
    s.opts.machine = false;
    s.opts.no_personal_files = true;
    s.opts.paths = Some(vec![PathBuf::from("~/Documents/x")]);
    s.scope_repos();
    let roots: Vec<PathBuf> = s.repos.iter().map(|(_, r)| std::fs::canonicalize(r).unwrap()).collect();
    assert_eq!(roots, [std::fs::canonicalize(h.join("Documents/x")).unwrap()]);
    assert!(!crate::utils::privacy::is_left_out(h.join("Documents/x")));
    assert!(crate::utils::privacy::is_left_out(h.join("Desktop/y")));
    s.opts.no_personal_files = false;
    s.scope_repos();
    assert!(!crate::utils::privacy::is_left_out(h.join("Desktop/y")), "the guard ends with the flag");
    drop(home);
}

/// Risk: naming one project in a personal folder lifts the whole folder
/// off the exclusion list, so the persistence and PATH checks (which ask
/// the same `is_left_out` gate) and every other walk may open unrelated
/// paths beside it, which raises the privacy prompt the flag exists to
/// avoid. Oracle: with `--path ~/Documents/proj` the project (and its
/// subfolders) is scanned, while a persistence program, a PATH folder, a
/// sibling repo and a sibling whose name only starts like the project's, all
/// in the same Documents, are left out exactly as when no project is named
/// (the gate says so and a walk of them lists nothing).
/// Known bad: the exception that drops the whole containing folder.
#[test]
fn a_named_project_does_not_open_its_personal_folder_for_other_passes() {
    let home = crate::utils::files::test_home();
    let h = crate::utils::files::home();
    repo_at(&h.join("Documents/proj"));
    repo_at(&h.join("Documents/other"));
    for f in ["Documents/proj/src/a.txt", "Documents/other/agent", "Documents/bin/tool", "Documents/proj2/b.txt"] {
        std::fs::create_dir_all(h.join(f).parent().unwrap()).unwrap();
        std::fs::write(h.join(f), "x").unwrap();
    }
    let net = Fake::offline();
    let dir = crate::utils::temp::TempDir::new("check").unwrap();
    let mut s = scan(&net, &dir);
    s.opts.machine = false;
    s.opts.no_personal_files = true;
    s.opts.paths = Some(vec![PathBuf::from("~/Documents/proj")]);
    s.scope_repos();
    let roots: Vec<PathBuf> = s.repos.iter().map(|(_, r)| std::fs::canonicalize(r).unwrap()).collect();
    assert_eq!(roots, [std::fs::canonicalize(h.join("Documents/proj")).unwrap()]);
    let left = crate::utils::privacy::is_left_out;
    assert!(!left(h.join("Documents/proj")) && !left(h.join("Documents/proj/src/a.txt")), "the named project is in");
    for (what, p) in [
        ("a persistence program", "Documents/other/agent"),
        ("a PATH folder", "Documents/bin"),
        ("a PATH tool", "Documents/bin/tool"),
        ("a sibling repo", "Documents/other"),
        ("a sibling named like the project", "Documents/proj2/b.txt"),
        ("the folder itself", "Documents"),
        ("another personal folder", "Desktop/y"),
    ] {
        assert!(left(h.join(p)), "{what} ({p}) must stay left out");
    }
    let walked = |d: &str| crate::utils::walk::walk(&h.join(d), 6).len();
    assert!(walked("Documents/proj") > 0, "the named project is walked");
    for d in ["Documents/other", "Documents/bin", "Documents/proj2"] {
        assert_eq!(walked(d), 0, "{d} was walked");
    }
    // Without the flag the guard ends and nothing is left out.
    s.opts.no_personal_files = false;
    s.scope_repos();
    assert!(!left(h.join("Documents/bin/tool")), "the guard ends with the flag");
    drop(home);
}

/// Oracle: `--path ~` names a folder that holds the personal folders; it
/// does not name anything inside them, so they stay left out.
#[test]
fn naming_the_home_folder_does_not_let_the_personal_folders_back_in() {
    let home = crate::utils::files::test_home();
    let h = crate::utils::files::home();
    repo_at(&h.join("Documents/x"));
    let net = Fake::offline();
    let dir = crate::utils::temp::TempDir::new("check").unwrap();
    let mut s = scan(&net, &dir);
    s.opts.machine = false;
    s.opts.no_personal_files = true;
    s.opts.paths = Some(vec![PathBuf::from("~")]);
    s.scope_repos();
    assert!(crate::utils::privacy::is_left_out(h.join("Documents/x")));
    drop(home);
}

/// Oracle: a folder the system won't let the scan list, outside the
/// personal folders, is not checked, quietly: the repo search goes on past
/// it, the walk records it once as unreadable (what the report lists as
/// not checked) and nothing fails. Known bad: a search that fails on a
/// denied folder (the mutation the PR names) panics here.
#[cfg(unix)]
#[test]
fn a_denied_folder_elsewhere_is_not_checked_and_fails_nothing() {
    let home = crate::utils::files::test_home();
    let h = crate::utils::files::home();
    repo_at(&h.join("code/a"));
    std::fs::create_dir_all(h.join("code/locked/inner")).unwrap();
    std::fs::create_dir_all(h.join("shut")).unwrap();
    chmod(&h.join("code/locked"), 0o000);
    chmod(&h.join("shut"), 0o000);
    let enforced = std::fs::read_dir(h.join("shut")).is_err();
    let net = Fake::offline();
    let dir = crate::utils::temp::TempDir::new("check").unwrap();
    let mut s = scan(&net, &dir);
    s.opts.machine = false;
    s.scope_repos();
    assert_eq!(s.repos.iter().map(|(_, r)| r.clone()).collect::<Vec<_>>(), [h.join("code/a")]);
    repo_at(&h);
    s.scope_repos();
    crate::utils::walk::forget_walks();
    let _ = crate::utils::walk::walk(&h, 6);
    if enforced {
        let mut unreadable = crate::utils::walk::unreadable(&h);
        unreadable.sort();
        assert_eq!(unreadable, [h.join("code/locked"), h.join("shut")]);
    }
    chmod(&h.join("code/locked"), 0o755);
    chmod(&h.join("shut"), 0o755);
    crate::utils::walk::forget_walks();
    drop(home);
}

/// A scan of `path` (`--path`) with `--no-personal-files`, its repos found.
fn named_scan<'a>(net: &'a Fake, dir: &crate::utils::temp::TempDir, path: &Path) -> Scan<'a> {
    let mut s = scan(net, dir);
    s.opts.machine = false;
    s.opts.no_malware = true;
    s.opts.no_personal_files = true;
    s.opts.paths = Some(vec![path.to_path_buf()]);
    s.scope_repos();
    s
}

/// Risk: the exception for a `--path` inside a personal folder was kept
/// as typed, while the search root is canonical, so `--path .` from inside
/// the project, a symlink to it, or `a/../b` left the exception empty: the
/// root was then left out, the scan walked nothing and reported clean.
/// Oracle: for each spelling of one project in `~/Documents`, the scan's
/// root is that project (canonical), neither it nor what is under it is left
/// out, a walk of it lists its files, the folder's other repo stays left out,
/// and the scan carries no gap. `--path .` itself needs a working directory
/// the tests cannot change in parallel, so the relative spelling goes up from
/// the test's own directory to the project, which is the same unresolved
/// shape (relative, with `..`).
/// Known bad: `named` built from the typed path alone.
#[cfg(unix)]
#[test]
fn a_named_path_in_any_spelling_is_scanned_and_never_left_out() {
    let home = crate::utils::files::test_home();
    let h = crate::utils::files::home();
    repo_at(&h.join("Documents/proj"));
    repo_at(&h.join("Documents/other"));
    std::fs::write(h.join("Documents/proj/a.txt"), "x").unwrap();
    std::fs::create_dir_all(h.join("code")).unwrap();
    std::os::unix::fs::symlink(h.join("Documents/proj"), h.join("code/link")).unwrap();
    let proj = std::fs::canonicalize(h.join("Documents/proj")).unwrap();
    let cwd = std::env::current_dir().unwrap();
    let up = "../".repeat(cwd.components().count() - 1);
    let relative = PathBuf::from(format!("{up}{}", proj.strip_prefix("/").unwrap().display()));
    let net = Fake::offline();
    for (what, spelled) in [
        ("a relative path with ..", relative),
        ("a symlink to it", h.join("code/link")),
        ("~ and a ..", PathBuf::from("~/code/../Documents/proj")),
        ("a trailing dot", h.join("Documents/proj/.")),
        ("as typed", h.join("Documents/proj")),
    ] {
        let dir = crate::utils::temp::TempDir::new("check").unwrap();
        let s = named_scan(&net, &dir, &spelled);
        let roots: Vec<PathBuf> = s.repos.iter().map(|(_, r)| r.clone()).collect();
        assert_eq!(roots, std::slice::from_ref(&proj), "{what}: the search root");
        assert!(!crate::utils::privacy::is_left_out(&proj), "{what}: the root was left out");
        assert!(!crate::utils::privacy::is_left_out(proj.join("a.txt")), "{what}: its files were left out");
        assert!(crate::utils::privacy::is_left_out(h.join("Documents/other")), "{what}: a sibling got in");
        assert!(!crate::utils::walk::walk(&proj, 6).is_empty(), "{what}: nothing was read");
        assert!(s.findings.iter().all(|f| !f.is_gap()), "{what}: {:?}", s.findings);
    }
    drop(home);
}

/// Oracle: the same on a volume that ignores case (macOS, Windows' NTFS):
/// `--path ~/documents/proj` is the project in `Documents`, scanned, and the
/// folder's other repo is left out in any case. Skipped, with the reason
/// printed, on a case-sensitive file system, where `documents` is no folder.
#[test]
fn a_differently_cased_path_is_scanned_where_the_volume_ignores_case() {
    let home = crate::utils::files::test_home();
    let h = crate::utils::files::home();
    repo_at(&h.join("Documents/proj"));
    repo_at(&h.join("Documents/other"));
    std::fs::write(h.join("Documents/proj/a.txt"), "x").unwrap();
    if !h.join("documents/proj").exists() {
        println!("skipped: this file system is case-sensitive, so `documents` is another folder");
        return;
    }
    let net = Fake::offline();
    let dir = crate::utils::temp::TempDir::new("check").unwrap();
    let s = named_scan(&net, &dir, &PathBuf::from("~/documents/proj"));
    let roots: Vec<String> = s.repos.iter().map(|(_, r)| r.to_string_lossy().to_lowercase()).collect();
    let want = std::fs::canonicalize(h.join("Documents/proj")).unwrap().to_string_lossy().to_lowercase();
    assert_eq!(roots, [want]);
    let root = &s.repos[0].1;
    assert!(!crate::utils::privacy::is_left_out(root), "the root was left out");
    assert!(!crate::utils::walk::walk(root, 6).is_empty(), "nothing was read");
    assert!(crate::utils::privacy::is_left_out(h.join("documents/other")), "a sibling got in");
    assert!(s.findings.iter().all(|f| !f.is_gap()), "{:?}", s.findings);
    drop(home);
}

/// Risk: whatever the spelling, a `--path` root that ends up left out is
/// read as nothing and the scan says clean. Oracle: the findings. A second
/// guard (what a spelling the exception did not cover would amount to) leaves
/// the named root out; the scan then carries exactly one not-checked finding
/// that is a gap, names the path and gives the command that reads it, and a
/// scan whose root is read carries none.
/// Known bad: no check, and the findings are empty.
#[test]
fn a_named_root_that_ends_up_left_out_is_never_a_clean_scan() {
    let home = crate::utils::files::test_home();
    let h = crate::utils::files::home();
    repo_at(&h.join("Documents/proj"));
    let net = Fake::offline();
    let dir = crate::utils::temp::TempDir::new("check").unwrap();
    let mut s = named_scan(&net, &dir, &h.join("Documents/proj"));
    s.flag_named_roots_left_out();
    assert!(s.findings.iter().all(|f| !f.is_gap()), "a root that is read is no gap: {:?}", s.findings);
    let _other = crate::utils::privacy::leave_out(crate::utils::privacy::folders(&h, false), Vec::new());
    s.flag_named_roots_left_out();
    let gaps: Vec<&Finding> = s.findings.iter().filter(|f| f.is_gap()).collect();
    assert_eq!(gaps.len(), 1, "{:?}", s.findings);
    assert!(gaps[0].component.starts_with("--path ") && gaps[0].component.contains("proj"), "{:?}", gaps[0]);
    assert!(gaps[0].fix_cmd.starts_with("wpantry scan --path ") && gaps[0].note.contains("nothing in it was read"));
    drop(home);
}

/// Risk: a PATH folder the scan leaves out, or that is a link into one, is
/// dropped from every program lookup without a word, so a tool in it reads as
/// not installed. Oracle: the findings. Each such PATH entry (the folder, a
/// link to it, a chain of two links, a trailing slash, and on macOS another
/// letter case) is one not-checked finding that names it and is a gap; a plain
/// folder, an empty entry and a path that is not there are not named; a scan
/// without `--no-personal-files` names none. Does not notice a stat: it reads
/// the findings. Known bad: nothing reports the dropped folders.
#[cfg(unix)]
#[test]
fn a_path_folder_in_or_linked_into_a_left_out_folder_is_named_as_not_checked() {
    use std::os::unix::fs::symlink;
    let dir = crate::utils::temp::TempDir::new("path-gap").unwrap();
    let h = std::fs::canonicalize(dir.path()).unwrap().join("home");
    std::fs::create_dir_all(h.join("Documents/bin")).unwrap();
    std::fs::create_dir_all(h.join("Documents/direct")).unwrap();
    std::fs::create_dir_all(h.join("ok")).unwrap();
    symlink("Documents/bin", h.join("bin")).unwrap();
    symlink("hop2", h.join("hop1")).unwrap();
    symlink("Documents", h.join("hop2")).unwrap();
    let mut entries = vec![
        h.join("bin"),
        h.join("ok"),
        h.join("Documents/direct"),
        h.join("Documents/bin/"),
        h.join("hop1/direct"),
        std::path::PathBuf::new(),
        h.join("not-there/bin"),
    ];
    let mut flagged = 4;
    if cfg!(target_os = "macos") {
        entries.push(h.join("documents/DIRECT"));
        flagged += 1;
    }
    // The same folder as a relative entry (from wherever the tests run).
    let up = "../".repeat(std::env::current_dir().unwrap().components().count());
    entries.push(std::path::PathBuf::from(format!(
        "{up}{}",
        h.join("Documents/direct").to_string_lossy().trim_start_matches('/')
    )));
    flagged += 1;
    let path = std::env::join_paths(&entries).unwrap();
    let net = Fake::offline();
    let mut s = scan(&net, &dir);
    s.opts.machine = true;
    s.flag_path_folders_left_out_in(Some(&path));
    assert!(s.findings.is_empty(), "no flag, no guard: {:?}", s.findings);
    s.opts.no_personal_files = true;
    let guard = crate::utils::privacy::leave_out(vec![h.join("Documents")], Vec::new());
    s.flag_path_folders_left_out_in(Some(&path));
    let gaps: Vec<&Finding> = s.findings.iter().filter(|f| f.is_gap()).collect();
    assert_eq!(gaps.len(), flagged, "{:?}", s.findings);
    assert!(gaps.iter().all(|g| g.component.starts_with("PATH folder ") && g.note.contains("leaves out")), "{gaps:?}");
    let named = |tail: &str| gaps.iter().any(|g| g.component.ends_with(tail));
    assert!(named("home/bin") && named("Documents/direct") && named("hop1/direct"), "{gaps:?}");
    assert!(!named("home/ok") && !named("not-there/bin"), "{gaps:?}");
    drop(guard);
}

fn kev_entry(cve: &str, added: &str, vendor: &str, product: &str) -> kev::Entry {
    kev::Entry { cve: cve.into(), added: added.into(), vendor: vendor.into(), product: product.into() }
}

/// A runtime behind its cycle's latest patch names the CVEs KEV lists for
/// its product in the last months, still as a warning (endoflife.date
/// doesn't say when this version was superseded), and keeps the fix; an
/// entry from before the cycle came out isn't named, and an up-to-date
/// one says nothing.
#[test]
fn an_outdated_runtime_with_recent_exploited_cves_names_them_and_warns() {
    use crate::utils::net::Response;
    let d = crate::utils::temp::TempDir::new("eol-kev").unwrap();
    let cycle_out = crate::utils::dates::iso(crate::utils::dates::today() - 60);
    let net = Fake::new(move |r| {
        assert_eq!(r.url, crate::sources::file::url("endoflife").replace("{}", "eclipse-temurin"));
        Ok(Response::ok(
            json!([{"cycle": "21", "eol": "2099-09-30", "latest": "21.0.5", "releaseDate": cycle_out}]).to_string(),
        ))
    });
    let mut s = scan(&net, &d);
    let today = crate::utils::dates::iso(crate::utils::dates::today());
    let recent = format!("CVE-{}-3", &today[..4]);
    let java = |v: &str| {
        let mut c = Component::new("runtime", "java", v, "/usr/bin/java");
        c.eol = Some(("eclipse-temurin".into(), "21".into()));
        c
    };
    // An old entry, and one from before the cycle came out: the warning
    // stays as it was.
    let before = crate::utils::dates::iso(crate::utils::dates::today() - 90);
    s.kev_entries = vec![
        kev_entry("CVE-2013-2465", "2022-03-28", "Oracle", "Java SE"),
        kev_entry(&format!("CVE-{}-2", &today[..4]), &before, "Oracle", "Java SE"),
    ];
    s.eol(&java("21.0.1"), false).unwrap();
    assert_eq!((s.findings[0].status.as_str(), s.findings[0].kev), ("warn", false));
    assert_eq!(s.findings[0].note, "behind 21.0.5, the latest eclipse-temurin 21 release");
    s.kev_entries.push(kev_entry(&recent, &today, "Oracle", "Java SE"));
    s.eol(&java("21.0.1"), false).unwrap();
    let f = &s.findings[1];
    assert_eq!((f.vuln_id.as_str(), f.status.as_str(), f.kev, f.fixed.as_str()), ("OUTDATED", "warn", false, "21.0.5"));
    assert_eq!(
        f.note,
        format!(
            "behind 21.0.5, the latest eclipse-temurin 21 release; CISA lists actively exploited Java SE CVEs added \
             since this release line came out on {}: {recent}. Pantry doesn't know when this version was \
             superseded, so it may already have their fixes",
            crate::utils::dates::iso(crate::utils::dates::today() - 60)
        )
    );
    s.eol(&java("21.0.5"), false).unwrap();
    assert_eq!(s.findings.len(), 2);
}

/// KEV unreachable with nothing cached: no ids, no entries, reported
/// unchecked, and an outdated finding keeps its warning. Cached, both load.
#[test]
fn kev_offline_leaves_outdated_findings_as_warnings() {
    let d = crate::utils::temp::TempDir::new("kev-offline").unwrap();
    let net = Fake::offline();
    let mut s = scan(&net, &d);
    s.load_kev().unwrap();
    assert!(s.kev.is_empty() && s.kev_entries.is_empty());
    assert!(s.findings.iter().any(|f| f.kind == "unchecked" && f.component.starts_with("CISA KEV")));
    let c = Component::new("runtime", "java", "21.0.1", "/usr/bin/java");
    let mut f = Finding { vuln_id: "OUTDATED".into(), status: "warn".into(), ..Finding::of(&c) };
    machine::exploited::escalate(&mut f, &c, &s.kev_entries, machine::exploited::Gap::default());
    assert_eq!((f.status.as_str(), f.kev), ("warn", false));
    s.cache
        .conn
        .execute(
            "INSERT INTO kev (cve, added, name, vendor, product) VALUES ('CVE-2026-1', '2026-01-01', 'n', 'Oracle', 'Java SE')",
            [],
        )
        .unwrap();
    s.opts.offline = true;
    s.load_kev().unwrap();
    assert_eq!(s.kev_entries, [kev_entry("CVE-2026-1", "2026-01-01", "Oracle", "Java SE")]);
}
