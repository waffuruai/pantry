// SPDX-FileCopyrightText: Waffuru AI, Inc.
// SPDX-License-Identifier: MIT
//! Is a certificate authority this machine trusts known to be compromised?
//! (`wpantry fix ca-trust` repairs what it finds.) A trust store fails when openssl can build a path from one of the
//! distrusted intermediates in `assets/distrusted-ca/` (today: the eMudhra
//! intermediates whose private keys leaked) to a root the store holds: the
//! trust decision every OpenSSL-, LibreSSL-, pip- or Node-based client
//! makes. On macOS the keychain's trust settings are asked too.

use crate::checks::Scan;
use crate::error::{Error, Result};
use crate::finding::Finding;
use crate::utils::files::realpath;
use crate::utils::os::MACOS;
use crate::utils::process::exec;
use crate::utils::process::run;
use crate::utils::process::which;
use crate::utils::temp::TempDir;
use crate::utils::{homebrew, parallel, process};
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

pub const INTERMEDIATES: &str = include_str!("../../../assets/distrusted-ca/intermediates.pem");
pub const ISSUERS: &str = include_str!("../../../assets/distrusted-ca/issuers.pem");
pub const ADVISORY: &str = "https://emudhra.we-have-a-problem.com/";

/// One trust store and whether it still trusts a distrusted CA, or why
/// that couldn't be told (then `trusts` is false and the scan reports the
/// store unchecked, never clean).
#[derive(Clone, Debug, PartialEq)]
pub struct Store {
    pub label: String,
    pub shown: String,
    pub trusts: bool,
    pub unchecked: Option<String>,
    pub hint: String,
    /// `hint` is a command `wpantry fix` may run unattended.
    pub auto: bool,
}

/// What `openssl verify` established for a store.
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Verdict {
    /// A distrusted intermediate chains to one of the store's roots.
    Trusts,
    /// Every intermediate was verified against the store, and none chained.
    Clean,
    /// openssl couldn't load the store or didn't run: nothing established.
    Unknown(String),
}

/// The certificates in a PEM bundle, one PEM each.
pub fn certificates(pem: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur: Option<String> = None;
    for line in pem.lines() {
        if line.starts_with("-----BEGIN CERTIFICATE-----") {
            cur = Some(String::new());
        }
        if let Some(c) = cur.as_mut() {
            c.push_str(line);
            c.push('\n');
        }
        if line.starts_with("-----END CERTIFICATE-----")
            && let Some(c) = cur.take()
        {
            out.push(c);
        }
    }
    out
}

pub(crate) struct Checker {
    openssl: PathBuf,
    dir: TempDir,
    ints: Vec<PathBuf>,
    issuers: PathBuf,
    seen: Vec<String>,
    /// Numbers the bundles gathered from hashed directories, which are
    /// verified at once.
    gathered: AtomicUsize,
}

impl Checker {
    pub(crate) fn new(openssl: PathBuf) -> Result<Checker> {
        let dir = TempDir::new("catrust")?;
        // One file per intermediate: openssl verify reads only the first certificate in a file.
        let mut ints = Vec::new();
        for (i, c) in certificates(INTERMEDIATES).iter().enumerate() {
            let f = dir.path().join(format!("int{i:02}.pem"));
            std::fs::write(&f, c)?;
            ints.push(f);
        }
        let issuers = dir.path().join("issuers.pem");
        std::fs::write(&issuers, ISSUERS)?;
        // Empty default locations: openssl verify still reads the system
        // store next to an explicit -CAfile or -CApath on some systems.
        // OpenSSL honours these variables; LibreSSL (macOS) doesn't, so
        // `verify` is also always given both -CAfile and -CApath.
        std::fs::create_dir_all(dir.path().join("empty"))?;
        std::fs::write(dir.path().join("empty.pem"), "")?;
        Ok(Checker { openssl, dir, ints, issuers, seen: Vec::new(), gathered: AtomicUsize::new(0) })
    }

    /// Whether the anchors (a PEM bundle, or a hashed directory) chain any
    /// distrusted intermediate to one of their roots. Only a verification
    /// that ran counts either way: `name: OK` is a chain, an `error N at`
    /// verdict is none; anything else (a file openssl can't load, a timeout)
    /// is unknown, whatever the exit code.
    pub(crate) fn verify(&self, anchors: &Path) -> Verdict {
        // LibreSSL's verify reads its default store for whichever of -CAfile
        // and -CApath is missing, whatever SSL_CERT_FILE and SSL_CERT_DIR say,
        // and that store would be blamed on this one. So both are always
        // given: a hashed directory's certificates are gathered into one
        // file (an empty -CAfile doesn't load), and -CApath is empty.
        let file = if anchors.is_dir() {
            match self.gather(anchors) {
                Ok(f) => f,
                Err(e) => return Verdict::Unknown(format!("can't read {}: {e}", anchors.display())),
            }
        } else {
            anchors.to_path_buf()
        };
        let empty_pem = self.dir.path().join("empty.pem").display().to_string();
        let empty_dir = self.dir.path().join("empty").display().to_string();
        let uri = format!("file:{empty_dir}");
        // Apple's openssl may retry a failed verification against the macOS
        // keychain (its Trust Evaluation Agent), blaming the keychain's trust
        // on this store; the keychain is checked on its own in `check`.
        let env = [
            ("SSL_CERT_FILE", empty_pem.as_str()),
            ("SSL_CERT_DIR", empty_dir.as_str()),
            ("SSL_CERT_URI", uri.as_str()),
            ("OPENSSL_X509_TEA_DISABLE", "1"),
        ];
        // One intermediate per call (see `new`), all at once; read in order.
        let outputs = parallel::par_map(&self.ints, parallel::PROBES, |int| {
            let argv = [
                self.openssl.as_os_str(),
                OsStr::new("verify"),
                OsStr::new("-CAfile"),
                file.as_os_str(),
                OsStr::new("-CApath"),
                OsStr::new(&empty_dir),
                OsStr::new("-untrusted"),
                self.issuers.as_os_str(),
                int.as_os_str(),
            ];
            exec(&argv, &env, Duration::from_secs(30))
        });
        for (int, o) in self.ints.iter().zip(outputs) {
            let o = match o {
                Ok(o) => o,
                Err(e) => return Verdict::Unknown(e.to_string()),
            };
            let said = format!("{}\n{}", o.stdout, o.stderr);
            let ok = format!("{}: OK", int.display());
            if o.code == Some(0) && said.lines().any(|l| l.trim() == ok) {
                return Verdict::Trusts;
            }
            let failed = said.lines().any(|l| {
                l.strip_prefix("error ")
                    .and_then(|r| r.split_once(" at "))
                    .is_some_and(|(n, _)| n.parse::<u32>().is_ok())
            });
            if !failed {
                let why = said.lines().map(str::trim).find(|l| !l.is_empty()).unwrap_or("no output");
                return Verdict::Unknown(format!("openssl verify: {why}"));
            }
        }
        Verdict::Clean
    }

    /// The certificates of a hashed directory (`<hash>.<n>`) as one bundle.
    fn gather(&self, dir: &Path) -> std::io::Result<PathBuf> {
        let mut names: Vec<PathBuf> = std::fs::read_dir(dir)?
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|x| x.to_string_lossy().bytes().all(|b| b.is_ascii_digit())))
            .collect();
        names.sort();
        let mut pem = String::new();
        for n in names {
            if let Ok(b) = crate::utils::files::read_capped_bytes(&n, MAX_STORE) {
                pem.push_str(&certificates(&String::from_utf8_lossy(&b)).concat());
            }
        }
        let out = self.dir.path().join(format!("dir{}.pem", self.gathered.fetch_add(1, Ordering::Relaxed)));
        std::fs::write(&out, pem)?;
        Ok(out)
    }

    /// One store to check, once per real path; None when it doesn't exist
    /// (or is an empty file or a directory without hashed certificates,
    /// which trust nothing). A store that can't be read or holds no
    /// certificate is unchecked. [`Checker::finish`] verifies it.
    fn store(&mut self, label: &str, shown: &str, bundle: &Path, hint: &str) -> Option<Pending> {
        let mut unchecked = None;
        if bundle.is_dir() {
            let hashed = std::fs::read_dir(bundle)
                .ok()?
                .filter_map(|e| e.ok())
                .any(|e| e.file_name().to_string_lossy().ends_with(".0"));
            if !hashed {
                return None;
            }
        } else {
            if std::fs::metadata(bundle).map_or(true, |m| m.len() == 0) {
                return None;
            }
            match crate::utils::files::read_capped_bytes(bundle, MAX_STORE) {
                Ok(b) if certificates(&String::from_utf8_lossy(&b)).is_empty() => {
                    unchecked = Some("no PEM certificate in the file".to_string())
                }
                Ok(_) => {}
                Err(e) => unchecked = Some(format!("can't read it: {e}")),
            }
        }
        let real = realpath(&bundle.display().to_string());
        if self.seen.contains(&real) {
            return None;
        }
        self.seen.push(real);
        Some(Pending {
            store: Store {
                label: label.into(),
                shown: shown.into(),
                trusts: false,
                unchecked,
                hint: hint.into(),
                auto: false,
            },
            bundle: bundle.to_path_buf(),
        })
    }

    /// Verify the stores, a few at once (each runs its intermediates at
    /// once too), in their order.
    fn finish(&self, pending: Vec<Pending>) -> Vec<Store> {
        let verdicts = parallel::par_map(&pending, STORES_AT_ONCE, |p| match &p.store.unchecked {
            Some(why) => Verdict::Unknown(why.clone()),
            None => self.verify(&p.bundle),
        });
        pending
            .into_iter()
            .zip(verdicts)
            .map(|(p, verdict)| Store {
                trusts: verdict == Verdict::Trusts,
                unchecked: match verdict {
                    Verdict::Unknown(why) => Some(why),
                    _ => None,
                },
                ..p.store
            })
            .collect()
    }
}

/// pip's trust store when `PIP_CERT` is `pc`: the file, verified like any
/// store (unreadable or malformed, it is unchecked, never clean), or, when
/// it names no file, a store already judged unchecked. None for an empty
/// file, which trusts nothing.
fn pip_cert_store(c: &mut Checker, pc: &str) -> Option<Pending> {
    let shown = format!("PIP_CERT={pc}");
    let hint = "Point PIP_CERT at a bundle without the leaked CAs, or unset it";
    if Path::new(pc).is_file() {
        return c.store("pip", &shown, Path::new(pc), hint);
    }
    Some(Pending {
        store: Store {
            label: "pip".into(),
            shown,
            trusts: false,
            unchecked: Some("PIP_CERT names no file".into()),
            hint: hint.into(),
            auto: false,
        },
        bundle: PathBuf::from(pc),
    })
}

/// pip's trust store when its config sets `global.cert` to `cert` (what
/// `pip config get global.cert` prints for `py`), judged like `PIP_CERT`:
/// a file that's gone (Homebrew removed, say) is unchecked, never clean.
fn pip_conf_store(c: &mut Checker, py: &str, cert: &str) -> Option<Pending> {
    let shown = format!("global.cert={cert}");
    let hint = format!(
        "Point pip at a bundle without the leaked CAs ({py} -m pip config --user set global.cert <bundle>), or unset it ({py} -m pip config --user unset global.cert)"
    );
    if Path::new(cert).is_file() {
        return c.store("pip", &shown, Path::new(cert), &hint);
    }
    if c.seen.iter().any(|s| s == cert) {
        return None;
    }
    c.seen.push(cert.into());
    Some(Pending {
        store: Store {
            label: "pip".into(),
            shown,
            trusts: false,
            unchecked: Some("pip's global.cert names no file".into()),
            hint,
            auto: false,
        },
        bundle: PathBuf::from(cert),
    })
}

/// The fix for a pip whose own vendored bundle (`py`'s) trusts the leaked
/// CAs: point pip's config at `clean`, a bundle this scan judged clean,
/// which `wpantry fix` may do unattended (a user-level setting, undone with
/// `pip config --user unset global.cert`). Without one, `stale` is
/// Homebrew's bundle when Homebrew is here but its bundle isn't clean yet.
fn pip_fix(py: &str, clean: Option<&str>, stale: Option<&str>) -> (String, bool) {
    use crate::checks::supply_chain::quote;
    let set = |bundle: &str| format!("{} -m pip config --user set global.cert {}", quote(py), quote(bundle));
    match (clean, stale) {
        (Some(bundle), _) => (set(bundle), true),
        (None, Some(brew)) => (format!("Run: brew upgrade ca-certificates, then {}", set(brew)), false),
        (None, None) => (
            format!(
                "Run: {py} -m pip install --user -U pip, if a pip for this Python ships a fixed bundle; or {}",
                set("<a bundle without the leaked CAs>")
            ),
            false,
        ),
    }
}

/// A store found and not yet verified.
struct Pending {
    store: Store,
    bundle: PathBuf,
}

/// Stores verified at once; each runs its intermediates at once as well.
const STORES_AT_ONCE: usize = 4;
/// The largest trust store read (a system bundle is a few hundred KiB).
pub(crate) const MAX_STORE: u64 = 16 << 20;

fn sh(argv: &[&OsStr]) -> String {
    run(argv, Duration::from_secs(30))
}

/// Runs the tools that say where their stores are (`openssl version -d`,
/// a Python's certifi, Node's roots): the real ones, or recorded output in
/// tests. Returns stdout and stderr together, "" when the command can't run.
type Sh<'a> = &'a (dyn Fn(&[&OsStr]) -> String + Sync);

/// Every trust store found and whether it trusts a distrusted CA.
/// `Missing` without openssl.
pub fn check() -> Result<Vec<Store>> {
    check_with(&sh)
}

fn check_with(sh: Sh) -> Result<Vec<Store>> {
    let openssl = which("openssl").ok_or_else(|| Error::Missing("openssl".into()))?;
    let mut c = Checker::new(openssl.clone())?;
    let mut pending = Vec::new();
    let mut add = |s: Option<Pending>| pending.extend(s);
    let fix = "wpantry fix ca-trust (asks for sudo to install the result), or the OS's ca-certificates update";
    if MACOS {
        add(c.store("system", "/etc/ssl/cert.pem", Path::new("/etc/ssl/cert.pem"), &format!("Run: {fix}")));
    } else {
        for f in [
            "/etc/ssl/certs/ca-certificates.crt",
            "/etc/pki/tls/certs/ca-bundle.crt",
            "/etc/ssl/ca-bundle.pem",
            "/etc/ssl/cert.pem",
            "/etc/ssl/certs",
        ] {
            add(c.store("system", f, Path::new(f), &format!("Update the ca-certificates package, or run: {fix}")));
        }
    }
    let dir_line = sh(&[openssl.as_os_str(), OsStr::new("version"), OsStr::new("-d")]);
    if let Some(d) = dir_line.trim().strip_prefix("OPENSSLDIR: \"").and_then(|r| r.strip_suffix('"')) {
        for f in [format!("{d}/cert.pem"), format!("{d}/certs")] {
            add(c.store("openssl", &f, Path::new(&f), &format!("Update the store {} reads", openssl.display())));
        }
    }
    let brew = homebrew::brew_prefix();
    if !brew.is_empty() {
        let f = format!("{brew}/etc/ca-certificates/cert.pem");
        add(c.store("brew", &f, Path::new(&f), "Run: brew upgrade ca-certificates"));
    }
    let mut pythons: Vec<String> =
        process::on_path::<&str>("python3", &[]).into_iter().map(|(shown, _)| shown).collect();
    if MACOS && sh(&[OsStr::new("xcode-select"), OsStr::new("-p")]).starts_with('/') {
        pythons.push("/usr/bin/python3".into());
    }
    // pip reads PIP_CERT instead of its vendored bundle when it is set, and
    // its config's global.cert otherwise: then that file is pip's store, and
    // the vendored bundle isn't what pip trusts.
    let pip_cert = std::env::var("PIP_CERT").ok().filter(|p| !p.is_empty());
    if let Some(pc) = &pip_cert {
        add(pip_cert_store(&mut c, pc));
    }
    let path_of = |py: &str, code: &str| {
        sh(&[OsStr::new(py), OsStr::new("-I"), OsStr::new("-c"), OsStr::new(code)])
            .trim()
            .lines()
            .last()
            .unwrap_or("")
            .to_string()
    };
    let conf_of = |py: &str| {
        let argv = ["-I", "-m", "pip", "config", "get", "global.cert"].map(OsStr::new);
        let said = sh(&[&[OsStr::new(py)], &argv[..]].concat());
        // An unset key is an error message; only a path is a setting.
        said.trim().lines().last().filter(|l| l.starts_with('/')).unwrap_or("").to_string()
    };
    let bundles = parallel::par_map(&pythons, parallel::PROBES, |py| {
        (
            path_of(py, "import certifi; print(certifi.where())"),
            path_of(py, "import pip._vendor.certifi as c; print(c.where())"),
            conf_of(py),
        )
    });
    // The vendored pip bundles found, with their Python, for the fix below.
    let mut vendored: Vec<(String, String)> = Vec::new();
    for (py, (certifi, pip_ca, conf)) in pythons.iter().zip(bundles) {
        if certifi.starts_with('/') {
            add(c.store("certifi", &certifi, Path::new(&certifi), &format!("Run: {py} -m pip install -U certifi")));
        }
        if pip_cert.is_some() {
            continue;
        }
        if !conf.is_empty() {
            add(pip_conf_store(&mut c, py, &conf));
            continue;
        }
        if !pip_ca.starts_with('/') {
            continue;
        }
        let p = c.store("pip", &pip_ca, Path::new(&pip_ca), "");
        if let Some(p) = &p {
            vendored.push((p.store.shown.clone(), py.clone()));
        }
        add(p);
    }
    // Node compiles its roots in; dump them to check like any other bundle.
    let nodes: Vec<String> = process::on_path::<&str>("node", &[]).into_iter().map(|(node, _)| node).collect();
    let dumps = parallel::par_map(&nodes, parallel::PROBES, |node| {
        let roots =
            sh(&[OsStr::new(node), OsStr::new("-p"), OsStr::new("require('tls').rootCertificates.join('\\n')")]);
        (roots, sh(&[OsStr::new(node), OsStr::new("--version")]))
    });
    for (i, (node, (roots, v))) in nodes.iter().zip(dumps).enumerate() {
        if !roots.contains("BEGIN CERTIFICATE") {
            continue;
        }
        let f = c.dir.path().join(format!("node{i}.pem"));
        if std::fs::write(&f, roots).is_err() {
            continue;
        }
        add(c.store(
            "node",
            &format!("{node} ({})", v.trim()),
            &f,
            "Upgrade Node (26.12.1, 24.22.1, 22.23.4 or later)",
        ));
    }
    let mut out = c.finish(pending);
    // A clean bundle pip can be pointed at: Homebrew's, else the system's.
    let clean = |path: &str| {
        let real = realpath(path);
        out.iter().any(|s| realpath(&s.shown) == real && !s.trusts && s.unchecked.is_none())
    };
    let brew_ca = (!brew.is_empty()).then(|| format!("{brew}/etc/ca-certificates/cert.pem"));
    let system = ["/etc/ssl/cert.pem", "/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt"];
    let target = brew_ca.iter().map(String::as_str).chain(system).find(|p| Path::new(p).is_file() && clean(p));
    let target = target.map(str::to_string);
    let stale = brew_ca.filter(|b| Path::new(b).is_file() && !clean(b));
    for s in out.iter_mut().filter(|s| s.label == "pip") {
        if let Some((_, py)) = vendored.iter().find(|(shown, _)| *shown == s.shown) {
            let (hint, auto) = pip_fix(py, target.as_deref(), stale.as_deref());
            s.hint = hint;
            s.auto = auto && s.trusts;
        }
    }
    // The macOS trust settings that Safari, URLSession and Go use; -L: local only.
    if MACOS {
        let trusts = parallel::par_map(&c.ints, parallel::PROBES, |int| {
            let argv = [
                OsStr::new("security"),
                OsStr::new("verify-cert"),
                OsStr::new("-L"),
                OsStr::new("-q"),
                OsStr::new("-p"),
                OsStr::new("basic"),
                OsStr::new("-c"),
                int.as_os_str(),
                OsStr::new("-c"),
                c.issuers.as_os_str(),
            ];
            exec(&argv, &[], Duration::from_secs(30)).is_ok_and(|o| o.code == Some(0))
        })
        .contains(&true);
        out.push(Store {
            label: "keychain".into(),
            shown: "macOS trust settings".into(),
            trusts,
            unchecked: None,
            hint: "Install the latest macOS update".into(),
            auto: false,
        });
    }
    Ok(out)
}

// Certificate authorities -------------------------------------------------------

/// Trust stores that still trust a distrusted CA fail.
pub fn ca_trust(scan: &mut Scan, stores: Result<Vec<Store>>) {
    scan.status("Checking trust stores for distrusted CAs");
    match stores {
        Ok(stores) => {
            scan.count("CA trust stores", stores.len() as i64);
            for s in &stores {
                if let Some(why) = &s.unchecked {
                    scan.unchecked(&format!("CA trust: {} {}", s.label, s.shown), why);
                }
            }
            for s in stores.into_iter().filter(|s| s.trusts) {
                scan.add(Finding {
                    kind: "config".into(),
                    component: format!("CA trust: {} {}", s.label, s.shown),
                    vuln_id: "DISTRUSTED-CA".into(),
                    status: "fail".into(),
                    note: format!("trusts the leaked eMudhra intermediate CAs ({})", ADVISORY),
                    fix_cmd: s.hint,
                    fix_auto: s.auto,
                    ..Default::default()
                });
            }
        }
        Err(Error::Missing(_)) => scan.add(Finding {
            kind: "tool".into(),
            component: "openssl".into(),
            vuln_id: "MISSING".into(),
            status: "fail".into(),
            note: "the trust stores can't be checked for distrusted CAs".into(),
            fix_cmd: "Install openssl".into(),
            ..Default::default()
        }),
        Err(e) => scan.missed("CA trust stores", &e),
    }
}

#[cfg(test)]
#[path = "ca_trust_tests.rs"]
mod tests;
