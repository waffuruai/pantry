// SPDX-FileCopyrightText: Waffuru AI, Inc.
// SPDX-License-Identifier: MIT
use super::*;
use crate::utils::temp;

#[cfg(unix)] // `npm link` symlinks
#[test]
fn global_packages_reads_npm_root() {
    let d = crate::utils::temp::TempDir::new("npmroot").unwrap();
    let pkg = |dir: &str, json: &str| {
        std::fs::create_dir_all(d.path().join(dir)).unwrap();
        std::fs::write(d.path().join(dir).join("package.json"), json).unwrap();
    };
    pkg("typescript", r#"{"name": "typescript", "version": "5.9.3"}"#);
    pkg("npm", r#"{"name": "npm", "version": "11.20.0"}"#);
    pkg("@openai/codex", r#"{"name": "@openai/codex", "version": "0.70.0"}"#);
    std::fs::create_dir_all(d.path().join(".bin")).unwrap();
    std::fs::create_dir_all(d.path().join("half-installed")).unwrap();
    // `npm link` leaves a symlink to the package's own folder.
    let linked = crate::utils::temp::TempDir::new("linked").unwrap();
    std::fs::write(linked.path().join("package.json"), r#"{"name": "mine", "version": "1.0.0"}"#).unwrap();
    std::os::unix::fs::symlink(linked.path(), d.path().join("mine")).unwrap();
    let got = global_packages(d.path()).unwrap();
    let want = [("npm", "11.20.0"), ("@openai/codex", "0.70.0"), ("mine", "1.0.0"), ("typescript", "5.9.3")];
    assert_eq!(got, want.map(|(n, v)| (n.to_string(), v.to_string())));
    assert_eq!(global_packages(&d.path().join("nowhere")), None);
}

#[test]
fn json_inside_noisy_output() {
    assert_eq!(json_in("WARNING: x\n[{\"name\": \"pip\"}]\nnotice", '[', ']').unwrap()[0]["name"], "pip");
    assert_eq!(json_in("nothing", '{', '}'), None);
    assert_eq!(json_in("} {", '{', '}'), None);
}

#[test]
fn installed_distributions_from_metadata() {
    let d = temp::TempDir::new("sites").unwrap();
    let (venv, user) = (d.path().join("venv"), d.path().join("user"));
    let put = |p: std::path::PathBuf, text: &str| {
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, text).unwrap();
    };
    put(
        venv.join("pip-26.2.2.dist-info/METADATA"),
        "Metadata-Version: 2.1\nName: pip\nVersion: 26.2.2\n\nVersion: 0 (body)\n",
    );
    put(venv.join("Jinja2-3.1.4.dist-info/METADATA"), "Name: Jinja2\nVersion: 3.1.4\n");
    put(venv.join("old.egg-info/PKG-INFO"), "Name: old\nVersion: 0.1\n");
    put(venv.join("legacy-1.0-py3.9.egg-info"), "Name: legacy\nVersion: 1.0\n");
    put(venv.join("broken.dist-info/METADATA"), "Name: broken\n");
    std::fs::create_dir_all(venv.join("half-1.0.dist-info")).unwrap();
    put(venv.join("review_hook.pth"), "import os; os.system('never run')\n");
    put(user.join("jinja2-2.0.dist-info/METADATA"), "Name: jinja2\nVersion: 2.0\n");
    let sites = [venv.display().to_string(), user.display().to_string(), "/nonexistent".into()];
    let (got, gaps) = installed(&sites);
    assert_eq!(
        got,
        [
            ("Jinja2".to_string(), "3.1.4".to_string()),
            ("legacy".into(), "1.0".into()),
            ("old".into(), "0.1".into()),
            ("pip".into(), "26.2.2".into())
        ],
        "the first of a name on the path wins; nothing without a version"
    );
    assert_eq!(gaps.len(), 2, "metadata without a version, and a dist-info without metadata: {gaps:?}");
    let gaps: Vec<String> = gaps.iter().map(|g| g.replace('\\', "/")).collect();
    assert!(gaps[0].contains("broken.dist-info/METADATA: no Version"), "{gaps:?}");
    assert!(gaps[1].contains("half-1.0.dist-info/METADATA"), "{gaps:?}");
}

/// The probe lists the base interpreter's site-packages for a venv made
/// with `--system-site-packages`, and not otherwise, on every Python
/// here (from 3.14 a venv is `sys.prefix` even under `-S`). A Windows
/// venv keeps its interpreter under `Scripts\` and its site under
/// `Lib\`; the machine inventory doesn't run there yet (#11).
#[test]
#[cfg(unix)]
fn the_probe_lists_the_sites_a_venv_inherits() {
    let d = temp::TempDir::new("venvs").unwrap();
    let mut pythons: Vec<String> = which("python3").into_iter().map(|p| p.display().to_string()).collect();
    pythons.extend(
        ["python3.12", "python3.13", "python3.14", "python3.15"]
            .iter()
            .filter_map(|n| which(n))
            .map(|p| p.display().to_string()),
    );
    let sites_of = |py: &str| -> Vec<String> {
        let raw = sh(&[py, "-I", "-S", "-c", PY_INFO], 30);
        let info = json_in(raw.trim().lines().last().unwrap_or(""), '{', '}').unwrap_or(Value::Null);
        crate::utils::json::strs_at(&info, "sites")
    };
    for (i, py) in pythons.iter().enumerate() {
        // The user site first, then the interpreter's own.
        let base: Vec<String> = sites_of(py).into_iter().skip(1).collect();
        if base.is_empty() {
            continue;
        }
        for (flag, inherits) in [("--system-site-packages", true), ("--without-pip", false)] {
            let venv = d.path().join(format!("{i}{flag}"));
            let made = sh(&[py, "-m", "venv", "--without-pip", flag, &venv.display().to_string()], 60);
            let vpy = venv.join("bin/python3");
            if !vpy.exists() {
                panic!("{py} -m venv {flag}: {made}");
            }
            let sites = sites_of(&vpy.display().to_string());
            let own = format!("{i}{flag}/lib/python"); // the probe may resolve the temp dir's symlink
            assert!(sites.iter().any(|s| s.contains(&own)), "{py} {flag}: no venv site in {sites:?}");
            let has_base = base.iter().any(|b| sites.contains(b));
            assert_eq!(has_base, inherits, "{py} {flag}: base {base:?}, venv sites {sites:?}");
        }
    }
}

#[test]
fn gem_and_cargo_lines() {
    let gem = Regex::new(r"^(\S+) \((?:default: )?([^,)\s]+)");
    let m = gem.match_start("json (default: 2.7.2, 2.6.1)").unwrap();
    assert_eq!((m.get(1), m.get(2)), ("json", "2.7.2"));
    let cargo = Regex::new(r"(\S+) (\S+) \(registry\+");
    let m = cargo.match_start("ripgrep 14.1.1 (registry+https://github.com/rust-lang/crates.io-index)").unwrap();
    assert_eq!((m.get(1), m.get(2)), ("ripgrep", "14.1.1"));
}

#[test]
fn json_strings_of_a_value() {
    let v = serde_json::json!({"s": "x", "n": null, "i": 3});
    assert_eq!(str_of(&v, "s"), "x");
    assert_eq!(str_of(&v, "n"), "");
    assert_eq!(str_of(&v, "missing"), "");
    assert_eq!(str_of(&v, "i"), "3");
}

/// An executable script at `dir/name` answering by its first arguments.
#[cfg(unix)]
fn script(dir: &Path, name: &str, body: &str) -> String {
    use std::os::unix::fs::PermissionsExt;
    let p = dir.join(name);
    std::fs::write(&p, format!("#!/bin/sh\n{body}")).unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
    files::realpath(&p.display().to_string()) // the probes resolve symlinks (/var on macOS)
}

/// The probe's JSON for each interpreter becomes a runtime and its
/// packages; interpreters that resolve to the same file are one; a
/// probe that fails is skipped; what couldn't be read is reported.
#[cfg(unix)]
#[test]
fn pythons_from_probe_answers() {
    let home = files::test_home();
    let d = temp::TempDir::new("pyprobe").unwrap();
    let site = d.path().join("site-packages");
    std::fs::create_dir_all(site.join("requests-2.32.0.dist-info")).unwrap();
    std::fs::write(site.join("requests-2.32.0.dist-info/METADATA"), "Name: requests\nVersion: 2.32.0\n").unwrap();
    std::fs::create_dir_all(site.join("pip-25.0.dist-info")).unwrap();
    std::fs::write(site.join("pip-25.0.dist-info/METADATA"), "Name: pip\nVersion: 25.0\n").unwrap();
    std::fs::create_dir_all(site.join("half-1.dist-info")).unwrap();
    let (plain, managed, uv) = ("/x/bin/python3", "/usr/bin/python3.13", "/x/uv/python/cpython-3.13/bin/python3");
    let info = |exe: &str, managed: bool| {
        format!(
            "warning\n{{\"v\": \"3.13.2\", \"exe\": \"{exe}\", \"sites\": [\"{}\"], \"managed\": {managed}}}",
            site.display()
        )
    };
    let probe = move |shown: &str| match shown {
        "/x/bin/python3" => info("/x/bin/python3.13", false),
        "/x/bin/python3.13" => info("/x/bin/python3.13", false),
        "/usr/bin/python3.13" => info("/usr/bin/python3.13", true),
        "/x/uv/python/cpython-3.13/bin/python3" => info("/x/uv/python/cpython-3.13/bin/python3", true),
        _ => "Traceback: boom\n".to_string(),
    };
    let found: Vec<(String, String)> = [plain, "/x/bin/python3.13", managed, uv, "/nowhere/python3"]
        .iter()
        .map(|p| (p.to_string(), p.to_string()))
        .collect();
    let (got, unread) = pythons_from(found, &probe, &|_| "");
    let runtimes: Vec<&str> = got.iter().filter(|c| c.kind == "runtime").map(|c| c.path.as_str()).collect();
    assert_eq!(runtimes, [plain, managed, uv], "the second path to the same interpreter is skipped");
    let rt = &got[0];
    assert_eq!((rt.name.as_str(), rt.version.as_str()), ("python", "3.13.2"));
    assert_eq!(rt.osv, Some(("GIT".into(), github("python/cpython"), "v3.13.2".into())));
    assert_eq!(rt.eol, Some(("python".into(), "3.13".into())));
    let pkgs = |py: &str| -> Vec<(String, String, String, bool)> {
        got.iter()
            .filter(|c| c.path == py && c.kind != "runtime")
            .map(|c| (c.kind.clone(), c.name.clone(), c.fix.clone(), c.auto))
            .collect()
    };
    assert_eq!(
        pkgs(plain),
        [
            (
                "pkgmgr".to_string(),
                "pip".to_string(),
                format!("{plain} -m pip install --upgrade 'pip>={{safe}}'"),
                true
            ),
            (
                "package".into(),
                "pip:requests".into(),
                format!("{plain} -m pip install --upgrade 'requests>={{safe}}'"),
                true
            ),
        ]
    );
    assert_eq!(
        pkgs(managed)[1],
        (
            "package".into(),
            "pip:requests".into(),
            format!("Upgrade requests through the package manager that owns {managed}"),
            false
        )
    );
    let (uv_fix, uv_auto) = updater(uv, "python");
    assert_eq!(pkgs(uv)[0], ("pkgmgr".into(), "pip".into(), uv_fix, uv_auto), "uv's pip comes with its Python");
    assert_eq!(unread.len(), 3, "{unread:?}");
    assert!(unread.iter().all(|(py, gaps)| gaps.len() == 1 && gaps[0].contains("half-1.dist-info") && !py.is_empty()));
    drop(home);
}

/// The real interpreters on this machine, probed for real: every
/// runtime has a version, and nothing is listed twice.
#[test]
fn pythons_on_this_machine_are_consistent() {
    let (got, _) = pythons();
    let runtimes: Vec<&Component> = got.iter().filter(|c| c.kind == "runtime").collect();
    assert!(runtimes.iter().all(|c| c.name == "python" && !c.version.is_empty()));
    let mut paths: Vec<&str> = runtimes.iter().map(|c| c.path.as_str()).collect();
    paths.dedup();
    assert_eq!(paths.len(), runtimes.len());
}

#[cfg(unix)]
#[test]
fn npm_globals_from_the_root_or_npm_ls() {
    let bin = temp::TempDir::new("nodebin").unwrap();
    let root = temp::TempDir::new("npmroot2").unwrap();
    for (dir, json) in [
        ("npm", r#"{"name": "npm", "version": "11.1.0"}"#),
        ("corepack", r#"{"version": "0.30.0"}"#),
        ("left-pad", r#"{"version": "1.3.0"}"#),
        ("broken", r#"{"name": "broken"}"#),
    ] {
        std::fs::create_dir_all(root.path().join(dir)).unwrap();
        std::fs::write(root.path().join(dir).join("package.json"), json).unwrap();
    }
    let node = script(bin.path(), "node", "echo v22.0.0\n");
    let n = Component::new("runtime", "node", "22.0.0", &node);
    assert!(npm_globals(&n).is_empty(), "no npm beside node");
    let npm = script(bin.path(), "npm", &format!("case \"$1\" in root) echo \"{}\";; esac\n", root.path().display()));
    let got = node_packages(&[n.clone(), Component::new("runtime", "ruby", "3", "/x")]);
    let names: Vec<(&str, &str, &str)> =
        got.iter().map(|c| (c.kind.as_str(), c.name.as_str(), c.version.as_str())).collect();
    assert_eq!(
        names,
        [("pkgmgr", "npm", "11.1.0"), ("pkgmgr", "corepack", "0.30.0"), ("package", "npm:left-pad", "1.3.0")]
    );
    assert_eq!(got[2].osv, Some(("npm".into(), "left-pad".into(), "1.3.0".into())));
    assert_eq!(got[2].fix, format!("{npm} install -g left-pad@{{safe}}"));
    assert!(got[2].auto && got[2].path == npm);
    // No usable root: `npm ls -g --json`, with npm's own version asked separately.
    let ls = r#"{"dependencies": {"typescript": {"version": "5.9.3"}, "odd": {}}}"#;
    script(
        bin.path(),
        "npm",
        &format!("case \"$1\" in root) echo 'npm warn nothing';; ls) echo '{ls}';; --version) echo 11.2.0;; esac\n"),
    );
    let got = npm_globals(&n);
    let names: Vec<(&str, &str)> = got.iter().map(|c| (c.name.as_str(), c.version.as_str())).collect();
    assert_eq!(names, [("npm:typescript", "5.9.3"), ("npm", "11.2.0")]);
    script(
        bin.path(),
        "npm",
        "case \"$1\" in ls) echo '{\"dependencies\": {\"npm\": {\"version\": \"11.3.0\"}}}';; esac\n",
    );
    let got = npm_globals(&n);
    assert_eq!(got.len(), 1);
    assert_eq!((got[0].kind.as_str(), got[0].version.as_str()), ("pkgmgr", "11.3.0"));
}

#[test]
fn cargo_installs_from_crates2_json() {
    let home = files::test_home();
    let cargo = files::home().join(".cargo");
    assert!(cargo_installs_in(&cargo).is_empty(), "no .crates2.json yet");
    std::fs::create_dir_all(&cargo).unwrap();
    std::fs::write(
        cargo.join(".crates2.json"),
        r#"{"installs": {
                "ripgrep 14.1.1 (registry+https://github.com/rust-lang/crates.io-index)": {"bins": ["rg"]},
                "mine 0.1.0 (path+file:///x/mine)": {"bins": ["mine"]},
                "tool 2.0.0 (git+https://github.com/x/tool#abc)": {"bins": ["tool"]}
            }}"#,
    )
    .unwrap();
    let got = cargo_installs_in(&cargo);
    assert_eq!(got.len(), 1, "only registry installs have a version to check: {got:?}");
    let c = &got[0];
    assert_eq!((c.kind.as_str(), c.name.as_str(), c.version.as_str()), ("package", "cargo:ripgrep", "14.1.1"));
    assert_eq!(c.osv, Some(("crates.io".into(), "ripgrep".into(), "14.1.1".into())));
    assert_eq!(c.fix, "cargo install --locked ripgrep@{safe}");
    assert!(c.auto && c.path == cargo.join(".crates2.json").display().to_string());
    std::fs::write(cargo.join(".crates2.json"), "{}").unwrap();
    assert!(cargo_installs_in(&cargo).is_empty());
    // The real cargo home: $CARGO_HOME when set, else ~/.cargo (the temp home here).
    let real = cargo_installs();
    if std::env::var("CARGO_HOME").is_ok_and(|h| !h.is_empty()) {
        assert!(real.iter().all(|c| c.name.starts_with("cargo:")));
    } else {
        assert!(real.is_empty());
    }
    drop(home);
}

#[test]
fn pipx_venvs_from_the_listing() {
    let listing = r#"{"pipx_spec_version": "0.1", "venvs": {
            "black": {"metadata": {"main_package": {"package": "black", "package_version": "24.1.0"}}},
            "hatch": {"metadata": {"main_package": {"package_version": "1.9.0"}}},
            "odd": {"metadata": {"main_package": {"package": "odd"}}},
            "none": {}
        }}"#;
    let got = pipx_from("/opt/pipx", listing);
    let names: Vec<(&str, &str)> = got.iter().map(|c| (c.name.as_str(), c.version.as_str())).collect();
    assert_eq!(names, [("pipx:black", "24.1.0"), ("pipx:hatch", "1.9.0")]);
    assert_eq!(got[0].osv, Some(("PyPI".into(), "black".into(), "24.1.0".into())));
    assert_eq!(
        got[1].osv,
        Some(("PyPI".into(), "hatch".into(), "1.9.0".into())),
        "the venv's name when the package isn't given"
    );
    assert_eq!(got[0].fix, "/opt/pipx upgrade black");
    assert!(got[0].auto && got[0].path == "/opt/pipx");
    assert!(pipx_from("/opt/pipx", "not json").is_empty());
    // Whatever this machine has (nothing in CI).
    assert!(pipx_packages().iter().all(|c| c.name.starts_with("pipx:")));
}

#[cfg(unix)]
#[test]
fn gems_of_each_ruby() {
    let bin = temp::TempDir::new("rubybin").unwrap();
    let ruby = script(bin.path(), "ruby", "echo ruby 3.3.0\n");
    let r = Component::new("runtime", "ruby", "3.3.0", &ruby);
    let not_ruby = Component::new("runtime", "node", "22", &ruby);
    assert!(gems(&[r.clone(), not_ruby.clone()]).is_empty(), "no gem beside ruby");
    let gem = script(
        bin.path(),
        "gem",
        "echo '*** LOCAL GEMS ***'\necho\necho 'json (default: 2.7.2, 2.6.1)'\necho 'rake (13.2.1)'\necho 'bundler (2.5.6)'\necho\n",
    );
    let got = gems(&[r, not_ruby]);
    let names: Vec<(&str, &str)> = got.iter().map(|c| (c.name.as_str(), c.version.as_str())).collect();
    assert_eq!(names, [("gem:json", "2.7.2"), ("gem:rake", "13.2.1"), ("gem:bundler", "2.5.6")]);
    assert_eq!(got[1].osv, Some(("RubyGems".into(), "rake".into(), "13.2.1".into())));
    assert_eq!(got[1].fix, format!("{gem} update rake"));
    assert!(got[1].auto && got[1].path == gem);
}

/// Risk: the Python search listed `python3.*` in every PATH folder, a
/// left-out one (`~/Documents/bin`) included, which raises the macOS privacy
/// prompt for an unattended scan. Oracle: the names it finds. A `python3.99`
/// in the left-out folder is found when nothing is left out (the witness: the
/// folder is listed) and not when it is; the reachable folder's is.
#[cfg(unix)]
#[test]
fn the_python_search_does_not_list_a_left_out_folder() {
    let _home = crate::utils::files::test_home();
    let h = crate::utils::files::home();
    for d in ["Documents/bin/python3.99", "tools/bin/python3.98"] {
        std::fs::create_dir_all(h.join(d).parent().unwrap()).unwrap();
        std::fs::write(h.join(d), "").unwrap();
    }
    let path = std::env::join_paths([h.join("Documents/bin"), h.join("tools/bin")]).unwrap();
    let names = |path: &std::ffi::OsStr| python_names(&python_dirs(Some(path)));
    assert_eq!(names(&path), ["python3", "python3.98", "python3.99"]);
    let guard = crate::utils::privacy::leave_out(crate::utils::privacy::folders(&h, false), Vec::new());
    assert_eq!(names(&path), ["python3", "python3.98"]);
    drop(guard);
}

/// Risk: a `v` in the fix version reaches the package managers' commands
/// (`cargo install name@v1.2.3` is not a version requirement). Oracle: the
/// bare version in each of pip's, npm's and cargo's.
#[test]
fn package_fix_commands_name_the_fixed_version() {
    use crate::checks::fix_with;
    let template = |fix: &str| {
        let mut c = Component::new("package", "x", "1", "/p");
        c.fix = fix.into();
        c
    };
    for safe in ["1.2.3"] {
        for (fix, want) in [
            (
                "/x/bin/python3 -m pip install --upgrade 'requests>={safe}'",
                "/x/bin/python3 -m pip install --upgrade 'requests>=1.2.3'",
            ),
            ("/x/npm install -g left-pad@{safe}", "/x/npm install -g left-pad@1.2.3"),
            ("cargo install --locked ripgrep@{safe}", "cargo install --locked ripgrep@1.2.3"),
        ] {
            assert_eq!(fix_with(&template(fix), safe).0, want, "{fix} given {safe}");
        }
    }
}

/// Risk: the interpreter shown is a version-manager shim that starts a
/// different Python at fix time than at scan time, so the `managed` answer
/// and the pip command describe two interpreters. Oracle: the probe answers
/// as a different existing interpreter (`exe`); the package fix must start
/// with that path, never the shim, and a managed answer yields no pip command.
#[cfg(unix)]
#[test]
fn pip_fix_names_the_probed_interpreter_not_the_shim() {
    let _home = files::test_home();
    let d = temp::TempDir::new("pyshim").unwrap();
    let site = d.path().join("site-packages");
    std::fs::create_dir_all(site.join("requests-2.32.0.dist-info")).unwrap();
    std::fs::write(site.join("requests-2.32.0.dist-info/METADATA"), "Name: requests\nVersion: 2.32.0\n").unwrap();
    let probed = d.path().join("real-python3.9");
    std::fs::write(&probed, "").unwrap();
    let shim = "/x/mise/shims/python3";
    let probed_s = probed.display().to_string();
    for managed in [false, true] {
        let json = format!(
            "{{\"v\": \"3.9.6\", \"exe\": \"{probed_s}\", \"sites\": [\"{}\"], \"managed\": {managed}}}",
            site.display()
        );
        let probe = move |_: &str| json.clone();
        let (got, _) = pythons_from(vec![(shim.to_string(), "/x/mise/bin/mise".to_string())], &probe, &|_| "");
        let pkg = got.iter().find(|c| c.name == "pip:requests").expect("requests listed");
        assert_eq!(pkg.path, shim, "the shown location keeps its identity");
        if managed {
            assert!(!pkg.auto && !pkg.fix.contains("-m pip install"), "{}", pkg.fix);
        } else {
            assert!(pkg.auto);
            assert!(
                pkg.fix.starts_with(&format!("{} -m pip install", files::realpath(&probed_s)))
                    || pkg.fix.starts_with(&format!("{probed_s} -m pip install")),
                "the fix must start with the probed interpreter, got {}",
                pkg.fix
            );
            assert!(!pkg.fix.contains(shim), "{}", pkg.fix);
        }
    }
}

/// Shared setup for the shim tests: a probe that answers for a real file
/// `exe` with one package in its site folder.
#[cfg(unix)]
fn shim_probe(d: &temp::TempDir, exe: &std::path::Path) -> impl Fn(&str) -> String + Sync {
    let site = d.path().join("site-packages");
    std::fs::create_dir_all(site.join("requests-2.32.0.dist-info")).unwrap();
    std::fs::write(site.join("requests-2.32.0.dist-info/METADATA"), "Name: requests\nVersion: 2.32.0\n").unwrap();
    std::fs::write(exe, "").unwrap();
    let json = format!(
        "{{\"v\": \"3.9.6\", \"exe\": \"{}\", \"sites\": [\"{}\"], \"managed\": false}}",
        exe.display(),
        site.display()
    );
    move |_: &str| json.clone()
}

/// A fake interpreter for the user-site tests: a real file `exe` (the probe
/// checks it exists), a system site holding `sysdist`, a user site holding
/// `userdist` (not created when `userdist` is None) and the probe's JSON.
#[cfg(unix)]
struct FakePython {
    exe: std::path::PathBuf,
    json: String,
}

#[cfg(unix)]
fn fake_python(d: &std::path::Path, name: &str, user: &std::path::Path, managed: bool, sys: &[&str]) -> FakePython {
    let system = d.join(format!("{name}-system-site"));
    std::fs::create_dir_all(&system).unwrap();
    for dist in sys {
        std::fs::create_dir_all(system.join(format!("{dist}-1.0.dist-info"))).unwrap();
        std::fs::write(system.join(format!("{dist}-1.0.dist-info/METADATA")), format!("Name: {dist}\nVersion: 1.0\n"))
            .unwrap();
    }
    // Installed as a real one is, `<prefix>/bin/python3.N`, so the layout
    // gives its release line; a managed one carries the PEP 668 marker.
    let line = crate::utils::re::Regex::new(r"3\.\d+").search(name).unwrap().get(0).to_string();
    let prefix = d.join(name);
    std::fs::create_dir_all(prefix.join("bin")).unwrap();
    if managed {
        std::fs::create_dir_all(prefix.join(format!("lib/python{line}"))).unwrap();
        std::fs::write(prefix.join(format!("lib/python{line}/EXTERNALLY-MANAGED")), "").unwrap();
    }
    let exe = prefix.join(format!("bin/python{line}"));
    std::fs::write(&exe, "").unwrap();
    let json = format!(
        "{{\"v\": \"3.9.6\", \"exe\": \"{}\", \"user\": \"{}\", \"sites\": [\"{}\", \"{}\"], \"managed\": {managed}}}",
        exe.display(),
        user.display(),
        user.display(),
        system.display()
    );
    FakePython { exe, json }
}

/// Where `pip install --user` puts packages for a non-framework Python of
/// `line` under the test's home.
#[cfg(unix)]
fn standard_user_site(line: &str) -> std::path::PathBuf {
    files::home().join(format!(".local/lib/python{line}/site-packages"))
}

/// One distribution in a user site folder, created on demand.
#[cfg(unix)]
fn put_dist(site: &std::path::Path, name: &str) {
    std::fs::create_dir_all(site.join(format!("{name}-2.0.dist-info"))).unwrap();
    std::fs::write(site.join(format!("{name}-2.0.dist-info/METADATA")), format!("Name: {name}\nVersion: 2.0\n"))
        .unwrap();
}

/// A probe answering each interpreter's shown path with its fake JSON.
#[cfg(unix)]
fn fake_probe(pys: &[&FakePython]) -> impl Fn(&str) -> String + Sync {
    let table: Vec<(String, String)> = pys.iter().map(|p| (p.exe.display().to_string(), p.json.clone())).collect();
    move |shown: &str| table.iter().find(|(e, _)| e == shown).map(|(_, j)| j.clone()).unwrap_or_default()
}

/// `vouched` for exactly the interpreters named in `owned` (real paths).
#[cfg(unix)]
fn vouching(owned: &[&FakePython]) -> impl Fn(&str) -> &'static str {
    let reals: Vec<String> = owned.iter().map(|p| files::realpath(&p.exe.display().to_string())).collect();
    move |p: &str| if reals.iter().any(|r| r == p) { "os" } else { "" }
}

#[cfg(unix)]
fn found_of(pys: &[&FakePython]) -> Vec<(String, String)> {
    pys.iter().map(|p| (p.exe.display().to_string(), files::realpath(&p.exe.display().to_string()))).collect()
}

/// Risk: an interpreter the OS vouches for is dropped whole, so what a person
/// installed with `pip install --user` (nobody else updates it) is never
/// scanned; or the opposite, its system site packages (the OS updates those)
/// are offered pip fixes. Oracle: the fixture holds one distribution in the
/// user site and one in the system site; exactly the user-site one is
/// reported, with no runtime, and its fix names the probed exe, carries
/// `--user` and runs unattended.
#[cfg(unix)]
#[test]
fn vouched_unmanaged_python_reports_only_its_user_site() {
    let _home = files::test_home();
    let d = temp::TempDir::new("pyuser").unwrap();
    let user = standard_user_site("3.9");
    put_dist(&user, "requests");
    let py = fake_python(d.path(), "python3.9", &user, false, &["setuptools"]);
    let (got, unread) = pythons_from(found_of(&[&py]), &fake_probe(&[&py]), &vouching(&[&py]));
    let names: Vec<&str> = got.iter().map(|c| c.name.as_str()).collect();
    assert_eq!(names, ["pip:requests"], "no runtime, no system site package");
    let c = &got[0];
    assert_eq!(c.path, py.exe.display().to_string());
    let runs = files::realpath(&py.exe.display().to_string());
    assert!(c.fix.starts_with(&format!("{runs} -m pip install --user --upgrade ")), "{}", c.fix);
    assert!(c.fix.contains(" -m pip install --user --upgrade "), "{}", c.fix);
    assert!(c.auto);
    assert!(unread.is_empty());
}

/// Risk: a PEP 668 Python gets an unattended pip command that fails, or one
/// that overrides the protection. Oracle: the user-site package is reported,
/// not unattended, the text mentions `--user` and never the override flag;
/// `pip` itself in the user site follows the same rule.
#[cfg(unix)]
#[test]
fn vouched_managed_python_reports_user_site_without_a_command_or_override() {
    let _home = files::test_home();
    let d = temp::TempDir::new("pymanaged").unwrap();
    let user = standard_user_site("3.12");
    put_dist(&user, "requests");
    put_dist(&user, "pip");
    let py = fake_python(d.path(), "python3.12", &user, true, &["setuptools"]);
    let (got, _) = pythons_from(found_of(&[&py]), &fake_probe(&[&py]), &vouching(&[&py]));
    let names: Vec<&str> = got.iter().map(|c| c.name.as_str()).collect();
    assert_eq!(names, ["pip", "pip:requests"]);
    for c in &got {
        assert!(!c.auto, "{}", c.fix);
        assert!(c.fix.contains("--user"), "{}", c.fix);
        assert!(!c.fix.contains("break-system-packages"), "{}", c.fix);
        assert!(c.fix.contains("externally managed"), "{}", c.fix);
    }
}

/// Risk: an interpreter whose user site was never created is probed further
/// or invents findings. Oracle: nothing is reported, not even a gap.
#[cfg(unix)]
#[test]
fn vouched_python_without_a_user_site_reports_nothing() {
    let _home = files::test_home();
    let d = temp::TempDir::new("pynouser").unwrap();
    let py = fake_python(d.path(), "python3.9", &d.path().join("no-such-user-site"), false, &["setuptools"]);
    let (got, unread) = pythons_from(found_of(&[&py]), &fake_probe(&[&py]), &vouching(&[&py]));
    assert!(got.is_empty() && unread.is_empty(), "{:?}", got.iter().map(|c| &c.name).collect::<Vec<_>>());
}

/// Risk: one user site read by two interpreters yields the same dist-info
/// directory as two findings (two fixes for one package), or the finding
/// goes to the vouched-for interpreter when an unvouched one already reports
/// the site. Oracle: the shared package is listed once; with one of each, by
/// the unvouched interpreter, with its runtime, wherever it comes in the list;
/// with two vouched-for, by the first.
#[cfg(unix)]
#[test]
fn a_shared_user_site_is_reported_once() {
    let _home = files::test_home();
    let d = temp::TempDir::new("pyshared").unwrap();
    let user = standard_user_site("3.14");
    put_dist(&user, "requests");
    let a = fake_python(d.path(), "python3.14-a", &user, false, &[]);
    let b = fake_python(d.path(), "python3.14-b", &user, false, &[]);
    let listed = |got: &[Component]| -> Vec<(String, String)> {
        got.iter().filter(|c| c.name == "pip:requests").map(|c| (c.path.clone(), c.fix.clone())).collect()
    };
    for order in [[&a, &b], [&b, &a]] {
        // `a` vouched for, `b` not: `b` keeps it, and its fix is the plain one.
        let (got, _) = pythons_from(found_of(&order), &fake_probe(&[&a, &b]), &vouching(&[&a]));
        let l = listed(&got);
        assert_eq!(l.len(), 1, "{l:?}");
        assert_eq!(l[0].0, b.exe.display().to_string());
        assert!(!l[0].1.contains("--user"), "an unvouched interpreter's fix is unchanged: {}", l[0].1);
        assert!(got.iter().any(|c| c.kind == "runtime" && c.path == b.exe.display().to_string()));
    }
    // both vouched for: the first one reads it.
    let (got, _) = pythons_from(found_of(&[&a, &b]), &fake_probe(&[&a, &b]), &vouching(&[&a, &b]));
    let l = listed(&got);
    assert_eq!(l.len(), 1, "{l:?}");
    assert_eq!(l[0].0, a.exe.display().to_string());
}

/// Risk: the new rule leaks into interpreters nobody vouches for. Oracle: an
/// unvouched interpreter reports its runtime, the user site and the system
/// site packages, with the plain `-m pip install --upgrade` fix (no `--user`).
#[cfg(unix)]
#[test]
fn an_unvouched_python_reports_user_and_system_sites_as_before() {
    let _home = files::test_home();
    let d = temp::TempDir::new("pyplain").unwrap();
    let user = d.path().join("user-site");
    put_dist(&user, "requests");
    let py = fake_python(d.path(), "python3.11", &user, false, &["setuptools"]);
    let (got, _) = pythons_from(found_of(&[&py]), &fake_probe(&[&py]), &vouching(&[]));
    let names: Vec<&str> = got.iter().map(|c| c.name.as_str()).collect();
    assert_eq!(names, ["python", "pip:requests", "pip:setuptools"]);
    for c in got.iter().filter(|c| c.kind == "package") {
        assert_eq!(c.fix, format!("{} -m pip install --upgrade '{}>={{safe}}'", py.exe.display(), &c.name[4..]));
        assert!(c.auto);
    }
}

/// Risk: a shim to a vouched-for interpreter is listed whole (runtime and
/// system packages), or dropped whole so its user-site packages vanish.
/// Oracle: the outcome equals the directly found one: no runtime, no system
/// package, the user-site package once, shown at the shim, fixed through the
/// probed exe; the stand-in `vouched` answers for the probed real path only.
#[cfg(unix)]
#[test]
fn shim_to_a_vouched_interpreter_keeps_only_its_user_site_packages() {
    let _home = files::test_home();
    let d = temp::TempDir::new("pyvouched").unwrap();
    let user = d.path().join("user-site");
    put_dist(&user, "requests");
    let py = fake_python(d.path(), "vouched-python3.9", &user, false, &["setuptools"]);
    let shim = "/x/mise/shims/python3".to_string();
    let found = vec![(shim.clone(), "/x/mise/bin/mise".to_string())];
    let (got, unread) = pythons_from(found, &fake_probe_for_any(&py), &vouching(&[&py]));
    let names: Vec<&str> = got.iter().map(|c| c.name.as_str()).collect();
    assert_eq!(names, ["pip:requests"]);
    assert_eq!(got[0].path, shim);
    assert!(got[0].fix.starts_with(&format!("{} -m pip install --user", py.exe.display())), "{}", got[0].fix);
    assert!(unread.is_empty());
}

#[cfg(unix)]
fn fake_probe_for_any(py: &FakePython) -> impl Fn(&str) -> String + Sync {
    let json = py.json.clone();
    move |_: &str| json.clone()
}

/// Risk: the new filter drops too much, hiding a shim whose interpreter
/// nobody vouches for. Oracle: that shim is still listed with its runtime and
/// its package, as before.
#[cfg(unix)]
#[test]
fn shim_to_an_unvouched_interpreter_is_still_listed() {
    let _home = files::test_home();
    let d = temp::TempDir::new("pyunvouched").unwrap();
    let probed = d.path().join("own-python3.12");
    let probe = shim_probe(&d, &probed);
    let shim = "/x/mise/shims/python3".to_string();
    let (got, _) = pythons_from(vec![(shim.clone(), "/x/mise/bin/mise".to_string())], &probe, &|_| "");
    assert!(got.iter().any(|c| c.kind == "runtime" && c.path == shim));
    assert!(got.iter().any(|c| c.name == "pip:requests"));
}

/// Risk: the end-of-life downgrade of pip fixes never fires because the
/// packages do not carry their interpreter's release line. Oracle: the
/// probed version, for a vouched-for interpreter and one nobody vouches for.
#[test]
fn pip_packages_carry_their_interpreters_release_line() {
    let home = temp::TempDir::new("pyline").unwrap();
    let site = home.path().join("site-packages");
    std::fs::create_dir_all(site.join("requests-2.32.0.dist-info")).unwrap();
    std::fs::write(site.join("requests-2.32.0.dist-info/METADATA"), "Name: requests\nVersion: 2.32.0\n").unwrap();
    // Built with a JSON encoder: a Windows site path carries backslashes,
    // which hand-written JSON would leave as invalid escapes.
    let reply = serde_json::json!({
        "v": "3.9.6",
        "exe": "/x/bin/python3.9",
        "sites": [site.display().to_string()],
        "managed": false
    })
    .to_string();
    let probe = |_: &str| reply.clone();
    let found = vec![("/x/bin/python3".to_string(), "/x/bin/python3".to_string())];
    let (got, _) = pythons_from(found, &probe, &|_| "");
    let lines: Vec<(&str, Option<&String>)> =
        got.iter().filter(|c| c.kind != "runtime").map(|c| (c.name.as_str(), c.extra.get(PY_LINE))).collect();
    assert_eq!(lines, [("pip:requests", Some(&"3.9".to_string()))]);
}

/// Risk: a scan runs an interpreter the OS or a package manager vouches for
/// (on a Mac without the Command Line Tools `/usr/bin/python3` opens the
/// install dialog, scheduled scans included). Oracle: a probe that panics
/// when asked about it; the user-site package is still reported, read from
/// the install layout and the standard user site.
#[cfg(unix)]
#[test]
fn a_vouched_python_is_never_run() {
    let _home = files::test_home();
    let d = temp::TempDir::new("pynorun").unwrap();
    let user = standard_user_site("3.9");
    put_dist(&user, "requests");
    let py = fake_python(d.path(), "python3.9", &user, false, &[]);
    let exe = py.exe.display().to_string();
    let probe = move |shown: &str| -> String { panic!("ran the vouched-for {shown} ({exe})") };
    let (got, unread) = pythons_from(found_of(&[&py]), &probe, &vouching(&[&py]));
    let names: Vec<(&str, Option<&String>)> = got.iter().map(|c| (c.name.as_str(), c.extra.get(PY_LINE))).collect();
    assert_eq!(names, [("pip:requests", Some(&"3.9".to_string()))]);
    assert!(unread.is_empty());
}

/// Risk: a vouched-for interpreter whose version its layout does not show
/// is run after all, or its user site silently reads as empty. Oracle: no
/// probe, and one unchecked entry naming it.
#[cfg(unix)]
#[test]
fn a_vouched_python_of_unknown_version_is_unchecked_not_run() {
    let _home = files::test_home();
    let d = temp::TempDir::new("pyunknown").unwrap();
    let exe = d.path().join("odd/python");
    std::fs::create_dir_all(exe.parent().unwrap()).unwrap();
    std::fs::write(&exe, "").unwrap();
    let exe = exe.display().to_string();
    let found = vec![(exe.clone(), files::realpath(&exe))];
    let probe = |shown: &str| -> String { panic!("ran {shown}") };
    let (got, unread) = pythons_from(found, &probe, &|_| "os");
    assert!(got.is_empty());
    assert_eq!(unread.len(), 1, "{unread:?}");
    assert_eq!(unread[0].0, exe);
    assert!(unread[0].1[0].contains("does not run"), "{unread:?}");
}

/// Risk: an interpreter path with a space or a `'` makes the stored pip
/// fix split into other words when it runs (another program, or no command
/// at all). Oracle: the fix splits back into the interpreter path as the
/// first word, then `-m pip`, for a probed and a vouched-for one.
#[cfg(unix)]
#[test]
fn pip_fixes_quote_the_interpreter_path() {
    use crate::remediation::shlex_split;
    for odd in ["with space", "it's"] {
        let _home = files::test_home();
        let d = temp::TempDir::new("pyquote").unwrap();
        let root = d.path().join(odd);
        let user = standard_user_site("3.9");
        put_dist(&user, "requests");
        let py = fake_python(&root, "python3.9", &user, false, &["setuptools"]);
        for vouched in [false, true] {
            let owned: &[&FakePython] = if vouched { &[&py] } else { &[] };
            let (got, _) = pythons_from(found_of(&[&py]), &fake_probe(&[&py]), &vouching(owned));
            let pkg = got.iter().find(|c| c.name == "pip:requests").expect("requests listed");
            let words = shlex_split(&pkg.fix).unwrap_or_else(|| panic!("{odd}: does not split: {}", pkg.fix));
            let exe = py.exe.display().to_string();
            assert!(words[0] == exe || words[0] == files::realpath(&exe), "{odd}/{vouched}: {words:?}");
            assert_eq!(&words[1..3], ["-m", "pip"], "{odd}/{vouched}: {words:?}");
        }
    }
}
