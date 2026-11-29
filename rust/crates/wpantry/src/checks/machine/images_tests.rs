// SPDX-FileCopyrightText: Waffuru AI, Inc.
// SPDX-License-Identifier: MIT
use super::testing::{header, tar};
use super::*;

#[test]
fn reads_an_exported_debian_image() {
    let d = TempDir::new("untar").unwrap();
    let pax_name = "app/node_modules/x/package-lock.json";
    let pax_rec = format!("{} path={pax_name}\n", pax_name.len() + 9);
    let archive = tar(&[
        ("usr/lib/os-release", b'0', "", b"ID=debian\nVERSION_ID=\"12\"\n"),
        ("etc/os-release", b'2', "../usr/lib/os-release", b""),
        ("var/lib/dpkg/status", b'0', "", b"Package: libssl3\nStatus: install ok installed\nSource: openssl\nVersion: 3.0.11-1~deb12u2\n"),
        ("srv/app/Cargo.lock", b'0', "", b"version = 4\n[[package]]\nname = \"itoa\"\nversion = \"1.0.9\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n"),
        ("../escape/Cargo.lock", b'0', "", b"x"),
        ("etc/evil", b'2', "/../../outside", b""),
        ("pax", b'x', "", pax_rec.as_bytes()),
        ("ignored", b'0', "", b"{}"),
        ("usr/bin/tool", b'0', "", &[1, 2, 3]),
    ]);
    let t = d.path().join("rootfs.tar");
    std::fs::write(&t, archive).unwrap();
    let root = d.path().join("root");
    std::fs::create_dir_all(&root).unwrap();
    untar(&t, &root).unwrap();
    assert!(!d.path().join("escape").exists(), "paths outside the root are ignored");
    assert!(!root.join("app/node_modules").exists(), "dependency directories are pruned, as in a repo walk");
    assert!(!root.join("usr/bin/tool").exists(), "only the files the extractors read are kept");
    let (pkgs, gaps) = read_root(&root);
    let got: Vec<(String, String, String, String)> =
        pkgs.into_iter().map(|p| (p.ecosystem, p.name, p.version, p.source)).collect();
    assert_eq!(
        got,
        [
            ("Debian:12".into(), "openssl".into(), "3.0.11-1~deb12u2".into(), "/var/lib/dpkg/status".into()),
            ("crates.io".into(), "itoa".into(), "1.0.9".into(), "/srv/app/Cargo.lock".into()),
        ]
    );
    assert!(gaps.is_empty(), "{gaps:?}");
}

#[test]
fn the_kernel_in_an_image_is_the_hosts() {
    let pkg = |name: &str, source: &str| ImagePackage {
        ecosystem: "Debian:12".into(),
        name: name.into(),
        version: "6.1.176-1".into(),
        source: source.into(),
    };
    assert!(host_kernel(&pkg("linux", "/var/lib/dpkg/status")));
    assert!(!host_kernel(&pkg("libssh2", "/var/lib/dpkg/status")));
    assert!(!host_kernel(&pkg("linux", "/srv/app/package-lock.json")), "an npm package named linux is not the kernel");
}

#[test]
fn a_cut_short_export_is_an_error_not_an_empty_image() {
    let d = TempDir::new("untar").unwrap();
    let whole = tar(&[("var/lib/dpkg/status", b'0', "", b"Package: x\nStatus: install ok installed\nVersion: 1\n")]);
    for cut in [vec![65u8; 23], whole[..512].to_vec(), whole[..whole.len() - 1024].to_vec(), Vec::new()] {
        let t = d.path().join("cut.tar");
        std::fs::write(&t, &cut).unwrap();
        let root = d.path().join(format!("root{}", cut.len()));
        std::fs::create_dir_all(&root).unwrap();
        assert!(matches!(untar(&t, &root), Err(Error::Invalid(_))), "{} bytes", cut.len());
    }
}

/// Python keeps osv-scanner's result at `image:<id>` (`packages` is a
/// count there); Rust neither reads it nor trusts an entry of the wrong
/// shape under its own key.
#[test]
fn python_and_malformed_cache_entries_are_not_read_as_an_empty_image() {
    let d = TempDir::new("imgcache").unwrap();
    let c = Cache::open(Some(&d.path().join("w.db"))).unwrap();
    c.put_run("image:sha256:1", "sha256:1", &json!({"packages": 1, "vulnerable": []})).unwrap();
    let no_engine = Path::new("/nonexistent/docker");
    assert!(packages(&c, no_engine, "x", "sha256:1", false, true).is_err(), "offline, nothing of ours cached");
    c.put_run("image-packages:sha256:1", "sha256:1", &json!({"packages": 1})).unwrap();
    assert!(packages(&c, no_engine, "x", "sha256:1", false, true).is_err());
    assert!(packages(&c, no_engine, "x", "sha256:1", false, false).is_err(), "rereads, and can't");
}

/// Oracle: a wanted hard link may copy another file inside the image.
/// `..\canary.txt` and a drive-prefixed target must not copy the host
/// file that sits beside the extraction root. Runs on every OS; Windows
/// is where `root.join` used to leave the root.
#[test]
fn link_targets_cannot_import_a_host_file() {
    let d = TempDir::new("untar-escape").unwrap();
    let canary = d.path().join("canary.txt");
    std::fs::write(&canary, b"SECRET-CANARY-HOST-FILE").unwrap();
    let root = d.path().join("image");
    std::fs::create_dir_all(&root).unwrap();
    let lock = b"version = 4\n[[package]]\nname = \"itoa\"\nversion = \"1.0.9\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n";
    let drive = canary.to_string_lossy().replace('/', "\\");
    let back = r"..\canary.txt";
    let mut entries: Vec<(&str, u8, &str, &[u8])> = vec![
        ("data/Cargo.lock", b'0', "", lock),
        ("app/Cargo.lock", b'1', "data/Cargo.lock", b""),
        ("posix/Cargo.lock", b'1', "../canary.txt", b""),
        ("bad/Cargo.lock", b'1', back, b""),
        ("sym/Cargo.lock", b'2', back, b""),
    ];
    if drive.len() <= 100 {
        entries.push(("drive/Cargo.lock", b'1', drive.as_str(), b""));
    }
    let t = d.path().join("rootfs.tar");
    std::fs::write(&t, tar(&entries)).unwrap();
    untar(&t, &root).unwrap();
    assert_eq!(std::fs::read(root.join("app/Cargo.lock")).unwrap(), lock, "an internal hard link is kept");
    assert_eq!(std::fs::read(&canary).unwrap(), b"SECRET-CANARY-HOST-FILE");
    for rel in ["posix/Cargo.lock", "bad/Cargo.lock", "sym/Cargo.lock", "drive/Cargo.lock"] {
        let body = std::fs::read(root.join(rel)).unwrap_or_default();
        assert!(
            !body.windows(b"SECRET-CANARY-HOST-FILE".len()).any(|w| w == b"SECRET-CANARY-HOST-FILE"),
            "{rel} imported the host file: {body:?}"
        );
    }
}

/// The rarer header shapes: a ustar prefix, GNU long names and links,
/// a pax linkpath, a base-256 size, a hard link and an absolute symlink
/// (both resolved inside the root), directories and other kinds skipped.
#[test]
fn long_names_links_and_other_kinds() {
    let d = TempDir::new("untar-shapes").unwrap();
    let status = b"Package: zlib1g\nStatus: install ok installed\nSource: zlib\nVersion: 1:1.2.13.dfsg-1\n";
    let rel = b"ID=debian\nVERSION_ID=\"12\"\n";
    let mut a = Vec::new();
    // ustar prefix + name; a directory entry first.
    a.extend(header("var/lib/dpkg", b'5', "", 0, ""));
    a.extend(header("status", b'0', "", status.len(), "var/lib/dpkg"));
    a.extend(status);
    a.extend(vec![0u8; 512 - status.len()]);
    // A GNU long name ('L') followed by the entry it names.
    let long = "usr/lib/os-release";
    a.extend(header("././@LongLink", b'L', "", long.len() + 1, ""));
    a.extend(long.as_bytes());
    a.extend(vec![0u8; 512 - long.len()]);
    a.extend(header("short", b'0', "", rel.len(), ""));
    a.extend(rel);
    a.extend(vec![0u8; 512 - rel.len()]);
    // A hard link to it, named with a `./` component in the middle.
    a.extend(header("etc/./os-release", b'1', "usr/lib/os-release", 0, ""));
    // A GNU long link ('K') naming an absolute symlink target.
    let target = "/usr/lib/os-release";
    a.extend(header("././@LongLink", b'K', "", target.len() + 1, ""));
    a.extend(target.as_bytes());
    a.extend(vec![0u8; 512 - target.len()]);
    a.extend(header("lib/apk/db/installed", b'2', "", 0, ""));
    // A pax linkpath for a symlink that escapes the root: dropped.
    let pax = "26 linkpath=../../outside\n";
    a.extend(header("pax", b'x', "", pax.len(), ""));
    a.extend(pax.as_bytes());
    a.extend(vec![0u8; 512 - pax.len()]);
    a.extend(header("srv/Cargo.lock", b'2', "", 0, ""));
    // A hard link to a file the archive doesn't hold: nothing to copy.
    a.extend(header("srv/package-lock.json", b'1', "missing/package-lock.json", 0, ""));
    // A base-256 size (the high bit set) on a file that isn't wanted.
    let mut big = header("usr/bin/tool", b'0', "", 0, "");
    big[124..136].copy_from_slice(&[0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3]);
    a.extend(big);
    a.extend([1, 2, 3]);
    a.extend(vec![0u8; 509]);
    a.extend([0u8; 1024]);
    let t = d.path().join("rootfs.tar");
    std::fs::write(&t, &a).unwrap();
    let root = d.path().join("root");
    std::fs::create_dir_all(&root).unwrap();
    untar(&t, &root).unwrap();
    assert_eq!(std::fs::read(root.join("var/lib/dpkg/status")).unwrap(), status, "the ustar prefix joins the name");
    assert_eq!(std::fs::read(root.join("usr/lib/os-release")).unwrap(), rel, "the long name wins over 'short'");
    assert_eq!(std::fs::read(root.join("etc/os-release")).unwrap(), rel, "a hard link is a copy");
    assert_eq!(std::fs::read(root.join("lib/apk/db/installed")).unwrap(), rel, "an absolute symlink, from the root");
    assert!(!root.join("srv/Cargo.lock").exists(), "a link out of the root is dropped");
    assert!(!root.join("srv/package-lock.json").exists(), "a link to nothing is nothing");
    assert!(!root.join("usr/bin/tool").exists() && !root.join("short").exists());
    assert!(!d.path().join("outside").exists());
    let (pkgs, gaps) = read_root(&root);
    assert_eq!(pkgs.len(), 1, "{pkgs:?}");
    assert_eq!((pkgs[0].name.as_str(), pkgs[0].version.as_str()), ("zlib", "1:1.2.13.dfsg-1"));
    assert!(gaps.is_empty(), "{gaps:?}");
}

#[test]
fn an_oversized_extension_header_is_refused() {
    let d = TempDir::new("untar-ext").unwrap();
    let mut a = Vec::new();
    a.extend(header("pax", b'x', "", (1 << 20) + 1, ""));
    a.extend([0u8; 1024]);
    let t = d.path().join("rootfs.tar");
    std::fs::write(&t, &a).unwrap();
    let err = untar(&t, d.path()).unwrap_err();
    assert!(matches!(&err, Error::Invalid(m) if m.contains("oversized")), "{err}");
}

/// What read_root can't read is a gap, named: an OS database without a
/// release OSV knows, a release without a database, a lockfile that
/// won't parse.
#[test]
fn what_cannot_be_read_is_a_named_gap() {
    let d = TempDir::new("root-empty").unwrap();
    assert_eq!(read_root(d.path()), (Vec::new(), Vec::new()), "an empty root: nothing, and no gap");
    let d = TempDir::new("root-gaps").unwrap();
    let root = d.path();
    std::fs::create_dir_all(root.join("var/lib/dpkg")).unwrap();
    std::fs::write(root.join("var/lib/dpkg/status"), "Package: x\nStatus: install ok installed\nVersion: 1\n").unwrap();
    let (pkgs, gaps) = read_root(root);
    assert!(pkgs.is_empty());
    assert_eq!(gaps.len(), 1, "{gaps:?}");
    assert!(gaps[0].starts_with("OS packages: "), "{gaps:?}");

    let d = TempDir::new("root-gaps").unwrap();
    let root = d.path();
    std::fs::create_dir_all(root.join("etc")).unwrap();
    std::fs::create_dir_all(root.join("app")).unwrap();
    std::fs::write(root.join("etc/os-release"), "ID=arch\n").unwrap();
    std::fs::write(root.join("app/Cargo.lock"), "[[package]\nname = \n").unwrap();
    let (pkgs, gaps) = read_root(root);
    assert!(pkgs.is_empty());
    assert_eq!(gaps.len(), 2, "{gaps:?}");
    assert!(gaps[0].contains("no dpkg or apk database (arch images"), "{gaps:?}");
    assert!(gaps[1].starts_with("/app/Cargo.lock: "), "{gaps:?}");
}

/// The engine's answers: an id (with or without its `sha256:` prefix); "not
/// here" only when the engine says there is no such image; any other failure
/// (a bare non-zero exit, text that isn't an id, a program that can't run)
/// is a failure, not an absence.
#[cfg(unix)]
#[test]
fn the_local_image_is_the_engines_answer() {
    let t = Duration::from_secs(5);
    let d = TempDir::new("image-id").unwrap();
    let engine = testing::engine(d.path());
    let ask = |engine: &Path| local_image(engine, "debian:12", t);
    assert_eq!(ask(&engine), Local::Pulled("sha256:0123456789abcdef0123456789abcdef".into()));
    std::fs::write(d.path().join("inspect.txt"), "WARNING: x\n0123456789abcdef\n").unwrap();
    assert_eq!(ask(&engine), Local::Pulled("0123456789abcdef".into()), "the last line");
    std::fs::write(d.path().join("inspect.txt"), "Error: no such image\n").unwrap();
    assert!(matches!(ask(&engine), Local::Failed(_)), "text that is not an id, from a successful inspect");
    std::fs::write(d.path().join("inspect.txt"), "sha256:0123456789abcdef0123456789abcdef\n").unwrap();
    std::fs::write(d.path().join("inspect.code"), "1").unwrap();
    assert_eq!(ask(&engine), Local::NotHere, "a failing inspect that says no such image; its stdout doesn't count");
    assert!(matches!(local_image(Path::new("/nonexistent/docker"), "debian:12", t), Local::Failed(_)));
    assert!(says_absent("Error response from daemon: No such image: x"));
    assert!(says_absent("Error: x: image not known"));
    assert!(!says_absent("Cannot connect to the Docker daemon") && !says_absent(""));
}

/// create, export, read, cache: the packages come from the export, the
/// container is removed afterwards (also when the export fails), and
/// the result is reused offline by image id.
#[cfg(unix)]
#[test]
fn packages_are_exported_through_the_engine_and_cached() {
    let d = TempDir::new("image-pkgs").unwrap();
    let engine = testing::engine(d.path());
    let archive = tar(&[
        ("etc/os-release", b'0', "", b"ID=alpine\nVERSION_ID=3.20.1\n"),
        ("lib/apk/db/installed", b'0', "", b"P:musl\nV:1.2.5-r0\n\nP:busybox\nV:1.36.1-r29\n\n"),
    ]);
    std::fs::write(d.path().join("rootfs.tar"), archive).unwrap();
    let c = Cache::open(Some(&d.path().join("w.db"))).unwrap();
    let (pkgs, gaps) = packages(&c, &engine, "alpine:3.20", "sha256:abc", false, false).unwrap();
    let got: Vec<(String, String, String, String)> =
        pkgs.into_iter().map(|p| (p.ecosystem, p.name, p.version, p.source)).collect();
    assert_eq!(
        got,
        [
            ("Alpine:v3.20".into(), "busybox".into(), "1.36.1-r29".into(), "/lib/apk/db/installed".into()),
            ("Alpine:v3.20".into(), "musl".into(), "1.2.5-r0".into(), "/lib/apk/db/installed".into()),
        ]
    );
    assert!(gaps.is_empty(), "{gaps:?}");
    assert_eq!(std::fs::read_to_string(d.path().join("removed.txt")).unwrap().trim(), "cid123");
    // Cached by id: offline, with the engine gone, the same answer.
    let (again, _) = packages(&c, Path::new("/nonexistent/docker"), "alpine:3.20", "sha256:abc", false, true).unwrap();
    assert_eq!(again.len(), 2);
    // Failures name the engine and its last stderr line; the container
    // created before a failed export is still removed.
    std::fs::remove_file(d.path().join("removed.txt")).unwrap();
    std::fs::write(d.path().join("export.fail"), "").unwrap();
    let err = packages(&c, &engine, "alpine:3.20", "sha256:def", false, false).unwrap_err();
    assert_eq!(err.to_string(), format!("{} export failed: Error: export broke", engine.display()));
    assert_eq!(std::fs::read_to_string(d.path().join("removed.txt")).unwrap().trim(), "cid123");
    std::fs::write(d.path().join("create.fail"), "").unwrap();
    let err = packages(&c, &engine, "alpine:3.20", "sha256:def", false, false).unwrap_err();
    assert_eq!(err.to_string(), format!("{} create alpine:3.20 failed: Error: No such image", engine.display()));
    assert!(matches!(err, Error::Failed(_)));
    assert!(packages(&c, Path::new("/nonexistent/docker"), "x", "sha256:def", false, false).is_err());
}

#[test]
fn paths_and_headers() {
    assert_eq!(inside("./etc/os-release"), Some(PathBuf::from("etc/os-release")));
    assert_eq!(inside("/a/../../b"), None);
    assert_eq!(inside("etc/./x"), Some(PathBuf::from("etc/x")));
    assert_eq!(inside("/./etc/x"), Some(PathBuf::from("etc/x")));
    assert_eq!(octal(&[0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0]), 256, "base-256");
    assert_eq!(normalize("etc/../usr/lib/os-release"), Some(PathBuf::from("usr/lib/os-release")));
    assert_eq!(normalize("../../x"), None);
    assert_eq!(normalize(r"..\canary.txt"), None, "a backslash is not a tar separator");
    assert_eq!(normalize(r"C:\secret\Cargo.lock"), None);
    assert_eq!(normalize("C:/secret/Cargo.lock"), None);
    assert_eq!(normalize("app/../C:/secret"), None);
    assert_eq!(normalize("data/Cargo.lock"), Some(PathBuf::from("data/Cargo.lock")));
    assert_eq!(octal(b"00000000017\0"), 15);
    assert_eq!(pax(b"29 path=a/very/long/name.txt\n")["path"], "a/very/long/name.txt");
    // Short, oversized and non-UTF-8 records end the parse, never panic.
    assert!(pax(b"1 x").is_empty());
    assert!(pax(b"3 \xff\xfe=1\n9 k=v\n").len() <= 1);
    assert!(pax(b"99 path=short\n").is_empty());
}

/// A .NET project in an image reads its Directory.Build.props from
/// anywhere above it in the image; one it can't resolve is a gap.
#[test]
fn dotnet_projects_in_an_image() {
    assert!(wanted("src/Directory.Build.props") && wanted("src/app/App.csproj") && wanted("src/packages.config"));
    assert!(!wanted("src/node_modules/x/App.csproj"));
    let d = TempDir::new("root-dotnet").unwrap();
    let root = d.path();
    std::fs::create_dir_all(root.join("src/app")).unwrap();
    std::fs::write(
        root.join("src/Directory.Build.props"),
        r#"<Project><PropertyGroup><V>12.0.1</V></PropertyGroup>
<ItemGroup><PackageReference Include="Shared" Version="1.0.0" /></ItemGroup></Project>"#,
    )
    .unwrap();
    std::fs::create_dir_all(root.join("src/lib")).unwrap();
    std::fs::write(root.join("src/lib/Lib.csproj"), "<Project />").unwrap();
    std::fs::write(
        root.join("src/app/App.csproj"),
        r#"<Project><ItemGroup>
  <PackageReference Include="Newtonsoft.Json" Version="$(V)" />
  <PackageReference Include="Foo" Version="$(Undefined)" />
</ItemGroup></Project>"#,
    )
    .unwrap();
    let (pkgs, gaps) = read_root(root);
    let got: Vec<(String, String, String)> = pkgs.into_iter().map(|p| (p.name, p.version, p.source)).collect();
    // Shared is the props file's, once for the two projects below it.
    assert_eq!(
        got,
        [
            ("Newtonsoft.Json".into(), "12.0.1".into(), "/src/app/App.csproj".into()),
            ("Shared".into(), "1.0.0".into(), "/src/Directory.Build.props".into()),
        ]
    );
    assert_eq!(gaps.len(), 1, "{gaps:?}");
    assert!(gaps[0].starts_with("/src/app/App.csproj: not exact or not resolved: Foo $(Undefined)"), "{gaps:?}");
}

/// Risk: a Mac with Docker Desktop quit gets an incomplete report on every
/// scan (a daemon that is down read as a failure), or a socket this user may
/// not open is read as "nothing runs" and the running containers go
/// unchecked with no word. Oracle: the engines' own stderr, as docker and
/// podman print it: daemon-down messages are down, permission denied and
/// anything else are not.
#[test]
fn daemon_down_is_read_from_the_engines_own_words() {
    for down in [
        "Cannot connect to the Docker daemon at unix:///var/run/docker.sock. Is the docker daemon running?",
        "Cannot connect to the Docker daemon at unix:///Users/sam/.docker/run/docker.sock. Is the docker daemon running?",
        "failed to connect to the docker API at unix:///Users/sam/.docker/run/docker.sock; check if the path is correct and if the daemon is running: dial unix /Users/sam/.docker/run/docker.sock: connect: no such file or directory",
        "error during connect: Get \"http://%2F%2F.%2Fpipe%2Fdocker_engine/v1.47/containers/json\": open //./pipe/docker_engine: The system cannot find the file specified.",
        "Cannot connect to Podman. Please verify your connection to the Linux system using `podman system connection list`, or try `podman machine init` and `podman machine start` to manage a new Linux VM\nError: unable to connect to Podman socket: failed to connect: dial tcp 127.0.0.1:50110: connect: connection refused",
        "Error: unable to connect to Podman socket: Get \"http://d/v5.2.0/libpod/_ping\": dial unix /run/user/1000/podman/podman.sock: connect: connection refused",
    ] {
        assert!(daemon_down(down), "{down}");
    }
    for other in [
        "permission denied while trying to connect to the Docker daemon socket at unix:///var/run/docker.sock: Get \"http://%2Fvar%2Frun%2Fdocker.sock/v1.47/containers/json\": dial unix /var/run/docker.sock: connect: permission denied",
        "error during connect: Get \"http://%2F%2F.%2Fpipe%2Fdocker_engine/v1.47/containers/json\": open //./pipe/docker_engine: Access is denied.",
        "Error: unable to connect to Podman socket: dial unix /run/user/1000/podman/podman.sock: connect: permission denied",
        "Error response from daemon: client version 1.52 is too new. Maximum supported API version is 1.47",
        "Error: database is locked",
        "",
    ] {
        assert!(!daemon_down(other), "{other}");
    }
}
