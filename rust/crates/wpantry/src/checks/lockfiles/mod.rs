// SPDX-FileCopyrightText: Waffuru AI, Inc.
// SPDX-License-Identifier: MIT
//! Lockfile extractors (F4): the (ecosystem, name, version) of every
//! dependency a lockfile pins. They never execute or resolve anything, read
//! line by line where the format allows (P5), and refuse files and lines
//! over a size cap (S7). Each is tested against golden files cut from real
//! lockfiles (`tests/lockfiles/`). Local, path, git and workspace entries
//! are skipped, as are versions that aren't registry versions.

use crate::error::{Error, Result};
use std::path::{Path, PathBuf};

pub mod bun;
pub mod cargo;
pub mod composer;
pub mod conan;
pub mod csproj;
pub mod deno;
pub mod gem;
pub mod gomod;
pub mod gradle;
pub mod gradle_build;
pub mod maven;
pub mod mix;
pub mod npm;
pub mod nuget;
pub mod pipenv;
pub mod pnpm;
pub mod poetry;
pub mod pubspec;
pub mod requirements;
pub mod swift;
pub mod uv;
pub mod yarn;

/// The largest lockfile read.
pub const MAX_FILE: u64 = 64 << 20;
/// The longest line a line-based extractor accepts.
pub const MAX_LINE: usize = 1 << 20;

/// How a dependency is depended on, where the lockfile says: a dev or test
/// dependency is usually not exposed where the code runs, which decides
/// most of an advisory's applicability.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Scope {
    #[default]
    Unknown,
    Runtime,
    Dev,
    Optional,
}

impl Scope {
    pub fn as_str(self) -> &'static str {
        match self {
            Scope::Unknown => "unknown",
            Scope::Runtime => "runtime",
            Scope::Dev => "dev",
            Scope::Optional => "optional",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Package {
    pub ecosystem: String,
    pub name: String,
    pub version: String,
    /// Runtime, dev or optional, where the lockfile records it.
    pub scope: Scope,
    /// Depended on by the project itself (true) or pulled in by another
    /// dependency (false); None where the lockfile doesn't say.
    pub direct: Option<bool>,
}

impl Package {
    pub fn new(ecosystem: &str, name: &str, version: &str) -> Package {
        Package {
            ecosystem: ecosystem.into(),
            name: name.into(),
            version: version.into(),
            scope: Scope::Unknown,
            direct: None,
        }
    }

    pub fn scoped(mut self, scope: Scope) -> Package {
        self.scope = scope;
        self
    }

    pub fn direct(mut self, direct: bool) -> Package {
        self.direct = Some(direct);
        self
    }

    /// One package reached two ways: a runtime use outranks a dev one, a
    /// direct dependency a transitive one, anything known the unknown.
    fn merge(&mut self, other: &Package) {
        self.scope = match (self.scope, other.scope) {
            (Scope::Unknown, s) | (s, Scope::Unknown) => s,
            (Scope::Runtime, _) | (_, Scope::Runtime) => Scope::Runtime,
            (Scope::Optional, _) | (_, Scope::Optional) => Scope::Optional,
            (Scope::Dev, Scope::Dev) => Scope::Dev,
        };
        self.direct = match (self.direct, other.direct) {
            (None, d) | (d, None) => d,
            (Some(a), Some(b)) => Some(a || b),
        };
    }
}

/// `packages` sorted by (ecosystem, name, version), each once, with the
/// scope and directness merged where a lockfile listed one twice.
pub fn dedupe(packages: Vec<Package>) -> Vec<Package> {
    let mut out: Vec<Package> = Vec::new();
    for p in packages {
        match out.iter_mut().find(|q| q.ecosystem == p.ecosystem && q.name == p.name && q.version == p.version) {
            Some(q) => q.merge(&p),
            None => out.push(p),
        }
    }
    out.sort_by(|a, b| (&a.ecosystem, &a.name, &a.version).cmp(&(&b.ecosystem, &b.name, &b.version)));
    out
}

type Parser = fn(&str) -> Result<Vec<Package>>;

/// The extractor for a lockfile name, except requirements files (which
/// read their includes themselves).
fn parser(name: &str) -> Option<Parser> {
    Some(match name {
        "Cargo.lock" => cargo::parse,
        "package-lock.json" | "npm-shrinkwrap.json" => npm::parse,
        "pnpm-lock.yaml" => pnpm::parse,
        "yarn.lock" => yarn::parse,
        "bun.lock" => bun::parse,
        "deno.lock" => deno::parse,
        "Package.resolved" => swift::parse,
        "go.mod" => gomod::parse,
        "uv.lock" => uv::parse,
        "poetry.lock" => poetry::parse,
        "Pipfile.lock" => pipenv::parse,
        "Gemfile.lock" => gem::parse,
        "composer.lock" => composer::parse,
        "pubspec.lock" => pubspec::parse,
        "mix.lock" => mix::parse,
        "build.gradle" | "build.gradle.kts" => gradle_build::parse_script,
        n if gradle_build::is_catalog(n) => gradle_build::parse_catalog,
        "gradle.lockfile" => gradle::parse,
        "pom.xml" => maven::parse,
        "packages.lock.json" => nuget::parse,
        "conan.lock" => conan::parse,
        _ => return None,
    })
}

/// The packages a lockfile pins, sorted and without repeats; None for a
/// lockfile kind this implementation can't read yet. A requirements file's
/// `-r` includes are followed within its own directory; [`extract_within`]
/// widens that to the repository.
pub fn extract(path: &Path) -> Result<Option<Vec<Package>>> {
    extract_within(path, path.parent().unwrap_or(Path::new(".")))
}

/// As [`extract`], letting a requirements file include any file under
/// `root` (the repository it was found in), and nothing outside it. A
/// .NET project's packages include those its `Directory.*.props` declare.
pub fn extract_within(path: &Path, root: &Path) -> Result<Option<Vec<Package>>> {
    Ok(extract_noting(path, root)?.map(|x| {
        let mut all = x.packages;
        all.extend(x.inherited.into_iter().map(|(_, p)| p));
        dedupe(all)
    }))
}

/// What [`extract_noting`] reads from one file.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Extracted {
    /// The file's own packages, each once.
    pub packages: Vec<Package>,
    /// The dependencies the file names but pins no exact version for
    /// (`name (why)`): the caller reports them as not checked.
    pub unchecked: Vec<String>,
    /// Packages declared in a file the project imports (a .NET
    /// `Directory.Build.props`), with that file: shared by every project
    /// below it, so reported once for that file.
    pub inherited: Vec<(PathBuf, Package)>,
}

/// As [`extract_within`], keeping apart what it can't check and what an
/// imported file declares. Only .NET project files have either today.
pub fn extract_noting(path: &Path, root: &Path) -> Result<Option<Extracted>> {
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
    // A lockfile that links out of the repo isn't the repo's to report: its
    // packages would go to OSV as if they were.
    if supported(name) {
        let (real, base) = (path.canonicalize()?, root.canonicalize()?);
        if !real.starts_with(&base) {
            return Err(Error::Invalid(format!("{} links outside {}; not read", path.display(), root.display())));
        }
    }
    let mut out = Extracted::default();
    let found = if requirements::is_requirements(name) {
        requirements::parse_file(path, root)?
    } else if csproj::is_project_file(name) {
        let read = csproj::parse_file(path, root)?;
        (out.unchecked, out.inherited) = (read.unchecked, read.inherited);
        read.packages
    } else {
        let Some(parse) = parser(name) else { return Ok(None) };
        let text = crate::utils::files::read_capped(path, MAX_FILE)?;
        if !looks_like(name, &text) {
            return Err(Error::Invalid(format!("{} isn't a {name} this can read", path.display())));
        }
        parse(&text)?
    };
    out.packages = dedupe(found.into_iter().filter(|p| !p.name.is_empty() && !p.version.is_empty()).collect());
    Ok(Some(out))
}

/// Whether `text` has the structure every `name` its tool writes has (a
/// format version, a section, a root element). The parsers read only what
/// they need and skip the rest, so without this a file that isn't a
/// lockfile at all would read as one with no packages: a clean check of
/// nothing.
fn looks_like(name: &str, text: &str) -> bool {
    let line = |f: &dyn Fn(&str) -> bool| text.lines().any(|l| f(l.trim_end()));
    let key = |k: &str| text.contains(&format!("\"{k}\""));
    match name {
        "Cargo.lock" => line(&|l| l.starts_with("version =") || l == "[[package]]"),
        "package-lock.json" | "npm-shrinkwrap.json" | "bun.lock" => key("lockfileVersion"),
        "pnpm-lock.yaml" => line(&|l| l.starts_with("lockfileVersion:")),
        "yarn.lock" => text.contains("# yarn lockfile v1") || line(&|l| l == "__metadata:"),
        "deno.lock" => key("version"),
        "uv.lock" => line(&|l| l.starts_with("version =")),
        "poetry.lock" => line(&|l| l == "[metadata]" || l == "[[package]]"),
        "Pipfile.lock" => key("_meta"),
        "go.mod" => line(&|l| l.trim_start().starts_with("module ")),
        "Package.resolved" => key("pins"),
        "Gemfile.lock" => {
            line(&|l| matches!(l, "GEM" | "PATH" | "GIT" | "PLATFORMS" | "DEPENDENCIES" | "BUNDLED WITH"))
        }
        "composer.lock" => key("packages"),
        "pubspec.lock" => line(&|l| l == "packages:" || l == "sdks:"),
        "mix.lock" => text.trim_start().starts_with("%{"),
        "gradle.lockfile" => line(&|l| l.starts_with("empty=") || (l.contains(':') && l.contains('='))),
        "pom.xml" => text.contains("<project"),
        "packages.lock.json" => key("dependencies"),
        "conan.lock" => key("graph_lock") || key("requires"),
        _ => true,
    }
}

/// Whether [`extract`] reads this kind of lockfile.
pub fn supported(name: &str) -> bool {
    requirements::is_requirements(name) || csproj::is_project_file(name) || parser(name).is_some()
}

/// The lines of a text, refusing any over [`MAX_LINE`].
pub(crate) fn lines(text: &str) -> Result<impl Iterator<Item = &str>> {
    if let Some(long) = text.lines().find(|l| l.len() > MAX_LINE) {
        return Err(Error::Invalid(format!("a line of {} bytes (cap {MAX_LINE})", long.len())));
    }
    Ok(text.lines())
}

/// Versions an advisory database can know: they start with a digit.
pub(crate) fn plausible(version: &str) -> bool {
    version.as_bytes().first().is_some_and(u8::is_ascii_digit)
}

/// A YAML scalar without its quotes.
pub(crate) fn unquote(s: &str) -> &str {
    let s = s.trim();
    for q in ['"', '\''] {
        if s.len() >= 2 && s.starts_with(q) && s.ends_with(q) {
            return &s[1..s.len() - 1];
        }
    }
    s
}

#[cfg(test)]
mod tests;
