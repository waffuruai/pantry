// SPDX-FileCopyrightText: Waffuru AI, Inc.
// SPDX-License-Identifier: MIT
//! wpantry: the vulnerabilities that apply to this computer. The CLI
//! contract is specs/cli-contract.md; this binary owns stdout, stderr and
//! exit codes, the library does the work.
//!
//! Exit codes: 0 clean (warnings and unchecked sources included), 1 a
//! failing finding or a failed unattended fix, 2 usage error, 3 internal
//! error.

mod args;
mod events;
mod progress;
mod schedule;
mod style;
mod tui;
mod update;

use args::{Check, Command, IgnoreAction, Parsed, Show, Shown, Target};
use std::io::{IsTerminal, Write};
use style::Style;
use wpantry::checks::{Options, Outcome, Policy, Scan};
use wpantry::db::{self, Cache};
use wpantry::error::Result;
use wpantry::remediation;
use wpantry::reporters::{Format, Output};
use wpantry::utils::json::{J, obj};
use wpantry::{IMPL, SCHEMA, VERSION};

const EXIT_OK: i32 = 0;
const EXIT_FAIL: i32 = 1;
const EXIT_USAGE: i32 = 2;
const EXIT_INTERNAL: i32 = 3;
/// `update --check`: a newer release exists.
const EXIT_UPDATE_AVAILABLE: i32 = 10;
/// `watch`: a fix has landed for something that had none.
const EXIT_AVAILABLE: i32 = 10;

/// What `licenses` prints: the crates compiled in and their licence texts,
/// then the notices of the data and fonts. `mise run notices` writes it.
const NOTICES: &str = include_str!("../THIRD-PARTY-NOTICES.txt");

/// A line of text on stdout, never coloured (search results, the skill),
/// with terminal escapes from scanned content dropped.
fn say(line: &str) {
    println!("{}", style::clean(line));
}

/// JSON on stdout, as is: it escapes control characters itself.
fn emit(json: &str) {
    println!("{json}");
}

/// A one-line note on stderr (stdout stays the command's output).
fn note(line: &str) {
    eprintln!("{}", Style::stderr().line(&format!("  ℹ {}", style::clean(line))));
}

/// A line of the report on stdout, coloured by its mark on a terminal.
fn show(line: &str) {
    println!("{}", Style::stdout().line(&style::clean(line)));
}

/// Say, on stderr, which scans began and never finished: one interrupted
/// (Ctrl-C, a closed terminal, a crash) saved nothing, and one still
/// running will replace what `report` shows. Each interrupted scan is told
/// once.
fn tell_unfinished() -> Result<()> {
    let cache = Cache::open(None)?;
    let found = wpantry::history::unfinished(&cache, &wpantry::utils::process::alive)?;
    let latest = wpantry::history::latest_scan(&cache)?;
    cache.close()?;
    for scan in found {
        tell(&Style::stderr().line(&style::clean(&scope_shown(&scan.line(latest)))));
    }
    Ok(())
}

/// A one-line note on stderr, or the events' `note` under `scan --events`.
fn tell(line: &str) {
    match events::active() {
        Some(ev) => ev.note(&style::clean(line)),
        None => eprintln!("{line}"),
    }
}

/// One scan with a live progress line; the line is gone before this returns.
/// Under `scan --events` (`watch`) no line: the events say what it does.
fn scan(
    opts: Options,
    json: bool,
    net: &dyn wpantry::utils::net::Net,
    watch: Option<&dyn wpantry::checks::watch::Watch>,
) -> Result<Outcome> {
    let progress = if watch.is_some() { progress::Progress::new(false) } else { progress::Progress::start() };
    let log = |m: &str| {
        if !json {
            progress.println(&Style::stdout().line(m));
        }
    };
    let note = |m: &str| match events::active().filter(|_| watch.is_some()) {
        Some(ev) => ev.note(&style::clean(m)),
        None => progress.eprintln(&Style::stderr().line(m)),
    };
    // WPANTRY_TIMINGS=1: every step with the seconds since the scan began,
    // on stderr, so a slow run says where the time went. Not under
    // --events, whose steps carry their times.
    let started = std::time::Instant::now();
    let timings = std::env::var_os("WPANTRY_TIMINGS").is_some() && watch.is_none();
    // One line per step, not per file: a step whose message starts the same
    // way as the last one within a quarter second is the same step.
    let last = std::sync::Mutex::new((String::new(), std::time::Instant::now()));
    let status = |m: &str| {
        if timings {
            let head: String = m.split_whitespace().next().unwrap_or("").to_string();
            let mut last = last.lock().expect("lock");
            if head != last.0 || last.1.elapsed() > std::time::Duration::from_millis(250) {
                progress.eprintln(&format!("[{:7.2}s] {m}", started.elapsed().as_secs_f64()));
                *last = (head, std::time::Instant::now());
            }
        }
        progress.set(m);
    };
    // The library's questions default to no (the breach check's consent).
    let ask = |q: &str| progress.ask(q, false);
    let mut s =
        Scan::new(opts, Cache::open_for_scan(None, &note)?, net, &log, &note).with_status(&status).with_ask(&ask);
    if let Some(w) = watch {
        s = s.with_watch(w);
    }
    let out = s.run();
    progress.finish();
    out
}

/// Where a report goes when no `-o FILE` says: a format other than the
/// terminal's is written to `pantry_report_<when>.<ext>` in the current
/// directory when stdout is a `terminal`, and to stdout when it is a pipe
/// or a file (an agent's, `| jq`, `> out.json`) or `-o -` asked for it.
fn resolve(mut show: Show, terminal: bool, now: f64) -> Show {
    if show.out.is_none() && !show.stdout && terminal && show.format != Shown::Tui {
        let ext = show.format.flag().trim_start_matches('-');
        show.out = Some(std::path::PathBuf::from(wpantry::reporters::file_name(ext, now)));
    }
    show
}

/// Whether the report goes to stdout in a format a program reads: then
/// nothing else is printed there and nothing is asked.
fn quiet(show: &Show) -> bool {
    show.out.is_none() && !matches!(show.format, Shown::Tui | Shown::Txt)
}

fn cmd_scan(a: Check) -> Result<i32> {
    if let Some(code) = check_added_sources(a.sources.as_deref(), &a.add_sources) {
        return Ok(code);
    }
    if let Some(spec) = &a.changes {
        return cmd_changes(&a, spec);
    }
    let quiet = quiet(&a.show);
    let opts = Options {
        paths: a.path.clone(),
        machine: !a.no_machine,
        project: a.project,
        no_posture: a.no_posture,
        no_malware: a.no_malware,
        deep: a.deep,
        no_online_hash: a.no_online_hash,
        sources: a.sources.clone(),
        add_sources: a.add_sources.clone(),
        no_personal_files: a.no_personal_files,
        policy: Policy {
            secret_rules: a.secret_rules.clone(),
            licenses: a.licenses.clone(),
            install_scripts: a.install_scripts.clone(),
            repo_hooks: a.repo_hooks.clone(),
            posture: a.posture_policy.clone(),
            suspect: a.suspect_policy.clone(),
            hooks: a.hooks_policy.clone(),
        },
        refresh: a.refresh,
        offline: a.offline,
        jobs: a.jobs,
        licenses: a.check_licenses,
        // --events: a program reads stderr, so nobody answers a question.
        ask: !(quiet || a.dry_run || a.no_input || a.events),
    };
    let ev = a.events.then(|| {
        let home = wpantry::utils::files::home();
        let paths = opts.paths.clone().filter(|p| !p.is_empty()).unwrap_or_else(|| vec![home]);
        events::start(wpantry::checks::watch::steps(&opts), &paths)
    });
    // A report file that can't be written fails now, before the scan. After
    // `start` (under --events), so the failure is `done`'s error, exit 3,
    // and a program reading the stream sees a whole one.
    if let Some(path) = &a.show.out {
        drop(Output::new(path)?);
    }
    if !a.allow_sleep {
        wpantry::utils::process::stay_awake();
    }
    tell_unfinished()?;
    let net = wpantry::utils::net::Http::new();
    let first = scan(opts.clone(), quiet, &net, ev.map(|e| e as &dyn wpantry::checks::watch::Watch))?;
    // The scan is done; what it found is shown as `wpantry report` shows it.
    if let Some(ev) = ev {
        ev.outcome(&first.findings, first.scan_id);
        wpantry::checks::watch::Watch::step(ev, events::REPORT.id);
    }
    let status = cmd_report(&a.show)?;
    if a.show.format == Shown::Tui
        && let Some(n) = update::notice(&net, a.offline)
    {
        match ev {
            Some(ev) => ev.note(&style::clean(&format!("ℹ {n}"))),
            None => eprintln!("{}", Style::stderr().line(&format!("  ℹ {n}"))),
        }
    }
    if quiet && (a.fix || a.dry_run) {
        // The plan and the fixes' lines would go to stdout, which a machine
        // format owns: say that none ran, so a caller does not take the
        // scan's exit code for a fix's.
        tell(
            "· nothing was fixed: a report in a machine format on stdout leaves no room for the fixes' lines. Add -o FILE to the format, or run `wpantry fix` without it.",
        );
    }
    if quiet || !(a.fix || a.dry_run) {
        return Ok(status);
    }
    // Before changing anything, ask, when someone is there to answer.
    let interactive = !a.no_input && std::io::stdin().is_terminal();
    let confirm = |cmds: &[String]| {
        if a.yes || !interactive {
            return true;
        }
        for c in cmds {
            show(&format!("  • {c}"));
        }
        let what = if cmds.len() == 1 { "this update".to_string() } else { format!("these {} updates", cmds.len()) };
        progress::Progress::new(false).ask(&format!("Run {what} now?"), true).unwrap_or(false)
    };
    let applied = remediation::apply(&first.findings, a.dry_run, &confirm, &mut |l| show(l));
    // then the stopgaps wpantry has, for the hosts they are for
    let (stopgap_status, stopgaps_ran) = stopgaps(&first.findings, a.dry_run, a.yes, interactive)?;
    if a.dry_run {
        return Ok(status);
    }
    if !applied.ran.is_empty() || !stopgaps_ran.is_empty() {
        let cache = Cache::open(None)?;
        for (cmd, ok) in &applied.ran {
            // The exposures this command was the fix for; the re-check verifies against them.
            let targets: Vec<String> = first
                .findings
                .iter()
                .filter(|f| f.fix_auto && remediation::is_step_of(&f.fix_cmd, cmd))
                .map(wpantry::history::key_of)
                .collect();
            let failure = applied.failures.iter().find(|x| x.cmd == *cmd);
            wpantry::history::record_fix_outcome(&cache, Some(first.scan_id), cmd, "auto", *ok, &targets, failure)?;
        }
        for (cmd, ok, targets) in &stopgaps_ran {
            wpantry::history::record_fix(&cache, Some(first.scan_id), cmd, "stopgap", *ok, targets)?;
        }
        cache.close()?;
    }
    say("\nRe-checking after the updates…");
    let again = scan(Options { refresh: false, ask: false, ..opts.clone() }, false, &net, None)?;
    if !applied.ran.is_empty() {
        let cache = Cache::open(None)?;
        wpantry::history::verify_fixes(&cache, first.scan_id, again.scan_id)?;
        cache.close()?;
    }
    // A fix that failed fails the run even when the re-check comes back clean.
    let rechecked = cmd_report(&a.show)?;
    Ok(if rechecked != 0 { rechecked } else { applied.status.max(stopgap_status) })
}

/// `scan project --changes`: what a commit or pull request adds, scanned
/// and shown on stdout. No run is kept: nothing is written but the advisory
/// cache's answers, and only when a dependency file changed (the secret
/// scan needs neither the cache nor the network). A repo or revision that
/// can't be read is a usage error.
fn cmd_changes(a: &Check, spec: &str) -> Result<i32> {
    use wpantry::checks::changes::{self, Changes, Git};
    let changes = Changes::parse(spec).map_err(wpantry::error::Error::Failed)?;
    let policy = Policy {
        secret_rules: a.secret_rules.clone(),
        licenses: a.licenses.clone(),
        install_scripts: a.install_scripts.clone(),
        ..Default::default()
    };
    let rules = changes::rules(&policy);
    let dir = a.path.as_ref().and_then(|p| p.first()).cloned().unwrap_or_else(|| ".".into());
    let refused = |why: String| {
        eprintln!("{}", Style::stderr().red(&format!("✗ wpantry: {}", style::clean(&why))));
        Ok(EXIT_USAGE)
    };
    let git = match Git::open(&dir) {
        Ok(g) => g,
        Err(why) => return refused(why),
    };
    let files = match git.changed(&changes) {
        Ok(f) => f,
        Err(why) => return refused(why),
    };
    let quiet = quiet(&a.show);
    let opts = Options {
        paths: Some(vec![git.top().to_path_buf()]),
        project: true,
        no_malware: true,
        sources: a.sources.clone(),
        add_sources: a.add_sources.clone(),
        policy,
        refresh: a.refresh,
        offline: a.offline,
        jobs: a.jobs,
        licenses: a.check_licenses,
        ..Default::default()
    };
    let memory = || Cache::open(Some(std::path::Path::new(":memory:")));
    let deps = changes::touches_dependencies(&files.files);
    let cache = if deps {
        Cache::open(None).or_else(|e| {
            note(&format!(
                "the advisory cache ({}) can't be opened: {e}; scanning without it",
                wpantry::utils::files::short(&db::path().to_string_lossy())
            ));
            memory()
        })?
    } else {
        memory()?
    };
    let started = wpantry::utils::os::now();
    let net = wpantry::utils::net::Http::new();
    let progress = progress::Progress::start();
    let log = |m: &str| {
        if !quiet {
            progress.println(&Style::stdout().line(m));
        }
    };
    let note = |m: &str| progress.eprintln(&Style::stderr().line(m));
    // WPANTRY_TIMINGS=1: each step with the seconds since the start, on stderr.
    let clock = std::time::Instant::now();
    let timings = std::env::var_os("WPANTRY_TIMINGS").is_some();
    let status = |m: &str| {
        if timings {
            progress.eprintln(&format!("[{:7.3}s] {m}", clock.elapsed().as_secs_f64()));
        }
        progress.set(m);
    };
    let scan = Scan::new(opts, cache, &net, &log, &note).with_status(&status);
    let outcome = changes::run(scan, &git, &changes, &files, rules);
    progress.finish();
    let outcome = outcome?;
    let fails = outcome.findings.iter().filter(|f| f.status == "fail").count() as i64;
    let row = wpantry::history::ScanRow {
        started_at: started,
        finished_at: wpantry::utils::os::now(),
        version: VERSION.into(),
        scope: format!("changes:{}", changes.describe()),
        fails,
        warns: outcome.findings.len() as i64 - fails,
        unchecked: outcome.findings.iter().filter(|f| f.kind == "unchecked").count() as i64,
        ..Default::default()
    };
    let report = wpantry::reporters::Report {
        scan: wpantry::history::ScanDetail {
            row,
            counts: outcome.counts.clone(),
            unfixed: outcome.unfixed,
            unknown_licenses: outcome.unknown_licenses,
            ..Default::default()
        },
        outcome,
        after_fixes: false,
        history: None,
        part: wpantry::reporters::Part::Findings,
    };
    let text = match a.show.format {
        Shown::Tui | Shown::Txt => {
            let terminal = a.show.format == Shown::Tui;
            let style = if terminal { Style::stdout() } else { Style::new(false) };
            let width = if terminal && std::io::stdout().is_terminal() { tui::width() } else { tui::DEFAULT_WIDTH };
            let place = format!(
                "the {} in {}, not kept",
                changes.describe(),
                wpantry::utils::files::short(&git.top().to_string_lossy())
            );
            tui::lines(&report, &place, width).iter().map(|l| tui::paint(l, style) + "\n").collect::<String>()
        }
        format => {
            let format = match format {
                Shown::Json => Format::Json,
                Shown::Jsonl => Format::Jsonl,
                Shown::Csv => Format::Csv,
                Shown::Md => Format::Md,
                _ => Format::Html,
            };
            // JSON Lines and CSV join each finding with what the cache knows
            // of it: this scan's findings, for this connection alone.
            let cache = if deps && matches!(format, Format::Jsonl | Format::Csv) {
                Cache::open(None).or_else(|_| memory())?
            } else {
                memory()?
            };
            cache.shadow_findings(&report.outcome.findings)?;
            // Dropped without a commit: nothing of it is kept.
            wpantry::reporters::render(&cache, &report, format)?
        }
    };
    let mut out = std::io::stdout().lock();
    if let Err(e) = out.write_all(text.as_bytes()).and_then(|()| out.flush())
        && e.kind() != std::io::ErrorKind::BrokenPipe
    {
        return Err(e.into());
    }
    Ok(report.status())
}

/// Every stopgap wpantry has, run (or, on a dry run, planned) on this
/// host: one that isn't for this host is skipped silently, one that needs
/// a yes gets it from the terminal or `--yes`, else is skipped with a
/// line. Returns the exit status (1 when one failed) and, for the
/// remediation log, each one applied as (command, ok, the findings it was
/// for).
/// One stopgap applied: the command for the log, whether it succeeded, the findings it was for.
type StopgapRun = (String, bool, Vec<String>);

fn stopgaps(
    findings: &[wpantry::finding::Finding],
    dryrun: bool,
    yes: bool,
    interactive: bool,
) -> Result<(i32, Vec<StopgapRun>)> {
    use wpantry::remediation::mitigate::{self, Done, Mode};
    let mut status = EXIT_OK;
    let mut ran = Vec::new();
    let settings = mitigate::Settings::default();
    for s in mitigate::STOPGAPS {
        // wpantry's own fixes run for what the scan found; the others check the host
        if s.when_found && !findings.iter().any(|f| f.vuln_id.eq_ignore_ascii_case(s.id)) {
            continue;
        }
        let mut lines: Vec<String> = Vec::new();
        let confirm = |what: &str| {
            if yes {
                return true;
            }
            if !interactive {
                show(&format!("  · skipped: pass --yes to {what} without asking (wpantry fix {} --yes)", s.name));
                return false;
            }
            progress::Progress::new(false).ask(&format!("{what}?"), false).unwrap_or(false)
        };
        let mode = if dryrun { Mode::DryRun } else { Mode::Apply };
        let command = format!("wpantry fix {} --yes", s.name);
        let targets: Vec<String> =
            findings.iter().filter(|f| f.vuln_id.eq_ignore_ascii_case(s.id)).map(wpantry::history::key_of).collect();
        // the lines are shown only once the stopgap turns out to be for this host
        let done = (s.run)(&mitigate::Real, &settings, mode, &confirm, &mut |l| lines.push(l.to_string()));
        if matches!(done, Ok(Done::NotHere(_))) {
            continue;
        }
        show(&format!("\n==> {}: {}{}", s.name, s.what, if dryrun { " (dry run)" } else { "" }));
        for l in &lines {
            show(l);
        }
        match done {
            Ok(Done::Applied) if !dryrun => ran.push((command, true, targets)),
            Ok(Done::Applied) | Ok(Done::Declined) => {}
            Ok(Done::Nothing(why)) => show(&format!("  ✓ {why}")),
            Ok(Done::NotHere(_)) => unreachable!("skipped above"),
            Err(e) => {
                show(&format!("  ✗ {e}"));
                status = EXIT_FAIL;
                ran.push((command, false, targets));
            }
        }
    }
    Ok((status, ran))
}

fn round3(x: f64) -> f64 {
    (x * 1000.0).round() / 1000.0
}

fn cmd_search(query: &str, applicable_only: bool, limit: i64, json: bool) -> Result<i32> {
    let cache = Cache::open(None)?;
    let applicable: std::collections::HashSet<String> = {
        let mut stmt = cache.conn.prepare("SELECT vuln_id FROM findings")?;
        stmt.query_map([], |r| r.get::<_, Option<String>>(0))?.filter_map(|r| r.ok().flatten()).collect()
    };
    let kev = cache.kev_ids()?;
    let sql = if cache.fts {
        "SELECT v.id, v.aliases, v.summary, v.severity, v.url, bm25(vulns_fts) FROM vulns_fts JOIN vulns v ON v.id = vulns_fts.id \
         WHERE vulns_fts MATCH ?1 ORDER BY bm25(vulns_fts) LIMIT 500"
    } else {
        "SELECT id, aliases, summary, severity, url, 0.0 FROM vulns WHERE id LIKE ?1 OR aliases LIKE ?1 OR summary LIKE ?1 OR details LIKE ?1 LIMIT 500"
    };
    let param = if cache.fts { query.to_string() } else { format!("%{query}%") };
    let rows: Vec<(String, String, String, String, String, f64)> = {
        let mut stmt = cache.conn.prepare(sql)?;
        stmt.query_map([param], |r| {
            let s = |i: usize| -> rusqlite::Result<String> { Ok(r.get::<_, Option<String>>(i)?.unwrap_or_default()) };
            Ok((s(0)?, s(1)?, s(2)?, s(3)?, s(4)?, r.get::<_, f64>(5)?))
        })?
        .collect::<std::result::Result<_, _>>()?
    };
    let mut out = Vec::new();
    for (vid, aliases, summary, severity, url, score) in rows {
        let ids: Vec<&str> = std::iter::once(vid.as_str()).chain(aliases.split_whitespace()).collect();
        let hit = ids.iter().any(|i| applicable.contains(*i));
        if applicable_only && !hit {
            continue;
        }
        let exploited = ids.iter().any(|i| kev.contains(*i));
        // Lower is better: bm25 relevance, then what applies here, then KEV.
        let rank = score - if hit { 5.0 } else { 0.0 } - if exploited { 10.0 } else { 0.0 };
        out.push((round3(rank), vid.clone(), aliases.clone(), summary, severity, hit, exploited, url));
    }
    out.sort_by(|a, b| a.0.total_cmp(&b.0));
    let keep = if limit >= 0 { limit as usize } else { out.len().saturating_sub(limit.unsigned_abs() as usize) };
    out.truncate(keep);
    if json {
        let items: Vec<J> = out
            .iter()
            .map(|(rank, id, aliases, summary, severity, hit, kev, url)| {
                obj([
                    ("id", id.as_str().into()),
                    ("aliases", J::Arr(aliases.split_whitespace().map(J::from).collect())),
                    ("summary", summary.as_str().into()),
                    ("severity", severity.as_str().into()),
                    ("applicable", (*hit).into()),
                    ("kev", (*kev).into()),
                    ("url", url.as_str().into()),
                    ("rank", J::Float(*rank)),
                ])
            })
            .collect();
        emit(&J::Arr(items).dumps_indent(1));
    } else {
        for (_, id, _, summary, severity, hit, kev, _) in &out {
            let flags: Vec<&str> =
                [if *hit { "APPLIES" } else { "" }, if *kev { "KEV" } else { "" }, severity.as_str()]
                    .into_iter()
                    .filter(|f| !f.is_empty())
                    .collect();
            say(&format!("{id:<22} {:<22} {}", flags.join(" "), summary.chars().take(80).collect::<String>()));
        }
    }
    Ok(EXIT_OK)
}

fn cmd_breach(enable: bool, disable: bool) -> Result<i32> {
    let cache = Cache::open(None)?;
    if enable || disable {
        cache.set("breach_consent", if enable { "yes" } else { "no" })?;
        cache.close()?;
        show(&format!("✓ breach check {}", if enable { "enabled" } else { "disabled" }));
        return Ok(EXIT_OK);
    }
    let v = cache.get("breach_consent")?.filter(|v| !v.is_empty());
    say(&format!("breach check: {}", v.as_deref().unwrap_or("not decided (asked on the next interactive scan)")));
    Ok(EXIT_OK)
}

fn cmd_version(json: bool) -> Result<i32> {
    if json {
        emit(&obj([("version", VERSION.into()), ("impl", IMPL.into()), ("schema", J::Int(SCHEMA))]).dumps());
    } else {
        say(&format!("wpantry {VERSION} ({IMPL}, schema {SCHEMA})"));
    }
    Ok(EXIT_OK)
}

/// The external tools and whether they're here; fails when a required one
/// is missing, as the scan would.
fn cmd_tools(json: bool) -> Result<i32> {
    let found = wpantry::external::tools();
    if json {
        let env = obj([
            ("schema", J::Int(SCHEMA)),
            ("impl", IMPL.into()),
            ("version", VERSION.into()),
            ("tools", J::Arr(found.iter().map(|t| t.to_json()).collect())),
        ]);
        emit(&env.dumps_indent(1));
    } else {
        for t in &found {
            let mark = if t.found {
                "✓"
            } else if t.required {
                "✗"
            } else {
                "·"
            };
            let kind = if t.required { "required" } else { "optional" };
            let ver = if t.version.is_empty() { "-" } else { &t.version };
            show(&format!("  {mark} {:<12} {ver:<10} {kind:<9} {}", t.name, t.purpose));
        }
    }
    Ok(if found.iter().any(|t| t.required && !t.found) { EXIT_FAIL } else { EXIT_OK })
}

/// `report` (and `export`, and `scan` and `fix` when they finish): the latest
/// scan from the cache, as the terminal's tables or in a format, to stdout
/// or a file. 1 when something in it fails, or there is no scan yet.
fn cmd_report(show: &Show) -> Result<i32> {
    let cache = Cache::open(None)?;
    // The logs, when the report shows them; the HTML page always carries them.
    let days = (show.part.logs() || show.format == Shown::Html).then_some(show.since);
    let found = match show.run {
        Some(id) => match wpantry::reporters::of_run(&cache, id, days)? {
            Some(report) => Some(report),
            None => {
                cache.close()?;
                eprintln!(
                    "{}",
                    Style::stderr()
                        .red(&format!("✗ wpantry: no scan {id} with its findings kept: wpantry runs lists them"))
                );
                return Ok(EXIT_FAIL);
            }
        },
        None => wpantry::reporters::latest(&cache, days)?,
    };
    let found = match found {
        // A log needs no scan: a fix can be run, and logged, before one.
        None if !show.part.findings() && show.part != wpantry::reporters::Part::Summary => {
            Some(wpantry::reporters::logs_only(&cache, show.since)?)
        }
        found => found,
    };
    let Some(mut report) = found else {
        cache.close()?;
        eprintln!("{}", Style::stderr().red("✗ wpantry: no scan yet: run wpantry scan"));
        return Ok(EXIT_FAIL);
    };
    report.part = show.part;
    let text = match show.format {
        Shown::Tui | Shown::Txt => {
            let terminal = show.format == Shown::Tui && show.out.is_none();
            let style = if terminal { Style::stdout() } else { Style::new(false) };
            let width = if terminal && std::io::stdout().is_terminal() { tui::width() } else { tui::DEFAULT_WIDTH };
            let db = db::path().to_string_lossy().into_owned();
            tui::lines(&report, &db, width).iter().map(|l| tui::paint(l, style) + "\n").collect::<String>()
        }
        Shown::Json => wpantry::reporters::render(&cache, &report, Format::Json)?,
        Shown::Jsonl => wpantry::reporters::render(&cache, &report, Format::Jsonl)?,
        Shown::Csv => wpantry::reporters::render(&cache, &report, Format::Csv)?,
        Shown::Md => wpantry::reporters::render(&cache, &report, Format::Md)?,
        Shown::Html => wpantry::reporters::render(&cache, &report, Format::Html)?,
    };
    // A report saved where the malware scan looks is known as Pantry's own.
    wpantry::reporters::remember(&cache, &text)?;
    cache.close()?;
    match &show.out {
        Some(path) => {
            Output::new(path)?.write(&text)?;
            tell(&Style::stderr().line(&format!("✓ wrote the report to {}", path.display())));
        }
        None => {
            // A pipe that closes early (`| head`) ends the output, not the process.
            let mut out = std::io::stdout().lock();
            if let Err(e) = out.write_all(text.as_bytes()).and_then(|()| out.flush())
                && e.kind() != std::io::ErrorKind::BrokenPipe
            {
                return Err(e.into());
            }
        }
    }
    Ok(report.status())
}

/// `sync`: refresh what the cache knows, with the progress line.
fn cmd_sync(refresh: bool, json: bool) -> Result<i32> {
    // The user's tiers hold here as in a scan: a source turned off isn't fetched.
    if let Some(code) = use_sources_file(None, &[]) {
        return Ok(code);
    }
    let net = wpantry::utils::net::Http::new();
    let progress = progress::Progress::start();
    let status = |m: &str| progress.set(m);
    let cache = Cache::open(None)?;
    let synced = wpantry::sync::run(&cache, &net, refresh, &status);
    cache.close()?;
    progress.finish();
    let synced = synced?;
    if json {
        say(&obj([
            ("refreshed", J::Arr(synced.refreshed.iter().map(|s| s.as_str().into()).collect())),
            (
                "failed",
                J::Arr(
                    synced
                        .failed
                        .iter()
                        .map(|(n, w)| obj([("source", n.as_str().into()), ("why", w.as_str().into())]))
                        .collect(),
                ),
            ),
            ("packages", J::Int(synced.packages as i64)),
            ("hand_added", J::Arr(synced.hand_added.iter().map(|p| p.to_string_lossy().as_ref().into()).collect())),
            ("replaced", J::Arr(synced.replaced.iter().map(|p| p.to_string_lossy().as_ref().into()).collect())),
        ])
        .dumps_indent(1));
    } else {
        for name in &synced.refreshed {
            show(&format!("  ✓ {name}"));
        }
        for (name, why) in &synced.failed {
            show(&format!("  ⚠ {name} - {why}"));
        }
        for f in &synced.replaced {
            show(&format!(
                "  ✓ replaced {}, your copy of Elastic's rules: the elastic source keeps them current",
                f.display()
            ));
        }
        for f in &synced.hand_added {
            show(&format!(
                "  · {} was added by hand, so sync can't update it: {}",
                f.display(),
                if wpantry::checks::malware::yara::is_elastic_copy(f) {
                    "turn on the elastic source and sync replaces it (docs/public/malware.md#adding-elastics-rules)"
                } else {
                    "add where it comes from to your sources file, as a yara source"
                }
            ));
        }
        show(&format!(
            "{} {} sources refreshed, {} package versions re-asked of OSV{}",
            if synced.failed.is_empty() { "✓" } else { "⚠" },
            synced.refreshed.len(),
            synced.packages,
            if synced.failed.is_empty() { String::new() } else { format!(", {} unreachable", synced.failed.len()) }
        ));
    }
    Ok(if synced.failed.is_empty() { EXIT_OK } else { EXIT_FAIL })
}

fn cmd_schedule(action: &str, every: &str, at: &str, dry_run: bool, json: bool) -> Result<i32> {
    match action {
        "install" => {
            let every = schedule::Every::parse(every).expect("validated");
            let (h, m) = at.split_once(':').expect("validated");
            schedule::install(every, (h.parse().expect("validated"), m.parse().expect("validated")), dry_run)
        }
        "status" => schedule::status(json),
        "uninstall" => schedule::uninstall(),
        _ => schedule::run(),
    }
}

/// `cache prune`: what no scan has used in `days`, then VACUUM.
fn cmd_cache_prune(days: i64) -> Result<i32> {
    let cache = Cache::open(None)?;
    let before = std::fs::metadata(cache.file()).map(|m| m.len()).unwrap_or(0);
    let (queries, vulns, runs) = cache.prune(days as f64 * wpantry::db::DAY)?;
    let file = cache.file().to_path_buf();
    cache.close()?;
    let after = std::fs::metadata(&file).map(|m| m.len()).unwrap_or(0);
    say(&format!(
        "pruned {queries} package versions, {vulns} advisories and {runs} cached runs older than {days} days; {} → {} ({})",
        mb(before),
        mb(after),
        file.display()
    ));
    Ok(EXIT_OK)
}

/// How long a scan took: `45s`, `3m 07s`, `1h 02m`.
fn took(seconds: f64) -> String {
    let s = seconds.max(0.0).round() as i64;
    match s {
        0..60 => format!("{s}s"),
        60..3600 => format!("{}m {:02}s", s / 60, s % 60),
        _ => format!("{}h {:02}m", s / 3600, s % 3600 / 60),
    }
}

/// A scan's scope with the home directory as `~`: `project:~/code/app`.
fn scope_shown(scope: &str) -> String {
    let home = wpantry::utils::files::home().to_string_lossy().into_owned();
    if home.len() > 1 { scope.replace(&home, "~") } else { scope.to_string() }
}

/// `runs`: the scans whose findings are kept, the latest first.
fn cmd_runs(json: bool) -> Result<i32> {
    let cache = Cache::open(None)?;
    let runs = wpantry::history::runs(&cache)?;
    cache.close()?;
    if json {
        emit(&wpantry::history::runs_json(&runs));
        return Ok(EXIT_OK);
    }
    if runs.is_empty() {
        say("no scan yet: run wpantry scan");
        return Ok(EXIT_OK);
    }
    let rows: Vec<[String; 7]> = runs
        .iter()
        .map(|r| {
            [
                format!("{}{}", r.row.id, if r.latest { " *" } else { "" }),
                wpantry::history::stamp(r.row.finished_at),
                took(r.row.finished_at - r.row.started_at),
                r.row.fails.to_string(),
                r.row.warns.to_string(),
                r.row.unchecked.to_string(),
                scope_shown(&r.row.scope),
            ]
        })
        .collect();
    let head = ["scan", "finished", "took", "fails", "warns", "not checked", "scope"].map(String::from);
    let width = |i: usize| rows.iter().chain([&head]).map(|r| r[i].chars().count()).max().unwrap_or(0);
    for row in [&head].into_iter().chain(&rows) {
        let cells: Vec<String> = (0..7)
            .map(|i| match i {
                // Numbers to the right, the scope (last) as long as it is.
                2..=5 => format!("{:>w$}", row[i], w = width(i)),
                6 => row[i].clone(),
                _ => format!("{:<w$}", row[i], w = width(i)),
            })
            .collect();
        println!("{}", cells.join("  ").trim_end());
    }
    say(&format!(
        "* is what wpantry report shows; report --run N shows another, prune N forgets one. The latest {} are kept.",
        wpantry::history::KEEP_RUNS
    ));
    Ok(EXIT_OK)
}

/// `prune ID...`: forget those scans' findings; exit 1 when one isn't kept.
fn cmd_prune(ids: &[i64]) -> Result<i32> {
    let cache = Cache::open(None)?;
    let mut status = EXIT_OK;
    for id in ids {
        match wpantry::history::prune_run(&cache, *id)? {
            Some((row, gone)) => say(&format!(
                "pruned scan {id} ({}, {}): {gone} findings",
                scope_shown(&row.scope),
                wpantry::history::stamp(row.finished_at)
            )),
            None => {
                eprintln!(
                    "{}",
                    Style::stderr()
                        .red(&format!("✗ wpantry: no scan {id} with its findings kept: wpantry runs lists them"))
                );
                status = EXIT_FAIL;
            }
        }
    }
    match wpantry::history::latest_scan(&cache)? {
        Some(latest) => say(&format!("wpantry report now shows scan {latest}")),
        None => say("no scan is kept now: run wpantry scan"),
    }
    cache.close()?;
    Ok(status)
}

fn mb(bytes: u64) -> String {
    format!("{:.1} MB", bytes as f64 / 1e6)
}

/// The advisories the last scan found with no released fix, asked about
/// again now; exit 10 when any has a fix.
fn cmd_watch(json: bool, offline: bool) -> Result<i32> {
    let cache = Cache::open(None)?;
    let net = wpantry::utils::net::Http::new();
    let style = Style::stderr();
    let status = |s: &str| {
        if !json && std::io::stderr().is_terminal() {
            eprintln!("{}", style.dim(s));
        }
    };
    let watched = wpantry::watch::run(&cache, &net, offline, &status)?;
    let landed = watched.iter().filter(|w| w.fixed.is_some()).count();
    if json {
        say(&wpantry::watch::report_json(&watched));
    } else if watched.is_empty() {
        say("Nothing to watch: the last scan found no Critical, High or exploited advisory without a released fix.");
    } else {
        let out = Style::stdout();
        for w in &watched {
            let (mark, state) = match &w.fixed {
                Some(v) => (out.green("✓"), out.green(&format!("FIX AVAILABLE: {} {v}", w.item.1))),
                None => (out.yellow("⚠"), out.yellow("no fix yet")),
            };
            say(&format!(
                "{mark} {} {} {} ({}) - {} {}",
                w.item.1,
                w.item.2,
                out.dim(&w.item.0),
                out.bold(&w.id),
                w.summary,
                state
            ));
            match (&w.fixed, &w.mitigation) {
                (Some(_), _) => say("    Fix: run wpantry fix --dry-run for the step"),
                (None, Some(m)) => say(&format!("    Meanwhile: {m}")),
                (None, None) => {
                    say("    Meanwhile: reduce exposure where you can and keep checking (wpantry watch, or a schedule)")
                }
            }
        }
        say(&format!(
            "{} advisories watched, {landed} with a fix now{}",
            watched.len(),
            if landed > 0 { ". Re-run wpantry scan to see the update plan" } else { "" }
        ));
    }
    Ok(if landed > 0 { EXIT_AVAILABLE } else { EXIT_OK })
}

/// What `fix ID` does: the dry run, the yes, whether it may ask, the undo,
/// and what a stopgap is told (`--bundle`, `--hours`).
struct FixOne {
    from_scan: Option<i64>,
    dry_run: bool,
    json: bool,
    yes: bool,
    no_input: bool,
    undo: bool,
    settings: wpantry::remediation::mitigate::Settings,
}

/// `fix ID` (`mitigate ID`): the last scan's findings for the advisory (by
/// id or alias), their unattended fixes run, wpantry's stopgap for it (or
/// one of its own fixes, by name) run where one exists, and the steps that
/// need a person printed. Exit 1 when a step is left, a fix failed, or
/// nothing is known for the id here.
fn cmd_mitigate(id: &str, o: FixOne) -> Result<i32> {
    let FixOne { from_scan, dry_run, json, yes, no_input, undo, ref settings } = o;
    use wpantry::remediation::mitigate::{self, Done, Mode};
    // with no terminal to ask on, a --from-scan fix needs --yes (the
    // parser already refuses --no-input without it). Usage error, exit 2,
    // before the cache is read or anything runs.
    if from_scan.is_some() && !yes && !dry_run && !std::io::stdin().is_terminal() {
        eprintln!("wpantry: error: {}", args::FROM_SCAN_NEEDS_YES);
        return Ok(EXIT_USAGE);
    }
    let cache = Cache::open(None)?;
    if let Some(expected) = from_scan
        && wpantry::history::latest_scan(&cache)? != Some(expected)
    {
        return Err(wpantry::Error::Failed("A newer scan is available. Refresh and preview the fix again.".into()));
    }
    // the id, its aliases, and the records that list it as one
    let mut ids: Vec<String> = vec![id.to_string()];
    {
        let mut stmt = cache.conn.prepare("SELECT id, aliases FROM vulns WHERE id = ?1 OR aliases LIKE ?2")?;
        let rows = stmt.query_map(rusqlite::params![id, format!("%{id}%")], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?.unwrap_or_default()))
        })?;
        for (vid, aliases) in rows.flatten() {
            let names = std::iter::once(vid.as_str()).chain(aliases.split_whitespace());
            if names.clone().any(|n| n.eq_ignore_ascii_case(id)) {
                for n in names {
                    if !ids.iter().any(|i| i.eq_ignore_ascii_case(n)) {
                        ids.push(n.to_string());
                    }
                }
            }
        }
    }
    let by_finding = wpantry::remediation::queue::is_id(id);
    let findings: Vec<wpantry::finding::Finding> = wpantry::reporters::jsonl::findings(&cache)?
        .into_iter()
        .filter(|f| {
            if by_finding {
                f.id().eq_ignore_ascii_case(id)
            } else {
                ids.iter().any(|i| i.eq_ignore_ascii_case(&f.vuln_id))
            }
        })
        .collect();
    if from_scan.is_some()
        && (findings.len() != 1
            || !findings[0].fix_auto
            || findings[0].fix_cmd.is_empty()
            || findings[0].kind == "secret")
    {
        return Err(wpantry::Error::Failed("This finding has no automatic fix in the selected scan.".into()));
    }
    // One finding's fix is the fix of its component: the step covering every
    // open advisory of it in this scan (the highest fixed version), the one
    // the list and a plain `fix` run, so the component's others don't stay open.
    let fixes: Vec<wpantry::finding::Finding> = match findings.as_slice() {
        [one] if one.fix_auto && !one.fix_cmd.is_empty() && one.kind != "secret" => {
            remediation::component_fixes(&wpantry::reporters::jsonl::findings(&cache)?, one)
        }
        _ => findings.clone(),
    };
    if let Some(scan) = from_scan
        && dry_run
        && json
    {
        let (commands, _, _) = remediation::plan(&fixes);
        let [command] = commands.as_slice() else {
            return Err(wpantry::Error::Failed("This finding has no automatic fix in the selected scan.".into()));
        };
        // serde_json is only a dev-dependency here: the bin builds its JSON with J.
        say(&obj([("schema", J::Int(SCHEMA)), ("scan", J::Int(scan)), ("command", command.as_str().into())]).dumps());
        cache.close()?;
        return Ok(EXIT_OK);
    }
    // A committed secret is fixed at a terminal, step by step.
    if by_finding && findings.first().is_some_and(|f| f.kind == "secret") {
        cache.close()?;
        return cmd_fix_secret(id, dry_run, no_input);
    }
    let stopgap = if by_finding { None } else { mitigate::stopgap(id) };
    let interactive = !no_input && std::io::stdin().is_terminal();
    let bundled = if by_finding { None } else { wpantry::checks::mitigation(id) };
    let shown = stopgap.filter(|s| s.name.eq_ignore_ascii_case(id)).map_or(id, |s| s.name);
    show(&format!(
        "==> {shown}: {}{}",
        match findings.len() {
            0 => "not in the last scan's findings".to_string(),
            1 => format!("1 finding in the last scan ({} {})", findings[0].component, findings[0].version),
            n => format!("{n} findings in the last scan"),
        },
        if stopgap.is_some() { "; wpantry has a stopgap for it" } else { "" }
    ));
    for f in &findings {
        show(&format!(
            "  {} {} {} ({}) {}",
            if f.status == "fail" { "✗" } else { "⚠" },
            f.component,
            f.version,
            f.kind,
            f.location
        ));
    }
    let mut status = EXIT_OK;
    let mut did_something = false;
    // the unattended fixes (a version bump), the way `fix` runs them
    if findings.iter().any(|f| f.fix_auto && !f.fix_cmd.is_empty()) {
        // as `fix`: without a terminal they run; a terminal is asked
        let confirm = |cmds: &[String]| {
            if yes || !interactive {
                return true;
            }
            for c in cmds {
                show(&format!("  • {c}"));
            }
            progress::Progress::new(false).ask("Run these now?", true).unwrap_or(false)
        };
        let auto: Vec<wpantry::finding::Finding> = fixes.iter().filter(|f| f.fix_auto).cloned().collect();
        let applied = remediation::apply(&auto, dry_run, &confirm, &mut |l| show(l));
        for (cmd, ok) in &applied.ran {
            // The covering fix clears every finding it was chosen among,
            // whichever version each one's own fix names.
            let covers = fixes.len() > findings.len();
            let targets: Vec<String> = auto
                .iter()
                .filter(|f| covers || remediation::is_step_of(&f.fix_cmd, cmd))
                .map(wpantry::history::key_of)
                .collect();
            let failure = applied.failures.iter().find(|x| x.cmd == *cmd);
            wpantry::history::record_fix_outcome(&cache, from_scan, cmd, "mitigate", *ok, &targets, failure)?;
        }
        did_something = dry_run || !applied.ran.is_empty();
        if applied.status != 0 {
            status = EXIT_FAIL;
        }
    }
    // wpantry's own stopgap
    if let Some(s) = stopgap {
        show(&format!("\n==> stopgap: {}{}", s.what, if undo { " (undoing)" } else { "" }));
        let mode = if undo {
            Mode::Remove
        } else if dry_run {
            Mode::DryRun
        } else {
            Mode::Apply
        };
        let confirm = |what: &str| {
            if yes {
                return true;
            }
            if !interactive {
                show(&format!("  ✗ not a terminal: pass --yes to {what} without asking (or --dry-run to look)"));
                return false;
            }
            progress::Progress::new(false).ask(&format!("{what}?"), false).unwrap_or(false)
        };
        let command = format!("wpantry fix {}", s.name);
        let targets: Vec<String> = findings.iter().map(wpantry::history::key_of).collect();
        let done = (s.run)(&mitigate::Real, settings, mode, &confirm, &mut |l| show(l));
        if !dry_run && matches!(done, Ok(Done::Applied) | Err(_)) {
            wpantry::history::record_fix(
                &cache,
                wpantry::history::latest_scan(&cache)?,
                &command,
                "stopgap",
                done.is_ok(),
                &targets,
            )?;
            // kept even when the stopgap failed and the run stops here
            cache.commit()?;
        }
        match done? {
            Done::Applied => did_something = true,
            Done::Nothing(why) => {
                show(&format!("  ✓ {why}"));
                did_something = true;
            }
            Done::NotHere(why) => show(&format!("  · {why}")),
            Done::Declined => {
                show("  nothing changed");
                status = EXIT_FAIL;
            }
        }
    }
    // what needs a person: the fix texts that aren't the stopgap's own description
    let manual: Vec<&str> = {
        let mut seen = Vec::new();
        for f in &findings {
            let c = f.fix_cmd.as_str();
            if c.is_empty() || f.fix_auto || seen.contains(&c) || (stopgap.is_some() && bundled.as_deref() == Some(c)) {
                continue;
            }
            seen.push(c);
        }
        seen
    };
    if !manual.is_empty() {
        show("\n==> Needs you:");
        for m in &manual {
            show(&format!("  • {m}"));
        }
        status = EXIT_FAIL;
    }
    if !did_something && manual.is_empty() {
        if let Some(m) = bundled.filter(|_| stopgap.is_none()) {
            show(&format!("\n==> Needs you: {m}"));
        } else if findings.is_empty() && stopgap.is_none() {
            show(&format!(
                "\n✗ nothing known for {id} here: it isn't in the last scan's findings (run wpantry scan) and wpantry has no stopgap for it"
            ));
        } else if findings.is_empty() {
            // a stopgap that was declined is still to do
            if status == EXIT_OK {
                show("  nothing to do here");
            }
            cache.close()?;
            return Ok(status);
        }
        cache.close()?;
        return Ok(EXIT_FAIL);
    }
    cache.close()?;
    Ok(status)
}

/// `mitigate list`: the stopgaps wpantry has, each with whether it applies
/// here (a dry run with the output dropped), and the advisories in the last
/// scan with an unattended fix.
/// `fix list`: what can be fixed, from the latest scan: the update plan in
/// batches, then wpantry's stopgaps and whether each applies here. Nothing
/// runs.
fn cmd_fix_list(json: bool) -> Result<i32> {
    use wpantry::remediation::mitigate::{self, Done, Mode};
    use wpantry::remediation::queue;
    let cache = Cache::open(None)?;
    let latest = wpantry::reporters::latest(&cache, None)?;
    cache.close()?;
    let Some(report) = latest else {
        eprintln!("{}", Style::stderr().red("✗ wpantry: no scan yet: run wpantry scan"));
        return Ok(EXIT_FAIL);
    };
    let findings = &report.outcome.findings;
    let items = queue::items(findings);
    if json {
        say(&obj([
            ("scan", J::Int(report.outcome.scan_id)),
            ("finished", wpantry::history::stamp(report.scan.row.finished_at).into()),
            ("items", J::Arr(items.iter().map(|i| i.to_json()).collect())),
        ])
        .dumps_indent(1));
        return Ok(EXIT_OK);
    }
    let view = wpantry::reporters::view::view(findings);
    show(&format!(
        "==> What wpantry fix can do, from scan #{} ({})",
        report.outcome.scan_id,
        wpantry::history::stamp(report.scan.row.finished_at)
    ));
    show("");
    show("Update plan (wpantry fix runs the automatic ones; --dry-run shows each command first):");
    if view.batches.is_empty() {
        show("  nothing to update");
    }
    for b in &view.batches {
        let mode = match b.mode {
            "auto" => "automatic",
            "manual" => "needs you",
            _ => "optional",
        };
        let cmd = if b.sudo { b.cmd.strip_prefix("sudo ").unwrap_or(&b.cmd) } else { &b.cmd };
        show(&format!(
            "  {mode:<10} {}{}  (clears {})",
            if b.sudo { "[sudo] " } else { "" },
            wpantry::reporters::view::fix_summary(cmd),
            b.findings
        ));
        for l in cmd.lines().skip(1) {
            show(&format!("             {l}"));
        }
    }
    show("");
    show(&format!(
        "Findings in fix order ({}; wpantry fix next takes them one at a time, fix ID fixes one):",
        items.len()
    ));
    for it in items.iter().take(20) {
        let f = it.finding;
        show(&format!(
            "  {} {:<8} {} {} {}",
            it.id,
            it.how.name(),
            if f.status == "fail" { "✗" } else { "⚠" },
            f.component,
            f.vuln_id
        ));
    }
    if items.len() > 20 {
        show(&format!("  … and {} more (wpantry fix list --json lists them all)", items.len() - 20));
    }
    show("");
    show("Fixes wpantry makes itself (wpantry fix NAME; wpantry fix runs the ones that apply):");
    let settings = mitigate::Settings::default();
    for s in mitigate::STOPGAPS {
        let found = findings.iter().any(|f| f.vuln_id.eq_ignore_ascii_case(s.id));
        let state = if s.when_found && !found {
            format!("not needed: the last scan didn't find {}", s.id)
        } else {
            match (s.run)(&mitigate::Real, &settings, Mode::DryRun, &|_| false, &mut |_| {}) {
                Ok(Done::Applied) => {
                    format!("needed here: wpantry fix {} --dry-run shows what it would change", s.name)
                }
                Ok(Done::Nothing(why)) | Ok(Done::NotHere(why)) => why,
                Ok(Done::Declined) => "unreachable on a dry run".into(),
                Err(e) => format!("can't tell: {e}"),
            }
        };
        show(&format!("  {:<20} {} ({})", s.name, s.what, s.id));
        show(&format!("  {:<20} {state}", ""));
    }
    Ok(EXIT_OK)
}

/// `fix next`: the first finding in fix order that no fix has been tried
/// for since the latest scan, with how to carry it out. An agent loops on
/// it: next, the fix (approved), next again; a fresh scan at the end.
fn cmd_fix_next(json: bool) -> Result<i32> {
    use wpantry::remediation::queue;
    let cache = Cache::open(None)?;
    let latest = wpantry::reporters::latest(&cache, None)?;
    let Some(report) = latest else {
        cache.close()?;
        eprintln!("{}", Style::stderr().red("✗ wpantry: no scan yet: run wpantry scan"));
        return Ok(EXIT_FAIL);
    };
    let tried = wpantry::history::tried_since(&cache, report.outcome.scan_id)?;
    cache.close()?;
    let items = queue::items(&report.outcome.findings);
    let (next, left) = queue::next(&items, &tried);
    if json {
        say(&obj([
            ("scan", J::Int(report.outcome.scan_id)),
            ("left", J::Int(left as i64)),
            ("item", next.map_or(J::Null, |i| i.to_json())),
        ])
        .dumps_indent(1));
        return Ok(EXIT_OK);
    }
    let Some(it) = next else {
        show(&format!(
            "✓ nothing left to try from scan #{}: run wpantry scan to see what the fixes cleared",
            report.outcome.scan_id
        ));
        return Ok(EXIT_OK);
    };
    let f = it.finding;
    show(&format!("==> {} of {left} left: {} {} {} ({})", it.id, f.component, f.version, f.vuln_id, f.severity));
    if !f.note.is_empty() {
        show(&format!("  {}", f.note));
    }
    show(&format!(
        "  {}",
        match it.how {
            queue::How::Wpantry => "wpantry runs this fix: look first, then run it once you approve:",
            queue::How::You => "this fix needs you (or an agent you approve) to run:",
            queue::How::Terminal => "a person at a terminal takes this one out of history:",
        }
    ));
    for l in it.run().lines() {
        show(&format!("    {l}"));
    }
    Ok(EXIT_OK)
}

/// A terminal for `fix secret`: questions and the secret on /dev/tty,
/// commands run with their output captured.
struct Tty {
    no_input: bool,
}

impl wpantry::remediation::secret::Io for Tty {
    fn say(&mut self, text: &str) {
        for line in text.lines() {
            show(line);
        }
    }
    fn ask(&mut self, question: &str, default: bool) -> bool {
        if self.no_input {
            return false;
        }
        progress::Progress::new(false).ask(question, default).unwrap_or(false)
    }
    fn secret(&mut self, prompt: &str) -> Option<String> {
        use std::io::{BufRead, Write};
        let tty = std::fs::OpenOptions::new().read(true).write(true).open("/dev/tty").ok()?;
        let stty = |arg: &str| {
            let _ = std::process::Command::new("stty").arg(arg).stdin(tty.try_clone().ok()?).status();
            Some(())
        };
        let _ = (&tty).write_all(prompt.as_bytes());
        stty("-echo")?;
        let mut line = String::new();
        let read = std::io::BufReader::new(&tty).read_line(&mut line);
        stty("echo");
        let _ = (&tty).write_all(b"\n");
        read.ok().filter(|n| *n > 0).map(|_| line.trim_end_matches(['\r', '\n']).to_string())
    }
    fn run(&mut self, argv: &[&str]) -> (bool, String) {
        match std::process::Command::new(argv[0]).args(&argv[1..]).stdin(std::process::Stdio::null()).output() {
            Ok(o) => {
                let mut out = String::from_utf8_lossy(&o.stdout).into_owned();
                out.push_str(&String::from_utf8_lossy(&o.stderr));
                (o.status.success(), out)
            }
            Err(e) => (false, e.to_string()),
        }
    }
}

/// `fix secret ID`: take a committed secret out of git history, guided.
fn cmd_fix_secret(id: &str, dry_run: bool, no_input: bool) -> Result<i32> {
    use wpantry::remediation::secret::{self, Outcome};
    let cache = Cache::open(None)?;
    let findings = wpantry::reporters::jsonl::findings(&cache)?;
    let Some(f) = wpantry::remediation::queue::find(&findings, id) else {
        cache.close()?;
        eprintln!(
            "{}",
            Style::stderr()
                .red(&format!("✗ wpantry: {id} isn't in the last scan's findings: wpantry fix list shows them"))
        );
        return Ok(EXIT_FAIL);
    };
    if f.kind == "secret" && f.location == wpantry::checks::supply_chain::leaks::TESTS {
        cache.close()?;
        eprintln!(
            "{}",
            Style::stderr().red(&format!(
                "✗ wpantry: {id} is one rule's hits in many test files: follow its fix script, which shows each line"
            ))
        );
        return Ok(EXIT_USAGE);
    }
    let Some(target) = secret::target(f, &findings) else {
        cache.close()?;
        eprintln!(
            "{}",
            Style::stderr().red(&format!("✗ wpantry: {id} isn't a committed secret ({} {})", f.kind, f.vuln_id))
        );
        return Ok(EXIT_USAGE);
    };
    if !dry_run && (no_input || !std::io::stdin().is_terminal()) {
        cache.close()?;
        eprintln!(
            "{}",
            Style::stderr().red("✗ wpantry: fix secret asks for the secret with echo off: run it at a terminal (--dry-run prints the steps)")
        );
        return Ok(EXIT_FAIL);
    }
    let home = wpantry::utils::files::home();
    let work = std::env::temp_dir().join(format!("wpantry-rewrite-{}", std::process::id()));
    let outcome = secret::run(&target, &mut Tty { no_input }, dry_run, &work, &home);
    let keys: Vec<String> = findings
        .iter()
        .filter(|x| x.kind == "secret" && x.component == f.component)
        .map(wpantry::history::key_of)
        .collect();
    let (command, ok) = match &outcome {
        Ok(Outcome::Ignored) => (format!("wpantry fix secret {id} (ignored)"), true),
        Ok(Outcome::Rewritten { pushed: true }) => (format!("wpantry fix secret {id} (history rewritten)"), true),
        Err(_) => (format!("wpantry fix secret {id}"), false),
        _ => (String::new(), true),
    };
    if !command.is_empty() {
        wpantry::history::record_fix(&cache, wpantry::history::latest_scan(&cache)?, &command, "manual", ok, &keys)?;
    }
    cache.close()?;
    match outcome? {
        Outcome::Shown | Outcome::Ignored | Outcome::Rewritten { pushed: true } => Ok(EXIT_OK),
        Outcome::NotRotated | Outcome::Declined | Outcome::Rewritten { pushed: false } => Ok(EXIT_FAIL),
    }
}

/// `rules`: where the malware scan's rules come from and what compiled;
/// `--update` fetches YARA Forge's package first.
fn cmd_rules(update: bool, json: bool) -> Result<i32> {
    use wpantry::checks::malware;
    if let Some(code) = use_sources_file(None, &[]) {
        return Ok(code);
    }
    let cache = Cache::open(None)?;
    let mut failed = None;
    if update {
        let net = wpantry::utils::net::Http::new();
        let progress = progress::Progress::start();
        progress.set("Fetching YARA Forge's rules");
        let mut why = Vec::new();
        if let Err(e) = malware::yara::update(&cache, &net, true) {
            why.push(format!("YARA Forge: {e}"));
        }
        if wpantry::sources::file::active(malware::yara::ELASTIC) {
            progress.set("Fetching Elastic's rules");
        }
        if let Err(e) = malware::yara::update_elastic(&cache, &net, true) {
            why.push(format!("Elastic: {e}"));
        }
        failed = (!why.is_empty()).then(|| why.join("; "));
        progress.finish();
    }
    let dir = malware::yara::rules_dir(&cache);
    let (loaded, all) = rules_loads(&dir);
    cache.close()?;
    let stats = all.rules.stats();
    if json {
        let sources = all
            .sources
            .iter()
            .map(|(n, c)| obj([("source", n.as_str().into()), ("rules", J::Int(*c as i64))]))
            .collect();
        say(&obj([
            ("directory", dir.to_string_lossy().as_ref().into()),
            ("sources", J::Arr(sources)),
            ("rules", J::Int(stats.rules as i64)),
            ("this_system", J::Int(loaded.rules.rules().len() as i64)),
            ("rejected", J::Int(all.rules.rejected.len() as i64)),
            ("update_failed", failed.as_deref().map_or(J::Null, |f| f.into())),
        ])
        .dumps_indent(1));
    } else {
        show(&format!("Rules in {}", dir.display()));
        for (name, n) in &all.sources {
            show(&format!("  {n:>6}  {name}"));
        }
        show(&format!(
            "{} rules compile ({} for this system and any; --deep uses all), {} rejected",
            stats.rules,
            loaded.rules.rules().len(),
            all.rules.rejected.len()
        ));
        if let Some(f) = &failed {
            show(&format!("Not updated: {f}"));
        }
    }
    Ok(if failed.is_some() { EXIT_FAIL } else { EXIT_OK })
}

/// The two loads `rules` reports, `(this system's, all)`. The sources are
/// configured for a scan that isn't `--deep`, so the load of all rules
/// asks which sources a `--deep` scan uses: with the default `active` a
/// `tier = "deep"` source would be left out of "all", and the compiled
/// copy of all rules, named by the files it was made from, would differ
/// from `scan --deep`'s, so each run replaced the other's.
fn rules_loads(
    dir: &std::path::Path,
) -> (wpantry::checks::malware::yara::Loaded, wpantry::checks::malware::yara::Loaded) {
    use wpantry::checks::malware::yara;
    use wpantry::sources::file;
    let this_system = yara::load(dir, false, &|id: &str| file::active(id));
    let all = yara::load(dir, true, &|id: &str| file::active_when_deep(id));
    (this_system, all)
}

/// Use the sources file (`file`, else `~/.config/wpantry/sources.toml` when
/// there is one) and the `added` ones (`--add-sources FILE`) for this run;
/// the exit code when they can't be used.
fn use_sources_file(file: Option<&std::path::Path>, added: &[std::path::PathBuf]) -> Option<i32> {
    use wpantry::sources::file as sources;
    let files = match sources::read_files(file, added) {
        Ok(f) => f,
        Err((_, why)) => {
            eprintln!("wpantry: error: {why}");
            return Some(EXIT_USAGE);
        }
    };
    if let Err(e) = sources::configure_files(&files, false) {
        eprintln!("wpantry: error: {e}");
        return Some(EXIT_USAGE);
    }
    None
}

/// For a scan with `--add-sources`: a usage error, before the scan, when an
/// added file can't be read or used (an option given must not be passed
/// over quietly). A fault in the user's own file alone is left to the scan,
/// which reports it as without `--add-sources`.
fn check_added_sources(file: Option<&std::path::Path>, added: &[std::path::PathBuf]) -> Option<i32> {
    use wpantry::sources::file as sources;
    if added.is_empty() {
        return None;
    }
    let files = match sources::read_files(file, added) {
        Ok(f) => f,
        Err((name, _)) if name == sources::USER_FILE_NAME => return None,
        Err((_, why)) => {
            eprintln!("wpantry: error: {why}");
            return Some(EXIT_USAGE);
        }
    };
    if sources::merged_files(&files[..files.len() - added.len()]).is_err() {
        return None;
    }
    if let Err(e) = sources::merged_files(&files) {
        eprintln!("wpantry: error: {e}");
        return Some(EXIT_USAGE);
    }
    None
}

/// `sources`: every outside source and what its fetches came to.
fn cmd_sources(json: bool, file: Option<std::path::PathBuf>, added: &[std::path::PathBuf]) -> Result<i32> {
    use wpantry::sources::file as sources;
    if let Some(code) = use_sources_file(file.as_deref(), added) {
        return Ok(code);
    }
    let user = sources::effective().user.clone();
    let cache = Cache::open(None)?;
    let all = wpantry::sources::fetch::listing(&cache)?;
    // A folder of OSV records: how many records its last good read holds,
    // and how many of its files were skipped.
    let mut counts = std::collections::HashMap::new();
    for l in all.iter().filter(|l| wpantry::sources::osv_dir::is_osv_dir(&l.source)) {
        if let Some(n) = wpantry::sources::osv_dir::counts(&cache, &l.source.id)? {
            counts.insert(l.source.id.clone(), n);
        }
    }
    cache.close()?;
    let now = wpantry::utils::os::now();
    let when = |t: f64| if t > 0.0 { J::Float(t) } else { J::Null };
    if json {
        let rows = all
            .iter()
            .map(|l| {
                let s = &l.source;
                obj([
                    ("id", s.id.as_str().into()),
                    ("kind", s.kind.as_str().into()),
                    ("format", s.format.as_str().into()),
                    ("tier", s.tier.as_str().into()),
                    ("host", s.host().map_or(J::Null, |h| h.as_str().into())),
                    ("transport", s.transport.as_str().into()),
                    (
                        "path",
                        if s.transport == wpantry::sources::file::Transport::Local {
                            s.url.as_str().into()
                        } else {
                            J::Null
                        },
                    ),
                    ("user", J::Bool(user.contains(&s.id))),
                    ("license", s.license.as_str().into()),
                    ("redistribute", J::Bool(s.redistribute)),
                    ("refresh_seconds", J::Float(s.refresh)),
                    ("sends", if s.sends.is_empty() { J::Null } else { s.sends.as_str().into() }),
                    ("last_attempt", when(l.state.attempt)),
                    ("last_success", when(l.state.success)),
                    ("fresh", J::Bool(l.fresh)),
                    ("error", if l.state.error.is_empty() { J::Null } else { l.state.error.as_str().into() }),
                    ("records", counts.get(&s.id).map_or(J::Null, |n| J::Int(n.0 as i64))),
                    ("skipped", counts.get(&s.id).map_or(J::Null, |n| J::Int(n.1 as i64))),
                ])
            })
            .collect();
        say(&obj([("sources", J::Arr(rows))]).dumps_indent(1));
        return Ok(EXIT_OK);
    }
    for l in &all {
        let s = &l.source;
        let fetched = if l.state.success > 0.0 {
            format!(
                "{} ago{}",
                schedule::ago((now - l.state.success).max(0.0) as u64),
                if l.fresh { "" } else { ", stale" }
            )
        } else {
            "never fetched".to_string()
        };
        let host = match s.transport {
            wpantry::sources::file::Transport::Local => s.url.clone(),
            _ => s.host().unwrap_or_else(|| "git".into()),
        };
        let host = if user.contains(&s.id) { format!("{host} (yours)") } else { host };
        show(&format!("{:<28} {:<18} {:<7} {:<34} {}", s.id, s.kind, s.tier.as_str(), host, fetched));
        show(&format!(
            "{:<28} licence: {}{}",
            "",
            s.license,
            if s.redistribute { "" } else { " (fetched here, never redistributed)" }
        ));
        if let Some((records, skipped)) = counts.get(&s.id) {
            show(&format!(
                "{:<28} {records} {} loaded, {skipped} {} skipped",
                "",
                if *records == 1 { "record" } else { "records" },
                if *skipped == 1 { "file" } else { "files" }
            ));
        }
        if !l.state.error.is_empty() {
            show(&format!("{:<28} last error: {}", "", l.state.error));
        }
    }
    Ok(EXIT_OK)
}

/// `rules goodware`: rebuild the goodware database; returns how many files it read.
fn cmd_rules_goodware() -> Result<usize> {
    let cache = Cache::open(None)?;
    let progress = progress::Progress::start();
    let status = |m: &str| progress.set(m);
    let files = wpantry::checks::malware::rulegen::goodware_files(&wpantry::checks::malware::rulegen::goodware_dirs());
    let read = wpantry::checks::malware::rulegen::build(&cache, &files, &status);
    progress.finish();
    let read = read?;
    cache.close()?;
    note(&format!("goodware: {read} system programs read"));
    Ok(read)
}

/// `rules gen`: a rule from samples, checked against the goodware.
fn cmd_rules_gen(
    samples: &[std::path::PathBuf],
    category: &str,
    family: Option<&str>,
    name: Option<&str>,
    out: Option<&std::path::Path>,
) -> Result<i32> {
    use wpantry::checks::malware::rulegen;
    if !rulegen::built(&Cache::open(None)?)? {
        cmd_rules_goodware()?;
    }
    let cache = Cache::open(None)?;
    let family = family.map(str::to_string).unwrap_or_else(|| {
        samples[0].file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_else(|| "Unknown".into())
    });
    let name = name.map(str::to_string).unwrap_or_else(|| rulegen::rule_name(&family, category));
    let mut hashes = Vec::new();
    for s in samples {
        hashes.push(wpantry::utils::sha256::hex(&std::fs::read(s)?));
    }
    let date = wpantry::history::stamp(wpantry::utils::os::now());
    let describe = rulegen::Describe {
        name: &name,
        category,
        family: &family,
        author: "wpantry rules gen",
        reference: "",
        date: date.get(..10).unwrap_or(&date),
        hashes: &hashes,
    };
    let Some(output) = rulegen::run(&cache, samples, &describe)? else {
        note("no rule: the samples share nothing that this machine's programs don't also have");
        return Ok(EXIT_FAIL);
    };
    cache.close()?;
    match out {
        Some(path) => {
            std::fs::write(path, &output.text)?;
            std::fs::write(path.with_extension("test.toml"), &output.test_toml)?;
            note(&format!(
                "wrote {} ({} strings, {} code snippets) and its test file",
                path.display(),
                output.strings,
                output.opcodes
            ));
        }
        None => say(&output.text),
    }
    if !output.false_positives.is_empty() {
        for f in &output.false_positives {
            note(&format!("false positive: the rule matches {}", f.display()));
        }
        return Ok(EXIT_FAIL);
    }
    Ok(EXIT_OK)
}

/// `skill` and `licenses`: a bundled text on stdout, as is. A reader that
/// stops early (`wpantry licenses | head`) ends it quietly, as with `cat`.
/// `ignore add | list | remove`: the library decides and logs; this prints
/// its JSON (also for a refusal, with the message on stderr) or its lines.
fn cmd_ignore(action: IgnoreAction, json: bool) -> Result<i32> {
    use wpantry::checks::ignore_edit::Env;
    let cache = Cache::open(None)?;
    // A repo's file is the one the latest scan read, which depends on where it started.
    let env = match wpantry::history::latest_scan_paths(&cache)? {
        Some(paths) => Env::real().scanned(&paths),
        None => Env::real(),
    };
    let reply = match &action {
        IgnoreAction::Add { id, scope, reason, all_places } => wpantry::remediation::dismiss::add(
            &cache,
            &env,
            id,
            *scope,
            reason.as_deref(),
            *all_places,
            wpantry::utils::os::now(),
        ),
        IgnoreAction::List { path } => wpantry::remediation::dismiss::list(&cache, &env, path.as_deref()),
        IgnoreAction::Remove { id, path } => wpantry::remediation::dismiss::remove(&cache, &env, id, path.as_deref()),
    };
    cache.close()?;
    let reply = reply?;
    if json {
        say(&reply.json.dumps_indent(1));
    } else {
        for line in &reply.lines {
            show(line);
        }
    }
    if let Some(e) = &reply.error {
        eprintln!("{}", Style::stderr().red(&format!("✗ wpantry: {}", style::clean(e))));
    }
    Ok(reply.code)
}

/// `recheck ID... --from-scan N`: findings of the latest scan, looked at
/// again on their own. Prints one line (or with `--json` one object) per id,
/// as each is decided, and exits 1 when any is still present, else 3 when
/// any could not be told, else 0. With one id that is exactly its own
/// answer's exit code. A cache that can't be opened or written is "could not
/// tell" too: the program that asked gets its object either way.
fn cmd_recheck(ids: &[String], from_scan: i64, json: bool, stop_at_present: bool) -> Result<i32> {
    use wpantry::remediation::recheck::{self, Outcome, State, Verdict};
    let (mut present, mut unknown) = (false, false);
    let mut print = |o: Outcome| {
        present |= o.verdict.state == State::StillPresent;
        unknown |= o.verdict.state == State::Unknown;
        let Outcome { finding, scan, verdict, keys } = o;
        if json {
            emit(
                &obj([
                    ("schema", J::Int(SCHEMA)),
                    ("finding", finding.as_str().into()),
                    ("scan", J::Int(scan)),
                    ("state", verdict.state.name().into()),
                    ("reason", verdict.reason.into()),
                    ("detail", verdict.detail.as_str().into()),
                    ("keys", J::Arr(keys.iter().map(|k| k.as_str().into()).collect())),
                ])
                .dumps(),
            );
        } else {
            say(&format!("{finding}: {} ({}). {}", verdict.state.name(), verdict.reason, verdict.detail));
        }
    };
    let broken = |id: &str, e: &wpantry::Error| {
        let first = e.to_string().lines().next().unwrap_or("").trim().to_string();
        let reason = if matches!(e, wpantry::Error::Cache(_)) { "cache" } else { "error" };
        let detail = format!("The cache could not be read or written ({first}); nothing was changed.");
        Outcome {
            finding: recheck::canonical(id),
            scan: from_scan,
            verdict: Verdict::unknown(reason, detail),
            keys: Vec::new(),
        }
    };
    match Cache::open(None) {
        Err(e) => ids.iter().for_each(|id| print(broken(id, &e))),
        Ok(cache) => {
            if let Err(failed) = recheck::recheck_many(cache, ids, from_scan, stop_at_present, &mut print) {
                print(broken(&failed.id, &failed.error));
            }
        }
    }
    Ok(if present {
        EXIT_FAIL
    } else if unknown {
        EXIT_INTERNAL
    } else {
        EXIT_OK
    })
}

fn cmd_print(text: &str) -> Result<i32> {
    let mut out = std::io::stdout().lock();
    match out.write_all(text.as_bytes()).and_then(|()| out.flush()) {
        Err(e) if e.kind() != std::io::ErrorKind::BrokenPipe => Err(e.into()),
        _ => Ok(EXIT_OK),
    }
}

fn dispatch(cmd: Command) -> Result<i32> {
    match cmd {
        Command::Scan(mut c) => {
            // A changes scan's report goes to stdout, never to a file.
            if c.changes.is_none() {
                c.show = resolve(c.show, std::io::stdout().is_terminal(), wpantry::utils::os::now());
            }
            cmd_scan(c)
        }
        Command::Search { query, applicable, limit, json } => cmd_search(&query, applicable, limit, json),
        Command::Breach { enable, disable } => cmd_breach(enable, disable),
        Command::Watch { json, offline } => cmd_watch(json, offline),
        Command::Version { json } => cmd_version(json),
        Command::Tools { json } => cmd_tools(json),
        Command::Skill => cmd_print(wpantry::SKILL),
        Command::Licenses => cmd_print(NOTICES),
        Command::Ignore { action, json } => cmd_ignore(action, json),
        Command::Sources { json, file, added } => cmd_sources(json, file, &added),
        Command::Rules { action, samples, update, json, category, family, name, out } => match action.as_str() {
            "gen" => cmd_rules_gen(&samples, &category, family.as_deref(), name.as_deref(), out.as_deref()),
            "goodware" => cmd_rules_goodware().map(|_| EXIT_OK),
            _ => cmd_rules(update, json),
        },
        Command::Report(show) => tell_unfinished()
            .and_then(|()| cmd_report(&resolve(show, std::io::stdout().is_terminal(), wpantry::utils::os::now()))),
        Command::Sync { refresh, json } => cmd_sync(refresh, json),
        Command::Schedule { action, every, at, dry_run, json } => cmd_schedule(&action, &every, &at, dry_run, json),
        Command::Cache { action: _, older_than } => cmd_cache_prune(older_than),
        Command::Runs { json } => tell_unfinished().and_then(|()| cmd_runs(json)),
        Command::Prune { ids } => cmd_prune(&ids),
        Command::Recheck { ids, from_scan, json, stop_at_first_present } => {
            cmd_recheck(&ids, from_scan, json, stop_at_first_present)
        }
        Command::Update { check, json, yes, no_input, offline, version } => {
            update::run(update::Update { check, json, yes, no_input, offline, version })
        }
        Command::Mitigate { target, dry_run, yes, no_input, undo, bundle, hours, json, from_scan } => {
            // fix list, next and ID read the latest kept scan: say when a
            // scan since then never finished, as report does.
            tell_unfinished()?;
            match target {
                Target::List => cmd_fix_list(json),
                Target::Next => cmd_fix_next(json),
                Target::Secret(id) => cmd_fix_secret(&id, dry_run, no_input),
                Target::Id(id) => cmd_mitigate(
                    &id,
                    FixOne {
                        from_scan,
                        dry_run,
                        json,
                        yes,
                        no_input,
                        undo,
                        settings: wpantry::remediation::mitigate::Settings { bundle, hours },
                    },
                ),
            }
        }
    }
}

fn main() {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let code = match args::parse(&argv) {
        Parsed::Help(text) => {
            print!("{text}");
            EXIT_OK
        }
        Parsed::Usage(text) => {
            eprint!("{}", text.replace("\nerror: ", &format!("\n{} ", Style::stderr().red("error:"))));
            EXIT_USAGE
        }
        // A crash is an internal error, never "clean" or "fail".
        Parsed::Run(cmd) => match std::panic::catch_unwind(|| dispatch(cmd)) {
            Ok(Ok(code)) => code,
            // The cache can't be opened or written, a file we need is gone.
            Ok(Err(e)) => {
                match events::active() {
                    // `done` carries it: stderr is the events' stream.
                    Some(ev) => ev.finish(EXIT_INTERNAL, Some(&e.to_string())),
                    None => eprintln!("{}", Style::stderr().red(&format!("✗ wpantry: {e}"))),
                }
                EXIT_INTERNAL
            }
            Err(_) => EXIT_INTERNAL,
        },
    };
    let _ = std::io::stdout().flush();
    // `scan --events`: `done` is the last line, with the exit code.
    if let Some(ev) = events::active() {
        ev.finish(code, None);
        // A crash is named in `done.error`; its text is also the last line, as
        // plain text after `done` (the panic hook that would have printed it
        // is replaced). A failed write to a reader that is gone is ignored.
        if let Some(text) = ev.trailer() {
            let _ =
                writeln!(std::io::stderr(), "{}", Style::stderr().red(&format!("✗ wpantry: {}", style::clean(&text))));
        }
    }
    std::process::exit(code);
}

#[cfg(test)]
#[path = "main_tests.rs"]
mod tests;
