// SPDX-FileCopyrightText: Waffuru AI, Inc.
// SPDX-License-Identifier: MIT
use super::*;

fn f(cmd: &str, auto: bool, status: &str) -> Finding {
    Finding {
        kind: "tool".into(),
        component: cmd.rsplit(' ').next().unwrap_or("").into(),
        version: "1".into(),
        vuln_id: "CVE-1".into(),
        status: status.into(),
        fix_cmd: cmd.into(),
        fix_auto: auto,
        ..Default::default()
    }
}

// The test vectors the Python implementation had (`Plan` and `Mise`).
#[test]
fn plan_dedupes_and_splits() {
    let (auto, manual, optional) = plan(&[
        f("brew upgrade a", true, "fail"),
        f("brew upgrade a", true, "fail"),
        f("sudo apt-get install b", false, "fail"),
        f("Update App", false, "warn"),
    ]);
    assert_eq!(
        (auto, manual, optional),
        (
            vec!["brew upgrade a".to_string()],
            vec!["sudo apt-get install b".to_string()],
            vec!["Update App".to_string()]
        )
    );
}

/// Seventeen generic hits in one test-vector file are one decision in
/// the plan, not seventeen steps: one script for all of them.
#[test]
fn secret_hits_in_one_file_are_one_step() {
    use crate::checks::supply_chain::leaks;
    let hit = |n: i64| Finding {
        kind: "secret".into(),
        component: "repo/TestVectors/xts.txt".into(),
        location: format!("line {n}, commit abc"),
        vuln_id: "generic-api-key".into(),
        status: "warn".into(),
        fix_cmd: leaks::fix("~/repo", "TestVectors/xts.txt", &[("generic-api-key", n, "abc")], true),
        ..Default::default()
    };
    let fs: Vec<Finding> = (1..=5).map(hit).collect();
    let (auto, manual, optional) = plan(&fs);
    assert!(auto.is_empty() && manual.is_empty());
    assert_eq!(optional.len(), 1, "{optional:?}");
    let step = &optional[0];
    assert!(step.starts_with("# 5 hits in TestVectors/xts.txt (generic rules: review). If any is real"), "{step}");
    assert!(step.contains("\ngit -C \"$repo\" show abc:TestVectors/xts.txt | sed -n '1p;2p;3p;4p;5p'\n"), "{step}");
    assert!(
        step.ends_with("printf '\\n[secret generic-api-key]\\n%s\\n' /TestVectors/xts.txt >> \"$repo/.pantryignore\""),
        "{step}"
    );
    // Hits of two rules: the section for every secret rule.
    let mut two: Vec<Finding> = (1..=2).map(hit).collect();
    two[1].vuln_id = "jwt".into();
    let (_, _, optional) = plan(&two);
    assert!(
        optional[0].ends_with("printf '\\n[secret]\\n%s\\n' /TestVectors/xts.txt >> \"$repo/.pantryignore\""),
        "{}",
        optional[0]
    );
}

#[test]
fn steps_keep_the_findings_each_command_covers() {
    let fs = [
        f("brew upgrade a", true, "fail"),
        f("brew upgrade a", true, "fail"),
        Finding { component: "b".into(), ..f("sudo apt-get install b", false, "warn") },
        Finding { component: "c".into(), ..f("sudo apt-get install b", false, "fail") },
        Finding { fix_cmd: String::new(), ..f("", false, "fail") },
    ];
    let steps = steps(&fs);
    assert_eq!(steps.len(), 2, "{steps:?}");
    assert_eq!(
        (steps[0].cmd.as_str(), steps[0].mode(), steps[0].findings.as_slice()),
        ("brew upgrade a", "auto", &[0, 1][..])
    );
    // Two components sharing a command are one step; a failing one anywhere makes it manual, not optional.
    assert_eq!(
        (steps[1].cmd.as_str(), steps[1].mode(), steps[1].findings.as_slice()),
        ("sudo apt-get install b", "manual", &[3, 2][..])
    );
}

#[test]
fn one_fix_per_component_covers_every_advisory() {
    let fs: Vec<Finding> = [("CVE-1", "0.23.45"), ("CVE-2", "0.23.46")]
        .iter()
        .map(|(id, safe)| Finding {
            component: "rustls".into(),
            vuln_id: id.to_string(),
            fixed: safe.to_string(),
            ..f(&format!("cargo update -p rustls --precise {safe}"), false, "fail")
        })
        .collect();
    assert_eq!(plan(&fs).1, ["cargo update -p rustls --precise 0.23.46"]);
}

#[test]
fn dryrun_runs_nothing() {
    let mut lines = Vec::new();
    assert_eq!(apply(&[f("false", true, "fail")], true, &|_| true, &mut |l| lines.push(l.to_string())).status, 0);
    assert!(lines.contains(&"  would run: false".to_string()));
    let mut lines = Vec::new();
    assert_eq!(apply(&[f("false", true, "fail")], false, &|_| true, &mut |l| lines.push(l.to_string())).status, 1);
    assert!(lines.contains(&"  ✗ failed: false".to_string()));
    // Declined: the command is offered, and nothing runs.
    let mut lines = Vec::new();
    let offered = std::cell::RefCell::new(Vec::new());
    let decline = |cmds: &[String]| {
        offered.borrow_mut().extend_from_slice(cmds);
        false
    };
    assert_eq!(apply(&[f("false", true, "fail")], false, &decline, &mut |l| lines.push(l.to_string())).status, 0);
    assert_eq!(*offered.borrow(), ["false"]);
    assert!(lines.contains(&"  Nothing was changed.".to_string()));
    assert!(!lines.iter().any(|l| l.contains("failed")));
}

#[test]
fn update_never_upgrades_mise() {
    let fs = [
        Finding { component: "mise".into(), ..f("brew upgrade mise", true, "fail") },
        Finding { component: "node".into(), ..f("mise install node@24.11.1", true, "fail") },
        Finding { component: "all".into(), ..f("brew upgrade", true, "warn") },
    ];
    let (auto, manual, optional) = plan(&fs);
    assert_eq!(
        (auto, manual, optional),
        (vec!["mise install node@24.11.1".to_string()], vec![MISE_FIX.to_string()], vec![])
    );
}

#[test]
fn shlex() {
    assert_eq!(
        shlex_split(r#"cd '/w/my app' && echo "a \"b\" \x" c\ d"#).unwrap(),
        ["cd", "/w/my app", "&&", "echo", r#"a "b" \x"#, "c d"]
    );
    assert_eq!(shlex_split("x 'unclosed"), None);
}

// -- why a fix failed ---------------------------------------------------------
//
// Risk: "✗ failed: <command>" with nothing else leaves the person unable to
// tell a missing tool from a refused version from a full disk. Oracle: what
// the command itself said, as a person reading the terminal would need it:
// its exit code and the end of its stderr, bounded, home shortened, no
// environment, no terminal escapes. The commands are `sh` one-liners: stand-ins
// that print and exit, never a package manager.

#[cfg(unix)]
fn failing(script: &str) -> (Applied, Vec<String>) {
    let mut lines = Vec::new();
    let cmd = format!("sh -c '{script}'");
    let applied = apply(&[f(&cmd, true, "fail")], false, &|_| true, &mut |l| lines.push(l.to_string()));
    (applied, lines)
}

#[cfg(unix)]
#[test]
fn a_failed_fix_says_its_exit_code_and_what_it_wrote_to_stderr() {
    let home = crate::utils::files::test_home();
    let h = crate::utils::files::home().display().to_string();
    let (applied, lines) =
        failing(&format!("echo mise ERROR no such version >&2; echo cannot write {h}/.cache/x >&2; exit 4"));
    assert_eq!(applied.status, 1);
    assert_eq!(applied.ran.len(), 1);
    assert!(!applied.ran[0].1);
    // The line that was there before stays as it was.
    assert!(lines.iter().any(|l| l.starts_with("  ✗ failed: sh -c ")), "{lines:?}");
    assert!(lines.contains(&"    exit code: 4".to_string()), "{lines:?}");
    assert!(lines.contains(&"      mise ERROR no such version".to_string()), "{lines:?}");
    assert!(lines.contains(&"      cannot write ~/.cache/x".to_string()), "{lines:?}");
    let shown = lines.iter().position(|l| l == "    exit code: 4").unwrap();
    assert!(!lines[shown..].iter().any(|l| l.contains(&h)), "the home directory is shortened: {lines:?}");
    let x = &applied.failures[0];
    assert_eq!((x.exit_code, x.reason.as_str()), (Some(4), ""));
    assert_eq!(x.stderr, "mise ERROR no such version\ncannot write ~/.cache/x");
    drop(home);
}

#[cfg(unix)]
#[test]
fn a_success_has_no_failure() {
    let mut lines = Vec::new();
    let a = apply(&[f("sh -c 'echo noise >&2'", true, "fail")], false, &|_| true, &mut |l| lines.push(l.to_string()));
    assert_eq!((a.status, a.ran.len(), a.failures.len()), (0, 1, 0));
    assert!(!lines.iter().any(|l| l.contains("failed") || l.contains("stderr")), "{lines:?}");
}

#[cfg(unix)]
#[test]
fn the_stderr_tail_is_bounded() {
    // 3000 lines of ~10 bytes: more than 20 lines and more than 4 KiB.
    let (a, lines) = failing("i=0; while [ $i -lt 3000 ]; do echo line$i >&2; i=$((i+1)); done; exit 1");
    let x = &a.failures[0];
    let kept: Vec<&str> = x.stderr.lines().collect();
    assert_eq!(kept.len(), run::TAIL_LINES, "{kept:?}");
    assert_eq!((kept[0], kept[19]), ("line2980", "line2999"));
    assert!(x.stderr.len() <= run::TAIL_BYTES);
    assert!(lines.contains(&"    stderr (last 20 lines):".to_string()));
    // One enormous line is cut, not printed whole.
    let (a, _) = failing("head -c 9000 /dev/zero | tr \"\\\\0\" x >&2; exit 1");
    assert!(a.failures[0].stderr.chars().count() <= 401, "{}", a.failures[0].stderr.len());
}

#[test]
fn clean_tail_drops_environment_lines_escapes_and_redraws() {
    // An environment dump is never carried; a line that merely has an `=` is.
    let text = "PATH=/usr/bin\nSECRET_TOKEN=abc\nHOME=/h\nerror: version=3.14 is not installed\n";
    assert_eq!(run::clean_tail(text.as_bytes(), false), "error: version=3.14 is not installed");
    // Colour codes and a progress bar's redraws: what the screen ended on.
    let text = "\u{1b}[31merror\u{1b}[0m: boom\n10%\r50%\rdone\n\u{1b}]0;title\u{7}ok\u{0}\n";
    assert_eq!(run::clean_tail(text.as_bytes(), false), "error: boom\ndone\nok");
    // Cut output starts mid-line: that line is not shown.
    assert_eq!(run::clean_tail(b"rtial line\nwhole line\n", true), "whole line");
    assert_eq!(run::clean_tail(b"", false), "");
    // Invalid UTF-8 doesn't fail it.
    assert_eq!(run::clean_tail(b"bad \xff byte\n", false), "bad \u{fffd} byte");
}

/// Risk: the failure text rewrites a folder whose name only starts like the
/// home directory's (`/Users/sam` inside `/Users/samantha/x` became
/// `~antha/x`), and so says something false about where the program wrote.
/// Oracle: the home directory followed by a name character stays as it is;
/// followed by anything else, or after anything, it is `~`, as before.
#[test]
fn clean_tail_shortens_the_home_directory_only_where_it_is_one() {
    let home = crate::utils::files::test_home();
    let h = crate::utils::files::home().display().to_string();
    let text = format!("{h}/x and {h} and '{h}'\n{h}work/y {h}-old {h}.bak /mnt{h}/z\n");
    assert_eq!(run::clean_tail(text.as_bytes(), false), format!("~/x and ~ and '~'\n{h}work/y ~-old ~.bak /mnt~/z"));
    drop(home);
}

/// Risk: shortening only a "whole" home path keeps the full home path (and
/// the user name in it) in a report wherever it sits next to punctuation the
/// rule did not expect: a `file://` URL, the end of a sentence, a `key=` or
/// `--flag:` prefix, a Windows path. Oracle: every spelling the plain replace
/// shortened is still shortened, and only a longer folder name
/// (`/Users/samantha`) is left; Windows homes too. The home is given, so the
/// table runs the same on every platform.
#[test]
fn shorten_home_keeps_no_home_path_but_leaves_a_longer_folder_name() {
    for (home, line, want) in [
        ("/Users/sam", "cannot write /Users/sam/x", "cannot write ~/x"),
        ("/Users/sam", "/Users/sam", "~"),
        ("/Users/sam", "see file:///Users/sam/x.log", "see file://~/x.log"),
        ("/Users/sam", "it is in /Users/sam.", "it is in ~."),
        ("/Users/sam", "in /Users/sam, /Users/sam; or /Users/sam!", "in ~, ~; or ~!"),
        ("/Users/sam", "\"/Users/sam\" '/Users/sam/a' `/Users/sam`", "\"~\" '~/a' `~`"),
        ("/Users/sam", "HOME=/Users/sam --dir:/Users/sam/b", "HOME=~ --dir:~/b"),
        ("/Users/sam", "(/Users/sam) [/Users/sam] </Users/sam>", "(~) [~] <~>"),
        ("/Users/sam", "/mnt/Users/sam/z /Users/sam-old /Users/sam.bak", "/mnt~/z ~-old ~.bak"),
        ("/Users/sam", "/Users/samantha/x /Users/sam2 /Users/sam_x", "/Users/samantha/x /Users/sam2 /Users/sam_x"),
        ("/Users/sam", "/Users/samantha and /Users/sam/x", "/Users/samantha and ~/x"),
        ("/Users/sam", "/Users/sam/Users/sam", "~~"),
        ("/Users/sam", "/Users/sam\u{e9}", "/Users/sam\u{e9}"),
        (r"C:\Users\sam", r"error: C:\Users\sam\AppData\x.dll", r"error: ~\AppData\x.dll"),
        (r"C:\Users\sam", r"file:///C:\Users\sam\a.txt.", r"file:///~\a.txt."),
        (r"C:\Users\sam", r"C:\Users\samantha\x C:\Users\sam", r"C:\Users\samantha\x ~"),
        ("/Users/sam", "nothing here", "nothing here"),
    ] {
        assert_eq!(run::shorten_home(line, home), want, "{home} in {line}");
    }
}

/// Risk: a failed command's stderr reaches the report and the remediation
/// log with characters that rewrite what a reader sees: right-to-left
/// overrides and zero-width marks (the line reads as something else),
/// device-control and application-command strings whose payload is printed
/// as text, and a character-set escape that leaves its final letter behind.
/// Oracle: only the visible text of each line stays, in order.
#[test]
fn clean_tail_drops_direction_marks_and_every_kind_of_escape_string() {
    let text = "ok\u{202e}evil\u{200b}x\u{2066}y\u{feff}\n\u{1b}(Bplain\n\u{1b}P1;2|secret\u{1b}\\after\n\u{1b}_apc payload\u{7}end\n\u{1b}^pm\u{1b}\\\u{1b}Xsos\u{1b}\\done\n";
    assert_eq!(run::clean_tail(text.as_bytes(), false), "okevilxy\nplain\nafter\nend\ndone");
}

#[cfg(unix)]
#[test]
fn a_fix_that_cannot_start_or_is_stopped_says_so_without_an_exit_code() {
    let r = run::run_bounded(&["/nonexistent/wpantry-no-such-tool".to_string()], std::time::Duration::from_secs(5));
    assert!(
        !r.ok && r.exit_code.is_none() && r.reason.starts_with("`/nonexistent/wpantry-no-such-tool` was not found"),
        "{r:?}"
    );
    let sh = |s: &str| vec!["sh".to_string(), "-c".to_string(), s.to_string()];
    let r = run::run_bounded(&sh("echo slow >&2; sleep 5"), std::time::Duration::from_millis(200));
    assert!(!r.ok && r.exit_code.is_none(), "{r:?}");
    assert_eq!(r.reason, "timed out after 200 ms and was stopped");
    assert_eq!(r.stderr, "slow");
    let r = run::run_bounded(&sh("kill -9 $$"), std::time::Duration::from_secs(5));
    assert_eq!((r.exit_code, r.reason.as_str()), (None, "stopped by a signal"));
    // A command that isn't one word list at all.
    let mut lines = Vec::new();
    let a = apply(&[f("echo 'unclosed", true, "fail")], false, &|_| true, &mut |l| lines.push(l.to_string()));
    assert_eq!(a.status, 1);
    assert!(lines.contains(&"    not a command wpantry can run unattended".to_string()), "{lines:?}");
}

/// A process the fix left running holds stderr open; the report doesn't wait for it.
#[cfg(unix)]
#[test]
fn a_left_behind_process_holding_stderr_does_not_hold_the_report() {
    let start = std::time::Instant::now();
    let (a, _) = failing("sleep 6 & echo partial >&2; exit 2");
    assert!(start.elapsed() < std::time::Duration::from_secs(4), "{:?}", start.elapsed());
    assert_eq!((a.failures[0].exit_code, a.failures[0].stderr.as_str()), (Some(2), "partial"));
}

/// #330: mise was not on the app's PATH, the spawn failed, and the user saw
/// only "failed". Oracle: the line says the program was not found and where
/// wpantry looked (PATH, and the places its installer uses). A name no
/// installer is known for gets PATH only.
#[test]
fn a_fix_program_that_is_not_found_says_where_wpantry_looked() {
    let mut lines = Vec::new();
    let a = apply(&[f("wpantry-no-such-tool upgrade x", true, "fail")], false, &|_| true, &mut |l| {
        lines.push(l.to_string())
    });
    assert_eq!(a.status, 1);
    let why = lines.iter().find(|l| l.contains("was not found")).unwrap_or_else(|| panic!("{lines:?}"));
    assert!(why.contains("`wpantry-no-such-tool` was not found: wpantry looked in PATH ("), "{why}");
    assert!(!why.contains(", and in "), "no installer places for an unknown program: {why}");
    // mise and brew name their installers' places too.
    let m = run::run_bounded(&["wpantry-never-a-tool".to_string()], std::time::Duration::from_secs(1));
    assert!(m.exit_code.is_none() && !m.ok);
    // Per platform, compared as paths (the separator is the host's): the
    // Unix places on Unix, and on Windows only what its installer sets.
    use crate::utils::process::tool_places_on;
    use std::path::{Path, PathBuf};
    let h = Path::new("/h");
    let at = |prefix: &str, name: &str| Path::new(prefix).join("bin").join(name);
    let unix = |name: &str| -> Vec<PathBuf> {
        ["/opt/homebrew", "/usr/local", "/home/linuxbrew/.linuxbrew"].iter().map(|p| at(p, name)).collect()
    };
    let none = |_: &str| None;
    let env = |k: &str| match k {
        "MISE_INSTALL_PATH" => Some("/opt/m/mise".into()),
        "HOMEBREW_PREFIX" => Some("/brew".into()),
        _ => None,
    };
    let mut want = vec![h.join(".local/bin/mise")];
    want.extend(unix("mise"));
    assert_eq!(tool_places_on(false, "mise", h, &none), want);
    assert_eq!(tool_places_on(false, "mise", h, &env)[0], PathBuf::from("/opt/m/mise"));
    let mut want = vec![Path::new("/brew").join("bin/brew")];
    want.extend(unix("brew"));
    assert_eq!(tool_places_on(false, "brew", h, &env), want);
    assert!(tool_places_on(false, "jq", h, &env).is_empty());
    // Windows: no Unix prefixes, no Homebrew, no ~/.local/bin.
    assert!(tool_places_on(true, "mise", h, &none).is_empty());
    assert_eq!(tool_places_on(true, "mise", h, &env), [PathBuf::from("/opt/m/mise")]);
    assert!(tool_places_on(true, "brew", h, &env).is_empty());
    // The host's own list is its platform's.
    assert_eq!(crate::utils::process::tool_places("brew", h, &env), tool_places_on(cfg!(windows), "brew", h, &env));
}

/// A program only in an installer's place is found there when PATH lacks it:
/// only located here, never run (a real mise may be on PATH or not).
#[cfg(unix)]
#[test]
fn a_program_in_its_installers_place_is_found_when_path_lacks_it() {
    use std::os::unix::fs::PermissionsExt;
    let _home = crate::utils::files::test_home();
    let h = crate::utils::files::home();
    let mise = h.join(".local/bin/mise");
    std::fs::create_dir_all(mise.parent().unwrap()).unwrap();
    std::fs::write(&mise, "#!/bin/sh\n").unwrap();
    std::fs::set_permissions(&mise, std::fs::Permissions::from_mode(0o755)).unwrap();
    let found = crate::utils::process::find_tool("mise").unwrap();
    assert!(found == mise || crate::utils::process::which("mise").as_deref() == Some(found.as_path()), "{found:?}");
}

/// A fix of two mise commands is two steps, the first as the finding says
/// and the second never unattended; a script stays one step.
#[test]
fn a_two_line_mise_fix_is_two_steps_and_only_the_first_may_run() {
    let fix = "mise install python@3.14.10\nmise uninstall python@3.14.9";
    let fs = [Finding { component: "python".into(), ..f(fix, true, "fail") }];
    let got: Vec<(String, &str)> = steps(&fs).into_iter().map(|s| (s.cmd.clone(), s.mode())).collect();
    assert_eq!(
        got,
        [("mise install python@3.14.10".to_string(), "auto"), ("mise uninstall python@3.14.9".to_string(), "manual")]
    );
    assert!(is_step_of(fix, "mise uninstall python@3.14.9") && is_step_of(fix, "mise install python@3.14.10"));
    assert!(is_step_of("brew upgrade a", "brew upgrade a") && !is_step_of(fix, "mise install node@1"));
    let script = "# 3 hits\ngit -C x show y";
    assert_eq!(steps(&[f(script, false, "warn")]).len(), 1);
}

/// Risk: `mise install` fails (or is declined, or this is a dry run) and the
/// plan still lists `mise uninstall` of the old version as a step to take:
/// followed, it removes the only working runtime. Oracle: the removal says
/// it waits on the install unless the install ran and worked.
#[test]
fn a_removal_waits_on_the_install_that_replaces_it() {
    let two = |install: &str| Finding {
        component: "python".into(),
        ..f(&format!("{install}\nmise uninstall python@3.14.9"), true, "fail")
    };
    let run = |finding: Finding, dry: bool, yes: bool| {
        let mut lines = Vec::new();
        let applied = apply(&[finding], dry, &|_| yes, &mut |l| lines.push(l.to_string()));
        (applied.status, lines.into_iter().find(|l| l.contains("mise uninstall")).expect("the removal is listed"))
    };
    // `mise` commands the test can run without mise: the plan splits on the word alone.
    let waits = |install: &str| format!("    • mise uninstall python@3.14.9  (only after `{install}` has succeeded)");
    let failing = "mise --wpantry-no-such-flag-or-tool";
    let (status, line) = run(two(failing), false, true);
    assert_eq!((status, line), (1, waits(failing)), "the install failed");
    assert_eq!(run(two(failing), true, true).1, waits(failing), "a dry run installs nothing");
    assert_eq!(run(two(failing), false, false).1, waits(failing), "declined");
    // The removal alone (the fixed version is already there) waits on nothing.
    let alone = Finding { component: "python".into(), ..f("mise uninstall python@3.14.9", false, "fail") };
    assert_eq!(run(alone, false, true).1, "    • mise uninstall python@3.14.9");
    assert_eq!(first_step("mise install python@3.14.10\nmise uninstall python@3.14.9"), "mise install python@3.14.10");
    assert_eq!(first_step("brew upgrade a"), "brew upgrade a");
    assert_eq!(first_step(""), "");
}

/// Risk: a fix that hangs is "stopped" after the deadline by killing the
/// program wpantry started, but the programs it started (an installer's
/// downloader or compiler) go on running, holding their locks and writing
/// into the install the report says was stopped. Oracle: after the deadline
/// the child and the process it started are both gone, the pid the shell
/// wrote down is not alive, and the report still says what happened.
#[cfg(unix)]
#[test]
fn a_fix_that_times_out_does_not_leave_the_programs_it_started_running() {
    let d = crate::utils::temp::TempDir::new("timeout-tree").unwrap();
    let pidfile = d.path().join("grandchild.pid");
    let script = format!("sleep 60 & echo $! > '{}'; wait", pidfile.display());
    let argv = vec!["sh".to_string(), "-c".to_string(), script];
    let r = run::run_bounded(&argv, std::time::Duration::from_millis(500));
    assert_eq!(r.reason, "timed out after 500 ms and was stopped");
    let pid = std::fs::read_to_string(&pidfile).expect("the script wrote the pid of its child").trim().to_string();
    let alive = |pid: &str| {
        std::process::Command::new("kill")
            .args(["-0", pid])
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    };
    // A killed process can take a moment to be reaped.
    let gone = (0..50).any(|_| {
        let gone = !alive(&pid);
        if !gone {
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        gone
    });
    if !gone {
        let _ = std::process::Command::new("kill").args(["-KILL", &pid]).status();
    }
    assert!(gone, "the command's own child {pid} was left running after the timeout");
}

fn whys(lines: &[String]) -> Vec<&str> {
    lines.iter().map(|l| l.trim()).filter(|l| l.starts_with("Why: ")).collect()
}

fn failure_with(stderr: &str) -> run::Failure {
    run::Failure { cmd: "py -m pip install x".into(), exit_code: Some(1), reason: String::new(), stderr: stderr.into() }
}

/// Risk: a pip refusal under PEP 668 reads as a bare exit code. Oracle: the
/// printed lines hold exactly one `Why: ` line, one sentence, indented four
/// spaces, when stderr holds the marker, and none when it does not.
#[cfg(unix)]
#[test]
fn externally_managed_failure_says_why() {
    let (a, lines) = failing("echo error: externally-managed-environment >&2; exit 1");
    assert_eq!(a.failures.len(), 1);
    assert_eq!(
        whys(&lines),
        ["Why: This Python is managed by a package manager, so pip will not change it. \
          Upgrade the package through that package manager instead."]
    );
    assert!(lines.iter().any(|l| l.starts_with("    Why: ")), "{lines:?}");
    let (_, lines) = failing("echo boom >&2; exit 1");
    assert!(whys(&lines).is_empty(), "{lines:?}");
}

/// Risk: on a Python no safe release supports, pip's "No matching
/// distribution" reads as a transient error. Oracle: pip's exact text gives
/// one `Why: ` line naming the package and the safe version.
#[test]
fn no_matching_distribution_says_why_with_name_and_version() {
    let f = failure_with(
        "ERROR: Could not find a version that satisfies the requirement anyio>=4.14.2 (from versions: 1.0, 4.5)\n\
         ERROR: No matching distribution found for anyio>=4.14.2",
    );
    assert_eq!(
        whys(&f.lines()),
        [
            "Why: No release of anyio at or above 4.14.2 supports this Python. Upgrade Python itself, or remove the package."
        ]
    );
    assert!(!f.why().unwrap().contains('\n'));
}

/// Risk: a spawn failure reads as an exit-code-less line with no next step.
/// Oracle: a not-found reason (as `run_bounded` words it) gives the program
/// as the fix names it; a timeout gives no `Why: `.
#[test]
fn a_program_that_is_gone_says_why() {
    let gone = run::Failure {
        cmd: "/opt/gone/bin/python3 -m pip install x".into(),
        exit_code: None,
        reason: "`/opt/gone/bin/python3` was not found, or is not executable".into(),
        stderr: String::new(),
    };
    assert_eq!(
        whys(&gone.lines()),
        [
            "Why: The program this fix runs is no longer at /opt/gone/bin/python3. Scan again so the fix names what is installed now."
        ]
    );
    let timed_out = run::Failure { reason: "timed out after 30 minutes and was stopped".into(), ..gone };
    assert!(whys(&timed_out.lines()).is_empty());
}

/// Risk: an unknown failure gets an invented cause. Oracle: no `Why: ` line,
/// and the stderr tail is still printed.
#[test]
fn an_unrecognised_failure_has_no_why_line() {
    let lines = failure_with("ERROR: something else broke").lines();
    assert!(whys(&lines).is_empty(), "{lines:?}");
    assert!(lines.iter().any(|l| l.contains("something else broke")), "{lines:?}");
}

/// Risk: the requirement in stderr is attacker-shaped and gets pasted into a
/// sentence a person reads. Oracle: control characters, shell syntax, a path
/// or a very long name never reach the `Why: ` line, which falls back to the
/// generic wording.
#[test]
fn a_hostile_requirement_is_not_pasted_into_the_why_line() {
    let long = "a".repeat(5000);
    for bad in [
        "evil\u{1b}[31m>=1.0".to_string(),
        "x;rm>=1".to_string(),
        "/Users/someone/secret>=1".to_string(),
        format!("{long}>=1.0"),
        format!("anyio>={long}"),
        "anyio>=1.0\u{7}".to_string(),
    ] {
        let f = failure_with(&format!("ERROR: No matching distribution found for {bad}"));
        let why = f.why().unwrap();
        assert_eq!(
            why, "No release that fixes this supports this Python. Upgrade Python itself, or remove the package.",
            "{bad:?}"
        );
        assert!(whys(&f.lines()).len() == 1);
    }
}

/// Risk: `fix <ID>` for one finding runs only that advisory's own (lowest)
/// fix, so the component's other advisories stay open. Oracle: the plan the
/// list shows for the same five findings, one step at the highest version.
#[test]
fn one_finding_fix_is_the_components_covering_fix() {
    let five: Vec<Finding> = ["2.8.4", "2.9.0", "2.10.0", "3.0.2", "4.0.0"]
        .iter()
        .enumerate()
        .map(|(i, safe)| Finding {
            kind: "package".into(),
            component: "pip:soupsieve".into(),
            version: "2.8.3".into(),
            location: "/x/bin/python3".into(),
            vuln_id: format!("CVE-{i}"),
            fixed: safe.to_string(),
            ..f(&format!("/x/bin/python3 -m pip install --user --upgrade 'soupsieve>={safe}'"), true, "fail")
        })
        .collect();
    let other = Finding { component: "pip:other".into(), ..f("/x/bin/python3 -m pip install other", true, "fail") };
    let manual = Finding { fix_auto: false, ..five[0].clone() };
    let all: Vec<Finding> = five.iter().cloned().chain([other, manual]).collect();
    let want = "/x/bin/python3 -m pip install --user --upgrade 'soupsieve>=4.0.0'";
    for one in &five {
        let fixes = component_fixes(&all, one);
        assert_eq!(fixes.len(), 5, "only this component's unattended fixes: {fixes:?}");
        assert_eq!(plan(&fixes).0, [want], "{}", one.vuln_id);
    }
    assert_eq!(plan(&[five[0].clone()]).0, ["/x/bin/python3 -m pip install --user --upgrade 'soupsieve>=2.8.4'"]);
    // A finding with no unattended fix of its own gets no company.
    assert_eq!(component_fixes(&all, &five[0]).iter().filter(|f| !f.fix_auto).count(), 0);
}
