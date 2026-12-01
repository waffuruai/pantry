// SPDX-FileCopyrightText: Waffuru AI, Inc.
// SPDX-License-Identifier: MIT
use super::dns::{NE_DOH, SCUTIL_PLAIN};
use super::*;
use crate::checks::machine::settings::Status;
use crate::checks::machine::testing::machine;

#[test]
fn a_hardened_mac_passes() {
    let r = machine(&[
        ("fdesetup status", "FileVault is On.\n"),
        ("--getglobalstate", "Firewall is enabled. (State = 1)\n"),
        ("--getstealthmode", "Firewall stealth mode is on\n"),
        ("spctl --status", "assessments enabled\n"),
        ("csrutil status", "System Integrity Protection status: enabled.\n"),
        ("AutomaticCheckEnabled", "1\n"),
        ("AutomaticDownload", "1\n"),
        ("CriticalUpdateInstall", "1\n"),
        ("ConfigDataInstall", "1\n"),
        ("AutomaticallyInstallMacOSUpdates", "1\n"),
        ("com.apple.commerce AutoUpdate", "1\n"),
        (
            "print-disabled system",
            "disabled services = {\n\t\"com.openssh.sshd\" => disabled\n\t\"com.apple.screensharing\" => disabled\n\t\"com.apple.smbd\" => disabled\n}\n",
        ),
        ("pgrep -x ARDAgent", ""),
        ("com.apple.nat NAT", "The domain/default pair of (…) does not exist"),
        ("cupsctl", "_share_printers=0\n_debug_logging=0\n"),
        ("GuestEnabled", "0\n"),
        ("autoLoginUser", "The domain/default pair of (…) does not exist"),
        ("RetriesUntilHint", "0\n"),
        ("-screenLock status", "screenLock delay is immediate\n"),
        ("idleTime", "600\n"),
        ("SecureKeyboardEntry", "1\n"),
        ("AutoOpenSafeDownloads", "0\n"),
        ("PrefKeyServicesEnabled", "0\n"),
        ("LDMGlobalEnabled", "1\n"),
        ("plutil -p", NE_DOH),
        (
            "bputil -d",
            "Current local policy:\nOS Type                 : macOS\nSecurity Mode           : Full (smb0: absent)\n",
        ),
        ("id -Gn", "staff everyone localaccounts _appserverusr\n"),
        ("getusingnetworktime", "Network Time: On\n"),
        ("DisableAirDrop", "The domain/default pair of (…) does not exist"),
        ("DiscoverableMode", "Contacts Only\n"),
        ("--getloggingmode", "Log mode is on\n"),
    ]);
    for c in CHECKS {
        if c.id == "POSTURE-XPROTECT" {
            continue; // reads the real filesystem
        }
        let o = (c.probe)(&r);
        assert_eq!(o.status, Status::Pass, "{}: {}", c.id, o.evidence);
    }
}

#[test]
fn a_fresh_mac_fails_the_right_checks() {
    let r = machine(&[
        ("fdesetup status", "FileVault is Off.\n"),
        ("--getglobalstate", "Firewall is off\n"),
        ("--getstealthmode", "Stealth mode disabled\n"),
        ("spctl --status", "assessments disabled\n"),
        ("csrutil status", "System Integrity Protection status: disabled.\n"),
        ("AutomaticCheckEnabled", "1\n"),
        ("AutomaticDownload", "0\n"),
        ("AutomaticallyInstallMacOSUpdates", "The domain/default pair of (…) does not exist"),
        ("com.apple.commerce AutoUpdate", "0\n"),
        (
            "print-disabled system",
            "disabled services = {\n\t\"com.openssh.sshd\" => enabled\n\t\"com.apple.screensharing\" => enabled\n}\n",
        ),
        ("pgrep -x ARDAgent", "812\n"),
        ("com.apple.nat NAT", "{\n    Enabled = 1;\n    PrimaryInterface = {\n    };\n}\n"),
        ("cupsctl", "_share_printers=1\n"),
        ("GuestEnabled", "1\n"),
        ("autoLoginUser", "eric\n"),
        ("RetriesUntilHint", "3\n"),
        ("-screenLock status", "screenLock is off\n"),
        ("idleTime", "0\n"),
        ("SecureKeyboardEntry", "0\n"),
        ("AutoOpenSafeDownloads", "1\n"),
        ("PrefKeyServicesEnabled", "1\n"),
        ("scutil --dns", SCUTIL_PLAIN),
        ("bputil -d", "The tool requires running as root\n"),
        ("SPiBridgeDataType", "Controller:\n      Boot Policy:\n        Secure Boot: Permissive Security\n"),
        ("id -Gn", "staff everyone admin\n"),
        ("getusingnetworktime", "Network Time: Off\n"),
        ("DiscoverableMode", "Everyone\n"),
        ("--getloggingmode", "Log mode is off\n"),
    ]);
    let fails: Vec<&str> = CHECKS
        .iter()
        .filter(|c| c.id != "POSTURE-XPROTECT")
        .filter(|c| (c.probe)(&r).status == Status::Fail)
        .map(|c| c.id)
        .collect();
    for id in [
        "POSTURE-FILEVAULT",
        "POSTURE-FIREWALL",
        "POSTURE-STEALTH",
        "POSTURE-GATEKEEPER",
        "POSTURE-SIP",
        "POSTURE-UPDATES-CHECK",
        "POSTURE-UPDATES-INSTALL",
        "POSTURE-APPSTORE-UPDATES",
        "POSTURE-REMOTE-LOGIN",
        "POSTURE-SCREEN-SHARING",
        "POSTURE-REMOTE-MANAGEMENT",
        "POSTURE-INTERNET-SHARING",
        "POSTURE-PRINTER-SHARING",
        "POSTURE-GUEST",
        "POSTURE-AUTO-LOGIN",
        "POSTURE-PASSWORD-HINTS",
        "POSTURE-SCREEN-LOCK",
        "POSTURE-SCREENSAVER",
        "POSTURE-TERMINAL-SECURE-INPUT",
        "POSTURE-SAFARI-SAFE-FILES",
        "POSTURE-BLUETOOTH-SHARING",
        "POSTURE-DNS-ENCRYPTED",
        "POSTURE-SECURE-BOOT",
        "POSTURE-NOT-ADMIN",
        "POSTURE-TIME-SYNC",
        "POSTURE-AIRDROP",
        "POSTURE-FIREWALL-LOGGING",
    ] {
        assert!(fails.contains(&id), "{id} should fail: {fails:?}");
    }
    // Never enabled is off; Lockdown off is advice, not a failure.
    assert!(!fails.contains(&"POSTURE-FILE-SHARING"));
    assert!(!fails.contains(&"POSTURE-LOCKDOWN"));
    assert_eq!((integrity::LOCKDOWN.probe)(&r).status, Status::Manual);
}

#[test]
fn no_answer_is_unknown_not_a_pass() {
    let r = |_: &[&str]| String::new();
    for id in [
        "POSTURE-FILEVAULT",
        "POSTURE-FIREWALL",
        "POSTURE-GATEKEEPER",
        "POSTURE-SIP",
        "POSTURE-SCREEN-LOCK",
        "POSTURE-REMOTE-LOGIN",
        "POSTURE-PRINTER-SHARING",
        "POSTURE-DNS-ENCRYPTED",
        "POSTURE-SECURE-BOOT",
        "POSTURE-NOT-ADMIN",
    ] {
        let c = CHECKS.iter().find(|c| c.id == id).unwrap();
        assert_eq!((c.probe)(&r).status, Status::Unknown, "{id}");
    }
}

#[test]
fn macos_27s_missing_key_wording_reads_as_unset() {
    // macOS 27 wording for a key that isn't set: no automatic login, AirDrop's
    // mode never chosen, no screen saver delay of its own.
    let r = machine(&[
        ("autoLoginUser", "Error: Could not find key 'autoLoginUser' in domain 'com.apple.loginwindow'.\n"),
        ("DisableAirDrop", "Error: Could not find key 'DisableAirDrop' in domain 'com.apple.NetworkBrowser'.\n"),
        ("DiscoverableMode", "Error: Could not find key 'DiscoverableMode' in domain 'com.apple.sharingd'.\n"),
    ]);
    let by_id = |id: &str| (CHECKS.iter().find(|c| c.id == id).expect(id).probe)(&r);
    assert_eq!(by_id("POSTURE-AUTO-LOGIN").status, Status::Pass);
    assert_eq!(by_id("POSTURE-AIRDROP").status, Status::Pass);
    assert_eq!(
        read(&r, "com.apple.loginwindow", "autoLoginUser"),
        "The domain/default pair of (com.apple.loginwindow, autoLoginUser) does not exist"
    );
}
