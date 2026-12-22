//! How often KeyBook asks: the protection modes.
//!
//! A mode is two periods. The first says how long an entered password keeps the vault open, the
//! second how long a confirmed fingerprint keeps one secret released to one program. Both count
//! from the moment the user confirmed; using the vault does not extend them.
//!
//! The mode lives in `protection.json` next to the vault, signed with the vault key, so another
//! program cannot quietly pick a weaker one. A file that is missing, unreadable or signed with
//! something else means Manual, the strictest mode. An old signed copy put back by hand still
//! passes: it was the user's own choice once, and the fingerprint on a change does not cover it.

use crate::model::now_us;
use anyhow::{Context, Result};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::collections::HashMap;
use std::path::Path;

const FILE: &str = "protection.json";
const VERSION: u32 = 1;
const HOUR_US: u64 = 3_600_000_000;

/// How long one confirmation lasts. A later variant is a weaker one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Period {
    /// Asked every time.
    #[serde(rename = "every")]
    Every,
    #[serde(rename = "1h")]
    Hour,
    #[serde(rename = "8h")]
    EightHours,
    #[serde(rename = "24h")]
    Day,
    /// Until the computer restarts or KeyBook is locked.
    #[serde(rename = "restart")]
    Restart,
}

impl Period {
    pub const ALL: [Period; 5] = [Period::Every, Period::Hour, Period::EightHours, Period::Day, Period::Restart];

    /// The name used in the file, the CLI and the app.
    pub fn id(self) -> &'static str {
        match self {
            Period::Every => "every",
            Period::Hour => "1h",
            Period::EightHours => "8h",
            Period::Day => "24h",
            Period::Restart => "restart",
        }
    }

    /// For the fingerprint prompt: how long this answer lasts. None when it covers this time only.
    pub fn in_words(self) -> Option<&'static str> {
        match self {
            Period::Every => None,
            Period::Hour => Some("for 1 hour"),
            Period::EightHours => Some("for 8 hours"),
            Period::Day => Some("for 24 hours"),
            Period::Restart => Some("until the computer restarts"),
        }
    }

    /// A confirmation given at `since` still counts at `now` (both from `uptime_us`).
    pub fn holds(self, since: u64, now: u64) -> bool {
        let hours = match self {
            Period::Every => return false,
            Period::Restart => return true,
            Period::Hour => 1,
            Period::EightHours => 8,
            Period::Day => 24,
        };
        now.checked_sub(since).is_some_and(|age| age < hours * HOUR_US)
    }
}

impl std::str::FromStr for Period {
    type Err = String;
    fn from_str(s: &str) -> std::result::Result<Self, String> {
        Period::ALL.into_iter().find(|p| p.id() == s).ok_or_else(|| format!("{s:?} is not one of every, 1h, 8h, 24h, restart"))
    }
}

impl std::fmt::Display for Period {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.id())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    Manual,
    Balanced,
    Auto,
    Custom,
}

impl Mode {
    pub const ALL: [Mode; 4] = [Mode::Manual, Mode::Balanced, Mode::Auto, Mode::Custom];

    pub fn id(self) -> &'static str {
        match self {
            Mode::Manual => "manual",
            Mode::Balanced => "balanced",
            Mode::Auto => "auto",
            Mode::Custom => "custom",
        }
    }
}

impl std::str::FromStr for Mode {
    type Err = String;
    fn from_str(s: &str) -> std::result::Result<Self, String> {
        Mode::ALL.into_iter().find(|m| m.id() == s).ok_or_else(|| format!("{s:?} is not one of manual, balanced, auto, custom"))
    }
}

impl std::fmt::Display for Mode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.id())
    }
}

/// The mode in force and its two periods.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Policy {
    pub mode: Mode,
    /// How long an entered password keeps the vault open. Without a password (the key is in the
    /// Keychain) it does nothing.
    pub password: Period,
    /// How long a confirmed fingerprint keeps a secret released to the same program.
    pub fingerprint: Period,
}

impl Policy {
    pub const MANUAL: Policy = Policy { mode: Mode::Manual, password: Period::Every, fingerprint: Period::Every };
    pub const BALANCED: Policy = Policy { mode: Mode::Balanced, password: Period::Day, fingerprint: Period::Every };
    pub const AUTO: Policy = Policy { mode: Mode::Auto, password: Period::Day, fingerprint: Period::Day };

    /// The policy of a mode. The periods count only for Custom; the other modes have their own.
    pub fn new(mode: Mode, password: Period, fingerprint: Period) -> Policy {
        match mode {
            Mode::Manual => Policy::MANUAL,
            Mode::Balanced => Policy::BALANCED,
            Mode::Auto => Policy::AUTO,
            Mode::Custom => Policy { mode, password, fingerprint },
        }
    }

    /// Asks less often than `other` in at least one of the two. Such a change needs a fingerprint.
    pub fn weaker_than(&self, other: &Policy) -> bool {
        self.password > other.password || self.fingerprint > other.fingerprint
    }
}

#[derive(Serialize, Deserialize)]
struct Stored {
    v: u32,
    mode: Mode,
    password: Period,
    fingerprint: Period,
    changed_us: i64,
    mac: String,
}

impl Stored {
    /// HMAC-SHA256 with the vault key over every field in a fixed order.
    fn mac(&self, key: &str) -> Hmac<Sha256> {
        let mut m = <Hmac<Sha256> as hmac::digest::KeyInit>::new_from_slice(key.as_bytes()).expect("hmac accepts any key length");
        m.update(format!("keybook protection\n{}\n{}\n{}\n{}\n{}", self.v, self.mode, self.password, self.fingerprint, self.changed_us).as_bytes());
        m
    }
}

/// The policy of the vault in `dir`, checked with the vault key. Anything wrong with the file gives
/// Manual.
pub fn load(dir: &Path, key: &str) -> Policy {
    let read = || -> Option<Policy> {
        let s: Stored = serde_json::from_slice(&std::fs::read(dir.join(FILE)).ok()?).ok()?;
        if s.v != VERSION {
            return None;
        }
        s.mac(key).verify_slice(&hex::decode(&s.mac).ok()?).ok()?;
        Some(Policy::new(s.mode, s.password, s.fingerprint))
    };
    read().unwrap_or(Policy::MANUAL)
}

/// Writes the policy, signed with the vault key: next to the file first, then renamed over it.
pub fn save(dir: &Path, key: &str, policy: Policy) -> Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut s = Stored { v: VERSION, mode: policy.mode, password: policy.password, fingerprint: policy.fingerprint, changed_us: now_us(), mac: String::new() };
    s.mac = hex::encode(s.mac(key).finalize().into_bytes());
    let part = dir.join(format!("{FILE}.{}-{}.part", std::process::id(), s.changed_us));
    let written = (|| -> std::io::Result<()> {
        let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&part)?;
        f.write_all(serde_json::to_string_pretty(&s)?.as_bytes())?;
        f.sync_all()?;
        std::fs::rename(&part, dir.join(FILE))
    })();
    if written.is_err() {
        let _ = std::fs::remove_file(&part);
    }
    written.context("the protection mode was not saved")
}

/// Microseconds since the computer started, the time it slept included. A laptop closed for the
/// night must not keep yesterday's confirmations; `Instant` stops during sleep on macOS and Linux.
pub fn uptime_us() -> u64 {
    #[cfg(target_os = "macos")]
    const CLOCK: libc::clockid_t = libc::CLOCK_MONOTONIC_RAW;
    #[cfg(target_os = "linux")]
    const CLOCK: libc::clockid_t = libc::CLOCK_BOOTTIME;
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    const CLOCK: libc::clockid_t = libc::CLOCK_MONOTONIC;
    let mut t = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: clock_gettime only writes the timespec it is given. These clocks always exist.
    unsafe { libc::clock_gettime(CLOCK, &mut t) };
    t.tv_sec as u64 * 1_000_000 + t.tv_nsec as u64 / 1000
}

/// One field of one entry, released to one program.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct Release {
    program: String,
    entry: String,
    field: String,
}

/// The fingerprints the user gave: which program may take which secret again, and since when.
/// Lives in memory only.
#[derive(Default)]
pub struct Grants(HashMap<Release, u64>);

impl Grants {
    fn key(program: &str, entry: &str, field: &str) -> Release {
        Release { program: program.into(), entry: entry.into(), field: field.into() }
    }

    /// The user confirmed at `now`. A program that cannot be told from others is not remembered.
    pub fn confirm(&mut self, program: Option<&str>, entry: &str, field: &str, now: u64) {
        if let Some(p) = program {
            self.0.insert(Self::key(p, entry, field), now);
        }
    }

    /// The user confirmed this very release to this program, and it still counts.
    pub fn holds(&self, program: Option<&str>, entry: &str, field: &str, period: Period, now: u64) -> bool {
        program.and_then(|p| self.0.get(&Self::key(p, entry, field))).is_some_and(|since| period.holds(*since, now))
    }

    pub fn drop_expired(&mut self, period: Period, now: u64) {
        self.0.retain(|_, since| period.holds(*since, now));
    }

    pub fn clear(&mut self) {
        self.0.clear();
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "AGE-SECRET-KEY-1TEST";

    fn tmp(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("kb-policy-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn a_confirmation_lasts_its_period_and_no_longer() {
        let day = 24 * HOUR_US;
        assert!(!Period::Every.holds(5, 5));
        assert!(Period::Hour.holds(5, 5 + HOUR_US - 1) && !Period::Hour.holds(5, 5 + HOUR_US));
        assert!(Period::EightHours.holds(0, 8 * HOUR_US - 1) && !Period::EightHours.holds(0, 8 * HOUR_US));
        assert!(Period::Day.holds(5, 5 + day - 1) && !Period::Day.holds(5, 5 + day));
        assert!(Period::Restart.holds(0, 400 * day));
        assert!(!Period::Day.holds(10, 5), "a time in the future is not a confirmation");
    }

    #[test]
    fn grants_are_per_program_entry_and_field_and_use_does_not_extend_them() {
        let day = 24 * HOUR_US;
        let mut g = Grants::default();
        g.confirm(Some("claude"), "a1", "password", 100);
        g.confirm(None, "b2", "password", 100);
        let holds = |g: &Grants, p, e, f, now| g.holds(p, e, f, Period::Day, now);
        assert!(holds(&g, Some("claude"), "a1", "password", 200));
        assert!(!holds(&g, Some("terminal"), "a1", "password", 200), "another program asks again");
        assert!(!holds(&g, Some("claude"), "b2", "password", 200), "another secret asks again");
        assert!(!holds(&g, Some("claude"), "a1", "totp_code", 200), "another field asks again");
        assert!(!holds(&g, None, "b2", "password", 200), "an unknown program is never remembered");
        for hour in 1..24 {
            assert!(holds(&g, Some("claude"), "a1", "password", 100 + hour * HOUR_US));
        }
        assert!(!holds(&g, Some("claude"), "a1", "password", 100 + day));
        assert!(!g.holds(Some("claude"), "a1", "password", Period::Every, 200), "a stricter mode counts at once");
        g.drop_expired(Period::Day, 100 + day);
        assert!(g.is_empty());
    }

    #[test]
    fn a_saved_mode_is_read_back_only_with_the_same_key() {
        let d = tmp("key");
        assert_eq!(load(&d, KEY), Policy::MANUAL, "no file");
        save(&d, KEY, Policy::AUTO).unwrap();
        assert_eq!(load(&d, KEY), Policy::AUTO);
        assert_eq!(load(&d, "AGE-SECRET-KEY-1OTHER"), Policy::MANUAL);
        let custom = Policy::new(Mode::Custom, Period::Restart, Period::Hour);
        save(&d, KEY, custom).unwrap();
        assert_eq!(load(&d, KEY), custom);
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(d.join(FILE)).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(std::fs::read_dir(&d).unwrap().count(), 1, "no temporary file left");
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_forged_file_means_manual() {
        let d = tmp("forged");
        save(&d, KEY, Policy::BALANCED).unwrap();
        let good = std::fs::read_to_string(d.join(FILE)).unwrap();
        for (from, to) in [("\"balanced\"", "\"auto\""), ("\"every\"", "\"24h\""), ("\"24h\"", "\"restart\""), ("\"v\": 1", "\"v\": 2"), ("\"mac\": \"", "\"mac\": \"00")] {
            let bad = good.replace(from, to);
            assert_ne!(bad, good, "{from}");
            std::fs::write(d.join(FILE), bad).unwrap();
            assert_eq!(load(&d, KEY), Policy::MANUAL, "{from} -> {to}");
        }
        std::fs::write(d.join(FILE), "not json").unwrap();
        assert_eq!(load(&d, KEY), Policy::MANUAL);
        std::fs::write(d.join(FILE), good).unwrap();
        assert_eq!(load(&d, KEY), Policy::BALANCED);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn weaker_means_a_longer_period_on_either_side() {
        let custom = |p, f| Policy::new(Mode::Custom, p, f);
        assert!(Policy::BALANCED.weaker_than(&Policy::MANUAL) && Policy::AUTO.weaker_than(&Policy::BALANCED));
        assert!(!Policy::MANUAL.weaker_than(&Policy::AUTO) && !Policy::AUTO.weaker_than(&Policy::AUTO));
        assert!(custom(Period::Every, Period::Hour).weaker_than(&Policy::BALANCED), "a mixed change is a weaker one");
        assert!(!custom(Period::Hour, Period::Hour).weaker_than(&Policy::AUTO));
        assert_eq!(Policy::new(Mode::Manual, Period::Restart, Period::Restart), Policy::MANUAL, "only Custom has its own periods");
    }

    #[test]
    fn names_round_trip() {
        for p in Period::ALL {
            assert_eq!(p.id().parse::<Period>(), Ok(p));
            assert_eq!(serde_json::to_value(p).unwrap(), p.id());
        }
        for m in Mode::ALL {
            assert_eq!(m.id().parse::<Mode>(), Ok(m));
            assert_eq!(serde_json::to_value(m).unwrap(), m.id());
        }
        assert!("2h".parse::<Period>().is_err() && "yolo".parse::<Mode>().is_err());
    }

    #[test]
    fn the_clock_moves() {
        let a = uptime_us();
        std::thread::sleep(std::time::Duration::from_millis(5));
        let b = uptime_us();
        assert!(b >= a + 4_000, "{a} {b}");
    }
}
