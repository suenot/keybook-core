use super::*;

const NOW: i64 = 1_798_000_000_000_000;
const START: &str = "keybook-abcd1234-";

fn name(us: i64) -> String {
    format!("{START}{}.toml", stamp(us))
}

fn good(ok_us: i64, file_us: i64) -> Mark {
    Mark { ok_us, tried_us: ok_us, file_us, name: name(ok_us), bytes: 1, ..Default::default() }
}

#[test]
fn a_stamp_is_the_time_in_utc() {
    assert_eq!(stamp(0), "19700101T000000Z");
    assert_eq!(stamp(1_798_000_000_000_000), "20261223T042640Z");
    assert_eq!(stamp_in(&name(NOW), START), Some("20261223T042640Z"));
    for other in ["keybook-abcd1234-.toml", "keybook-other123-20261223T042640Z.toml", "keybook-abcd1234-20261223T042640Z.toml.part", "keybook-abcd1234-20261223 042640Z.toml", "KeyBook backup 2026-12-17.toml"] {
        assert_eq!(stamp_in(other, START), None, "{other}");
    }
}

#[test]
fn old_copies_go_except_the_newest_of_each_month() {
    // Four copies a day for 100 days.
    let all: Vec<String> = (0..400).map(|i| name(NOW - i * DAY_US / 4)).collect();
    let gone = outdated(&all, START, NOW);
    let left: Vec<&String> = all.iter().filter(|n| !gone.contains(n)).collect();
    let (recent, old): (Vec<&&String>, Vec<&&String>) = left.iter().partition(|n| stamp_in(n, START).unwrap() >= stamp(NOW - KEEP_US).as_str());
    assert_eq!(recent.len(), 31 * 4 + 1);
    let months: Vec<&str> = old.iter().map(|n| &stamp_in(n, START).unwrap()[..8]).collect();
    assert_eq!(months, ["20261031", "20260930"], "November's newest is still recent");
}

#[test]
fn the_newest_copy_and_foreign_files_always_stay() {
    let year = 365 * DAY_US;
    let old = [name(NOW - 2 * year), name(NOW - 2 * year - MINUTE_US)];
    assert_eq!(outdated(&old, START, NOW), [old[1].clone()]);
    assert!(outdated(&old[..1], START, NOW).is_empty());
    let foreign = ["notes.txt".to_string(), "keybook-other123-20200101T000000Z.toml".into(), "keybook-other123-20200102T000000Z.toml".into(), "KeyBook backup 2020-01-01.toml".into()];
    assert!(outdated(&foreign, START, NOW).is_empty());
    assert!(outdated(&[], START, NOW).is_empty());
}

#[test]
fn a_copy_waits_for_quiet_and_for_an_hour() {
    let changed = NOW;
    let m = good(NOW - DAY_US / 2, NOW - DAY_US);
    assert_eq!(m.next(changed + QUIET_US - 1, changed), Next::Later);
    assert_eq!(m.next(changed + QUIET_US, changed), Next::Now);
    let m = good(NOW - MINUTE_US, NOW - DAY_US);
    assert_eq!(m.next(changed + QUIET_US, changed), Next::Later, "less than an hour after the last copy");
    assert_eq!(m.next(NOW - MINUTE_US + GAP_US, changed), Next::Now);
    // A vault that changes every minute still gets its copy after a day.
    let m = good(NOW - DAY_US, NOW - DAY_US);
    assert_eq!(m.next(NOW, NOW), Next::Now);
}

#[test]
fn an_unchanged_vault_is_copied_once_in_five_days() {
    let m = good(NOW, NOW - DAY_US);
    assert_eq!(m.next(NOW + DAY_US, NOW - DAY_US), Next::Nothing);
    assert_eq!(m.next(NOW + REFRESH_US, NOW - DAY_US), Next::Now);
    const { assert!(REFRESH_US < LATE_US) };
}

#[test]
fn a_failed_copy_is_tried_again_in_a_while() {
    let m = Mark { tried_us: NOW, error: Some("no network".into()), ..good(NOW - DAY_US, NOW - DAY_US) };
    assert!(m.failed());
    assert_eq!(m.next(NOW + RETRY_US - 1, NOW - DAY_US), Next::Later);
    assert_eq!(m.next(NOW + RETRY_US, NOW - DAY_US), Next::Now);
}

#[test]
fn a_clock_set_back_does_not_stop_the_copies() {
    let m = good(NOW + 30 * DAY_US, NOW - DAY_US);
    assert_eq!(m.next(NOW, NOW - DAY_US), Next::Now);
    let m = Mark { tried_us: NOW + 30 * DAY_US, ..good(NOW - DAY_US, NOW - DAY_US) };
    assert_eq!(m.next(NOW, NOW - DAY_US), Next::Now);
    assert_eq!(good(NOW - DAY_US / 2, 0).next(NOW, NOW + DAY_US), Next::Now, "a file from the future");
}

#[test]
fn settings_changed_by_somebody_else_do_not_count() {
    let dir = std::env::temp_dir().join(format!("kb-backup-settings-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    assert!(settings(&dir, "key").is_empty());
    let mine = Settings { folder: Some("/copies".into()), bucket: Some(BucketTarget { address: "https://s3.example.com/b/".into(), key_id: "a1".into(), secret: "a1".into() }) };
    save(&dir, "key", mine.clone()).unwrap();
    assert_eq!(settings(&dir, "key"), mine);
    assert!(settings(&dir, "another key").is_empty());
    let text = std::fs::read_to_string(dir.join(FILE)).unwrap();
    std::fs::write(dir.join(FILE), text.replace("\"key_id\": \"a1\"", "\"key_id\": \"b2\"")).unwrap();
    assert_ne!(std::fs::read_to_string(dir.join(FILE)).unwrap(), text);
    assert!(settings(&dir, "key").is_empty());
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn a_key_pair_is_one_login_or_two_entries() {
    let e = |id: &str, name: &str, username: &str, password: &str| Entry { id: id.into(), name: name.into(), username: username.into(), password: password.into(), ..Default::default() };
    let all = [e("a", "Storage", "AKIAEXAMPLE", "s3cret"), e("b", "KEY_ID", "", "AKIAOTHER"), e("c", "KEY_SECRET", "", "s3cret"), e("d", "Mail", "me@example.com", "not for the network")];
    let t = |key_id: &str, secret: &str| BucketTarget { address: "https://s3.example.com/b".into(), key_id: key_id.into(), secret: secret.into() };
    assert!(t("a", "a").open(&all).is_ok());
    assert_eq!(t("a", "a").entry_names(&all).unwrap(), ["Storage"]);
    assert!(t("b", "c").open(&all).is_ok());
    assert_eq!(t("b", "c").entry_names(&all).unwrap(), ["KEY_ID", "KEY_SECRET"]);
    assert!(t("d", "c").open(&all).is_err(), "a password does not go out as an access key id");
    assert!(t("gone", "c").open(&all).is_err());
}
