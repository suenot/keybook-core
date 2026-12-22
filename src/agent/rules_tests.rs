use super::*;
use crate::policy::Mode;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

const HOUR: u64 = 3_600_000_000;
const DAY: u64 = 24 * HOUR;
const KEY: &str = "AGE-SECRET-KEY-1FAKE";
const PASSWORD: &str = "right";

/// A user who answers from a script, on a clock the test moves.
struct Fake {
    clock: AtomicU64,
    /// None: the key is in the Keychain.
    password: Option<&'static str>,
    policy: Mutex<Policy>,
    backups: Mutex<Settings>,
    prompts: Mutex<Vec<String>>,
    /// Answers for the next fingerprint prompts; a yes when it runs out.
    fingers: Mutex<VecDeque<Result<(), AuthError>>>,
    dialogs: AtomicUsize,
    typed: Mutex<VecDeque<Option<&'static str>>>,
    log: Mutex<Vec<String>>,
    slow: bool,
}

impl World for Fake {
    fn now(&self) -> u64 {
        self.clock.load(Ordering::SeqCst)
    }
    fn has_password(&self) -> Done<bool> {
        Ok(self.password.is_some())
    }
    fn load_key(&self, password: Option<SecretString>) -> Done<SecretString> {
        match (self.password, password) {
            (Some(_), None) => Err(password_needed()),
            (Some(p), Some(given)) if given.expose_secret() != p => Err(Failure::new(FailureKind::WrongPassword, "wrong password")),
            _ => Ok(SecretString::from(KEY.to_string())),
        }
    }
    fn check_key(&self, key: &str) -> Done<SecretString> {
        if key == KEY { Ok(SecretString::from(key.to_string())) } else { Err(Failure::new(FailureKind::KeyWrong, "another vault")) }
    }
    fn entries(&self, key: &SecretString) -> Done<Vec<Entry>> {
        assert_eq!(key.expose_secret(), KEY);
        let e = |id: &str, name: &str| Entry { id: id.into(), name: name.into(), folder: "env".into(), password: format!("secret-{id}"), ..Default::default() };
        Ok(vec![e("a1", "ALPHA"), e("b2", "BETA"), Entry { totp: "JBSWY3DPEHPK3PXP".into(), notes: "n".into(), username: "me".into(), ..e("c3", "Mail \"x\"") }])
    }
    fn policy(&self, _: &SecretString) -> Policy {
        *self.policy.lock().unwrap()
    }
    fn save_policy(&self, _: &SecretString, p: Policy) -> Done<()> {
        *self.policy.lock().unwrap() = p;
        Ok(())
    }
    fn recovery_fits(&self, text: &str) -> Done<()> {
        if text == KEY { Ok(()) } else { Err(Failure::new(FailureKind::KeyWrong, "another vault")) }
    }
    fn backup_settings(&self, _: &SecretString) -> Settings {
        self.backups.lock().unwrap().clone()
    }
    fn change_backup(&self, _: &SecretString, change: &Change) -> Done<()> {
        let mut b = self.backups.lock().unwrap();
        match change.clone() {
            Change::Folder(f) => b.folder = f,
            Change::Bucket(t) => b.bucket = t,
        }
        Ok(())
    }
    fn fingerprint(&self, text: &str) -> Result<(), AuthError> {
        if self.slow {
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        self.prompts.lock().unwrap().push(text.into());
        self.fingers.lock().unwrap().pop_front().unwrap_or(Ok(()))
    }
    fn password_dialog(&self, _: Asker, _: bool) -> Done<Option<SecretString>> {
        if self.slow {
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        self.dialogs.fetch_add(1, Ordering::SeqCst);
        let answer = self.typed.lock().unwrap().pop_front().unwrap_or(Some(PASSWORD));
        Ok(answer.map(|p| SecretString::from(p.to_string())))
    }
    fn log(&self, e: Event) {
        self.log.lock().unwrap().push(format!("{} {} {} {}", e.program, e.tool, e.field, e.result));
    }
}

fn rules(policy: Policy) -> Rules<Fake> {
    Rules::new(Fake {
        clock: AtomicU64::new(DAY),
        password: Some(PASSWORD),
        policy: Mutex::new(policy),
        backups: Default::default(),
        prompts: Default::default(),
        fingers: Default::default(),
        dialogs: AtomicUsize::new(0),
        typed: Default::default(),
        log: Default::default(),
        slow: false,
    })
}

fn no() -> Result<(), AuthError> {
    Err(AuthError::Denied("cancelled".into()))
}

fn no_reader() -> Result<(), AuthError> {
    Err(AuthError::Unavailable("no reader".into()))
}

impl Rules<Fake> {
    /// Time goes on, by default long enough for the next prompt.
    fn later(&self, us: u64) {
        self.world.clock.fetch_add(us, Ordering::SeqCst);
    }
    fn asked(&self) -> usize {
        self.world.prompts.lock().unwrap().len()
    }
    fn dialogs(&self) -> usize {
        self.world.dialogs.load(Ordering::SeqCst)
    }
    fn next_fingers(&self, v: impl IntoIterator<Item = Result<(), AuthError>>) {
        self.world.fingers.lock().unwrap().extend(v);
    }
    fn last_log(&self) -> String {
        self.world.log.lock().unwrap().last().cloned().unwrap_or_default()
    }
    /// What an agent session does: open if needed, then ask for one secret.
    fn take(&self, s: &mut Session, id: &str, field: &str) -> Done<String> {
        self.later(3_000_000);
        self.unlock(s, None, Asker::Agent)?;
        self.later(3_000_000);
        self.secret(s, id, field, "deploy", "Claude Code").map(|r| r.value)
    }
}

fn session(name: &str) -> Session {
    Session::new(Program { id: Some(name.into()), name: name.into() }, false, Box::new(|| true))
}

fn own() -> Session {
    Session { own_program: true, ..session("KeyBook") }
}

fn kind<T>(r: Done<T>) -> FailureKind {
    match r {
        Ok(_) => panic!("it was allowed"),
        Err(f) => f.kind,
    }
}

#[test]
fn auto_asks_once_a_day_for_the_password_and_once_per_secret_and_program() {
    let r = rules(Policy::AUTO);
    let (mut one, mut two, mut terminal) = (session("claude"), session("claude"), session("Terminal"));
    assert_eq!(r.take(&mut one, "a1", "password").unwrap(), "secret-a1");
    assert_eq!((r.dialogs(), r.asked()), (1, 1));
    assert_eq!(r.take(&mut two, "a1", "password").unwrap(), "secret-a1");
    assert_eq!((r.dialogs(), r.asked()), (1, 1), "a second session of the same program asks nothing");
    assert_eq!(r.last_log(), "claude get_secret password remembered");
    r.take(&mut one, "b2", "password").unwrap();
    assert_eq!(r.asked(), 2, "another secret asks");
    r.take(&mut terminal, "a1", "password").unwrap();
    assert_eq!(r.asked(), 3, "another program asks");
    r.take(&mut one, "c3", "password").unwrap();
    r.take(&mut one, "c3", "totp_code").unwrap();
    assert_eq!(r.asked(), 5, "another field of the same entry asks");
    r.later(DAY);
    r.take(&mut one, "a1", "password").unwrap();
    assert_eq!((r.dialogs(), r.asked()), (2, 6), "a day later both are asked again");
}

#[test]
fn use_does_not_make_a_confirmation_last_longer() {
    let r = rules(Policy::AUTO);
    let mut s = session("claude");
    for _ in 0..23 {
        r.take(&mut s, "a1", "password").unwrap();
        r.later(HOUR);
    }
    assert_eq!((r.dialogs(), r.asked()), (1, 1));
    r.later(HOUR);
    r.take(&mut s, "a1", "password").unwrap();
    assert_eq!((r.dialogs(), r.asked()), (2, 2));
}

#[test]
fn manual_asks_as_before_one_password_per_session_and_a_finger_each_time() {
    let r = rules(Policy::MANUAL);
    let (mut one, mut two) = (session("claude"), session("claude"));
    r.take(&mut one, "a1", "password").unwrap();
    r.take(&mut one, "a1", "password").unwrap();
    assert_eq!((r.dialogs(), r.asked()), (1, 2));
    r.take(&mut two, "a1", "password").unwrap();
    assert_eq!((r.dialogs(), r.asked()), (2, 3));
    assert!(r.tidy(), "nothing is kept for other programs");
}

#[test]
fn balanced_keeps_the_password_and_asks_for_every_secret() {
    let r = rules(Policy::BALANCED);
    let (mut one, mut two) = (session("claude"), session("claude"));
    for _ in 0..2 {
        r.take(&mut one, "a1", "password").unwrap();
        r.take(&mut two, "a1", "password").unwrap();
    }
    assert_eq!((r.dialogs(), r.asked()), (1, 4));
}

#[test]
fn an_unknown_program_is_asked_every_time() {
    let r = rules(Policy::AUTO);
    let mut s = Session::new(Program { id: None, name: "a script".into() }, false, Box::new(|| true));
    r.take(&mut s, "a1", "password").unwrap();
    r.take(&mut s, "a1", "password").unwrap();
    assert_eq!((r.dialogs(), r.asked()), (1, 2));
    assert!(!r.world.prompts.lock().unwrap()[0].contains("again"), "no promise the agent cannot keep");
}

#[test]
fn the_prompt_says_who_asks_for_what_and_for_how_long() {
    let r = rules(Policy::AUTO);
    let mut s = session("claude");
    r.take(&mut s, "c3", "totp_code").unwrap();
    assert_eq!(
        r.world.prompts.lock().unwrap()[0],
        "reveal the one-time code of \"Mail 'x'\" (me) to claude. claude can have it again for 24 hours without asking. The agent says it is Claude Code and gives this reason: \"deploy\""
    );
    let (r, mut s) = (rules(Policy::BALANCED), session("claude"));
    r.take(&mut s, "a1", "password").unwrap();
    assert_eq!(r.world.prompts.lock().unwrap()[0], "reveal the password of \"ALPHA\" to claude. The agent says it is Claude Code and gives this reason: \"deploy\"");
}

#[test]
fn a_lock_forgets_the_key_and_every_confirmation() {
    let r = rules(Policy::AUTO);
    let mut s = session("claude");
    r.take(&mut s, "a1", "password").unwrap();
    r.lock();
    assert!(r.tidy());
    assert_eq!(kind(r.secret(&mut s, "a1", "password", "x", "c")), FailureKind::PasswordNeeded);
    r.take(&mut s, "a1", "password").unwrap();
    assert_eq!((r.dialogs(), r.asked()), (2, 2));
    let (m, mut s) = (rules(Policy::MANUAL), session("claude"));
    m.take(&mut s, "a1", "password").unwrap();
    m.lock();
    assert_eq!(kind(m.secret(&mut s, "a1", "password", "x", "c")), FailureKind::PasswordNeeded, "a session of its own too");
}

#[test]
fn a_lock_during_the_prompt_wins_over_the_finger() {
    let r = rules(Policy::AUTO);
    let mut s = session("claude");
    r.unlock(&mut s, None, Asker::Agent).unwrap();
    r.later(3_000_000);
    let slow = Rules { world: Fake { slow: true, ..r.world }, ..r };
    std::thread::scope(|t| {
        let asking = t.spawn(|| slow.secret(&mut s, "a1", "password", "x", "c").map(|r| r.value));
        std::thread::sleep(std::time::Duration::from_millis(30));
        slow.lock();
        assert_eq!(kind(asking.join().unwrap()), FailureKind::Refused);
    });
    assert!(slow.tidy());
}

#[test]
fn sessions_at_once_cause_one_password_and_one_finger() {
    let r = Rules { world: Fake { slow: true, ..rules(Policy::AUTO).world }, ..rules(Policy::AUTO) };
    std::thread::scope(|t| {
        for _ in 0..8 {
            t.spawn(|| {
                let mut s = session("claude");
                r.unlock(&mut s, None, Asker::Agent).unwrap();
                r.later(3_000_000);
                assert_eq!(r.secret(&mut s, "a1", "password", "x", "c").unwrap().value, "secret-a1");
            });
        }
    });
    assert_eq!((r.dialogs(), r.asked()), (1, 1));
}

#[test]
fn refusals_from_any_program_pause_the_questions_but_not_what_is_confirmed() {
    let r = rules(Policy::AUTO);
    let (mut one, mut two) = (session("claude"), session("other"));
    r.take(&mut one, "a1", "password").unwrap();
    r.next_fingers([no(), no(), no()]);
    assert_eq!(kind(r.take(&mut one, "b2", "password")), FailureKind::Refused);
    assert_eq!(kind(r.take(&mut two, "b2", "password")), FailureKind::Refused);
    assert_eq!(kind(r.take(&mut one, "b2", "password")), FailureKind::Refused);
    assert_eq!(r.asked(), 4);
    assert_eq!(kind(r.take(&mut two, "b2", "password")), FailureKind::Refused);
    assert_eq!(r.asked(), 4, "paused: no prompt");
    assert_eq!(r.last_log(), "other get_secret password locked");
    r.take(&mut one, "a1", "password").unwrap();
    r.later(PAUSE_US);
    r.take(&mut two, "b2", "password").unwrap();
    assert_eq!(r.asked(), 5);
}

#[test]
fn the_finger_may_follow_the_password_at_once() {
    let r = rules(Policy::MANUAL);
    let mut s = session("claude");
    r.unlock(&mut s, None, Asker::Agent).unwrap();
    r.secret(&mut s, "a1", "password", "x", "c").unwrap();
    assert_eq!((r.dialogs(), r.asked()), (1, 1));
}

#[test]
fn prompts_do_not_come_right_after_each_other() {
    let r = rules(Policy::BALANCED);
    let mut s = session("claude");
    r.take(&mut s, "a1", "password").unwrap();
    assert_eq!(kind(r.secret(&mut s, "b2", "password", "x", "c")), FailureKind::Refused);
    assert_eq!(r.asked(), 1);
}

#[test]
fn a_cancelled_or_wrong_password_opens_nothing() {
    let r = rules(Policy::AUTO);
    let mut s = session("claude");
    r.world.typed.lock().unwrap().extend([None, Some("bad"), Some("bad"), Some("bad"), Some("bad"), Some(PASSWORD)]);
    assert_eq!(kind(r.take(&mut s, "a1", "password")), FailureKind::Refused);
    assert_eq!(kind(r.take(&mut s, "a1", "password")), FailureKind::WrongPassword);
    assert_eq!(r.dialogs(), 4);
    r.take(&mut s, "a1", "password").unwrap();
    assert_eq!(r.dialogs(), 6);
    assert_eq!(kind(r.unlock(&mut s, Some(SecretString::from("bad".to_string())), Asker::Cli)), FailureKind::WrongPassword);
}

#[test]
fn nobody_is_asked_for_a_program_that_left() {
    let r = rules(Policy::AUTO);
    let mut s = Session { alive: Box::new(|| false), ..session("claude") };
    assert_eq!(kind(r.unlock(&mut s, None, Asker::Agent)), FailureKind::Other);
    assert_eq!(r.dialogs(), 0);
}

#[test]
fn bad_requests_ask_nothing() {
    let r = rules(Policy::AUTO);
    let mut s = session("claude");
    r.unlock(&mut s, None, Asker::Agent).unwrap();
    r.later(3_000_000);
    for (id, field, reason) in [("", "password", "x"), ("a1", "", "x"), ("a1", "everything", "x"), ("a1", "password", "  "), ("zz", "password", "x"), ("a1", "notes", "x"), ("a1", "totp_code", "x"), ("a1", "totp_secret", "x")] {
        assert_eq!(kind(r.secret(&mut s, id, field, reason, "c")), FailureKind::BadRequest, "{id} {field}");
    }
    assert_eq!(kind(r.vars(&mut s, "exec", "env", &["NOPE".into()], "x")), FailureKind::BadRequest);
    assert_eq!(r.asked(), 0);
}

#[test]
fn variables_ask_only_about_the_new_ones() {
    let r = rules(Policy::AUTO);
    let mut s = session("Terminal");
    r.unlock(&mut s, None, Asker::Cli).unwrap();
    r.later(3_000_000);
    let names = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    let v = r.vars(&mut s, "exec", "env", &names(&["ALPHA"]), "deploy.sh").unwrap();
    assert_eq!((v[0].name.as_str(), v[0].value.as_str()), ("ALPHA", "secret-a1"));
    r.later(3_000_000);
    r.vars(&mut s, "exec", "env", &names(&["ALPHA"]), "deploy.sh").unwrap();
    assert_eq!(r.asked(), 1);
    assert_eq!(r.last_log(), "Terminal exec ALPHA remembered");
    let v = r.vars(&mut s, "env", "env", &[], "a shell").unwrap();
    assert_eq!(v.len(), 2);
    let prompts = r.world.prompts.lock().unwrap().clone();
    assert_eq!(prompts[1], "give the secret BETA to a shell. Terminal can have it again for 24 hours without asking");
    assert_eq!(r.world.log.lock().unwrap().iter().rev().take(2).cloned().collect::<Vec<_>>(), ["Terminal env ALPHA remembered", "Terminal env BETA granted"]);
    // get_secret of the same program counts the same confirmation.
    r.secret(&mut s, "b2", "password", "x", "c").unwrap();
    assert_eq!(r.asked(), 2);
}

#[test]
fn the_key_goes_only_to_keybook_and_after_a_fingerprint() {
    let r = rules(Policy::AUTO);
    let mut stranger = session("claude");
    r.unlock(&mut stranger, None, Asker::Agent).unwrap();
    assert_eq!(kind(r.key(&mut stranger, Purpose::App)), FailureKind::Refused);
    r.later(FRESH_US);
    let mut app = own();
    assert_eq!(r.key(&mut app, Purpose::App).unwrap().expose_secret(), KEY);
    assert_eq!(r.asked(), 1);
    r.later(3_000_000);
    r.next_fingers([no()]);
    assert_eq!(kind(r.key(&mut app, Purpose::App)), FailureKind::Refused, "a confirmation is never kept for the whole vault");
}

#[test]
fn a_password_typed_just_now_stands_in_for_the_finger_except_for_what_leaves_the_vault() {
    let r = rules(Policy::BALANCED);
    let mut app = own();
    r.unlock(&mut app, Some(SecretString::from(PASSWORD.to_string())), Asker::App).unwrap();
    r.key(&mut app, Purpose::App).unwrap();
    assert_eq!(r.asked(), 0);
    r.key(&mut app, Purpose::RecoveryKey).unwrap();
    r.later(3_000_000);
    r.key(&mut app, Purpose::Export).unwrap();
    assert_eq!(r.asked(), 2);
    r.later(3_000_000);
    r.next_fingers([no_reader()]);
    r.key(&mut app, Purpose::Export).unwrap();
    r.later(FRESH_US);
    r.next_fingers([no_reader()]);
    assert_eq!(kind(r.key(&mut app, Purpose::App)), FailureKind::NoFingerprint);
}

#[test]
fn a_secret_without_a_reader_stays_closed() {
    let r = rules(Policy::AUTO);
    let mut s = session("claude");
    r.next_fingers([no_reader()]);
    assert_eq!(kind(r.take(&mut s, "a1", "password")), FailureKind::NoFingerprint);
    assert!(r.state().denials == 0, "not a refusal");
}

#[test]
fn a_keychain_key_needs_no_password_in_any_mode() {
    let r = Rules { world: Fake { password: None, ..rules(Policy::AUTO).world }, ..rules(Policy::AUTO) };
    let (mut one, mut two) = (session("claude"), session("claude"));
    assert!(r.status(&one).unwrap().open);
    r.take(&mut one, "a1", "password").unwrap();
    r.later(HOUR);
    r.take(&mut two, "a1", "password").unwrap();
    assert_eq!((r.dialogs(), r.asked()), (0, 1), "only the fingerprint column counts");
    r.lock();
    r.take(&mut one, "a1", "password").unwrap();
    assert_eq!((r.dialogs(), r.asked()), (0, 2));
    r.next_fingers([no_reader(), no_reader()]);
    let mut cli = own();
    r.unlock(&mut cli, None, Asker::Cli).unwrap();
    r.key(&mut cli, Purpose::RecoveryKey).unwrap();
    r.later(3_000_000);
    assert_eq!(kind(r.key(&mut cli, Purpose::Export)), FailureKind::NoFingerprint);
}

#[test]
fn a_weaker_mode_needs_a_fingerprint() {
    let r = rules(Policy::MANUAL);
    let mut app = own();
    assert_eq!(kind(r.protect(&mut session("claude"), Policy::AUTO, Some(KEY))), FailureKind::Refused, "only KeyBook itself");
    assert_eq!(kind(r.protect(&mut app, Policy::AUTO, Some("AGE-SECRET-KEY-1OTHER"))), FailureKind::KeyWrong);
    r.next_fingers([no()]);
    assert_eq!(kind(r.protect(&mut app, Policy::AUTO, Some(KEY))), FailureKind::Refused);
    assert_eq!(*r.world.policy.lock().unwrap(), Policy::MANUAL);
    r.later(3_000_000);
    r.unlock(&mut app, Some(SecretString::from(PASSWORD.to_string())), Asker::App).unwrap();
    r.protect(&mut app, Policy::AUTO, Some(KEY)).unwrap();
    assert_eq!(*r.world.policy.lock().unwrap(), Policy::AUTO);
    assert_eq!(r.asked(), 2, "also right after the password");
    r.take(&mut session("claude"), "a1", "password").unwrap();
    assert_eq!(r.dialogs(), 0, "the vault the app had open counts from now on");
}

#[test]
fn a_change_of_mode_does_not_make_the_password_last_longer() {
    let r = rules(Policy::BALANCED);
    let mut s = session("claude");
    r.take(&mut s, "a1", "password").unwrap();
    r.later(23 * HOUR);
    r.protect(&mut own(), Policy::AUTO, None).unwrap();
    r.take(&mut s, "a1", "password").unwrap();
    assert_eq!(r.dialogs(), 1, "the password still counts");
    r.later(2 * HOUR);
    assert_eq!(kind(r.secret(&mut s, "a1", "password", "x", "c")), FailureKind::PasswordNeeded, "24 hours from the password, not from the change");
}

#[test]
fn a_stricter_mode_asks_nothing_and_counts_at_once() {
    let r = rules(Policy::AUTO);
    let mut s = session("claude");
    r.take(&mut s, "a1", "password").unwrap();
    let mut app = own();
    r.protect(&mut app, Policy::MANUAL, None).unwrap();
    assert_eq!(r.asked(), 1);
    assert_eq!(kind(r.secret(&mut s, "a1", "password", "x", "c")), FailureKind::PasswordNeeded);
    r.protect(&mut app, Policy::new(Mode::Custom, Period::Every, Period::Every), None).unwrap();
}

#[test]
fn an_expired_confirmation_does_not_come_back_with_a_longer_period() {
    let hour = Policy::new(Mode::Custom, Period::Day, Period::Hour);
    let r = rules(hour);
    let mut s = session("claude");
    r.take(&mut s, "a1", "password").unwrap();
    r.later(2 * HOUR);
    r.protect(&mut own(), Policy::AUTO, None).unwrap();
    let asked = r.asked();
    r.take(&mut s, "a1", "password").unwrap();
    assert_eq!(r.asked(), asked + 1);
}

#[test]
fn lists_show_no_secrets_and_are_logged_for_agents_only() {
    let r = rules(Policy::AUTO);
    let mut s = session("claude");
    assert_eq!(kind(r.list(&s, None)), FailureKind::PasswordNeeded);
    r.unlock(&mut s, None, Asker::Agent).unwrap();
    let before = r.world.log.lock().unwrap().len();
    let l = r.list(&s, None).unwrap();
    assert_eq!(r.world.log.lock().unwrap().len(), before);
    assert!(!serde_json::to_string(&l).unwrap().contains("secret-"));
    assert!(l[2].has_totp && l[2].has_notes && !l[0].has_totp);
    r.list(&s, Some("Claude Code")).unwrap();
    assert_eq!(r.last_log(), "claude find_entries  listed");
}

fn to_folder(path: &str) -> Change {
    Change::Folder(Some(path.into()))
}

fn to_bucket(address: &str, id: &str) -> Change {
    Change::Bucket(Some(crate::backup::BucketTarget { address: address.into(), key_id: id.into(), secret: id.into() }))
}

#[test]
fn the_first_backup_target_needs_the_recovery_key_and_the_next_ones_a_fingerprint() {
    let r = rules(Policy::AUTO);
    let mut app = own();
    assert_eq!(kind(r.set_backup(&mut app, &to_folder("/a"), None, None)), FailureKind::PasswordNeeded);
    r.unlock(&mut app, None, Asker::App).unwrap();
    assert_eq!(kind(r.set_backup(&mut app, &to_folder("/a"), None, None)), FailureKind::RecoveryNeeded);
    assert_eq!(kind(r.set_backup(&mut app, &to_folder("/a"), Some("AGE-SECRET-KEY-1OTHER"), None)), FailureKind::KeyWrong);
    assert!(r.world.backups.lock().unwrap().is_empty());
    r.set_backup(&mut app, &to_folder("/a"), Some(KEY), None).unwrap();
    assert_eq!(r.asked(), 0, "the recovery key says enough");

    let bucket = to_bucket("https://s3.example.com/copies", "c3");
    r.later(3_000_000);
    r.next_fingers([no()]);
    assert_eq!(kind(r.set_backup(&mut app, &bucket, None, None)), FailureKind::Refused);
    assert!(r.world.backups.lock().unwrap().bucket.is_none());
    r.later(3_000_000);
    r.set_backup(&mut app, &bucket, None, None).unwrap();
    let said = r.world.prompts.lock().unwrap().last().cloned().unwrap();
    assert!(said.contains("s3.example.com/copies") && said.contains("Mail"), "{said}");
    r.later(3_000_000);
    r.set_backup(&mut app, &Change::Folder(None), None, None).unwrap();
    assert_eq!(r.asked(), 3, "to switch one off takes a fingerprint too");
    assert_eq!(kind(r.set_backup(&mut app, &to_bucket("https://s3.example.com/copies", "zz"), None, None)), FailureKind::BadRequest);
}

#[test]
fn only_keybook_itself_changes_or_starts_backups() {
    let r = rules(Policy::AUTO);
    let mut s = session("claude");
    r.unlock(&mut s, None, Asker::Agent).unwrap();
    assert!(r.set_backup(&mut s, &to_folder("/a"), Some(KEY), None).is_err());
    assert!(r.backup_key(&s, None).is_err());
    assert!(r.world.backups.lock().unwrap().is_empty());
}

#[test]
fn the_agents_own_copies_get_the_key_only_while_the_vault_is_open() {
    let r = rules(Policy::AUTO);
    assert!(r.open_key(None).is_none());
    assert!(r.backup_key(&own(), None).unwrap().is_none(), "locked: only the folder gets a copy");
    assert!(r.backup_key(&own(), Some(KEY)).unwrap().is_some());
    let mut s = session("claude");
    r.unlock(&mut s, None, Asker::Agent).unwrap();
    assert!(r.open_key(None).is_some() && r.open_key(Some(&s)).is_some());
    r.later(DAY + 1);
    assert!(r.open_key(None).is_none() && r.open_key(Some(&s)).is_none());

    let r = rules(Policy::MANUAL);
    r.unlock(&mut s, None, Asker::Agent).unwrap();
    assert!(r.open_key(None).is_none(), "manual: the key belongs to the session that opened it");
    assert!(r.open_key(Some(&s)).is_some());
    r.lock();
    assert!(r.open_key(Some(&s)).is_none());
}
