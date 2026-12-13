//! Fingerprint confirmation (Touch ID) through LocalAuthentication.
//! Biometrics only: the fallback to the account password is switched off.
use std::fmt;

#[derive(Debug)]
pub enum AuthError {
    /// No Touch ID available (no sensor, nothing enrolled, lid closed).
    Unavailable(String),
    /// The user cancelled or the fingerprint did not match.
    Denied(String),
}

impl fmt::Display for AuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AuthError::Unavailable(m) => write!(f, "fingerprint is not available: {m}"),
            AuthError::Denied(m) => write!(f, "fingerprint was not confirmed: {m}"),
        }
    }
}

impl std::error::Error for AuthError {}

/// Blocks until the user touches the sensor, cancels, or 60 seconds pass.
pub fn confirm_fingerprint(reason: &str) -> Result<(), AuthError> {
    // Test hook: compiled into debug builds only, so a release binary can never be told to skip the sensor.
    #[cfg(debug_assertions)]
    if let Ok(v) = std::env::var("KEYBOOK_TEST_AUTH") {
        return if v == "allow" { Ok(()) } else { Err(AuthError::Denied("test deny".into())) };
    }
    platform::confirm(reason)
}

#[cfg(target_os = "macos")]
mod platform {
    use super::AuthError;
    use block2::RcBlock;
    use objc2::runtime::Bool;
    use objc2_foundation::{NSError, NSString};
    use objc2_local_authentication::{LAContext, LAPolicy};
    use std::sync::mpsc;
    use std::time::Duration;

    pub fn confirm(reason: &str) -> Result<(), AuthError> {
        let policy = LAPolicy::DeviceOwnerAuthenticationWithBiometrics;
        let ctx = unsafe { LAContext::new() };
        // An empty fallback title hides the "Enter Password" button.
        unsafe { ctx.setLocalizedFallbackTitle(Some(&NSString::from_str(""))) };
        if let Err(e) = unsafe { ctx.canEvaluatePolicy_error(policy) } {
            return Err(AuthError::Unavailable(e.localizedDescription().to_string()));
        }
        let (tx, rx) = mpsc::channel::<Result<(), String>>();
        let block = RcBlock::new(move |ok: Bool, err: *mut NSError| {
            let r = if ok.as_bool() {
                Ok(())
            } else {
                Err(unsafe { err.as_ref() }.map(|e| e.localizedDescription().to_string()).unwrap_or_else(|| "cancelled".into()))
            };
            let _ = tx.send(r);
        });
        unsafe { ctx.evaluatePolicy_localizedReason_reply(policy, &NSString::from_str(reason), &block) };
        match rx.recv_timeout(Duration::from_secs(60)) {
            Ok(Ok(())) => Ok(()),
            Ok(Err(m)) => Err(AuthError::Denied(m)),
            Err(_) => {
                unsafe { ctx.invalidate() };
                Err(AuthError::Denied("timed out".into()))
            }
        }
    }
}

/// Linux: the fingerprint is checked by fprintd (`fprintd-verify`). Fails closed when it is missing,
/// no finger is enrolled, or the scan does not match. Not covered by tests on a real sensor.
#[cfg(target_os = "linux")]
mod platform {
    use super::AuthError;
    use std::io::Read;
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    pub fn confirm(reason: &str) -> Result<(), AuthError> {
        eprintln!("KeyBook: {reason}. Touch the fingerprint reader.");
        let mut child = Command::new("fprintd-verify")
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| AuthError::Unavailable(format!("fprintd-verify not found ({e}); install fprintd and enroll a finger")))?;
        let start = Instant::now();
        let status = loop {
            match child.try_wait() {
                Ok(Some(s)) => break s,
                Ok(None) if start.elapsed() > Duration::from_secs(60) => {
                    let _ = child.kill();
                    return Err(AuthError::Denied("timed out".into()));
                }
                Ok(None) => std::thread::sleep(Duration::from_millis(100)),
                Err(e) => return Err(AuthError::Unavailable(e.to_string())),
            }
        };
        let mut out = String::new();
        if let Some(mut so) = child.stdout.take() {
            let _ = so.read_to_string(&mut out);
        }
        if status.success() && out.contains("verify-match") {
            Ok(())
        } else if out.contains("no-enrolled-prints") || out.contains("no devices") {
            Err(AuthError::Unavailable("no fingerprint enrolled or no reader found".into()))
        } else {
            Err(AuthError::Denied("fingerprint did not match".into()))
        }
    }
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
mod platform {
    use super::AuthError;
    pub fn confirm(_reason: &str) -> Result<(), AuthError> {
        Err(AuthError::Unavailable("fingerprint confirmation is not supported on this platform".into()))
    }
}
