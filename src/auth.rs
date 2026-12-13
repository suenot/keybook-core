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

#[cfg(not(target_os = "macos"))]
mod platform {
    use super::AuthError;
    pub fn confirm(_reason: &str) -> Result<(), AuthError> {
        Err(AuthError::Unavailable("fingerprint confirmation needs macOS".into()))
    }
}
