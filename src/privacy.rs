//! Keeps secrets out of the open fields of an entry. The url is shown without a fingerprint
//! (the app list, MCP find_entries), so a token in it (a password reset link, a session id,
//! a secret panel path, user:password@host, query parameters) belongs in the notes, which
//! need the fingerprint.

use crate::Entry;

/// Label of the line that keeps the full url in the notes.
pub const FULL_URL_LABEL: &str = "Full URL: ";

/// The url without its private parts, or None when it has none.
/// Private parts: user info before @, everything after ? or #, a ;parameter in the path,
/// and the path from the first segment that looks like a token on.
pub fn public_url(url: &str) -> Option<String> {
    let s = url.trim();
    if s.is_empty() {
        return None;
    }
    let (scheme, rest) = match s.find("://") {
        Some(i) => (&s[..i + 3], &s[i + 3..]),
        None => ("", s),
    };
    let mut private = false;
    let main = match rest.find(['?', '#']) {
        Some(i) => {
            private = true;
            &rest[..i]
        }
        None => rest,
    };
    let (authority, path) = match main.find('/') {
        Some(i) => (&main[..i], &main[i..]),
        None => (main, ""),
    };
    let host = match authority.rfind('@') {
        Some(i) => {
            private = true;
            &authority[i + 1..]
        }
        None => authority,
    };
    let mut kept: Vec<&str> = Vec::new();
    for seg in path.split('/').skip(1) {
        let (head, param) = match seg.split_once(';') {
            Some((h, _)) => (h, true),
            None => (seg, false),
        };
        if token_like(head) {
            private = true;
            kept.push("");
            break;
        }
        kept.push(head);
        if param {
            private = true;
            break;
        }
    }
    if !private {
        return None;
    }
    let mut out = format!("{scheme}{host}");
    if !kept.is_empty() {
        out.push('/');
        out.push_str(&kept.join("/"));
    }
    Some(out)
}

/// A path segment that looks like a token or a secret id rather than a word.
fn token_like(s: &str) -> bool {
    let n = s.len();
    let digits = s.bytes().any(|b| b.is_ascii_digit());
    let letters = s.bytes().any(|b| b.is_ascii_alphabetic());
    let alnum = s.bytes().all(|b| b.is_ascii_alphanumeric());
    let hex = s.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-');
    let b64 = s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    let separators = s.bytes().filter(|b| *b == b'-' || *b == b'_').count();
    (alnum && n >= 12 && digits && letters) || (hex && n >= 16 && digits) || (b64 && n >= 24 && digits && letters && separators <= 2)
}

/// Move the private parts of the url into the notes (the full url on its own line).
/// Returns true when the entry changed. Running it again changes nothing.
pub fn scrub(e: &mut Entry) -> bool {
    let Some(public) = public_url(&e.url) else { return false };
    let full = std::mem::replace(&mut e.url, public);
    let line = format!("{FULL_URL_LABEL}{full}");
    if !e.notes.contains(&line) {
        e.notes = if e.notes.trim().is_empty() { line } else { format!("{}\n\n{line}", e.notes.trim_end()) };
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(u: &str) -> Option<String> {
        public_url(u)
    }

    #[test]
    fn plain_urls_stay() {
        for u in ["", "https://203.0.113.7", "http://0.0.0.0:8000/admin/login/", "https://accounts.example.com/en/login/password",
            "http://192.0.2.10/Advanced_System_Content.asp", "https://www.example.org/signup", "http://shop.example/accessories/input-devices-mouse/"] {
            assert_eq!(p(u), None, "{u}");
        }
    }

    #[test]
    fn private_parts_are_cut() {
        // Invented tokens only.
        assert_eq!(p("http://192.168.1.1/cgi-bin/luci/;stok=0123456789abcdef0123456789abcdef/web/home").as_deref(), Some("http://192.168.1.1/cgi-bin/luci/"));
        assert_eq!(p("https://school.example/password/reset/a1b2c3d4e5f60718293a4b5c6d7e8f90#reset-password-token").as_deref(), Some("https://school.example/password/reset/"));
        assert_eq!(p("https://id.example.com/reset/en_US/QWERTY12ASDF34ZXCV56POIU78").as_deref(), Some("https://id.example.com/reset/en_US/"));
        assert_eq!(p("http://203.0.113.5:40000/Ab12Cd34Ef56Gh7/").as_deref(), Some("http://203.0.113.5:40000/"));
        assert_eq!(p("http://forum.example/index.php?act=login&CODE=01").as_deref(), Some("http://forum.example/index.php"));
        assert_eq!(p("https://user:pass@example.com/x").as_deref(), Some("https://example.com/x"));
        assert_eq!(p("https://example.com/#/login").as_deref(), Some("https://example.com/"));
    }

    #[test]
    fn scrub_moves_the_full_url_into_notes_once() {
        let mut e = Entry { url: "https://x.io/reset/a1b2c3d4e5f6a7b8c9d0".into(), notes: "old note".into(), ..Default::default() };
        assert!(scrub(&mut e));
        assert_eq!(e.url, "https://x.io/reset/");
        assert_eq!(e.notes, "old note\n\nFull URL: https://x.io/reset/a1b2c3d4e5f6a7b8c9d0");
        assert!(!scrub(&mut e));
        assert_eq!(public_url(&e.url), None);
    }
}
