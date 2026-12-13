//! TOTP (RFC 6238) from an otpauth:// link or a bare base32 secret.
use anyhow::{anyhow, bail, Context, Result};
use hmac::{Hmac, Mac};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Algo {
    Sha1,
    Sha256,
    Sha512,
}

/// Parsed one-time-password parameters. Never prints the secret.
#[derive(Clone)]
pub struct Otp {
    secret: Vec<u8>,
    pub digits: u32,
    pub period: u64,
    pub algo: Algo,
    pub issuer: String,
    pub account: String,
}

impl std::fmt::Debug for Otp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Otp").field("digits", &self.digits).field("period", &self.period).field("secret", &"<redacted>").finish()
    }
}

fn pct_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() + 0 && i + 2 <= b.len() - 1 {
            if let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(if b[i] == b'+' { b' ' } else { b[i] });
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn decode_base32(s: &str) -> Result<Vec<u8>> {
    let cleaned: String = s.chars().filter(|c| !c.is_whitespace() && *c != '-' && *c != '=').collect::<String>().to_uppercase();
    if cleaned.is_empty() {
        bail!("empty secret");
    }
    data_encoding::BASE32_NOPAD.decode(cleaned.as_bytes()).map_err(|_| anyhow!("secret is not valid base32"))
}

/// Parse an `otpauth://totp/...` link, or a bare base32 secret (SHA-1, 6 digits, 30 s).
pub fn parse(input: &str) -> Result<Otp> {
    let input = input.trim();
    if !input.to_ascii_lowercase().starts_with("otpauth://") {
        return Ok(Otp { secret: decode_base32(input)?, digits: 6, period: 30, algo: Algo::Sha1, issuer: String::new(), account: String::new() });
    }
    let rest = &input["otpauth://".len()..];
    let (kind, rest) = rest.split_once('/').ok_or_else(|| anyhow!("bad otpauth link"))?;
    if !kind.eq_ignore_ascii_case("totp") {
        bail!("only totp links are supported, got '{}'", kind.to_lowercase());
    }
    let (label, query) = rest.split_once('?').ok_or_else(|| anyhow!("otpauth link has no parameters"))?;
    let label = pct_decode(label);
    let (label_issuer, account) = match label.split_once(':') {
        Some((i, a)) => (i.trim().to_string(), a.trim().to_string()),
        None => (String::new(), label.trim().to_string()),
    };
    let mut secret = None;
    let (mut digits, mut period, mut algo, mut issuer) = (6u32, 30u64, Algo::Sha1, label_issuer);
    for pair in query.split('&') {
        let Some((k, v)) = pair.split_once('=') else { continue };
        let v = pct_decode(v);
        match k.to_ascii_lowercase().as_str() {
            "secret" => secret = Some(decode_base32(&v)?),
            "digits" => digits = v.parse().context("bad digits")?,
            "period" => period = v.parse().context("bad period")?,
            "algorithm" => {
                algo = match v.to_ascii_uppercase().as_str() {
                    "SHA1" => Algo::Sha1,
                    "SHA256" => Algo::Sha256,
                    "SHA512" => Algo::Sha512,
                    _ => bail!("unsupported algorithm"),
                }
            }
            "issuer" if !v.is_empty() => issuer = v,
            _ => {}
        }
    }
    if !(6..=8).contains(&digits) || period == 0 {
        bail!("unsupported digits or period");
    }
    Ok(Otp { secret: secret.ok_or_else(|| anyhow!("otpauth link has no secret"))?, digits, period, algo, issuer, account })
}

fn mac<M: Mac + hmac::digest::KeyInit>(key: &[u8], msg: &[u8]) -> Vec<u8> {
    let mut m = <M as hmac::digest::KeyInit>::new_from_slice(key).expect("hmac accepts any key length");
    m.update(msg);
    m.finalize().into_bytes().to_vec()
}

impl Otp {
    /// Code for a Unix time in seconds.
    pub fn code_at(&self, unix_secs: u64) -> String {
        let counter = (unix_secs / self.period).to_be_bytes();
        let h = match self.algo {
            Algo::Sha1 => mac::<Hmac<sha1::Sha1>>(&self.secret, &counter),
            Algo::Sha256 => mac::<Hmac<sha2::Sha256>>(&self.secret, &counter),
            Algo::Sha512 => mac::<Hmac<sha2::Sha512>>(&self.secret, &counter),
        };
        let off = (h[h.len() - 1] & 0x0f) as usize;
        let bin = ((h[off] as u32 & 0x7f) << 24) | ((h[off + 1] as u32) << 16) | ((h[off + 2] as u32) << 8) | h[off + 3] as u32;
        format!("{:0width$}", bin % 10u32.pow(self.digits), width = self.digits as usize)
    }

    /// Seconds until the current code changes.
    pub fn remaining_at(&self, unix_secs: u64) -> u64 {
        self.period - unix_secs % self.period
    }

    pub fn now(&self) -> (String, u64) {
        let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
        (self.code_at(t), self.remaining_at(t))
    }
}

/// Current code and timing for one entry's secret or link.
#[derive(Debug, Clone, serde::Serialize)]
pub struct Code {
    pub code: String,
    pub period: u64,
    pub remaining: u64,
}

pub fn code_now(input: &str) -> Result<Code> {
    let o = parse(input)?;
    let (code, remaining) = o.now();
    Ok(Code { code, period: o.period, remaining })
}

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 6238 appendix B secrets, base32 of the ASCII seeds.
    const S1: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
    const S256: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA"; // 32-byte seed from RFC 6238

    fn link(secret: &str, algo: &str, digits: u32) -> String {
        format!("otpauth://totp/Test:me?secret={secret}&algorithm={algo}&digits={digits}&issuer=Test")
    }

    #[test]
    fn rfc6238_sha1() {
        let o = parse(&link(S1, "SHA1", 8)).unwrap();
        assert_eq!(o.code_at(59), "94287082");
        assert_eq!(o.code_at(1111111109), "07081804");
        assert_eq!(o.code_at(20000000000), "65353130");
    }

    #[test]
    fn rfc6238_sha256() {
        let o = parse(&link(S256, "SHA256", 8)).unwrap();
        assert_eq!(o.code_at(59), "46119246");
    }

    #[test]
    fn bare_secret_defaults() {
        let o = parse("gezd gnbv gy3t qojq gezd gnbv gy3t qojq").unwrap();
        assert_eq!((o.digits, o.period), (6, 30));
        assert_eq!(o.code_at(59), "287082");
    }

    #[test]
    fn label_and_issuer() {
        let o = parse("otpauth://totp/Binance%3Aalice%40ex.test?secret=GEZDGNBVGY3TQOJQ&issuer=Binance").unwrap();
        assert_eq!((o.issuer.as_str(), o.account.as_str()), ("Binance", "alice@ex.test"));
    }

    #[test]
    fn rejects_bad_input() {
        assert!(parse("otpauth://hotp/x?secret=GEZDGNBVGY3TQOJQ").is_err());
        assert!(parse("otpauth://totp/x?digits=6").is_err());
        assert!(parse("not base32 !!").is_err());
    }

    #[test]
    fn remaining() {
        let o = parse("GEZDGNBVGY3TQOJQ").unwrap();
        assert_eq!(o.remaining_at(60), 30);
        assert_eq!(o.remaining_at(89), 1);
    }
}
