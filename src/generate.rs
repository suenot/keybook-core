//! Password generator: random characters, passphrases, PINs, keys, RSA key pairs and BIP39 recovery
//! phrases for crypto wallets (with their addresses, see seed.rs).
//!
//! Every random choice comes from the OS secure random generator (getrandom) and is drawn without
//! modulo bias. Strength is reported as entropy in bits, computed for exactly the space the recipe
//! draws from (a password that must contain every chosen character set is counted with
//! inclusion-exclusion, not as length * log2(alphabet)).
//!
//! Passphrases use the EFF large wordlist (7776 words, CC BY 3.0 US, Electronic Frontier Foundation).
//!
//! RSA key pairs are made by AWS-LC (aws-lc-rs), whose generator is seeded from the OS. Their
//! strength is the security strength of the modulus (NIST SP 800-56B Rev. 2, Appendix D), not entropy.

use anyhow::{anyhow, bail, Result};
use aws_lc_rs::encoding::{AsDer, Pkcs8V1Der, PublicKeyX509Der};
use aws_lc_rs::rsa::{KeyPair as RsaKeyPair, KeySize};
use aws_lc_rs::signature::KeyPair as _;
use crate::seed::{self, Chain, ChainInfo};
use serde::{Deserialize, Serialize};
use std::ops::RangeInclusive;
use std::sync::OnceLock;

pub const RANDOM_LENGTH: RangeInclusive<usize> = 4..=128;
pub const PASSPHRASE_WORDS: RangeInclusive<usize> = 3..=64;
pub const PIN_LENGTH: RangeInclusive<usize> = 4..=16;
pub const KEY_BYTES: RangeInclusive<usize> = 16..=128;
/// The longest separator a passphrase takes, in characters.
pub const SEPARATOR_MAX: usize = 8;

pub const DEFAULT_LENGTH: usize = 18;
pub const DEFAULT_WORDS: usize = 5;
pub const DEFAULT_SEPARATOR: &str = "-";
pub const DEFAULT_PIN: usize = 6;
pub const DEFAULT_KEY_BYTES: usize = 32;
/// RSA modulus sizes in bits.
pub const RSA_SIZES: [usize; 3] = [2048, 4096, 8192];
pub const DEFAULT_RSA_SIZE: usize = 4096;
/// The symbols above the digit keys: most sites with a symbol rule accept them, so they are the default.
pub const DEFAULT_SYMBOLS: &str = BASIC_SYMBOLS;
const BASIC_SYMBOLS: &str = "!@#$%^&*";
const STANDARD_SYMBOLS: &str = "!@#$%^&*()-_=+[]{};:,.<>?/~";

/// A ready symbol set, for sites that accept only some special characters.
#[derive(Clone, Copy, Debug, Serialize)]
pub struct SymbolPreset {
    pub id: &'static str,
    pub name: &'static str,
    pub symbols: &'static str,
    /// When to pick it, in one line.
    pub note: &'static str,
}

/// From the widest set to the narrowest; `basic` is the default set.
pub const SYMBOL_PRESETS: &[SymbolPreset] = &[
    SymbolPreset { id: "all", name: "All", symbols: "!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~", note: "Every special character on the keyboard, for sites without limits." },
    SymbolPreset { id: "standard", name: "Standard", symbols: STANDARD_SYMBOLS, note: "No quotes, backslash, backtick or pipe, which often break forms and configs." },
    SymbolPreset { id: "basic", name: "Basic", symbols: BASIC_SYMBOLS, note: "The symbols above the digit keys. Sites with a short list accept these." },
    SymbolPreset { id: "url-safe", name: "URL-safe", symbols: "-_.~", note: "Nothing to escape in URLs, connection strings and .env files." },
];

pub fn symbol_preset(id: &str) -> Option<&'static SymbolPreset> {
    SYMBOL_PRESETS.iter().find(|p| p.id == id)
}

/// Characters that are easy to misread: zero and capital o, one, small L and capital i, quotes.
pub const AMBIGUOUS: &str = "0Oo1lI|`'\"";

const LOWER: &str = "abcdefghijklmnopqrstuvwxyz";
const UPPER: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const DIGITS: &str = "0123456789";
const WORDLIST: &str = include_str!("../assets/eff_large_wordlist.txt");
/// Gives up a random password whose required sets never all show up (only reachable with tiny sets).
const MAX_TRIES: usize = 100_000;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Encoding {
    #[default]
    Hex,
    Base64url,
    Base32,
}

impl std::str::FromStr for Encoding {
    type Err = anyhow::Error;
    fn from_str(s: &str) -> Result<Self> {
        match s.to_ascii_lowercase().as_str() {
            "hex" => Ok(Encoding::Hex),
            "base64url" | "base64" => Ok(Encoding::Base64url),
            "base32" => Ok(Encoding::Base32),
            _ => bail!("unknown encoding {s:?}: use hex, base64url or base32"),
        }
    }
}

/// Text form of the public half of an RSA key pair.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PublicFormat {
    /// SubjectPublicKeyInfo PEM ("BEGIN PUBLIC KEY"): exchanges, OpenSSL, most libraries.
    #[default]
    Pem,
    /// One "ssh-rsa AAAA..." line for authorized_keys.
    Openssh,
}

impl std::str::FromStr for PublicFormat {
    type Err = anyhow::Error;
    fn from_str(s: &str) -> Result<Self> {
        match s.to_ascii_lowercase().as_str() {
            "pem" => Ok(PublicFormat::Pem),
            "openssh" | "ssh" => Ok(PublicFormat::Openssh),
            _ => bail!("unknown public key format {s:?}: use pem or openssh"),
        }
    }
}

/// What to generate. Missing fields take the defaults above, so `{"algorithm":"pin"}` is a valid recipe.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "algorithm", rename_all = "snake_case")]
pub enum Recipe {
    /// Random characters from the chosen sets; every chosen set appears at least once.
    Random {
        #[serde(default = "d_length")]
        length: usize,
        #[serde(default = "yes")]
        upper: bool,
        #[serde(default = "yes")]
        lower: bool,
        #[serde(default = "yes")]
        digits: bool,
        #[serde(default = "yes")]
        symbols: bool,
        /// Symbols to draw from; letters, digits and spaces in it are ignored.
        #[serde(default = "d_symbols")]
        symbol_set: String,
        /// Leave out characters that are easy to misread (see AMBIGUOUS).
        #[serde(default)]
        avoid_ambiguous: bool,
    },
    /// Words from the EFF large wordlist joined by a separator.
    Passphrase {
        #[serde(default = "d_words")]
        words: usize,
        #[serde(default = "d_separator")]
        separator: String,
        /// Start every word with a capital letter.
        #[serde(default = "yes")]
        capitalize: bool,
        /// Add one random digit to the end of one random word.
        #[serde(default = "yes")]
        digit: bool,
    },
    /// Digits only.
    Pin {
        #[serde(default = "d_pin")]
        length: usize,
    },
    /// Random bytes, encoded: API secrets, webhook tokens, encryption keys.
    Key {
        #[serde(default = "d_key_bytes")]
        bytes: usize,
        #[serde(default)]
        encoding: Encoding,
    },
    /// An RSA key pair (e = 65537): the private key in PKCS#8 PEM is the value, the public key goes
    /// to `Generated::public_key`.
    Rsa {
        /// Modulus size in bits, one of RSA_SIZES.
        #[serde(default = "d_rsa_size")]
        size: usize,
        #[serde(default)]
        public_format: PublicFormat,
    },
    /// A BIP39 recovery phrase for a crypto wallet: the phrase is the value, the first address on
    /// each chain goes to `Generated::public_key`.
    Seed {
        /// 12 or 24 (seed::SEED_WORDS).
        #[serde(default = "d_seed_words")]
        words: usize,
        /// Chains to list an address for; none means the phrase alone.
        #[serde(default = "d_chains")]
        chains: Vec<Chain>,
    },
}

fn d_seed_words() -> usize {
    seed::DEFAULT_SEED_WORDS
}
fn d_chains() -> Vec<Chain> {
    seed::DEFAULT_CHAINS.to_vec()
}
fn yes() -> bool {
    true
}
fn d_length() -> usize {
    DEFAULT_LENGTH
}
fn d_symbols() -> String {
    DEFAULT_SYMBOLS.into()
}
fn d_words() -> usize {
    DEFAULT_WORDS
}
fn d_separator() -> String {
    DEFAULT_SEPARATOR.into()
}
fn d_pin() -> usize {
    DEFAULT_PIN
}
fn d_key_bytes() -> usize {
    DEFAULT_KEY_BYTES
}
fn d_rsa_size() -> usize {
    DEFAULT_RSA_SIZE
}

impl Recipe {
    /// The default recipe of every algorithm, in the order the app shows them.
    pub fn defaults() -> Vec<Recipe> {
        ["random", "passphrase", "pin", "key", "rsa", "seed"]
            .iter()
            .map(|a| serde_json::from_value(serde_json::json!({ "algorithm": a })).expect("default recipe"))
            .collect()
    }
}

impl Default for Recipe {
    fn default() -> Self {
        Recipe::defaults().remove(0)
    }
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Generated {
    pub value: String,
    /// Entropy of the recipe in bits, rounded to one decimal; for RSA the security strength.
    pub bits: f64,
    /// RSA: the public key in the format the recipe asked for. Seed: one "TICKER address" line per
    /// chain. Not secret.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub public_key: Option<String>,
}

/// Limits and defaults, so every client (app, CLI, MCP) shows the same ranges as the core enforces.
#[derive(Clone, Debug, Serialize)]
pub struct Spec {
    pub defaults: Vec<Recipe>,
    pub random_length: [usize; 2],
    pub passphrase_words: [usize; 2],
    pub pin_length: [usize; 2],
    pub key_bytes: [usize; 2],
    pub rsa_sizes: [usize; 3],
    pub seed_words: [usize; 2],
    pub chains: &'static [ChainInfo],
    pub symbol_presets: &'static [SymbolPreset],
    pub separator_max: usize,
    pub ambiguous: &'static str,
}

pub fn spec() -> Spec {
    let r = |x: RangeInclusive<usize>| [*x.start(), *x.end()];
    Spec {
        defaults: Recipe::defaults(),
        random_length: r(RANDOM_LENGTH),
        passphrase_words: r(PASSPHRASE_WORDS),
        pin_length: r(PIN_LENGTH),
        key_bytes: r(KEY_BYTES),
        rsa_sizes: RSA_SIZES,
        seed_words: seed::SEED_WORDS,
        chains: seed::CHAINS,
        symbol_presets: SYMBOL_PRESETS,
        separator_max: SEPARATOR_MAX,
        ambiguous: AMBIGUOUS,
    }
}

pub fn generate(recipe: &Recipe) -> Result<Generated> {
    let (value, bits) = match recipe {
        Recipe::Random { length, upper, lower, digits, symbols, symbol_set, avoid_ambiguous } => {
            within("length", *length, RANDOM_LENGTH)?;
            let sets = char_sets(*upper, *lower, *digits, symbols.then_some(symbol_set.as_str()), *avoid_ambiguous)?;
            random_chars(*length, &sets)?
        }
        Recipe::Passphrase { words, separator, capitalize, digit } => {
            within("words", *words, PASSPHRASE_WORDS)?;
            if separator.chars().count() > SEPARATOR_MAX {
                bail!("the separator is longer than {SEPARATOR_MAX} characters");
            }
            passphrase(*words, separator, *capitalize, *digit)?
        }
        Recipe::Pin { length } => {
            within("length", *length, PIN_LENGTH)?;
            let digits: Vec<char> = DIGITS.chars().collect();
            let mut s = String::with_capacity(*length);
            for _ in 0..*length {
                s.push(digits[below(10)?]);
            }
            (s, *length as f64 * 10f64.log2())
        }
        Recipe::Key { bytes, encoding } => {
            within("bytes", *bytes, KEY_BYTES)?;
            let mut b = vec![0u8; *bytes];
            getrandom::fill(&mut b).map_err(|e| anyhow!("rng: {e}"))?;
            let v = match encoding {
                Encoding::Hex => data_encoding::HEXLOWER.encode(&b),
                Encoding::Base64url => data_encoding::BASE64URL_NOPAD.encode(&b),
                Encoding::Base32 => data_encoding::BASE32_NOPAD.encode(&b),
            };
            (v, *bytes as f64 * 8.0)
        }
        Recipe::Rsa { size, public_format } => return rsa_pair(*size, *public_format),
        Recipe::Seed { words, chains } => {
            let phrase = seed::new_phrase(*words)?;
            let lines = seed::address_lines(&seed::addresses(&phrase, chains)?);
            return Ok(Generated { value: phrase.to_string(), bits: seed::entropy_bits(*words), public_key: (!lines.is_empty()).then_some(lines) });
        }
    };
    Ok(Generated { value, bits: (bits * 10.0).round() / 10.0, public_key: None })
}

/// Security strength of an RSA modulus in bits (NIST SP 800-56B Rev. 2, Appendix D).
fn rsa_strength(size: usize) -> f64 {
    match size {
        ..=2048 => 112.0,
        ..=3072 => 128.0,
        ..=4096 => 152.0,
        ..=6144 => 176.0,
        _ => 200.0,
    }
}

fn rsa_pair(size: usize, public_format: PublicFormat) -> Result<Generated> {
    let ks = match size {
        2048 => KeySize::Rsa2048,
        4096 => KeySize::Rsa4096,
        8192 => KeySize::Rsa8192,
        _ => bail!("size must be one of {}", RSA_SIZES.map(|s| s.to_string()).join(", ")),
    };
    let pair = RsaKeyPair::generate(ks).map_err(|_| anyhow!("rsa: key generation failed"))?;
    let private: Pkcs8V1Der = pair.as_der().map_err(|_| anyhow!("rsa: cannot encode the private key"))?;
    let public = match public_format {
        PublicFormat::Pem => {
            let der: PublicKeyX509Der = pair.public_key().as_der().map_err(|_| anyhow!("rsa: cannot encode the public key"))?;
            pem("PUBLIC KEY", der.as_ref())
        }
        PublicFormat::Openssh => {
            let k = pair.public_key();
            openssh_rsa(k.exponent().big_endian_without_leading_zero(), k.modulus().big_endian_without_leading_zero())
        }
    };
    Ok(Generated { value: pem("PRIVATE KEY", private.as_ref()), bits: rsa_strength(size), public_key: Some(public) })
}

/// RFC 7468 text: base64 in lines of 64 characters between BEGIN and END lines, ending with a newline.
fn pem(label: &str, der: &[u8]) -> String {
    let b64 = data_encoding::BASE64.encode(der);
    let mut s = format!("-----BEGIN {label}-----\n");
    for line in b64.as_bytes().chunks(64) {
        s.push_str(std::str::from_utf8(line).expect("base64 is ascii"));
        s.push('\n');
    }
    s.push_str(&format!("-----END {label}-----\n"));
    s
}

/// The public key as one OpenSSH line (RFC 4253 "ssh-rsa" blob: string, mpint e, mpint n).
fn openssh_rsa(e: &[u8], n: &[u8]) -> String {
    fn string(out: &mut Vec<u8>, b: &[u8]) {
        out.extend_from_slice(&(b.len() as u32).to_be_bytes());
        out.extend_from_slice(b);
    }
    // a positive mpint gets a zero byte in front when its top bit is set
    fn mpint(out: &mut Vec<u8>, be: &[u8]) {
        if be.first().is_some_and(|b| b & 0x80 != 0) {
            string(out, &[&[0u8][..], be].concat());
        } else {
            string(out, be);
        }
    }
    let mut blob = Vec::new();
    string(&mut blob, b"ssh-rsa");
    mpint(&mut blob, e);
    mpint(&mut blob, n);
    format!("ssh-rsa {}", data_encoding::BASE64.encode(&blob))
}

fn within(what: &str, v: usize, r: RangeInclusive<usize>) -> Result<()> {
    if r.contains(&v) { Ok(()) } else { bail!("{what} must be from {} to {}", r.start(), r.end()) }
}

/// A uniform integer in 0..n from the OS generator. Draws below 2^32 mod n are thrown away, so
/// every result is equally likely.
pub fn below(n: usize) -> Result<usize> {
    if n == 0 || n > u32::MAX as usize {
        bail!("below: n out of range");
    }
    let n = n as u64;
    let floor = (1u64 << 32) % n;
    loop {
        let mut b = [0u8; 4];
        getrandom::fill(&mut b).map_err(|e| anyhow!("rng: {e}"))?;
        let x = u32::from_le_bytes(b) as u64;
        if x >= floor {
            return Ok((x % n) as usize);
        }
    }
}

/// The chosen character sets, each without duplicates and without characters of an earlier set.
fn char_sets(upper: bool, lower: bool, digits: bool, symbols: Option<&str>, avoid: bool) -> Result<Vec<Vec<char>>> {
    let keep = |c: &char| !(avoid && AMBIGUOUS.contains(*c));
    let mut sets: Vec<Vec<char>> = Vec::new();
    if upper {
        sets.push(UPPER.chars().filter(keep).collect());
    }
    if lower {
        sets.push(LOWER.chars().filter(keep).collect());
    }
    if digits {
        sets.push(DIGITS.chars().filter(keep).collect());
    }
    if let Some(sym) = symbols {
        let mut s: Vec<char> = sym.chars().filter(|c| !c.is_alphanumeric() && !c.is_whitespace() && !c.is_control()).filter(keep).collect();
        s.sort_unstable();
        s.dedup();
        if s.is_empty() {
            bail!("the symbol set has no usable characters");
        }
        sets.push(s);
    }
    if sets.is_empty() {
        bail!("choose at least one character set");
    }
    Ok(sets)
}

/// Draws uniformly from the union of the sets and redraws until every set is present, so the
/// result is uniform over exactly the passwords that pass the rule.
fn random_chars(length: usize, sets: &[Vec<char>]) -> Result<(String, f64)> {
    if length < sets.len() {
        bail!("length must be at least {} for the chosen character sets", sets.len());
    }
    let pool: Vec<char> = sets.concat();
    for _ in 0..MAX_TRIES {
        let mut s = Vec::with_capacity(length);
        for _ in 0..length {
            s.push(pool[below(pool.len())?]);
        }
        if sets.iter().all(|set| s.iter().any(|c| set.contains(c))) {
            return Ok((s.into_iter().collect(), random_bits(length, sets)));
        }
    }
    bail!("could not meet every character set: add characters or length")
}

/// log2 of the number of strings of this length over the union that contain every set:
/// N^L * sum over subsets S of (-1)^|S| ((N - |S|) / N)^L (inclusion-exclusion, in log space).
fn random_bits(length: usize, sets: &[Vec<char>]) -> f64 {
    let n: usize = sets.iter().map(Vec::len).sum();
    let nf = n as f64;
    let mut share = 0.0;
    for mask in 0u32..(1 << sets.len()) {
        let left: usize = n - (0..sets.len()).filter(|i| mask & (1 << i) != 0).map(|i| sets[i].len()).sum::<usize>();
        let term = (left as f64 / nf).powi(length as i32);
        share += if mask.count_ones() % 2 == 0 { term } else { -term };
    }
    length as f64 * nf.log2() + share.log2()
}

pub fn wordlist() -> &'static [&'static str] {
    static W: OnceLock<Vec<&'static str>> = OnceLock::new();
    W.get_or_init(|| WORDLIST.lines().filter_map(|l| l.split('\t').nth(1)).map(str::trim).filter(|w| !w.is_empty()).collect())
}

fn passphrase(count: usize, separator: &str, capitalize: bool, digit: bool) -> Result<(String, f64)> {
    let list = wordlist();
    let mut words = Vec::with_capacity(count);
    for _ in 0..count {
        let w = list[below(list.len())?];
        words.push(if capitalize { capital(w) } else { w.to_string() });
    }
    let mut bits = count as f64 * (list.len() as f64).log2();
    if digit {
        let at = below(count)?;
        words[at].push(char::from(b'0' + below(10)? as u8));
        bits += 10f64.log2() + (count as f64).log2();
    }
    Ok((words.join(separator), bits))
}

fn capital(w: &str) -> String {
    let mut c = w.chars();
    c.next().map(|f| f.to_uppercase().chain(c).collect()).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn random(length: usize, avoid: bool) -> Recipe {
        Recipe::Random { length, upper: true, lower: true, digits: true, symbols: true, symbol_set: DEFAULT_SYMBOLS.into(), avoid_ambiguous: avoid }
    }

    #[test]
    fn wordlist_is_the_eff_large_list() {
        let w = wordlist();
        assert_eq!(w.len(), 7776);
        let mut u = w.to_vec();
        u.sort_unstable();
        u.dedup();
        assert_eq!(u.len(), 7776);
        // four words carry a hyphen: drop-down, felt-tip, t-shirt, yo-yo
        assert!(w.iter().all(|x| x.chars().all(|c| c.is_ascii_lowercase() || c == '-')));
    }

    #[test]
    fn below_stays_in_range_and_is_roughly_uniform() {
        let mut hits = [0usize; 10];
        for _ in 0..20_000 {
            hits[below(10).unwrap()] += 1;
        }
        assert!(hits.iter().all(|&h| (1700..2300).contains(&h)), "{hits:?}");
        assert!(below(0).is_err());
        assert_eq!(below(1).unwrap(), 0);
    }

    #[test]
    fn random_has_every_set_and_the_length() {
        for len in [4, 5, 20, 128] {
            for _ in 0..50 {
                let g = generate(&random(len, false)).unwrap();
                assert_eq!(g.value.chars().count(), len);
                assert!(g.value.chars().any(|c| c.is_ascii_uppercase()));
                assert!(g.value.chars().any(|c| c.is_ascii_lowercase()));
                assert!(g.value.chars().any(|c| c.is_ascii_digit()));
                assert!(g.value.chars().any(|c| DEFAULT_SYMBOLS.contains(c)));
            }
        }
    }

    #[test]
    fn random_avoids_look_alikes() {
        for _ in 0..200 {
            let g = generate(&random(64, true)).unwrap();
            assert!(!g.value.chars().any(|c| AMBIGUOUS.contains(c)), "{}", g.value);
        }
    }

    #[test]
    fn random_uses_only_the_chosen_sets() {
        let r = Recipe::Random { length: 30, upper: false, lower: false, digits: true, symbols: true, symbol_set: "#  #a".into(), avoid_ambiguous: false };
        for _ in 0..50 {
            let v = generate(&r).unwrap().value;
            assert!(v.chars().all(|c| c.is_ascii_digit() || c == '#'), "{v}");
        }
    }

    #[test]
    fn random_bits_are_exact() {
        // one set: plain length * log2(n)
        let only_digits = Recipe::Random { length: 10, upper: false, lower: false, digits: true, symbols: false, symbol_set: String::new(), avoid_ambiguous: false };
        assert_eq!(generate(&only_digits).unwrap().bits, 33.2);
        // two sets of 1 char, length 2: only "ab" and "ba" pass -> 1 bit
        let sets = vec![vec!['a'], vec!['b']];
        assert!((random_bits(2, &sets) - 1.0).abs() < 1e-9);
        // the rule costs a little entropy, never more than the plain bound
        let g = generate(&random(20, false)).unwrap();
        let plain = 20.0 * ((26 + 26 + 10 + DEFAULT_SYMBOLS.len()) as f64).log2();
        assert!(g.bits < plain && g.bits > plain - 1.0, "{} vs {plain}", g.bits);
    }

    #[test]
    fn passphrase_words_separator_digit() {
        let r = Recipe::Passphrase { words: 6, separator: ".".into(), capitalize: true, digit: true };
        let g = generate(&r).unwrap();
        let parts: Vec<&str> = g.value.split('.').collect();
        assert_eq!(parts.len(), 6);
        assert!(parts.iter().all(|p| p.chars().next().unwrap().is_ascii_uppercase()));
        assert_eq!(g.value.chars().filter(char::is_ascii_digit).count(), 1);
        assert_eq!(g.bits, ((6.0 * 7776f64.log2() + 10f64.log2() + 6f64.log2()) * 10.0).round() / 10.0);
        let plain = generate(&Recipe::Passphrase { words: 4, separator: " ".into(), capitalize: false, digit: false }).unwrap();
        assert!(plain.value.split(' ').all(|w| wordlist().contains(&w)));
        assert_eq!(plain.bits, 51.7);
    }

    #[test]
    fn pin_and_key() {
        let p = generate(&Recipe::Pin { length: 6 }).unwrap();
        assert_eq!(p.value.len(), 6);
        assert!(p.value.chars().all(|c| c.is_ascii_digit()));
        assert_eq!(p.bits, 19.9);
        let k = generate(&Recipe::Key { bytes: 32, encoding: Encoding::Hex }).unwrap();
        assert_eq!(k.value.len(), 64);
        assert_eq!(k.bits, 256.0);
        let b = generate(&Recipe::Key { bytes: 32, encoding: Encoding::Base64url }).unwrap();
        assert_eq!(b.value.len(), 43);
        assert!(!b.value.contains('=') && !b.value.contains('+') && !b.value.contains('/'));
    }

    #[test]
    fn limits_are_enforced() {
        assert!(generate(&random(3, false)).is_err());
        assert!(generate(&random(129, false)).is_err());
        assert!(generate(&Recipe::Pin { length: 17 }).is_err());
        assert!(generate(&Recipe::Passphrase { words: 2, separator: "-".into(), capitalize: false, digit: false }).is_err());
        assert!(generate(&Recipe::Passphrase { words: 5, separator: "123456789".into(), capitalize: false, digit: false }).is_err());
        assert!(generate(&Recipe::Key { bytes: 8, encoding: Encoding::Hex }).is_err());
        let none = Recipe::Random { length: 10, upper: false, lower: false, digits: false, symbols: true, symbol_set: "abc 123".into(), avoid_ambiguous: false };
        assert!(generate(&none).is_err());
    }

    #[test]
    fn recipes_parse_with_defaults() {
        let r: Recipe = serde_json::from_str(r#"{"algorithm":"pin"}"#).unwrap();
        assert_eq!(r, Recipe::Pin { length: DEFAULT_PIN });
        let r: Recipe = serde_json::from_str(r#"{"algorithm":"key","encoding":"base32","words":3}"#).unwrap();
        assert_eq!(r, Recipe::Key { bytes: DEFAULT_KEY_BYTES, encoding: Encoding::Base32 });
        assert_eq!(Recipe::defaults().len(), 6);
        assert!(matches!(Recipe::default(), Recipe::Random { length: DEFAULT_LENGTH, .. }));
        let s = serde_json::to_value(spec()).unwrap();
        assert_eq!(s["random_length"], serde_json::json!([4, 128]));
        assert_eq!(s["defaults"][1]["algorithm"], "passphrase");
    }

    fn unpem(s: &str, label: &str) -> Vec<u8> {
        let body = s
            .strip_prefix(&format!("-----BEGIN {label}-----\n"))
            .and_then(|r| r.strip_suffix(&format!("-----END {label}-----\n")))
            .expect("pem frame");
        assert!(body.lines().all(|l| l.len() <= 64), "lines of at most 64 characters");
        data_encoding::BASE64.decode(body.replace('\n', "").as_bytes()).expect("base64")
    }

    #[test]
    fn symbol_presets_are_usable_and_distinct() {
        let ascii: String = (33u8..127).map(char::from).filter(|c| c.is_ascii_punctuation()).collect();
        assert_eq!(symbol_preset("all").unwrap().symbols, ascii);
        assert_eq!(symbol_preset("basic").unwrap().symbols, DEFAULT_SYMBOLS);
        assert!(symbol_preset("nope").is_none());
        let mut seen = std::collections::HashSet::new();
        for p in SYMBOL_PRESETS {
            assert!(seen.insert(p.symbols), "{} repeats another set", p.id);
            let sets = char_sets(false, false, false, Some(p.symbols), false).unwrap();
            assert_eq!(sets[0].len(), p.symbols.chars().count(), "{}: only symbols, no repeats", p.id);
            let r = Recipe::Random { length: 24, upper: true, lower: true, digits: true, symbols: true, symbol_set: p.symbols.into(), avoid_ambiguous: true };
            let g = generate(&r).unwrap();
            assert!(g.value.chars().all(|c| c.is_ascii_alphanumeric() || p.symbols.contains(c)), "{}: {}", p.id, g.value);
        }
    }

    #[test]
    fn rsa_pair_is_pkcs8_with_a_matching_public_key() {
        let g = generate(&Recipe::Rsa { size: 2048, public_format: PublicFormat::Pem }).unwrap();
        assert_eq!(g.bits, 112.0);
        let pair = RsaKeyPair::from_pkcs8(&unpem(&g.value, "PRIVATE KEY")).expect("pkcs8 parses");
        assert_eq!(pair.public_modulus_len(), 256);
        let spki: PublicKeyX509Der = pair.public_key().as_der().unwrap();
        assert_eq!(unpem(g.public_key.as_deref().unwrap(), "PUBLIC KEY"), spki.as_ref());
        // two calls give two different keys
        let h = generate(&Recipe::Rsa { size: 2048, public_format: PublicFormat::Pem }).unwrap();
        assert_ne!(g.value, h.value);
    }

    #[test]
    fn rsa_openssh_line() {
        let g = generate(&Recipe::Rsa { size: 2048, public_format: PublicFormat::Openssh }).unwrap();
        let line = g.public_key.unwrap();
        let blob = data_encoding::BASE64.decode(line.strip_prefix("ssh-rsa ").unwrap().as_bytes()).unwrap();
        let mut at = 0;
        let mut next = || {
            let n = u32::from_be_bytes(blob[at..at + 4].try_into().unwrap()) as usize;
            let v = blob[at + 4..at + 4 + n].to_vec();
            at += 4 + n;
            v
        };
        assert_eq!(next(), b"ssh-rsa");
        assert_eq!(next(), [1, 0, 1]);
        let n = next();
        assert_eq!(n.len(), 257, "2048-bit modulus with its sign byte");
        assert_eq!(n[0], 0);
        let pair = RsaKeyPair::from_pkcs8(&unpem(&g.value, "PRIVATE KEY")).unwrap();
        assert_eq!(&n[1..], pair.public_key().modulus().big_endian_without_leading_zero());
    }

    #[test]
    fn rsa_sizes_and_strength() {
        assert!(generate(&Recipe::Rsa { size: 1024, public_format: PublicFormat::Pem }).is_err());
        assert!(generate(&Recipe::Rsa { size: 3072, public_format: PublicFormat::Pem }).is_err());
        assert_eq!(RSA_SIZES.map(rsa_strength), [112.0, 152.0, 200.0]);
        let r: Recipe = serde_json::from_value(serde_json::json!({ "algorithm": "rsa" })).unwrap();
        assert_eq!(r, Recipe::Rsa { size: DEFAULT_RSA_SIZE, public_format: PublicFormat::Pem });
        assert!(serde_json::to_value(generate(&Recipe::Pin { length: 6 }).unwrap()).unwrap().get("public_key").is_none());
    }

    #[test]
    fn seed_recipe_gives_the_phrase_and_one_address_line_per_chain() {
        let r: Recipe = serde_json::from_value(serde_json::json!({ "algorithm": "seed", "words": 12, "chains": ["eth", "btc"] })).unwrap();
        let g = generate(&r).unwrap();
        assert_eq!(g.value.split(' ').count(), 12);
        assert_eq!(g.bits, 128.0);
        let lines: Vec<&str> = g.public_key.as_deref().unwrap().lines().collect();
        assert!(lines[0].starts_with("BTC bc1q") && lines[1].starts_with("ETH 0x"), "{lines:?}");
        let d = generate(&serde_json::from_value(serde_json::json!({ "algorithm": "seed" })).unwrap()).unwrap();
        assert_eq!((d.value.split(' ').count(), d.bits), (24, 256.0));
        let bare = generate(&Recipe::Seed { words: 24, chains: vec![] }).unwrap();
        assert!(bare.public_key.is_none());
        assert!(generate(&Recipe::Seed { words: 15, chains: vec![] }).is_err());
    }

    #[test]
    fn passphrases_go_up_to_64_words() {
        let r = |words| Recipe::Passphrase { words, separator: "-".into(), capitalize: false, digit: false };
        assert_eq!(generate(&r(64)).unwrap().value.split('-').count(), 64);
        assert!(generate(&r(65)).is_err());
    }
}
