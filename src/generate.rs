//! Password generator: random characters, passphrases, PINs and keys.
//!
//! Every random choice comes from the OS secure random generator (getrandom) and is drawn without
//! modulo bias. Strength is reported as entropy in bits, computed for exactly the space the recipe
//! draws from (a password that must contain every chosen character set is counted with
//! inclusion-exclusion, not as length * log2(alphabet)).
//!
//! Passphrases use the EFF large wordlist (7776 words, CC BY 3.0 US, Electronic Frontier Foundation).

use anyhow::{anyhow, bail, Result};
use serde::{Deserialize, Serialize};
use std::ops::RangeInclusive;
use std::sync::OnceLock;

pub const RANDOM_LENGTH: RangeInclusive<usize> = 4..=128;
pub const PASSPHRASE_WORDS: RangeInclusive<usize> = 3..=16;
pub const PIN_LENGTH: RangeInclusive<usize> = 4..=16;
pub const KEY_BYTES: RangeInclusive<usize> = 16..=128;
/// The longest separator a passphrase takes, in characters.
pub const SEPARATOR_MAX: usize = 8;

pub const DEFAULT_LENGTH: usize = 20;
pub const DEFAULT_WORDS: usize = 5;
pub const DEFAULT_SEPARATOR: &str = "-";
pub const DEFAULT_PIN: usize = 6;
pub const DEFAULT_KEY_BYTES: usize = 32;
pub const DEFAULT_SYMBOLS: &str = "!@#$%^&*()-_=+[]{};:,.<>?/~";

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

impl Recipe {
    /// The default recipe of every algorithm, in the order the app shows them.
    pub fn defaults() -> Vec<Recipe> {
        ["random", "passphrase", "pin", "key"]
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
    /// Entropy of the recipe in bits, rounded to one decimal.
    pub bits: f64,
}

/// Limits and defaults, so every client (app, CLI, MCP) shows the same ranges as the core enforces.
#[derive(Clone, Debug, Serialize)]
pub struct Spec {
    pub defaults: Vec<Recipe>,
    pub random_length: [usize; 2],
    pub passphrase_words: [usize; 2],
    pub pin_length: [usize; 2],
    pub key_bytes: [usize; 2],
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
    };
    Ok(Generated { value, bits: (bits * 10.0).round() / 10.0 })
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
        assert_eq!(Recipe::defaults().len(), 4);
        assert!(matches!(Recipe::default(), Recipe::Random { length: DEFAULT_LENGTH, .. }));
        let s = serde_json::to_value(spec()).unwrap();
        assert_eq!(s["random_length"], serde_json::json!([4, 128]));
        assert_eq!(s["defaults"][1]["algorithm"], "passphrase");
    }
}
