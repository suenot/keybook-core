//! BIP39 recovery phrases for crypto wallets and the addresses they open.
//!
//! The phrase is BIP39 English: 2048 words, the last word carries a checksum, 12 words hold 128 bits
//! of OS random entropy and 24 words hold 256. Addresses use the paths wallet apps take by default,
//! so the same phrase typed into Electrum, MetaMask, Phantom, TronLink or a Ledger shows the same
//! first address:
//!
//! | chain | path              | address                                       |
//! |-------|-------------------|-----------------------------------------------|
//! | BTC   | m/84'/0'/0'/0/0   | native SegWit, bech32 `bc1q` (BIP84)          |
//! | ETH   | m/44'/60'/0'/0/0  | keccak256, EIP-55 checksum; every EVM network |
//! | SOL   | m/44'/501'/0'/0'  | ed25519 (SLIP-10), base58                     |
//! | TRX   | m/44'/195'/0'/0/0 | keccak256, 0x41 prefix, base58check           |
//! | LTC   | m/84'/2'/0'/0/0   | native SegWit, bech32 `ltc1q`                 |
//! | DOGE  | m/44'/3'/0'/0/0   | P2PKH, 0x1e prefix, base58check               |
//!
//! No BIP39 passphrase (the "25th word") is used. Only public addresses leave this module: private
//! keys are derived in memory to reach the address and never returned.

use anyhow::{anyhow, bail, Result};
use bip32::{DerivationPath, XPrv};
use bip39::Mnemonic;
use hmac::{Hmac, Mac};
use ripemd::Ripemd160;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha512};
use sha3::Keccak256;

/// Word counts of a recovery phrase: 12 (128 bits) or 24 (256 bits).
pub const SEED_WORDS: [usize; 2] = [12, 24];
pub const DEFAULT_SEED_WORDS: usize = 24;
pub const DEFAULT_CHAINS: [Chain; 2] = [Chain::Btc, Chain::Eth];

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Chain {
    Btc,
    Eth,
    Sol,
    Trx,
    Ltc,
    Doge,
}

/// What a client shows for a chain; `path` is the derivation path of its first address.
#[derive(Clone, Debug, Serialize)]
pub struct ChainInfo {
    pub id: Chain,
    pub ticker: &'static str,
    pub name: &'static str,
    pub path: &'static str,
    pub note: &'static str,
}

/// Every chain, in the order addresses are listed.
pub const CHAINS: &[ChainInfo] = &[
    ChainInfo { id: Chain::Btc, ticker: "BTC", name: "Bitcoin", path: "m/84'/0'/0'/0/0", note: "Native SegWit address (bc1q)." },
    ChainInfo { id: Chain::Eth, ticker: "ETH", name: "Ethereum", path: "m/44'/60'/0'/0/0", note: "The same address works on BNB Chain, Polygon, Arbitrum, Base and other EVM networks." },
    ChainInfo { id: Chain::Sol, ticker: "SOL", name: "Solana", path: "m/44'/501'/0'/0'", note: "The path Phantom and Solflare use." },
    ChainInfo { id: Chain::Trx, ticker: "TRX", name: "TRON", path: "m/44'/195'/0'/0/0", note: "USDT on TRON comes to this address." },
    ChainInfo { id: Chain::Ltc, ticker: "LTC", name: "Litecoin", path: "m/84'/2'/0'/0/0", note: "Native SegWit address (ltc1q)." },
    ChainInfo { id: Chain::Doge, ticker: "DOGE", name: "Dogecoin", path: "m/44'/3'/0'/0/0", note: "Legacy address (D)." },
];

impl Chain {
    pub fn info(self) -> &'static ChainInfo {
        CHAINS.iter().find(|c| c.id == self).expect("every chain is in CHAINS")
    }
}

impl std::fmt::Display for Chain {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.info().ticker.to_ascii_lowercase())
    }
}

impl std::str::FromStr for Chain {
    type Err = anyhow::Error;
    fn from_str(s: &str) -> Result<Self> {
        let s = s.trim();
        CHAINS
            .iter()
            .find(|c| c.ticker.eq_ignore_ascii_case(s) || c.name.eq_ignore_ascii_case(s))
            .map(|c| c.id)
            .ok_or_else(|| anyhow!("unknown chain {s:?}: use {}", CHAINS.iter().map(|c| c.ticker.to_ascii_lowercase()).collect::<Vec<_>>().join(", ")))
    }
}

/// Entropy of a phrase of `words` words: 11 bits a word minus the checksum (words / 3 bits).
pub fn entropy_bits(words: usize) -> f64 {
    (words * 32 / 3) as f64
}

/// A new random phrase of 12 or 24 words.
pub fn new_phrase(words: usize) -> Result<Mnemonic> {
    if !SEED_WORDS.contains(&words) {
        bail!("a recovery phrase has {} words, not {words}", SEED_WORDS.map(|w| w.to_string()).join(" or "));
    }
    let mut entropy = vec![0u8; words * 4 / 3];
    getrandom::fill(&mut entropy).map_err(|e| anyhow!("rng: {e}"))?;
    let m = Mnemonic::from_entropy(&entropy).map_err(|e| anyhow!("bip39: {e}"))?;
    entropy.fill(0);
    Ok(m)
}

/// The first address of the phrase on each asked chain, in the order of CHAINS.
pub fn addresses(phrase: &Mnemonic, chains: &[Chain]) -> Result<Vec<(Chain, String)>> {
    if chains.is_empty() {
        return Ok(Vec::new());
    }
    let mut seed = phrase.to_seed("");
    let out = CHAINS.iter().filter(|c| chains.contains(&c.id)).map(|c| Ok((c.id, address(&seed, c)?))).collect();
    seed.fill(0);
    out
}

/// One "TICKER address" line per chain, the form the public key field and the CLI show.
pub fn address_lines(list: &[(Chain, String)]) -> String {
    list.iter().map(|(c, a)| format!("{} {a}", c.info().ticker)).collect::<Vec<_>>().join("\n")
}

fn address(seed: &[u8; 64], c: &ChainInfo) -> Result<String> {
    if c.id == Chain::Sol {
        let key = slip10_ed25519(seed, c.path)?;
        let pair = aws_lc_rs::signature::Ed25519KeyPair::from_seed_unchecked(&key).map_err(|e| anyhow!("ed25519: {e}"))?;
        use aws_lc_rs::signature::KeyPair as _;
        return Ok(bs58::encode(pair.public_key().as_ref()).into_string());
    }
    let path: DerivationPath = c.path.parse().map_err(|e| anyhow!("path {}: {e}", c.path))?;
    let key = XPrv::derive_from_path(seed, &path).map_err(|e| anyhow!("bip32 {}: {e}", c.path))?;
    let compressed = key.public_key().to_bytes();
    let uncompressed = key.private_key().verifying_key().to_sec1_point(false);
    // Ethereum and TRON hash the 64-byte X||Y point, without the 0x04 tag
    let evm = || -> [u8; 20] { keccak(&uncompressed.as_bytes()[1..])[12..].try_into().expect("20 bytes") };
    Ok(match c.id {
        Chain::Btc => segwit("bc", &hash160(&compressed))?,
        Chain::Ltc => segwit("ltc", &hash160(&compressed))?,
        Chain::Doge => base58check(0x1e, &hash160(&compressed)),
        Chain::Eth => eip55(&evm()),
        Chain::Trx => base58check(0x41, &evm()),
        Chain::Sol => unreachable!("ed25519 above"),
    })
}

fn hash160(b: &[u8]) -> [u8; 20] {
    Ripemd160::digest(Sha256::digest(b)).into()
}

fn keccak(b: &[u8]) -> [u8; 32] {
    Keccak256::digest(b).into()
}

fn base58check(version: u8, payload: &[u8]) -> String {
    let mut v = Vec::with_capacity(1 + payload.len() + 4);
    v.push(version);
    v.extend_from_slice(payload);
    let check = Sha256::digest(Sha256::digest(&v));
    v.extend_from_slice(&check[..4]);
    bs58::encode(v).into_string()
}

fn segwit(hrp: &str, program: &[u8; 20]) -> Result<String> {
    let hrp = bech32::Hrp::parse(hrp).map_err(|e| anyhow!("bech32 hrp: {e}"))?;
    bech32::segwit::encode_v0(hrp, program).map_err(|e| anyhow!("bech32: {e}"))
}

/// EIP-55 mixed-case checksum: a hex letter is upper case when its nibble of keccak(lower hex) is 8 or more.
fn eip55(addr: &[u8; 20]) -> String {
    let lower = hex::encode(addr);
    let h = keccak(lower.as_bytes());
    let mixed: String = lower
        .chars()
        .enumerate()
        .map(|(i, ch)| {
            let nibble = if i % 2 == 0 { h[i / 2] >> 4 } else { h[i / 2] & 0x0f };
            if nibble >= 8 { ch.to_ascii_uppercase() } else { ch }
        })
        .collect();
    format!("0x{mixed}")
}

/// SLIP-10 ed25519 key at a path of hardened steps only.
fn slip10_ed25519(seed: &[u8], path: &str) -> Result<[u8; 32]> {
    let hmac = |key: &[u8], data: &[&[u8]]| -> [u8; 64] {
        let mut m = <Hmac<Sha512> as hmac::digest::KeyInit>::new_from_slice(key).expect("hmac accepts any key length");
        for d in data {
            m.update(d);
        }
        m.finalize().into_bytes().into()
    };
    let mut i = hmac(b"ed25519 seed", &[seed]);
    for step in path.strip_prefix("m/").ok_or_else(|| anyhow!("path {path}: no m/"))?.split('/') {
        let n: u32 = step.strip_suffix('\'').ok_or_else(|| anyhow!("path {path}: ed25519 needs hardened steps"))?.parse()?;
        let index = (n | 0x8000_0000).to_be_bytes();
        let (key, chain) = i.split_at(32);
        i = hmac(chain, &[&[0u8], key, &index]);
    }
    let key: [u8; 32] = i[..32].try_into().expect("32 bytes");
    i.fill(0);
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL: [Chain; 6] = [Chain::Btc, Chain::Eth, Chain::Sol, Chain::Trx, Chain::Ltc, Chain::Doge];

    fn of(phrase: &str) -> Vec<(Chain, String)> {
        addresses(&Mnemonic::parse(phrase).unwrap(), &ALL).unwrap()
    }

    /// Cross-checked with python bip_utils 2.14 (Bip84/Bip44 first external address).
    #[test]
    fn addresses_match_the_reference_wallets() {
        let twelve = format!("{}about", "abandon ".repeat(11));
        let want = [
            (Chain::Btc, "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu"),
            (Chain::Eth, "0x9858EfFD232B4033E47d90003D41EC34EcaEda94"),
            (Chain::Sol, "HAgk14JpMQLgt6rVgv7cBQFJWFto5Dqxi472uT3DKpqk"),
            (Chain::Trx, "TUEZSdKsoDHQMeZwihtdoBiN46zxhGWYdH"),
            (Chain::Ltc, "ltc1qjmxnz78nmc8nq77wuxh25n2es7rzm5c2rkk4wh"),
            (Chain::Doge, "DBus3bamQjgJULBJtYXpEzDWQRwF5iwxgC"),
        ];
        assert_eq!(of(&twelve), want.map(|(c, a)| (c, a.to_string())));
        let twenty_four = format!("{}art", "abandon ".repeat(23));
        let want = [
            (Chain::Btc, "bc1qzmtrqsfuaf6l6kkcsseumq26ukaphfj9skkug6"),
            (Chain::Eth, "0xF278cF59F82eDcf871d630F28EcC8056f25C1cdb"),
            (Chain::Sol, "3Cy3YNTFywCmxoxt8n7UH6hg6dLo5uACowX3CFceaSnx"),
            (Chain::Trx, "TEfhiqsW1SdN44DeHrAWVmbyr8ZbvChrtS"),
            (Chain::Ltc, "ltc1qj0xmcw3ttxgsfhzzcft9ac9nwp8smzq778lu3c"),
            (Chain::Doge, "DL1DoPj4HvpnRT9n3YfCkhHXe5287wMyWD"),
        ];
        assert_eq!(of(&twenty_four), want.map(|(c, a)| (c, a.to_string())));
    }

    #[test]
    fn new_phrases_are_valid_and_differ() {
        for words in SEED_WORDS {
            let a = new_phrase(words).unwrap();
            let b = new_phrase(words).unwrap();
            assert_eq!(a.word_count(), words);
            assert_ne!(a, b);
            // the checksum word is right: the text parses back
            assert_eq!(Mnemonic::parse(a.to_string()).unwrap(), a);
        }
        assert!(new_phrase(18).is_err());
        assert_eq!(entropy_bits(12), 128.0);
        assert_eq!(entropy_bits(24), 256.0);
    }

    #[test]
    fn chains_keep_their_order_and_parse_by_ticker_or_name() {
        let p = Mnemonic::parse(format!("{}about", "abandon ".repeat(11))).unwrap();
        let got: Vec<Chain> = addresses(&p, &[Chain::Doge, Chain::Btc]).unwrap().into_iter().map(|(c, _)| c).collect();
        assert_eq!(got, [Chain::Btc, Chain::Doge]);
        assert!(addresses(&p, &[]).unwrap().is_empty());
        assert_eq!("ETH".parse::<Chain>().unwrap(), Chain::Eth);
        assert_eq!("tron".parse::<Chain>().unwrap(), Chain::Trx);
        assert!("xyz".parse::<Chain>().is_err());
        assert_eq!(address_lines(&[(Chain::Btc, "bc1q".into()), (Chain::Eth, "0x".into())]), "BTC bc1q\nETH 0x");
    }
}
