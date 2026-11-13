//! Pairing secrets: short human codes and long one-time tickets.
//!
//! Both forms yield the same two things:
//!
//! * a seed for the sender's iroh endpoint key, so the receiver knows which
//!   endpoint to dial without any extra rendezvous server, and
//! * the password fed into the PAKE.
//!
//! **Short code** (`4821-ocean-tiger-maple`): the 4-digit *nameplate* is
//! public and only selects the endpoint; the whole code is the PAKE password.
//! Each word carries 11 bits, so the default three words give an attacker a
//! 1-in-2^33 chance per guess, and guesses can only be made online.
//!
//! **Ticket** (`rift1...`): 256 random bits. The endpoint key and the PAKE
//! password are derived from it with domain-separated HKDF, so guessing is
//! not a meaningful attack.

use anyhow::{Result, bail};
use bip39::Language;
use data_encoding::BASE32_NOPAD;
use zeroize::Zeroizing;

use crate::crypto::{hkdf_sha512, random};

pub const DEFAULT_WORDS: usize = 3;
pub const MIN_WORDS: usize = 2;
pub const MAX_WORDS: usize = 8;
const NAMEPLATE_DIGITS: usize = 4;
const TICKET_PREFIX: &str = "rift1";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// Short code: low entropy, protected by the PAKE and an attempt limit.
    Code,
    /// Long ticket: 256 bits of entropy.
    Ticket,
}

pub struct Pairing {
    pub mode: Mode,
    /// The string the two people share. Canonical form.
    pub display: Zeroizing<String>,
    /// Seed of the sender's iroh endpoint secret key.
    pub endpoint_secret: Zeroizing<[u8; 32]>,
    /// PAKE password.
    pub password: Zeroizing<Vec<u8>>,
}

impl Pairing {
    pub fn generate_code(words: usize) -> Result<Self> {
        if !(MIN_WORDS..=MAX_WORDS).contains(&words) {
            bail!("the number of words must be between {MIN_WORDS} and {MAX_WORDS}");
        }
        let list = Language::English.word_list();

        // The nameplate is public, so the tiny modulo bias is irrelevant.
        let n = u32::from_be_bytes(random::<4>()?) % 10u32.pow(NAMEPLATE_DIGITS as u32);
        let mut code = Zeroizing::new(format!("{n:0width$}", width = NAMEPLATE_DIGITS));
        for _ in 0..words {
            // 2048 words = exactly 11 bits, so masking is unbiased.
            let idx = (u16::from_be_bytes(random::<2>()?) & 0x07ff) as usize;
            code.push('-');
            code.push_str(list[idx]);
        }
        Self::from_code(code)
    }

    pub fn generate_ticket() -> Result<Self> {
        let secret = Zeroizing::new(random::<32>()?);
        Ok(Self::from_ticket_secret(&secret))
    }

    /// Parses what the user typed or pasted on the receiving side.
    pub fn parse(input: &str) -> Result<Self> {
        let s = Zeroizing::new(input.trim().to_ascii_lowercase());
        if let Some(body) = s.strip_prefix(TICKET_PREFIX) {
            let raw = Zeroizing::new(
                BASE32_NOPAD
                    .decode(body.to_ascii_uppercase().as_bytes())
                    .map_err(|_| anyhow::anyhow!("that ticket is not valid (bad characters or length)"))?,
            );
            if raw.len() != 34 {
                bail!("that ticket is not valid (wrong length)");
            }
            let mut secret = Zeroizing::new([0u8; 32]);
            secret.copy_from_slice(&raw[..32]);
            if raw[32..] != ticket_checksum(&secret) {
                bail!("that ticket is not valid (checksum mismatch - was it copied completely?)");
            }
            return Ok(Self::from_ticket_secret(&secret));
        }

        // Accept spaces as separators too: "4821 ocean tiger maple".
        let parts: Vec<&str> =
            s.split(|c: char| c == '-' || c.is_whitespace()).filter(|p| !p.is_empty()).collect();
        let Some((nameplate, words)) = parts.split_first() else {
            bail!("no code given");
        };
        if nameplate.len() != NAMEPLATE_DIGITS || !nameplate.bytes().all(|b| b.is_ascii_digit()) {
            bail!("a code looks like 4821-ocean-tiger-maple: {NAMEPLATE_DIGITS} digits, then words");
        }
        if !(MIN_WORDS..=MAX_WORDS).contains(&words.len()) {
            bail!("a code has between {MIN_WORDS} and {MAX_WORDS} words after the number");
        }
        for w in words {
            // Catch typos locally instead of spending one of the sender's attempts.
            if Language::English.find_word(w).is_none() {
                bail!("\"{w}\" is not a word that appears in codes - check for a typo");
            }
        }
        Self::from_code(Zeroizing::new(parts.join("-")))
    }

    fn from_code(code: Zeroizing<String>) -> Result<Self> {
        let nameplate = &code[..NAMEPLATE_DIGITS];
        let mut endpoint_secret = Zeroizing::new([0u8; 32]);
        hkdf_sha512(b"rift/1 code", nameplate.as_bytes(), b"endpoint key", &mut endpoint_secret[..]);
        let password = Zeroizing::new(code.as_bytes().to_vec());
        Ok(Self { mode: Mode::Code, display: code, endpoint_secret, password })
    }

    fn from_ticket_secret(secret: &[u8; 32]) -> Self {
        let mut endpoint_secret = Zeroizing::new([0u8; 32]);
        hkdf_sha512(b"rift/1 ticket", secret, b"endpoint key", &mut endpoint_secret[..]);
        let mut password = Zeroizing::new(vec![0u8; 32]);
        hkdf_sha512(b"rift/1 ticket", secret, b"pake password", &mut password[..]);

        let mut raw = Zeroizing::new([0u8; 34]);
        raw[..32].copy_from_slice(secret);
        raw[32..].copy_from_slice(&ticket_checksum(secret));
        let display =
            Zeroizing::new(format!("{TICKET_PREFIX}{}", BASE32_NOPAD.encode(&raw[..]).to_ascii_lowercase()));
        Self { mode: Mode::Ticket, display, endpoint_secret, password }
    }
}

/// Two bytes that catch copy/paste truncation. Not a security mechanism.
fn ticket_checksum(secret: &[u8; 32]) -> [u8; 2] {
    let mut out = [0u8; 2];
    hkdf_sha512(b"rift/1 ticket", secret, b"checksum", &mut out);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn code_roundtrip() {
        let p = Pairing::generate_code(3).unwrap();
        let parts: Vec<&str> = p.display.split('-').collect();
        assert_eq!(parts.len(), 4);
        assert_eq!(parts[0].len(), 4);
        let q = Pairing::parse(&p.display).unwrap();
        assert_eq!(q.mode, Mode::Code);
        assert_eq!(*q.endpoint_secret, *p.endpoint_secret);
        assert_eq!(*q.password, *p.password);
    }

    #[test]
    fn code_is_normalised() {
        let a = Pairing::parse("0042-abandon-zoo-ability").unwrap();
        let b = Pairing::parse("  0042 Abandon ZOO  ability\n").unwrap();
        assert_eq!(*a.password, *b.password);
        assert_eq!(*a.display, "0042-abandon-zoo-ability");
    }

    #[test]
    fn endpoint_depends_only_on_nameplate() {
        let a = Pairing::parse("0042-abandon-zoo-ability").unwrap();
        let b = Pairing::parse("0042-zoo-zoo-zoo").unwrap();
        let c = Pairing::parse("0043-abandon-zoo-ability").unwrap();
        assert_eq!(*a.endpoint_secret, *b.endpoint_secret);
        assert_ne!(*a.endpoint_secret, *c.endpoint_secret);
        assert_ne!(*a.password, *b.password);
    }

    #[test]
    fn rejects_bad_codes() {
        assert!(Pairing::parse("").is_err());
        assert!(Pairing::parse("42-abandon-zoo").is_err());
        assert!(Pairing::parse("0042-abandon").is_err());
        assert!(Pairing::parse("0042-abandon-zooo").is_err());
        assert!(Pairing::parse("abcd-abandon-zoo").is_err());
    }

    #[test]
    fn ticket_roundtrip_and_checksum() {
        let p = Pairing::generate_ticket().unwrap();
        assert!(p.display.starts_with("rift1"));
        let q = Pairing::parse(&p.display.to_ascii_uppercase()).unwrap();
        assert_eq!(q.mode, Mode::Ticket);
        assert_eq!(*q.endpoint_secret, *p.endpoint_secret);
        assert_eq!(*q.password, *p.password);
        assert_ne!(&q.password[..], &q.endpoint_secret[..]);

        let mut s = p.display.to_string();
        let flipped = if s.ends_with('a') { 'b' } else { 'a' };
        s.pop();
        s.push(flipped);
        assert!(Pairing::parse(&s).is_err());
        assert!(Pairing::parse(&p.display[..p.display.len() - 3]).is_err());
    }

    #[test]
    fn codes_differ() {
        let a = Pairing::generate_code(4).unwrap();
        let b = Pairing::generate_code(4).unwrap();
        assert_ne!(*a.display, *b.display);
    }
}
