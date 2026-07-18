//! SCRFC 2: whisker-key HMAC derivation and verification.

use std::fmt::Write as _;

use data_encoding::BASE32_NOPAD;
use hmac::{Hmac, Mac};
use rand::RngCore;
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

pub const CTX_PAW: &str = "socks.cat/v1/paw/";
pub const CTX_PW: &str = "socks.cat/v1/pw/";
pub const CTX_VERIFIER: &str = "socks.cat/v1/verifier/";
pub const SCOPE_ANY: &str = "*";

const WHISKER_GROUPS: usize = 13;
const WHISKER_GROUP_LEN: usize = 4;
const COLLAR_LEN: usize = 16;
const PAWPRINT_HEX_LEN: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthKind {
    Legacy,
    Whisker,
}

/// Mint a show-once whisker key: `whisker-AAAA-BBBB-...` (32 random bytes).
pub fn mint_whisker() -> String {
    let mut bytes = [0u8; 32];
    rand::rng().fill_bytes(&mut bytes);
    format_whisker(&bytes)
}

/// Mint a public collar tag: `cat-` + 16 base32 chars (80 bits).
pub fn mint_collar() -> String {
    let mut bytes = [0u8; 10];
    rand::rng().fill_bytes(&mut bytes);
    let raw = BASE32_NOPAD.encode(&bytes);
    format!("cat-{}", &raw[..COLLAR_LEN.min(raw.len())])
}

fn format_whisker(bytes: &[u8; 32]) -> String {
    let raw = BASE32_NOPAD.encode(bytes);
    let mut out = String::from("whisker");
    for (i, chunk) in raw
        .as_bytes()
        .chunks(WHISKER_GROUP_LEN)
        .take(WHISKER_GROUPS)
        .enumerate()
    {
        out.push('-');
        out.push_str(std::str::from_utf8(chunk).unwrap_or(""));
        if i + 1 >= WHISKER_GROUPS {
            break;
        }
    }
    out
}

/// Per-life paw key: `K_n = HMAC-SHA256(whisker_string, CTX_PAW || n)`.
pub fn paw_key(whisker: &str, life: u32) -> [u8; 32] {
    let mut mac =
        HmacSha256::new_from_slice(whisker.as_bytes()).expect("HMAC accepts any key length");
    mac.update(CTX_PAW.as_bytes());
    mac.update(life.to_string().as_bytes());
    mac.finalize().into_bytes().into()
}

/// Paw key as lowercase hex (stored server-side).
pub fn paw_key_hex(whisker: &str, life: u32) -> String {
    hex::encode(paw_key(whisker, life))
}

/// Pawprint: lowercase hex of first 128 bits of HMAC-SHA256(K, CTX_PW || scope).
pub fn pawprint(k: &[u8; 32], scope: &str) -> String {
    let mut mac = HmacSha256::new_from_slice(k).expect("HMAC accepts any key length");
    mac.update(CTX_PW.as_bytes());
    mac.update(scope.as_bytes());
    let full = hex::encode(mac.finalize().into_bytes());
    full[..PAWPRINT_HEX_LEN].to_owned()
}

/// Master verifier: `hex(HMAC-SHA256(pepper, CTX_VERIFIER || whisker))`.
pub fn master_verifier(pepper: &[u8], whisker: &str) -> String {
    let mut mac = HmacSha256::new_from_slice(pepper).expect("HMAC accepts any key length");
    mac.update(CTX_VERIFIER.as_bytes());
    mac.update(whisker.as_bytes());
    hex::encode(mac.finalize().into_bytes())
}

/// Compute canonical scope from parsed territory + modifiers (SCRFC 2 §6).
pub fn canonical_scope(
    territory: Option<&crate::territory::Territory>,
    mods: &crate::territory::Modifiers,
) -> String {
    let has_territory = territory.is_some();
    let has_type = mods.kind.is_some();
    let has_isp = mods.isp.is_some();

    if !has_territory && !has_type && !has_isp {
        return SCOPE_ANY.to_owned();
    }

    let mut scope = String::new();
    if let Some(t) = territory {
        scope.push_str(&crate::territory::canonical(t));
    }
    if let Some(ref k) = mods.kind {
        if !scope.is_empty() {
            scope.push('_');
        }
        let _ = write!(scope, "t-{k}");
    }
    if let Some(ref isp) = mods.isp {
        if !scope.is_empty() {
            scope.push('_');
        }
        let _ = write!(scope, "i-{isp}");
    }
    scope
}

/// Build candidate pawprints and compare `password` constant-time against all.
pub fn verify_pawprint(
    password: &str,
    paw_key: Option<&str>,
    paw_key_prev: Option<&str>,
    in_grace: bool,
    auth_kind: AuthKind,
    legacy_password: Option<&str>,
    scope: &str,
) -> bool {
    let mut candidates: Vec<String> = Vec::new();

    let mut push_key = |key_hex: &str| {
        if let Ok(bytes) = hex_key_to_array(key_hex) {
            candidates.push(pawprint(&bytes, SCOPE_ANY));
            if scope != SCOPE_ANY {
                candidates.push(pawprint(&bytes, scope));
            }
        }
    };

    if let Some(k) = paw_key {
        push_key(k);
    }
    if in_grace {
        if let Some(k) = paw_key_prev {
            push_key(k);
        }
    }
    if auth_kind == AuthKind::Legacy {
        if let Some(p) = legacy_password {
            if !p.is_empty() {
                candidates.push(p.to_owned());
            }
        }
    }

    constant_time_eq_any(password, &candidates)
}

fn hex_key_to_array(hex_str: &str) -> Result<[u8; 32], ()> {
    let bytes = hex::decode(hex_str).map_err(|_| ())?;
    if bytes.len() != 32 {
        return Err(());
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&bytes);
    Ok(arr)
}

/// Compare against every candidate; no early exit on match.
fn constant_time_eq_any(password: &str, candidates: &[String]) -> bool {
    if candidates.is_empty() {
        return false;
    }
    let pw = password.as_bytes();
    let mut any_match = 0u8;
    for cand in candidates {
        let c = cand.as_bytes();
        let same_len = (pw.len() == c.len()) as u8;
        let mut diff = 0u8;
        let len = pw.len().max(c.len());
        for i in 0..len {
            let a = pw.get(i).copied().unwrap_or(0);
            let b = c.get(i).copied().unwrap_or(0);
            diff |= a ^ b;
        }
        any_match |= same_len & ((diff == 0) as u8);
    }
    any_match != 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::territory::{parse, Modifiers};

    const GOLDEN_WHISKER: &str =
        "whisker-AAAA-BBBB-CCCC-DDDD-EEEE-FFFF-GGGG-HHHH-IIII-JJJJ-KKKK-LLLL-MMMM";
    const GOLDEN_PEPPER: &[u8] = b"0123456789abcdef0123456789abcdef";

    #[test]
    fn golden_vectors() {
        assert_eq!(
            paw_key_hex(GOLDEN_WHISKER, 1),
            "53a6e82e6c2bd0d507c98c0362fd432541a2026e418d5afbe634e74064130c18"
        );
        assert_eq!(
            paw_key_hex(GOLDEN_WHISKER, 2),
            "9e8412d6a457d08e7df502c1844198b72246af741b4c803ece9b55ff25f417c5"
        );

        let k1 = paw_key(GOLDEN_WHISKER, 1);
        assert_eq!(pawprint(&k1, SCOPE_ANY), "0a6b52bfad0cab7a8fa5b56e213ff032");
        assert_eq!(
            pawprint(&k1, "US-UT-WJ-84084"),
            "4464ba8cdb969373cf0b0da3eef43837"
        );
        assert_eq!(pawprint(&k1, "AS12345-US"), "ad5354870186339edf40838d539ef995");
        assert_eq!(
            pawprint(&k1, "US-UT-WJ-84084_t-res"),
            "96a4da1b77dd73d6aa714add813f62cb"
        );
        assert_eq!(
            master_verifier(GOLDEN_PEPPER, GOLDEN_WHISKER),
            "87ea26ae8764f342809f5dc5cb4f7cd479d5f9c148ea9ac7d8c0af0badd65b0f"
        );
    }

    #[test]
    fn canonical_scope_cases() {
        assert_eq!(canonical_scope(None, &Modifiers::default()), SCOPE_ANY);
        let t = parse("US-UT").unwrap();
        assert_eq!(canonical_scope(Some(&t), &Modifiers::default()), "US-UT");
        let mods = Modifiers {
            kind: Some("res".into()),
            ..Default::default()
        };
        assert_eq!(
            canonical_scope(Some(&t), &mods),
            "US-UT_t-res"
        );
    }

    #[test]
    fn verify_full_pawprint() {
        let k_hex = paw_key_hex(GOLDEN_WHISKER, 1);
        let pw = pawprint(&paw_key(GOLDEN_WHISKER, 1), SCOPE_ANY);
        assert!(verify_pawprint(
            &pw,
            Some(&k_hex),
            None,
            false,
            AuthKind::Whisker,
            None,
            SCOPE_ANY,
        ));
    }

    #[test]
    fn verify_scoped_rejects_wrong_territory() {
        let k_hex = paw_key_hex(GOLDEN_WHISKER, 1);
        let pw = pawprint(&paw_key(GOLDEN_WHISKER, 1), "US-UT");
        assert!(verify_pawprint(
            &pw,
            Some(&k_hex),
            None,
            false,
            AuthKind::Whisker,
            None,
            "US-UT",
        ));
        assert!(!verify_pawprint(
            &pw,
            Some(&k_hex),
            None,
            false,
            AuthKind::Whisker,
            None,
            "US-CA",
        ));
    }

    #[test]
    fn mint_formats() {
        let w = mint_whisker();
        assert!(w.starts_with("whisker-"));
        let c = mint_collar();
        assert!(c.starts_with("cat-"));
        assert_eq!(c.len(), 4 + COLLAR_LEN);
    }
}
