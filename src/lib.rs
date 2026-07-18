//! Shared SCRFC 1 (Territory Tags) and SCRFC 2 (Whisker-Key) primitives.
//!
//! Used by `purroute` and `socks-cat-api` so credential derivation and territory
//! parsing never drift apart.

pub mod derive;
pub mod territory;

pub use derive::{
    canonical_scope, master_verifier, mint_collar, mint_whisker, paw_key, paw_key_hex, pawprint,
    verify_pawprint, AuthKind, CTX_PAW, CTX_PW, CTX_VERIFIER, SCOPE_ANY,
};
pub use territory::{
    compose_username, legacy_to_territory_tag, parse, parse_default_selection, parse_proxy_username,
    canonical, territory_to_selection, Modifiers, Territory, TerritoryError,
};
