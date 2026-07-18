//! SCRFC 1: Territory Tag parsing, canonicalization, and proxy-username embedding.

use std::collections::BTreeSet;

use thiserror::Error;

const WILDCARD: &str = "XX";

/// ISO 3166-1 alpha-2 codes (plus `XX` wildcard handled separately).
const ISO3166_ALPHA2: &str = "\
AD,AE,AF,AG,AI,AL,AM,AO,AQ,AR,AS,AT,AU,AW,AX,AZ,BA,BB,BD,BE,BF,BG,BH,BI,BJ,BL,BM,BN,BO,BQ,BR,BS,BT,BV,BW,BY,BZ,\
CA,CC,CD,CF,CG,CH,CI,CK,CL,CM,CN,CO,CR,CU,CV,CW,CX,CY,CZ,DE,DJ,DK,DM,DO,DZ,EC,EE,EG,EH,ER,ES,ET,FI,FJ,FK,FM,FO,FR,\
GA,GB,GD,GE,GF,GG,GH,GI,GL,GM,GN,GP,GQ,GR,GS,GT,GU,GW,GY,HK,HM,HN,HR,HT,HU,ID,IE,IL,IM,IN,IO,IQ,IR,IS,IT,JE,JM,JO,JP,\
KE,KG,KH,KI,KM,KN,KP,KR,KW,KY,KZ,LA,LB,LC,LI,LK,LR,LS,LT,LU,LV,LY,MA,MC,MD,ME,MF,MG,MH,MK,ML,MM,MN,MO,MP,MQ,MR,MS,MT,\
MU,MV,MW,MX,MY,MZ,NA,NC,NE,NF,NG,NI,NL,NO,NP,NR,NU,NZ,OM,PA,PE,PF,PG,PH,PK,PL,PM,PN,PR,PS,PT,PW,PY,QA,RE,RO,RS,RU,RW,\
SA,SB,SC,SD,SE,SG,SH,SI,SJ,SK,SL,SM,SN,SO,SR,SS,ST,SV,SX,SY,SZ,TC,TD,TF,TG,TH,TJ,TK,TL,TM,TN,TO,TR,TT,TV,TW,TZ,UA,\
UG,UM,US,UY,UZ,VA,VC,VE,VG,VI,VN,VU,WF,WS,YE,YT,ZA,ZM,ZW";

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Territory {
    pub asn: Option<u32>,
    pub country: Vec<String>,
    pub state: Vec<String>,
    pub city: Vec<String>,
    pub postal: Vec<String>,
    pub short_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Modifiers {
    /// `res` | `mob` | `dc`
    pub kind: Option<String>,
    pub isp: Option<String>,
    pub session: Option<String>,
    pub chain: Option<String>,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum TerritoryError {
    #[error("empty territory tag")]
    Empty,
    #[error("invalid territory tag: {0}")]
    InvalidTag(String),
    #[error("invalid proxy username: {0}")]
    InvalidUsername(String),
    #[error("legacy username (no underscore)")]
    LegacyUsername,
    #[error("duplicate territory group")]
    DuplicateTerritory,
    #[error("duplicate modifier '{0}'")]
    DuplicateModifier(String),
}

/// Parse a Territory Tag string (SCRFC 1 §6).
pub fn parse(input: &str) -> Result<Territory, TerritoryError> {
    let input = input.trim();
    if input.is_empty() {
        return Err(TerritoryError::Empty);
    }

    let (geo_part, short_id) = split_short_id(input)?;
    let mut tokens: Vec<&str> = geo_part.split('-').collect();
    if tokens.is_empty() || tokens.iter().all(|t| t.is_empty()) {
        return Err(TerritoryError::InvalidTag("no geographic portion".into()));
    }

    let mut asn = None;
    if tokens[0].starts_with("AS") || tokens[0].starts_with("as") {
        let digits = &tokens[0][2..];
        if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) || digits.len() > 10 {
            return Err(TerritoryError::InvalidTag(format!("bad asn: {}", tokens[0])));
        }
        asn = Some(digits.parse().map_err(|_| {
            TerritoryError::InvalidTag(format!("asn overflow: {}", tokens[0]))
        })?);
        tokens.remove(0);
    }

    if tokens.is_empty() {
        return Err(TerritoryError::InvalidTag("country required".into()));
    }
    if tokens.len() > 4 {
        return Err(TerritoryError::InvalidTag("too many geographic segments".into()));
    }

    let country = parse_segment_set(tokens[0], true)?;
    let state = if tokens.len() > 1 {
        parse_segment_set(tokens[1], false)?
    } else {
        Vec::new()
    };
    let city = if tokens.len() > 2 {
        parse_segment_set(tokens[2], false)?
    } else {
        Vec::new()
    };
    let postal = if tokens.len() > 3 {
        parse_segment_set(tokens[3], false)?
    } else {
        Vec::new()
    };

    for seg in [&state, &city, &postal] {
        if seg.iter().any(|s| s.is_empty()) {
            return Err(TerritoryError::InvalidTag("empty interior segment".into()));
        }
    }

    Ok(Territory {
        asn,
        country,
        state,
        city,
        postal,
        short_id,
    })
}

fn split_short_id(input: &str) -> Result<(String, Option<String>), TerritoryError> {
    let mut parts = input.splitn(2, '+').collect::<Vec<_>>();
    if parts.len() == 1 {
        return Ok((normalize_whitespace(parts[0]), None));
    }
    if input.matches('+').count() > 1 {
        return Err(TerritoryError::InvalidTag("multiple short-ids".into()));
    }
    let short = parts.pop().unwrap();
    let geo = parts.pop().unwrap();
    if geo.is_empty() {
        return Err(TerritoryError::InvalidTag("no geographic portion".into()));
    }
    let sid = normalize_whitespace(short);
    if sid.is_empty() || sid.len() > 8 || !sid.bytes().all(is_short_id_char) {
        return Err(TerritoryError::InvalidTag("invalid short-id".into()));
    }
    Ok((normalize_whitespace(geo), Some(sid.to_ascii_uppercase())))
}

fn normalize_whitespace(s: &str) -> String {
    s.chars().filter(|c| !c.is_whitespace()).collect()
}

fn is_short_id_char(b: u8) -> bool {
    b.is_ascii_alphanumeric()
}

fn is_valid_country(code: &str) -> bool {
    if code == WILDCARD {
        return true;
    }
    if code.len() != 2 || !code.bytes().all(|b| b.is_ascii_alphabetic()) {
        return false;
    }
    ISO3166_ALPHA2
        .split(',')
        .any(|c| c.eq_ignore_ascii_case(code))
}

fn parse_segment_set(token: &str, is_country: bool) -> Result<Vec<String>, TerritoryError> {
    if token.is_empty() {
        return Err(TerritoryError::InvalidTag("empty segment".into()));
    }
    let mut values: BTreeSet<String> = BTreeSet::new();
    for raw in token.split(',') {
        if raw.is_empty() {
            return Err(TerritoryError::InvalidTag("empty segment value".into()));
        }
        let v = normalize_value(raw, is_country)?;
        values.insert(v);
    }
    Ok(values.into_iter().collect())
}

fn normalize_value(raw: &str, is_country: bool) -> Result<String, TerritoryError> {
    let v = raw.to_ascii_uppercase();
    if is_country {
        if v == WILDCARD {
            return Ok(WILDCARD.to_owned());
        }
        if v.len() != 2 || !v.bytes().all(|b| b.is_ascii_alphabetic()) {
            return Err(TerritoryError::InvalidTag(format!("bad country: {raw}")));
        }
        if !is_valid_country(&v) {
            return Err(TerritoryError::InvalidTag(format!("unknown country: {raw}")));
        }
        return Ok(v);
    }
    if v == WILDCARD {
        return Ok(WILDCARD.to_owned());
    }
    if v.is_empty() || v.len() > 16 || !v.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return Err(TerritoryError::InvalidTag(format!("bad segment value: {raw}")));
    }
    Ok(v)
}

/// Normalize and render canonical Territory Tag (SCRFC 1 §5.1).
pub fn canonical(t: &Territory) -> String {
    let mut t = t.clone();
    normalize_territory(&mut t);
    render_territory(&t)
}

fn normalize_territory(t: &mut Territory) {
    t.country = sort_dedup(&t.country);
    t.state = sort_dedup(&t.state);
    t.city = sort_dedup(&t.city);
    t.postal = sort_dedup(&t.postal);

    // `US,US-UT` style: country set containing duplicates collapses when state present.
    if t.country.len() > 1 && !t.state.is_empty() {
        t.country.retain(|c| c != WILDCARD);
        if t.country.len() == 1 {
            // keep single country
        }
    }

    if let Some(ref mut sid) = t.short_id {
        *sid = sid.to_ascii_uppercase();
    }
}

fn sort_dedup(v: &[String]) -> Vec<String> {
    let set: BTreeSet<String> = v.iter().cloned().collect();
    set.into_iter().collect()
}

fn render_territory(t: &Territory) -> String {
    let mut out = String::new();
    if let Some(asn) = t.asn {
        let _ = std::fmt::Write::write_fmt(&mut out, format_args!("AS{asn}-"));
    }
    if t.country.is_empty() {
        return out.trim_end_matches('-').to_owned();
    }
    out.push_str(&t.country.join(","));
    if !t.state.is_empty() {
        out.push('-');
        out.push_str(&t.state.join(","));
    }
    if !t.city.is_empty() {
        out.push('-');
        out.push_str(&t.city.join(","));
    }
    if !t.postal.is_empty() {
        out.push('-');
        out.push_str(&t.postal.join(","));
    }
    if let Some(ref sid) = t.short_id {
        out.push('+');
        out.push_str(sid);
    }
    out
}

/// Parse SCRFC 1 §7 proxy username. Returns `LegacyUsername` when no `_` present.
pub fn parse_proxy_username(input: &str) -> Result<(String, Option<Territory>, Modifiers), TerritoryError> {
    if !input.contains('_') {
        return Err(TerritoryError::LegacyUsername);
    }
    let parts: Vec<&str> = input.split('_').collect();
    if parts.is_empty() || parts[0].is_empty() {
        return Err(TerritoryError::InvalidUsername("empty base".into()));
    }
    let base = parts[0].to_owned();
    let mut territory: Option<Territory> = None;
    let mut mods = Modifiers::default();

    for part in &parts[1..] {
        if part.is_empty() {
            return Err(TerritoryError::InvalidUsername("empty group".into()));
        }
        if is_modifier(part) {
            apply_modifier(part, &mut mods)?;
        } else if territory.is_none() {
            territory = Some(parse(part)?);
        } else {
            return Err(TerritoryError::DuplicateTerritory);
        }
    }
    Ok((base, territory, mods))
}

fn is_modifier(part: &str) -> bool {
    part.starts_with("t-") || part.starts_with("i-") || part.starts_with("s-") || part.starts_with("x-")
}

fn apply_modifier(part: &str, mods: &mut Modifiers) -> Result<(), TerritoryError> {
    if let Some(v) = part.strip_prefix("t-") {
        if mods.kind.is_some() {
            return Err(TerritoryError::DuplicateModifier("t".into()));
        }
        if !matches!(v, "res" | "mob" | "dc") {
            return Err(TerritoryError::InvalidUsername(format!("bad type: {v}")));
        }
        mods.kind = Some(v.to_owned());
        return Ok(());
    }
    if let Some(v) = part.strip_prefix("i-") {
        if mods.isp.is_some() {
            return Err(TerritoryError::DuplicateModifier("i".into()));
        }
        if v.is_empty() || v.len() > 32 || !v.bytes().all(|b| b.is_ascii_alphanumeric()) {
            return Err(TerritoryError::InvalidUsername(format!("bad isp: {v}")));
        }
        mods.isp = Some(v.to_ascii_lowercase());
        return Ok(());
    }
    if let Some(v) = part.strip_prefix("s-") {
        if mods.session.is_some() {
            return Err(TerritoryError::DuplicateModifier("s".into()));
        }
        if v.is_empty() || v.len() > 32 || !v.bytes().all(|b| b.is_ascii_alphanumeric()) {
            return Err(TerritoryError::InvalidUsername(format!("bad session: {v}")));
        }
        mods.session = Some(v.to_owned());
        return Ok(());
    }
    if let Some(v) = part.strip_prefix("x-") {
        if mods.chain.is_some() {
            return Err(TerritoryError::DuplicateModifier("x".into()));
        }
        if v.is_empty() || v.len() > 64 {
            return Err(TerritoryError::InvalidUsername(format!("bad chain: {v}")));
        }
        if !v
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(TerritoryError::InvalidUsername(format!("bad chain: {v}")));
        }
        mods.chain = Some(v.to_owned());
        return Ok(());
    }
    Err(TerritoryError::InvalidUsername(format!("unknown modifier: {part}")))
}

/// Bridge SCRFC territory + modifiers into purroute's legacy [`Selection`] shape.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct RoutingSelection {
    pub country: Vec<String>,
    pub state: Vec<String>,
    pub city: Vec<String>,
    pub postal: Vec<String>,
    pub isp: Vec<String>,
    pub kind: Vec<String>,
    pub session: Option<String>,
    pub lifetime: Option<String>,
    pub strict: Option<String>,
    pub chain: Option<String>,
    pub asn: Option<u32>,
}

pub fn territory_to_selection(
    territory: Option<&Territory>,
    mods: &Modifiers,
) -> RoutingSelection {
    let mut sel = RoutingSelection::default();
    if let Some(t) = territory {
        sel.country = expand_wildcard(&t.country);
        sel.state = expand_wildcard(&t.state);
        sel.city = expand_wildcard(&t.city);
        sel.postal = expand_wildcard(&t.postal);
        sel.asn = t.asn;
    }
    if let Some(ref isp) = mods.isp {
        sel.isp = vec![isp.clone()];
    }
    if let Some(ref k) = mods.kind {
        sel.kind = vec![modifier_kind_to_legacy(k)];
    }
    sel.session = mods.session.clone();
    sel.chain = mods.chain.clone();
    sel
}

fn expand_wildcard(v: &[String]) -> Vec<String> {
    if v.iter().any(|s| s == WILDCARD) {
        Vec::new()
    } else {
        v.iter().map(|s| s.to_ascii_lowercase()).collect()
    }
}

fn modifier_kind_to_legacy(k: &str) -> String {
    match k {
        "res" => "residential".into(),
        "mob" => "mobile".into(),
        "dc" => "datacenter".into(),
        other => other.to_owned(),
    }
}

/// Compose a proxy username from base + territory + modifiers.
pub fn compose_username(base: &str, territory: Option<&Territory>, mods: &Modifiers) -> String {
    let mut out = base.to_owned();
    if let Some(t) = territory {
        out.push('_');
        out.push_str(&canonical(t));
    }
    let mut modifier_parts = Vec::new();
    if let Some(ref k) = mods.kind {
        modifier_parts.push(format!("t-{k}"));
    }
    if let Some(ref isp) = mods.isp {
        modifier_parts.push(format!("i-{isp}"));
    }
    if let Some(ref s) = mods.session {
        modifier_parts.push(format!("s-{s}"));
    }
    if let Some(ref c) = mods.chain {
        modifier_parts.push(format!("x-{c}"));
    }
    modifier_parts.sort();
    for p in modifier_parts {
        out.push('_');
        out.push_str(&p);
    }
    out
}

/// Try to parse a stored default selection: territory tag or legacy keyed tokens.
pub fn parse_default_selection(s: &str) -> Result<RoutingSelection, TerritoryError> {
    let s = s.trim();
    if s.is_empty() {
        return Ok(RoutingSelection::default());
    }
    if looks_like_legacy_selection(s) {
        return legacy_selection(s);
    }
    if s.contains('_') {
        let (_base, territory, mods) = parse_proxy_username(&format!("x_{s}"))?;
        return Ok(territory_to_selection(territory.as_ref(), &mods));
    }
    match parse(s) {
        Ok(t) => Ok(territory_to_selection(Some(&t), &Modifiers::default())),
        Err(_) => legacy_selection(s),
    }
}

fn looks_like_legacy_selection(s: &str) -> bool {
    const KEYS: &[&str] = &[
        "country", "state", "city", "isp", "type", "session", "lifetime", "strict", "chain",
    ];
    s.split('-').any(|p| KEYS.contains(&p))
}

fn legacy_selection(s: &str) -> Result<RoutingSelection, TerritoryError> {
    // Minimal legacy parser for stored defaults (keyed format without base).
    const KEYS: &[&str] = &[
        "country", "state", "city", "isp", "type", "session", "lifetime", "strict", "chain",
    ];
    let parts: Vec<&str> = s.split('-').collect();
    if parts.first().is_none_or(|p| !KEYS.contains(p)) {
        return Err(TerritoryError::InvalidUsername(format!("bad selection: {s}")));
    }
    let mut sel = RoutingSelection::default();
    let mut i = 0;
    while i < parts.len() {
        let key = parts[i];
        if !KEYS.contains(&key) {
            return Err(TerritoryError::InvalidUsername(format!("unknown key: {key}")));
        }
        if key == "chain" {
            sel.chain = Some(parts[i + 1..].join("-"));
            break;
        }
        let value = parts.get(i + 1).copied().unwrap_or("");
        let set: Vec<String> = value
            .split(',')
            .filter(|x| !x.is_empty())
            .map(str::to_owned)
            .collect();
        match key {
            "country" => sel.country = set,
            "state" => sel.state = set,
            "city" => sel.city = set,
            "isp" => sel.isp = set,
            "type" => sel.kind = set,
            "session" => sel.session = (!value.is_empty()).then(|| value.to_owned()),
            "lifetime" => sel.lifetime = (!value.is_empty()).then(|| value.to_owned()),
            "strict" => sel.strict = (!value.is_empty()).then(|| value.to_owned()),
            _ => {}
        }
        i += 2;
    }
    Ok(sel)
}

/// Migrate a legacy keyed selection token to SCRFC 1 territory + modifiers string.
pub fn legacy_to_territory_tag(s: &str) -> Option<String> {
    let sel = legacy_selection(s).ok()?;
    if sel.is_empty() {
        return Some(String::new());
    }
    let mut t = Territory::default();
    if !sel.country.is_empty() {
        t.country = sel
            .country
            .iter()
            .map(|c| c.to_ascii_uppercase())
            .collect();
    }
    if !sel.state.is_empty() {
        t.state = sel.state.iter().map(|c| c.to_ascii_uppercase()).collect();
    } else if !sel.city.is_empty() {
        // legacy forbids state+city together
    }
    if !sel.city.is_empty() {
        t.city = sel.city.iter().map(|c| c.to_ascii_uppercase()).collect();
    }
    let mut mods = Modifiers::default();
    if let Some(k) = sel.kind.first() {
        mods.kind = Some(legacy_kind_to_modifier(k));
    }
    if let Some(isp) = sel.isp.first() {
        mods.isp = Some(isp.to_ascii_lowercase());
    }
    if let Some(s) = sel.session {
        mods.session = Some(s);
    }
    if let Some(c) = sel.chain {
        mods.chain = Some(c);
    }
    let tag = if t.country.is_empty() && t.asn.is_none() {
        String::new()
    } else {
        canonical(&t)
    };
    let mut out = tag;
    if let Some(ref k) = mods.kind {
        if !out.is_empty() {
            out.push('_');
        }
        out.push_str(&format!("t-{k}"));
    }
    if let Some(ref isp) = mods.isp {
        if !out.is_empty() {
            out.push('_');
        }
        out.push_str(&format!("i-{isp}"));
    }
    if let Some(ref s) = mods.session {
        if !out.is_empty() {
            out.push('_');
        }
        out.push_str(&format!("s-{s}"));
    }
    if let Some(ref c) = mods.chain {
        if !out.is_empty() {
            out.push('_');
        }
        out.push_str(&format!("x-{c}"));
    }
    Some(out)
}

impl RoutingSelection {
    pub fn is_empty(&self) -> bool {
        self.country.is_empty()
            && self.state.is_empty()
            && self.city.is_empty()
            && self.postal.is_empty()
            && self.isp.is_empty()
            && self.kind.is_empty()
            && self.session.is_none()
            && self.lifetime.is_none()
            && self.strict.is_none()
            && self.chain.is_none()
            && self.asn.is_none()
    }
}

fn legacy_kind_to_modifier(k: &str) -> String {
    match k {
        "residential" | "res" => "res".into(),
        "mobile" | "mob" => "mob".into(),
        "datacenter" | "dc" => "dc".into(),
        other => other.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_tags_table() {
        let cases = [
            ("US", None, vec!["US"], vec![], vec![], vec![], None),
            (
                "US-UT",
                None,
                vec!["US"],
                vec!["UT"],
                vec![],
                vec![],
                None,
            ),
            (
                "US-UT-SLC",
                None,
                vec!["US"],
                vec!["UT"],
                vec!["SLC"],
                vec![],
                None,
            ),
            (
                "AS12345-US-UT-SLC-84101",
                Some(12345),
                vec!["US"],
                vec!["UT"],
                vec!["SLC"],
                vec!["84101"],
                None,
            ),
            (
                "US-UT-WJ+K9",
                None,
                vec!["US"],
                vec!["UT"],
                vec!["WJ"],
                vec![],
                Some("K9"),
            ),
            (
                "US-XX-XX-84084",
                None,
                vec!["US"],
                vec!["XX"],
                vec!["XX"],
                vec!["84084"],
                None,
            ),
        ];
        for (input, asn, country, state, city, postal, sid) in cases {
            let t = parse(input).unwrap();
            assert_eq!(t.asn, asn, "{input}");
            assert_eq!(t.country, country, "{input}");
            assert_eq!(t.state, state, "{input}");
            assert_eq!(t.city, city, "{input}");
            assert_eq!(t.postal, postal, "{input}");
            assert_eq!(t.short_id.as_deref(), sid, "{input}");
        }
        let t = parse("us-ut-slc").unwrap();
        assert_eq!(canonical(&t), "US-UT-SLC");
    }

    #[test]
    fn invalid_tags_table() {
        for bad in [
            "US--UT",
            "US+K9-UT",
            "UT-US",
            "AS-US12345",
            "USA-UT",
            "US-UT-SLC-84101-9",
            "US+K9+Z1",
            "+K9",
        ] {
            assert!(parse(bad).is_err(), "expected err for {bad}");
        }
    }

    #[test]
    fn normalization_cases() {
        assert_eq!(canonical(&parse("us,De-xx").unwrap()), "DE,US-XX");
        assert_eq!(
            canonical(&parse("GB-ENG-LON-sw1a 1aa").unwrap()),
            "GB-ENG-LON-SW1A1AA"
        );
        assert_eq!(canonical(&parse("US,US-UT").unwrap()), "US-UT");
        assert_eq!(
            canonical(&parse("DE,US-XX-BER,MUC").unwrap()),
            "DE,US-XX-BER,MUC"
        );
    }

    #[test]
    fn username_embedding() {
        let (base, t, m) = parse_proxy_username("cat-A2B3_US-UT_s-x9").unwrap();
        assert_eq!(base, "cat-A2B3");
        assert_eq!(t.as_ref().map(canonical), Some("US-UT".into()));
        assert_eq!(m.session.as_deref(), Some("x9"));

        assert!(matches!(
            parse_proxy_username("cat-A2B3"),
            Err(TerritoryError::LegacyUsername)
        ));

        assert!(matches!(
            parse_proxy_username("me-country-us"),
            Err(TerritoryError::LegacyUsername)
        ));
        assert!(matches!(
            parse_proxy_username("cat-A2B3_US_US-UT"),
            Err(TerritoryError::DuplicateTerritory)
        ));
        assert!(matches!(
            parse_proxy_username("cat-A2B3_s-a_s-b"),
            Err(TerritoryError::DuplicateModifier(_))
        ));
    }

    #[test]
    fn compose_roundtrip() {
        let t = parse("US-UT").unwrap();
        let m = Modifiers {
            kind: Some("res".into()),
            ..Default::default()
        };
        let u = compose_username("cat-TEST", Some(&t), &m);
        let (base, t2, m2) = parse_proxy_username(&u).unwrap();
        assert_eq!(base, "cat-TEST");
        assert_eq!(t2.map(|x| canonical(&x)), Some("US-UT".into()));
        assert_eq!(m2.kind.as_deref(), Some("res"));
    }
}
