//! Unicode 17.0 canonical caseless matching (D145). unicode17.txt contains the
//! non-identity rows: scalar, Canonical_Combining_Class, full NFD, full default
//! case fold. Values come from Python unicodedata 17.0.0 and str.casefold();
//! Hangul decomposition is algorithmic (Unicode Standard §3.12).
use super::*;
use std::collections::HashMap;
use std::sync::OnceLock;

struct Row {
    class: u8,
    decomposition: Vec<char>,
    fold: Vec<char>,
}

fn table() -> &'static HashMap<char, Row> {
    static TABLE: OnceLock<HashMap<char, Row>> = OnceLock::new();
    TABLE.get_or_init(|| {
        fn scalar(s: &str) -> char {
            char::from_u32(u32::from_str_radix(s, 16).unwrap()).unwrap()
        }
        fn mapping(s: &str) -> Vec<char> {
            if s == "-" {
                Vec::new()
            } else {
                s.split(',').map(scalar).collect()
            }
        }
        include_str!("unicode17.txt")
            .lines()
            .map(|line| {
                let mut fields = line.split_ascii_whitespace();
                let key = scalar(fields.next().unwrap());
                let class = fields.next().unwrap().parse().unwrap();
                (
                    key,
                    Row {
                        class,
                        decomposition: mapping(fields.next().unwrap()),
                        fold: mapping(fields.next().unwrap()),
                    },
                )
            })
            .collect()
    })
}

fn nfd(input: impl Iterator<Item = char>) -> Vec<char> {
    let table = table();
    let mut out = Vec::new();
    for ch in input {
        let n = ch as u32;
        if (0xac00..0xd7a4).contains(&n) {
            let s = n - 0xac00;
            out.push(char::from_u32(0x1100 + s / 588).unwrap());
            out.push(char::from_u32(0x1161 + s % 588 / 28).unwrap());
            if !s.is_multiple_of(28) {
                out.push(char::from_u32(0x11a7 + s % 28).unwrap());
            }
        } else if let Some(row) = table.get(&ch).filter(|r| !r.decomposition.is_empty()) {
            out.extend(&row.decomposition);
        } else {
            out.push(ch);
        }
    }
    let class = |c: &char| table.get(c).map_or(0, |row| row.class);
    for marks in out.split_mut(|c| class(c) == 0) {
        marks.sort_by_key(class);
    }
    out
}

pub(super) fn key(name: &str) -> String {
    if name.is_ascii() {
        return name.to_ascii_lowercase();
    }
    let mut folded = Vec::new();
    for ch in nfd(name.chars()) {
        match table().get(&ch) {
            Some(row) if !row.fold.is_empty() => folded.extend(&row.fold),
            _ => folded.push(ch),
        }
    }
    nfd(folded.into_iter()).into_iter().collect()
}

pub(super) fn reserved(name: &str) -> bool {
    let key = key(name);
    key == ".git"
        || key == ".env"
        || key.starts_with(".env.")
        || key.ends_with(".pem")
        || key.ends_with(".key")
}

pub(super) fn cache(name: &str) -> bool {
    matches!(key(name).as_str(), "target" | "node_modules" | ".build")
}

pub(super) fn allowed(rel: &str) -> Result<(), BrokerError> {
    validate_relative_path(rel)?;
    let cache_ancestor = rel
        .rsplit_once('/')
        .is_some_and(|(parent, _)| parent.split('/').any(cache));
    if cache_ancestor || rel.split('/').any(reserved) {
        return Err(BrokerError::ReservedPath(rel.into()));
    }
    Ok(())
}

/// Include implicit directories, so differing parent spellings cannot merge
/// two distinct subtrees on a case- or normalization-insensitive volume.
pub(super) fn manifest<'a>(paths: impl Iterator<Item = &'a str>) -> Result<(), BrokerError> {
    let mut nodes = BTreeMap::new();
    for path in paths {
        allowed(path)?;
        let mut prefix = String::new();
        let mut parts = path.split('/').peekable();
        while let Some(part) = parts.next() {
            prefix.push('/');
            prefix.push_str(&key(part));
            let dir = parts.peek().is_some();
            if let Some(old) = nodes.insert(prefix.clone(), (part, dir)) {
                if !dir || old != (part, true) {
                    return Err(BrokerError::CaseFoldCollision(path.into()));
                }
            }
        }
    }
    Ok(())
}
