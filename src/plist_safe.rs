//! Plist parsing for untrusted input, with a nesting limit.
//!
//! The `plist` crate's readers stream events without recursion, but turning
//! them into a `plist::Value` does not stay flat: serde deserialization
//! recurses per level, dropping a deep `Value` recurses, and so do our own
//! walkers. A few KB of `((((…` (ASCII plist) or nested `<array>` was enough
//! to overflow the stack (found by the `plist_analyze` fuzz target). Every
//! plist from an IPA goes through [`parse`], which first walks it with a
//! depth-counting serde visitor and refuses anything nested deeper than
//! [`MAX_DEPTH`].

use std::{fmt, io::Cursor};

use anyhow::{bail, Result};
use serde::de::{self, DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};

/// Deepest array/dictionary nesting accepted. Real Info.plists, entitlements
/// and privacy manifests stay under ~10 levels.
pub const MAX_DEPTH: usize = 128;

/// Parse a plist in any format (XML, binary, ASCII) into a `Value`, refusing
/// input nested deeper than [`MAX_DEPTH`].
pub fn parse(data: &[u8]) -> Result<plist::Value> {
    check_depth(data)?;
    Ok(plist::Value::from_reader(Cursor::new(data))?)
}

const TOO_DEEP: &str = "plist nested too deeply";

/// Walk the plist through serde with a depth-counting visitor that stops at
/// [`MAX_DEPTH`], so the walk itself never recurses further than that. (The
/// crate's event stream API is behind an unstable feature.) A malformed plist
/// is left for the real parse to report.
fn check_depth(data: &[u8]) -> Result<()> {
    match plist::from_bytes::<DepthProbe>(data) {
        Err(e) if e.to_string().contains(TOO_DEEP) => {
            bail!("plist nested deeper than {MAX_DEPTH} levels")
        }
        _ => Ok(()),
    }
}

/// Accepts any plist; fails with [`TOO_DEEP`] past [`MAX_DEPTH`] levels.
struct DepthProbe;

impl<'de> de::Deserialize<'de> for DepthProbe {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Level(0).deserialize(d)
    }
}

/// One nesting level of the probe: `self.0` collections are open above it.
#[derive(Clone, Copy)]
struct Level(usize);

impl<'de> DeserializeSeed<'de> for Level {
    type Value = DepthProbe;
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<DepthProbe, D::Error> {
        d.deserialize_any(self)
    }
}

impl Level {
    fn enter<E: de::Error>(self) -> Result<Level, E> {
        if self.0 >= MAX_DEPTH {
            return Err(E::custom(TOO_DEEP));
        }
        Ok(Level(self.0 + 1))
    }
}

macro_rules! accept_scalar {
    ($($name:ident: $ty:ty),*) => {$(
        fn $name<E: de::Error>(self, _: $ty) -> Result<DepthProbe, E> {
            Ok(DepthProbe)
        }
    )*};
}

impl<'de> Visitor<'de> for Level {
    type Value = DepthProbe;

    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("any plist value")
    }

    accept_scalar!(visit_bool: bool, visit_i64: i64, visit_u64: u64, visit_f64: f64,
        visit_str: &str, visit_bytes: &[u8]);

    fn visit_unit<E: de::Error>(self) -> Result<DepthProbe, E> {
        Ok(DepthProbe)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<DepthProbe, A::Error> {
        let inner = self.enter()?;
        while seq.next_element_seed(inner)?.is_some() {}
        Ok(DepthProbe)
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<DepthProbe, A::Error> {
        let inner = self.enter()?;
        // Keys go through the probe too: `IgnoredAny` would skip a malformed
        // nested key (ASCII `{{{{…`) with unbounded recursion of its own.
        while map.next_key_seed(inner)?.is_some() {
            map.next_value_seed(inner)?;
        }
        Ok(DepthProbe)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn xml_nested(depth: usize) -> Vec<u8> {
        let mut s = String::from(r#"<?xml version="1.0"?><plist version="1.0">"#);
        s.push_str(&"<array>".repeat(depth));
        s.push_str("<string>x</string>");
        s.push_str(&"</array>".repeat(depth));
        s.push_str("</plist>");
        s.into_bytes()
    }

    #[test]
    fn accepts_normal_and_limit_depth() {
        let v = parse(&xml_nested(MAX_DEPTH)).unwrap();
        assert!(v.as_array().is_some());
        let dict = br#"<?xml version="1.0"?><plist version="1.0"><dict>
            <key>CFBundleIdentifier</key><string>com.example</string></dict></plist>"#;
        assert!(parse(dict).unwrap().as_dictionary().is_some());
    }

    #[test]
    fn rejects_deep_nesting_in_every_text_format() {
        assert!(parse(&xml_nested(MAX_DEPTH + 1)).is_err());
        // ASCII, well-formed and unclosed (the fuzz crash was 4064 bytes of '(').
        let mut closed = vec![b'('; 50_000];
        closed.extend(vec![b')'; 50_000]);
        assert!(parse(&closed).is_err());
        assert!(parse(&[b'('; 4064]).is_err());
        assert!(parse(&[b'{'; 4064]).is_err());
    }

    #[test]
    fn rejects_deep_binary_plist() {
        let mut v = plist::Value::String("x".into());
        for _ in 0..(MAX_DEPTH + 1) {
            v = plist::Value::Array(vec![v]);
        }
        let mut bin = Vec::new();
        v.to_writer_binary(&mut bin).unwrap();
        assert!(parse(&bin).is_err());
    }

    /// The `plist_analyze` fuzz target's calls on its crash input (4064 x '(')
    /// and relatives, on a 1 MB stack: before the depth limit these overflowed.
    #[test]
    fn fuzz_crash_regression() {
        let mut closed = vec![b'('; 50_000];
        closed.extend(vec![b')'; 50_000]);
        let inputs = vec![vec![b'('; 4064], vec![b'{'; 4064], closed];
        std::thread::Builder::new()
            .stack_size(1 << 20)
            .spawn(move || {
                for data in &inputs {
                    let _ = crate::manifest::info_plist::analyze(data, None);
                    let _ = crate::manifest::privacy::analyze(Some(data), &[]);
                    let _ = crate::manifest::provisioning::parse(data);
                    let _ = crate::patterns::engine::plist_key_values(data);
                }
            })
            .unwrap()
            .join()
            .expect("plist parsing overflowed or panicked");
    }
}
