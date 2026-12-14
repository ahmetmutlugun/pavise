//! Android binary XML (AXML) decoder for `AndroidManifest.xml`.
//!
//! An APK stores its manifest compiled: a string pool, a resource map that
//! ties attribute names to `android.R.attr` ids, then a flat stream of
//! start/end element chunks. This reads that stream into a small element tree.
//! Attribute names are resolved through the resource map first, because
//! obfuscators (and some malware) blank or rename the name strings while the
//! platform only ever looks at the ids.
//!
//! The input is untrusted: every offset is bounds-checked and a malformed
//! chunk ends the parse with an error instead of a panic.

use anyhow::{bail, Context, Result};
use std::collections::BTreeMap;

const RES_XML_TYPE: u16 = 0x0003;
const RES_STRING_POOL_TYPE: u16 = 0x0001;
const RES_XML_RESOURCE_MAP_TYPE: u16 = 0x0180;
const RES_XML_START_ELEMENT_TYPE: u16 = 0x0102;
const RES_XML_END_ELEMENT_TYPE: u16 = 0x0103;

const UTF8_FLAG: u32 = 0x100;

/// Cap on element depth and count, so a crafted file can't build a huge tree.
const MAX_DEPTH: usize = 64;
const MAX_ELEMENTS: usize = 200_000;

/// `android.R.attr` ids pavise reads, by canonical name.
const KNOWN_ATTRS: &[(u32, &str)] = &[
    (0x0101_0001, "label"),
    (0x0101_0003, "name"),
    (0x0101_0006, "permission"),
    (0x0101_0009, "protectionLevel"),
    (0x0101_000f, "debuggable"),
    (0x0101_0010, "exported"),
    (0x0101_001b, "grantUriPermissions"),
    (0x0101_020c, "minSdkVersion"),
    (0x0101_021b, "versionCode"),
    (0x0101_021c, "versionName"),
    (0x0101_0270, "targetSdkVersion"),
    (0x0101_0272, "testOnly"),
    (0x0101_0280, "allowBackup"),
    (0x0101_04ec, "usesCleartextTraffic"),
    (0x0101_0527, "networkSecurityConfig"),
];

/// A typed attribute value, as the platform reads it.
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Str(String),
    Int(i64),
    Bool(bool),
    /// Resource reference (`@0x7f…`), e.g. a string or xml resource.
    Ref(u32),
    Other(u8, u32),
}

impl Value {
    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Value::Bool(b) => Some(*b),
            Value::Str(s) => match s.as_str() {
                "true" => Some(true),
                "false" => Some(false),
                _ => None,
            },
            _ => None,
        }
    }

    pub fn as_int(&self) -> Option<i64> {
        match self {
            Value::Int(i) => Some(*i),
            Value::Str(s) => s.trim().parse().ok(),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::Str(s) => Some(s),
            _ => None,
        }
    }
}

impl std::fmt::Display for Value {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Value::Str(s) => write!(f, "{s}"),
            Value::Int(i) => write!(f, "{i}"),
            Value::Bool(b) => write!(f, "{b}"),
            Value::Ref(r) => write!(f, "@0x{r:08x}"),
            Value::Other(t, d) => write!(f, "(type 0x{t:02x}) 0x{d:08x}"),
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct Element {
    pub name: String,
    /// Attributes by name; `android:` attributes are stored without a prefix.
    pub attrs: BTreeMap<String, Value>,
    pub children: Vec<Element>,
}

impl Element {
    pub fn attr(&self, name: &str) -> Option<&Value> {
        self.attrs.get(name)
    }

    pub fn attr_str(&self, name: &str) -> Option<&str> {
        self.attr(name).and_then(Value::as_str)
    }

    pub fn attr_bool(&self, name: &str) -> Option<bool> {
        self.attr(name).and_then(Value::as_bool)
    }

    pub fn attr_int(&self, name: &str) -> Option<i64> {
        self.attr(name).and_then(Value::as_int)
    }

    /// Direct children with this tag.
    pub fn children_named<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a Element> {
        self.children.iter().filter(move |c| c.name == name)
    }
}

struct Reader<'a> {
    data: &'a [u8],
}

impl Reader<'_> {
    fn u16(&self, at: usize) -> Result<u16> {
        let b = self
            .data
            .get(at..at + 2)
            .context("AXML truncated (u16 read past end)")?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }

    fn u32(&self, at: usize) -> Result<u32> {
        let b = self
            .data
            .get(at..at + 4)
            .context("AXML truncated (u32 read past end)")?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }
}

/// Decode a compiled `AndroidManifest.xml` (or any AXML file) into its root element.
pub fn parse(data: &[u8]) -> Result<Element> {
    let r = Reader { data };
    if r.u16(0)? != RES_XML_TYPE {
        bail!("not an Android binary XML file");
    }
    let header_size = r.u16(2)? as usize;
    let total = (r.u32(4)? as usize).min(data.len());

    let mut strings: Vec<String> = Vec::new();
    let mut res_map: Vec<u32> = Vec::new();
    let mut stack: Vec<Element> = vec![Element::default()];
    let mut element_count = 0usize;

    let mut pos = header_size.max(8);
    while pos + 8 <= total {
        let chunk_type = r.u16(pos)?;
        let chunk_header = r.u16(pos + 2)? as usize;
        let chunk_size = r.u32(pos + 4)? as usize;
        if chunk_size < 8 || pos + chunk_size > total {
            // Truncated or corrupt tail: keep what was read so far.
            break;
        }
        let chunk = &data[pos..pos + chunk_size];
        match chunk_type {
            RES_STRING_POOL_TYPE => strings = string_pool(chunk)?,
            RES_XML_RESOURCE_MAP_TYPE => {
                let cr = Reader { data: chunk };
                res_map = (chunk_header.max(8)..chunk_size)
                    .step_by(4)
                    .filter(|o| o + 4 <= chunk_size)
                    .map(|o| cr.u32(o))
                    .collect::<Result<_>>()?;
            }
            RES_XML_START_ELEMENT_TYPE => {
                element_count += 1;
                if element_count > MAX_ELEMENTS || stack.len() > MAX_DEPTH {
                    bail!("AXML element tree too large or too deep");
                }
                stack.push(start_element(chunk, chunk_header, &strings, &res_map)?);
            }
            // Unbalanced end tags in crafted files are ignored at the root.
            RES_XML_END_ELEMENT_TYPE if stack.len() > 1 => {
                let done = stack.pop().expect("stack len checked");
                stack.last_mut().expect("root").children.push(done);
            }
            _ => {} // namespaces, CDATA and unknown chunks carry nothing we read
        }
        pos += chunk_size;
    }
    // Close anything left open by a truncated file.
    while stack.len() > 1 {
        let done = stack.pop().expect("stack len checked");
        stack.last_mut().expect("root").children.push(done);
    }
    stack
        .pop()
        .and_then(|doc| doc.children.into_iter().next())
        .context("AXML has no root element")
}

fn string_pool(chunk: &[u8]) -> Result<Vec<String>> {
    let r = Reader { data: chunk };
    let count = r.u32(8)? as usize;
    let flags = r.u32(16)?;
    let strings_start = r.u32(20)? as usize;
    let header = r.u16(2)? as usize;
    if count > chunk.len() / 4 {
        bail!("AXML string pool declares {count} strings, more than fit");
    }
    let utf8 = flags & UTF8_FLAG != 0;
    (0..count)
        .map(|i| {
            let off = r.u32(header + i * 4)? as usize;
            let at = strings_start
                .checked_add(off)
                .context("string offset overflow")?;
            Ok(if utf8 {
                read_utf8(chunk, at)
            } else {
                read_utf16(chunk, at)
            }
            .unwrap_or_default())
        })
        .collect()
}

fn read_utf8(chunk: &[u8], mut at: usize) -> Option<String> {
    // UTF-16 length (1–2 bytes), then UTF-8 byte length (1–2 bytes).
    let len = |at: &mut usize| -> Option<usize> {
        let b0 = *chunk.get(*at)? as usize;
        *at += 1;
        if b0 & 0x80 != 0 {
            let b1 = *chunk.get(*at)? as usize;
            *at += 1;
            Some(((b0 & 0x7f) << 8) | b1)
        } else {
            Some(b0)
        }
    };
    len(&mut at)?;
    let n = len(&mut at)?;
    let bytes = chunk.get(at..at + n)?;
    Some(String::from_utf8_lossy(bytes).into_owned())
}

fn read_utf16(chunk: &[u8], at: usize) -> Option<String> {
    let r = Reader { data: chunk };
    let mut at = at;
    let first = r.u16(at).ok()? as usize;
    at += 2;
    let n = if first & 0x8000 != 0 {
        let second = r.u16(at).ok()? as usize;
        at += 2;
        ((first & 0x7fff) << 16) | second
    } else {
        first
    };
    let units: Vec<u16> = (0..n)
        .map(|i| r.u16(at + i * 2))
        .collect::<Result<_>>()
        .ok()?;
    Some(String::from_utf16_lossy(&units))
}

fn start_element(
    chunk: &[u8],
    header: usize,
    strings: &[String],
    res_map: &[u32],
) -> Result<Element> {
    let r = Reader { data: chunk };
    let ext = header.max(16);
    let name_idx = r.u32(ext + 4)?;
    let attr_start = r.u16(ext + 8)? as usize;
    let attr_size = (r.u16(ext + 10)? as usize).max(20);
    let attr_count = r.u16(ext + 12)? as usize;

    let string = |idx: u32| strings.get(idx as usize).cloned().unwrap_or_default();
    let mut el = Element {
        name: string(name_idx),
        ..Element::default()
    };
    for i in 0..attr_count {
        let at = ext + attr_start + i * attr_size;
        let name_idx = r.u32(at + 4)?;
        let raw = r.u32(at + 8)?;
        let data_type = *chunk.get(at + 15).context("AXML attribute truncated")?;
        let data = r.u32(at + 16)?;

        let known = res_map
            .get(name_idx as usize)
            .and_then(|id| KNOWN_ATTRS.iter().find(|(k, _)| k == id))
            .map(|(_, n)| n.to_string());
        let name = known.unwrap_or_else(|| string(name_idx));
        if name.is_empty() {
            continue;
        }
        let value = match data_type {
            0x03 => Value::Str(string(data)),
            0x01 => Value::Ref(data),
            0x10 | 0x11 => Value::Int(data as i32 as i64),
            0x12 => Value::Bool(data != 0),
            _ if raw != u32::MAX => Value::Str(string(raw)),
            t => Value::Other(t, data),
        };
        el.attrs.insert(name, value);
    }
    Ok(el)
}

/// Test helper: encode a tiny element tree as AXML (UTF-16 pool, resource map).
#[cfg(test)]
pub(crate) mod encode {
    pub enum Val<'a> {
        S(&'a str),
        I(i32),
        B(bool),
    }

    pub enum Node<'a> {
        Start(&'a str, Vec<(&'a str, u32, Val<'a>)>),
        End,
    }

    pub fn encode(nodes: &[Node]) -> Vec<u8> {
        // Pool order: resource-mapped attr names first (index = map index).
        let mut pool: Vec<String> = Vec::new();
        let mut res_ids: Vec<u32> = Vec::new();
        fn idx(s: &str, pool: &mut Vec<String>) -> u32 {
            if let Some(i) = pool.iter().position(|p| p == s) {
                return i as u32;
            }
            pool.push(s.to_string());
            (pool.len() - 1) as u32
        }
        for n in nodes {
            if let Node::Start(_, attrs) = n {
                for (name, id, _) in attrs {
                    if *id != 0 && !res_ids.contains(id) {
                        res_ids.push(*id);
                        pool.push(name.to_string());
                    }
                }
            }
        }
        let mut body = Vec::new();
        let mut open: Vec<u32> = Vec::new();
        for n in nodes {
            match n {
                Node::Start(tag, attrs) => {
                    let tag_i = idx(tag, &mut pool);
                    open.push(tag_i);
                    let mut c = Vec::new();
                    c.extend(0x0102u16.to_le_bytes());
                    c.extend(16u16.to_le_bytes());
                    c.extend(0u32.to_le_bytes()); // size, patched below
                    c.extend(1u32.to_le_bytes()); // line
                    c.extend(u32::MAX.to_le_bytes()); // comment
                    c.extend(u32::MAX.to_le_bytes()); // ns
                    c.extend(tag_i.to_le_bytes());
                    c.extend(20u16.to_le_bytes()); // attributeStart
                    c.extend(20u16.to_le_bytes()); // attributeSize
                    c.extend((attrs.len() as u16).to_le_bytes());
                    c.extend([0u8; 6]);
                    for (name, id, v) in attrs {
                        let name_i = if *id != 0 {
                            res_ids.iter().position(|r| r == id).unwrap() as u32
                        } else {
                            idx(name, &mut pool)
                        };
                        let (raw, ty, data) = match v {
                            Val::S(s) => {
                                let i = idx(s, &mut pool);
                                (i, 0x03u8, i)
                            }
                            Val::I(i) => (u32::MAX, 0x10, *i as u32),
                            Val::B(b) => (u32::MAX, 0x12, if *b { u32::MAX } else { 0 }),
                        };
                        c.extend(u32::MAX.to_le_bytes());
                        c.extend(name_i.to_le_bytes());
                        c.extend(raw.to_le_bytes());
                        c.extend(8u16.to_le_bytes());
                        c.push(0);
                        c.push(ty);
                        c.extend(data.to_le_bytes());
                    }
                    let len = c.len() as u32;
                    c[4..8].copy_from_slice(&len.to_le_bytes());
                    body.extend(c);
                }
                Node::End => {
                    let tag_i = open.pop().unwrap();
                    body.extend(0x0103u16.to_le_bytes());
                    body.extend(16u16.to_le_bytes());
                    body.extend(24u32.to_le_bytes());
                    body.extend(1u32.to_le_bytes());
                    body.extend(u32::MAX.to_le_bytes());
                    body.extend(u32::MAX.to_le_bytes());
                    body.extend(tag_i.to_le_bytes());
                }
            }
        }
        // String pool (UTF-16).
        let mut sdata = Vec::new();
        let mut offs = Vec::new();
        for s in &pool {
            offs.push(sdata.len() as u32);
            let units: Vec<u16> = s.encode_utf16().collect();
            sdata.extend((units.len() as u16).to_le_bytes());
            for u in units {
                sdata.extend(u.to_le_bytes());
            }
            sdata.extend([0, 0]);
        }
        while sdata.len() % 4 != 0 {
            sdata.push(0);
        }
        let sp_header = 28u32;
        let strings_start = sp_header + 4 * pool.len() as u32;
        let mut sp = Vec::new();
        sp.extend(0x0001u16.to_le_bytes());
        sp.extend((sp_header as u16).to_le_bytes());
        sp.extend((strings_start + sdata.len() as u32).to_le_bytes());
        sp.extend((pool.len() as u32).to_le_bytes());
        sp.extend(0u32.to_le_bytes());
        sp.extend(0u32.to_le_bytes()); // flags: UTF-16
        sp.extend(strings_start.to_le_bytes());
        sp.extend(0u32.to_le_bytes());
        for o in offs {
            sp.extend(o.to_le_bytes());
        }
        sp.extend(sdata);

        let mut rm = Vec::new();
        rm.extend(0x0180u16.to_le_bytes());
        rm.extend(8u16.to_le_bytes());
        rm.extend((8 + 4 * res_ids.len() as u32).to_le_bytes());
        for id in &res_ids {
            rm.extend(id.to_le_bytes());
        }

        let mut out = Vec::new();
        out.extend(0x0003u16.to_le_bytes());
        out.extend(8u16.to_le_bytes());
        out.extend(((8 + sp.len() + rm.len() + body.len()) as u32).to_le_bytes());
        out.extend(sp);
        out.extend(rm);
        out.extend(body);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::encode::{encode, Node::*, Val::*};
    use super::*;

    #[test]
    fn decodes_elements_and_typed_attributes() {
        let bytes = encode(&[
            Start("manifest", vec![("package", 0, S("com.example.app"))]),
            Start(
                "uses-sdk",
                vec![
                    ("minSdkVersion", 0x0101_020c, I(21)),
                    ("targetSdkVersion", 0x0101_0270, I(34)),
                ],
            ),
            End,
            Start("application", vec![("debuggable", 0x0101_000f, B(true))]),
            End,
            End,
        ]);
        let root = parse(&bytes).unwrap();
        assert_eq!(root.name, "manifest");
        assert_eq!(root.attr_str("package"), Some("com.example.app"));
        let sdk = root.children_named("uses-sdk").next().unwrap();
        assert_eq!(sdk.attr_int("minSdkVersion"), Some(21));
        assert_eq!(sdk.attr_int("targetSdkVersion"), Some(34));
        let app = root.children_named("application").next().unwrap();
        assert_eq!(app.attr_bool("debuggable"), Some(true));
    }

    #[test]
    fn resource_id_wins_over_obfuscated_name() {
        // The name string is junk; the resource map still says "debuggable".
        let bytes = encode(&[
            Start("manifest", vec![]),
            Start("application", vec![("xq", 0x0101_000f, B(true))]),
            End,
            End,
        ]);
        let root = parse(&bytes).unwrap();
        let app = root.children_named("application").next().unwrap();
        assert_eq!(app.attr_bool("debuggable"), Some(true));
    }

    #[test]
    fn rejects_garbage_without_panicking() {
        assert!(parse(b"").is_err());
        assert!(parse(b"<?xml version").is_err());
        let bytes = encode(&[Start("manifest", vec![]), End]);
        // Truncated anywhere: an error or a partial tree, never a panic.
        for cut in 0..bytes.len() {
            let _ = parse(&bytes[..cut]);
        }
    }
}
