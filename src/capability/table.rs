//! The capability table (`rules/capabilities.yaml`): which Apple APIs give
//! code which ability.

use std::collections::{BTreeMap, HashMap};

use anyhow::{bail, Context, Result};
use serde::Deserialize;

const EMBEDDED: &str = include_str!("../../rules/capabilities.yaml");
const CLASS_PREFIX: &str = "_OBJC_CLASS_$_";

#[derive(Debug, Deserialize)]
struct RawTable {
    version: u32,
    capabilities: Vec<RawCapability>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawCapability {
    id: String,
    title: String,
    #[serde(default)]
    classes: Vec<String>,
    #[serde(default)]
    functions: Vec<String>,
    #[serde(default)]
    selectors: Vec<String>,
    #[serde(default)]
    swift: Vec<String>,
}

/// Index of a capability in the table.
pub type CapId = usize;

/// A capability and the API that gives it, as shown to the user
/// (`CNContactStore`, `_dlsym`, `canOpenURL:`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Hit {
    pub cap: CapId,
    pub api: String,
}

#[derive(Debug)]
pub struct Table {
    pub version: u32,
    ids: Vec<String>,
    titles: BTreeMap<String, String>,
    classes: HashMap<String, CapId>,
    functions: HashMap<String, CapId>,
    selectors: HashMap<String, CapId>,
    swift: Vec<(String, CapId)>,
}

impl Table {
    pub fn embedded() -> Result<Self> {
        Self::parse(EMBEDDED).context("Failed to parse capabilities.yaml")
    }

    fn parse(yaml: &str) -> Result<Self> {
        let raw: RawTable = serde_yaml::from_str(yaml)?;
        let mut t = Table {
            version: raw.version,
            ids: Vec::new(),
            titles: BTreeMap::new(),
            classes: HashMap::new(),
            functions: HashMap::new(),
            selectors: HashMap::new(),
            swift: Vec::new(),
        };
        for (cap, c) in raw.capabilities.into_iter().enumerate() {
            for (names, map) in [
                (c.classes, &mut t.classes),
                (c.functions, &mut t.functions),
                (c.selectors, &mut t.selectors),
            ] {
                for name in names {
                    if map.insert(name.clone(), cap).is_some() {
                        bail!("{name} is listed twice");
                    }
                }
            }
            t.swift.extend(c.swift.into_iter().map(|p| (p, cap)));
            if t.titles.insert(c.id.clone(), c.title).is_some() {
                bail!("capability {} is listed twice", c.id);
            }
            t.ids.push(c.id);
        }
        Ok(t)
    }

    pub fn id(&self, cap: CapId) -> &str {
        &self.ids[cap]
    }

    /// Plain-language description of a capability ID.
    pub fn title(&self, id: &str) -> Option<&str> {
        self.titles.get(id).map(String::as_str)
    }

    /// Capability of an imported symbol.
    pub fn import(&self, symbol: &str) -> Option<Hit> {
        if let Some(class) = symbol.strip_prefix(CLASS_PREFIX) {
            return self.classes.get(class).map(|&cap| Hit {
                cap,
                api: class.to_string(),
            });
        }
        // `…Mn` is a type descriptor: type metadata mentions the type, which
        // isn't use. Code that uses it imports other symbols too.
        let cap = self.functions.get(symbol).copied().or_else(|| {
            if symbol.ends_with("Mn") {
                return None;
            }
            self.swift
                .iter()
                .find(|(p, _)| symbol.starts_with(p.as_str()))
                .map(|&(_, cap)| cap)
        })?;
        Some(Hit {
            cap,
            api: symbol.to_string(),
        })
    }

    /// Capability of an ObjC method name.
    pub fn selector(&self, name: &str) -> Option<Hit> {
        self.selectors.get(name).map(|&cap| Hit {
            cap,
            api: name.to_string(),
        })
    }

    /// Capability of a string that is exactly a class name, as passed to
    /// `NSClassFromString`.
    pub fn class_string(&self, text: &str) -> Option<Hit> {
        self.classes.get(text).map(|&cap| Hit {
            cap,
            api: format!("{text} (by name)"),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_table_classifies_each_kind() {
        let t = Table::embedded().unwrap();
        let id = |h: Option<Hit>| h.map(|h| t.id(h.cap).to_string());
        assert_eq!(
            id(t.import("_OBJC_CLASS_$_CNContactStore")).unwrap(),
            "contacts"
        );
        assert_eq!(id(t.import("_dlsym")).unwrap(), "dynamic-loading");
        assert_eq!(
            id(t.import("_$s7Network12NWConnectionC4hostAcA")).unwrap(),
            "raw-sockets"
        );
        assert_eq!(id(t.selector("canOpenURL:")).unwrap(), "installed-apps");
        assert_eq!(
            t.class_string("CNContactStore").unwrap().api,
            "CNContactStore (by name)"
        );
        // A metaclass, a longer class name and a plain call are not hits.
        assert_eq!(t.import("_OBJC_METACLASS_$_NSURLProtocol"), None);
        assert_eq!(t.import("_OBJC_CLASS_$_CNContactStoreX"), None);
        assert_eq!(t.import("_malloc"), None);
        assert_eq!(t.import("_$s7Network12NWConnectionCMn"), None);
        assert!(t.title("contacts").is_some());
    }

    #[test]
    fn duplicates_and_typos_are_rejected() {
        let dup = "version: 1\ncapabilities:\n  - {id: a, title: a, classes: [X]}\n  - {id: b, title: b, classes: [X]}\n";
        assert!(Table::parse(dup).unwrap_err().to_string().contains("twice"));
        let typo = "version: 1\ncapabilities:\n  - {id: a, title: a, clases: [X]}\n";
        assert!(Table::parse(typo).is_err());
    }
}
