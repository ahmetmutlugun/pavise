//! `pavise.lock`: the reviewed capabilities of every module, kept in the app's
//! repository. Only capability IDs are stored, so an SDK update that uses an
//! ability it already had doesn't change the file.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};

use super::table::Table;
use super::Snapshot;

const FORMAT: u32 = 1;
const HEADER: &str =
    "# What each SDK in this app can do. Made by `pavise lock`; commit this file.\n\
                      # `pavise lock <ipa> --check` fails when a build can do more than this.\n";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Lock {
    pub version: u32,
    /// Version of the capability table (`rules/capabilities.yaml`).
    pub table: u32,
    /// Whether SDKs linked into the app binary are listed separately.
    pub link_map: bool,
    pub modules: BTreeMap<String, BTreeSet<String>>,
}

/// How one module differs from the lockfile.
#[derive(Debug, PartialEq, Eq)]
pub struct Change {
    pub module: String,
    /// The module isn't in the lockfile at all.
    pub new_module: bool,
    /// Capability ID and the APIs that give it.
    pub added: Vec<(String, Vec<String>)>,
    pub removed: Vec<String>,
}

impl Lock {
    pub fn new(snapshot: &Snapshot, table: &Table) -> Self {
        Lock {
            version: FORMAT,
            table: table.version,
            link_map: snapshot.link_map,
            modules: snapshot
                .modules
                .iter()
                .map(|(m, caps)| (m.clone(), caps.keys().cloned().collect()))
                .collect(),
        }
    }

    pub fn parse(text: &str) -> Result<Self> {
        let lock: Lock = serde_yaml::from_str(text).context("Not a valid pavise.lock")?;
        if lock.version != FORMAT {
            bail!(
                "Lockfile format {} is not supported by this version of pavise",
                lock.version
            );
        }
        Ok(lock)
    }

    pub fn to_text(&self) -> Result<String> {
        Ok(format!("{HEADER}{}", serde_yaml::to_string(self)?))
    }

    /// Fail when comparing with `snapshot` would show differences that aren't
    /// the SDKs' doing.
    pub fn comparable(&self, snapshot: &Snapshot, table: &Table) -> Result<()> {
        if self.table != table.version {
            bail!(
                "The lockfile uses capability list {}, this version of pavise uses {}. \
                 Run `pavise lock` on a build you have already reviewed to update it",
                self.table,
                table.version
            );
        }
        match (self.link_map, snapshot.link_map) {
            (true, false) => bail!(
                "The lockfile was made with a link map; pass the one for this build with --link-map"
            ),
            (false, true) => bail!(
                "The lockfile was made without a link map; run `pavise lock` with --link-map to update it"
            ),
            _ => Ok(()),
        }
    }

    /// Differences between this lockfile and a build, by module name.
    pub fn compare(&self, snapshot: &Snapshot) -> Vec<Change> {
        let none = BTreeSet::new();
        let names: BTreeSet<&String> = self.modules.keys().chain(snapshot.modules.keys()).collect();
        names
            .into_iter()
            .filter_map(|module| {
                let locked = self.modules.get(module).unwrap_or(&none);
                let current = snapshot.modules.get(module);
                let change = Change {
                    module: module.clone(),
                    new_module: !self.modules.contains_key(module),
                    added: current
                        .into_iter()
                        .flatten()
                        .filter(|(cap, _)| !locked.contains(*cap))
                        .map(|(cap, apis)| (cap.clone(), apis.iter().cloned().collect()))
                        .collect(),
                    removed: locked
                        .iter()
                        .filter(|cap| !current.is_some_and(|c| c.contains_key(*cap)))
                        .cloned()
                        .collect(),
                };
                (!change.added.is_empty() || !change.removed.is_empty()).then_some(change)
            })
            .collect()
    }

    /// Take over the build's capabilities for `module` only.
    pub fn accept(&mut self, module: &str, snapshot: &Snapshot) -> Result<()> {
        match snapshot.modules.get(module) {
            Some(caps) => {
                self.modules
                    .insert(module.to_string(), caps.keys().cloned().collect());
            }
            None if self.modules.remove(module).is_some() => {}
            None => bail!("No SDK named {module} in the build or the lockfile"),
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn snapshot(modules: &[(&str, &[&str])]) -> Snapshot {
        Snapshot {
            modules: modules
                .iter()
                .map(|(m, caps)| {
                    let caps = caps
                        .iter()
                        .map(|c| (c.to_string(), BTreeSet::from([format!("_{c}")])))
                        .collect();
                    (m.to_string(), caps)
                })
                .collect(),
            link_map: true,
            skipped: Vec::new(),
            lto: Vec::new(),
        }
    }

    #[test]
    fn round_trip_and_no_change() {
        let table = Table::embedded().unwrap();
        let s = snapshot(&[("AdKit", &["contacts", "motion"]), ("App", &["location"])]);
        let lock = Lock::new(&s, &table);
        let text = lock.to_text().unwrap();
        assert_eq!(Lock::parse(&text).unwrap(), lock);
        assert!(lock.comparable(&s, &table).is_ok());
        assert_eq!(lock.compare(&s), []);
    }

    #[test]
    fn changes_name_the_module_and_the_api() {
        let table = Table::embedded().unwrap();
        let mut lock = Lock::new(
            &snapshot(&[("AdKit", &["motion"]), ("Old", &["nfc"])]),
            &table,
        );
        let now = snapshot(&[("AdKit", &["contacts"]), ("Fresh", &["photos"])]);
        let changes = lock.compare(&now);
        assert_eq!(
            changes[0],
            Change {
                module: "AdKit".into(),
                new_module: false,
                added: vec![("contacts".into(), vec!["_contacts".into()])],
                removed: vec!["motion".into()],
            }
        );
        assert!(changes[1].new_module && changes[1].module == "Fresh");
        assert_eq!(changes[2].removed, ["nfc"]);

        // Accepting one SDK leaves the others to be reviewed.
        lock.accept("AdKit", &now).unwrap();
        lock.accept("Old", &now).unwrap();
        let left: Vec<String> = lock.compare(&now).into_iter().map(|c| c.module).collect();
        assert_eq!(left, ["Fresh"]);
        assert!(lock.accept("Typo", &now).is_err());
    }

    #[test]
    fn unlike_lockfiles_are_not_compared() {
        let table = Table::embedded().unwrap();
        let mut s = snapshot(&[]);
        let mut lock = Lock::new(&s, &table);
        s.link_map = false;
        assert!(lock.comparable(&s, &table).is_err());
        s.link_map = true;
        lock.table += 1;
        assert!(lock.comparable(&s, &table).is_err());
        lock.version = 99;
        assert!(Lock::parse(&lock.to_text().unwrap()).is_err());
        assert!(Lock::parse("nonsense").is_err());
    }
}
