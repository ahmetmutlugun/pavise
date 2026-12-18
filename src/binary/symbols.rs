use anyhow::{Context, Result};
use serde::Deserialize;
use std::collections::{HashMap, HashSet};
use std::path::Path;

use crate::binary::callsites::{self, ConstCall};
use crate::types::{Finding, Severity};

#[derive(Debug, Deserialize)]
pub struct ApiRule {
    pub id: String,
    pub title: String,
    /// Any one of these imported fires the rule.
    #[serde(default)]
    pub symbols: Vec<String>,
    /// Imports that only mean something together: the rule fires when every
    /// symbol of one group is imported *and* called from one stretch of code
    /// (each alone is ordinary API use; see [`GROUP_SPAN`]).
    #[serde(default)]
    pub all_of: Vec<Vec<String>>,
    pub severity: SeverityDef,
    #[serde(default)]
    pub cwe: Option<String>,
    #[serde(default)]
    pub owasp_mobile: Option<String>,
    #[serde(default)]
    pub owasp_masvs: Option<String>,
    #[serde(default)]
    pub remediation: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SeverityDef {
    High,
    Warning,
    Info,
    Secure,
}

impl From<&SeverityDef> for Severity {
    fn from(s: &SeverityDef) -> Self {
        match s {
            SeverityDef::High => Severity::High,
            SeverityDef::Warning => Severity::Warning,
            SeverityDef::Info => Severity::Info,
            SeverityDef::Secure => Severity::Secure,
        }
    }
}

pub struct SymbolScanner {
    /// Maps symbol name → rule index
    symbol_map: HashMap<String, usize>,
    rules: Vec<ApiRule>,
}

impl SymbolScanner {
    pub fn load(rules_dir: Option<&Path>) -> Result<Self> {
        let content = crate::rules::load(rules_dir, "ios_apis.yaml")?;
        let rules: Vec<ApiRule> =
            serde_yaml::from_str(&content).context("Failed to parse ios_apis.yaml")?;

        let mut symbol_map = HashMap::new();
        for (idx, rule) in rules.iter().enumerate() {
            for sym in &rule.symbols {
                symbol_map.insert(sym.clone(), idx);
            }
        }

        Ok(SymbolScanner { symbol_map, rules })
    }

    /// Findings for the rules `imports` match, attributed to `binary` (its
    /// archive path). Imports of a bundled framework are third-party code the
    /// app may never reach, so their severity drops one level. `all_of`
    /// groups need the binary's `code` to check where they are called.
    pub fn scan(
        &self,
        imports: &[String],
        binary: &str,
        origin: Origin,
        code: Option<&[u8]>,
    ) -> Vec<Finding> {
        let import_set: HashSet<&str> = imports.iter().map(|s| s.as_str()).collect();

        // Track which rules fired and which symbols matched
        let mut rule_hits: HashMap<usize, Vec<&str>> = HashMap::new();
        for sym in &import_set {
            if let Some(&rule_idx) = self.symbol_map.get(*sym) {
                rule_hits.entry(rule_idx).or_default().push(sym);
            }
        }
        let groups: Vec<(usize, &Vec<String>)> = self
            .rules
            .iter()
            .enumerate()
            .flat_map(|(i, r)| r.all_of.iter().map(move |g| (i, g)))
            .filter(|(_, g)| !g.is_empty() && g.iter().all(|s| import_set.contains(s.as_str())))
            .collect();
        if let (Some(code), false) = (code, groups.is_empty()) {
            let wanted: Vec<&str> = groups
                .iter()
                .flat_map(|(_, g)| g.iter().map(String::as_str))
                .collect();
            if let Some(found) = callsites::const_args(code, &wanted, &[]) {
                for (idx, group) in groups {
                    if colocated(&found.calls, group) {
                        let hits = rule_hits.entry(idx).or_default();
                        hits.extend(group.iter().map(String::as_str));
                    }
                }
            }
        }

        let name = binary_name(binary);
        rule_hits
            .into_iter()
            .map(|(idx, mut matched_syms)| {
                matched_syms.sort_unstable();
                matched_syms.dedup();
                let rule = &self.rules[idx];
                let severity = Severity::from(&rule.severity);
                let (severity, description) = match origin {
                    Origin::App => (
                        severity,
                        format!("Binary {} imports: {}.", name, matched_syms.join(", ")),
                    ),
                    Origin::Library => (
                        demote(severity),
                        format!(
                            "Bundled library {} imports: {}. The app's own code may never \
                            call them, so severity is lowered.",
                            name,
                            matched_syms.join(", ")
                        ),
                    ),
                };
                Finding {
                    id: rule.id.clone(),
                    title: rule.title.clone(),
                    description,
                    severity,
                    category: "binary".to_string(),
                    cwe: rule.cwe.clone(),
                    owasp_mobile: rule.owasp_mobile.clone(),
                    owasp_masvs: rule.owasp_masvs.clone(),
                    evidence: matched_syms
                        .iter()
                        .map(|s| format!("{}: {}", name, s))
                        .collect(),
                    remediation: rule.remediation.clone(),
                }
            })
            .collect()
    }
}

/// Largest stretch of code (bytes) that one `all_of` group's call sites may
/// span. Hand-written pinning lives in one source file, so its calls sit
/// within a few KB (2.2 KB in the test apps); a group assembled from
/// unrelated libraries (Alamofire's chain access, a crypto pod's key export)
/// spans hundreds of KB.
const GROUP_SPAN: u64 = 16 * 1024;

/// Whether some window of `GROUP_SPAN` bytes holds a call to every symbol of
/// `group`.
fn colocated(calls: &[ConstCall], group: &[String]) -> bool {
    let mut sites: Vec<(u64, usize)> = calls
        .iter()
        .filter_map(|c| group.iter().position(|g| *g == c.symbol).map(|i| (c.pc, i)))
        .collect();
    sites.sort_unstable();
    let mut counts = vec![0usize; group.len()];
    let (mut covered, mut lo) = (0, 0);
    for &(pc, i) in &sites {
        if counts[i] == 0 {
            covered += 1;
        }
        counts[i] += 1;
        while pc - sites[lo].0 > GROUP_SPAN {
            let j = sites[lo].1;
            counts[j] -= 1;
            if counts[j] == 0 {
                covered -= 1;
            }
            lo += 1;
        }
        if covered == group.len() {
            return true;
        }
    }
    false
}

/// Name the modules that call each import in `findings` (from [`scan`] on
/// the app's own executable `data`; see [`callsites`]). When every call site
/// of every matched import is in a dependency (a pod, SwiftPM target or static
/// library linked into the binary), severity drops one level, as for a
/// bundled framework. Does nothing without a debug map.
///
/// [`scan`]: SymbolScanner::scan
/// [`callsites`]: crate::binary::callsites
pub fn attribute_callers(findings: &mut [Finding], data: &[u8]) {
    let symbol_of = |e: &str| e.rsplit(": ").next().unwrap_or(e).to_string();
    let wanted: Vec<String> = findings
        .iter()
        .flat_map(|f| f.evidence.iter().map(|e| symbol_of(e)))
        .collect();
    let wanted: Vec<&str> = wanted.iter().map(String::as_str).collect();
    let Some(callers) = crate::binary::callsites::callers(data, &wanted) else {
        return;
    };
    let app = callers.app_module.as_deref();
    for f in findings {
        let mut dependencies: Vec<&str> = Vec::new();
        let mut only_dependencies = app.is_some();
        for e in &mut f.evidence {
            let Some(modules) = callers.by_symbol.get(&symbol_of(e)) else {
                // No direct call found (function pointer, inlined thunk…).
                only_dependencies = false;
                continue;
            };
            let list: Vec<String> = modules
                .iter()
                .map(|(m, n)| {
                    if Some(m.as_str()) == app {
                        only_dependencies = false;
                        format!("{} (app code) ×{}", m, n)
                    } else {
                        dependencies.push(m);
                        format!("{} ×{}", m, n)
                    }
                })
                .collect();
            e.push_str(&format!(" — called from {}", list.join(", ")));
        }
        if only_dependencies && !dependencies.is_empty() {
            dependencies.sort_unstable();
            dependencies.dedup();
            f.severity = demote(f.severity.clone());
            f.description.push_str(&format!(
                " Every call site is in statically linked dependency code ({}), not the \
                app's own code, so severity is lowered. Update or replace the dependency \
                rather than changing app code.",
                dependencies.join(", ")
            ));
        }
    }
}

/// Who wrote the binary whose imports are scanned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    /// Main executable or app extension.
    App,
    /// Embedded framework or dylib.
    Library,
}

pub(crate) fn demote(severity: Severity) -> Severity {
    match severity {
        Severity::High => Severity::Warning,
        Severity::Warning => Severity::Info,
        other => other,
    }
}

/// `Payload/A.app/Frameworks/ssl.framework/ssl` → `ssl.framework`;
/// the main executable keeps its file name.
pub fn binary_name(path: &str) -> &str {
    path.split('/')
        .find(|s| s.ends_with(".framework") || s.ends_with(".appex") || s.ends_with(".dylib"))
        .unwrap_or_else(|| path.rsplit('/').next().unwrap_or(path))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn library_imports_are_attributed_and_demoted() {
        let scanner = SymbolScanner::load(None).unwrap();
        let imports = vec!["_DES_set_key".to_string()];
        let lib = scanner.scan(
            &imports,
            "Payload/UTM.app/Frameworks/ssl.1.1.framework/ssl.1.1",
            Origin::Library,
            None,
        );
        assert_eq!(lib[0].severity, Severity::Warning);
        assert_eq!(lib[0].evidence, ["ssl.1.1.framework: _DES_set_key"]);
        let app = scanner.scan(&imports, "Payload/UTM.app/UTM", Origin::App, None);
        assert_eq!(app[0].severity, Severity::High);
        assert_eq!(app[0].evidence, ["UTM: _DES_set_key"]);
    }

    const SPKI: [&str; 4] = [
        "_SecTrustEvaluateWithError",
        "_SecTrustCopyCertificateChain",
        "_SecCertificateCopyKey",
        "_SecKeyCopyExternalRepresentation",
    ];

    /// Calls each SPKI import once; the last call sits `gap` bytes later.
    fn spki_binary(gap: u32) -> Vec<u8> {
        use crate::binary::callsites::tests_support::{branch, build_macho, NOP};
        let filler = gap / 4 - 1;
        build_macho(
            4 + filler,
            |t, stub| {
                let mut v: Vec<u32> = (0..3)
                    .map(|i| branch(0x9400_0000, t + 4 * i, stub(i as usize)))
                    .collect();
                v.extend(std::iter::repeat_n(NOP, filler as usize));
                let pc = t + 4 * (3 + filler);
                v.push(branch(0x9400_0000, pc, stub(3)));
                v
            },
            &SPKI,
            &[],
        )
    }

    #[test]
    fn all_of_groups_fire_only_together() {
        let scanner = SymbolScanner::load(None).unwrap();
        let imports: Vec<String> = SPKI.iter().map(|s| s.to_string()).collect();
        let code = spki_binary(64);
        let f = scanner.scan(&imports, "Payload/A.app/A", Origin::App, Some(&code));
        let pin = f
            .iter()
            .find(|f| f.id == "QS-API-023")
            .expect("SPKI pinning");
        assert_eq!(pin.evidence.len(), 4);
        // Any three of the four are ordinary trust or key handling.
        for missing in SPKI {
            let partial: Vec<String> = imports.iter().filter(|s| *s != missing).cloned().collect();
            let f = scanner.scan(&partial, "Payload/A.app/A", Origin::App, Some(&code));
            assert!(f.iter().all(|f| f.id != "QS-API-023"), "without {missing}");
        }
        // Without code to check, a group never fires.
        let f = scanner.scan(&imports, "Payload/A.app/A", Origin::App, None);
        assert!(f.iter().all(|f| f.id != "QS-API-023"));
    }

    #[test]
    fn all_of_group_spread_across_the_binary_does_not_fire() {
        let scanner = SymbolScanner::load(None).unwrap();
        let imports: Vec<String> = SPKI.iter().map(|s| s.to_string()).collect();
        for (gap, fires) in [
            (GROUP_SPAN as u32 - 8, true),
            (GROUP_SPAN as u32 + 64, false),
        ] {
            let code = spki_binary(gap);
            let f = scanner.scan(&imports, "Payload/A.app/A", Origin::App, Some(&code));
            assert_eq!(f.iter().any(|f| f.id == "QS-API-023"), fires, "gap {gap}");
        }
    }

    #[test]
    fn dependency_only_calls_lower_severity() {
        let f = |evidence: &[&str]| Finding {
            id: "QS-API-001".into(),
            title: String::new(),
            description: "Binary App imports.".into(),
            severity: Severity::Warning,
            category: "binary".into(),
            cwe: None,
            owasp_mobile: None,
            owasp_masvs: None,
            evidence: evidence.iter().map(|e| e.to_string()).collect(),
            remediation: None,
        };
        let data = crate::binary::callsites::tests_support::macho_with_calls();
        // _rand is only called from Dep; _strcpy also from the app's code.
        let mut findings = vec![f(&["App: _rand"]), f(&["App: _rand", "App: _strcpy"])];
        attribute_callers(&mut findings, &data);
        assert_eq!(findings[0].severity, Severity::Info);
        assert_eq!(findings[0].evidence, ["App: _rand — called from Dep ×1"]);
        assert!(findings[0].description.contains("(Dep)"));
        assert_eq!(findings[1].severity, Severity::Warning);
        assert_eq!(
            findings[1].evidence[1],
            "App: _strcpy — called from App (app code) ×1, Dep ×1"
        );
    }
}
