//! The result of `pavise lock --check` as Markdown, for a pull request comment
//! or a CI job summary.
//!
//! Module names come from the app and its SDKs, so they are only ever printed
//! as code: a name can't add links, mentions, HTML or table cells.

use super::lock::Change;
use super::table::Table;

/// GitHub rejects comments over 65,536 characters.
const MAX_LEN: usize = 50_000;
/// One row can't use up the whole comment.
const MAX_NAME: usize = 200;
const MAX_APIS: usize = 5;

/// `lockfile` is the path shown to the reader.
pub fn render(changes: &[Change], table: &Table, lockfile: &str) -> String {
    let lockfile = code(lockfile);
    let grown: Vec<&Change> = changes.iter().filter(|c| !c.added.is_empty()).collect();
    let mut out = if grown.is_empty() {
        format!("### Pavise: no new SDK capabilities\n\nThis build can't do anything that {lockfile} doesn't list.\n")
    } else {
        format!(
            "### Pavise: this build can do more than {lockfile} allows\n\n\
             | SDK or app module | It can now | Found through | Lockfile entry |\n|---|---|---|---|\n"
        )
    };

    let mut rows = Vec::new();
    for c in &grown {
        let new = if c.new_module { " (new)" } else { "" };
        for (cap, apis) in &c.added {
            let mut through: Vec<String> = apis.iter().take(MAX_APIS).map(|a| code(a)).collect();
            if apis.len() > MAX_APIS {
                through.push(format!("{} more", apis.len() - MAX_APIS));
            }
            rows.push(format!(
                "| {}{new} | {} | {} | {} |\n",
                code(&c.module),
                table.title(cap).unwrap_or(cap),
                through.join(", "),
                code(cap)
            ));
        }
    }
    push_rows(&mut out, &rows);

    if !grown.is_empty() {
        out.push_str(&format!(
            "\nIf you expect this, add the entries to {lockfile} under each name, or run \
             `pavise lock` on this build with `--accept <name>`, and commit the file. \
             This shows what the code is able to do, not that it runs.\n"
        ));
    }

    // The lockfile may hold capability IDs this version doesn't know.
    let gone: Vec<String> = changes
        .iter()
        .flat_map(|c| c.removed.iter().map(move |cap| (c, cap)))
        .map(|(c, cap)| {
            let what = table.title(cap).map_or_else(|| code(cap), str::to_string);
            format!("- {}: {what}\n", code(&c.module))
        })
        .collect();
    if !gone.is_empty() {
        out.push_str("\nListed in the lockfile, but no longer found in this build:\n\n");
        push_rows(&mut out, &gone);
    }
    out
}

fn push_rows(out: &mut String, rows: &[String]) {
    for (i, row) in rows.iter().enumerate() {
        if out.len() + row.len() > MAX_LEN {
            out.push_str(&format!("\n{} more in the job log.\n", rows.len() - i));
            return;
        }
        out.push_str(row);
    }
}

/// Inline code that is safe in a table cell.
fn code(text: &str) -> String {
    let mut clean: String = text
        .chars()
        .take(MAX_NAME)
        .map(|c| match c {
            '`' => '\'',
            '\\' => '/', // would undo the escaping of a following `|`
            c if c.is_control() => ' ',
            c => c,
        })
        .collect();
    if clean.trim().is_empty() {
        clean = "?".into();
    }
    format!("`{}`", clean.trim().replace('|', "\\|"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn change(module: &str, added: &[(&str, &[&str])], removed: &[&str]) -> Change {
        Change {
            module: module.into(),
            new_module: false,
            added: added
                .iter()
                .map(|(c, a)| (c.to_string(), a.iter().map(|a| a.to_string()).collect()))
                .collect(),
            removed: removed.iter().map(|c| c.to_string()).collect(),
        }
    }

    #[test]
    fn names_the_sdk_the_capability_and_the_api() {
        let table = Table::embedded().unwrap();
        let title = table.title("contacts").unwrap();
        let md = render(
            &[change(
                "AdKit",
                &[("contacts", &["CNContactStore"])],
                &["motion"],
            )],
            &table,
            "ios/pavise.lock",
        );
        assert!(md.contains("more than `ios/pavise.lock` allows"), "{md}");
        assert!(
            md.contains(&format!(
                "| `AdKit` | {title} | `CNContactStore` | `contacts` |\n"
            )),
            "{md}"
        );
        assert!(
            md.contains("no longer found in this build:\n\n- `AdKit`: "),
            "{md}"
        );
    }

    #[test]
    fn a_build_that_can_do_less_is_not_a_warning() {
        let table = Table::embedded().unwrap();
        let md = render(&[change("AdKit", &[], &["motion"])], &table, "pavise.lock");
        assert!(md.contains("no new SDK capabilities"), "{md}");
        assert!(!md.contains("--accept"), "{md}");
    }

    #[test]
    fn names_cannot_break_out_of_their_cell() {
        let table = Table::embedded().unwrap();
        let name = "`x` \\| @someone\n\n# <img src=x>";
        let md = render(&[change(name, &[("contacts", &["A"])], &[])], &table, "l");
        let row = md.lines().find(|l| l.contains("@someone")).unwrap();
        assert!(
            row.starts_with(r"| `'x' /\| @someone  # <img src=x>` | "),
            "{row}"
        );
    }

    #[test]
    fn stays_under_the_comment_limit() {
        let table = Table::embedded().unwrap();
        let long = "é".repeat(5_000);
        let many: Vec<Change> = (0..2_000)
            .map(|_| change(&long, &[("contacts", &["A"])], &["motion"]))
            .collect();
        let md = render(&many, &table, "pavise.lock");
        assert!(md.len() < 65_536, "{}", md.len());
        assert!(md.contains("more in the job log"));
        assert!(md.contains("--accept"));
    }
}
