//! `pavise lock`: write, check or update `pavise.lock`.

use std::path::PathBuf;

use anyhow::{bail, Context, Result};
use clap::Args;
use colored::Colorize;
use pavise::capability::lock::{Change, Lock};
use pavise::capability::table::Table;
use pavise::capability::{collect, markdown, Snapshot};

#[derive(Args, Debug)]
pub struct LockArgs {
    /// Path to the IPA, exported from your own build
    #[arg(value_name = "IPA")]
    ipa: PathBuf,

    /// Link map of the app, or of an extension (repeatable). Xcode writes one
    /// when LD_GENERATE_MAP_FILE is YES. Needed to tell apart SDKs that are
    /// linked into the app binary
    #[arg(long, value_name = "FILE")]
    link_map: Vec<PathBuf>,

    /// Compare with the lockfile and change nothing. Exits 1 when the build can
    /// do something the lockfile doesn't list
    #[arg(long, conflicts_with = "accept")]
    check: bool,

    /// With --check, also write the result as Markdown, for a pull request
    /// comment or a job summary
    #[arg(long, value_name = "FILE", requires = "check")]
    markdown: Option<PathBuf>,

    /// Update the lockfile for this SDK only (repeatable)
    #[arg(long, value_name = "SDK")]
    accept: Vec<String>,

    /// The lockfile
    #[arg(long, value_name = "FILE", default_value = "pavise.lock")]
    lockfile: PathBuf,
}

/// Runs the command and returns the exit code.
pub fn run(args: &LockArgs) -> Result<i32> {
    let table = Table::embedded()?;
    let old = match std::fs::read_to_string(&args.lockfile) {
        Ok(text) => Some(Lock::parse(&text).with_context(|| args.lockfile.display().to_string())?),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => {
            return Err(e).with_context(|| format!("Cannot read {}", args.lockfile.display()))
        }
    };
    if old.is_none() && (args.check || !args.accept.is_empty()) {
        bail!(
            "{} not found; run `pavise lock` first to create it",
            args.lockfile.display()
        );
    }

    let snapshot = collect(&args.ipa, &args.link_map, &table)?;
    for path in &snapshot.skipped {
        eprintln!(
            "{} {path} has no arm64 code and was not read",
            "Note:".yellow()
        );
    }

    for binary in &snapshot.lto {
        eprintln!(
            "{} {binary} was built with link-time optimisation, which mixes code of different \
             modules. What an SDK built from source can do may be listed under another name; \
             use a build without LTO to tell them apart",
            "Note:".yellow()
        );
    }

    if args.check || !args.accept.is_empty() {
        let mut lock = old.context("lockfile disappeared")?;
        lock.comparable(&snapshot, &table)?;
        if args.check {
            return check(args, &lock, &snapshot, &table);
        }
        for sdk in &args.accept {
            lock.accept(sdk, &snapshot)?;
        }
        write(args, &lock)?;
        let left = lock.compare(&snapshot);
        if !left.is_empty() {
            println!("Still different from the lockfile:");
            print_changes(&left, &table);
        }
        return Ok(0);
    }

    let lock = Lock::new(&snapshot, &table);
    if let Some(old) = old.filter(|o| o.comparable(&snapshot, &table).is_ok()) {
        print_changes(&old.compare(&snapshot), &table);
    }
    write(args, &lock)?;
    if !snapshot.link_map {
        eprintln!(
            "{} no link map for the app binary, so SDKs linked into it are listed under the app. \
             Set LD_GENERATE_MAP_FILE=YES in Xcode and pass the file with --link-map",
            "Note:".yellow()
        );
    }
    Ok(0)
}

fn write(args: &LockArgs, lock: &Lock) -> Result<()> {
    std::fs::write(&args.lockfile, lock.to_text()?)
        .with_context(|| format!("Cannot write {}", args.lockfile.display()))?;
    eprintln!(
        "{} {} written: {} SDKs and app modules",
        "✓".green(),
        args.lockfile.display(),
        lock.modules.len()
    );
    Ok(())
}

fn check(args: &LockArgs, lock: &Lock, snapshot: &Snapshot, table: &Table) -> Result<i32> {
    let changes = lock.compare(snapshot);
    print_changes(&changes, table);
    if let Some(path) = &args.markdown {
        let text = markdown::render(&changes, table, &args.lockfile.display().to_string());
        std::fs::write(path, text).with_context(|| format!("Cannot write {}", path.display()))?;
    }
    let grown: Vec<&str> = changes
        .iter()
        .filter(|c| !c.added.is_empty())
        .map(|c| c.module.as_str())
        .collect();
    if grown.is_empty() {
        let note = if changes.is_empty() {
            ""
        } else {
            " (some can do less; run `pavise lock` to tidy the lockfile)"
        };
        println!("{} No new capabilities{note}", "✓".green());
        return Ok(0);
    }
    println!(
        "{} New capabilities. If you expect them, run `pavise lock` again with --accept {}",
        "✗".red(),
        grown.join(" --accept ")
    );
    Ok(1)
}

fn print_changes(changes: &[Change], table: &Table) {
    let title = |id: &str| table.title(id).unwrap_or(id).to_string();
    for c in changes {
        let new = if c.new_module { " (new)" } else { "" };
        println!("{}{new}", c.module.bold());
        for (cap, apis) in &c.added {
            println!(
                "  {} can {}  {}",
                "+".red(),
                title(cap),
                apis.join(", ").dimmed()
            );
        }
        for cap in &c.removed {
            println!("  {} no longer: {}", "-".green(), title(cap));
        }
    }
}
