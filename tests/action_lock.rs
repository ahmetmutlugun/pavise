//! The GitHub Action's lockfile check (`.github/actions/pavise/lock.sh`), run
//! with the real binary against a local stand-in for GitHub's GraphQL API.
//! Needs `jq` and `curl`, like the Action itself.
#![cfg(unix)]

mod common;

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::process::Command;
use std::sync::{Arc, Mutex};

use common::{macho_importing, IpaBuilder};
use serde_json::{json, Value};

const BOT: &str = "github-actions";
/// `ios/pavise.lock` in base64.
const MARKER: &str = "<!-- pavise-lock aW9zL3BhdmlzZS5sb2Nr -->";

/// Answers like GitHub: one comment per page, the viewer is the Actions bot.
struct GitHub {
    url: String,
    changes: Arc<Mutex<Vec<Value>>>,
    requests: Arc<Mutex<usize>>,
}

impl GitHub {
    fn start(comments: &[(&str, &str, &str)], refuse: bool) -> Self {
        let comments: Vec<Value> = comments
            .iter()
            .map(|(id, login, body)| json!({"id": id, "body": body, "author": {"login": login}}))
            .collect();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let github = GitHub {
            url: format!("http://{}/graphql", listener.local_addr().unwrap()),
            changes: Arc::default(),
            requests: Arc::default(),
        };
        let (changes, requests) = (github.changes.clone(), github.requests.clone());
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let mut stream = stream.unwrap();
                let (headers, sent) = read_request(&stream);
                *requests.lock().unwrap() += 1;
                let query = sent["query"].as_str().unwrap();
                let reply = if !headers.contains("authorization: bearer t0ken") {
                    json!({"errors": [{"message": "Bad credentials"}]})
                } else if query.starts_with("query") {
                    assert_eq!(sent["variables"]["owner"], "acme");
                    assert_eq!(sent["variables"]["name"], "app");
                    assert_eq!(sent["variables"]["number"], 7);
                    let at = sent["variables"]["after"]
                        .as_str()
                        .map_or(0, |s| s.parse().unwrap());
                    let nodes: Vec<&Value> = comments.iter().skip(at).take(1).collect();
                    json!({"data": {
                        "viewer": {"login": format!("{BOT}[bot]")},
                        "repository": {"pullRequest": {"id": "PR_7", "comments": {
                            "nodes": nodes,
                            "pageInfo": {
                                "hasNextPage": at + 1 < comments.len(),
                                "endCursor": (at + 1).to_string(),
                            },
                        }}},
                    }})
                } else if refuse {
                    json!({"data": null, "errors": [{"message": "Resource not accessible by integration"}]})
                } else {
                    changes.lock().unwrap().push(sent.clone());
                    json!({"data": {}})
                };
                let reply = reply.to_string();
                write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply}",
                    reply.len()
                )
                .unwrap();
            }
        });
        github
    }

    /// (mutation, target ID, body) of every change made.
    fn changes(&self) -> Vec<(&'static str, String, String)> {
        let field = |c: &Value, f: &str| c["variables"][f].as_str().unwrap().to_string();
        self.changes
            .lock()
            .unwrap()
            .iter()
            .map(|c| {
                let query = c["query"].as_str().unwrap();
                let name = ["addComment", "updateIssueComment"]
                    .into_iter()
                    .find(|m| query.contains(&format!("{m}(")))
                    .unwrap();
                (name, field(c, "id"), field(c, "body"))
            })
            .collect()
    }
}

fn read_request(stream: &TcpStream) -> (String, Value) {
    let mut reader = BufReader::new(stream);
    let mut headers = String::new();
    while !headers.ends_with("\r\n\r\n") {
        assert_ne!(reader.read_line(&mut headers).unwrap(), 0);
    }
    let headers = headers.to_lowercase();
    let length = headers
        .split_once("content-length: ")
        .and_then(|(_, rest)| rest.lines().next())
        .unwrap();
    let mut body = vec![0; length.trim().parse().unwrap()];
    reader.read_exact(&mut body).unwrap();
    (headers, serde_json::from_slice(&body).unwrap())
}

struct Run {
    code: Option<i32>,
    log: String,
    output: String,
    summary: String,
}

/// A checkout with `ios/pavise.lock`, a build that matches it and one where
/// AdKit can also read contacts.
fn checkout() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    let at = dir.path();
    std::fs::create_dir(at.join("ios")).unwrap();
    for (name, symbols) in [
        ("same.ipa", &["_dlsym"][..]),
        ("grown.ipa", &["_dlsym", "_OBJC_CLASS_$_CNContactStore"][..]),
    ] {
        let ipa = IpaBuilder::new("App")
            .add_bundle_file("Frameworks/AdKit.framework/AdKit", macho_importing(symbols))
            .build();
        std::fs::copy(ipa.path(), at.join(name)).unwrap();
    }
    let made = Command::new(env!("CARGO_BIN_EXE_pavise"))
        .args(["lock", "same.ipa", "--lockfile", "ios/pavise.lock"])
        .current_dir(at)
        .output()
        .unwrap();
    assert!(made.status.success());
    std::fs::write(at.join("pr.json"), r#"{"pull_request": {"number": 7}}"#).unwrap();
    std::fs::write(at.join("push.json"), r#"{"ref": "refs/heads/main"}"#).unwrap();
    dir
}

fn action(dir: &Path, github: &GitHub, ipa: &str, env: &[(&str, &str)]) -> Run {
    let bin = Path::new(env!("CARGO_BIN_EXE_pavise")).parent().unwrap();
    let path = format!("{}:{}", bin.display(), std::env::var("PATH").unwrap());
    let script = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/.github/actions/pavise/lock.sh"
    );
    for file in ["output", "summary"] {
        std::fs::write(dir.join(file), "").unwrap();
    }
    // macOS ships bash 3.2 here, the oldest version the script has to support.
    let out = Command::new("/bin/bash")
        .arg(script)
        .current_dir(dir)
        .env("PATH", path)
        .env("IPA", ipa)
        .env("LOCKFILE", "ios/pavise.lock")
        .env("LINK_MAPS", "")
        .env("COMMENT", "true")
        .env("TOKEN", "t0ken")
        .env("RUNNER_TEMP", dir)
        .env("GITHUB_OUTPUT", dir.join("output"))
        .env("GITHUB_STEP_SUMMARY", dir.join("summary"))
        .env("GITHUB_EVENT_PATH", dir.join("pr.json"))
        .env("GITHUB_REPOSITORY", "acme/app")
        .env("GITHUB_GRAPHQL_URL", &github.url)
        .envs(env.iter().copied())
        .output()
        .expect("run bash");
    let read = |f: &str| std::fs::read_to_string(dir.join(f)).unwrap();
    Run {
        code: out.status.code(),
        log: format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ),
        output: read("output"),
        summary: read("summary"),
    }
}

#[test]
fn a_new_capability_is_commented_on() {
    let dir = checkout();
    // Someone else's comment is never touched, whatever it starts with.
    let fake = format!("{MARKER}\nhello");
    let github = GitHub::start(&[("C1", "mallory", &fake), ("C2", BOT, "other bot")], false);
    let run = action(dir.path(), &github, "grown.ipa", &[]);
    assert_eq!(run.code, Some(0), "{}", run.log);
    assert_eq!(run.output, "new_capabilities=true\n");
    assert!(run.summary.contains("| `AdKit` | "), "{}", run.summary);
    assert!(!run.log.contains("::warning"), "{}", run.log);

    let changes = github.changes();
    assert_eq!(changes.len(), 1);
    let (what, on, body) = &changes[0];
    assert_eq!((*what, on.as_str()), ("addComment", "PR_7"));
    assert!(body.starts_with(&format!("{MARKER}\n### ")), "{body}");
    assert!(body.contains("`CNContactStore`"), "{body}");
}

#[test]
fn the_earlier_comment_is_updated() {
    let dir = checkout();
    let old = format!("{MARKER}\nold result");
    let github = GitHub::start(&[("C1", "human", "hi"), ("C2", BOT, &old)], false);
    let run = action(dir.path(), &github, "same.ipa", &[]);
    assert_eq!(run.code, Some(0), "{}", run.log);
    assert_eq!(run.output, "new_capabilities=false\n");
    let changes = github.changes();
    assert_eq!(changes.len(), 1);
    assert_eq!(
        (changes[0].0, changes[0].1.as_str()),
        ("updateIssueComment", "C2")
    );
    assert!(changes[0].2.contains("no new SDK capabilities"));
}

#[test]
fn stays_quiet_when_there_is_nothing_to_say() {
    let dir = checkout();
    let github = GitHub::start(&[], false);
    let run = action(dir.path(), &github, "same.ipa", &[]);
    assert_eq!(run.output, "new_capabilities=false\n", "{}", run.log);
    assert_eq!(*github.requests.lock().unwrap(), 1);
    assert!(github.changes().is_empty());

    // Not a pull request, or comments turned off: GitHub isn't contacted at all.
    let push = dir.path().join("push.json");
    for env in [
        ("GITHUB_EVENT_PATH", push.to_str().unwrap()),
        ("COMMENT", "false"),
    ] {
        let run = action(dir.path(), &github, "grown.ipa", &[env]);
        assert_eq!(run.code, Some(0), "{}", run.log);
        assert_eq!(run.output, "new_capabilities=true\n");
    }
    assert_eq!(*github.requests.lock().unwrap(), 1);
}

#[test]
fn a_refused_comment_keeps_the_result() {
    let dir = checkout();
    let github = GitHub::start(&[], true);
    let run = action(dir.path(), &github, "grown.ipa", &[]);
    assert_eq!(run.code, Some(0), "{}", run.log);
    assert_eq!(run.output, "new_capabilities=true\n");
    assert!(run.summary.contains("`CNContactStore`"));
    assert!(
        run.log.contains("::warning::Could not comment"),
        "{}",
        run.log
    );
    assert!(run.log.contains("not accessible"), "{}", run.log);
    assert!(!run.log.contains("t0ken"));
}

#[test]
fn errors_fail_the_step_without_a_result() {
    let dir = checkout();
    let github = GitHub::start(&[], false);
    std::fs::write(dir.path().join("My App-LinkMap.txt"), "junk").unwrap();
    std::fs::create_dir_all(dir.path().join("dd/a b/c")).unwrap();
    std::fs::write(dir.path().join("dd/a b/c/Deep-LinkMap.txt"), "junk").unwrap();
    for (env, why) in [
        (("LOCKFILE", "none.lock"), "none.lock not found"),
        (
            ("LINK_MAPS", "\n  build/*.txt\n"),
            "No link map matches 'build/*.txt'",
        ),
        // Found by glob or by name, spaces included, and handed to pavise.
        (("LINK_MAPS", "  *-LinkMap.txt  "), "My App-LinkMap.txt"),
        (("LINK_MAPS", "My App-LinkMap.txt"), "not a linker map"),
        (
            ("LINK_MAPS", "dd/**/Deep-*.txt"),
            "dd/a b/c/Deep-LinkMap.txt",
        ),
        (("LINK_MAPS", "**/Deep-*.txt"), "dd/a b/c/Deep-LinkMap.txt"),
        (("LINK_MAPS", "nowhere/**/*.txt"), "No link map matches"),
        (("PATH", "/usr/bin:/bin"), "has no 'lock' command"),
    ] {
        let run = action(dir.path(), &github, "grown.ipa", &[env]);
        assert_eq!(run.code, Some(2), "{env:?}: {}", run.log);
        assert!(run.log.contains(why), "{env:?}: {}", run.log);
        assert_eq!(run.output, "");
    }
    assert_eq!(*github.requests.lock().unwrap(), 0);
}
