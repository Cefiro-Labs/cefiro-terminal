//! Checks on the GitHub Actions workflows in `.github/workflows/`: every
//! third-party action is pinned to a full commit SHA with its version in a
//! trailing comment, no `${{ }}` expression is expanded inside a `run:` script
//! (values reach scripts through `env:`), and the token keeps its permission
//! scopes (read-only except for publishing the release).

use std::path::PathBuf;

fn workflows() -> Vec<(String, String)> {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(".github/workflows");
    let mut files: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|e| e == "yml" || e == "yaml"))
        .map(|p| {
            let name = p.file_name().unwrap().to_string_lossy().into_owned();
            (name, std::fs::read_to_string(&p).unwrap())
        })
        .collect();
    files.sort();
    files
}

fn indent(line: &str) -> usize {
    line.len() - line.trim_start().len()
}

/// `uses:` values of a workflow, with their line numbers.
fn uses(text: &str) -> Vec<(usize, String)> {
    text.lines()
        .enumerate()
        .filter_map(|(i, l)| {
            let l = l.trim_start().trim_start_matches("- ");
            l.strip_prefix("uses:").map(|v| (i + 1, v.trim().to_string()))
        })
        .collect()
}

/// Bodies of the `run:` steps (inline or block scalars), with the line each starts on.
fn run_scripts(text: &str) -> Vec<(usize, String)> {
    let lines: Vec<&str> = text.lines().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < lines.len() {
        let line = lines[i];
        let key = line.trim_start().trim_start_matches("- ");
        if let Some(value) = key.strip_prefix("run:") {
            let value = value.trim();
            if value.starts_with('|') || value.starts_with('>') {
                let base = indent(line);
                let mut body = String::new();
                let mut j = i + 1;
                while j < lines.len() && (lines[j].trim().is_empty() || indent(lines[j]) > base) {
                    body.push_str(lines[j]);
                    body.push('\n');
                    j += 1;
                }
                out.push((i + 1, body));
                i = j;
                continue;
            }
            out.push((i + 1, value.to_string()));
        }
        i += 1;
    }
    out
}

#[test]
fn third_party_actions_are_pinned_to_a_commit() {
    let pinned = regex::Regex::new(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+@[0-9a-f]{40} # \S.*$").unwrap();
    let mut seen = 0;
    for (name, text) in workflows() {
        for (line, value) in uses(&text) {
            if value.starts_with("./") {
                continue;
            }
            seen += 1;
            assert!(
                pinned.is_match(&value),
                "{name}:{line}: `{value}` must be `owner/repo@<40-hex SHA> # <version>`"
            );
        }
    }
    assert!(seen >= 10, "only {seen} third-party actions found");
}

#[test]
fn no_expressions_inside_run_scripts() {
    let mut scripts = 0;
    for (name, text) in workflows() {
        for (line, body) in run_scripts(&text) {
            scripts += 1;
            assert!(
                !body.contains("${{"),
                "{name}:{line}: pass `${{{{ }}}}` values to the script through `env:`\n{body}"
            );
        }
    }
    assert!(scripts >= 10, "only {scripts} run scripts found");
}

fn check_permissions(name: &str, text: &str) -> Result<Vec<String>, String> {
    let lines: Vec<&str> = text.lines().collect();
    if !lines.iter().any(|l| l.starts_with("permissions:")) {
        return Err(format!("{name}: needs top-level permissions"));
    }
    let mut writes = Vec::new();
    for (i, l) in lines.iter().enumerate() {
        let Some(rest) = l.trim_start().strip_prefix("permissions:") else {
            continue;
        };
        let inline = rest.split('#').next().unwrap_or("").trim();
        if !inline.is_empty() {
            if inline == "{}" {
                continue;
            }
            return Err(format!("{name}:{}: unexpected inline permissions `{inline}`", i + 1));
        }
        let base = indent(l);
        for (j, scope) in lines[i + 1..]
            .iter()
            .enumerate()
            .take_while(|(_, s)| indent(s) > base && !s.trim().is_empty())
        {
            match scope.trim() {
                "contents: read" => {}
                "contents: write" => writes.push(name.to_string()),
                other => return Err(format!("{name}:{}: unexpected permission `{other}`", i + j + 2)),
            }
        }
    }
    Ok(writes)
}

#[test]
fn token_permissions_stay_narrow() {
    let mut writes = Vec::new();
    for (name, text) in workflows() {
        match check_permissions(&name, &text) {
            Ok(w) => writes.extend(w),
            Err(e) => panic!("{e}"),
        }
    }
    // Only the release job publishes (creates the GitHub Release).
    assert_eq!(writes, ["release.yml"]);
}

#[test]
fn inline_permissions_are_caught() {
    assert!(check_permissions("ok.yml", "permissions: {}\n").is_ok());
    assert!(check_permissions("ok.yml", "permissions:\n  contents: read\n").is_ok());
    assert!(check_permissions("bad.yml", "permissions: write-all\n").is_err());
    assert!(check_permissions("bad.yml", "permissions: { contents: write }\n").is_err());
    assert!(
        check_permissions(
            "bad.yml",
            "permissions:\n  contents: read\njobs:\n  a:\n    permissions: read-all\n",
        )
        .is_err()
    );
}

#[test]
fn parsers_see_block_and_inline_scripts() {
    let text = "jobs:\n  a:\n    steps:\n      - uses: a/b@0123456789012345678901234567890123456789 # v1\n      - run: echo hi\n      - name: x\n        run: |\n          echo one\n\n          echo two\n      - run: >\n          folded\n";
    assert_eq!(
        uses(text),
        [(4, "a/b@0123456789012345678901234567890123456789 # v1".to_string())]
    );
    let scripts = run_scripts(text);
    assert_eq!(scripts.len(), 3);
    assert_eq!(scripts[0], (5, "echo hi".to_string()));
    assert!(scripts[1].1.contains("echo one") && scripts[1].1.contains("echo two"));
    assert!(scripts[2].1.contains("folded"));
}
