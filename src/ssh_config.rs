//! Minimal ~/.ssh/config reader: Host blocks, wildcards, Include, and the
//! options Cefiro Terminal uses (HostName, User, Port, IdentityFile, IdentityAgent, CertificateFile, ProxyJump).
//! Lines are read as OpenSSH reads them (quotes, comments, first value wins);
//! `%` tokens are left for `SshTarget`, which knows the user and port.

use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Default)]
struct Block {
    parents: Vec<Vec<String>>,
    patterns: Vec<String>,
    options: Vec<(String, String)>,
}

#[derive(Debug, Clone, Default)]
pub struct SshConfig {
    blocks: Vec<Block>,
    aliases: Vec<String>,
    exact: std::collections::HashMap<String, Vec<usize>>,
    patterns: Vec<usize>,
    /// Files and wildcard-include directories consulted when loading.
    sources: Vec<PathBuf>,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Resolved {
    pub hostname: Option<String>,
    pub user: Option<String>,
    pub port: Option<u16>,
    pub identity_files: Vec<PathBuf>,
    pub identity_agent: Option<String>,
    pub certificate_files: Vec<PathBuf>,
    pub proxy_jump: Option<String>,
    pub proxy_command: Option<String>,
    pub forward_agent: Option<bool>,
    /// The agent `ForwardAgent` names (a socket or a `$VARIABLE`), instead of
    /// the one used to sign in.
    pub forward_agent_socket: Option<String>,
    pub forward_x11: Option<bool>,
    pub identities_only: Option<bool>,
    /// LocalForward / RemoteForward / DynamicForward, all accumulated.
    pub forwards: Vec<crate::forward::Forward>,
}

pub fn expand_tilde(p: &str) -> PathBuf {
    if let Some(rest) = p.strip_prefix("~/")
        && let Some(home) = dirs::home_dir()
    {
        return home.join(rest);
    }
    PathBuf::from(p)
}

/// Shell-style glob with `*` and `?`.
pub fn glob_match(pat: &str, s: &str) -> bool {
    if pat == "*" {
        return true;
    }
    if !pat.contains(['*', '?']) {
        return pat.eq_ignore_ascii_case(s);
    }
    let (p, s): (Vec<char>, Vec<char>) = (pat.chars().collect(), s.chars().collect());
    let (mut pi, mut si, mut star, mut mark) = (0, 0, None, 0);
    while si < s.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi].eq_ignore_ascii_case(&s[si])) {
            pi += 1;
            si += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            mark = si;
            pi += 1;
        } else if let Some(st) = star {
            pi = st + 1;
            mark += 1;
            si = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

fn block_matches(patterns: &[String], host: &str) -> bool {
    let mut matched = false;
    for p in patterns {
        if let Some(neg) = p.strip_prefix('!') {
            if glob_match(neg, host) {
                return false;
            }
        } else if glob_match(p, host) {
            matched = true;
        }
    }
    matched
}

/// A keyword and the rest of its line, as written.
fn split_line(line: &str) -> Option<(String, &str)> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') {
        return None;
    }
    let idx = line.find(|c: char| c.is_whitespace() || c == '=')?;
    let key = line[..idx].to_ascii_lowercase();
    let rest = line[idx..].trim_start();
    // OpenSSH allows at most one `=` separator between keyword and arguments.
    Some((key, rest.strip_prefix('=').map_or(rest, str::trim_start)))
}

/// The arguments of a line as OpenSSH splits them (`argv_split`): `'` and `"`
/// quote, a backslash escapes a quote, itself or (unquoted) a space, and a
/// `#` that starts a word begins a comment.
fn split_args(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur: Option<String> = None;
    let mut quote = None;
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            c if quote.is_none() && c.is_whitespace() => out.extend(cur.take()),
            '#' if quote.is_none() && cur.is_none() => break,
            '\\' if chars
                .peek()
                .is_some_and(|n| matches!(n, '\'' | '"' | '\\') || (*n == ' ' && quote.is_none())) =>
            {
                cur.get_or_insert_default().extend(chars.next());
            }
            '"' | '\'' if quote.is_none_or(|q| q == c) => {
                quote = if quote.is_some() { None } else { Some(c) };
                cur.get_or_insert_default();
            }
            c => cur.get_or_insert_default().push(c),
        }
    }
    out.extend(cur);
    out
}

/// The value of an option. A ProxyCommand is the rest of the line as it is
/// (`#` included: it is for the shell); the others are arguments.
fn option_value(key: &str, raw: &str) -> Option<String> {
    if key == "proxycommand" {
        let quoted = raw.strip_prefix('"').and_then(|s| s.strip_suffix('"'));
        return Some(quoted.filter(|s| !s.contains('"')).unwrap_or(raw).to_string());
    }
    let args = split_args(raw);
    // OpenSSH refuses unquoted spaces; taking them has always worked here.
    (!args.is_empty()).then(|| args.join(" "))
}

fn is_yes(v: &str) -> bool {
    v.eq_ignore_ascii_case("yes") || v.eq_ignore_ascii_case("true")
}

fn is_no(v: &str) -> bool {
    v.eq_ignore_ascii_case("no") || v.eq_ignore_ascii_case("false")
}

fn expand_percent_h(v: &str, host: &str) -> String {
    let mut out = String::with_capacity(v.len());
    let mut chars = v.chars();
    while let Some(c) = chars.next() {
        if c == '%' {
            match chars.next() {
                Some('%') => out.push('%'),
                Some('h') => out.push_str(host),
                Some(o) => {
                    out.push('%');
                    out.push(o);
                }
                None => out.push('%'),
            }
        } else {
            out.push(c);
        }
    }
    out
}

impl SshConfig {
    pub fn load_default() -> Self {
        let mut cfg = SshConfig::default();
        if let Some(home) = dirs::home_dir() {
            let path = home.join(".ssh/config");
            cfg.push_source(path.clone());
            cfg.load_file(&path, 0);
        }
        cfg
    }

    /// Files and directories consulted while loading this config (for change detection).
    pub fn watch_paths(&self) -> &[PathBuf] {
        &self.sources
    }

    fn push_source(&mut self, path: PathBuf) {
        if !self.sources.contains(&path) {
            self.sources.push(path);
        }
    }

    #[cfg(test)]
    pub fn parse(text: &str) -> Self {
        let mut cfg = SshConfig::default();
        let mut ancestors = std::collections::HashSet::new();
        let mut loaded = 0usize;
        cfg.parse_into(text, Path::new("."), 0, &mut ancestors, &mut loaded);
        cfg
    }

    fn load_file(&mut self, path: &Path, depth: usize) {
        let root_base = path.parent().unwrap_or(Path::new(".")).to_path_buf();
        let mut ancestors = std::collections::HashSet::new();
        let mut loaded = 0usize;
        self.load_file_inner(path, &root_base, depth, &mut ancestors, &mut loaded);
    }

    fn load_file_inner(
        &mut self,
        path: &Path,
        root_base: &Path,
        depth: usize,
        ancestors: &mut std::collections::HashSet<PathBuf>,
        loaded: &mut usize,
    ) {
        const MAX_FILES: usize = 256;
        if depth > 8 || *loaded >= MAX_FILES {
            return;
        }
        let canon = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        if !ancestors.insert(canon.clone()) {
            return;
        }
        *loaded += 1;
        self.push_source(path.to_path_buf());
        if let Ok(text) = std::fs::read_to_string(path) {
            self.parse_into(&text, root_base, depth, ancestors, loaded);
        }
        ancestors.remove(&canon);
    }

    fn parse_into(
        &mut self,
        text: &str,
        root_base: &Path,
        depth: usize,
        ancestors: &mut std::collections::HashSet<PathBuf>,
        loaded: &mut usize,
    ) {
        // Options before the first Host apply to everyone.
        self.blocks.push(Block {
            parents: Vec::new(),
            patterns: vec!["*".into()],
            options: vec![],
        });
        for line in text.lines() {
            let Some((key, value)) = split_line(line) else { continue };
            match key.as_str() {
                "host" => self.blocks.push(Block {
                    parents: Vec::new(),
                    patterns: split_args(value),
                    options: vec![],
                }),
                // Match blocks are not supported: skip their options.
                "match" => self.blocks.push(Block {
                    parents: Vec::new(),
                    patterns: vec![],
                    options: vec![],
                }),
                "include" => {
                    // The block the Include line sits in; options that follow
                    // the include belong to it, not to the included file's last Host.
                    let enclosing = self.blocks.last().map(|b| b.patterns.clone());
                    for inc in split_args(value) {
                        let p = expand_tilde(&inc);
                        let p = if p.is_relative() { root_base.join(p) } else { p };
                        let (files, dirs) = expand_include(&p);
                        for dir in dirs {
                            self.push_source(dir);
                        }
                        for file in files {
                            let start = self.blocks.len();
                            self.load_file_inner(&file, root_base, depth + 1, ancestors, loaded);
                            if let Some(parent) = &enclosing {
                                for block in &mut self.blocks[start..] {
                                    block.parents.push(parent.clone());
                                }
                            }
                        }
                    }
                    // Continue the enclosing block after the include.
                    if let Some(patterns) = enclosing {
                        self.blocks.push(Block {
                            parents: Vec::new(),
                            patterns,
                            options: vec![],
                        });
                    }
                }
                _ => {
                    if let (Some(b), Some(value)) = (self.blocks.last_mut(), option_value(&key, value)) {
                        b.options.push((key, value));
                    }
                }
            }
        }
        if depth == 0 {
            self.index_aliases();
        }
    }

    fn index_aliases(&mut self) {
        self.aliases.clear();
        self.patterns.clear();
        self.exact.clear();
        for (i, b) in self.blocks.iter().enumerate() {
            let wildcard = b.patterns.iter().any(|p| p.contains(['*', '?', '!']));
            if wildcard {
                self.patterns.push(i);
            }
            for p in &b.patterns {
                if p.contains(['*', '?', '!'])
                    || (wildcard && !block_matches(&b.patterns, p))
                    || !b.parents.iter().all(|parent| block_matches(parent, p))
                {
                    continue;
                }
                let list = self.exact.entry(p.to_ascii_lowercase()).or_insert_with(|| {
                    self.aliases.push(p.clone());
                    Vec::new()
                });
                if !wildcard && list.last() != Some(&i) {
                    list.push(i);
                }
            }
        }
    }

    pub fn has_alias(&self, name: &str) -> bool {
        self.exact.contains_key(&name.to_ascii_lowercase())
    }

    /// Concrete aliases in source order.
    pub fn hosts(&self) -> Vec<String> {
        self.aliases.clone()
    }

    /// First value wins, like OpenSSH (IdentityFile accumulates).
    pub fn resolve(&self, host: &str) -> Resolved {
        let mut r = Resolved::default();
        // Whichever of ProxyJump and ProxyCommand comes first wins. A "none" is
        // a value too (e.g. a bastion opting out of a `Host *` jump), except
        // that OpenSSH still takes a ProxyCommand after `ProxyJump none`.
        let (mut jump_set, mut command_set) = (false, false);
        let mut matches = self.patterns.clone();
        if let Some(ids) = self.exact.get(&host.to_ascii_lowercase()) {
            matches.extend_from_slice(ids);
            matches.sort_unstable();
        }
        for i in matches {
            let b = &self.blocks[i];
            if !block_matches(&b.patterns, host) || !b.parents.iter().all(|p| block_matches(p, host)) {
                continue;
            }
            for (k, v) in &b.options {
                match k.as_str() {
                    "hostname" if r.hostname.is_none() => r.hostname = Some(expand_percent_h(v, host)),
                    "user" if r.user.is_none() => r.user = Some(v.clone()),
                    "port" if r.port.is_none() => r.port = v.parse().ok(),
                    "identityfile" => r.identity_files.push(expand_tilde(v)),
                    "identityagent" if r.identity_agent.is_none() => r.identity_agent = Some(v.clone()),
                    "certificatefile" => r.certificate_files.push(expand_tilde(v)),
                    "proxyjump" if !jump_set && !command_set => {
                        jump_set = true;
                        if !v.eq_ignore_ascii_case("none") {
                            r.proxy_jump = Some(v.clone());
                        }
                    }
                    "proxycommand" if !command_set && r.proxy_jump.is_none() => {
                        command_set = true;
                        if !v.eq_ignore_ascii_case("none") {
                            r.proxy_command = Some(v.clone());
                        }
                    }
                    "forwardagent" if r.forward_agent.is_none() => {
                        r.forward_agent = Some(!is_no(v));
                        r.forward_agent_socket = (!is_yes(v) && !is_no(v)).then(|| v.clone());
                    }
                    "identitiesonly" if r.identities_only.is_none() => r.identities_only = Some(is_yes(v)),
                    "forwardx11" if r.forward_x11.is_none() => r.forward_x11 = Some(is_yes(v)),
                    "localforward" | "remoteforward" | "dynamicforward" => {
                        use crate::forward::{Forward, ForwardKind};
                        let kind = match k.as_str() {
                            "localforward" => ForwardKind::Local,
                            "remoteforward" => ForwardKind::Remote,
                            _ => ForwardKind::Dynamic,
                        };
                        // "8080 db:5432" in ssh_config is "8080:db:5432" on the command line.
                        let spec = v.split_whitespace().collect::<Vec<_>>().join(":");
                        r.forwards.push(Forward { kind, spec });
                    }
                    _ => {}
                }
            }
        }
        r
    }
}

fn expand_include(p: &Path) -> (Vec<PathBuf>, Vec<PathBuf>) {
    let s = p.to_string_lossy();
    if !s.contains(['*', '?']) {
        return (vec![p.to_path_buf()], Vec::new());
    }
    let mut dirs = Vec::new();
    let comps: Vec<std::path::Component<'_>> = p.components().collect();
    let mut current = vec![PathBuf::new()];
    for (idx, comp) in comps.iter().enumerate() {
        let is_last = idx + 1 == comps.len();
        let text = comp.as_os_str().to_string_lossy();
        if text.contains(['*', '?']) {
            let mut next = Vec::new();
            for base in &current {
                dirs.push(base.clone());
                let Ok(entries) = std::fs::read_dir(base) else {
                    continue;
                };
                let mut matched: Vec<PathBuf> = entries
                    .flatten()
                    .filter(|e| glob_match(&text, &e.file_name().to_string_lossy()))
                    .map(|e| e.path())
                    .filter(|path| if is_last { path.is_file() } else { path.is_dir() })
                    .collect();
                matched.sort();
                next.extend(matched);
            }
            current = next;
        } else {
            for base in &mut current {
                base.push(comp.as_os_str());
            }
        }
    }
    current.sort();
    (current, dirs)
}

#[cfg(test)]
mod tests {
    use super::*;

    const CFG: &str = "
User globaluser

Host web prod-*
    HostName %h.example.com
    Port 2222
    IdentityFile ~/.ssh/work

Host prod-db
    User dba
    ProxyJump bastion
    LocalForward 5433 localhost:5432
    DynamicForward 1080
    ForwardAgent yes

Host bastion
    HostName 10.0.0.1
    User jump

Host *
    User fallback
    IdentityFile ~/.ssh/id_ed25519
";

    #[test]
    fn agent_first_value_and_accumulated_certificates() {
        let c = SshConfig::parse(
            r#"Host off
 IdentityAgent none
Host example
 IdentityAgent "~/Library/Group Containers/agent.sock"
 CertificateFile first.pub
Host *
 IdentityAgent SSH_AUTH_SOCK
 CertificateFile second.pub"#,
        );
        let host = c.resolve("example");
        assert_eq!(
            host.identity_agent.as_deref(),
            Some("~/Library/Group Containers/agent.sock")
        );
        assert_eq!(
            host.certificate_files,
            [PathBuf::from("first.pub"), PathBuf::from("second.pub")]
        );
        assert_eq!(c.resolve("off").identity_agent.as_deref(), Some("none"));
    }

    #[test]
    fn lists_concrete_hosts() {
        assert_eq!(SshConfig::parse(CFG).hosts(), vec!["web", "prod-db", "bastion"]);
    }

    #[test]
    fn first_value_wins_and_identity_accumulates() {
        let r = SshConfig::parse(CFG).resolve("prod-db");
        assert_eq!(r.hostname.as_deref(), Some("prod-db.example.com"));
        assert_eq!(r.port, Some(2222));
        assert_eq!(r.user.as_deref(), Some("globaluser"));
        assert_eq!(r.proxy_jump.as_deref(), Some("bastion"));
        assert_eq!(r.identity_files.len(), 2);
        assert_eq!(r.forward_agent, Some(true));
        assert_eq!(r.forwards.len(), 2);
        assert_eq!(r.forwards[0].spec, "5433:localhost:5432");
        assert!(r.forwards[0].parse().is_ok() && r.forwards[1].parse().is_ok());
    }

    #[test]
    fn none_is_a_value_that_wins() {
        let cfg = SshConfig::parse(
            "Host bastion\n    ProxyJump none\n    ProxyCommand NONE\n\nHost *\n    ProxyJump bastion\n    ProxyCommand nc %h %p\n",
        );
        let b = cfg.resolve("bastion");
        assert_eq!(b.proxy_jump, None);
        assert_eq!(b.proxy_command, None);
        let other = cfg.resolve("web");
        assert_eq!(other.proxy_jump.as_deref(), Some("bastion"));
        assert_eq!(other.proxy_command, None, "the ProxyJump came first");
    }

    /// As `ssh -G` (10.6) gives them.
    #[test]
    fn the_first_of_jump_and_command_wins() {
        let cfg = SshConfig::parse(
            "Host jump\n ProxyJump bastion\nHost cmd\n ProxyCommand nc %h %p # raw\nHost direct\n ProxyCommand none\n\
             Host nojump\n ProxyJump none\n\
             Host *\n ProxyCommand other %h\n ProxyJump other\n",
        );
        let route = |h| {
            let r = cfg.resolve(h);
            (r.proxy_jump, r.proxy_command)
        };
        assert_eq!(route("jump"), (Some("bastion".into()), None));
        assert_eq!(route("cmd"), (None, Some("nc %h %p # raw".into())));
        assert_eq!(route("direct"), (None, None));
        assert_eq!(route("nojump"), (None, Some("other %h".into())));
        assert_eq!(route("else"), (None, Some("other %h".into())));
    }

    /// As `ssh -G` (10.6) reads the same lines.
    #[test]
    fn comments_and_quotes_as_openssh() {
        let c = SshConfig::parse(
            r##"Host web "two words" # prod
 HostName 1.1.1.1 # office
 Port 2222 # alt
 User "ana # b" # x
 IdentityFile /k/lit#eral
 IdentityFile '/k/q x' # z
 IdentityFile /k/c\ d
 IdentityFile /k/plain space
 LocalForward 8080 db:80 # e
 ProxyJump bastion # f
 ForwardX11 true # g"##,
        );
        assert_eq!(c.hosts(), ["web", "two words"]);
        let r = c.resolve("web");
        assert_eq!(r.hostname.as_deref(), Some("1.1.1.1"));
        assert_eq!(r.port, Some(2222));
        assert_eq!(r.user.as_deref(), Some("ana # b"));
        assert_eq!(
            r.identity_files,
            ["/k/lit#eral", "/k/q x", "/k/c d", "/k/plain space"].map(PathBuf::from)
        );
        assert_eq!(r.forwards[0].spec, "8080:db:80");
        assert_eq!(r.proxy_jump.as_deref(), Some("bastion"));
        assert_eq!(r.forward_x11, Some(true));
    }

    #[test]
    fn forward_agent_may_name_an_agent() {
        let c = SshConfig::parse(
            "Host path\n ForwardAgent ~/work.sock\nHost var\n ForwardAgent $WORK_AGENT\nHost on\n ForwardAgent YES\n\
             Host off\n ForwardAgent no # never\nHost *\n ForwardAgent yes\n",
        );
        let agent = |h| {
            let r = c.resolve(h);
            (r.forward_agent, r.forward_agent_socket)
        };
        assert_eq!(agent("path"), (Some(true), Some("~/work.sock".into())));
        assert_eq!(agent("var"), (Some(true), Some("$WORK_AGENT".into())));
        assert_eq!(agent("on"), (Some(true), None));
        assert_eq!(agent("off"), (Some(false), None));
        assert_eq!(agent("other"), (Some(true), None));
    }

    #[test]
    fn options_after_include_stay_in_their_block() {
        let base = std::env::temp_dir().join(format!("cefiro-terminal-ssh-include-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        std::fs::write(base.join("extra"), "Host other\n    HostName 10.0.0.9\n").unwrap();
        let main = base.join("config");
        std::fs::write(
            &main,
            "Host mine\n    Include extra\n    User me\n    IdentitiesOnly yes\n",
        )
        .unwrap();

        let mut cfg = SshConfig::default();
        cfg.load_file(&main, 0);
        let mine = cfg.resolve("mine");
        assert_eq!(mine.user.as_deref(), Some("me"));
        assert_eq!(mine.identities_only, Some(true));
        assert_eq!(cfg.resolve("other").user, None);

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn globs() {
        assert!(glob_match("prod-*", "prod-db"));
        assert!(!glob_match("prod-*", "web"));
        assert!(glob_match("h?st", "host"));
        assert!(!block_matches(&["*".into(), "!web".into()], "web"));
    }

    #[test]
    fn tracks_include_watch_paths() {
        let base = std::env::temp_dir().join(format!("cefiro-terminal-ssh-watch-{}", std::process::id()));
        let conf_d = base.join("config.d");
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&conf_d).unwrap();
        let inc = conf_d.join("work");
        std::fs::write(&inc, "Host office\n    HostName 10.0.0.2\n").unwrap();
        let main = base.join("config");
        std::fs::write(&main, "Include config.d/*\n").unwrap();

        let mut cfg = SshConfig::default();
        cfg.load_file(&main, 0);
        assert_eq!(cfg.hosts(), vec!["office"]);
        assert!(cfg.watch_paths().contains(&main));
        assert!(cfg.watch_paths().contains(&conf_d));
        assert!(cfg.watch_paths().contains(&inc));

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn exact_index_keeps_wildcard_order_and_exclusions() {
        let cfg = SshConfig::parse(
            "Host Prod-* !prod-hidden\n User inherited\n IdentityFile first\nHost prod-WEB\n User late\n IdentityFile second\nHost prod-hidden !prod-hidden\n Port 123\n",
        );
        assert!(cfg.has_alias("PROD-web"));
        assert!(!cfg.has_alias("prod-hidden"));
        let r = cfg.resolve("prod-web");
        assert_eq!(r.user.as_deref(), Some("inherited"));
        assert_eq!(r.identity_files, [PathBuf::from("first"), PathBuf::from("second")]);
        assert_eq!(cfg.resolve("PROD-HIDDEN").port, None);
    }
}
