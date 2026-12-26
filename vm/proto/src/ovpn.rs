//! The rules an OpenVPN profile follows, shared by the import on the Mac
//! (`cefiro-terminal-vmm::vpn::sanitize_ovpn`, which removes what Cefiro
//! Terminal does itself and refuses what is dangerous) and the agent in the
//! VM ([`check_guest`], which refuses anything the import would not have let
//! through). [`CASES`] are the examples both sides are tested with.

/// Inline PEM/key blocks whose contents are not OpenVPN directives, and the
/// directives that name such a file.
pub const OPAQUE_TAGS: &[&str] = &[
    "ca",
    "cert",
    "key",
    "tls-auth",
    "tls-crypt",
    "tls-crypt-v2",
    "extra-certs",
    "dh",
    "secret",
    "crl-verify",
    "pkcs12",
];

/// Directives whose file the import writes inline (`pkcs12`, binary, is
/// inlined in base64 on its own).
pub const INLINE: &[&str] = &[
    "ca",
    "cert",
    "key",
    "tls-auth",
    "tls-crypt",
    "tls-crypt-v2",
    "extra-certs",
    "dh",
    "secret",
    "crl-verify",
];

/// Hooks, logging and process management that Cefiro Terminal does itself
/// (`--up`, `--down`, its own log), or that only make sense on the machine
/// the profile was exported for. Common in real profiles (`setenv
/// FORWARD_COMPATIBLE 1` in OpenVPN Access Server ones, `script-security 2`
/// and `up update-resolv-conf` on Linux), so the import removes them; the VM
/// refuses them.
pub const STRIPPED: &[&str] = &[
    "script-security",
    "up",
    "down",
    "down-pre",
    "up-delay",
    "up-restart",
    "route-up",
    "route-pre-down",
    "ipchange",
    "user",
    "group",
    "setenv",
    "setenv-safe",
    "log",
    "log-append",
    "status",
    "writepid",
    "daemon",
    "cd",
    "tmp-dir",
];

/// Directives that load code, run commands, read other files of the VM or
/// open a control channel: a profile with them is refused on both sides.
/// `askpass` is only allowed as Cefiro Terminal writes it ([`ASKPASS_FILE`]).
pub const FORBIDDEN: &[&str] = &[
    "client-connect",
    "client-disconnect",
    "learn-address",
    "auth-user-pass-verify",
    "tls-verify",
    "tls-crypt-v2-verify",
    "client-crresponse",
    "dns-updown",
    "iproute",
    "plugin",
    "pkcs11-providers",
    "engine",
    "config",
    "management",
    "askpass",
    "chroot",
    "ifconfig-pool-persist",
    "replay-persist",
    "inetd",
    "tls-export-cert",
    "capath",
    "client-config-dir",
    "genkey",
    "dev-node",
    "http-proxy-user-pass",
];

/// The file the host writes the user and password to (`auth-user-pass FILE`).
pub const AUTH_FILE: &str = "auth.txt";
/// The file the host writes the private key's password to (`askpass FILE`).
pub const ASKPASS_FILE: &str = "key-pass.txt";

/// Why a profile is refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Violation {
    /// A directive that is never allowed (or, in the VM, one the import removes).
    Forbidden(String),
    /// A file directive that names a file instead of carrying it inline.
    OutsideFile(String),
    /// `auth-user-pass` or `askpass` with a file of its own.
    OwnFile(String, String),
    UnclosedTag(String),
    UnclosedQuote,
    /// A line that OpenVPN and these checks could take for different blocks.
    BadTag(String),
    /// OpenVPN reads at most [`MAX_LINE`] bytes of a line.
    LongLine,
    /// A backslash before anything but a backslash, a double quote or a space.
    BadBackslash,
    /// A NUL byte, where OpenVPN stops reading the line.
    Nul,
}

impl Violation {
    pub fn message(&self) -> String {
        match self {
            Violation::Forbidden(d) => msg!("OpenVPN directive not allowed for security: {d}"),
            Violation::OutsideFile(d) => msg!("{d} with an outside path isn't allowed"),
            Violation::OwnFile(d, arg) => msg!("{d} with an outside path isn't allowed: {arg}"),
            Violation::UnclosedTag(t) => msg!("unclosed inline tag in OpenVPN: {t}"),
            Violation::UnclosedQuote => msg!("unclosed quote in OpenVPN config"),
            Violation::BadTag(line) => {
                let line: String = line.chars().filter(|c| !c.is_control()).take(40).collect();
                msg!("invalid inline tag in OpenVPN: {line}")
            }
            Violation::LongLine => msg!("a line of the OpenVPN configuration is too long"),
            Violation::BadBackslash => {
                msg!("a backslash in the OpenVPN configuration isn't followed by a backslash, a quote or a space")
            }
            Violation::Nul => msg!("the OpenVPN configuration has a NUL byte"),
        }
    }
}

impl std::fmt::Display for Violation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message())
    }
}

/// The words of one configuration line, as OpenVPN's `parse_line` makes
/// them; `line` comes without its line break. A line OpenVPN stops at is
/// refused here: the checks must never read words that OpenVPN doesn't.
///
/// - Single and double quotes only open at the start of a word, which ends
///   with them: `"up"x` is two words, `a"b` is one.
/// - A backslash takes the next character as it is, and that one has to be a
///   backslash, a double quote or a space; inside single quotes it is a
///   plain character. Between words an escaped space is skipped like any
///   other, so `\ plugin x` is the directive `plugin`.
/// - `#` and `;` start a comment between words, escaped or not.
/// - Only the spaces of [`is_space`] separate words: a no-break space is part
///   of one.
///
/// OpenVPN drops the words after the sixteenth; they are kept here, which
/// only makes the checks stricter.
pub fn tokenize(line: &str) -> Result<Vec<String>, Violation> {
    #[derive(PartialEq)]
    enum State {
        Between,
        Word,
        Quoted,
        SingleQuoted,
    }
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut state = State::Between;
    let mut backslash = false;
    for c in line.chars() {
        if c == '\0' {
            // OpenVPN would end the line here.
            return Err(Violation::Nul);
        }
        if c == '\\' && !backslash && state != State::SingleQuoted {
            backslash = true;
            continue;
        }
        let mut kept = None;
        let mut done = false;
        match state {
            State::Between if is_space(c) => {}
            State::Between if c == '#' || c == ';' => return Ok(tokens),
            State::Between if c == '"' && !backslash => state = State::Quoted,
            State::Between if c == '\'' && !backslash => state = State::SingleQuoted,
            State::Between => {
                kept = Some(c);
                state = State::Word;
            }
            State::Word if is_space(c) && !backslash => done = true,
            State::Quoted if c == '"' && !backslash => done = true,
            State::SingleQuoted if c == '\'' => done = true,
            State::Word | State::Quoted | State::SingleQuoted => kept = Some(c),
        }
        if done {
            tokens.push(std::mem::take(&mut cur));
            state = State::Between;
        }
        if let Some(c) = kept {
            if backslash && !(c == '\\' || c == '"' || is_space(c)) {
                return Err(Violation::BadBackslash);
            }
            cur.push(c);
        }
        backslash = false;
    }
    match state {
        State::Between => {}
        // The backslash would take the line break into the word.
        State::Word if backslash => return Err(Violation::BadBackslash),
        State::Word => tokens.push(cur),
        State::Quoted | State::SingleQuoted => return Err(Violation::UnclosedQuote),
    }
    Ok(tokens)
}

/// The directive of a tokenized line, without leading dashes, in lower case.
pub fn directive(tokens: &[String]) -> Option<String> {
    tokens.first().map(|w| w.trim_start_matches('-').to_ascii_lowercase())
}

/// Longest line, without its line break, that OpenVPN accepts outside an
/// inline block; inside one it reads longer lines in pieces.
pub const MAX_LINE: usize = 254;

/// `config` without the byte order mark that OpenVPN skips too.
pub fn without_bom(config: &str) -> &str {
    config.strip_prefix('\u{feff}').unwrap_or(config)
}

/// The characters OpenVPN takes for a space (C's `isspace`).
fn is_space(c: char) -> bool {
    c.is_ascii_whitespace() || c == '\u{b}'
}

/// The inline block a tokenized line opens (`<ca>` → `ca`), if it opens one.
/// Whatever its name, OpenVPN takes what follows as its contents, not as
/// directives; `<connection>` is the exception ([`is_connection_tag`]). A
/// line that only resembles a block, or a block of a directive that isn't
/// allowed, is refused.
pub fn opens_tag(tokens: &[String]) -> Result<Option<String>, Violation> {
    let Some(first) = tokens.first() else { return Ok(None) };
    let word = first.strip_prefix("--").unwrap_or(first);
    if !word.starts_with('<') || is_connection_tag(tokens) {
        return Ok(None);
    }
    let name = word.strip_prefix('<').and_then(|w| w.strip_suffix('>'));
    let valid = |n: &&str| {
        !n.is_empty()
            && n.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    };
    match name.filter(valid) {
        Some(name) if tokens.len() == 1 && word == first => {
            if is_forbidden(name, tokens) || STRIPPED.contains(&name) {
                return Err(Violation::Forbidden(name.to_string()));
            }
            Ok(Some(name.to_string()))
        }
        _ => Err(Violation::BadTag(first.clone())),
    }
}

/// Whether `line`, inside the block `tag`, closes it. OpenVPN closes it at
/// any line, or piece of a long one, that starts with the closing tag: one
/// that has more, or other upper and lower case, is refused.
pub fn closes_tag(line: &str, tag: &str) -> Result<bool, Violation> {
    if line.contains('\0') {
        return Err(Violation::Nul);
    }
    let trimmed = line.trim_matches(is_space);
    if trimmed == format!("</{tag}>") {
        return Ok(true);
    }
    if line.contains("</") {
        return Err(Violation::BadTag(trimmed.to_string()));
    }
    Ok(false)
}

/// Whether a tokenized line opens or closes a `<connection>` block, whose
/// directives are checked like any other.
pub fn is_connection_tag(tokens: &[String]) -> bool {
    matches!(tokens, [t] if t == "<connection>" || t == "</connection>")
}

/// Whether `directive` is refused everywhere (with its arguments: for
/// `providers`, only `providers legacy default` is allowed; for `http-proxy`
/// and `socks-proxy`, authfile/`stdin` arguments are refused).
pub fn is_forbidden(directive: &str, tokens: &[String]) -> bool {
    if directive == "providers" {
        return !(tokens.len() == 3
            && tokens[1].eq_ignore_ascii_case("legacy")
            && tokens[2].eq_ignore_ascii_case("default"));
    }
    if directive == "http-proxy" {
        return tokens
            .get(3)
            .is_some_and(|a| !a.eq_ignore_ascii_case("auto") && !a.eq_ignore_ascii_case("auto-nct"));
    }
    if directive == "socks-proxy" {
        return tokens.len() >= 4;
    }
    directive.starts_with("management") || FORBIDDEN.contains(&directive)
}

/// Whether a file directive names a file instead of carrying it inline.
pub fn names_outside_file(directive: &str, tokens: &[String]) -> bool {
    OPAQUE_TAGS.contains(&directive) && tokens.get(1).is_some_and(|a| a != "[inline]")
}

/// The check the agent makes before starting OpenVPN: only what the import
/// on the Mac produces passes (`auth-user-pass` and `askpass` only with the
/// files the host writes next to the profile).
pub fn check_guest(config: &str) -> Result<(), Violation> {
    let mut in_tag: Option<String> = None;
    for raw in without_bom(config).lines() {
        if let Some(tag) = &in_tag {
            if closes_tag(raw, tag)? {
                in_tag = None;
            }
            continue;
        }
        if raw.len() > MAX_LINE {
            return Err(Violation::LongLine);
        }
        let tokens = tokenize(raw)?;
        if let Some(tag) = opens_tag(&tokens)? {
            in_tag = Some(tag);
            continue;
        }
        if is_connection_tag(&tokens) {
            continue;
        }
        let Some(directive) = directive(&tokens) else { continue };
        if directive == "askpass" && tokens.len() == 2 && tokens[1] == ASKPASS_FILE {
            continue;
        }
        if is_forbidden(&directive, &tokens) || STRIPPED.contains(&directive.as_str()) {
            return Err(Violation::Forbidden(directive));
        }
        if directive == "auth-user-pass" {
            if tokens.len() > 2 || tokens.get(1).is_some_and(|arg| arg != AUTH_FILE) {
                let arg = tokens.get(1).cloned().unwrap_or_default();
                return Err(Violation::OwnFile(directive, arg));
            }
            continue;
        }
        if names_outside_file(&directive, &tokens) {
            return Err(Violation::OutsideFile(directive));
        }
    }
    if let Some(tag) = in_tag {
        return Err(Violation::UnclosedTag(tag));
    }
    Ok(())
}

/// What the import does with a profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Import {
    /// Kept as it is.
    Kept,
    /// Imported without some lines (hooks, logging…).
    Stripped,
    /// Refused.
    Refused,
}

/// What the VM does with a profile as it is (before the import).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Guest {
    Accepted,
    Refused,
}

/// Profiles both sides are tested with: what the import does with each, and
/// what the VM would do with it unchanged. Whatever the import keeps or
/// produces, the VM accepts.
pub const CASES: &[(&str, Import, Guest)] = &[
    ("client\nremote vpn.example 1194\n", Import::Kept, Guest::Accepted),
    (
        "remote vpn 1194\n<ca>\nscript-security 3\n</ca>\n",
        Import::Kept,
        Guest::Accepted,
    ),
    (
        "remote vpn 1194\n<pkcs12>\nTUlJ\n</pkcs12>\n",
        Import::Kept,
        Guest::Accepted,
    ),
    (
        "remote vpn 1194\nproviders legacy default\n",
        Import::Kept,
        Guest::Accepted,
    ),
    (
        "remote vpn 1194\n# plugin /x.so\n; up /bin/sh\n",
        Import::Kept,
        Guest::Accepted,
    ),
    (
        "<connection>\nremote a 1\n</connection>\n",
        Import::Kept,
        Guest::Accepted,
    ),
    ("remote vpn 1194\nscript-security 2\n", Import::Stripped, Guest::Refused),
    ("remote vpn 1194\n--up /bin/sh\n", Import::Stripped, Guest::Refused),
    ("remote vpn 1194\n\"up\" /bin/sh\n", Import::Stripped, Guest::Refused),
    (
        "remote vpn 1194\nsetenv FORWARD_COMPATIBLE 1\n",
        Import::Stripped,
        Guest::Refused,
    ),
    (
        "remote vpn 1194\nuser nobody\ngroup nogroup\n",
        Import::Stripped,
        Guest::Refused,
    ),
    (
        "remote vpn 1194\nstatus st.log\nlog x.log\n",
        Import::Stripped,
        Guest::Refused,
    ),
    (
        "remote vpn 1194\nPLUGIN /tmp/evil.so\n",
        Import::Refused,
        Guest::Refused,
    ),
    (
        "remote vpn 1194\n\"plugin\" /tmp/evil.so\n",
        Import::Refused,
        Guest::Refused,
    ),
    ("remote vpn 1194\ndns-updown /bin/sh\n", Import::Refused, Guest::Refused),
    (
        "remote vpn 1194\n\\dns-updown /bin/sh\n",
        Import::Refused,
        Guest::Refused,
    ),
    (
        "remote vpn 1194\n--tls-verify /bin/sh\n",
        Import::Refused,
        Guest::Refused,
    ),
    (
        "<connection>\ntls-verify /bin/sh\n</connection>\n",
        Import::Refused,
        Guest::Refused,
    ),
    ("remote vpn 1194\nmanagement-client\n", Import::Refused, Guest::Refused),
    (
        "remote vpn 1194\nproviders /tmp/evil.so\n",
        Import::Refused,
        Guest::Refused,
    ),
    (
        "remote vpn 1194\naskpass /etc/shadow\n",
        Import::Refused,
        Guest::Refused,
    ),
    ("remote vpn 1194\naskpass\n", Import::Refused, Guest::Refused),
    ("remote vpn 1194\nca /etc/passwd\n", Import::Refused, Guest::Refused),
    (
        "remote vpn 1194\npkcs12 /var/lib/x.p12\n",
        Import::Refused,
        Guest::Refused,
    ),
    (
        "remote vpn 1194\nhttp-proxy-user-pass /etc/passwd\n",
        Import::Refused,
        Guest::Refused,
    ),
    (
        "remote vpn 1194\nhttp-proxy proxy.example 8080\n",
        Import::Kept,
        Guest::Accepted,
    ),
    (
        "remote vpn 1194\nhttp-proxy proxy.example 8080 auto\n",
        Import::Kept,
        Guest::Accepted,
    ),
    (
        "remote vpn 1194\nhttp-proxy proxy.example 8080 auto-nct\n",
        Import::Kept,
        Guest::Accepted,
    ),
    (
        "remote vpn 1194\nhttp-proxy proxy.example 8080 auth.txt basic\n",
        Import::Refused,
        Guest::Refused,
    ),
    (
        "remote vpn 1194\nhttp-proxy proxy.example 8080 stdin\n",
        Import::Refused,
        Guest::Refused,
    ),
    (
        "remote vpn 1194\nsocks-proxy proxy.example 1080\n",
        Import::Kept,
        Guest::Accepted,
    ),
    (
        "remote vpn 1194\nsocks-proxy proxy.example 1080 auth.txt\n",
        Import::Refused,
        Guest::Refused,
    ),
    ("remote vpn 1194\nsecret static.key\n", Import::Refused, Guest::Refused),
    ("remote vpn 1194\n<ca>\nunclosed\n", Import::Refused, Guest::Refused),
    ("remote vpn 1194\nremote \"x 1\n", Import::Refused, Guest::Refused),
    // A block with a name of its own keeps its contents to itself.
    (
        "remote vpn 1194\n<peer-fingerprint>\nAA:BB\n</peer-fingerprint>\n",
        Import::Kept,
        Guest::Accepted,
    ),
    (
        "remote vpn 1194\n<up>\n/bin/sh\n</up>\n",
        Import::Refused,
        Guest::Refused,
    ),
    // OpenVPN ends each of these blocks before the directive it hides.
    (
        "<ca>\nA\n</ca>x\nplugin /x.so\n</ca>\n",
        Import::Refused,
        Guest::Refused,
    ),
    (
        "<ca>\nA\n</CA>\n<key>\n</ca>\nplugin /x.so\n</key>\n",
        Import::Refused,
        Guest::Refused,
    ),
    (
        "<ca> # x\n<key>\n</ca>\nplugin /x.so\n</key>\n",
        Import::Refused,
        Guest::Refused,
    ),
    (
        "--<ca>\n<key>\n</ca>\nplugin /x.so\n</key>\n",
        Import::Refused,
        Guest::Refused,
    ),
    (
        "<connection>\n<ca>\n</connection>\nplugin /x.so\n</ca>\n",
        Import::Refused,
        Guest::Refused,
    ),
    // And reads two words in each of these.
    ("\"plugin\"/x.so\n", Import::Refused, Guest::Refused),
    ("'plugin'\"/x.so\"\n", Import::Refused, Guest::Refused),
    // It skips an escaped space between words, so each of these is the
    // directive that follows it.
    ("remote vpn 1194\n\\ plugin /x.so\n", Import::Refused, Guest::Refused),
    (
        "remote vpn 1194\n \\\t\\ tls-verify /bin/sh\n",
        Import::Refused,
        Guest::Refused,
    ),
    (
        "remote vpn 1194\n\\ script-security 2\n",
        Import::Stripped,
        Guest::Refused,
    ),
    (
        "remote vpn 1194\n\\ <up>\n/bin/sh\n</up>\n",
        Import::Refused,
        Guest::Refused,
    ),
    // It stops at a backslash before any other character, so the block these
    // checks would see is not one for it.
    (
        "remote vpn 1194\n\\script-security 3\n",
        Import::Refused,
        Guest::Refused,
    ),
    (
        "remote vpn 1194\n\\<ca>\nplugin /x.so\n</ca>\n",
        Import::Refused,
        Guest::Refused,
    ),
    ("remote vpn 1194\nremote b 1 udp\\\n", Import::Refused, Guest::Refused),
    // And it ends a line at a NUL byte.
    ("remote vpn 1194\ndaemon\0\n", Import::Refused, Guest::Refused),
    (
        "remote vpn 1194\n<ca>\nA\0\n</ca>\n",
        Import::Refused,
        Guest::Refused,
    ),
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_vm_follows_the_cases() {
        for (profile, _, guest) in CASES {
            let r = check_guest(profile);
            match guest {
                Guest::Accepted => assert!(r.is_ok(), "{profile:?}: {r:?}"),
                Guest::Refused => assert!(r.is_err(), "{profile:?}"),
            }
        }
    }

    #[test]
    fn files_the_host_writes() {
        assert!(check_guest("remote vpn 1194\nauth-user-pass auth.txt\n").is_ok());
        assert!(check_guest("remote vpn 1194\nauth-user-pass\n").is_ok());
        assert!(check_guest("remote vpn 1194\naskpass key-pass.txt\n").is_ok());
        assert_eq!(
            check_guest("remote vpn 1194\nauth-user-pass /etc/shadow\n"),
            Err(Violation::OwnFile("auth-user-pass".into(), "/etc/shadow".into()))
        );
    }

    #[test]
    fn every_listed_directive_is_refused_in_the_vm() {
        for d in FORBIDDEN.iter().chain(STRIPPED) {
            let profile = format!("remote vpn 1194\n{d} x\n");
            assert!(check_guest(&profile).is_err(), "{d}");
        }
        for d in OPAQUE_TAGS {
            assert!(check_guest(&format!("{d} file.pem\n")).is_err(), "{d}");
            assert!(check_guest(&format!("{d} [inline]\n<{d}>\nX\n</{d}>\n")).is_ok(), "{d}");
        }
    }

    #[test]
    fn proxy_auth_files_and_secret() {
        assert!(INLINE.contains(&"secret"));
        assert!(check_guest("remote vpn 1194\nhttp-proxy host 8080\n").is_ok());
        assert!(check_guest("remote vpn 1194\nhttp-proxy host 8080 auto\n").is_ok());
        assert!(check_guest("remote vpn 1194\nhttp-proxy host 8080 AUTO-NCT\n").is_ok());
        assert_eq!(
            check_guest("remote vpn 1194\nhttp-proxy host 8080 auth.txt basic\n"),
            Err(Violation::Forbidden("http-proxy".into()))
        );
        assert_eq!(
            check_guest("remote vpn 1194\nhttp-proxy host 8080 stdin\n"),
            Err(Violation::Forbidden("http-proxy".into()))
        );
        assert!(check_guest("remote vpn 1194\nsocks-proxy host 1080\n").is_ok());
        assert_eq!(
            check_guest("remote vpn 1194\nsocks-proxy host 1080 auth.txt\n"),
            Err(Violation::Forbidden("socks-proxy".into()))
        );
        assert_eq!(
            check_guest("remote vpn 1194\nsecret static.key\n"),
            Err(Violation::OutsideFile("secret".into()))
        );
        assert!(check_guest("remote vpn 1194\n<secret>\nKEY\n</secret>\n").is_ok());
    }

    /// What depends on how much of a line OpenVPN reads at once.
    #[test]
    fn long_lines_and_byte_order_mark() {
        let long = "A".repeat(255);
        assert!(check_guest(&format!("<pkcs12>\n{long}\n</pkcs12>\n")).is_ok());
        assert!(check_guest(&format!("<ca>\n{long}</ca>\nplugin /x.so\n</ca>\n")).is_err());
        assert_eq!(
            check_guest(&format!("# {long}\n")),
            Err(Violation::LongLine),
            "OpenVPN refuses it as well"
        );
        assert!(check_guest("\u{feff}client\n").is_ok());
        assert_eq!(
            check_guest("\u{feff}plugin /x.so\n"),
            Err(Violation::Forbidden("plugin".into()))
        );
    }

    #[test]
    fn tokens() {
        assert_eq!(
            tokenize("remote \"a b\" 'c d' e\\ f # x").unwrap(),
            ["remote", "a b", "c d", "e f"]
        );
        assert_eq!(
            tokenize("\"up\"/bin/x 'a''b'c").unwrap(),
            ["up", "/bin/x", "a", "b", "c"]
        );
        assert_eq!(tokenize("it's \"\"").unwrap(), ["it's", ""]);
        assert_eq!(tokenize("  ; comment").unwrap(), Vec::<String>::new());
        assert_eq!(tokenize("ca 'x").unwrap_err(), Violation::UnclosedQuote);
        assert_eq!(directive(&tokenize("--Remote a").unwrap()).as_deref(), Some("remote"));
    }

    /// Lines with the words OpenVPN 2.6.19 (the one of the VM's image) makes
    /// of them, taken from running it; `None` where it stops with an error.
    #[test]
    fn words_as_openvpn_makes_them() {
        let table: &[(&str, Option<&[&str]>)] = &[
            (r"\ plugin x", Some(&["plugin", "x"])),
            ("\\\tplugin", Some(&["plugin"])),
            (r"\ \ plugin", Some(&["plugin"])),
            (r"plugin\ x y", Some(&["plugin x", "y"])),
            (r#"\"plugin"#, Some(&["\"plugin"])),
            (r"\'plugin", None),
            (r"\plugin", None),
            (r"\<ca>", None),
            (r"\#plugin", Some(&[])),
            (r"\;plugin", Some(&[])),
            (r#""plugin"x"#, Some(&["plugin", "x"])),
            (r"plugin \", Some(&["plugin"])),
            (r"plug\\in", Some(&[r"plug\in"])),
            (r"'plug\in'", Some(&[r"plug\in"])),
            (r#""plug\"in""#, Some(&["plug\"in"])),
            (r#""plug\in""#, None),
            (r#"echo a"b c"d"#, Some(&["echo", "a\"b", "c\"d"])),
            (
                r#"echo "a b"c 'd e'f g\ h"#,
                Some(&["echo", "a b", "c", "d e", "f", "g h"]),
            ),
            (r#""" plugin"#, Some(&["", "plugin"])),
            ("plugin\u{b}x", Some(&["plugin", "x"])),
            ("plugin\u{a0}x", Some(&["plugin\u{a0}x"])),
            ("echo a#b ;c", Some(&["echo", "a#b"])),
            (r"echo 'a\'", Some(&["echo", r"a\"])),
            (r#"echo "a\ b" c\"d"#, Some(&["echo", "a b", "c\"d"])),
        ];
        for (line, words) in table {
            let got = tokenize(line).ok();
            let want = words.map(|w| w.iter().map(|w| w.to_string()).collect::<Vec<_>>());
            assert_eq!(got, want, "{line:?}");
        }
        // OpenVPN takes the line break into the word; no profile needs it.
        assert_eq!(tokenize(r"plugin\"), Err(Violation::BadBackslash));
        assert_eq!(tokenize("daemon\0"), Err(Violation::Nul));
        assert_eq!(
            check_guest("remote vpn 1194\n\\ plugin /x.so\n"),
            Err(Violation::Forbidden("plugin".into()))
        );
    }
}
