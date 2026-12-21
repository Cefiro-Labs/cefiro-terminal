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
}

impl Violation {
    pub fn message(&self) -> String {
        match self {
            Violation::Forbidden(d) => msg!("OpenVPN directive not allowed for security: {d}"),
            Violation::OutsideFile(d) => msg!("{d} with an outside path isn't allowed"),
            Violation::OwnFile(d, arg) => msg!("{d} with an outside path isn't allowed: {arg}"),
            Violation::UnclosedTag(t) => msg!("unclosed inline tag in OpenVPN: {t}"),
            Violation::UnclosedQuote => msg!("unclosed quote in OpenVPN config"),
        }
    }
}

impl std::fmt::Display for Violation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message())
    }
}

/// Tokenizes one configuration line as OpenVPN does: single and double
/// quotes, backslash escapes, and `#`/`;` comments.
pub fn tokenize(line: &str) -> Result<Vec<String>, Violation> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut in_token = false;
    let mut quote: Option<char> = None;
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        if let Some(q) = quote {
            if c == '\\' && q == '"' {
                if let Some(next) = chars.next() {
                    cur.push(next);
                }
            } else if c == q {
                quote = None;
            } else {
                cur.push(c);
            }
            continue;
        }
        match c {
            '#' | ';' if !in_token => break,
            '"' | '\'' => {
                quote = Some(c);
                in_token = true;
            }
            '\\' => {
                in_token = true;
                if let Some(next) = chars.next() {
                    cur.push(next);
                }
            }
            c if c.is_whitespace() => {
                if in_token {
                    tokens.push(std::mem::take(&mut cur));
                    in_token = false;
                }
            }
            _ => {
                in_token = true;
                cur.push(c);
            }
        }
    }
    if quote.is_some() {
        return Err(Violation::UnclosedQuote);
    }
    if in_token {
        tokens.push(cur);
    }
    Ok(tokens)
}

/// The directive of a tokenized line, without leading dashes, in lower case.
pub fn directive(tokens: &[String]) -> Option<String> {
    tokens.first().map(|w| w.trim_start_matches('-').to_ascii_lowercase())
}

/// The inline block a line opens (`<ca>` → `ca`), if it opens one.
pub fn opens_tag(trimmed: &str) -> Option<String> {
    let inner = trimmed.strip_prefix('<')?.strip_suffix('>')?;
    let lower = inner.to_ascii_lowercase();
    OPAQUE_TAGS.contains(&lower.as_str()).then_some(lower)
}

/// Whether a line opens or closes a `<connection>` block, whose directives
/// are checked like any other.
pub fn is_connection_tag(trimmed: &str) -> bool {
    trimmed.eq_ignore_ascii_case("<connection>") || trimmed.eq_ignore_ascii_case("</connection>")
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
    for raw in config.lines() {
        let trimmed = raw.trim();
        if let Some(tag) = &in_tag {
            if trimmed.eq_ignore_ascii_case(&format!("</{tag}>")) {
                in_tag = None;
            }
            continue;
        }
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }
        if let Some(tag) = opens_tag(trimmed) {
            in_tag = Some(tag);
            continue;
        }
        if is_connection_tag(trimmed) {
            continue;
        }
        let tokens = tokenize(raw)?;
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
        "remote vpn 1194\n\\script-security 3\n",
        Import::Stripped,
        Guest::Refused,
    ),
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

    #[test]
    fn tokens() {
        assert_eq!(
            tokenize("remote \"a b\" 'c d' e\\ f # x").unwrap(),
            ["remote", "a b", "c d", "e f"]
        );
        assert_eq!(tokenize("  ; comment").unwrap(), Vec::<String>::new());
        assert_eq!(tokenize("ca 'x").unwrap_err(), Violation::UnclosedQuote);
        assert_eq!(directive(&tokenize("--Remote a").unwrap()).as_deref(), Some("remote"));
    }
}
