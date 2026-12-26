//! Fits the terminal of a machine reached over a serial line to the pane.
//!
//! A serial line carries text and nothing else: the size of the pane never
//! reaches the machine, whose programs keep drawing for 80×24. The only way
//! to tell it is typing `stty rows R cols C` in its shell. This module decides
//! when that is safe, from what is on the screen: only at an empty shell
//! prompt it recognises (`user@host:~$ `, `[user@host ~]# `…), never at a
//! login or password prompt, in an editor, a bootloader, a database client or
//! after something typed. When in doubt nothing is typed: a prompt is read
//! whole, from the start of the line to the cursor, or not at all, so one
//! this module doesn't know stays as it is, whatever is typed after it.
//! [`Session::fit_serial_guest`](crate::session::Session::fit_serial_guest)
//! uses it and `TerminalView` calls that once the pane goes quiet.

use std::collections::HashMap;
use std::sync::LazyLock;
use std::time::Duration;

use regex::Regex;

use crate::session::GridSize;

/// How long the pane has to be quiet (no output, keys or resizes) first.
pub const QUIET: Duration = Duration::from_millis(500);

/// Width of a serial terminal nobody has told its size.
const DEFAULT_COLS: u16 = 80;

/// The prompts recognised, with the host as their first group. Each is the
/// whole line: a user, a host, a folder and the sign, with one blank after
/// it. The folder is made of names: it has no blank, no `>` and no other
/// character a shell gives a meaning to. So a prompt followed by something
/// typed is not one, whether the prompt is known (`user@host:~$ echo 5$ `)
/// or not (`user@host:~> rm -r build # `); the unknown one alone isn't
/// either, and a folder with a blank in its name waits for the next one.
/// Neither are the ones with nothing after the host (`admin@router# `):
/// network equipment uses them, and has no `stty`.
static PROMPTS: LazyLock<Vec<Regex>> = LazyLock::new(|| {
    // `(venv) ` before the prompt itself.
    const START: &str = r"^(?:\([\w.-]{1,40}\) )?";
    // A user or a host.
    let name = r"[\w.-]+";
    // A character of a folder's name.
    let seg = r"[\w.+@,=-]";
    // A folder: `~`, `/`, `~/src`, `/etc/nginx`, `~ana/src`. Not `//host/…`.
    let dir = format!(r"(?:/|~{seg}*(?:/{seg}+)*|(?:/{seg}+)+)");
    // The branch that git adds, the blank some put before the sign, the
    // sign and its blank.
    let end = r"(?: \([\w./+=-]{1,80}\))? ?[$#%] $";
    [
        // RHEL, Fedora, Arch: `[user@host ~]$ `, also with the folder's name alone.
        format!(r"\[{name}@({name}) (?:{dir}|{seg}+)\][$#%] $"),
        // Debian, Ubuntu, OpenWrt, FreeBSD's root: `user@host:~$ `
        format!(r"{name}@({name}):{dir}{end}"),
        // zsh on macOS and others: `user@host ~ % `
        format!(r"{name}@({name}) {dir}{end}"),
        // Alpine, openSUSE: `host:~# `
        format!(r"({name}):{dir}{end}"),
        // TrueNAS: `root@truenas[~]# `
        format!(r"{name}@({name})\[{dir}\][$#%] $"),
    ]
    .iter()
    .map(|p| Regex::new(&format!("{START}{p}")).expect("fixed pattern"))
    .collect()
});

/// Host named by a shell prompt with nothing typed after it. `before` is the
/// cursor's line up to the cursor.
pub fn prompt_host(before: &str) -> Option<&str> {
    PROMPTS
        .iter()
        .find_map(|p| p.captures(before))
        .and_then(|c| c.get(1))
        .map(|m| m.as_str())
}

/// A login prompt: whoever signs in may find a machine that has restarted.
pub fn is_login(before: &str) -> bool {
    before.trim_end().to_ascii_lowercase().ends_with("login:")
}

/// The sizes already typed on this connection, by host: a shell inside
/// another (`ssh`, a container) has its own terminal.
#[derive(Default)]
pub struct Fitted {
    epoch: u64,
    hosts: HashMap<String, GridSize>,
}

impl Fitted {
    /// What to type for the cursor's line `before`, if anything. Each size is
    /// typed once per host, whether the machine understands it or not.
    pub fn next(&mut self, epoch: u64, before: &str, size: GridSize) -> Option<Vec<u8>> {
        if std::mem::replace(&mut self.epoch, epoch) != epoch || is_login(before) || self.hosts.len() > 64 {
            self.hosts.clear();
        }
        let host = prompt_host(before)?;
        let last = self.hosts.get(host).copied();
        if last == Some(size) {
            return None;
        }
        self.hosts.insert(host.to_string(), size);
        let width = last.map_or(DEFAULT_COLS, |l| l.cols).min(size.cols);
        Some(command(size, before.chars().count(), width))
    }
}

/// The space keeps it out of the history of shells that ignore such lines,
/// and the `printf` takes the typed line off the screen: the next prompt is
/// drawn in its place. Only after a `stty` that worked: the error of one that
/// didn't is on the row the `printf` would clear, and the command would stay
/// without it. Not when the line wraps, where one row is not all.
fn command(size: GridSize, prompt: usize, width: u16) -> Vec<u8> {
    let stty = format!(" {}", size.guest_resize_command());
    let tidy = format!("{stty}&&printf '\\033[A\\033[J'");
    let fits = prompt + tidy.len() < usize::from(width);
    format!("{}\r", if fits { tidy } else { stty }).into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    const SIZE: GridSize = GridSize { cols: 112, rows: 35 };

    #[test]
    fn known_prompts() {
        for (line, host) in [
            ("[root@lb ~]# ", "lb"),
            ("[ana@web-1.lan /etc/nginx]$ ", "web-1.lan"),
            ("root@truenas:~# ", "truenas"),
            ("ana@web:~/src (main)$ ", "web"),
            ("(venv) ana@web:~$ ", "web"),
            ("root@OpenWrt:/# ", "OpenWrt"),
            ("root@bsd:~ # ", "bsd"),
            ("ana@mac ~ % ", "mac"),
            ("alpine:~# ", "alpine"),
            ("suse:~ # ", "suse"),
            ("root@truenas[~]# ", "truenas"),
            ("root@truenas[/mnt/tank/apps]# ", "truenas"),
            // Folders, as the shells write them.
            ("[ana@web nginx]$ ", "web"),
            ("[root@lb /]# ", "lb"),
            ("ana@web:/# ", "web"),
            ("ana@web:~/src/my-app_2.0 (feature/x-1)$ ", "web"),
            ("ana@web:~ana/Música$ ", "web"),
            ("root@web:/etc/systemd/system/getty@tty1.service.d# ", "web"),
            ("root@web:/lost+found # ", "web"),
            ("root@host /etc# ", "host"),
            ("(venv) alpine:/srv/app# ", "alpine"),
        ] {
            assert_eq!(prompt_host(line), Some(host), "{line:?}");
        }
    }

    #[test]
    fn nothing_is_typed_anywhere_else() {
        for line in [
            "",
            " ",
            "$ ",
            "# ",
            "> ",
            "lb login: ",
            "Password: ",
            "[sudo] password for ana: ",
            "ana@web's password: ",
            "grub> ",
            "grub rescue> ",
            "=> ",
            "Shell> ",
            "mysql> ",
            "postgres=# ",
            ">>> ",
            ":",
            "(reverse-i-search)`': ",
            // Network equipment.
            "router# ",
            "router(config)# ",
            "admin@srx# ",
            "admin@srx> ",
            "[admin@MikroTik] > ",
            // Something typed, or the cursor not right after the prompt.
            "ana@web:~$ ls",
            "ana@web:~$ rm -r ",
            "ana@web:~$ echo 5$ ",
            "ana@web:~$ echo root@db:~# ",
            "[root@lb ~]# echo [root@lb ~]# ",
            "ana@web:~$",
            "ana@web:~$  ",
            "root@truenas[~]# ls # ",
            "(venv) ana@web:~$ (venv) ana@web:~$ ",
            // Prompts with another ending: alone, and with something typed
            // that ends like the ones above.
            "ana@suse:~> ",
            "ana@host ~> ",
            "ana@web:~/src ❯ ",
            "ana@suse:~> rm -rf build # ",
            "ana@suse:~> echo 50% ",
            "ana@suse:~> echo $ ",
            "ana@host ~> make clean # ",
            "ana@host ~/src> ls # ",
            "ana@web:~/src ❯ git commit -m wip # ",
            "ana@web:~/src (main) ❯ git status # ",
            "ana@mac ~ ❯ make # ",
            "ana@web:~λ echo # ",
            "ana@web:~>x# ",
            "suse:~> echo # ",
            "alpine:~ > x # ",
            "root@truenas[~]> ls # ",
            "[ana@web ~]> echo [x]# ",
            "[ana@web ~ > echo x]$ ",
            // A folder with a blank, or a branch with more than its name:
            // they could as well be something typed.
            "ana@web:~/my folder$ ",
            "[ana@web my folder]$ ",
            "ana@web:~/src (main *)$ ",
            "ana@web:~/src (main) (x)$ ",
            // Characters of a command, not of a folder.
            "ana@web:~/a;b$ ",
            "ana@web:~/a|b# ",
            "ana@web:~/a&b# ",
            "ana@web:~/$(x)# ",
            "ana@web:~/`x`# ",
            "ana@web:~/a\\b$ ",
            "ana@web:~/a'b$ ",
            "ana@web:~/a\"b$ ",
            "ana@web:~/a*$ ",
            "ana@web:~/a<b$ ",
            "ana@web:~/{a}$ ",
            "ana@web:~/a!b$ ",
            // Output that mentions one, or that only looks like one.
            "Last seen: ana@web:~$ ",
            "https://example.com/file 45% ",
            "https://example.com/file% ",
            "ana@web://srv# ",
            "ana@web:/srv//www# ",
            "ana@web:/srv/# ",
            "sda1:/mnt 45% ",
            "/dev/sda1:/mnt# ",
        ] {
            assert_eq!(prompt_host(line), None, "{line:?}");
        }
    }

    /// Whatever is typed after a prompt, and however it ends, the line is no
    /// longer one: nothing is appended to a command, and no Return pressed.
    #[test]
    fn a_prompt_with_anything_typed_is_not_one() {
        let prompts = [
            "[root@lb ~]# ",
            "root@truenas:~# ",
            "ana@web:~/src (main)$ ",
            "(venv) ana@web:~$ ",
            "root@bsd:~ # ",
            "ana@mac ~ % ",
            "alpine:~# ",
            "suse:~ # ",
            "root@truenas[~]# ",
            // And the ones that are not recognised.
            "ana@suse:~> ",
            "ana@host ~> ",
            "ana@web:~/src ❯ ",
            "> ",
            "",
        ];
        let typed = [
            "l",
            "ls",
            "ls ",
            "rm -rf build",
            "rm -rf build # ",
            "rm -rf build #",
            "echo 50% ",
            "echo $ ",
            "echo 5$ ",
            "x# ",
            "(x)# ",
            "~# ",
            "/# ",
            "~/src$ ",
            "# ",
            "$ ",
            "% ",
            " ",
            " # ",
            "ssh root@db # ",
            "cd /srv # ",
            "git commit -m wip # ",
        ];
        for prompt in prompts {
            for text in typed {
                let line = format!("{prompt}{text}");
                assert_eq!(prompt_host(&line), None, "{line:?}");
            }
        }
    }

    #[test]
    fn each_size_is_typed_once_per_host_and_connection() {
        let mut f = Fitted::default();
        let lb = "[root@lb ~]# ";
        assert_eq!(
            f.next(1, lb, SIZE).unwrap(),
            b" stty rows 35 cols 112&&printf '\\033[A\\033[J'\r"
        );
        assert!(f.next(1, lb, SIZE).is_none());
        assert!(f.next(1, "[root@lb /etc]# ", SIZE).is_none());
        // Another host inside, and back.
        assert!(f.next(1, "root@db:~# ", SIZE).is_some());
        assert!(f.next(1, lb, SIZE).is_none());
        // The pane changed, the machine restarted, the link reconnected.
        let other = GridSize { cols: 90, rows: 20 };
        assert!(f.next(1, lb, other).is_some());
        assert!(f.next(1, "lb login: ", other).is_none());
        assert!(f.next(1, lb, other).is_some());
        assert!(f.next(2, lb, other).is_some());
        assert!(f.next(2, lb, other).is_none());
    }

    #[test]
    fn a_line_that_wraps_is_left_on_screen() {
        let long = format!("ana@web:~/{}$ ", "a".repeat(40));
        assert_eq!(
            Fitted::default().next(1, &long, SIZE).unwrap(),
            b" stty rows 35 cols 112\r"
        );
        let narrow = GridSize { cols: 50, rows: 35 };
        assert_eq!(
            Fitted::default().next(1, "ana@web:~$ ", narrow).unwrap(),
            b" stty rows 35 cols 50\r"
        );
    }

    struct NoResize;
    impl crate::session::Resizer for NoResize {
        fn resize(&self, _: GridSize, _: u16, _: u16) {}
    }

    /// A shell on a PTY that stays at 80×24, as at the end of a serial line.
    fn guest(shell: &str, args: &[&str]) -> (crate::session::Session, Box<dyn portable_pty::Child + Send + Sync>) {
        let pty = portable_pty::native_pty_system()
            .openpty(portable_pty::PtySize {
                rows: 24,
                cols: 80,
                pixel_width: 0,
                pixel_height: 0,
            })
            .unwrap();
        let mut cmd = portable_pty::CommandBuilder::new(shell);
        cmd.args(args);
        cmd.env("TERM", "xterm-256color");
        cmd.env("PS1", "[ana@vm /tmp]$ ");
        let child = pty.slave.spawn_command(cmd).unwrap();
        let session = crate::session::Session::from_streams(
            GridSize { cols: 80, rows: 24 },
            pty.master.try_clone_reader().unwrap(),
            pty.master.take_writer().unwrap(),
            Box::new(NoResize),
        );
        session.link.set_serial_line(true);
        crate::session::set_link(&session.link, crate::session::LINK_UP);
        (session, child)
    }

    fn quiet(s: &crate::session::Session) {
        let mut seen = s.activity();
        loop {
            std::thread::sleep(QUIET / 2);
            if std::mem::replace(&mut seen, s.activity()) == seen {
                return;
            }
        }
    }

    /// What the guest answers to `stty size`, asked in its shell.
    fn guest_size(s: &crate::session::Session) -> String {
        s.write(&b"clear; stty size\r"[..]);
        quiet(s);
        let t = s.term.lock().unwrap();
        t.viewport_row_chars(0)
            .iter()
            .map(|(_, c)| *c)
            .collect::<String>()
            .trim()
            .to_string()
    }

    fn follows_the_pane(shell: &str, args: &[&str]) {
        let (mut s, mut child) = guest(shell, args);
        s.resize(SIZE, 9, 18);
        quiet(&s);
        assert!(s.fit_serial_guest(), "{shell}: first prompt");
        quiet(&s);
        // The command is off the screen, with one prompt left.
        let screen: String = {
            let t = s.term.lock().unwrap();
            (0..SIZE.rows)
                .flat_map(|r| t.viewport_row_chars(r))
                .map(|(_, c)| c)
                .collect()
        };
        assert!(!screen.contains("stty"), "{shell}: {screen}");
        assert_eq!(screen.matches("ana@vm").count(), 1, "{shell}: {screen}");
        assert!(!s.fit_serial_guest(), "{shell}: typed twice");
        assert_eq!(guest_size(&s), "35 112", "{shell}");

        // Not over a command being typed: once it is gone.
        s.resize(GridSize { cols: 90, rows: 20 }, 9, 18);
        s.write(&b"echo half"[..]);
        quiet(&s);
        assert!(!s.fit_serial_guest(), "{shell}: over a typed command");
        s.write(&b"\x15"[..]);
        quiet(&s);
        assert!(s.fit_serial_guest(), "{shell}: line cleared");
        quiet(&s);
        assert_eq!(guest_size(&s), "20 90", "{shell}");

        // Not inside a full-screen program: when it ends.
        s.write(&b"tput smcup; printf \"$PS1\"; read x; tput rmcup\r"[..]);
        quiet(&s);
        s.resize(SIZE, 9, 18);
        quiet(&s);
        assert!(!s.fit_serial_guest(), "{shell}: in a full-screen program");
        s.write(&b"\r"[..]);
        quiet(&s);
        assert!(s.fit_serial_guest(), "{shell}: program closed");
        quiet(&s);
        assert_eq!(guest_size(&s), "35 112", "{shell}");

        // A `stty` that fails keeps its error on screen, under the command.
        s.write(&b"stty() { echo no-stty; return 1; }\r"[..]);
        quiet(&s);
        s.resize(GridSize { cols: 100, rows: 30 }, 9, 18);
        quiet(&s);
        assert!(s.fit_serial_guest(), "{shell}: with a stty that fails");
        quiet(&s);
        let screen = s.screen_text();
        assert!(
            screen.contains("stty rows 30 cols 100&&printf") && screen.contains("\nno-stty"),
            "{shell}: {screen}"
        );

        // Any other kind of session is left alone.
        s.link.set_serial_line(false);
        s.resize(GridSize { cols: 90, rows: 20 }, 9, 18);
        assert!(!s.fit_serial_guest());
        drop(s);
        let _ = child.kill();
        let _ = child.wait();
    }

    #[test]
    fn bash_follows_the_pane() {
        follows_the_pane("/bin/bash", &["--noprofile", "--norc"]);
    }

    #[test]
    fn zsh_follows_the_pane() {
        follows_the_pane("/bin/zsh", &["-f"]);
    }
}
