//! Regression probes for Cefiro Terminal 0.4.1. All fixtures are local.
use crate::sftp_panel::{self, OnExists, SftpSession, XferOpts};
use crate::term_options::{AnsiStripper, SessionLog};
use russh_sftp::protocol::*;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        let path = std::env::temp_dir().join(crate::profiles::new_id("cefiro-check"));
        std::fs::create_dir(&path).unwrap();
        Self(path)
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[derive(Default)]
struct TransferServer {
    removed: Arc<Mutex<Vec<String>>>,
}

fn ok(id: u32) -> Status {
    Status {
        id,
        status_code: StatusCode::Ok,
        error_message: "Ok".into(),
        language_tag: "en".into(),
    }
}

impl russh_sftp::server::Handler for TransferServer {
    type Error = StatusCode;
    fn unimplemented(&self) -> Self::Error {
        StatusCode::OpUnsupported
    }
    async fn open(
        &mut self,
        id: u32,
        file: SftpString,
        _flags: OpenFlags,
        _attrs: FileAttributes,
    ) -> Result<Handle, Self::Error> {
        if file == "gone" {
            return Err(StatusCode::NoSuchFile);
        }
        Ok(Handle {
            id,
            handle: file.into(),
        })
    }
    async fn lstat(&mut self, id: u32, _path: SftpString) -> Result<Attrs, Self::Error> {
        Ok(Attrs {
            id,
            attrs: FileAttributes::empty(),
        })
    }
    async fn stat(&mut self, id: u32, path: SftpString) -> Result<Attrs, Self::Error> {
        if path != "short" {
            return Err(StatusCode::NoSuchFile);
        }
        Ok(Attrs {
            id,
            attrs: FileAttributes {
                size: Some(100),
                ..FileAttributes::empty()
            },
        })
    }
    async fn read(&mut self, _: u32, _handle: SftpHandle, _offset: u64, _len: u32) -> Result<Data, Self::Error> {
        Err(StatusCode::Eof)
    }
    async fn write(
        &mut self,
        id: u32,
        _handle: SftpHandle,
        _offset: u64,
        _data: Vec<u8>,
    ) -> Result<Status, Self::Error> {
        Ok(ok(id))
    }
    async fn close(&mut self, id: u32, _handle: SftpHandle) -> Result<Status, Self::Error> {
        Ok(ok(id))
    }
    async fn rename(&mut self, _id: u32, _from: SftpString, _to: SftpString) -> Result<Status, Self::Error> {
        Err(StatusCode::PermissionDenied)
    }
    async fn remove(&mut self, id: u32, file: SftpString) -> Result<Status, Self::Error> {
        self.removed.lock().unwrap().push(file.to_string());
        Ok(ok(id))
    }
}
async fn connection(server: TransferServer) -> SftpSession {
    let listen = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client = tokio::net::TcpStream::connect(listen.local_addr().unwrap())
        .await
        .unwrap();
    let (stream, _) = listen.accept().await.unwrap();
    russh_sftp::server::run(stream, server).await;
    SftpSession::new(client).await.unwrap()
}

#[tokio::test]
async fn failed_open_preserves_local_file() {
    let dir = Fixture::new();
    let file = dir.0.join("original.txt");
    std::fs::write(&file, b"original").unwrap();
    let sftp = connection(Default::default()).await;
    let x = XferOpts {
        on_exists: OnExists::Overwrite,
        ..Default::default()
    };
    let result = sftp_panel::download_file(&sftp, "gone".into(), &file, &Default::default(), &x, |_| {}).await;
    assert!(result.is_err());
    assert_eq!(std::fs::read(&file).ok(), Some(b"original".to_vec()), "{result:?}");
}

#[tokio::test]
async fn failed_rename_preserves_remote_file() {
    let dir = Fixture::new();
    let file = dir.0.join("new.txt");
    std::fs::write(&file, b"replacement").unwrap();
    let server = TransferServer::default();
    let removed = server.removed.clone();
    let sftp = connection(server).await;
    let x = XferOpts {
        on_exists: OnExists::Overwrite,
        ..Default::default()
    };
    let result = sftp_panel::upload_file(&sftp, &file, "original".into(), &Default::default(), &x, |_| {}).await;
    assert!(result.is_err());
    let deleted = removed.lock().unwrap().clone();
    assert_eq!(deleted.len(), 1);
    assert!(deleted[0].starts_with(".cefiro-terminal-part-"));
    assert!(
        !deleted.iter().any(|name| name == "original"),
        "{result:?}, REMOVE requests {deleted:?}"
    );
}

#[tokio::test]
async fn early_eof_and_changed_checkout_preserve_the_originals() {
    let dir = Fixture::new();
    let file = dir.0.join("original.txt");
    std::fs::write(&file, b"local edit").unwrap();
    let server = TransferServer::default();
    let removed = server.removed.clone();
    let sftp = connection(server).await;
    let x = XferOpts {
        on_exists: OnExists::Overwrite,
        expected: Some((Some(42), Some(8))),
        ..Default::default()
    };
    assert!(
        sftp_panel::download_file(&sftp, "short".into(), &file, &Default::default(), &x, |_| {})
            .await
            .is_err()
    );
    assert_eq!(std::fs::read(&file).unwrap(), b"local edit");
    assert_eq!(std::fs::read_dir(&dir.0).unwrap().count(), 1);
    let mut sent = 0;
    assert!(
        sftp_panel::upload_file(&sftp, &file, "edited".into(), &Default::default(), &x, |n| sent += n)
            .await
            .is_err()
    );
    assert_eq!(sent, 0);
    assert!(removed.lock().unwrap().is_empty());
}

#[test]
fn separate_session_logs() {
    let dir = Fixture::new();
    let mut paths = std::collections::HashSet::new();
    for _ in 0..3 {
        let mut log = SessionLog::create(&dir.0, "web").unwrap();
        log.write(b"hello").unwrap();
        assert!(paths.insert(log.path.clone()), "reused {:?}", log.path.file_name());
    }
}

#[test]
fn backspace_keeps_utf8_valid() {
    let bytes = AnsiStripper::default().feed("café\u{8}e".as_bytes());
    assert_eq!(String::from_utf8(bytes).as_deref().ok(), Some("cafe"));
}

#[test]
fn prompt_survives_large_read() {
    let steps = [crate::script::Step {
        secret: None,
        expect: "ready>".into(),
        send: "hello".into(),
    }];
    let mut runner = crate::script::Runner::new(&steps).unwrap();
    let text = format!("ready>{}", "a".repeat(20000));
    let replies = runner.feed(text.as_bytes());
    assert_eq!(replies, vec![b"hello\r".to_vec()]);
}

#[test]
fn include_respects_parent() {
    let dir = Fixture::new();
    let extra = dir.0.join("extra");
    std::fs::write(&extra, "Port 2201\n").unwrap();
    let text = format!("Host first\n  Include {}\nHost second\n  Port 2202\n", extra.display());
    let cfg = crate::ssh_config::SshConfig::parse(&text);
    assert_eq!(cfg.resolve("first").port, Some(2201));
    assert_eq!(cfg.resolve("second").port, Some(2202));
}

#[test]
fn config_link_leaves_existing_parent_permissions_alone() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let dir = Fixture::new();
    let shared = dir.0.join("dotfiles");
    std::fs::create_dir(&shared).unwrap();
    let config = shared.join("settings.toml");
    std::fs::write(&config, "old").unwrap();
    let link = dir.0.join("link.toml");
    symlink(&config, &link).unwrap();
    std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o750)).unwrap();
    crate::profiles::atomic_write_private(&link, "new").unwrap();
    assert_eq!(std::fs::read_to_string(&config).unwrap(), "new");
    assert_eq!(std::fs::metadata(&shared).unwrap().permissions().mode() & 0o777, 0o750);
}

#[tokio::test]
async fn http_no_content_finishes_without_eof() {
    use tokio::io::AsyncWriteExt;
    let (mut client, mut server) = tokio::io::duplex(4096);
    server
        .write_all(b"HTTP/1.1 204 No Content\r\nConnection: keep-alive\r\n\r\n")
        .await
        .unwrap();
    let mut buffer = Vec::new();
    let req = crate::web::http_request_keepalive(&mut client, &mut buffer, "GET", "/", "localhost", &[], "", true);
    let response = tokio::time::timeout(std::time::Duration::from_secs(1), req)
        .await
        .expect("waited for EOF")
        .unwrap();
    assert_eq!(response.status, 204);
    assert!(response.body.is_empty());
}

#[test]
fn closing_serial_stops_paced_input() {
    use std::io::Read;
    use std::os::fd::FromRawFd;
    use std::time::{Duration, Instant};
    let (mut master, mut slave) = (0, 0);
    // SAFETY: openpty initializes both descriptors. Keep the slave alive while we read the master.
    let path = unsafe {
        assert_eq!(
            libc::openpty(
                &mut master,
                &mut slave,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut()
            ),
            0
        );
        let name = libc::ttyname(slave);
        assert!(!name.is_null());
        std::ffi::CStr::from_ptr(name).to_string_lossy().to_string()
    };
    // SAFETY: each file receives sole ownership of a different descriptor.
    let (mut port, _slave) = unsafe { (std::fs::File::from_raw_fd(master), std::fs::File::from_raw_fd(slave)) };
    let opts = crate::serial::SerialOptions {
        char_delay_ms: 50,
        ..Default::default()
    };
    let s = crate::serial::connect_session(path, 9600, opts);
    let start = Instant::now();
    while s.link.load(std::sync::atomic::Ordering::Relaxed) != crate::session::LINK_UP {
        assert!(start.elapsed() < Duration::from_secs(3));
        std::thread::sleep(Duration::from_millis(10));
    }
    let readable = |timeout| {
        let mut poll = libc::pollfd {
            fd: master,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: the single valid pollfd refers to the open master.
        unsafe { libc::poll(&mut poll, 1, timeout) > 0 && poll.revents & libc::POLLIN != 0 }
    };
    s.write(b"abcdefghijklmno".to_vec());
    assert!(readable(2000));
    let mut first = [0; 1];
    port.read_exact(&mut first).unwrap();
    assert_eq!(first[0], b'a');
    drop(s);
    std::thread::sleep(Duration::from_millis(350));
    let mut bytes = [0; 64];
    if readable(0) {
        let n = port.read(&mut bytes).unwrap();
        assert!(n <= 1, "{} more bytes after closing the pane", n);
    }
}

#[test]
fn search_first_step() {
    use crate::session::{GridSize, Session};
    struct NoResize;
    impl crate::session::Resizer for NoResize {
        fn resize(&self, _: GridSize, _: u16, _: u16) {}
    }
    let s = Session::from_streams(
        GridSize { cols: 40, rows: 10 },
        Box::new(std::io::empty()),
        Box::new(std::io::sink()),
        Box::new(NoResize),
    );
    s.write_to_screen("uno error\r\ndos\r\ntres Error\r\ncuatro\r\n");
    let mut search = crate::vt::Search::new(s.term.clone());
    search.set_needle("error");
    let ok = search.select_next();
    let (_, cur) = search.collect_viewport_spans(&s.term.lock().unwrap());
    assert_eq!(search.total_matches(), 2);
    assert!(ok && !cur.is_empty(), "selection {cur:?} result {ok}");
}

/// Only measures the alias-resolution loop used by Sidebar::reload.
/// No network, UI or filesystem operations are included in the timing.
#[test]
#[ignore]
fn profile_alias_resolution() {
    for n in [100, 250, 500, 1000] {
        let text = (0..n)
            .map(|i| format!("Host server-{i:04}\n HostName node-{i:04}.test\n User admin\n"))
            .collect::<String>();
        let cfg = crate::ssh_config::SshConfig::parse(&text);
        let mut samples = [0u128; 3];
        for t in &mut samples {
            let start = std::time::Instant::now();
            for alias in cfg.hosts() {
                std::hint::black_box(crate::ssh::SshTarget::resolve(&alias, &cfg));
            }
            *t = start.elapsed().as_micros();
        }
        samples.sort_unstable();
        println!("{n} aliases: {} microseconds (median of 3 runs)", samples[1]);
    }
}

#[test]
fn utf8_log_backspace_across_chunks() {
    let dir = Fixture::new();
    let mut log = SessionLog::create(&dir.0, "utf8").unwrap();
    let path = log.path.clone();
    for piece in "a\ncafé\u{8}e 🐚\u{8}!\r\nlast".as_bytes().chunks(1) {
        log.write(piece).unwrap();
    }
    drop(log);
    assert_eq!(std::fs::read_to_string(path).unwrap(), "a\ncafe !\nlast");
}

#[test]
fn resize_confirmations_are_scoped_to_the_link() {
    use crate::session::*;
    let link = Link::default();
    set_link(&link, LINK_UP);
    let epoch = link.epoch();
    link.set_shell(ShellSize::Confirmed(GridSize { cols: 152, rows: 42 }));
    set_link(&link, LINK_UP);
    assert_eq!(link.epoch(), epoch);
    link.set_shell(ShellSize::Unavailable);
    assert_eq!(link.last_confirmed(), Some(GridSize { cols: 152, rows: 42 }));
    set_link(&link, LINK_DOWN);
    assert_eq!(link.last_confirmed(), None);
    set_link(&link, LINK_CONNECTING);
    set_link(&link, LINK_UP);
    assert_ne!(link.epoch(), epoch);
    assert_eq!(link.shell(), ShellSize::Unknown);
    for _ in 0..50 {
        set_link(&link, LINK_DOWN);
        set_link(&link, LINK_UP);
    }
    assert_eq!(link.history.lock().unwrap().len(), 12);
}

#[test]
fn large_copy_rect_clips_before_overlapping_move() {
    use crate::remote::{Screen, screen_fits};
    assert!(!screen_fits(16384, 16384));
    assert!(screen_fits(7680, 4320));
    let mut s = Screen::default();
    s.resize(3, 3);
    for (n, p) in s.bgra.chunks_mut(4).enumerate() {
        p[0] = n as u8;
    }
    s.copy_rect(0, 0, 1, 1, u32::MAX, u32::MAX);
    assert_eq!(
        s.bgra.chunks(4).map(|p| p[0]).collect::<Vec<_>>(),
        [0, 1, 2, 3, 0, 1, 6, 3, 4]
    );
}

#[test]
fn concurrent_profile_edits_and_external_conflict() {
    use crate::profiles::{Profile, Store};
    if run_in_test_home("concurrent_profile_edits_and_external_conflict") {
        return;
    }
    let barrier = std::sync::Barrier::new(4);
    std::thread::scope(|scope| {
        for _ in 0..4 {
            scope.spawn(|| {
                barrier.wait();
                Store::edit(|s| {
                    s.upsert(Profile::new_local(None));
                    Ok(())
                })
                .unwrap();
            });
        }
    });
    let before = Store::load().unwrap();
    assert_eq!(before.profiles.len(), 4);
    let result = Store::edit(|s| {
        s.profiles.clear();
        let mut external = before.clone();
        external.upsert(Profile::new_local(None));
        external.save()?;
        Ok(())
    });
    assert!(result.is_err());
    assert_eq!(Store::load().unwrap().profiles.len(), 5);
}

/// Re-execute only this test in a disposable HOME. Never change the test
/// runner's environment while unrelated tests are running.
fn run_in_test_home(name: &str) -> bool {
    const UI_HOME: &str = "CEFIRO_TEST_CATALOG";
    if let Some(home) = std::env::var_os(UI_HOME) {
        assert_eq!(Some(home.clone()), std::env::var_os("HOME"));
        assert_eq!(dirs::home_dir(), Some(PathBuf::from(home)));
        return false;
    }
    let dir = Fixture::new();
    let status = std::process::Command::new(std::env::current_exe().unwrap())
        .env("HOME", &dir.0)
        .env(UI_HOME, &dir.0)
        .args(["--exact", &format!("audit_tests::{name}")])
        .status()
        .unwrap();
    assert!(status.success());
    true
}

#[test]
fn failed_session_save_preserves_previous_history() {
    use crate::state::*;
    if run_in_test_home("failed_session_save_preserves_previous_history") {
        return;
    }
    let session = path().unwrap();
    let state = SavedState::default();
    let old = write_snapshot("snap-previous", b"history").unwrap();
    let other = snapshots_dir().unwrap().join("unrelated.bin");
    std::fs::write(&other, b"unrelated").unwrap();
    std::fs::create_dir(&session).unwrap();
    let new = write_snapshot("snap-next", b"next").unwrap();
    assert!(save_generation(&state, &[new.clone()].into()).is_err());
    assert!(read_snapshot(&new).is_none());
    assert_eq!(read_snapshot(&old).unwrap(), b"history");
    std::fs::remove_dir(&session).unwrap();
    save_layout(state.clone()).unwrap();
    flush();
    assert_eq!(read_snapshot(&old).unwrap(), b"history");
    assert!(!restore_requested());
    mark_restore_once().unwrap();
    assert!(restore_requested());
    assert!(take_restore_once());
    assert!(!restore_requested());
    save_generation(&state, &Default::default()).unwrap();
    assert_eq!(load(), Some(state));
    assert!(read_snapshot(&old).is_none());
    write_snapshot(&new, b"new").unwrap();
    clear_history().unwrap();
    assert!(read_snapshot(&new).is_none());
    assert!(other.exists());
}

/// CPU-side stress probe. This does not include network, image decode or Metal.
#[test]
#[ignore = "release performance probe"]
fn sustained_output_and_desktop_copies() {
    use crate::session::{GridSize, Session, SessionEvent};
    use std::time::{Duration, Instant};
    struct NoResize;
    impl crate::session::Resizer for NoResize {
        fn resize(&self, _: GridSize, _: u16, _: u16) {}
    }
    let mut surfaces = [crate::remote::Screen::default(), crate::remote::Screen::default()];
    for screen in &mut surfaces {
        screen.resize(3840, 2160);
        screen.bgra.fill(128);
    }
    let mut input = b"0123456789abcdef0123456789abcd\r\n".repeat(262_144);
    let len = input.len();
    input.extend_from_slice(b"END-OF-STREAM\r\n");
    let start = Instant::now();
    let session = Session::from_streams(
        GridSize { cols: 132, rows: 43 },
        Box::new(std::io::Cursor::new(input)),
        Box::new(std::io::sink()),
        Box::new(NoResize),
    );
    let mut samples = Vec::new();
    let mut wakes = 0;
    let mut eof = None;
    while eof.is_none() || samples.len() < 60 {
        let t = Instant::now();
        for screen in &mut surfaces {
            screen.copy_rect(0, 0, 0, 8, 3840, 2152);
            std::hint::black_box(&screen.bgra);
        }
        samples.push(t.elapsed());
        for event in session.events.try_iter() {
            match event {
                SessionEvent::Exited => eof = Some(start.elapsed()),
                SessionEvent::Wakeup => wakes += 1,
                _ => {}
            }
        }
        assert!(start.elapsed() < Duration::from_secs(30));
    }
    assert!(session.screen_text().contains("END-OF-STREAM"));
    samples.sort_unstable();
    println!(
        "{len} bytes until EOF in {:?}, {wakes} wakeups, {} pairs of 4K copies, median {:?}, p95 {:?}",
        eof.unwrap(),
        samples.len(),
        samples[samples.len() / 2],
        samples[samples.len() * 95 / 100]
    );
}

#[test]
fn copied_guest_command_updates_both_pty_dimensions() {
    use crate::session::GridSize;
    use portable_pty::{CommandBuilder, PtySize, native_pty_system};

    for (cols, rows) in [(112, 35), (65, 18), (132, 43)] {
        let pty = native_pty_system()
            .openpty(PtySize {
                cols: 80,
                rows: 24,
                ..Default::default()
            })
            .unwrap();
        let command = GridSize { cols, rows }.guest_resize_command();
        let mut args = command.split_whitespace();
        assert_eq!(args.next(), Some("stty"));
        let mut cmd = CommandBuilder::new("/bin/stty");
        cmd.args(args);
        let mut child = pty.slave.spawn_command(cmd).unwrap();
        let status = child.wait().unwrap();
        assert!(status.success(), "{status:?}");
        let actual = pty.master.get_size().unwrap();
        assert_eq!((actual.cols, actual.rows), (cols, rows));
    }
}
