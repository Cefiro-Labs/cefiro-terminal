//! Optional checks of SSH and SFTP against the disposable OpenSSH servers of
//! `scripts/ssh-lab.sh` (V07 and E21 of the backlog), which sets the
//! `CEFIRO_TERMINAL_SSHD_*` variables. They live here for the panel's queue
//! and editor checkouts. Each test uses its own home folder and agent.
use std::path::{Path, PathBuf};
use std::process::Command;

use super::edits::{Editing, Origin};
use super::*;
use crate::session::Session;
use crate::ssh::{AuthMethod, IdentityOptions, SshTarget, connect_session, duplicate_session};
use crate::ssh_tests::{TestAgent, isolated_home, live_handle, screen, wait_for};

fn var(name: &str) -> String {
    std::env::var(format!("CEFIRO_TERMINAL_SSHD_{name}")).expect("run scripts/ssh-lab.sh up and load its env")
}

fn lab(file: &str) -> PathBuf {
    PathBuf::from(var("LAB")).join(file)
}

/// The target of the lab, signing in with its authorized key. Its CA and
/// the jump host's key are trusted, so nothing asks.
fn target() -> SshTarget {
    let home = PathBuf::from(std::env::var("HOME").unwrap());
    let ca = std::fs::read_to_string(lab("host_ca.pub")).unwrap();
    let bastion = std::fs::read_to_string(lab("bastion_host.pub")).unwrap();
    let (port, strict, jump) = (var("PORT"), var("STRICT_PORT"), var("JUMP_PORT"));
    std::fs::write(
        home.join(".ssh/known_hosts"),
        format!(
            "@cert-authority [127.0.0.1]:{port},[127.0.0.1]:{strict},cefiro-ssh-lab-target {ca}\
             [127.0.0.1]:{jump} {bastion}"
        ),
    )
    .unwrap();
    SshTarget {
        host: "127.0.0.1".into(),
        port: port.parse().unwrap(),
        user: std::env::var("USER").unwrap(),
        identity_files: vec![lab("user")],
        auth: AuthMethod::Key,
        ..Default::default()
    }
}

async fn sftp_on(handle: &SshHandle) -> SftpSession {
    let ch = handle.channel_open_session().await.unwrap();
    ch.request_subsystem(true, "sftp").await.unwrap();
    SftpSession::new_with_config(ch.into_stream(), transfer_config())
        .await
        .unwrap()
}

/// Run a command in the tab's shell and wait for it to end.
fn sh(s: &Session, command: &str) {
    use std::sync::atomic::{AtomicU32, Ordering};
    static N: AtomicU32 = AtomicU32::new(100);
    let n = N.fetch_add(1, Ordering::Relaxed);
    // Computed, so the echo of the typed line isn't taken for the end.
    s.write(format!("{command}; echo END-$(({n}+1000))\r").into_bytes());
    wait_for(s, &format!("END-{}", n + 1000));
}

fn end_connection(s: &Session) {
    // The parent of the shell is this connection's server process.
    s.write(b"kill -9 $PPID\r".to_vec());
    let start = Instant::now();
    while s.ssh_handle.lock().unwrap().is_some() {
        assert!(start.elapsed() < Duration::from_secs(10), "{}", screen(s));
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn pattern(n: usize, seed: u32) -> Vec<u8> {
    (0..n as u32)
        .map(|i| (i.wrapping_mul(2654435761).wrapping_add(seed.wrapping_mul(77773)) >> 13) as u8)
        .collect()
}

fn work_dir(tag: &str) -> PathBuf {
    // Shared with the container at the same path, so both ends can be read.
    let d = std::env::temp_dir().join(crate::profiles::new_id(tag));
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// Two keys in the agent, the wrong one first, and a server that hangs up at
/// the first wrong key: only `IdentitiesOnly` with the right public key gets in.
#[::core::prelude::v1::test]
#[ignore]
fn real_openssh_lab_two_agent_keys() {
    if !isolated_home("lab-agent") {
        return;
    }
    let sock = PathBuf::from(std::env::var("HOME").unwrap()).join("agent");
    let _agent = TestAgent::start(&sock);
    for key in ["decoy", "user"] {
        let ok = Command::new("/usr/bin/ssh-add")
            .env("SSH_AUTH_SOCK", &sock)
            .arg("-q")
            .arg(lab(key))
            .status()
            .unwrap();
        assert!(ok.success());
    }
    let mut t = target();
    t.port = var("STRICT_PORT").parse().unwrap();
    t.auth = AuthMethod::Agent;
    t.identity_files = vec![];
    t.identity = Some(Box::new(IdentityOptions {
        agent: Some(sock.to_str().unwrap().into()),
        ..Default::default()
    }));
    let every_key = connect_session(t.clone());
    let start = Instant::now();
    while every_key.down_info().is_none() {
        assert!(every_key.ssh_handle.lock().unwrap().is_none(), "the wrong key got in");
        assert!(start.elapsed() < Duration::from_secs(10), "{}", screen(&every_key));
        std::thread::sleep(Duration::from_millis(20));
    }
    drop(every_key);

    t.identity_files = vec![lab("user.pub")];
    t.options.identities_only = true;
    let one_key = connect_session(t);
    live_handle(&one_key);
    sh(&one_key, "echo hello-$USER");
}

/// Through a jump host: shell and SFTP, and a duplicate that neither signs in
/// again nor opens a second connection to the target.
#[::core::prelude::v1::test]
#[ignore]
fn real_openssh_lab_jump_host_and_duplicate() {
    if !isolated_home("lab-jump") {
        return;
    }
    let mut t = target();
    t.proxy_jump = Some(format!("{}@127.0.0.1:{}", t.user, var("JUMP_PORT")));
    // The jump host signs in with what ~/.ssh/config says for it.
    std::fs::write(
        PathBuf::from(std::env::var("HOME").unwrap()).join(".ssh/config"),
        format!("Host 127.0.0.1\n IdentityFile {}\n", lab("user").display()),
    )
    .unwrap();
    t.host = "cefiro-ssh-lab-target".into();
    t.port = 22;
    let one = connect_session(t);
    let handle = live_handle(&one);
    // The target only sees the jump host.
    sh(&one, "echo \"from:$(getent hosts ${SSH_CLIENT%% *})\"");
    assert!(screen(&one).contains("cefiro-ssh-lab-bastion"), "{}", screen(&one));

    let two = duplicate_session(&one).unwrap();
    assert!(Arc::ptr_eq(&handle, &live_handle(&two)));
    sh(&two, "echo two:$PPID");
    sh(&one, "echo one:$PPID");
    let ppid = |s: &Session, tag: &str| {
        let text = screen(s);
        let at = text.rfind(&format!("\n{tag}:")).expect("printed") + tag.len() + 2;
        text[at..].lines().next().unwrap().trim().to_string()
    };
    assert_eq!(ppid(&one, "one"), ppid(&two, "two"), "one server process");

    // Closing the first leaves the second, with SFTP over the same route.
    drop((one, handle));
    std::thread::sleep(Duration::from_millis(400));
    sh(&two, "echo still-here");
    let dir = work_dir("lab-jump");
    let data = pattern(3_000_000, 9);
    std::fs::write(dir.join("a.bin"), &data).unwrap();
    let handle = live_handle(&two);
    runtime().block_on(async {
        let sftp = sftp_on(&handle).await;
        let remote = dir.join("b.bin").to_string_lossy().to_string();
        let (c, x) = (Cancel::default(), XferOpts::default());
        upload_file(&sftp, &dir.join("a.bin"), remote.clone(), &c, &x, |_| {})
            .await
            .unwrap();
        download_file(&sftp, remote, &dir.join("c.bin"), &c, &x, |_| {})
            .await
            .unwrap();
    });
    assert_eq!(std::fs::read(dir.join("c.bin")).unwrap(), data);
    std::fs::remove_dir_all(dir).unwrap();
}

/// A certificate that expires while the tab is open and is signed again: the
/// reconnect of the same tab uses the new one.
#[::core::prelude::v1::test]
#[ignore]
fn real_openssh_lab_certificate_renewal() {
    if !isolated_home("lab-cert") {
        return;
    }
    let home = PathBuf::from(std::env::var("HOME").unwrap());
    for f in ["cert", "cert.pub"] {
        std::fs::copy(lab(f), home.join(f)).unwrap();
    }
    let user = std::env::var("USER").unwrap();
    let sign = |validity: &str| {
        let ok = Command::new("/usr/bin/ssh-keygen")
            .args(["-q", "-I", "lab", "-n", &user, "-V", validity, "-s"])
            .arg(lab("user_ca"))
            .arg(home.join("cert.pub"))
            .status()
            .unwrap();
        assert!(ok.success());
    };
    let mut t = target();
    t.identity_files = vec![home.join("cert")];
    sign("-1m:+5s");
    let s = connect_session(t);
    live_handle(&s);
    sh(&s, "echo first");
    std::thread::sleep(Duration::from_secs(6));
    // Open sessions outlive their certificate; the next sign-in doesn't.
    sh(&s, "echo still-open");
    end_connection(&s);
    wait_for(&s, "to reconnect");
    let failures = screen(&s).matches("to reconnect").count();
    s.write(b"r".to_vec());
    let start = Instant::now();
    while screen(&s).matches("to reconnect").count() == failures {
        assert!(s.ssh_handle.lock().unwrap().is_none(), "the expired certificate got in");
        assert!(start.elapsed() < Duration::from_secs(10), "{}", screen(&s));
        std::thread::sleep(Duration::from_millis(20));
    }
    sign("-1m:+1h");
    s.write(b"r".to_vec());
    live_handle(&s);
    sh(&s, "echo renewed");
}

/// 24 uploads and then 24 downloads through the panel's queue, while the tab
/// they started from closes and its duplicate stays.
#[::core::prelude::v1::test]
#[ignore]
fn real_openssh_lab_24_queued_transfers() {
    if !isolated_home("lab-queue") {
        return;
    }
    const N: usize = 24;
    let one = connect_session(target());
    live_handle(&one);
    let two = duplicate_session(&one).unwrap();
    let handle = live_handle(&two);
    let dir = work_dir("lab-queue");
    for d in ["src", "server", "back"] {
        std::fs::create_dir(dir.join(d)).unwrap();
    }
    for i in 0..N {
        std::fs::write(dir.join(format!("src/f{i}")), pattern(1_500_000 + i * 4099, i as u32)).unwrap();
    }
    let mut one = Some(one);
    let started = Instant::now();
    for up in [true, false] {
        let (sftp, slots) = (
            Arc::new(runtime().block_on(sftp_on(&handle))),
            Arc::new(tokio::sync::Semaphore::new(TRANSFER_SLOTS)),
        );
        let live = Live {
            sftp: sftp.clone(),
            scope: String::new(),
        };
        let (_live, live) = tokio::sync::watch::channel(Some(Arc::new(live)));
        let (tx, rx) = flume::unbounded();
        for i in 0..N {
            let (sftp, dir, cancel) = (sftp.clone(), dir.clone(), Cancel::default());
            runtime().spawn(queued(
                slots.clone(),
                live.clone(),
                cancel.clone(),
                tx.clone(),
                i,
                move |_| async move {
                    let remote = dir.join(format!("server/f{i}")).to_string_lossy().to_string();
                    let x = XferOpts::default();
                    let r = if up {
                        upload_core(&sftp, &dir.join(format!("src/f{i}")), remote, &cancel, &x, None, |_| {}).await
                    } else {
                        download_core(
                            &sftp,
                            remote,
                            &dir.join(format!("back/f{i}")),
                            &cancel,
                            &x,
                            None,
                            |_| {},
                        )
                        .await
                    };
                    r.map(|_| ()).map_err(|f| f.message().to_owned())
                },
            ));
        }
        drop(tx);
        let (mut running, mut peak, mut done) = (0usize, 0, 0);
        for msg in rx.iter() {
            match msg {
                Progress::Started(_) => {
                    running += 1;
                    peak = peak.max(running);
                }
                Progress::Finished(i, r) => {
                    assert_eq!(r, Ok(()), "transfer {i}");
                    running -= 1;
                    done += 1;
                    if done == 3 {
                        // Half-way, the tab it was duplicated from closes.
                        drop(one.take());
                    }
                }
                _ => {}
            }
        }
        assert_eq!(done, N);
        assert!((2..=TRANSFER_SLOTS + 1).contains(&peak), "peak {peak}");
    }
    eprintln!("48 transfers: {:.2} s", started.elapsed().as_secs_f32());
    for i in 0..N {
        let src = std::fs::read(dir.join(format!("src/f{i}"))).unwrap();
        assert!(
            src == std::fs::read(dir.join(format!("server/f{i}"))).unwrap(),
            "server copy {i}"
        );
        assert!(
            src == std::fs::read(dir.join(format!("back/f{i}"))).unwrap(),
            "copy back {i}"
        );
    }
    std::fs::remove_dir_all(dir).unwrap();
}

/// The connection drops while an edit is being sent: the server keeps the
/// original, the edit is recovered byte for byte and goes out after
/// reconnecting. Then the file changes on the server within the same size and
/// second (refused) and its folder stops accepting files (refused, retried).
#[::core::prelude::v1::test]
#[ignore]
fn real_openssh_lab_disconnect_mid_edit() {
    if !isolated_home("lab-edit") {
        return;
    }
    let dir = work_dir("lab-edit");
    let server = dir.join("server");
    std::fs::create_dir(&server).unwrap();
    let file = server.join("app.bin");
    let remote = file.to_string_lossy().to_string();
    let (original, edited) = (pattern(12_000_000, 1), pattern(12_000_000, 2));
    std::fs::write(&file, &original).unwrap();
    let s = connect_session(target());
    let sftp = runtime().block_on(sftp_on(&live_handle(&s)));
    let edits = dir.join("edits");
    let mut e = Editing::create(edits.clone(), "route", Some("p"), "u@h", &remote, "app.bin").unwrap();
    let private = XferOpts {
        on_exists: OnExists::Overwrite,
        private: true,
        ..Default::default()
    };
    runtime().block_on(async {
        download_file(&sftp, remote.clone(), &e.local, &Cancel::default(), &private, |_| {})
            .await
            .unwrap();
        let stamp = remote_stamp(&sftp, &remote).await.unwrap();
        let digest = local_digest_hex(&e.local).await.unwrap();
        e.record(stamp, Some(digest), mtime(&e.local)).unwrap();
    });
    std::fs::write(&e.local, &edited).unwrap();
    std::fs::File::open(&e.local)
        .unwrap()
        .set_modified(SystemTime::now() + Duration::from_secs(5))
        .unwrap();
    assert!(e.dirty());
    let send = |sftp: &SftpSession, e: &Editing, cut: Option<&Session>| {
        let opts = XferOpts {
            on_exists: OnExists::Overwrite,
            expected: Some(e.stamp()),
            expected_digest: e.digest(),
            ..Default::default()
        };
        let mut sent = 0;
        let mut cut = cut;
        runtime().block_on(upload_core(
            sftp,
            &e.local,
            remote.clone(),
            &Cancel::default(),
            &opts,
            None,
            |n| {
                sent += n;
                if sent > 5_000_000
                    && let Some(s) = cut.take()
                {
                    s.write(b"kill -9 $PPID\r".to_vec());
                }
            },
        ))
    };
    let cut = send(&sftp, &e, Some(&s));
    let Err(Fail::Partial(_, part)) = cut else {
        panic!("the connection should drop: {cut:?}");
    };
    // With no connection the temporary copy can't be removed: it is noted.
    assert!(!runtime().block_on(remove_remote_part(&sftp, &part.remote_part)));
    e.set_leftover(Some(part.remote_part.clone()));
    assert!(
        std::fs::read(&file).unwrap() == original,
        "the server keeps the original"
    );
    e.paused = true;
    drop((e, sftp));

    // As when the tab is reopened: found again, paused, byte for byte.
    let recover = |route: &str| Editing::recover_in(std::fs::read_dir(&edits).unwrap(), route, Some("p"), "u@h");
    assert_eq!(recover("another route")[0].origin, Origin::OtherRoute);
    let mut e = recover("route").pop().expect("the edit is still there");
    assert!(e.paused && e.origin == Origin::Here);
    assert!(std::fs::read(&e.local).unwrap() == edited, "recovered bytes");
    let copy = dir.join("recovered.bin");
    super::edits::save_copy(&e.local, &copy).unwrap();
    assert!(std::fs::read(&copy).unwrap() == edited);

    wait_for(&s, "to reconnect");
    s.write(b"r".to_vec());
    let sftp = runtime().block_on(sftp_on(&live_handle(&s)));
    let left = e.leftover().expect("noted across the reopen");
    assert!(runtime().block_on(remove_remote_part(&sftp, &left)));
    e.set_leftover(None);
    send(&sftp, &e, None).unwrap();
    assert!(std::fs::read(&file).unwrap() == edited, "sent after reconnecting");
    let stamp = runtime().block_on(remote_stamp(&sftp, &remote)).unwrap();
    let digest = runtime().block_on(local_digest_hex(&e.local)).unwrap();
    e.record(stamp, Some(digest), mtime(&e.local)).unwrap();

    // Someone else saves the same size within the same second.
    let q = |p: &Path| format!("'{}'", p.display());
    let f = q(&file);
    sh(
        &s,
        &format!(
            "cp -p {f} {f}.ref; printf OTHER | dd of={f} bs=1 seek=100 conv=notrunc status=none; touch -r {f}.ref {f}"
        ),
    );
    let theirs = std::fs::read(&file).unwrap();
    assert_eq!(theirs.len(), edited.len());
    assert!(theirs != edited);
    assert_eq!(
        runtime().block_on(remote_stamp(&sftp, &remote)).unwrap(),
        stamp,
        "same size and time"
    );
    let refused = send(&sftp, &e, None);
    assert!(matches!(refused, Err(Fail::Changed(_))), "{refused:?}");
    assert!(std::fs::read(&file).unwrap() == theirs, "their change stays");

    // A folder that takes no new files refuses the replacement; then a retry.
    sh(&s, &format!("cp -p {f}.ref {f}; chmod 555 {}", q(&server)));
    let refused = send(&sftp, &e, None);
    sh(&s, &format!("ls -A {} | wc -l; chmod 755 {}", q(&server), q(&server)));
    assert!(refused.is_err(), "a read-only folder");
    assert!(std::fs::read(&file).unwrap() == edited);
    send(&sftp, &e, None).unwrap();
    let left: Vec<_> = std::fs::read_dir(&server)
        .unwrap()
        .flatten()
        .filter(|d| d.file_name().to_string_lossy().starts_with(".cefiro"))
        .collect();
    assert!(left.is_empty(), "{left:?}");
    e.discard();
    std::fs::remove_dir_all(dir).unwrap();
}

/// Make a key with a passphrase, install it over the tab and sign in with it
/// alone; installing it again changes nothing.
#[::core::prelude::v1::test]
#[ignore]
fn real_openssh_lab_install_key() {
    use crate::ssh_keys::{CancelInstall, Installed, generate_ed25519, install_public_key};
    if !isolated_home("lab-key") {
        return;
    }
    let home = PathBuf::from(std::env::var("HOME").unwrap());
    let new = home.join(".ssh/id_new");
    let info = generate_ed25519(&new, "let me in", "lab").unwrap();
    let mut with_new = target();
    with_new.identity_files = vec![new];
    with_new.options.identities_only = true;

    let s = connect_session(target());
    let handle = live_handle(&s);
    sh(&s, "cp ~/.ssh/authorized_keys /tmp/before");
    let install = || {
        runtime().block_on(async {
            let ch = handle.channel_open_session().await.unwrap();
            ch.request_subsystem(true, "sftp").await.unwrap();
            let sftp = russh_sftp::client::SftpSession::new(ch.into_stream()).await.unwrap();
            install_public_key(&sftp, &info.line, &CancelInstall::default())
                .await
                .unwrap()
        })
    };
    assert_eq!(install().0, Installed::Added);
    assert_eq!(install().0, Installed::AlreadyThere);
    // The keys that were there come first, unchanged, and nothing else is new.
    sh(
        &s,
        "cat /tmp/before - ~/.ssh/authorized_keys <<< '' | wc -l; head -c $(stat -c %s /tmp/before) ~/.ssh/authorized_keys | cmp - /tmp/before && echo prefix-$((2+3)); stat -c 'mode-%a' ~/.ssh/authorized_keys",
    );
    assert!(
        screen(&s).contains("prefix-5") && screen(&s).contains("mode-600"),
        "{}",
        screen(&s)
    );

    let signed_in = connect_session(with_new);
    wait_for(&signed_in, "Passphrase for");
    signed_in.write(b"let me in\r".to_vec());
    live_handle(&signed_in);
    sh(&signed_in, "echo with-the-new-key");
    sh(&s, "cp /tmp/before ~/.ssh/authorized_keys");
}

/// An upload and a download cut off by a lost connection go on after the tab
/// reconnects, from what was confirmed, and end byte for byte the same.
#[::core::prelude::v1::test]
#[ignore]
fn real_openssh_lab_resume_after_reconnect() {
    if !isolated_home("lab-resume") {
        return;
    }
    let dir = work_dir("lab-resume");
    std::fs::create_dir(dir.join("server")).unwrap();
    let data = pattern(40_000_000, 5);
    std::fs::write(dir.join("src.bin"), &data).unwrap();
    let remote = dir.join("server/big.bin");
    let remote_s = remote.to_string_lossy().to_string();
    let back = dir.join("back.bin");
    let s = connect_session(target());
    let key = crate::ssh::host_key_of(&live_handle(&s)).expect("known host key");
    for up in [true, false] {
        let handle = live_handle(&s);
        let sftp = runtime().block_on(sftp_on(&handle));
        let run = |sftp: &SftpSession, resume: Option<&Partial>, cut: bool| {
            let (cancel, x) = (Cancel::default(), XferOpts::default());
            let (mut n, mut cut) = (0u64, cut);
            let on_bytes = |b| {
                n += b;
                if cut && n > 25_000_000 {
                    cut = false;
                    s.write(b"kill -9 $PPID\r".to_vec());
                }
            };
            let r = runtime().block_on(async {
                if up {
                    upload_core(
                        sftp,
                        &dir.join("src.bin"),
                        remote_s.clone(),
                        &cancel,
                        &x,
                        resume,
                        on_bytes,
                    )
                    .await
                } else {
                    download_core(sftp, remote_s.clone(), &back, &cancel, &x, resume, on_bytes).await
                }
            });
            (r, n)
        };
        let (r, _) = run(&sftp, None, true);
        let Err(Fail::Partial(_, part)) = r else {
            panic!("it should stop part-way: {r:?}");
        };
        eprintln!(
            "{}: stopped with {} of {} bytes",
            if up { "up" } else { "down" },
            part.offset,
            data.len()
        );
        assert!(part.offset > 0 && part.offset < data.len() as u64);
        assert!(!if up { &remote } else { &back }.exists(), "no destination yet");
        drop((sftp, handle));
        // The state, not the text: the first round's prompt is still on screen.
        let start = Instant::now();
        while s.down_info().is_none() {
            assert!(start.elapsed() < Duration::from_secs(10), "{}", screen(&s));
            std::thread::sleep(Duration::from_millis(20));
        }
        s.write(b"r".to_vec());
        let handle = live_handle(&s);
        // What the panel requires before it resumes: the same host key.
        assert_eq!(crate::ssh::host_key_of(&handle).as_deref(), Some(key.as_str()));
        let sftp = runtime().block_on(sftp_on(&handle));
        let (r, n) = run(&sftp, Some(&part), false);
        r.unwrap();
        assert_eq!(n, data.len() as u64);
        assert!(std::fs::read(if up { &remote } else { &back }).unwrap() == data);
    }
    let left = std::fs::read_dir(&dir)
        .unwrap()
        .chain(std::fs::read_dir(dir.join("server")).unwrap())
        .flatten()
        .filter(|d| d.file_name().to_string_lossy().starts_with(".cefiro"))
        .count();
    assert_eq!(left, 0);
    std::fs::remove_dir_all(dir).unwrap();
}

/// Downloads onto a volume without exclusive renames or hard links (exFAT):
/// `CEFIRO_TERMINAL_EXFAT_DIR` is a folder on one. They arrive whole, never
/// replace a file that was not agreed on, and resume.
#[tokio::test]
#[ignore]
async fn exfat_destination() {
    let dir = PathBuf::from(std::env::var("CEFIRO_TERMINAL_EXFAT_DIR").unwrap()).join(crate::profiles::new_id("dl"));
    std::fs::create_dir_all(&dir).unwrap();
    let root = std::env::temp_dir().join(crate::profiles::new_id("exfat-src"));
    std::fs::create_dir_all(&root).unwrap();
    let data = pattern(20_000_000, 3);
    std::fs::write(root.join("a.bin"), &data).unwrap();
    let remote = root.join("a.bin").to_string_lossy().to_string();
    let with = |on_exists| XferOpts {
        on_exists,
        ..Default::default()
    };
    let (sftp, mut server) = super::tests::local_sftp(&root).await;
    let none = Cancel::default();
    let local = dir.join("a.bin");
    // New, then refused over a file that is there, then agreed.
    download_file(&sftp, remote.clone(), &local, &none, &with(OnExists::Ask), |_| {})
        .await
        .unwrap();
    assert!(std::fs::read(&local).unwrap() == data);
    std::fs::write(&local, b"mine").unwrap();
    assert!(
        download_file(&sftp, remote.clone(), &local, &none, &with(OnExists::Ask), |_| {})
            .await
            .is_err()
    );
    assert_eq!(std::fs::read(&local).unwrap(), b"mine");
    assert!(
        !download_file(&sftp, remote.clone(), &local, &none, &with(OnExists::Skip), |_| {})
            .await
            .unwrap()
    );
    download_file(&sftp, remote.clone(), &local, &none, &with(OnExists::Overwrite), |_| {})
        .await
        .unwrap();
    assert!(std::fs::read(&local).unwrap() == data);
    // Cut off, then resumed on another session.
    std::fs::remove_file(&local).unwrap();
    let mut n = 0;
    let r = download_core(&sftp, remote.clone(), &local, &none, &with(OnExists::Ask), None, |b| {
        n += b;
        if n > 8_000_000 {
            let _ = server.start_kill();
        }
    })
    .await;
    let Err(Fail::Partial(_, part)) = r else {
        panic!("{r:?}")
    };
    let (sftp, _server) = super::tests::local_sftp(&root).await;
    download_core(&sftp, remote, &local, &none, &with(OnExists::Ask), Some(&part), |_| {})
        .await
        .unwrap();
    assert!(std::fs::read(&local).unwrap() == data);
    let names: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .flatten()
        .map(|d| d.file_name())
        .collect();
    assert!(
        names.iter().all(|n| !n.to_string_lossy().starts_with(".cefiro")),
        "{names:?}"
    );
    std::fs::remove_dir_all(dir).unwrap();
    std::fs::remove_dir_all(root).unwrap();
}

/// E21: throughput over the lab's link (`scripts/ssh-lab.sh delay <ms>`),
/// with OpenSSH's own `sftp` as the reference. One line per measurement, each
/// repeated; `CEFIRO_TERMINAL_BENCH` picks `sftp` or `zmodem`. Build it with
/// `--release`.
#[::core::prelude::v1::test]
#[ignore]
fn bench_high_latency() {
    if !isolated_home("lab-bench") {
        return;
    }
    const MIB: usize = 1024 * 1024;
    const RUNS: usize = 3;
    let which = std::env::var("CEFIRO_TERMINAL_BENCH").unwrap_or_else(|_| "sftp".into());
    let s = connect_session(target());
    let handle = live_handle(&s);
    let sftp = runtime().block_on(sftp_on(&handle));
    let mut pings: Vec<f64> = (0..11)
        .map(|_| {
            let t = Instant::now();
            runtime().block_on(sftp.metadata("/tmp".to_string())).unwrap();
            t.elapsed().as_secs_f64() * 1000.
        })
        .collect();
    pings.sort_by(f64::total_cmp);
    let rtt = format!("{:.0}", pings[5]);
    let report = |what: &str, mib: usize, secs: &[f64]| {
        let list: Vec<String> = secs.iter().map(|s| format!("{s:.2}")).collect();
        let mut sorted = secs.to_vec();
        sorted.sort_by(f64::total_cmp);
        let median = sorted[sorted.len() / 2];
        // Not `eprintln!`, which the test harness keeps to itself.
        use std::io::Write;
        let _ = writeln!(
            std::io::stderr(),
            "BENCH rtt={rtt}ms | {what} | {mib} MiB | {} s | {:.1} MiB/s",
            list.join(" "),
            mib as f64 / median
        );
    };
    let dir = PathBuf::from(std::env::var("HOME").unwrap());
    let (none, x) = (
        Cancel::default(),
        XferOpts {
            on_exists: OnExists::Overwrite,
            ..Default::default()
        },
    );
    if which == "sftp" {
        let mib = 32;
        let data = pattern(mib * MIB, 4);
        std::fs::write(dir.join("src"), &data).unwrap();
        let remote = format!("/tmp/bench-{}", std::process::id());
        for (label, ms) in [("SFTP upload", 2000), ("SFTP upload, no checkpoints", u64::MAX)] {
            TEST_CHECKPOINT_MS.store(ms, std::sync::atomic::Ordering::Relaxed);
            let secs: Vec<f64> = (0..RUNS)
                .map(|_| {
                    let t = Instant::now();
                    runtime()
                        .block_on(upload_file(&sftp, &dir.join("src"), remote.clone(), &none, &x, |_| {}))
                        .unwrap();
                    t.elapsed().as_secs_f64()
                })
                .collect();
            report(label, mib, &secs);
        }
        let secs: Vec<f64> = (0..RUNS)
            .map(|_| {
                let t = Instant::now();
                runtime()
                    .block_on(download_file(
                        &sftp,
                        remote.clone(),
                        &dir.join("back"),
                        &none,
                        &x,
                        |_| {},
                    ))
                    .unwrap();
                t.elapsed().as_secs_f64()
            })
            .collect();
        report("SFTP download", mib, &secs);
        assert!(std::fs::read(dir.join("back")).unwrap() == data);
        // Reading a file back before an edit replaces it (E10).
        let secs: Vec<f64> = [1, 1, 1]
            .iter()
            .map(|_| {
                let t = Instant::now();
                runtime().block_on(async {
                    let mut f = sftp.open(remote.clone()).await.unwrap().take(16 * MIB as u64);
                    let mut h = sha2::Sha256::new();
                    let mut buf = vec![0u8; CHUNK];
                    use sha2::Digest;
                    loop {
                        let n = f.read(&mut buf).await.unwrap();
                        if n == 0 {
                            break h.finalize();
                        }
                        h.update(&buf[..n]);
                    }
                });
                t.elapsed().as_secs_f64()
            })
            .collect();
        report("content check of an edit (largest)", 16, &secs);
        // OpenSSH's client, less what an empty batch takes to connect.
        let openssh = |batch: &str| {
            use std::io::Write;
            let t = Instant::now();
            let mut c = Command::new("/usr/bin/sftp")
                .args([
                    "-q",
                    "-F",
                    "/dev/null",
                    "-o",
                    "StrictHostKeyChecking=no",
                    "-o",
                    "UserKnownHostsFile=/dev/null",
                ])
                .args([
                    "-o",
                    "IdentitiesOnly=yes",
                    "-o",
                    "IdentityAgent=none",
                    "-o",
                    "LogLevel=ERROR",
                ])
                .arg("-i")
                .arg(lab("user"))
                .args(["-P", &var("PORT"), "-b", "-"])
                .arg(format!("{}@127.0.0.1", std::env::var("USER").unwrap()))
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::null())
                .spawn()
                .unwrap();
            c.stdin.take().unwrap().write_all(batch.as_bytes()).unwrap();
            assert!(c.wait().unwrap().success());
            t.elapsed().as_secs_f64()
        };
        let setup = (0..RUNS).map(|_| openssh("pwd\n")).fold(f64::MAX, f64::min);
        let (src, back) = (dir.join("src"), dir.join("back2"));
        for (label, batch) in [
            ("OpenSSH sftp put", format!("put {} {remote}\n", src.display())),
            ("OpenSSH sftp get", format!("get {remote} {}\n", back.display())),
        ] {
            let secs: Vec<f64> = (0..RUNS).map(|_| openssh(&batch) - setup).collect();
            report(label, mib, &secs);
        }
        runtime().block_on(sftp.remove_file(remote)).unwrap();
        return;
    }

    let mib = 4;
    let data = pattern(mib * MIB, 6);
    let local = dir.join("in");
    std::fs::create_dir(&local).unwrap();
    // SAFETY: the only test of this process, before any transfer starts.
    unsafe { std::env::set_var("CEFIRO_TERMINAL_ZMODEM_DIR", &local) };
    std::fs::write(dir.join("z.bin"), &data).unwrap();
    sh(&s, "mkdir -p /tmp/z && cd /tmp/z && rm -f *");
    let ended = |n: usize, t: Instant| {
        let mark = format!("DONE-{n}");
        while !screen(&s).contains(&mark) {
            assert!(t.elapsed() < Duration::from_secs(90), "{}", screen(&s));
            std::thread::sleep(Duration::from_millis(5));
        }
        t.elapsed().as_secs_f64()
    };
    let upload = |i: usize| {
        while s.events.try_recv().is_ok() {}
        s.write(format!("clear; rm -f z.bin; rz; echo DONE-$(({i}+500))\r").into_bytes());
        let id = loop {
            match s.events.recv_timeout(Duration::from_secs(20)) {
                Ok(crate::session::SessionEvent::ZmodemPick(id)) => break id,
                Ok(_) => {}
                Err(e) => panic!("{e}: {}", screen(&s)),
            }
        };
        let t = Instant::now();
        s.zmodem_answer(id, Some(vec![dir.join("z.bin")]));
        ended(i + 500, t)
    };
    for (label, fixed) in [
        ("Zmodem upload (rz), 128 KiB window", true),
        ("Zmodem upload (rz)", false),
    ] {
        crate::zmodem::FIXED_WINDOW.store(fixed, std::sync::atomic::Ordering::Relaxed);
        let secs: Vec<f64> = (0..RUNS).map(|i| upload(i + if fixed { 0 } else { 50 })).collect();
        report(label, mib, &secs);
    }
    sh(&s, "sha256sum z.bin | cut -c1-16");
    let sum = format!("{:x}", <sha2::Sha256 as sha2::Digest>::digest(&data));
    assert!(screen(&s).contains(&sum[..16]), "{}", screen(&s));
    let down: Vec<f64> = (0..RUNS)
        .map(|i| {
            let _ = std::fs::remove_file(local.join("z.bin"));
            // Cleared first: on a slow link the last prompt is still there.
            sh(&s, "clear");
            s.write(format!("sz z.bin; echo DONE-$(({i}+600))\r").into_bytes());
            wait_for(&s, "to accept, Esc");
            // The prompt shows just before it starts to take keys.
            std::thread::sleep(Duration::from_millis(50));
            let t = Instant::now();
            s.write(b"\r".to_vec());
            let secs = ended(i + 600, t);
            assert!(std::fs::read(local.join("z.bin")).unwrap() == data, "round trip");
            secs
        })
        .collect();
    report("Zmodem download (sz)", mib, &down);
    sh(&s, "rm -rf /tmp/z");
}
