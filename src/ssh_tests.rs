//! End-to-end test: a real SSH server (russh) on localhost with a shell that
//! echoes input and an SFTP subsystem. Exercises Cefiro Terminal's connect flow through
//! the terminal: host-key prompt, known_hosts, password prompt, certificates, ssh-agent, PTY and SFTP,
//! and several tabs sharing one connection (one sign-in with a second factor, a PTY each).
//! Unraid uses the same server to exercise Docker and libvirt over SSH.
//! Also what goes wrong: sign-ins in several steps, pastes and forwards that
//! stall, no free descriptors, and reconnecting until the server is back.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use russh::server::{Auth, ChannelOpenHandle, Msg, Session as SrvSession};
use russh::{Channel, ChannelId};
use russh_sftp::protocol::{File, FileAttributes, Handle, Name, SftpHandle, SftpString, Status, StatusCode, Version};
use tokio::sync::Mutex;

use crate::session::Session;
use crate::ssh::{SshTarget, connect_session, runtime};

// ---- test server ---------------------------------------------------------------

#[derive(Clone, Default)]
struct Srv {
    /// Display URIs returned by virsh on the SSH host.
    displays: Option<String>,
    user_ca: Option<russh::keys::PublicKey>,
    channels: Arc<Mutex<HashMap<ChannelId, Channel<Msg>>>>,
    pty: Arc<std::sync::Mutex<Option<(u32, u32)>>>,
    shells: Arc<std::sync::Mutex<std::collections::HashSet<ChannelId>>>,
    /// Columns and rows of each channel's PTY, as last requested.
    sizes: Arc<std::sync::Mutex<HashMap<ChannelId, (u32, u32)>>>,
    /// Successful sign-ins of the "mfa" user (keyboard-interactive code).
    logins: Arc<std::sync::atomic::AtomicUsize>,
    /// How many of the next connections to drop at once.
    refuse: Arc<std::sync::atomic::AtomicUsize>,
    /// Refuse every key from now on.
    deny_keys: Arc<std::sync::atomic::AtomicBool>,
    /// The first factor of this connection was accepted.
    halfway: bool,
}

impl Srv {
    /// The first factor is right; the one-time code is still missing.
    fn half(&mut self) -> Auth {
        self.halfway = true;
        Auth::Reject {
            proceed_with_methods: Some(russh::MethodSet::from(&[russh::MethodKind::KeyboardInteractive][..])),
            partial_success: true,
        }
    }
}

impl russh::server::Handler for Srv {
    type Error = anyhow::Error;

    async fn auth_none(&mut self, user: &str) -> Result<Auth, Self::Error> {
        if user == "silent" {
            std::future::pending::<()>().await;
        }
        Ok(Auth::reject())
    }

    /// "key" signs in with any key; "key+code" needs a code too.
    async fn auth_publickey(
        &mut self,
        user: &str,
        _key: russh::server::VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        Ok(match user {
            _ if self.deny_keys.load(std::sync::atomic::Ordering::SeqCst) => Auth::reject(),
            "key" => Auth::Accept,
            "key+code" => self.half(),
            _ => Auth::reject(),
        })
    }

    /// "password+code" needs a code after the password; "cut" loses the
    /// connection on it.
    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        if user == "cut" {
            anyhow::bail!("cut");
        }
        if user == "password+code" && password == "secret" {
            return Ok(self.half());
        }
        Ok(if user == "tester" && password == "secret" {
            Auth::Accept
        } else {
            Auth::reject()
        })
    }

    async fn auth_openssh_certificate(
        &mut self,
        user: &str,
        cert: &russh::keys::Certificate,
    ) -> Result<Auth, Self::Error> {
        Ok(
            if user == "cert-test"
                && cert.key_id() == "test-client"
                && self
                    .user_ca
                    .as_ref()
                    .is_some_and(|ca| ca.key_data() == cert.signature_key())
            {
                Auth::Accept
            } else {
                Auth::reject()
            },
        )
    }

    /// "mfa" signs in with a one-time code only. "pam" with its password,
    /// asked for the way PAM does: again in the same exchange after "almost",
    /// and by refusing the exchange after anything else that is wrong.
    async fn auth_keyboard_interactive<'a>(
        &'a mut self,
        user: &str,
        _submethods: &str,
        response: Option<russh::server::Response<'a>>,
    ) -> Result<Auth, Self::Error> {
        if user == "pam" {
            let answer = response.and_then(|mut answers| answers.next());
            return Ok(match answer.as_deref() {
                Some(b"secret") => Auth::Accept,
                None | Some(b"almost") => Auth::Partial {
                    name: "".into(),
                    instructions: "".into(),
                    prompts: vec![("Password: ".into(), false)].into(),
                },
                Some(_) => Auth::reject(),
            });
        }
        if user != "mfa" && !self.halfway {
            return Ok(Auth::reject());
        }
        let Some(mut answers) = response else {
            return Ok(Auth::Partial {
                name: "".into(),
                instructions: "".into(),
                prompts: vec![("Verification code: ".into(), false)].into(),
            });
        };
        Ok(if answers.next().as_deref() == Some(b"123456".as_slice()) {
            self.logins.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Auth::Accept
        } else {
            Auth::reject()
        })
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        _s: &mut SrvSession,
    ) -> Result<(), Self::Error> {
        self.channels.lock().await.insert(channel.id(), channel);
        reply.accept().await;
        Ok(())
    }

    /// `-L` forwards: connect where asked and pipe.
    async fn channel_open_direct_tcpip(
        &mut self,
        channel: Channel<Msg>,
        host: &str,
        port: u32,
        _orig: &str,
        _orig_port: u32,
        reply: ChannelOpenHandle,
        _s: &mut SrvSession,
    ) -> Result<(), Self::Error> {
        let Ok(tcp) = tokio::net::TcpStream::connect((host, port as u16)).await else {
            reply.reject(russh::ChannelOpenFailure::ConnectFailed).await;
            return Ok(());
        };
        reply.accept().await;
        tokio::spawn(crate::forward::pipe(tcp, channel.into_stream()));
        Ok(())
    }

    async fn window_change_request(
        &mut self,
        channel: ChannelId,
        cols: u32,
        rows: u32,
        _pw: u32,
        _ph: u32,
        _s: &mut SrvSession,
    ) -> Result<(), Self::Error> {
        self.sizes.lock().unwrap().insert(channel, (cols, rows));
        Ok(())
    }

    async fn pty_request(
        &mut self,
        channel: ChannelId,
        _term: &str,
        cols: u32,
        rows: u32,
        _pw: u32,
        _ph: u32,
        _modes: &[(russh::Pty, u32)],
        s: &mut SrvSession,
    ) -> Result<(), Self::Error> {
        *self.pty.lock().unwrap() = Some((cols, rows));
        self.sizes.lock().unwrap().insert(channel, (cols, rows));
        s.channel_success(channel)?;
        Ok(())
    }

    async fn exec_request(&mut self, channel: ChannelId, data: &[u8], s: &mut SrvSession) -> Result<(), Self::Error> {
        s.channel_success(channel)?;
        if data.starts_with(b"virsh domdisplay ") && data.ends_with(b" --all") {
            if let Some(uris) = &self.displays {
                s.data(channel, uris.as_bytes().to_vec())?;
            }
            s.exit_status_request(channel, u32::from(self.displays.is_none()))?;
            s.eof(channel)?;
            s.close(channel)?;
        } else {
            self.shells.lock().unwrap().insert(channel);
            s.data(channel, data.to_vec())?;
            s.data(channel, b"\r\n$ ".to_vec())?;
        }
        Ok(())
    }

    async fn shell_request(&mut self, channel: ChannelId, s: &mut SrvSession) -> Result<(), Self::Error> {
        s.channel_success(channel)?;
        self.shells.lock().unwrap().insert(channel);
        s.data(channel, b"bienvenido\r\n$ ".to_vec())?;
        Ok(())
    }

    async fn data(&mut self, channel: ChannelId, data: &[u8], s: &mut SrvSession) -> Result<(), Self::Error> {
        // Echo only on shell channels (the SFTP channel has its own stream).
        if self.shells.lock().unwrap().contains(&channel) {
            s.data(channel, data.to_vec())?;
            // Test hooks: stop reading, drop the connection, or exit the shell cleanly.
            if data.ends_with(b"stall\r") {
                std::future::pending::<()>().await;
            } else if data.ends_with(b"corta\r") {
                s.disconnect(russh::Disconnect::ByApplication, "bye", "en")?;
            } else if data.ends_with(b"exit\r") {
                s.exit_status_request(channel, 0)?;
                s.eof(channel)?;
                s.close(channel)?;
            } else if data.ends_with(b"exit1\r") {
                s.exit_status_request(channel, 1)?;
                s.data(channel, b"trailing-diagnostic\r\n".to_vec())?;
                s.eof(channel)?;
                s.close(channel)?;
            }
        }
        Ok(())
    }

    async fn subsystem_request(&mut self, id: ChannelId, name: &str, s: &mut SrvSession) -> Result<(), Self::Error> {
        if name == "sftp" {
            let ch = self.channels.lock().await.remove(&id).unwrap();
            s.channel_success(id)?;
            russh_sftp::server::run(ch.into_stream(), Sftp::default()).await;
        } else {
            s.channel_failure(id)?;
        }
        Ok(())
    }
}

#[derive(Default)]
struct Sftp {
    listed: bool,
}

impl russh_sftp::server::Handler for Sftp {
    type Error = StatusCode;

    fn unimplemented(&self) -> Self::Error {
        StatusCode::OpUnsupported
    }

    async fn init(&mut self, _v: u32, _e: HashMap<String, String>) -> Result<Version, Self::Error> {
        Ok(Version::new())
    }

    async fn realpath(&mut self, id: u32, _p: SftpString) -> Result<Name, Self::Error> {
        Ok(Name {
            id,
            files: vec![File::dummy("/home/tester")],
        })
    }

    async fn opendir(&mut self, id: u32, path: SftpString) -> Result<Handle, Self::Error> {
        self.listed = false;
        Ok(Handle {
            id,
            handle: path.into(),
        })
    }

    async fn readdir(&mut self, id: u32, _h: SftpHandle) -> Result<Name, Self::Error> {
        if self.listed {
            return Err(StatusCode::Eof);
        }
        self.listed = true;
        Ok(Name {
            id,
            files: vec![
                File::new("notas.txt", FileAttributes::dummy()),
                File::new("logs", FileAttributes::dummy()),
            ],
        })
    }

    async fn close(&mut self, id: u32, _h: SftpHandle) -> Result<Status, Self::Error> {
        Ok(Status {
            id,
            status_code: StatusCode::Ok,
            error_message: "Ok".into(),
            language_tag: "en".into(),
        })
    }
}

// ---- helpers ---------------------------------------------------------------------

pub(crate) fn screen(s: &Session) -> String {
    s.screen_text()
}

fn wait_count(s: &Session, needle: &str, n: usize) {
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(10) {
        if screen(s).matches(needle).count() >= n {
            return;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    panic!("timeout esperando {n}× {needle:?}; pantalla:\n{}", screen(s));
}

fn wait_exited(s: &Session) {
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(10) {
        if let Ok(crate::session::SessionEvent::Exited) = s.events.recv_timeout(Duration::from_millis(50)) {
            return;
        }
    }
    panic!("la sesión no terminó; pantalla:\n{}", screen(s));
}

pub(crate) fn wait_for(s: &Session, needle: &str) {
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(10) {
        if screen(s).contains(needle) {
            return;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    panic!("timeout esperando {needle:?}; pantalla:\n{}", screen(s));
}

#[test]
fn ssh_end_to_end() {
    if !isolated_home("test") {
        return;
    }
    let home = std::env::var_os("HOME").map(std::path::PathBuf::from).unwrap();
    // Host key generated by ssh-keygen.
    let key_path = home.join("hostkey");
    let ok = std::process::Command::new("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-f"])
        .arg(&key_path)
        .status()
        .unwrap();
    assert!(ok.success());
    let host_key = russh::keys::load_secret_key(&key_path, None).unwrap();

    let srv = Srv {
        user_ca: Some(host_key.public_key().clone()),
        ..Default::default()
    };
    let pty = srv.pty.clone();
    let listener = runtime()
        .block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))
        .unwrap();
    let port = listener.local_addr().unwrap().port();
    let config = Arc::new(russh::server::Config {
        keys: vec![host_key],
        ..Default::default()
    });
    runtime().spawn(async move {
        while let Ok((sock, _)) = listener.accept().await {
            let (cfg, h) = (config.clone(), srv.clone());
            tokio::spawn(async move {
                if let Ok(running) = russh::server::run_stream(cfg, sock, h).await {
                    let _ = running.await;
                }
            });
        }
    });

    let target = SshTarget {
        alias: None,
        host: "127.0.0.1".into(),
        port,
        user: "tester".into(),
        identity_files: vec![],
        proxy_jump: None,
        auth: crate::ssh::AuthMethod::Auto,
        keychain_id: None,
        ..Default::default()
    };

    // 1st connection: unknown host -> prompt, then password prompt.
    let s = connect_session(target.clone());
    wait_for(&s, "(yes/no)");
    s.write(b"yes\r".to_vec());
    wait_for(&s, "password:");
    s.write(b"wrong\r".to_vec());
    wait_for(&s, "Permission denied");
    s.write(b"secret\r".to_vec());
    wait_for(&s, "bienvenido");
    s.write("hola ñandú\r".as_bytes().to_vec());
    wait_for(&s, "hola ñandú");
    assert_eq!(
        *pty.lock().unwrap(),
        Some((80, 24)),
        "PTY solicitado con el tamaño inicial"
    );

    let kh = std::fs::read_to_string(home.join(".ssh/known_hosts")).unwrap();
    assert!(
        kh.contains(&format!("[127.0.0.1]:{port}")),
        "host guardado en known_hosts: {kh}"
    );

    // SFTP over the same authenticated connection.
    let handle = loop {
        if let Some(h) = s.ssh_handle.lock().unwrap().clone() {
            break h;
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let names = runtime().block_on(async move {
        let ch = handle.channel_open_session().await.unwrap();
        ch.request_subsystem(true, "sftp").await.unwrap();
        let sftp =
            russh_sftp::client::SftpSession::new_with_config(ch.into_stream(), crate::sftp_panel::transfer_config())
                .await
                .unwrap();
        let home = sftp.canonicalize(".".to_string()).await.unwrap().to_string();
        let mut names: Vec<String> = sftp
            .read_dir(home.clone())
            .await
            .unwrap()
            .map(|e| e.file_name().to_string())
            .collect();
        names.sort();
        (home, names)
    });
    assert_eq!(names.0, "/home/tester");
    assert_eq!(names.1, vec!["logs", "notas.txt"]);

    // 2nd connection: host is known now -> straight to the password prompt.
    let mut s2 = connect_session(target.clone());
    s2.resize(crate::session::GridSize { cols: 132, rows: 43 }, 9, 18);
    wait_for(&s2, "password:");
    assert!(!screen(&s2).contains("(yes/no)"));
    s2.write(b"secret\r".to_vec());
    wait_for(&s2, "bienvenido");
    assert_eq!(*pty.lock().unwrap(), Some((132, 43)));
    let first = s2.ssh_handle.lock().unwrap().clone().expect("conectado");

    // Connection lost -> offer to reconnect; "r" reconnects on the same tab.
    s2.write(b"corta\r".to_vec());
    wait_for(&s2, "Press R");
    assert!(screen(&s2).contains("lost"), "{}", screen(&s2));
    assert!(s2.ssh_handle.lock().unwrap().is_none(), "sin conexión mientras espera");
    s2.write(b"r".to_vec());
    wait_count(&s2, "password:", 2);
    s2.write(b"secret\r".to_vec());
    wait_count(&s2, "bienvenido", 2);
    let reconnected_pty = *pty.lock().unwrap();
    let second = s2.ssh_handle.lock().unwrap().clone().expect("reconectado");
    assert!(!Arc::ptr_eq(&first, &second), "conexión nueva tras reconectar");

    // A clean `exit` closes the tab instead of offering to reconnect.
    s2.write(b"exit\r".to_vec());
    wait_exited(&s2);
    assert_eq!(screen(&s2).matches("Press R").count(), 1, "exit no ofrece reconectar");

    // The same through a ProxyCommand, which runs for as long as the
    // connection: what it writes to stderr is shown, and with the connection
    // still in use (as the SFTP panel or a second tab would) `exit` closes
    // the tab all the same.
    let s4 = connect_session(SshTarget {
        proxy: crate::proxy::Proxy {
            kind: crate::proxy::ProxyKind::Command,
            value: "/bin/sh -c 'echo aviso >&2; exec nc %h %p'".into(),
            ..Default::default()
        },
        ..target.clone()
    });
    wait_for(&s4, "ProxyCommand: aviso");
    wait_for(&s4, "password:");
    s4.write(b"secret\r".to_vec());
    wait_for(&s4, "bienvenido");
    let in_use = s4.ssh_handle.lock().unwrap().clone().expect("conectado");
    s4.write(b"exit\r".to_vec());
    wait_exited(&s4);
    assert!(!in_use.is_closed(), "the connection is still up");
    drop(in_use);

    // Through a SOCKS5 gateway: the name is resolved by the proxy, and the
    // host key goes to the gateway's own known_hosts, so the same address
    // on the gateway's network is asked about again instead of matching.
    let (sport, seen) = crate::gateway::testing::socks5_server("servidor-interno");
    let gw = crate::gateway::testing::socks5_gateway(sport);
    let s3 = connect_session(SshTarget {
        host: "servidor-interno".into(),
        gateway: Some(gw.clone()),
        ..target.clone()
    });
    wait_for(&s3, "(yes/no)");
    assert!(screen(&s3).contains("gateway “Prueba”"), "{}", screen(&s3));
    s3.write(b"yes\r".to_vec());
    wait_for(&s3, "password:");
    s3.write(b"secret\r".to_vec());
    wait_for(&s3, "bienvenido");
    assert_eq!(seen.lock().unwrap().as_slice(), [format!("servidor-interno:{port}")]);
    let gw_kh = std::fs::read_to_string(gw.known_hosts_path()).unwrap();
    assert!(gw_kh.contains(&format!("[servidor-interno]:{port}")), "{gw_kh}");
    let kh = std::fs::read_to_string(home.join(".ssh/known_hosts")).unwrap();
    assert!(!kh.contains("servidor-interno"), "{kh}");
    drop(s3);

    drop(s);
    drop(s2);
    assert_eq!(reconnected_pty, Some((132, 43)), "SSH size after reconnect");
    certificate_logins(&home, port);
}

/// Serve `srv` with `host_key` on a free localhost port.
fn serve(srv: Srv, host_key: russh::keys::PrivateKey) -> u16 {
    serve_with(
        srv,
        russh::server::Config {
            keys: vec![host_key],
            auth_rejection_time: Duration::from_millis(50),
            ..Default::default()
        },
    )
}

fn serve_with(srv: Srv, config: russh::server::Config) -> u16 {
    let listener = runtime()
        .block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))
        .unwrap();
    let port = listener.local_addr().unwrap().port();
    let config = Arc::new(config);
    runtime().spawn(async move {
        use std::sync::atomic::Ordering::SeqCst;
        while let Ok((sock, _)) = listener.accept().await {
            if srv.refuse.try_update(SeqCst, SeqCst, |n| n.checked_sub(1)).is_ok() {
                continue;
            }
            let (cfg, h) = (config.clone(), srv.clone());
            tokio::spawn(async move {
                if let Ok(running) = russh::server::run_stream(cfg, sock, h).await {
                    let _ = running.await;
                }
            });
        }
    });
    port
}

#[test]
fn unraid_consoles_use_separate_ssh_auth_and_the_selected_id() {
    use crate::nas::{self, ConsoleKind, Nas, NasTarget, ResourceKind};
    if !isolated_home("unraid") {
        return;
    }
    let server = Srv::default();
    let sizes = server.sizes.clone();
    let ssh_port = serve(server, keygen(&home_dir().join("hostkey")));
    let mut t = NasTarget {
        host: "127.0.0.1".into(),
        user: "tester".into(),
        ssh_port,
        resource: ResourceKind::Host,
        keychain_id: Some("unraid".into()),
        ..Default::default()
    };
    crate::keychain::set("unraid", "only-for-graphql");
    let open = |t: &NasTarget| nas::connect_session_with_snapshot(Nas::Unraid, t.clone(), None);
    let login = |s: &Session| {
        wait_for(s, "password:");
        assert!(!screen(s).contains("Permission denied"));
        s.write(b"secret\r".to_vec());
    };
    let mut shell = open(&t);
    wait_for(&shell, "(yes/no)");
    shell.write(b"yes\r".to_vec());
    login(&shell);
    wait_for(&shell, "bienvenido");
    shell.resize(crate::session::GridSize { cols: 122, rows: 30 }, 8, 16);
    shell.write(b"echo-host\r".to_vec());
    wait_for(&shell, "echo-host");
    let start = Instant::now();
    while !sizes.lock().unwrap().values().any(|&s| s == (122, 30)) {
        assert!(start.elapsed() < Duration::from_secs(5));
        std::thread::sleep(Duration::from_millis(10));
    }
    t.resource = ResourceKind::Container;
    t.resource_id = Some(format!("tower:{}", "a".repeat(64)));
    t.machine = "this-is-not-a-command".into();
    let ct = open(&t);
    login(&ct);
    wait_for(&ct, "docker exec -it aaaaaaaa");
    ct.write(b"echo-docker\r".to_vec());
    wait_for(&ct, "echo-docker");
    assert!(!screen(&ct).contains(&t.machine));
    t.console = ConsoleKind::Logs;
    let logs = open(&t);
    login(&logs);
    wait_for(&logs, "docker logs --tail 500 --follow aaaaaaaa");
    logs.write(b"must-not-be-sent\r".to_vec());
    t.resource = ResourceKind::Vm;
    t.resource_id = Some("lab:18ff9d02-d1c5-4928-86f3-fd493099c141".into());
    t.console = ConsoleKind::Auto;
    let vm = open(&t);
    login(&vm);
    wait_for(&vm, "virsh console 18ff9d02-d1c5-4928-86f3-fd493099c141");
    assert!(!screen(&logs).contains("must-not-be-sent"));
    assert_eq!(crate::keychain::get("unraid").as_deref(), Some("only-for-graphql"));

    // Exiting the host shell after a non-zero command finishes cleanly without
    // showing a console failure banner, whereas a failing exec keeps its
    // trailing diagnostic before reporting the exit code.
    shell.write(b"exit1\r".to_vec());
    wait_for(&shell, "trailing-diagnostic");
    let start = Instant::now();
    while shell.link.load(std::sync::atomic::Ordering::Relaxed) != crate::session::LINK_DOWN {
        assert!(start.elapsed() < Duration::from_secs(5));
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(shell.down.lock().unwrap().is_none());

    ct.write(b"exit1\r".to_vec());
    wait_for(&ct, "trailing-diagnostic");
    wait_for(&ct, "exited with status 1");
}

#[test]
fn unraid_vm_vnc_tunnel() {
    use crate::nas::{self, Nas, NasTarget};
    if !isolated_home("unraid-vnc") {
        return;
    }
    let listener = runtime()
        .block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))
        .unwrap();
    let display = listener.local_addr().unwrap().port() - 5900;
    let ssh_port = serve(
        Srv {
            displays: Some(format!("vnc://localhost:{display}\nspice://localhost:1\n")),
            ..Default::default()
        },
        keygen(&home_dir().join("hostkey")),
    );
    let t = NasTarget {
        host: "127.0.0.1".into(),
        user: "tester".into(),
        ssh_port,
        resource_id: Some("12345678-4321-1234-1234-123456789abc".into()),
        ..Default::default()
    };
    let s = nas::connect_session_with_snapshot(Nas::Unraid, t, None);
    wait_for(&s, "(yes/no)");
    s.write(b"yes\r".to_vec());
    wait_for(&s, "password:");
    s.write(b"secret\r".to_vec());
    runtime().block_on(async {
        tokio::time::timeout(Duration::from_secs(10), async {
            let (mut peer, _) = listener.accept().await.unwrap();
            crate::vnc_client::tests::rfb_handshake(&mut peer, 100, 80).await;
            let remote = s.remote.as_ref().unwrap();
            while !remote.is_active() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            assert!(matches!(
                &*remote.encryption.lock().unwrap(),
                crate::remote::Encryption::EndToEnd(_)
            ));
        })
        .await
        .unwrap();
    });
}

#[test]
fn unraid_vm_spice_tunnel() {
    use crate::nas::{self, Nas, NasTarget};
    if !isolated_home("unraid-spice") {
        return;
    }
    let listener = runtime()
        .block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))
        .unwrap();
    let port = listener.local_addr().unwrap().port();
    let ssh_port = serve(
        Srv {
            displays: Some(format!("spice://127.0.0.1:{port}\n")),
            ..Default::default()
        },
        keygen(&home_dir().join("hostkey")),
    );
    let t = NasTarget {
        host: "127.0.0.1".into(),
        user: "tester".into(),
        ssh_port,
        machine: "Studio".into(),
        resource_id: Some("12345678-4321-1234-1234-123456789abc".into()),
        ..Default::default()
    };
    let s = nas::connect_session_with_snapshot(Nas::Unraid, t, None);
    wait_for(&s, "(yes/no)");
    s.write(b"yes\r".to_vec());
    wait_for(&s, "password:");
    s.write(b"secret\r".to_vec());
    runtime().block_on(async {
        tokio::time::timeout(Duration::from_secs(10), async {
            let (mut peer, _) = listener.accept().await.unwrap();
            crate::spice::testing::serve(&mut peer, true, |_| ()).await.unwrap();
            drop(peer);
            wait_for(&s, "SPICE password");
            s.write(b"display-only\r".to_vec());
            let mut channels = tokio::task::JoinSet::new();
            for _ in 0..4 {
                let (peer, _) = listener.accept().await.unwrap();
                channels.spawn(crate::spice::testing::serve(peer, false, |_| ()));
            }
            let remote = s.remote.as_ref().unwrap();
            while !remote.is_active() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            assert!(matches!(
                &*remote.encryption.lock().unwrap(),
                crate::remote::Encryption::EndToEnd(_)
            ));
        })
        .await
        .unwrap();
    });
}

/// A new key pair in `path`, without a passphrase.
fn keygen(path: &std::path::Path) -> russh::keys::PrivateKey {
    crate::ssh_keys::generate_ed25519(path, "", "test").unwrap();
    russh::keys::load_secret_key(path, None).unwrap()
}

/// A server that never answers to the user "silent".
pub(crate) fn silent_server() -> u16 {
    serve(Srv::default(), keygen(&home_dir().join("hostkey")))
}

fn home_dir() -> std::path::PathBuf {
    std::env::var_os("HOME").map(Into::into).unwrap()
}

/// How to sign in as `user`, taking the server's key as it comes.
fn target_for(user: &str, port: u16) -> SshTarget {
    SshTarget {
        host: "127.0.0.1".into(),
        port,
        user: user.into(),
        options: crate::ssh::SshOptions {
            host_key: crate::ssh::HostKeyPolicy::AcceptNew,
            ..Default::default()
        },
        ..Default::default()
    }
}

fn free_port() -> u16 {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().port()
}

fn local_forward(from: u16, to: u16) -> crate::forward::Forward {
    crate::forward::Forward {
        kind: crate::forward::ForwardKind::Local,
        spec: format!("{from}:127.0.0.1:{to}"),
    }
}

fn wait_forwards(s: &Session) {
    use crate::forward::Status;
    let fw = s.forwards.clone().unwrap();
    let start = Instant::now();
    while !fw.list().iter().all(|e| e.status == Status::Active) {
        assert!(start.elapsed() < Duration::from_secs(10), "{:?}", fw.list());
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// The saved profile `id` as one that opens `t` and keeps its password: the
/// profile a tab with that target was opened from.
fn save_profile(id: &str, t: &SshTarget) {
    use crate::profiles::{Profile, ProfileKind, Store};
    let mut p = Profile::new_ssh(None, t.host.clone());
    p.id = id.into();
    if let ProfileKind::Ssh {
        port,
        port_explicit,
        user,
        save_password,
        ..
    } = &mut p.kind
    {
        (*port, *port_explicit, *save_password) = (t.port, true, true);
        user.clone_from(&t.user);
    }
    Store::edit(|s| {
        s.upsert(p);
        Ok(())
    })
    .unwrap();
}

/// Servers that ask for a code after the password or the key, whatever the
/// method chosen in the profile. The saved password is the password, never
/// the code, and stays saved when the connection drops while it is checked.
#[test]
fn logins_in_several_steps() {
    use crate::keychain;
    use crate::ssh::AuthMethod;
    if !isolated_home("steps") {
        return;
    }
    let home = home_dir();
    let port = serve(Srv::default(), keygen(&home.join("hostkey")));
    keygen(&home.join("client"));
    let code = |s: &Session| {
        wait_for(s, "Verification code");
        s.write(b"123456\r".to_vec());
        wait_for(s, "bienvenido");
    };

    let by_password = |auth| SshTarget {
        auth,
        keychain_id: Some("steps".into()),
        ..target_for("password+code", port)
    };
    save_profile("steps", &by_password(AuthMethod::Auto));
    let s = connect_session(by_password(AuthMethod::Auto));
    wait_for(&s, "password:");
    s.write(b"secret\r".to_vec());
    code(&s);
    assert_eq!(keychain::get("steps").as_deref(), Some("secret"));
    // Next time only the code is asked for.
    let s = connect_session(by_password(AuthMethod::Password));
    code(&s);
    assert!(!screen(&s).contains("password:"), "{}", screen(&s));
    assert_eq!(keychain::get("steps").as_deref(), Some("secret"));

    let by_key = |auth| SshTarget {
        auth,
        identity_files: vec![home.join("client")],
        ..target_for("key+code", port)
    };
    code(&connect_session(by_key(AuthMethod::Key)));
    let socket = home.join("agent");
    let _agent = TestAgent::start(&socket);
    assert!(
        std::process::Command::new("/usr/bin/ssh-add")
            .env("SSH_AUTH_SOCK", &socket)
            .arg("-q")
            .arg(home.join("client"))
            .status()
            .unwrap()
            .success()
    );
    code(&connect_session(SshTarget {
        identity: Some(Box::new(crate::ssh::IdentityOptions {
            agent: Some(socket.to_str().unwrap().into()),
            ..Default::default()
        })),
        ..by_key(AuthMethod::Agent)
    }));

    let cut = SshTarget {
        user: "cut".into(),
        ..by_password(AuthMethod::Password)
    };
    save_profile("steps", &cut);
    let s = connect_session(cut);
    wait_for(&s, "Press R");
    assert!(screen(&s).contains("connection was lost"), "{}", screen(&s));
    assert_eq!(keychain::get("steps").as_deref(), Some("secret"));
}

/// Keyboard-interactive as PAM does it: a wrong password is asked for again,
/// in the same exchange or in a new one, and the one saved is the one that
/// signed in. It is saved for the profile as it is then: a tab outlives
/// changes to its profile, and neither takes the password of what the
/// profile points at now, nor leaves its own there or for a profile that is
/// gone.
#[test]
fn passwords_are_saved_for_what_they_were_typed_for() {
    use crate::keychain;
    use crate::profiles::Store;
    if !isolated_home("pam") {
        return;
    }
    let port = serve(Srv::default(), keygen(&home_dir().join("hostkey")));
    let target = SshTarget {
        keychain_id: Some("pam-profile".into()),
        ..target_for("pam", port)
    };
    save_profile("pam-profile", &target);

    let s = connect_session(target.clone());
    wait_for(&s, "Password:");
    s.write(b"wrong\r".to_vec());
    // Refused: asked again without signing in from the start.
    wait_for(&s, "Permission denied");
    wait_count(&s, "Password:", 2);
    assert!(!screen(&s).contains("Press R"), "{}", screen(&s));
    s.write(b"almost\r".to_vec());
    wait_count(&s, "Password:", 3);
    s.write(b"secret\r".to_vec());
    wait_for(&s, "bienvenido");
    assert_eq!(keychain::get("pam-profile").as_deref(), Some("secret"));
    drop(s);

    // The profile now signs in as someone else, with another password saved.
    save_profile("pam-profile", &target_for("other", port));
    keychain::set("pam-profile", "of-the-other");
    let s = connect_session(target.clone());
    wait_for(&s, "Password:");
    assert!(!screen(&s).contains("no longer valid"), "{}", screen(&s));
    s.write(b"secret\r".to_vec());
    wait_for(&s, "bienvenido");
    assert_eq!(keychain::get("pam-profile").as_deref(), Some("of-the-other"));
    drop(s);

    // The profile is gone: nothing is left in the Keychain for it.
    keychain::forget("pam-profile");
    Store::edit(|store| {
        store.profiles.retain(|p| p.id != "pam-profile");
        Ok(())
    })
    .unwrap();
    let s = connect_session(target);
    wait_for(&s, "Password:");
    s.write(b"secret\r".to_vec());
    wait_for(&s, "bienvenido");
    assert!(keychain::mock::items("pam-profile").is_empty());
}

/// A paste much larger than what the server takes at once, to a server that
/// echoes it; and closing the tab while a server that no longer reads holds
/// one, which must let go of the connection and its forwards.
#[test]
fn a_long_paste_never_blocks_the_tab() {
    if !isolated_home("paste") {
        return;
    }
    let port = serve_with(
        Srv::default(),
        russh::server::Config {
            keys: vec![keygen(&home_dir().join("hostkey"))],
            window_size: 24 * 1024,
            ..Default::default()
        },
    );
    keygen(&home_dir().join("client"));
    let lport = free_port();
    let s = connect_session(SshTarget {
        identity_files: vec![home_dir().join("client")],
        forwards: vec![local_forward(lport, echo_server())],
        ..target_for("key", port)
    });
    wait_for(&s, "bienvenido");
    wait_forwards(&s);
    let mut paste = b"0123456789abcde\r".repeat(200_000 / 16);
    paste.extend(b"the end\r");
    s.write(paste);
    wait_for(&s, "the end");

    s.write(b"stall\r".to_vec());
    std::thread::sleep(Duration::from_millis(200));
    s.write(vec![b'x'; 200_000]);
    std::thread::sleep(Duration::from_millis(200));
    drop(s);
    let start = Instant::now();
    while std::net::TcpStream::connect(("127.0.0.1", lport)).is_ok() {
        assert!(start.elapsed() < Duration::from_secs(8), "the forward outlived its tab");
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// A forwarded connection whose client stops reading holds only itself: the
/// shell and the other forwards go on, and it gets the rest when it reads.
#[test]
fn a_stalled_forward_does_not_freeze_the_connection() {
    use std::io::{Read, Write};
    const TOTAL: usize = 12 * 1024 * 1024;
    if !isolated_home("flood") {
        return;
    }
    let flood = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let fport = flood.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for mut c in flood.incoming().flatten() {
            std::thread::spawn(move || {
                let block: Vec<u8> = (0..=255).cycle().take(64 * 1024).collect();
                for _ in 0..TOTAL / block.len() {
                    if c.write_all(&block).is_err() {
                        break;
                    }
                }
            });
        }
    });
    let port = serve(Srv::default(), keygen(&home_dir().join("hostkey")));
    keygen(&home_dir().join("client"));
    let (stalled, echo) = (free_port(), free_port());
    let s = connect_session(SshTarget {
        identity_files: vec![home_dir().join("client")],
        forwards: vec![local_forward(stalled, fport), local_forward(echo, echo_server())],
        ..target_for("key", port)
    });
    wait_for(&s, "bienvenido");
    wait_forwards(&s);
    let mut c = std::net::TcpStream::connect(("127.0.0.1", stalled)).unwrap();
    // A channel nobody reads at all, as a stuck SFTP one would be.
    let handle = live_handle(&s);
    let idle = runtime()
        .block_on(handle.channel_open_direct_tcpip("127.0.0.1", u32::from(fport), "127.0.0.1", 0))
        .unwrap();
    std::thread::sleep(Duration::from_millis(1000));
    ping(echo);
    s.write(b"still here\r".to_vec());
    wait_for(&s, "still here");
    // Late, but whole.
    c.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let (mut got, mut buf) = (0usize, vec![0u8; 64 * 1024]);
    while got < TOTAL {
        let n = c.read(&mut buf).unwrap();
        assert!(n > 0, "cut at {got}");
        assert!(buf[..n].iter().enumerate().all(|(i, b)| *b == ((got + i) % 256) as u8));
        got += n;
    }
    ping(echo);
    drop((idle, handle));
}

/// Without a free descriptor a forward can't take a new connection: the ones
/// it has go on, and it takes new ones as soon as there is.
#[test]
fn a_forward_outlives_running_out_of_descriptors() {
    use std::io::{Read, Write};
    use std::os::fd::AsRawFd;
    if !isolated_home("emfile") {
        return;
    }
    let port = serve(Srv::default(), keygen(&home_dir().join("hostkey")));
    keygen(&home_dir().join("client"));
    let lport = free_port();
    let s = connect_session(SshTarget {
        identity_files: vec![home_dir().join("client")],
        forwards: vec![local_forward(lport, echo_server())],
        ..target_for("key", port)
    });
    wait_for(&s, "bienvenido");
    wait_forwards(&s);
    let mut live = std::net::TcpStream::connect(("127.0.0.1", lport)).unwrap();
    live.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut echo = |text: &[u8]| {
        live.write_all(text).unwrap();
        let mut b = vec![0u8; text.len()];
        live.read_exact(&mut b).unwrap();
        assert_eq!(b, text);
    };
    echo(b"before");

    // Its descriptor is taken now: only the forward's side will lack one.
    let late = {
        let _in = runtime().enter();
        tokio::net::TcpSocket::new_v4().unwrap()
    };
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: reads and writes a struct we own.
    assert_eq!(unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &raw mut limit) }, 0);
    let set = |cur: libc::rlim_t| {
        let l = libc::rlimit { rlim_cur: cur, ..limit };
        // SAFETY: a valid struct; this process runs only this test.
        assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &raw const l) }, 0);
    };
    let next = std::fs::File::open("/dev/null").unwrap().as_raw_fd();
    set(next as libc::rlim_t);
    let addr = std::net::SocketAddr::from(([127, 0, 0, 1], lport));
    let connected =
        runtime().block_on(async { tokio::time::timeout(Duration::from_secs(5), late.connect(addr)).await });
    std::thread::sleep(Duration::from_millis(400));
    echo(b"during");
    set(limit.rlim_cur);
    drop(connected);
    ping(lport);
    echo(b"after");
}

/// "Reconnect by itself" goes on until the server is back, and stops when it
/// is there but refuses the key, or shows another host key.
#[test]
fn reconnects_until_the_server_is_back() {
    use crate::session::DownWait;
    use std::sync::atomic::Ordering::SeqCst;
    if !isolated_home("retry") {
        return;
    }
    let srv = Srv::default();
    let (refuse, deny) = (srv.refuse.clone(), srv.deny_keys.clone());
    let port = serve(srv, keygen(&home_dir().join("hostkey")));
    keygen(&home_dir().join("client"));
    let mut target = target_for("key", port);
    target.identity_files = vec![home_dir().join("client")];
    target.auth = crate::ssh::AuthMethod::Key;
    target.options.auto_reconnect = true;
    // Never connected yet: the user decides.
    refuse.store(1, SeqCst);
    let s = connect_session(target.clone());
    wait_for(&s, "Press R");
    assert!(!screen(&s).contains("Reconnecting in"), "{}", screen(&s));
    s.write(b"r".to_vec());
    wait_for(&s, "bienvenido");

    refuse.store(3, SeqCst);
    s.write(b"corta\r".to_vec());
    wait_count(&s, "bienvenido", 2);
    assert_eq!(refuse.load(SeqCst), 0);
    assert_eq!(screen(&s).matches("Reconnecting in").count(), 4, "{}", screen(&s));

    let gives_up = |s: &Session, why: &str| {
        s.write(b"corta\r".to_vec());
        wait_for(s, why);
        wait_for(s, "Press R");
        std::thread::sleep(Duration::from_millis(300));
        assert!(s.down_info().is_some_and(|d| d.wait == DownWait::Choice));
    };
    deny.store(true, SeqCst);
    gives_up(&s, "authentication failed");
    deny.store(false, SeqCst);
    let s = connect_session(target);
    wait_for(&s, "bienvenido");
    let other = std::fs::read_to_string(home_dir().join("client.pub")).unwrap();
    std::fs::write(
        home_dir().join(".ssh/known_hosts"),
        format!("[127.0.0.1]:{port} {other}"),
    )
    .unwrap();
    gives_up(&s, "HAS CHANGED");
}

/// A TCP echo server on a free localhost port.
fn echo_server() -> u16 {
    let echo = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = echo.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for s in echo.incoming().flatten() {
            std::thread::spawn(move || {
                let mut r = s.try_clone().unwrap();
                let mut w = s;
                let _ = std::io::copy(&mut r, &mut w);
            });
        }
    });
    port
}

fn ping(port: u16) {
    use std::io::{Read, Write};
    let mut c = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
    c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    c.write_all(b"ping").unwrap();
    let mut b = [0u8; 4];
    c.read_exact(&mut b).unwrap();
    assert_eq!(&b, b"ping");
}

pub(crate) fn live_handle(s: &Session) -> crate::ssh::SshHandle {
    let start = Instant::now();
    loop {
        if let Some(h) = s.ssh_handle.lock().unwrap().clone() {
            return h;
        }
        assert!(start.elapsed() < Duration::from_secs(10), "{}", screen(s));
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Several connections through the same SSH gateway, as a display's: one
/// sign-in, also behind another gateway; and once it is gone, a new one.
#[test]
fn connections_share_the_sign_in_of_their_gateway() {
    use std::sync::atomic::Ordering::SeqCst;
    if !isolated_home("tunnels") {
        return;
    }
    let srv = Srv::default();
    let logins = srv.logins.clone();
    let mut rng = russh::keys::key::safe_rng();
    let key = russh::keys::PrivateKey::random(&mut rng, russh::keys::Algorithm::Ed25519).unwrap();
    let port = serve(srv, key);
    let echo = echo_server();
    runtime().block_on(async {
        // The way to the gateway, to cut it.
        let relay = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let relay_port = relay.local_addr().unwrap().port();
        let open = Arc::new(std::sync::Mutex::new(tokio::task::JoinSet::new()));
        let relayed = open.clone();
        tokio::spawn(async move {
            while let Ok((c, _)) = relay.accept().await {
                let s = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
                relayed.lock().unwrap().spawn(crate::forward::pipe(c, s));
            }
        });
        let gateway = |port: u16, via: Option<crate::gateway::Gateway>| crate::gateway::Gateway {
            id: format!("gw{port}"),
            kind: crate::gateway::GatewayKind::Ssh {
                jump: format!("mfa@127.0.0.1:{port}"),
            },
            via: via.map(Box::new),
            ..crate::gateway::testing::socks5_gateway(0)
        };
        let (screen, seen) = flume::unbounded();
        let (type_, keys) = flume::unbounded();
        let tty = crate::ssh::Tty::new(screen, keys).sharing_tunnels();
        let to_echo = |gw: crate::gateway::Gateway| {
            let tty = tty.clone();
            async move {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                let policy = crate::ssh::HostKeyPolicy::AcceptNew;
                let r = crate::gateway::connect_with_policy(&gw, "127.0.0.1", echo, "", policy, &tty);
                let mut s = tokio::time::timeout(Duration::from_secs(10), r)
                    .await
                    .expect("stuck")
                    .unwrap();
                s.write_all(b"ping").await.unwrap();
                let mut b = [0; 4];
                s.read_exact(&mut b).await.unwrap();
                assert_eq!(&b, b"ping");
                s
            }
        };
        let code = || type_.send(b"123456\r".to_vec()).unwrap();
        let one = gateway(relay_port, None);
        code();
        let (mut a, _b, _c) = tokio::join!(to_echo(one.clone()), to_echo(one.clone()), to_echo(one.clone()));
        assert_eq!(logins.load(SeqCst), 1);
        assert!(!tty.lost_a_tunnel().await);

        // Behind the other, that has its own connection for it.
        let two = gateway(port, Some(one.clone()));
        code();
        code();
        let _d = to_echo(two.clone()).await;
        let _e = to_echo(two).await;
        assert_eq!(logins.load(SeqCst), 3);

        // To what goes through it, one that is gone looks like an end.
        open.lock().unwrap().abort_all();
        use tokio::io::AsyncReadExt;
        assert_eq!(a.read(&mut [0; 4]).await.unwrap(), 0);
        assert!(tty.lost_a_tunnel().await);
        code();
        let _f = to_echo(one.clone()).await;
        assert_eq!(logins.load(SeqCst), 4);
        assert!(!tty.lost_a_tunnel().await);

        // A sign-in the user leaves isn't asked for again by the next.
        open.lock().unwrap().abort_all();
        assert!(tty.lost_a_tunnel().await);
        type_.send(b"\x03".to_vec()).unwrap();
        for _ in 0..2 {
            let policy = crate::ssh::HostKeyPolicy::AcceptNew;
            let r = crate::gateway::connect_with_policy(&one, "127.0.0.1", echo, "", policy, &tty);
            let e = tokio::time::timeout(Duration::from_secs(10), r)
                .await
                .expect("asked again");
            assert!(e.err().unwrap().contains("Cancelled"));
        }
        let text: Vec<u8> = seen.drain().flatten().collect();
        let asked = String::from_utf8_lossy(&text).matches("Verification code").count();
        assert_eq!(asked, 5);
    });
}

/// "Duplicate over this connection": one sign-in with a second factor, a PTY
/// of its own per tab, and either tab can close while the other keeps its
/// shell, SFTP and the forwards. Once the connection is gone, a new one (with
/// its sign-in) is needed, and a copy then joins that one.
#[test]
fn shared_connection_duplicate() {
    use crate::forward::{Forward, ForwardKind, Status};
    use crate::session::GridSize;
    use std::sync::atomic::Ordering::SeqCst;
    if !isolated_home("dup") {
        return;
    }
    let home = std::env::var_os("HOME").map(std::path::PathBuf::from).unwrap();
    let key_path = home.join("hostkey");
    assert!(
        std::process::Command::new("/usr/bin/ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", "", "-f"])
            .arg(&key_path)
            .status()
            .unwrap()
            .success()
    );
    let srv = Srv::default();
    let (sizes, logins) = (srv.sizes.clone(), srv.logins.clone());
    let port = serve(srv, russh::keys::load_secret_key(&key_path, None).unwrap());
    let eport = echo_server();
    let lport = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let target = SshTarget {
        host: "127.0.0.1".into(),
        port,
        user: "mfa".into(),
        forwards: vec![Forward {
            kind: ForwardKind::Local,
            spec: format!("{lport}:127.0.0.1:{eport}"),
        }],
        options: crate::ssh::SshOptions {
            host_key: crate::ssh::HostKeyPolicy::AcceptNew,
            ..Default::default()
        },
        ..Default::default()
    };
    let t1 = connect_session(target);
    wait_for(&t1, "Verification code");
    t1.write(b"123456\r".to_vec());
    wait_for(&t1, "bienvenido");
    assert_eq!(logins.load(SeqCst), 1);
    let fw = t1.forwards.clone().unwrap();
    let start = Instant::now();
    while !fw.list().iter().all(|e| e.status == Status::Active) {
        assert!(start.elapsed() < Duration::from_secs(10), "{:?}", fw.list());
        std::thread::sleep(Duration::from_millis(20));
    }
    ping(lport);

    // A second shell on the same connection: no prompt, no new sign-in.
    let mut t2 = crate::ssh::duplicate_session(&t1).unwrap();
    wait_for(&t2, "bienvenido");
    assert!(screen(&t2).contains("no new sign-in"), "{}", screen(&t2));
    assert!(!screen(&t2).contains("Verification code"));
    assert_eq!(logins.load(SeqCst), 1);
    assert!(Arc::ptr_eq(&live_handle(&t1), &live_handle(&t2)));
    assert!(Arc::ptr_eq(
        &t1.forwards.clone().unwrap(),
        &t2.forwards.clone().unwrap()
    ));

    // Each tab sizes its own PTY and gets only its own output.
    let mut t1 = t1;
    t1.resize(GridSize { cols: 100, rows: 30 }, 9, 18);
    t2.resize(GridSize { cols: 132, rows: 43 }, 9, 18);
    let start = Instant::now();
    loop {
        let now: Vec<(u32, u32)> = sizes.lock().unwrap().values().copied().collect();
        if now.contains(&(100, 30)) && now.contains(&(132, 43)) {
            break;
        }
        assert!(start.elapsed() < Duration::from_secs(10), "{now:?}");
        std::thread::sleep(Duration::from_millis(20));
    }
    t1.write(b"uno\r".to_vec());
    t2.write(b"dos\r".to_vec());
    wait_for(&t1, "uno");
    wait_for(&t2, "dos");
    assert!(!screen(&t1).contains("dos") && !screen(&t2).contains("uno"));

    // Closing the first tab leaves the second its shell, the forward and SFTP.
    drop(t1);
    std::thread::sleep(Duration::from_millis(400));
    t2.write(b"sigue\r".to_vec());
    wait_for(&t2, "sigue");
    ping(lport);
    let handle = live_handle(&t2);
    let home_dir = runtime().block_on(async move {
        let ch = handle.channel_open_session().await.unwrap();
        ch.request_subsystem(true, "sftp").await.unwrap();
        let sftp = russh_sftp::client::SftpSession::new(ch.into_stream()).await.unwrap();
        sftp.canonicalize(".".to_string()).await.unwrap().to_string()
    });
    assert_eq!(home_dir, "/home/tester");

    // With the connection gone there is nothing to share: reconnecting signs
    // in again, and a copy joins that new connection.
    t2.write(b"corta\r".to_vec());
    wait_for(&t2, "Press R");
    assert!(crate::ssh::duplicate_session(&t2).is_err());
    t2.write(b"r".to_vec());
    wait_for(&t2, "Verification code");
    t2.write(b"123456\r".to_vec());
    wait_count(&t2, "bienvenido", 2);
    assert_eq!(logins.load(SeqCst), 2);
    let t3 = crate::ssh::duplicate_session(&t2).unwrap();
    wait_for(&t3, "bienvenido");
    assert_eq!(logins.load(SeqCst), 2);
    let start = Instant::now();
    while !fw.list().iter().all(|e| e.status == Status::Active) {
        assert!(start.elapsed() < Duration::from_secs(10), "{:?}", fw.list());
        std::thread::sleep(Duration::from_millis(20));
    }
    // Closing the copy leaves the original as it was.
    drop(t3);
    std::thread::sleep(Duration::from_millis(400));
    t2.write(b"vale\r".to_vec());
    wait_for(&t2, "vale");
    ping(lport);
    drop(t2);
}

/// Keep the test agent in the foreground so even a failed assertion stops it.
pub(crate) struct TestAgent(std::process::Child);

impl TestAgent {
    pub(crate) fn start(socket: &std::path::Path) -> Self {
        let mut agent = Self(
            std::process::Command::new("/usr/bin/ssh-agent")
                .args(["-D", "-a"])
                .arg(socket)
                .stdout(std::process::Stdio::null())
                .spawn()
                .unwrap(),
        );
        let start = Instant::now();
        while !socket.exists() {
            assert!(agent.0.try_wait().unwrap().is_none(), "agent exited before startup");
            assert!(start.elapsed() < Duration::from_secs(5), "agent did not start");
            std::thread::sleep(Duration::from_millis(10));
        }
        agent
    }
}

impl Drop for TestAgent {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// A plain key cannot log in as cert-test. Exercise sibling certificates,
/// agent certificates and CertificateFile with an isolated signing agent.
fn certificate_logins(home: &std::path::Path, port: u16) {
    use crate::ssh::AuthMethod;
    use std::process::Command;
    for args in [
        &["-q", "-t", "ed25519", "-N", "", "-f", "client"][..],
        &[
            "-q",
            "-s",
            "hostkey",
            "-I",
            "test-client",
            "-n",
            "cert-test",
            "-V",
            "-1m:+10m",
            "client.pub",
        ],
    ] {
        assert!(
            Command::new("/usr/bin/ssh-keygen")
                .current_dir(home)
                .args(args)
                .status()
                .unwrap()
                .success()
        );
    }
    let from_disk = connect_session(SshTarget {
        host: "127.0.0.1".into(),
        port,
        user: "cert-test".into(),
        auth: AuthMethod::Key,
        identity_files: vec![home.join("client")],
        ..Default::default()
    });
    wait_for(&from_disk, "bienvenido");
    drop(from_disk);

    let socket = home.join("agent");
    let _agent = TestAgent::start(&socket);
    let add_key = || {
        assert!(
            Command::new("/usr/bin/ssh-add")
                .current_dir(home)
                .env("SSH_AUTH_SOCK", &socket)
                .args(["-q", "client"])
                .status()
                .unwrap()
                .success()
        )
    };
    // ssh-add includes the sibling certificate. Hide it on disk to exercise
    // an agent that exposes the certificate as its own identity.
    add_key();
    std::fs::rename(home.join("client-cert.pub"), home.join("explicit.pub")).unwrap();
    let cfg = crate::ssh_config::SshConfig::parse(&format!(
        "Host fixture\n HostName 127.0.0.1\n Port {port}\n User cert-test\n IdentityAgent ~/agent\n"
    ));
    let mut target = SshTarget::resolve("fixture", &cfg);
    target.auth = AuthMethod::Agent;
    let native = connect_session(target);
    wait_for(&native, "bienvenido");
    drop(native);
    // Replace both identities with only the plain key. The certificate
    // now has to come from CertificateFile and be signed using that key.
    assert!(
        Command::new("/usr/bin/ssh-add")
            .env("SSH_AUTH_SOCK", &socket)
            .args(["-q", "-D"])
            .status()
            .unwrap()
            .success()
    );
    add_key();
    std::fs::remove_file(home.join("client")).unwrap();
    let cfg = crate::ssh_config::SshConfig::parse(&format!(
        "Host fixture\n HostName 127.0.0.1\n Port {port}\n User cert-test\n IdentityAgent ~/agent\n \
         IdentitiesOnly yes\n IdentityFile ~/client.pub\n CertificateFile ~/explicit.pub\n"
    ));
    let mut target = SshTarget::resolve("fixture", &cfg);
    target.auth = AuthMethod::Agent;
    let from_agent = connect_session(target);
    wait_for(&from_agent, "bienvenido");
}

/// Keep the real ~/.ssh/known_hosts untouched.
pub(crate) fn isolated_home(tag: &str) -> bool {
    let test = std::thread::current().name().unwrap().to_owned();
    if std::env::var("CEFIRO_TEST_CHILD").as_deref() == Ok(test.as_str()) {
        return true;
    }
    // Leave room for the ssh-agent socket under macOS's sockaddr_un limit.
    use std::os::unix::fs::DirBuilderExt;
    let home = std::path::Path::new("/tmp").join(crate::profiles::new_id(tag));
    std::fs::DirBuilder::new().mode(0o700).create(&home).unwrap();
    std::fs::create_dir_all(home.join(".ssh")).unwrap();
    let result = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", &test, "--include-ignored", "--test-threads=1"])
        .env("CEFIRO_TEST_CHILD", &test)
        .env("HOME", &home)
        .env_remove("SSH_AUTH_SOCK")
        .status();
    let _ = std::fs::remove_dir_all(&home);
    assert!(result.unwrap().success());
    false
}

/// Against a real OpenSSH: CEFIRO_TERMINAL_SSHD_PORT, CEFIRO_TERMINAL_SSHD_KEY must be set.
#[test]
#[ignore]
fn real_openssh_sftp() {
    if !isolated_home("sftp") {
        return;
    }
    let port: u16 = std::env::var("CEFIRO_TERMINAL_SSHD_PORT").unwrap().parse().unwrap();
    let key = std::env::var("CEFIRO_TERMINAL_SSHD_KEY").unwrap();
    let target = SshTarget {
        alias: None,
        host: "127.0.0.1".into(),
        port,
        user: std::env::var("USER").unwrap(),
        identity_files: vec![key.into()],
        proxy_jump: None,
        auth: crate::ssh::AuthMethod::Auto,
        keychain_id: None,
        ..Default::default()
    };
    let s = connect_session(target);
    let start = Instant::now();
    let handle = loop {
        if screen(&s).contains("(yes/no)") {
            s.write(b"yes\r".to_vec());
        }
        if let Some(h) = s.ssh_handle.lock().unwrap().clone() {
            break h;
        }
        assert!(start.elapsed() < Duration::from_secs(10), "{}", screen(&s));
        std::thread::sleep(Duration::from_millis(50));
    };
    std::thread::sleep(Duration::from_millis(500));
    let r = runtime().block_on(async move {
        let ch = handle.channel_open_session().await.map_err(|e| format!("open: {e}"))?;
        ch.request_subsystem(true, "sftp")
            .await
            .map_err(|e| format!("subsys: {e}"))?;
        let sftp =
            russh_sftp::client::SftpSession::new_with_config(ch.into_stream(), crate::sftp_panel::transfer_config())
                .await
                .map_err(|e| format!("init: {e}"))?;
        let home = sftp
            .canonicalize(".".to_string())
            .await
            .map_err(|e| format!("canon: {e}"))?
            .to_string();
        let n = sftp
            .read_dir(home.clone())
            .await
            .map_err(|e| format!("readdir: {e}"))?
            .count();
        Ok::<_, String>((home, n))
    });
    eprintln!("{r:?}\n{}", screen(&s));
    r.unwrap();
}

/// Transfers against a real OpenSSH (same env vars as above).
#[test]
#[ignore]
fn real_openssh_transfers() {
    if !isolated_home("xfer") {
        return;
    }
    use crate::sftp_panel::{download_file, upload_file};
    let port: u16 = std::env::var("CEFIRO_TERMINAL_SSHD_PORT").unwrap().parse().unwrap();
    let key = std::env::var("CEFIRO_TERMINAL_SSHD_KEY").unwrap();
    let target = SshTarget {
        alias: None,
        host: "127.0.0.1".into(),
        port,
        user: std::env::var("USER").unwrap(),
        identity_files: vec![key.into()],
        proxy_jump: None,
        auth: crate::ssh::AuthMethod::Auto,
        keychain_id: None,
        ..Default::default()
    };
    let s = connect_session(target);
    let start = Instant::now();
    let mut answered = false;
    let handle = loop {
        if !answered && screen(&s).contains("(yes/no)") {
            s.write(b"yes\r".to_vec());
            answered = true;
        }
        if let Some(h) = s.ssh_handle.lock().unwrap().clone() {
            break h;
        }
        assert!(start.elapsed() < Duration::from_secs(10), "{}", screen(&s));
        std::thread::sleep(Duration::from_millis(50));
    };
    let dir = std::env::temp_dir().join(format!("cefiro-terminal-xfer-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let data: Vec<u8> = (0..3_000_000u32).map(|i| (i * 7 % 251) as u8).collect();
    std::fs::write(dir.join("src.bin"), &data).unwrap();
    let d = dir.clone();
    let r = runtime().block_on(async move {
        let ch = handle.channel_open_session().await.map_err(|e| e.to_string())?;
        ch.request_subsystem(true, "sftp").await.map_err(|e| e.to_string())?;
        let sftp =
            crate::sftp_panel::SftpSession::new_with_config(ch.into_stream(), crate::sftp_panel::transfer_config())
                .await
                .map_err(|e| e.to_string())?;
        let remote = d.join("up.bin").to_string_lossy().to_string();
        let mut up = 0;
        upload_file(
            &sftp,
            &d.join("src.bin"),
            remote.clone(),
            &Default::default(),
            &Default::default(),
            |n| up += n,
        )
        .await
        .map_err(|e| format!("upload: {e}"))?;
        let mut down = 0;
        download_file(
            &sftp,
            remote,
            &d.join("down.bin"),
            &Default::default(),
            &Default::default(),
            |n| down += n,
        )
        .await
        .map_err(|e| format!("download: {e}"))?;
        Ok::<_, String>((up, down))
    });
    eprintln!("{r:?}");
    let (up, down) = r.unwrap();
    assert_eq!((up, down), (data.len() as u64, data.len() as u64));
    assert_eq!(std::fs::read(dir.join("up.bin")).unwrap(), data);
    assert_eq!(std::fs::read(dir.join("down.bin")).unwrap(), data);

    // Folders: upload a tree, rename, chmod, download it back, delete it.
    use crate::sftp_panel::{download_dir, remove_dir_all, upload_dir};
    let tree = dir.join("arbol");
    std::fs::create_dir_all(tree.join("sub/más")).unwrap();
    std::fs::write(tree.join("a.txt"), b"hola").unwrap();
    std::fs::write(tree.join("sub/más/b.txt"), b"adios").unwrap();
    let remote_root = dir.join("remoto");
    std::fs::create_dir_all(&remote_root).unwrap();
    let (rr, d, t) = (remote_root.to_string_lossy().to_string(), dir.clone(), tree.clone());
    let handle = s.ssh_handle.lock().unwrap().clone().unwrap();
    runtime()
        .block_on(async move {
            let ch = handle.channel_open_session().await.map_err(|e| e.to_string())?;
            ch.request_subsystem(true, "sftp").await.map_err(|e| e.to_string())?;
            let sftp =
                crate::sftp_panel::SftpSession::new_with_config(ch.into_stream(), crate::sftp_panel::transfer_config())
                    .await
                    .map_err(|e| e.to_string())?;
            let mut total = 0;
            upload_dir(
                &sftp,
                &t,
                &rr,
                &Default::default(),
                &Default::default(),
                |n| total = n,
                |_| {},
            )
            .await?;
            assert_eq!(total, 9);
            // Again, several at once and skipping what is there: nothing is copied,
            // but the progress still adds up.
            let skip = crate::sftp_panel::XferOpts {
                on_exists: crate::sftp_panel::OnExists::Skip,
                parallel: 4,
                ..Default::default()
            };
            let mut done = 0;
            let skipped = upload_dir(&sftp, &t, &rr, &Default::default(), &skip, |_| {}, |n| done += n).await?;
            assert_eq!((skipped.skipped, done), (2, 9));
            sftp.rename(format!("{rr}/arbol"), format!("{rr}/árbol"))
                .await
                .map_err(|e| e.to_string())?;
            let attrs = russh_sftp::protocol::FileAttributes {
                permissions: Some(0o600),
                ..russh_sftp::protocol::FileAttributes::empty()
            };
            sftp.set_metadata(format!("{rr}/árbol/a.txt"), attrs)
                .await
                .map_err(|e| e.to_string())?;
            let m = sftp
                .metadata(format!("{rr}/árbol/a.txt"))
                .await
                .map_err(|e| e.to_string())?;
            assert_eq!(m.permissions.map(|p| p & 0o777), Some(0o600), "chmod aplicado");
            download_dir(
                &sftp,
                &format!("{rr}/árbol"),
                &d.join("bajado"),
                &Default::default(),
                &Default::default(),
                |_| {},
                |_| {},
            )
            .await?;
            remove_dir_all(&sftp, &format!("{rr}/árbol")).await?;
            Ok::<_, String>(())
        })
        .unwrap();
    assert_eq!(std::fs::read(dir.join("bajado/sub/más/b.txt")).unwrap(), b"adios");
    assert_eq!(std::fs::read(dir.join("bajado/a.txt")).unwrap(), b"hola");
    assert!(!remote_root.join("árbol").exists(), "la carpeta remota se borró");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Forwards (L/R/D, added live too), agent forwarding, ProxyCommand and a host
/// certificate, against a real OpenSSH. Also needs CEFIRO_TERMINAL_SSHD_CA (CA public key
/// that signed the server's HostCertificate).
#[test]
#[ignore]
fn real_openssh_extras() {
    use crate::forward::{Forward, ForwardKind, Status};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let port: u16 = std::env::var("CEFIRO_TERMINAL_SSHD_PORT").unwrap().parse().unwrap();
    let key = std::env::var("CEFIRO_TERMINAL_SSHD_KEY").unwrap();
    let ca = std::fs::read_to_string(std::env::var("CEFIRO_TERMINAL_SSHD_CA").unwrap()).unwrap();
    if !isolated_home("extras") {
        return;
    }
    let home = std::path::PathBuf::from(std::env::var("HOME").unwrap());
    // Only the CA is trusted: no plain key in known_hosts.
    std::fs::write(
        home.join(".ssh/known_hosts"),
        format!("@cert-authority [127.0.0.1]:{port} {ca}"),
    )
    .unwrap();
    // An empty agent to forward.
    let sock = home.join("agent.sock");
    let _agent = TestAgent::start(&sock);

    // Echo server on this Mac, reached through -R; the other forwards go to
    // that listener on the server, so it can run anywhere (a container).
    let echo = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let eport = echo.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for s in echo.incoming().flatten() {
            std::thread::spawn(move || {
                let mut r = s.try_clone().unwrap();
                let mut w = s;
                let _ = std::io::copy(&mut r, &mut w);
            });
        }
    });
    let free = || {
        std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port()
    };
    let (pl, pd, pr, plive) = (free(), free(), free(), free());

    let target = SshTarget {
        host: "127.0.0.1".into(),
        port,
        user: std::env::var("USER").unwrap(),
        identity_files: vec![key.into()],
        identity: Some(Box::new(crate::ssh::IdentityOptions {
            agent: Some(sock.to_str().unwrap().into()),
            ..Default::default()
        })),
        forwards: vec![
            Forward {
                kind: ForwardKind::Local,
                spec: format!("{pl}:127.0.0.1:{pr}"),
            },
            Forward {
                kind: ForwardKind::Dynamic,
                spec: format!("{pd}"),
            },
            Forward {
                kind: ForwardKind::Remote,
                spec: format!("{pr}:127.0.0.1:{eport}"),
            },
        ],
        agent_forward: true,
        proxy: crate::proxy::Proxy {
            kind: crate::proxy::ProxyKind::Command,
            value: "nc %h %p".into(),
            ..Default::default()
        },
        ..Default::default()
    };
    let s = connect_session(target);
    wait_for(&s, "Valid host certificate");
    assert!(!screen(&s).contains("(yes/no)"), "el certificado evita la pregunta");
    let fw = s.forwards.clone().unwrap();
    let start = Instant::now();
    while !fw.list().iter().all(|e| e.status == Status::Active) {
        assert!(start.elapsed() < Duration::from_secs(10), "{:?}", fw.list());
        std::thread::sleep(Duration::from_millis(50));
    }

    let ping = |mut c: std::net::TcpStream| {
        use std::io::{Read, Write};
        c.write_all(b"ping").unwrap();
        let mut b = [0u8; 4];
        c.read_exact(&mut b).unwrap();
        assert_eq!(&b, b"ping");
    };
    ping(std::net::TcpStream::connect(("127.0.0.1", pl)).unwrap()); // -L, then -R back
    runtime().block_on(async {
        // -D through our own SOCKS client.
        let p = crate::proxy::Proxy {
            kind: crate::proxy::ProxyKind::Socks5,
            value: format!("127.0.0.1:{pd}"),
            ..Default::default()
        };
        let mut c = crate::proxy::connect(&p, "127.0.0.1", pr, "u").await.unwrap();
        c.write_all(b"ping").await.unwrap();
        let mut b = [0u8; 4];
        c.read_exact(&mut b).await.unwrap();
        assert_eq!(&b, b"ping");
    });

    // A forward added while connected, then removed.
    let handle = s.ssh_handle.lock().unwrap().clone();
    fw.add(
        Forward {
            kind: ForwardKind::Local,
            spec: format!("{plive}:127.0.0.1:{pr}"),
        },
        handle.clone(),
    )
    .unwrap();
    std::thread::sleep(Duration::from_millis(300));
    ping(std::net::TcpStream::connect(("127.0.0.1", plive)).unwrap());
    let id = fw.list().last().unwrap().id;
    fw.remove(id, handle);
    std::thread::sleep(Duration::from_millis(300));
    assert!(
        std::net::TcpStream::connect(("127.0.0.1", plive)).is_err(),
        "redirección quitada"
    );

    // The remote shell sees the forwarded (empty) agent: exit 1, not 2.
    s.write(b"ssh-add -l; echo FIN-$?\r".to_vec());
    wait_for(&s, "FIN-1");
    drop(s);

    // A CA that did not sign the certificate: refused, back to the plain key.
    let other = home.join("otra-ca");
    std::process::Command::new("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-f"])
        .arg(&other)
        .status()
        .unwrap();
    let other_pub = std::fs::read_to_string(other.with_extension("pub")).unwrap();
    std::fs::write(
        home.join(".ssh/known_hosts"),
        format!("@cert-authority [127.0.0.1]:{port} {other_pub}"),
    )
    .unwrap();
    let s = connect_session(SshTarget {
        host: "127.0.0.1".into(),
        port,
        user: std::env::var("USER").unwrap(),
        identity_files: vec![std::env::var("CEFIRO_TERMINAL_SSHD_KEY").unwrap().into()],
        ..Default::default()
    });
    wait_for(&s, "(yes/no)");
    assert!(screen(&s).contains("not accepted"), "{}", screen(&s));
}
