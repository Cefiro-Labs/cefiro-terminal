//! Unraid inventory and power actions use the GraphQL API over checked HTTPS.
//! Read each service independently so a disabled VM manager doesn't hide Docker.
//! Mutations are sent once, even if the answer is lost. Only reads are polled.
//!
//! GraphQL doesn't provide interactive consoles. Use a separate SSH sign-in
//! on the same host and gateway for the host shell, Docker and libvirt. Only
//! validated UUIDs and full container IDs enter commands, never display names,
//! server-provided shell commands or API keys. VNC and every SPICE channel travel inside that SSH link.

use std::{sync::Arc, time::Duration};

use anyhow::{Result, bail};
use russh::ChannelMsg;
use serde_json::{Value, json};

use crate::nas::{
    Api, ConsoleKind, DisplayKind, NasResource, NasTarget, PowerAction, ResourceKind, ServerSnapshot, SystemInfo,
};
use crate::remote::{Input, Remote};
use crate::session::GridSize;
use crate::ssh::{self, SshHandle, Tty};
use crate::truenas::{LiveCommand, LiveEvent};
use crate::web::{self, BoxStream, ListError, Refused, Service, ask};

pub const SERVICE: Service = Service {
    name: "Unraid",
    known_hosts: "unraid_known_hosts",
    fallback_sni: "tower.local",
};

const VMS: &str = "query CefiroVMs { vms { domains { id name state } } }";
const DOCKER: &str = "query CefiroDocker { docker { containers { id names image state } } }";
const SERVER: &str = "query CefiroServer { vars { name version } }";

struct Client<'a> {
    target: &'a NasTarget,
    key: &'a str,
    tty: Option<&'a Tty>,
    stream: Option<BoxStream>,
    buf: Vec<u8>,
}

type ApiResult<T> = Result<T, ListError>;

fn invalid() -> ListError {
    ListError::Other(tr!("Invalid inventory response.").into())
}

fn denied() -> ListError {
    ListError::Rejected(tr!("Unraid refused the API key.").into())
}

impl<'a> Client<'a> {
    fn new(target: &'a NasTarget, key: &'a str, tty: Option<&'a Tty>) -> ApiResult<Self> {
        let key = key.trim();
        if key.is_empty() {
            return Err(ListError::Rejected(tr!("The API key is required.").into()));
        }
        if !key.bytes().all(|c| c.is_ascii_graphic()) {
            return Err(denied());
        }
        Ok(Self {
            target,
            key,
            tty,
            stream: None,
            buf: Vec::new(),
        })
    }

    async fn request(&mut self, query: &str, variables: Value) -> ApiResult<Value> {
        let t = self.target;
        let mut stream = match self.stream.take() {
            Some(s) => s,
            None => {
                self.buf.clear();
                web::open_checked(&SERVICE, t.gateway.as_ref(), &t.host, t.port, "", self.tty).await?
            }
        };
        let body = json!({"query":query,"variables":variables}).to_string();
        let response = web::http_request_keepalive(
            &mut stream,
            &mut self.buf,
            "POST",
            "/graphql",
            &web::host_header(&t.host, t.port),
            &[("Content-Type", "application/json"), ("x-api-key", self.key)],
            &body,
            true,
        )
        .await
        .map_err(|e| {
            if query.starts_with("mutation") {
                ListError::Other(tr!(
                    "The action was sent to Unraid, but its result couldn't be checked: {why}",
                    why = e
                ))
            } else {
                e.into()
            }
        })?;
        if response.keep_alive {
            self.stream = Some(stream);
        }
        if response.status == 401 {
            return Err(denied());
        }
        // Never echo raw response bodies or redirect to a new address with the key.
        let doc: Value = serde_json::from_slice(&response.body).unwrap_or_default();
        if let Some(errors) = doc["errors"].as_array().filter(|e| !e.is_empty()) {
            if errors.iter().any(|e| {
                e["extensions"]["code"] == "UNAUTHENTICATED" || e["extensions"]["originalError"]["statusCode"] == 401
            }) {
                return Err(denied());
            }
            let why = errors[0]["message"]
                .as_str()
                .map(|m| web::short_text(&m.replace(self.key, "…")))
                .unwrap_or_default();
            return Err(ListError::Other(tr!("Unraid API error: {}", why)));
        }
        if response.status == 403 {
            return Err(ListError::Other(
                tr!("Unraid denied access. Check the API key and its permissions.").into(),
            ));
        }
        if response.status != 200 {
            return Err(ListError::Other(tr!(
                "Unraid returned HTTP {}. Check the HTTPS address and port.",
                response.status
            )));
        }
        doc.get("data").filter(|d| d.is_object()).cloned().ok_or_else(invalid)
    }

    async fn list(&mut self, kind: ResourceKind) -> ApiResult<Vec<NasResource>> {
        let (query, path) = match kind {
            ResourceKind::Vm => (VMS, "/vms/domains"),
            ResourceKind::Container => (DOCKER, "/docker/containers"),
            _ => return Err(invalid()),
        };
        let data = self.request(query, json!({})).await?;
        let rows = data.pointer(path).and_then(Value::as_array).ok_or_else(invalid)?;
        let mut resources: Vec<_> = rows.iter().map(|v| parse_resource(kind, v)).collect::<ApiResult<_>>()?;
        resources.sort_by_cached_key(|r| r.name.to_lowercase());
        Ok(resources)
    }

    async fn inventory(&mut self) -> ApiResult<ServerSnapshot> {
        let mut resources = vec![];
        let mut unavailable = vec![];
        let mut failure = None;
        for (kind, label) in [(ResourceKind::Vm, tr!("VMs")), (ResourceKind::Container, "Docker")] {
            match self.list(kind).await {
                Ok(list) => resources.extend(list),
                Err(ListError::Other(e)) => {
                    unavailable.push(label.to_owned());
                    failure.get_or_insert(e);
                }
                Err(e) => return Err(e),
            }
        }
        let mut info = SystemInfo::default();
        match self.request(SERVER, json!({})).await {
            Ok(data) if data["vars"].is_object() => {
                info.hostname = text(&data["vars"]["name"]).to_string();
                info.version = text(&data["vars"]["version"]).to_string();
            }
            Err(e @ (ListError::Rejected(_) | ListError::UntrustedCert { .. })) => return Err(e),
            _ if unavailable.len() == 2 => return Err(ListError::Other(failure.unwrap_or_default())),
            _ => {} // VARS is optional for an inventory-only key.
        }
        Ok(ServerSnapshot {
            info,
            resources,
            unavailable,
        })
    }

    async fn power(&mut self, r: &NasResource, action: PowerAction) -> ApiResult<()> {
        let (service, op, selection) = match (r.kind, action) {
            (ResourceKind::Vm, PowerAction::Start) => ("vm", "start", ""),
            (ResourceKind::Vm, PowerAction::Resume) => ("vm", "resume", ""),
            (ResourceKind::Vm, PowerAction::Stop) => ("vm", "stop", ""),
            (ResourceKind::Vm, PowerAction::Restart) => ("vm", "reboot", ""),
            (ResourceKind::Container, PowerAction::Start) => ("docker", "start", "{ id }"),
            (ResourceKind::Container, PowerAction::Resume) => ("docker", "unpause", "{ id }"),
            (ResourceKind::Container, PowerAction::Stop) => ("docker", "stop", "{ id }"),
            (ResourceKind::Container, PowerAction::Restart) => ("docker", "restart", "{ id }"),
            _ => return Err(invalid()),
        };
        if !matches!(
            (action, r.status.as_str()),
            (PowerAction::Start, "stopped")
                | (PowerAction::Resume, "suspended")
                | (PowerAction::Restart | PowerAction::Stop, "running")
        ) {
            return Err(ListError::Other(
                tr!("Refresh the list to check the machine's state.").into(),
            ));
        }
        let query = format!("mutation CefiroPower($id: PrefixedID!) {{ {service} {{ {op}(id: $id) {selection} }} }}");
        let data = self.request(&query, json!({"id":r.id})).await?;
        let answer = &data[service][op];
        let ok = if r.kind == ResourceKind::Vm {
            answer == true
        } else {
            answer["id"] == r.id
        };
        if !ok {
            return Err(ListError::Other(tr!(
                "Unraid didn't confirm the action on “{}”.",
                r.name
            )));
        }
        if matches!(action, PowerAction::Start | PowerAction::Resume) {
            tokio::time::timeout(Duration::from_secs(90), async {
                loop {
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    let list = self.list(r.kind).await?;
                    let now = list.iter().find(|x| x.id == r.id).ok_or_else(|| missing(&r.name))?;
                    if now.running() {
                        return Ok::<(), ListError>(());
                    }
                }
            })
            .await
            .map_err(|_| ListError::Other(tr!("Timed out waiting for the machine to start.").into()))??;
        }
        Ok(())
    }
}

fn text(v: &Value) -> &str {
    v.as_str().unwrap_or("").trim()
}

fn missing(name: &str) -> ListError {
    ListError::Other(tr!("Unraid has no unique machine named “{}”.", web::short_text(name)))
}

fn parse_resource(kind: ResourceKind, v: &Value) -> ApiResult<NasResource> {
    let id = text(&v["id"]);
    let name = match kind {
        ResourceKind::Vm if v["name"].is_null() => id,
        ResourceKind::Vm => text(&v["name"]),
        ResourceKind::Container => text(&v["names"][0]).trim_start_matches('/'),
        _ => return Err(invalid()),
    };
    if id.is_empty() || name.is_empty() || name.chars().any(char::is_control) {
        return Err(invalid());
    }
    let status = match (kind, text(&v["state"])) {
        (_, "RUNNING") | (ResourceKind::Vm, "IDLE") => "running",
        (_, "PAUSED") => "suspended",
        (ResourceKind::Vm, "SHUTOFF") | (ResourceKind::Container, "EXITED" | "CREATED") => "stopped",
        (ResourceKind::Vm, "SHUTDOWN") => "stopping",
        (ResourceKind::Vm, "CRASHED") => "crashed",
        _ => "unknown",
    };
    Ok(NasResource {
        api: Api::Unraid,
        kind,
        id: id.to_owned(),
        name: name.to_owned(),
        status: status.into(),
        detail: web::short_text(text(&v["image"])),
        cpus: None,
        memory: None,
        displays: vec![],
        containers: vec![],
    })
}

pub async fn discover(target: &NasTarget, key: &str) -> ApiResult<ServerSnapshot> {
    Client::new(target, key, None)?.inventory().await
}

/// Refresh on demand or every 30 seconds. An error stops the loop, including
/// a refused key or a changed certificate. Only the user can sign in again.
pub async fn watch(
    target: NasTarget,
    key: String,
    events: flume::Sender<LiveEvent>,
    commands: flume::Receiver<LiveCommand>,
) {
    loop {
        let start = std::time::Instant::now();
        let result = discover(&target, &key).await;
        let event = match result {
            Ok(snapshot) => LiveEvent::Snapshot {
                snapshot,
                calls: 3,
                elapsed: start.elapsed(),
            },
            Err(e) => {
                let _ = events.send(LiveEvent::Failed(e));
                return;
            }
        };
        if events.send(event).is_err() {
            return;
        }
        if let Ok(Err(_)) = tokio::time::timeout(Duration::from_secs(30), commands.recv_async()).await {
            return;
        }
    }
}

pub async fn power_action(target: &NasTarget, key: &str, r: &NasResource, action: PowerAction) -> ApiResult<()> {
    Client::new(target, key, None)?.power(r, action).await
}

fn session_error(e: ListError) -> anyhow::Error {
    match e {
        ListError::Rejected(why) => Refused(why).into(),
        ListError::Other(why) => anyhow::anyhow!(why),
        ListError::UntrustedCert { .. } => Refused(tr!("Untrusted Unraid certificate").into()).into(),
    }
}

/// A dashboard opens the selected ID. A saved profile deliberately follows
/// the exact name, so it survives a Docker image update and container recreation.
async fn resolve(t: &NasTarget, tty: &Tty, retry: bool) -> Result<String> {
    if let Some(id) = &t.resource_id {
        return Ok(id.clone());
    }
    let saved = crate::nas::Nas::Unraid.secret(t, None).await;
    let key = match saved {
        Some(key) if !key.is_empty() => key,
        _ => ask(tty, &tr!("Unraid API key for {}: ", t.host), false).await?,
    };
    let mut client = Client::new(t, &key, Some(tty)).map_err(session_error)?;
    let list = client.list(t.resource).await.map_err(session_error)?;
    let mut found = list.into_iter().filter(|r| r.name == t.machine);
    let Some(r) = found.next().filter(|_| found.next().is_none()) else {
        return Err(session_error(missing(&t.machine)).context(Refused(tr!("Check the machine name.").into())));
    };
    if !r.running() {
        if retry || !matches!(r.status.as_str(), "suspended" | "stopped") {
            return Err(Refused(tr!("The machine isn't running. Check its state in the dashboard.").into()).into());
        }
        if !t.auto_start {
            let question = if r.paused() {
                tr!("“{}” is paused. Resume it now? (y/N) ", r.name)
            } else {
                tr!("“{}” is stopped. Start it now? (y/N) ", r.name)
            };
            let answer = ask(tty, &question, true).await?;
            if !matches!(
                answer.trim().to_ascii_lowercase().as_str(),
                "y" | "yes" | "s" | "si" | "sí"
            ) {
                return Err(Refused(tr!("Cancelled").into()).into());
            }
        }
        let action = if r.paused() {
            PowerAction::Resume
        } else {
            PowerAction::Start
        };
        tty.info(tr!("Waiting for the machine to start…"));
        client
            .power(&r, action)
            .await
            .map_err(|e| Refused(session_error(e).to_string()))?;
    }
    Ok(r.id)
}

/// Unraid prefixes GraphQL IDs with the server ID. Never interpolate a
/// general GraphQL string into a remote command, even from a trusted server.
fn console_id(kind: ResourceKind, id: &str) -> Result<&str> {
    let value = id.split_once(':').map_or(id, |(_, v)| v);
    let valid = match kind {
        ResourceKind::Vm => {
            value.len() == 36
                && value.bytes().enumerate().all(|(i, b)| {
                    if matches!(i, 8 | 13 | 18 | 23) {
                        b == b'-'
                    } else {
                        b.is_ascii_hexdigit()
                    }
                })
        }
        ResourceKind::Container => value.len() == 64 && value.bytes().all(|c| c.is_ascii_hexdigit()),
        _ => false,
    };
    if !valid {
        bail!("{}", tr!("Invalid machine ID from Unraid."))
    }
    Ok(value)
}

/// `virsh domdisplay --all` prints one URI per display. VNC uses a
/// display number, SPICE an actual port. Never ask virsh for passwords
/// or let the URI redirect an SSH channel to another host.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct Graphics {
    kind: DisplayKind,
    loopback: &'static str,
    port: u16,
}

impl Graphics {
    fn parse(line: &str) -> Option<Self> {
        let (scheme, address) = line.trim().split_once("://")?;
        let (host, number) = address.split('?').next()?.rsplit_once(':')?;
        let loopback = match host {
            "localhost" | "0.0.0.0" | "127.0.0.1" | "" => "127.0.0.1",
            "[::]" | "[::1]" => "::1",
            _ => return None,
        };
        let number = number.parse::<u16>().ok()?;
        let (kind, port) = match scheme {
            "vnc" => (DisplayKind::Vnc, number.checked_add(5900)?),
            "spice" if number != 0 => (DisplayKind::Spice, number),
            _ => return None,
        };
        Some(Self { kind, loopback, port })
    }

    async fn tunnel(&self, handle: &SshHandle) -> Result<BoxStream> {
        let channel = tokio::time::timeout(
            Duration::from_secs(20),
            handle.channel_open_direct_tcpip(self.loopback, self.port.into(), "127.0.0.1", 0),
        )
        .await??;
        Ok(Box::new(channel.into_stream()))
    }

    async fn show(
        self,
        handle: &SshHandle,
        t: &NasTarget,
        tty: &Tty,
        remote: &Arc<Remote>,
        input: &flume::Receiver<Input>,
    ) -> Result<()> {
        let kind = self.kind.label();
        tty.info(&tr!("Opening the {kind} display over SSH…", kind = kind));
        *remote.encryption.lock().unwrap_or_else(|e| e.into_inner()) =
            crate::remote::Encryption::EndToEnd(tr!("SSH tunnel").to_owned());
        if self.kind == DisplayKind::Vnc {
            return crate::vnc_client::run_tunneled_rfb(self.tunnel(handle).await?, &t.vnc_options, tty, remote, input)
                .await;
        }
        // All four SPICE channels share the authenticated SSH connection.
        let open = || self.tunnel(handle);
        let opened = match crate::spice::connect(open, "").await {
            Err(e) if e.is::<crate::spice::WrongPassword>() => {
                let password = ask(tty, &tr!("{kind} password of “{}”: ", t.machine, kind = kind), false).await?;
                crate::spice::connect(open, &password).await?
            }
            result => result?,
        };
        crate::spice::show(opened, &t.vnc_options, tty, remote, input).await
    }
}

async fn display(handle: &SshHandle, id: &str, choice: ConsoleKind) -> Result<Option<Graphics>> {
    let mut channel = handle.channel_open_session().await?;
    channel.exec(true, format!("virsh domdisplay {id} --all")).await?;
    let mut output = vec![];
    let mut success = false;
    while let Some(msg) = channel.wait().await {
        match msg {
            ChannelMsg::Data { data } => {
                if output.len() + data.len() > 4096 {
                    bail!("{}", tr!("Invalid display information from Unraid."))
                }
                output.extend_from_slice(&data);
            }
            ChannelMsg::Failure => return Err(Refused(tr!("The SSH server refused the console.").into()).into()),
            ChannelMsg::ExitStatus { exit_status } => success = exit_status == 0,
            ChannelMsg::Close => break,
            _ => {}
        }
    }
    let text = std::str::from_utf8(&output)?;
    let mut displays = text.lines().filter_map(Graphics::parse);
    let kind =
        match choice {
            ConsoleKind::Vnc => DisplayKind::Vnc,
            ConsoleKind::Spice => DisplayKind::Spice,
            _ if !success || text.trim().is_empty() => return Ok(None),
            _ => {
                let found = displays
                    .clone()
                    .find(|d| d.kind == DisplayKind::Vnc)
                    .or_else(|| displays.next());
                return found.map(Some).ok_or_else(|| {
                    Refused(tr!(
                "The VM has a display, but it doesn't offer VNC or SPICE on the Unraid host's loopback address."
            ).into()).into()
                });
            }
        };
    if success && let Some(d) = displays.find(|d| d.kind == kind) {
        return Ok(Some(d));
    }
    Err(Refused(tr!(
        "No {kind} display is available over SSH for this VM.",
        kind = kind.label()
    ))
    .into())
}

pub async fn run_machine(
    t: &NasTarget,
    tty: &Tty,
    remote: &Arc<Remote>,
    input: &flume::Receiver<Input>,
    resize: &flume::Receiver<GridSize>,
    size: &mut GridSize,
    retry: bool,
) -> Result<()> {
    if t.host.trim().is_empty() {
        bail!("{}", tr!("The host is missing."))
    }
    let tty = &tty.sharing_tunnels();
    let user = if t.user.is_empty() { "root" } else { &t.user };
    let id = if t.resource == ResourceKind::Host {
        String::new()
    } else {
        resolve(t, tty, retry).await?
    };
    let handle = ssh::console_connection(&t.host, t.ssh_port, user, t.gateway.as_ref(), tty).await?;
    let logs = t.console == ConsoleKind::Logs;
    let command = match t.resource {
        ResourceKind::Host => None,
        ResourceKind::Container => {
            let id = console_id(t.resource, &id)?;
            Some(if logs {
                format!("exec docker logs --tail 500 --follow {id}")
            } else {
                format!("exec docker exec -it {id} /bin/sh")
            })
        }
        ResourceKind::Vm => {
            let id = console_id(t.resource, &id)?;
            if t.console != ConsoleKind::Serial {
                let display = tokio::time::timeout(Duration::from_secs(20), display(&handle, id, t.console)).await??;
                if let Some(d) = display {
                    return d.show(&handle, t, tty, remote, input).await;
                }
                tty.info(tr!("No display found. Trying the serial console…"));
            }
            Some(format!("exec virsh console {id}"))
        }
        ResourceKind::App => bail!("{}", tr!("Invalid inventory response.")),
    };
    ssh::console_pty(&handle, tty, resize, size, &remote.link, command, logs).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nas::{Nas, NasMode};
    use crate::profiles::{Launch, Store};
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

    const UUID: &str = "1257dcaa-908a-40b5-a2d6-b98e06283cf0";

    #[test]
    fn unraid_profiles_inherit_only_from_unraid_servers() {
        let mut store: Store = toml::from_str(
            r#"
            [[gateways]]
            id = "hop"
            name = "Office"
            type = "proxy"
            proxy = {kind="http", value="proxy.lan:3128"}
            [[profiles]]
            id = "tower"
            type = "unraid"
            name = "Tower"
            mode = "server"
            host = "tower.lan"
            group = "hop"
            user = "operator"
            ssh_port = 2222
            save_password = true
            [[profiles]]
            id = "vm"
            type = "unraid"
            name = "My VM"
            mode = "machine"
            server_id = "tower"
            machine = "Ubuntu"
            console = "serial"
            [[profiles]]
            id = "other"
            name = "Other NAS"
            type = "truenas"
            mode = "server"
            host = "other.lan"
            save_password = true
        "#,
        )
        .unwrap();
        let raw = toml::to_string_pretty(&store).unwrap();
        assert_eq!(store, toml::from_str(&raw).unwrap());
        assert_eq!(store.nas_servers().len(), 2);
        let launch = |s: &Store| s.launch(s.profiles.iter().find(|p| p.id == "vm").unwrap(), &Default::default());
        let l = launch(&store);
        assert_eq!(l.address(), "tower.lan · vm/Ubuntu");
        let Launch::Unraid(t) = l else { panic!() };
        assert_eq!(
            (t.mode, t.port, t.ssh_port, t.console),
            (NasMode::Machine, 443, 2222, ConsoleKind::Serial)
        );
        assert_eq!(t.user, "operator");
        assert_eq!(t.keychain_id.as_deref(), Some("tower"));
        assert!(store.unraid_key_owner("tower", &t).is_some());
        assert!(store.unraid_key_owner("other", &t).is_none());
        let mut edited = t.clone();
        edited.gateway = None;
        assert!(store.unraid_key_owner("tower", &edited).is_none());
        edited = t.clone();
        edited.port = 8443;
        assert!(store.unraid_key_owner("tower", &edited).is_none());
        assert_eq!(t.gateway.unwrap().id, "hop");
        let mut broken = store.clone();
        if let crate::profiles::ProfileKind::Unraid { server_id, .. } = &mut broken.profiles[1].kind {
            *server_id = Some("other".to_owned());
        }
        let Launch::Unraid(t) = launch(&broken) else { panic!() };
        assert!(t.host.is_empty() && t.keychain_id.is_none());
        store.remove_profile("tower");
        let Launch::Unraid(t) = launch(&store) else { panic!() };
        assert_eq!(t.host, "tower.lan");
        assert!(t.keychain_id.is_none() && t.server_id.is_none());
        assert_eq!(t.ssh_port, 2222);
        assert_eq!(t.gateway.unwrap().id, "hop");
    }

    #[test]
    fn unraid_console_arguments_are_ids_only() {
        assert_eq!(console_id(ResourceKind::Vm, &format!("tower:{UUID}")).unwrap(), UUID);
        assert!(console_id(ResourceKind::Container, &"1".repeat(64)).is_ok());
        for bad in ["-bad", "ab;id", "server:abc", "aa$(date)", "../../docker", "host:a:b"] {
            assert!(console_id(ResourceKind::Vm, bad).is_err());
            assert!(console_id(ResourceKind::Container, bad).is_err());
        }
        let vnc = Graphics::parse("vnc://localhost:0").unwrap();
        assert_eq!((vnc.kind, vnc.port), (DisplayKind::Vnc, 5900));
        assert_eq!(Graphics::parse("vnc://0.0.0.0:2").unwrap().port, 5902);
        let spice = Graphics::parse("spice://[::1]:5902?tls-port=5903").unwrap();
        assert_eq!(
            (spice.kind, spice.loopback, spice.port),
            (DisplayKind::Spice, "::1", 5902)
        );
        for uri in [
            "vnc://localhost:-1",
            "vnc://localhost:65535",
            "spice://elsewhere:5900",
            "spice://localhost?tls-port=5901",
            "vnc+unix:///var/run/guest",
        ] {
            assert!(Graphics::parse(uri).is_none());
        }
        let t = NasTarget::default();
        assert!(Client::new(&t, "bad\r\nheader: x", None).is_err());
        let r = parse_resource(ResourceKind::Vm, &json!({"id":UUID,"name":"VM","state":"NOSTATE"})).unwrap();
        assert_eq!(r.status, "unknown");
    }

    /// Serve one GraphQL reply per request and record the actual wire data.
    /// A null reply drops the connection before sending the response.
    async fn serve(replies: Vec<Value>) -> (NasTarget, tokio::task::JoinHandle<Vec<Value>>) {
        serve_with_status("HTTP/1.1 200 OK\r\nConnection: close", replies).await
    }

    async fn serve_with_status(
        status: &'static str,
        replies: Vec<Value>,
    ) -> (NasTarget, tokio::task::JoinHandle<Vec<Value>>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = NasTarget {
            host: "unraid.test".into(),
            port: listener.local_addr().unwrap().port(),
            ..Default::default()
        };
        web::fake::register(&target.host, target.port);
        let task = tokio::spawn(async move {
            let mut requests = vec![];
            for reply in replies {
                let (peer, _) = tokio::time::timeout(Duration::from_secs(8), listener.accept())
                    .await
                    .unwrap()
                    .unwrap();
                let mut socket = BufReader::new(peer);
                let mut head = String::new();
                while !head.ends_with("\r\n\r\n") {
                    assert_ne!(socket.read_line(&mut head).await.unwrap(), 0);
                }
                assert!(head.starts_with("POST /graphql HTTP/1.1\r\n"));
                assert_eq!(head.matches("Content-Type:").count(), 1);
                assert!(head.contains("Content-Type: application/json\r\n"));
                assert!(head.contains("x-api-key: test-key\r\n"));
                let len = head
                    .lines()
                    .find_map(|s| s.strip_prefix("Content-Length: "))
                    .unwrap()
                    .parse()
                    .unwrap();
                let mut buf = vec![0; len];
                socket.read_exact(&mut buf).await.unwrap();
                assert!(!String::from_utf8_lossy(&buf).contains("test-key"));
                requests.push(serde_json::from_slice(&buf).unwrap());
                if !reply.is_null() {
                    let body = reply.to_string();
                    let response = format!(
                        "{status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                        body.len()
                    );
                    socket.write_all(response.as_bytes()).await.unwrap();
                }
            }
            requests
        });
        (target, task)
    }

    #[test]
    fn unraid_inventory_reopens_http_10_connections() {
        ssh::runtime().block_on(async {
            let (t, requests) = serve_with_status(
                "HTTP/1.0 200 OK",
                vec![
                    json!({"data":{"vms":{"domains":[]}}}),
                    json!({"data":{"docker":{"containers":[]}}}),
                    json!({"data":{"vars":{"name":"Tower"}}}),
                ],
            )
            .await;
            let snap = discover(&t, "test-key").await.unwrap();
            assert!(snap.unavailable.is_empty(), "{:?}", snap.unavailable);
            assert_eq!(snap.info.hostname, "Tower");
            assert_eq!(requests.await.unwrap().len(), 3);
        });
    }

    #[test]
    fn unraid_inventory_and_power_follow_ids() {
        ssh::runtime().block_on(async {
            let id = format!("tower:{UUID}");
            let docker_id = format!("tower:{}", "a".repeat(64));
            let machines = |state: &str| json!({"data":{"vms":{"domains":[{"id":id,"name":"Dev VM","state":state}]}}});
            let plex = json!({"id":docker_id, "names":["/plex"], "image":"plex/image", "state":"RUNNING"});
            let (t, requests) = serve(vec![
                machines("PAUSED"),
                json!({"data":{"docker":{"containers":[plex]}}}),
                json!({"data":{"vars":{"name":"Tower","version":"7.3"}}}),
                json!({"data":{"vm":{"resume":true}}}),
                machines("RUNNING"),
                json!({"data":{"docker":{"stop":{"id":docker_id}}}}),
                Value::Null,
            ])
            .await;
            let snap = discover(&t, "test-key").await.unwrap();
            assert!(snap.unavailable.is_empty());
            assert_eq!(snap.info.hostname, "Tower");
            let vm = &snap.resources[0];
            assert!(vm.paused());
            let ct = &snap.resources[1];
            assert_eq!(ct.name, "plex");
            assert!(ct.running());
            let tab = t.machine_target(ct, ConsoleKind::Logs, None);
            assert_eq!(tab.resource_id.as_ref(), Some(&docker_id));
            assert_eq!(tab.label(Nas::Unraid), "plex");
            power_action(&t, "test-key", vm, PowerAction::Resume).await.unwrap();
            power_action(&t, "test-key", ct, PowerAction::Stop).await.unwrap();
            let Err(ListError::Other(e)) = power_action(&t, "test-key", ct, PowerAction::Restart).await else {
                panic!()
            };
            assert!(e.contains("couldn't be checked"));
            let requests = requests.await.unwrap();
            assert_eq!(requests[0]["query"], VMS);
            assert_eq!(requests[1]["query"], DOCKER);
            assert_eq!(requests[2]["query"], SERVER);
            assert!(text(&requests[3]["query"]).contains("vm { resume(id: $id)"));
            assert_eq!(requests[3]["variables"]["id"], id);
            assert_eq!(requests[4]["query"], VMS);
            assert!(text(&requests[5]["query"]).contains("docker { stop(id: $id) { id }"));
            assert_eq!(requests[5]["variables"]["id"], docker_id);
            assert!(text(&requests[6]["query"]).contains("docker { restart("));
        });
    }

    #[test]
    fn unraid_partial_inventory_and_refused_key() {
        ssh::runtime().block_on(async {
            let (t, requests) = serve(vec![
                json!({"errors":[{"message":"VM manager unavailable"}]}),
                json!({"data":{"docker":{"containers":[]}}}),
                json!({"errors":[{"message":"No VARS permission"}]}),
                json!({"errors":[{"message":"test-key","extensions":{"code":"UNAUTHENTICATED"}}]}),
            ])
            .await;
            let snap = discover(&t, "test-key").await.unwrap();
            assert_eq!(snap.unavailable, ["VMs"]);
            assert!(snap.resources.is_empty());
            assert!(matches!(discover(&t,"test-key").await,Err(ListError::Rejected(e)) if !e.contains("test-key")));
            assert_eq!(requests.await.unwrap().len(), 4);
        });
    }

    #[test]
    fn unraid_reconnect_never_starts_a_machine() {
        ssh::runtime().block_on(async {
            let (mut t, requests) = serve(vec![
                json!({"data":{"vms":{"domains":[{"id":UUID,"name":"test","state":"SHUTOFF"}]}}}),
            ])
            .await;
            t.auto_start = true;
            t.machine = "test".into();
            let (tx, _) = flume::unbounded();
            let (keys, rx) = flume::unbounded();
            keys.send(b"test-key\r".to_vec()).unwrap();
            let tty = Tty::new(tx, rx);
            let e = resolve(&t, &tty, true).await.unwrap_err();
            assert!(e.is::<Refused>());
            assert_eq!(requests.await.unwrap().len(), 1);
        });
    }
}
