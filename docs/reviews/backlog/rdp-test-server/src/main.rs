//! IronRDP server for Cefiro Terminal's opt-in RDP tests (NLA):
//! rdp-test-server <port> <cert.pem> <key.pem> <user> <password>
//! RDP_TEST_SCRIPT="cookie,redirect,plain" says what each connection does.
//! Its clipboard prints the text it gets ("CLIP …") and copies "server: …"
//! back; the text "big" gets 9 MiB first, over the client's limit.
use std::num::{NonZeroU16, NonZeroUsize};
use std::path::Path;

use ironrdp_cliprdr::backend::{ClipboardMessage, CliprdrBackend, CliprdrBackendFactory};
use ironrdp_cliprdr::pdu::*;
use ironrdp_server::*;
use tokio::sync::mpsc::UnboundedSender;

struct Input;
impl RdpServerInputHandler for Input {
    fn keyboard(&mut self, e: KeyboardEvent) {
        println!("KEY {e:?}");
    }
    fn mouse(&mut self, e: MouseEvent) {
        println!("MOUSE {e:?}");
    }
}

const SIZE: DesktopSize = DesktopSize { width: 640, height: 400 };

struct Display;
struct Updates(bool);

#[async_trait::async_trait]
impl RdpServerDisplay for Display {
    async fn size(&mut self) -> DesktopSize {
        SIZE
    }
    async fn updates(&mut self) -> anyhow::Result<Box<dyn RdpServerDisplayUpdates>> {
        Ok(Box::new(Updates(false)))
    }
}

#[async_trait::async_trait]
impl RdpServerDisplayUpdates for Updates {
    async fn next_update(&mut self) -> anyhow::Result<Option<DisplayUpdate>> {
        if self.0 {
            std::future::pending::<()>().await;
        }
        self.0 = true;
        // Red, green / blue, white quadrants (BGRA).
        let (w, h) = (640usize, 400usize);
        let mut data = Vec::with_capacity(w * h * 4);
        for y in 0..h {
            for x in 0..w {
                data.extend_from_slice(match (x < w / 2, y < h / 2) {
                    (true, true) => &[0, 0, 255, 255],
                    (false, true) => &[0, 255, 0, 255],
                    (true, false) => &[255, 0, 0, 255],
                    (false, false) => &[255, 255, 255, 255],
                });
            }
        }
        Ok(Some(DisplayUpdate::Bitmap(BitmapUpdate {
            x: 0,
            y: 0,
            width: NonZeroU16::new(640).unwrap(),
            height: NonZeroU16::new(400).unwrap(),
            format: PixelFormat::BgrA32,
            data: data.into(),
            stride: NonZeroUsize::new(w * 4).unwrap(),
        })))
    }
}

#[derive(Default)]
struct Clipboard(Option<UnboundedSender<ServerEvent>>);

impl CliprdrServerFactory for Clipboard {}
impl ServerEventSender for Clipboard {
    fn set_sender(&mut self, sender: UnboundedSender<ServerEvent>) {
        self.0 = Some(sender);
    }
}
impl CliprdrBackendFactory for Clipboard {
    fn build_cliprdr_backend(&self) -> Box<dyn CliprdrBackend> {
        Box::new(ClipChannel { tx: self.0.clone().unwrap(), text: String::new(), big: false })
    }
}

#[derive(Debug)]
struct ClipChannel {
    tx: UnboundedSender<ServerEvent>,
    text: String,
    big: bool,
}
ironrdp_core::impl_as_any!(ClipChannel);

impl ClipChannel {
    fn send(&self, m: ClipboardMessage) {
        let _ = self.tx.send(ServerEvent::Clipboard(m));
    }
    fn copy(&self) {
        self.send(ClipboardMessage::SendInitiateCopy(vec![ClipboardFormat::new(ClipboardFormatId::CF_UNICODETEXT)]));
    }
}

impl CliprdrBackend for ClipChannel {
    fn temporary_directory(&self) -> &str {
        ".cliprdr"
    }
    fn client_capabilities(&self) -> ClipboardGeneralCapabilityFlags {
        ClipboardGeneralCapabilityFlags::USE_LONG_FORMAT_NAMES
    }
    fn on_ready(&mut self) {}
    fn on_request_format_list(&mut self) {}
    fn on_process_negotiated_capabilities(&mut self, _: ClipboardGeneralCapabilityFlags) {}
    fn on_remote_copy(&mut self, formats: &[ClipboardFormat]) {
        println!("CLIP formats {}", formats.len());
        if !formats.is_empty() {
            self.send(ClipboardMessage::SendInitiatePaste(ClipboardFormatId::CF_UNICODETEXT));
        }
    }
    fn on_format_data_request(&mut self, _: FormatDataRequest) {
        let big = std::mem::take(&mut self.big);
        let text = if big { "b".repeat(9 << 20) } else { format!("server: {}", self.text) };
        self.send(ClipboardMessage::SendFormatData(OwnedFormatDataResponse::new_unicode_string(&text)));
        if big {
            self.copy();
        }
    }
    fn on_format_data_response(&mut self, response: FormatDataResponse<'_>) {
        if response.is_error() {
            println!("CLIP refused");
            return;
        }
        self.text = response.to_unicode_string().unwrap();
        println!("CLIP {}", self.text);
        self.big = self.text == "big";
        self.copy();
    }
    fn on_file_contents_request(&mut self, _: FileContentsRequest) {}
    fn on_file_contents_response(&mut self, _: FileContentsResponse<'_>) {}
    fn on_lock(&mut self, _: LockDataId) {}
    fn on_unlock(&mut self, _: LockDataId) {}
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let a: Vec<String> = std::env::args().collect();
    let id = TlsIdentityCtx::init_from_paths(Path::new(&a[2]), Path::new(&a[3]))?;
    let acceptor = id.make_acceptor()?;
    let mut server = RdpServer::builder()
        .with_addr(([127, 0, 0, 1], a[1].parse::<u16>()?))
        .with_hybrid(acceptor, id.pub_key)
        .with_input_handler(Input)
        .with_display_handler(Display)
        .with_cliprdr_factory(Some(Box::new(Clipboard::default())))
        .build();
    server.set_credentials(Some(Credentials { username: a[4].clone(), password: a[5].clone(), domain: None }));
    println!("READY");
    server.run().await
}
