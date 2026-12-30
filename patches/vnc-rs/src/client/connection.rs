use futures::TryStreamExt;
use tokio_stream::wrappers::ReceiverStream;

use std::{
    future::Future,
    sync::{
        atomic::{AtomicU32, Ordering},
        Arc,
    },
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    sync::{
        mpsc::{channel, error::TryRecvError, Receiver, Sender},
        oneshot, Mutex,
    },
};
use tokio_util::compat::*;
use tracing::*;

use crate::{codec, PixelFormat, Rect, VncEncoding, VncError, VncEvent, X11Event};
const NETWORK_CHANNEL_SIZE: usize = 4096;
const INPUT_CHANNEL_SIZE: usize = 4096;
const OUTPUT_CHANNEL_SIZE: usize = 2;
/// A server that takes nothing of what is written to it for this long is gone.
const STALLED: std::time::Duration = std::time::Duration::from_secs(30);

mod output;

#[cfg(not(target_arch = "wasm32"))]
use tokio::spawn;
#[cfg(target_arch = "wasm32")]
use wasm_bindgen_futures::spawn_local as spawn;

use super::messages::{ClientMsg, ServerMsg};
use super::resize::DesktopState;

struct ImageRect {
    rect: Rect,
    encoding: VncEncoding,
}

impl TryFrom<[u8; 12]> for ImageRect {
    type Error = VncError;
    fn try_from(buf: [u8; 12]) -> Result<Self, VncError> {
        Ok(Self {
            rect: Rect {
                x: ((buf[0] as u16) << 8) | buf[1] as u16,
                y: ((buf[2] as u16) << 8) | buf[3] as u16,
                width: ((buf[4] as u16) << 8) | buf[5] as u16,
                height: ((buf[6] as u16) << 8) | buf[7] as u16,
            },
            encoding: VncEncoding::from_wire(
                ((buf[8] as u32) << 24)
                    | ((buf[9] as u32) << 16)
                    | ((buf[10] as u32) << 8)
                    | (buf[11] as u32),
            )?,
        })
    }
}

impl ImageRect {
    async fn read<S>(reader: &mut S) -> Result<Self, VncError>
    where
        S: AsyncRead + Unpin,
    {
        let mut rect_buf = [0_u8; 12];
        reader.read_exact(&mut rect_buf).await?;
        rect_buf.try_into()
    }
}

/// The framebuffer size is shared between the decoder, which learns of resizes,
/// and the input path, which sizes refresh requests; pack it into one atomic.
fn pack_screen((width, height): (u16, u16)) -> u32 {
    (u32::from(width) << 16) | u32::from(height)
}

fn unpack_screen(packed: u32) -> (u16, u16) {
    ((packed >> 16) as u16, packed as u16)
}

type ClipboardCheck = Arc<dyn Fn() -> bool + Send + Sync>;

#[derive(Default)]
struct ClipboardPolicy {
    allow_to_remote: Option<ClipboardCheck>,
    allow_to_local: Option<ClipboardCheck>,
}

/// Extended Clipboard state shared by the decoder, which hears the server's
/// capabilities and requests, and the input path, which offers our text.
#[derive(Default)]
struct ClipboardState {
    /// The server sent its Extended Clipboard capabilities with `FORMAT_TEXT`:
    /// text is UTF-8.
    unicode: std::sync::atomic::AtomicBool,
    server_actions: AtomicU32,
    /// Largest text the server takes unsolicited (0: it must ask for it).
    server_text_max: AtomicU32,
    /// Our text, kept until the server asks for it or takes ownership.
    offered: std::sync::Mutex<Option<String>>,
    /// Live gating callbacks (unset = always allow).
    policy: std::sync::Mutex<ClipboardPolicy>,
}

impl ClipboardState {
    fn offered(&self) -> Option<String> {
        self.offered.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    fn clear_offered(&self) {
        *self.offered.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }

    fn set_policy(&self, allow_to_remote: ClipboardCheck, allow_to_local: ClipboardCheck) {
        let mut policy = self.policy.lock().unwrap_or_else(|e| e.into_inner());
        policy.allow_to_remote = Some(allow_to_remote);
        policy.allow_to_local = Some(allow_to_local);
    }

    fn allows_to_remote(&self) -> bool {
        let check = self
            .policy
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .allow_to_remote
            .clone();
        check.is_none_or(|f| f())
    }

    fn allows_to_local(&self) -> bool {
        let check = self
            .policy
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .allow_to_local
            .clone();
        check.is_none_or(|f| f())
    }
}

struct VncInner {
    name: String,
    clipboard: Arc<ClipboardState>,
    screen: Arc<AtomicU32>,
    desktop: Arc<DesktopState>,
    input_ch: Sender<ClientMsg>,
    output_ch: Receiver<VncEvent>,
    decoding_stop: Option<oneshot::Sender<()>>,
    net_conn_stop: Option<oneshot::Sender<()>>,
    closed: bool,
}

/// The instance of a connected vnc client
///
impl VncInner {
    async fn new<S>(
        mut stream: S,
        shared: bool,
        mut pixel_format: Option<PixelFormat>,
        encodings: Vec<VncEncoding>,
    ) -> Result<Self, VncError>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (conn_ch_tx, conn_ch_rx) = channel(NETWORK_CHANNEL_SIZE);
        let (input_ch_tx, input_ch_rx) = channel(INPUT_CHANNEL_SIZE);
        let (output_ch_tx, output_ch_rx) = channel(OUTPUT_CHANNEL_SIZE);
        let (decoding_stop_tx, mut decoding_stop_rx) = oneshot::channel();
        let (net_conn_stop_tx, net_conn_stop_rx) = oneshot::channel();

        trace!("client init msg");
        send_client_init(&mut stream, shared).await?;

        trace!("server init msg");
        let (name, (width, height)) =
            read_server_init(&mut stream, &mut pixel_format, &|e| async {
                output_ch_tx.send(e).await?;
                Ok(())
            })
            .await?;

        let screen = Arc::new(AtomicU32::new(pack_screen((width, height))));
        let decoder_screen = Arc::clone(&screen);
        let desktop = Arc::new(DesktopState::default());
        let clipboard = Arc::new(ClipboardState::default());
        let decoder_clipboard = Arc::clone(&clipboard);
        let decoder_replies = input_ch_tx.clone();
        let decoder_desktop = Arc::clone(&desktop);
        let network_desktop = Arc::clone(&desktop);
        trace!("client encodings: {:?}", encodings);
        send_client_encoding(&mut stream, encodings.clone()).await?;

        trace!("Require the first frame");
        input_ch_tx
            .send(ClientMsg::FramebufferUpdateRequest(
                Rect {
                    x: 0,
                    y: 0,
                    width,
                    height,
                },
                0,
            ))
            .await?;

        // start the decoding thread
        spawn(async move {
            trace!("Decoding thread starts");
            let mut conn_ch_rx = {
                let conn_ch_rx = ReceiverStream::new(conn_ch_rx).into_async_read();
                FuturesAsyncReadCompatExt::compat(conn_ch_rx)
            };

            let output_func = |e| async {
                output_ch_tx.send(e).await?;
                Ok(())
            };

            let pf = pixel_format.as_ref().unwrap();
            let result = asycn_vnc_read_loop(
                &mut conn_ch_rx,
                pf,
                &output_func,
                &mut decoding_stop_rx,
                &encodings,
                &decoder_screen,
                &decoder_desktop,
                &decoder_clipboard,
                &decoder_replies,
            )
            .await;
            // Release the network worker and fail any pending resize before waiting
            // for output capacity.
            drop(conn_ch_rx);
            decoder_desktop.close();
            if let Err(error) = result {
                output::report_error(error, &output_ch_tx, &mut decoding_stop_rx).await;
            }
            trace!("Decoding thread stops");
        });

        // start the traffic process thread
        spawn(async move {
            trace!("Net Connection thread starts");
            let _ = async_connection_process_loop(
                stream,
                input_ch_rx,
                conn_ch_tx,
                net_conn_stop_rx,
                STALLED,
            )
            .await;
            network_desktop.close();
            trace!("Net Connection thread stops");
        });

        info!("VNC Client {name} starts");
        Ok(Self {
            name,
            clipboard,
            screen,
            desktop,
            input_ch: input_ch_tx,
            output_ch: output_ch_rx,
            decoding_stop: Some(decoding_stop_tx),
            net_conn_stop: Some(net_conn_stop_tx),
            closed: false,
        })
    }

    fn input_message(&self, event: X11Event) -> Result<ClientMsg, VncError> {
        if self.closed {
            Err(VncError::ClientNotRunning)
        } else {
            let (width, height) = unpack_screen(self.screen.load(Ordering::Acquire));
            let msg = match event {
                X11Event::Refresh => ClientMsg::FramebufferUpdateRequest(
                    Rect {
                        x: 0,
                        y: 0,
                        width,
                        height,
                    },
                    1,
                ),
                X11Event::FullRefresh => ClientMsg::FramebufferUpdateRequest(
                    Rect {
                        x: 0,
                        y: 0,
                        width,
                        height,
                    },
                    0, // non-incremental: server sends entire framebuffer
                ),
                X11Event::KeyEvent(key) => ClientMsg::KeyEvent(key.keycode, key.down),
                X11Event::ExtendedKeyEvent { keysym, code, down } => {
                    if !self.desktop.extended_keys.load(Ordering::Acquire) {
                        return Err(VncError::General("Extended keys were not negotiated".into()));
                    }
                    ClientMsg::ExtendedKeyEvent(keysym, code, down)
                }
                X11Event::PointerEvent(mouse) => {
                    ClientMsg::PointerEvent(mouse.position_x, mouse.position_y, mouse.bottons)
                }
                X11Event::CopyText(text) => {
                    if text.len() > crate::limits::MAX_TEXT {
                        return Err(VncError::InvalidImageData);
                    }
                    self.copy_text(text)?
                }
            };
            Ok(msg)
        }
    }

    /// Our clipboard for the server: in UTF-8 once it has the Extended
    /// Clipboard (announced, or sent when small enough and it cannot be
    /// told), else as classic Latin-1 cut text.
    fn copy_text(&self, text: String) -> Result<ClientMsg, VncError> {
        let clip = &self.clipboard;
        if !clip.unicode.load(Ordering::Acquire) {
            return Ok(ClientMsg::ClientCutText(text));
        }
        let actions = clip.server_actions.load(Ordering::Acquire);
        let fits = crate::clipboard::encoded_text_len(&text)
            <= clip.server_text_max.load(Ordering::Acquire) as usize;
        *clip.offered.lock().unwrap_or_else(|e| e.into_inner()) = Some(text.clone());
        Ok(if actions & crate::clipboard::NOTIFY != 0 {
            ClientMsg::ExtendedCutText(crate::clipboard::notify(true))
        } else if actions & crate::clipboard::PROVIDE != 0 && fits {
            ClientMsg::ExtendedCutText(crate::clipboard::provide(Some(&text))?)
        } else {
            ClientMsg::ClientCutText(text)
        })
    }

    async fn recv_event(&mut self) -> Result<VncEvent, VncError> {
        if self.closed {
            Err(VncError::ClientNotRunning)
        } else {
            match self.output_ch.recv().await {
                Some(e) => Ok(e),
                None => {
                    self.closed = true;
                    Err(VncError::ClientNotRunning)
                }
            }
        }
    }

    async fn poll_event(&mut self) -> Result<Option<VncEvent>, VncError> {
        if self.closed {
            Err(VncError::ClientNotRunning)
        } else {
            match self.output_ch.try_recv() {
                Err(TryRecvError::Disconnected) => {
                    self.closed = true;
                    Err(VncError::ClientNotRunning)
                }
                Err(TryRecvError::Empty) => Ok(None),
                Ok(e) => Ok(Some(e)),
            }
            // Ok(self.output_ch.recv().await)
        }
    }

    /// Stop the VNC engine and release resources
    ///
    fn close(&mut self) -> Result<(), VncError> {
        self.desktop.close();
        if self.net_conn_stop.is_some() {
            let net_conn_stop: oneshot::Sender<()> = self.net_conn_stop.take().unwrap();
            let _ = net_conn_stop.send(());
        }
        if self.decoding_stop.is_some() {
            let decoding_stop = self.decoding_stop.take().unwrap();
            let _ = decoding_stop.send(());
        }
        self.closed = true;
        Ok(())
    }
}

impl Drop for VncInner {
    fn drop(&mut self) {
        info!("VNC Client {} stops", self.name);
        let _ = self.close();
    }
}

pub struct VncClient {
    server_name: Arc<str>,
    inner: Arc<Mutex<VncInner>>,
    desktop: Arc<DesktopState>,
    input_ch: Sender<ClientMsg>,
}

impl VncClient {
    pub(super) async fn new<S>(
        stream: S,
        shared: bool,
        pixel_format: Option<PixelFormat>,
        encodings: Vec<VncEncoding>,
    ) -> Result<Self, VncError>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let inner = VncInner::new(stream, shared, pixel_format, encodings).await?;
        Ok(Self {
            server_name: Arc::from(inner.name.as_str()),
            desktop: Arc::clone(&inner.desktop),
            input_ch: inner.input_ch.clone(),
            inner: Arc::new(Mutex::new(inner)),
        })
    }

    /// Desktop name advertised during the initial server handshake.
    /// This is a server-supplied label, not an authenticated machine identity.
    pub fn server_name(&self) -> &str {
        &self.server_name
    }

    /// Whether clipboard text travels as UTF-8 (the server negotiated the
    /// Extended Clipboard); otherwise only Latin-1 characters survive.
    pub async fn unicode_clipboard(&self) -> bool {
        self.inner
            .lock()
            .await
            .clipboard
            .unicode
            .load(Ordering::Acquire)
    }

    /// Gate Extended Clipboard protocol replies (`Notify` -> `Request`,
    /// `Request` -> `Provide`, `Peek` -> `Notify`) against a live session policy.
    pub async fn set_clipboard_policy(
        &self,
        allow_to_remote: Arc<dyn Fn() -> bool + Send + Sync>,
        allow_to_local: Arc<dyn Fn() -> bool + Send + Sync>,
    ) {
        self.inner
            .lock()
            .await
            .clipboard
            .set_policy(allow_to_remote, allow_to_local);
    }

    /// The server has requested raw XT keycodes in addition to keysyms.
    pub fn extended_keys(&self) -> bool {
        self.desktop.extended_keys.load(Ordering::Acquire)
    }

    /// Last validated ExtendedDesktopSize layout; None means support is unconfirmed.
    pub fn desktop_layout(&self) -> Option<crate::DesktopLayout> {
        self.desktop.layout()
    }

    /// Request a negotiated single-screen resize and wait for the server result.
    /// Available on native targets with a Tokio time driver; wasm supports observation only.
    /// Continue draining events concurrently. Each queue/confirmation wait is bounded
    /// to five seconds. Cancellation after dispatch makes later requests uncertain;
    /// reconnect and observe before retrying. Dispatch includes one incremental one-pixel
    /// update request so servers can deliver the confirmation.
    #[cfg(not(target_arch = "wasm32"))]
    pub async fn resize_desktop(
        &self,
        width: u16,
        height: u16,
    ) -> Result<crate::DesktopLayout, crate::ResizeError> {
        self.desktop.request(&self.input_ch, width, height).await
    }

    /// Input a `X11Event` from the frontend
    ///
    pub async fn input(&self, event: X11Event) -> Result<(), VncError> {
        let sender = {
            let inner = self.inner.lock().await;
            if inner.closed {
                return Err(VncError::ClientNotRunning);
            }
            inner.input_ch.clone()
        };
        // Do not hold the client mutex while backpressure waits: close needs it.
        let permit = sender.reserve().await?;
        let inner = self.inner.lock().await;
        permit.send(inner.input_message(event)?);
        Ok(())
    }

    /// Receive a `VncEvent` from the engine
    /// This function will block until a `VncEvent` is received
    ///
    pub async fn recv_event(&self) -> Result<VncEvent, VncError> {
        self.inner.lock().await.recv_event().await
    }

    /// polling `VncEvent` from the engine and give it to the client
    ///
    pub async fn poll_event(&self) -> Result<Option<VncEvent>, VncError> {
        self.inner.lock().await.poll_event().await
    }

    /// Stop the VNC engine and release resources
    ///
    pub async fn close(&self) -> Result<(), VncError> {
        self.inner.lock().await.close()
    }
}

impl Clone for VncClient {
    fn clone(&self) -> Self {
        Self {
            server_name: Arc::clone(&self.server_name),
            inner: self.inner.clone(),
            desktop: Arc::clone(&self.desktop),
            input_ch: self.input_ch.clone(),
        }
    }
}

async fn send_client_init<S>(stream: &mut S, shared: bool) -> Result<(), VncError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    trace!("Send shared flag: {}", shared);
    stream.write_u8(shared as u8).await?;
    Ok(())
}

async fn read_server_init<S, F, Fut>(
    stream: &mut S,
    pf: &mut Option<PixelFormat>,
    output_func: &F,
) -> Result<(String, (u16, u16)), VncError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    F: Fn(VncEvent) -> Fut,
    Fut: Future<Output = Result<(), VncError>>,
{
    // +--------------+--------------+------------------------------+
    // | No. of bytes | Type [Value] | Description                  |
    // +--------------+--------------+------------------------------+
    // | 2            | U16          | framebuffer-width in pixels  |
    // | 2            | U16          | framebuffer-height in pixels |
    // | 16           | PIXEL_FORMAT | server-pixel-format          |
    // | 4            | U32          | name-length                  |
    // | name-length  | U8 array     | name-string                  |
    // +--------------+--------------+------------------------------+

    let screen_width = stream.read_u16().await?;
    let screen_height = stream.read_u16().await?;
    crate::limits::desktop(screen_width, screen_height)?;
    let mut send_our_pf = false;

    output_func(VncEvent::SetResolution(
        (screen_width, screen_height).into(),
    ))
    .await?;

    let pixel_format = PixelFormat::read(stream).await?;
    if pf.is_none() {
        output_func(VncEvent::SetPixelFormat(pixel_format)).await?;
        let _ = pf.insert(pixel_format);
    } else {
        send_our_pf = true;
    }

    let name = crate::limits::string(stream, crate::limits::MAX_NAME).await?;

    if send_our_pf {
        trace!("Send customized pixel format {:#?}", pf);
        ClientMsg::SetPixelFormat(*pf.as_ref().unwrap())
            .write(stream)
            .await?;
    }
    Ok((name, (screen_width, screen_height)))
}

async fn send_client_encoding<S>(
    stream: &mut S,
    encodings: Vec<VncEncoding>,
) -> Result<(), VncError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    ClientMsg::SetEncodings(encodings).write(stream).await?;
    Ok(())
}

async fn asycn_vnc_read_loop<S, F, Fut>(
    stream: &mut S,
    pf: &PixelFormat,
    output_func: &F,
    stop_ch: &mut oneshot::Receiver<()>,
    encodings: &[VncEncoding],
    screen: &AtomicU32,
    desktop: &DesktopState,
    clipboard: &ClipboardState,
    replies: &Sender<ClientMsg>,
) -> Result<(), VncError>
where
    S: AsyncRead + Unpin,
    F: Fn(VncEvent) -> Fut,
    Fut: Future<Output = Result<(), VncError>>,
{
    tokio::select! {
        biased;
        _ = stop_ch => Ok(()),
        result = read_vnc_messages(stream, pf, output_func, encodings, screen, desktop, clipboard, replies) => result,
    }
}

async fn read_vnc_messages<S, F, Fut>(
    stream: &mut S,
    pf: &PixelFormat,
    output_func: &F,
    encodings: &[VncEncoding],
    shared_screen: &AtomicU32,
    desktop: &DesktopState,
    clipboard: &ClipboardState,
    replies: &Sender<ClientMsg>,
) -> Result<(), VncError>
where
    S: AsyncRead + Unpin,
    F: Fn(VncEvent) -> Fut,
    Fut: Future<Output = Result<(), VncError>>,
{
    let mut raw_decoder = codec::RawDecoder::new();
    let mut zrle_decoder = codec::ZrleDecoder::new();
    let mut tight_decoder = codec::TightDecoder::new();
    let mut cursor = codec::CursorDecoder::new();
    let mut screen = unpack_screen(shared_screen.load(Ordering::Acquire));
    let extended_clipboard = encodings.contains(&VncEncoding::ExtendedClipboardPseudo);

    // main decoding loop
    loop {
        let server_msg = ServerMsg::read(stream, extended_clipboard).await?;
        trace!("Server message got: {:?}", server_msg);
        match server_msg {
            ServerMsg::FramebufferUpdate(rect_num) => {
                let mut updates = crate::desktop::UpdateBatch::default();
                let mut framebuffer_changed = false;
                for _ in 0..rect_num {
                    let rect = ImageRect::read(stream).await?;
                    if rect.encoding != VncEncoding::Raw && !encodings.contains(&rect.encoding) {
                        return Err(VncError::InvalidImageData);
                    }
                    if !matches!(
                        rect.encoding,
                        VncEncoding::DesktopSizePseudo
                            | VncEncoding::ExtendedDesktopSizePseudo
                            | VncEncoding::LastRectPseudo
                            | VncEncoding::QemuExtendedKeyEvent
                            | VncEncoding::QemuLedState
                            | VncEncoding::CursorPseudo
                    ) {
                        crate::limits::rectangle(&rect.rect, screen)?;
                    }
                    if !matches!(
                        rect.encoding,
                        VncEncoding::CursorPseudo
                            | VncEncoding::ExtendedDesktopSizePseudo
                            | VncEncoding::LastRectPseudo
                            | VncEncoding::QemuExtendedKeyEvent
                            | VncEncoding::QemuLedState
                    ) {
                        if !updates.is_empty() {
                            return Err(VncError::InvalidImageData);
                        }
                        framebuffer_changed = true;
                    }

                    match rect.encoding {
                        VncEncoding::Raw => {
                            raw_decoder
                                .decode(pf, &rect.rect, stream, output_func)
                                .await?;
                        }
                        VncEncoding::CopyRect => {
                            let source_x = stream.read_u16().await?;
                            let source_y = stream.read_u16().await?;
                            let mut src_rect = rect.rect;
                            src_rect.x = source_x;
                            src_rect.y = source_y;
                            crate::limits::rectangle(&src_rect, screen)?;
                            output_func(VncEvent::Copy(rect.rect, src_rect)).await?;
                        }
                        VncEncoding::Tight => {
                            tight_decoder
                                .decode(pf, &rect.rect, stream, output_func)
                                .await?;
                        }
                        VncEncoding::Zrle => {
                            zrle_decoder
                                .decode(pf, &rect.rect, stream, output_func)
                                .await?;
                        }
                        VncEncoding::CursorPseudo => {
                            cursor.decode(pf, &rect.rect, stream, output_func).await?;
                        }
                        VncEncoding::ExtendedDesktopSizePseudo => {
                            let update = crate::DesktopUpdate::read(stream, rect.rect).await?;
                            if update.reason == crate::DesktopReason::ThisClient
                                || !updates.is_empty()
                            {
                                // Client resize acknowledgements remain atomic: a malformed
                                // or mixed batch must never confirm a pending mutation.
                                if framebuffer_changed {
                                    return Err(VncError::InvalidImageData);
                                }
                                updates.push(update)?;
                            } else {
                                // Servers such as wayvnc announce layout before pixels in
                                // the same message. Apply geometry before decoding them.
                                if let Some(layout) = &update.layout {
                                    screen = (layout.width, layout.height);
                                    shared_screen.store(pack_screen(screen), Ordering::Release);
                                }
                                desktop.observe(&update);
                                output_func(VncEvent::DesktopUpdate(update)).await?;
                            }
                        }
                        VncEncoding::DesktopSizePseudo => {
                            crate::limits::desktop(rect.rect.width, rect.rect.height)?;
                            if rect.rect.x != 0 || rect.rect.y != 0 {
                                return Err(VncError::InvalidImageData);
                            }
                            screen = (rect.rect.width, rect.rect.height);
                            shared_screen.store(pack_screen(screen), Ordering::Release);
                            desktop.legacy_resize();
                            output_func(VncEvent::SetResolution(
                                (rect.rect.width, rect.rect.height).into(),
                            ))
                            .await?;
                        }
                        VncEncoding::LastRectPseudo => {
                            break;
                        }
                        VncEncoding::QemuLedState => {
                            let leds = stream.read_u8().await?;
                            output_func(VncEvent::CapsLock(leds & 4 != 0)).await?;
                        }
                        VncEncoding::QemuExtendedKeyEvent => {
                            desktop.extended_keys.store(true, Ordering::Release);
                        }
                        // Never a rectangle (`from_wire` does not produce it).
                        VncEncoding::ExtendedClipboardPseudo => {
                            return Err(VncError::InvalidImageData);
                        }
                    }
                }
                for update in updates.into_updates() {
                    if let Some(layout) = &update.layout {
                        screen = (layout.width, layout.height);
                        shared_screen.store(pack_screen(screen), Ordering::Release);
                    }
                    desktop.observe(&update);
                    output_func(VncEvent::DesktopUpdate(update)).await?;
                }
            }
            // SetColorMapEntries,
            ServerMsg::Bell => {
                output_func(VncEvent::Bell).await?;
            }
            ServerMsg::ServerCutText(bytes) => {
                clipboard.clear_offered();
                output_func(VncEvent::Text(crate::clipboard::decode_classic(&bytes))).await?;
            }
            ServerMsg::ExtendedCutText(payload) => {
                use crate::clipboard::{self as clip, Message};
                match clip::parse(&payload, crate::limits::MAX_TEXT) {
                    Message::Caps {
                        actions,
                        formats,
                        text_max,
                    } => {
                        let has_text = formats & clip::FORMAT_TEXT != 0;
                        clipboard.server_actions.store(actions, Ordering::Release);
                        clipboard.server_text_max.store(text_max, Ordering::Release);
                        clipboard.unicode.store(has_text, Ordering::Release);
                        let ours = clip::caps(crate::limits::MAX_TEXT as u32);
                        replies.send(ClientMsg::ExtendedCutText(ours)).await?;
                    }
                    Message::Notify(formats) => {
                        if formats & clip::FORMAT_TEXT != 0 {
                            clipboard.clear_offered();
                            output_func(VncEvent::ClipboardAnnounced).await?;
                            let can_ask = clipboard.server_actions.load(Ordering::Acquire) & clip::REQUEST != 0;
                            if can_ask && clipboard.allows_to_local() {
                                replies.send(ClientMsg::ExtendedCutText(clip::request_text())).await?;
                            }
                        }
                    }
                    Message::Request(formats) => {
                        let text = (formats & clip::FORMAT_TEXT != 0 && clipboard.allows_to_remote())
                            .then(|| clipboard.offered())
                            .flatten();
                        replies
                            .send(ClientMsg::ExtendedCutText(clip::provide(text.as_deref())?))
                            .await?;
                    }
                    Message::Peek => {
                        let has_text = clipboard.allows_to_remote() && clipboard.offered().is_some();
                        replies
                            .send(ClientMsg::ExtendedCutText(clip::notify(has_text)))
                            .await?;
                    }
                    Message::Provide(text) => {
                        clipboard.clear_offered();
                        if let Some(text) = text {
                            output_func(VncEvent::Text(text)).await?;
                        }
                    }
                    Message::Unknown => {}
                }
            }
            ServerMsg::SkippedCutText => {
                trace!("Clipboard text over the size limit skipped");
            }
        }
    }
}

/// Writes one message. A write that gets nowhere for `stalled` ends with
/// [`VncError::Stalled`]: a server that stopped reading would otherwise hold
/// the connection, and whatever waits behind this message, for good.
async fn write_message<S>(
    stream: &mut S,
    message: ClientMsg,
    stalled: std::time::Duration,
) -> Result<(), VncError>
where
    S: AsyncWrite + Unpin,
{
    let mut bytes = Vec::new();
    message.write(&mut bytes).await?;
    let mut rest = bytes.as_slice();
    while !rest.is_empty() {
        // Without a time driver (wasm) the write waits as long as it takes.
        #[cfg(not(target_arch = "wasm32"))]
        let written = tokio::time::timeout(stalled, stream.write(rest))
            .await
            .map_err(|_| VncError::Stalled)??;
        #[cfg(target_arch = "wasm32")]
        let written = {
            let _ = stalled;
            stream.write(rest).await?
        };
        if written == 0 {
            return Err(std::io::Error::from(std::io::ErrorKind::WriteZero).into());
        }
        rest = &rest[written..];
    }
    Ok(())
}

async fn async_connection_process_loop<S>(
    mut stream: S,
    mut input_ch: Receiver<ClientMsg>,
    conn_ch: Sender<std::io::Result<Vec<u8>>>,
    mut stop_ch: oneshot::Receiver<()>,
    stalled: std::time::Duration,
) -> Result<(), VncError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut buffer = [0; 65535];
    let mut pending = 0;

    loop {
        tokio::select! {
            _ = &mut stop_ch => break,
            _ = conn_ch.closed() => break,
            permit = conn_ch.reserve(), if pending > 0 => {
                match permit {
                    Ok(permit) => {
                        permit.send(Ok(buffer[..pending].to_vec()));
                        pending = 0;
                    }
                    Err(_) => break,
                }
            }
            result = stream.read(&mut buffer), if pending == 0 => {
                match result {
                    Ok(0) | Err(_) => break,
                    Ok(length) => pending = length,
                }
            }
            message = input_ch.recv() => {
                let Some(message) = message else { break; };
                let result = tokio::select! {
                    biased;
                    _ = &mut stop_ch => break,
                    result = write_message(&mut stream, message, stalled) => result,
                };
                if matches!(result, Err(VncError::Stalled)) {
                    // The decoder says why, after what it still has to read.
                    let why = std::io::Error::from(std::io::ErrorKind::TimedOut);
                    tokio::select! {
                        biased;
                        _ = &mut stop_ch => {}
                        _ = conn_ch.send(Err(why)) => {}
                    }
                }
                result?;
            }
        }
    }
    // Dropping the bridge signals EOF without blocking shutdown on a full queue.
    Ok(())
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod queue_tests;

#[cfg(test)]
mod resize_tests;

#[cfg(test)]
mod layout_order_tests;

#[cfg(test)]
mod clipboard_tests {
    use super::*;
    use crate::clipboard::{self as clip, Message};
    use std::sync::atomic::AtomicBool;

    fn server_extended(payload: &[u8]) -> Vec<u8> {
        let mut msg = vec![3, 0, 0, 0];
        msg.extend((-(payload.len() as i32)).to_be_bytes());
        msg.extend_from_slice(payload);
        msg
    }

    fn server_classic(bytes: &[u8]) -> Vec<u8> {
        let mut msg = vec![3, 0, 0, 0];
        msg.extend((bytes.len() as u32).to_be_bytes());
        msg.extend_from_slice(bytes);
        msg
    }

    async fn feed(bytes: &[u8], clipboard: &ClipboardState) -> (Vec<VncEvent>, Vec<ClientMsg>) {
        let events = std::sync::Mutex::new(Vec::new());
        let (replies_tx, mut replies_rx) = channel(16);
        let (_stop, mut stopped) = oneshot::channel();
        let mut slice = bytes;
        let _ = asycn_vnc_read_loop(
            &mut slice,
            &PixelFormat::rgba(),
            &|ev| {
                events.lock().unwrap().push(ev);
                async { Ok(()) }
            },
            &mut stopped,
            &[VncEncoding::ExtendedClipboardPseudo],
            &AtomicU32::new(pack_screen((64, 64))),
            &DesktopState::default(),
            clipboard,
            &replies_tx,
        )
        .await;
        drop(replies_tx);
        let mut replies = Vec::new();
        while let Some(msg) = replies_rx.recv().await {
            replies.push(msg);
        }
        (events.into_inner().unwrap(), replies)
    }

    fn test_inner(clipboard: Arc<ClipboardState>) -> VncInner {
        let (input_ch, _) = channel(8);
        let (_, output_ch) = channel(8);
        VncInner {
            name: String::new(),
            clipboard,
            screen: Arc::new(AtomicU32::new(pack_screen((64, 64)))),
            desktop: Arc::new(DesktopState::default()),
            input_ch,
            output_ch,
            decoding_stop: None,
            net_conn_stop: None,
            closed: false,
        }
    }

    #[tokio::test]
    async fn caps_without_format_text_keeps_unicode_disabled() {
        let clipboard = Arc::new(ClipboardState::default());
        let caps_no_text = (clip::CAPS | clip::REQUEST | clip::NOTIFY | clip::PROVIDE).to_be_bytes();
        let (_, replies) = feed(&server_extended(&caps_no_text), &clipboard).await;
        assert_eq!(replies.len(), 1);
        assert!(!clipboard.unicode.load(Ordering::Acquire));
        let inner = test_inner(Arc::clone(&clipboard));
        assert!(matches!(
            inner.copy_text("hello".into()).unwrap(),
            ClientMsg::ClientCutText(t) if t == "hello"
        ));
    }

    #[test]
    fn copy_text_checks_crlf_expanded_length_against_server_text_max() {
        let clipboard = Arc::new(ClipboardState::default());
        clipboard.unicode.store(true, Ordering::Release);
        clipboard.server_actions.store(clip::PROVIDE, Ordering::Release);
        // "a\nb" encodes as "a\r\nb\0" (5 bytes), while LF length is only 3.
        clipboard.server_text_max.store(4, Ordering::Release);
        let inner = test_inner(Arc::clone(&clipboard));
        assert!(matches!(
            inner.copy_text("a\nb".into()).unwrap(),
            ClientMsg::ClientCutText(_)
        ));
        clipboard.server_text_max.store(5, Ordering::Release);
        assert!(matches!(
            inner.copy_text("a\nb".into()).unwrap(),
            ClientMsg::ExtendedCutText(_)
        ));
    }

    #[tokio::test]
    async fn server_ownership_clears_offered_text() {
        let clipboard = ClipboardState::default();
        clipboard
            .server_actions
            .store(clip::REQUEST | clip::NOTIFY | clip::PROVIDE, Ordering::Release);

        // Notify(0) does not claim text ownership.
        *clipboard.offered.lock().unwrap() = Some("keep".into());
        let (_, replies) = feed(&server_extended(&clip::notify(false)), &clipboard).await;
        assert!(replies.is_empty());
        assert_eq!(clipboard.offered().as_deref(), Some("keep"));

        // Notify(FORMAT_TEXT) clears offered text.
        let (_, replies) = feed(&server_extended(&clip::notify(true)), &clipboard).await;
        assert_eq!(replies.len(), 1);
        assert_eq!(clipboard.offered(), None);

        // Classic ServerCutText clears offered text.
        *clipboard.offered.lock().unwrap() = Some("stale".into());
        let (events, _) = feed(&server_classic(b"remote"), &clipboard).await;
        assert_eq!(clipboard.offered(), None);
        assert!(matches!(events.as_slice(), [VncEvent::Text(t)] if t == "remote"));

        // Extended Provide clears offered text (both Some and None).
        *clipboard.offered.lock().unwrap() = Some("stale2".into());
        let (events, _) = feed(
            &server_extended(&clip::provide(Some("pushed")).unwrap()),
            &clipboard,
        )
        .await;
        assert_eq!(clipboard.offered(), None);
        assert!(matches!(events.as_slice(), [VncEvent::Text(t)] if t == "pushed"));

        *clipboard.offered.lock().unwrap() = Some("stale3".into());
        let (_, _) = feed(&server_extended(&clip::provide(None).unwrap()), &clipboard).await;
        assert_eq!(clipboard.offered(), None);
    }

    #[tokio::test]
    async fn clipboard_policy_gates_notify_request_and_peek() {
        let clipboard = ClipboardState::default();
        clipboard
            .server_actions
            .store(clip::REQUEST | clip::NOTIFY | clip::PROVIDE, Ordering::Release);
        let to_remote = Arc::new(AtomicBool::new(false));
        let to_local = Arc::new(AtomicBool::new(false));
        let tr = Arc::clone(&to_remote);
        let tl = Arc::clone(&to_local);
        clipboard.set_policy(
            Arc::new(move || tr.load(Ordering::Acquire)),
            Arc::new(move || tl.load(Ordering::Acquire)),
        );

        // Disallowed to_remote: Request replies empty Provide, Peek replies Notify(0).
        *clipboard.offered.lock().unwrap() = Some("secret".into());
        let mut wire = server_extended(&clip::request_text());
        wire.extend(server_extended(&clip::PEEK.to_be_bytes()));
        let (_, replies) = feed(&wire, &clipboard).await;
        assert_eq!(replies.len(), 2);
        let ClientMsg::ExtendedCutText(p) = &replies[0] else {
            panic!("{:?}", replies[0]);
        };
        assert_eq!(clip::parse(p, 1024), Message::Provide(None));
        let ClientMsg::ExtendedCutText(n) = &replies[1] else {
            panic!("{:?}", replies[1]);
        };
        assert_eq!(clip::parse(n, 1024), Message::Notify(0));

        // Disallowed to_local: Notify(FORMAT_TEXT) clears offered but does not send REQUEST.
        let (_, replies) = feed(&server_extended(&clip::notify(true)), &clipboard).await;
        assert!(replies.is_empty());
        assert_eq!(clipboard.offered(), None);

        // Once allowed again: Request, Peek, and Notify all proceed normally.
        to_remote.store(true, Ordering::Release);
        to_local.store(true, Ordering::Release);
        *clipboard.offered.lock().unwrap() = Some("allowed".into());
        let mut wire = server_extended(&clip::request_text());
        wire.extend(server_extended(&clip::PEEK.to_be_bytes()));
        wire.extend(server_extended(&clip::notify(true)));
        let (_, replies) = feed(&wire, &clipboard).await;
        assert_eq!(replies.len(), 3);
        let ClientMsg::ExtendedCutText(p) = &replies[0] else {
            panic!("{:?}", replies[0]);
        };
        assert_eq!(clip::parse(p, 1024), Message::Provide(Some("allowed".into())));
        let ClientMsg::ExtendedCutText(n) = &replies[1] else {
            panic!("{:?}", replies[1]);
        };
        assert_eq!(clip::parse(n, 1024), Message::Notify(clip::FORMAT_TEXT));
        let ClientMsg::ExtendedCutText(r) = &replies[2] else {
            panic!("{:?}", replies[2]);
        };
        assert_eq!(clip::parse(r, 1024), Message::Request(clip::FORMAT_TEXT));
    }
}
