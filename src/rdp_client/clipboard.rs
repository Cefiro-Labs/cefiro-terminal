//! The clipboard of RDP sessions (text over the CLIPRDR channel) and the
//! limits on what a server can make the app put together in memory.
//!
//! IronRDP joins the chunks of a static channel message up to the length its
//! first chunk declares (32 bits, no limit of its own) before the app sees
//! any of it, so [`ChannelGuard`] looks at each frame first. A clipboard
//! message over the limit is swapped, at its first chunk, for the refusal
//! the server could have sent itself: every request still gets its answer,
//! in order. It does the same with the pieces of a dynamic channel message,
//! up to the length the first piece says, and that one is looked at too.
//!
//! [`ClipState`] decides what crosses: only while the user controls the
//! desktop and is working on it (`Remote::clipboard_open`), and an answer
//! that arrives when that is no longer so, or after something newer was
//! copied on the Mac, is thrown away.

use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

use anyhow::{Result, anyhow, bail};
use ironrdp_cliprdr::CliprdrClient;
use ironrdp_cliprdr::backend::CliprdrBackend;
use ironrdp_cliprdr::pdu::{
    ClipboardFormat, ClipboardFormatId, ClipboardGeneralCapabilityFlags, FileContentsRequest, FileContentsResponse,
    FormatDataRequest, FormatDataResponse, LockDataId, OwnedFormatDataResponse,
};
use ironrdp_pdu::mcs::SendDataIndication;
use ironrdp_pdu::rdp::vc::ChannelControlFlags;
use ironrdp_pdu::x224::X224;
use ironrdp_session::{ActiveStage, ActiveStageOutput};
use ironrdp_svc::StaticChannelSet;

use super::{ClipboardMode, frame_output};
use crate::remote::Remote;
use crate::vnc_client::{clipboard_mark, copied_on_mac_since, set_clipboard};

/// Largest clipboard text passed either way.
pub(crate) const MAX_CLIP: usize = 4 * 1024 * 1024;
/// The largest answer put together: that text in UTF-16, its NUL and the
/// clipboard header.
const MAX_CLIP_DATA: usize = MAX_CLIP * 2 + 2 + CLIP_HEADER;
/// Any other clipboard message: format lists take a few KiB.
const MAX_CLIP_CONTROL: usize = 256 * 1024;
/// Messages of the other channels: printing, the shared folder, sound.
const MAX_OTHER: usize = 64 * 1024 * 1024;
/// A message of a dynamic channel, where the picture can come: a desktop of
/// the largest size shown, without compression.
const MAX_DYNAMIC: usize = 280 * 1024 * 1024;
/// Requests for the remote clipboard waiting for their answer.
const MAX_ASKED: usize = 16;
/// An answer this late is thrown away once the user has left the pane, and
/// stops holding back what the Mac offers.
const LATE: Duration = Duration::from_secs(30);

// ---- limits on reassembly ------------------------------------------------------------

/// msgType, msgFlags and dataLen of a clipboard message (MS-RDPECLIP 2.2.1).
const CLIP_HEADER: usize = 8;
const CB_FORMAT_LIST: u16 = 2;
const CB_FORMAT_DATA_RESPONSE: u16 = 5;
const CB_RESPONSE_FAIL: u16 = 2;

/// What to do with a frame before IronRDP takes it.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Verdict {
    Pass,
    Drop,
    /// Process this one instead.
    Replace(Vec<u8>),
}

/// The message of a channel being put together.
#[derive(Default)]
struct Pending {
    received: usize,
    /// Refused already: the rest of its chunks are dropped.
    refused: bool,
}

/// Watches the static channels for messages that would take too much memory.
pub(super) struct ChannelGuard {
    clipboard: Option<u16>,
    /// The channel that carries the dynamic ones.
    dynamic: Option<u16>,
    channels: HashMap<u16, Pending>,
}

impl ChannelGuard {
    pub(super) fn new(channels: &StaticChannelSet) -> Self {
        Self {
            clipboard: channels.get_channel_id_by_type::<CliprdrClient>(),
            dynamic: channels.get_channel_id_by_type::<ironrdp_dvc::DrdynvcClient>(),
            channels: channels.channel_ids().map(|id| (id, Pending::default())).collect(),
        }
    }

    /// Look at an X.224 frame. Anything that isn't channel data, or that
    /// IronRDP would refuse itself, passes.
    pub(super) fn check(&mut self, frame: &[u8]) -> Result<Verdict> {
        let Ok(data) = ironrdp_pdu::mcs::decode_send_data_indication(frame) else {
            return Ok(Verdict::Pass);
        };
        let Some(pending) = self.channels.get_mut(&data.channel_id) else {
            return Ok(Verdict::Pass);
        };
        let Some((header, chunk)) = data.user_data.split_first_chunk::<8>() else {
            return Ok(Verdict::Pass);
        };
        let declared = u32::from_le_bytes([header[0], header[1], header[2], header[3]]) as usize;
        let flags =
            ChannelControlFlags::from_bits_retain(u32::from_le_bytes([header[4], header[5], header[6], header[7]]));
        let first = flags.contains(ChannelControlFlags::FLAG_FIRST);
        let last = flags.contains(ChannelControlFlags::FLAG_LAST);
        if first {
            *pending = Pending::default();
        } else if pending.refused {
            if last {
                *pending = Pending::default();
            }
            return Ok(Verdict::Drop);
        }
        let total = pending.received.saturating_add(chunk.len());
        pending.received = if last { 0 } else { total };
        if first && self.dynamic == Some(data.channel_id) && dynamic_length(chunk)? > MAX_DYNAMIC {
            bail!("{}", tr!("RDP: the server sent a message that is too large"));
        }
        let is_clipboard = self.clipboard == Some(data.channel_id);
        let kind = match chunk.first_chunk::<2>() {
            Some(b) if is_clipboard && first => Some(u16::from_le_bytes(*b)),
            _ => None,
        };
        let limit = match kind {
            Some(CB_FORMAT_DATA_RESPONSE) => MAX_CLIP_DATA,
            Some(_) => MAX_CLIP_CONTROL,
            // The rest of a clipboard message is within the length its first
            // chunk declared, or IronRDP refuses it; except when it says it
            // is compressed, which this client never agrees to.
            None if is_clipboard => MAX_CLIP_DATA,
            None => MAX_OTHER,
        };
        if declared.max(total) <= limit {
            return Ok(Verdict::Pass);
        }
        let Some(kind) = kind else {
            bail!("{}", tr!("RDP: the server sent a message that is too large"));
        };
        pending.refused = !last;
        Ok(match kind {
            CB_FORMAT_DATA_RESPONSE => Verdict::Replace(clip_frame(&data, CB_FORMAT_DATA_RESPONSE, CB_RESPONSE_FAIL)?),
            CB_FORMAT_LIST => Verdict::Replace(clip_frame(&data, CB_FORMAT_LIST, 0)?),
            _ => Verdict::Drop,
        })
    }
}

/// The length of the whole dynamic channel message whose first piece starts
/// at `message` (MS-RDPEDYC 2.2.3.1, and 2.2.3.3 when compressed); 0 for
/// anything else. The first byte has the command and how wide the channel's
/// number and the length that follow it are.
fn dynamic_length(message: &[u8]) -> Result<usize> {
    const DATA_FIRST: u8 = 2;
    const DATA_FIRST_COMPRESSED: u8 = 6;
    let Some(&head) = message.first() else {
        return Ok(0);
    };
    if !matches!(head >> 4, DATA_FIRST | DATA_FIRST_COMPRESSED) {
        return Ok(0);
    }
    // A width that doesn't exist is IronRDP's to refuse.
    let width = |bits: u8| [1usize, 2, 4, 0][usize::from(bits & 3)];
    let at = 1 + width(head);
    let Some(length) = message.get(at..at + width(head >> 2)) else {
        // Cut before the length, which would then go by unseen.
        bail!("RDP: a dynamic channel message without its length");
    };
    let mut bytes = [0; 4];
    bytes[..length.len()].copy_from_slice(length);
    Ok(u32::from_le_bytes(bytes) as usize)
}

/// A clipboard message without data, as if it came in place of `original`.
fn clip_frame(original: &ironrdp_pdu::mcs::SendDataIndicationCtx<'_>, kind: u16, flags: u16) -> Result<Vec<u8>> {
    let mut data = Vec::with_capacity(16);
    data.extend((CLIP_HEADER as u32).to_le_bytes());
    data.extend(
        (ChannelControlFlags::FLAG_FIRST | ChannelControlFlags::FLAG_LAST)
            .bits()
            .to_le_bytes(),
    );
    data.extend(kind.to_le_bytes());
    data.extend(flags.to_le_bytes());
    data.extend(0u32.to_le_bytes());
    let pdu = X224(SendDataIndication {
        initiator_id: original.initiator_id,
        channel_id: original.channel_id,
        user_data: data.into(),
    });
    ironrdp_pdu::ironrdp_core::encode_vec(&pdu).map_err(|e| anyhow!("RDP: {e}"))
}

// ---- the channel -----------------------------------------------------------------------

/// What the CLIPRDR channel tells the session loop. The backend is called from
/// inside `ActiveStage::process`, so it only queues work for the loop.
#[derive(Debug)]
pub(super) enum ClipEvent {
    /// The channel is up (or the server asks for our formats again).
    Ready,
    /// Something was copied on the remote, in these formats.
    RemoteCopy(Vec<ClipboardFormatId>),
    /// The remote wants our clipboard data, in this format.
    DataRequest(ClipboardFormatId),
    /// The remote's clipboard text arrived (`None`: it failed or is too
    /// large), as an answer to this request.
    Data(Asked, Option<String>),
}

/// A request for the remote's clipboard, and how things were then.
#[derive(Debug, Clone, Copy)]
pub(super) struct Asked {
    format: ClipboardFormatId,
    at: Instant,
    /// `Remote::mode_changes`.
    mode: u64,
    /// `clipboard_mark`.
    mac: isize,
}

impl Asked {
    /// The text being fetched is still the latest thing copied.
    fn is_latest(&self) -> bool {
        self.at.elapsed() < LATE && !copied_on_mac_since(self.mac)
    }

    /// Whether its answer may still replace the Mac's clipboard.
    fn still_wanted(&self, remote: &Remote) -> bool {
        !remote.view_only.load(std::sync::atomic::Ordering::Acquire)
            && remote.mode_changes() == self.mode
            && (remote.is_focused() || self.at.elapsed() < LATE)
            && !copied_on_mac_since(self.mac)
    }
}

#[derive(Debug)]
pub(super) struct ClipBackend {
    tx: flume::Sender<ClipEvent>,
    /// What was asked for and not answered yet, in order.
    asked: VecDeque<Asked>,
}

impl ClipBackend {
    pub(super) fn new(tx: flume::Sender<ClipEvent>) -> Self {
        Self {
            tx,
            asked: VecDeque::new(),
        }
    }
}

ironrdp_pdu::ironrdp_core::impl_as_any!(ClipBackend);

impl CliprdrBackend for ClipBackend {
    fn temporary_directory(&self) -> &str {
        ".cliprdr"
    }

    fn client_capabilities(&self) -> ClipboardGeneralCapabilityFlags {
        ClipboardGeneralCapabilityFlags::USE_LONG_FORMAT_NAMES
    }

    fn on_ready(&mut self) {
        self.asked.clear();
        let _ = self.tx.send(ClipEvent::Ready);
    }

    fn on_request_format_list(&mut self) {
        let _ = self.tx.send(ClipEvent::Ready);
    }

    fn on_process_negotiated_capabilities(&mut self, _: ClipboardGeneralCapabilityFlags) {}

    fn on_remote_copy(&mut self, formats: &[ClipboardFormat]) {
        let _ = self
            .tx
            .send(ClipEvent::RemoteCopy(formats.iter().map(|f| f.id()).collect()));
    }

    fn on_format_data_request(&mut self, request: FormatDataRequest) {
        let _ = self.tx.send(ClipEvent::DataRequest(request.format));
    }

    fn on_format_data_response(&mut self, response: FormatDataResponse<'_>) {
        let Some(asked) = self.asked.pop_front() else {
            return;
        };
        let text = if response.is_error() {
            None
        } else if asked.format == ClipboardFormatId::CF_TEXT {
            if response.data().len() > MAX_CLIP {
                None
            } else {
                response.to_string().ok()
            }
        } else if response.data().len() > MAX_CLIP_DATA - CLIP_HEADER {
            None
        } else {
            response.to_unicode_string().ok()
        };
        let _ = self.tx.send(ClipEvent::Data(asked, text));
    }

    fn on_file_contents_request(&mut self, _: FileContentsRequest) {}
    fn on_file_contents_response(&mut self, _: FileContentsResponse<'_>) {}
    fn on_lock(&mut self, _: LockDataId) {}
    fn on_unlock(&mut self, _: LockDataId) {}
}

/// Text formats to ask the remote for, best first.
fn pick_text_format(formats: &[ClipboardFormatId]) -> Option<ClipboardFormatId> {
    [ClipboardFormatId::CF_UNICODETEXT, ClipboardFormatId::CF_TEXT]
        .into_iter()
        .find(|f| formats.contains(f))
}

// ---- what crosses ------------------------------------------------------------------------

/// Text on each side, to avoid bouncing the same copy back and forth.
#[derive(Default)]
pub(super) struct ClipState {
    /// Mac text currently offered to the remote.
    local: Option<String>,
    /// Last text the remote put on the Mac.
    from_remote: Option<String>,
    /// The remote asked for `local` when it couldn't have it: offer it again
    /// next time, even if it is the same.
    refused: bool,
}

impl ClipState {
    fn send(
        stage: &mut ActiveStage,
        f: impl FnOnce(
            &mut CliprdrClient,
        ) -> ironrdp_pdu::PduResult<ironrdp_cliprdr::CliprdrSvcMessages<ironrdp_cliprdr::Client>>,
    ) -> Result<Vec<ActiveStageOutput>> {
        let Some(c) = stage.get_svc_processor_mut::<CliprdrClient>() else {
            return Ok(Vec::new());
        };
        let messages = f(c).map_err(|e| anyhow!("{}", tr!("clipboard: {e}", e = e)))?;
        let frame = stage
            .process_svc_processor_messages(messages)
            .map_err(|e| anyhow!("{}", tr!("clipboard: {e}", e = e)))?;
        Ok(frame_output(frame))
    }

    fn formats(&self, mode: ClipboardMode) -> Vec<ClipboardFormat> {
        if mode.to_remote() && self.local.is_some() {
            vec![ClipboardFormat::new(ClipboardFormatId::CF_UNICODETEXT)]
        } else {
            Vec::new()
        }
    }

    /// The Mac clipboard as the view saw it (on a click or ⌘V).
    pub(super) fn offer_local(
        &mut self,
        text: String,
        mode: ClipboardMode,
        stage: &mut ActiveStage,
    ) -> Result<Vec<ActiveStageOutput>> {
        if !mode.to_remote() || text.len() > MAX_CLIP {
            if self.local.take().is_none() || !mode.to_remote() {
                return Ok(Vec::new());
            }
            return Self::send(stage, |c| {
                if c.is_ready() {
                    c.initiate_copy(&[])
                } else {
                    Ok(Vec::new().into())
                }
            });
        }
        if (self.local.as_deref() == Some(text.as_str()) && !self.refused)
            || self.from_remote.as_deref() == Some(text.as_str())
        {
            return Ok(Vec::new());
        }
        // What the remote just copied is on its way and is newer than this.
        let fetching = stage
            .get_svc_processor_mut::<CliprdrClient>()
            .and_then(|c| c.downcast_backend_mut::<ClipBackend>())
            .and_then(|b| b.asked.back())
            .is_some_and(Asked::is_latest);
        if fetching {
            return Ok(Vec::new());
        }
        self.from_remote = None;
        self.refused = false;
        self.local = Some(text);
        let formats = self.formats(mode);
        Self::send(stage, |c| {
            if c.is_ready() {
                c.initiate_copy(&formats)
            } else {
                Ok(Vec::new().into())
            }
        })
    }

    pub(super) fn on_event(
        &mut self,
        ev: ClipEvent,
        mode: ClipboardMode,
        remote: &Remote,
        stage: &mut ActiveStage,
    ) -> Result<Vec<ActiveStageOutput>> {
        match ev {
            ClipEvent::Ready => {
                let formats = self.formats(mode);
                Self::send(stage, |c| c.initiate_copy(&formats))
            }
            ClipEvent::RemoteCopy(formats) => {
                self.local = None;
                self.from_remote = None;
                remote.note_remote_copy();
                let allowed = mode.to_local() && remote.clipboard_open();
                let Some(format) = pick_text_format(&formats).filter(|_| allowed) else {
                    return Ok(Vec::new());
                };
                let asked = Asked {
                    format,
                    at: Instant::now(),
                    mode: remote.mode_changes(),
                    mac: clipboard_mark(),
                };
                Self::send(stage, |c| {
                    if !c.is_ready() {
                        return Ok(Vec::new().into());
                    }
                    if let Some(b) = c.downcast_backend_mut::<ClipBackend>() {
                        if b.asked.len() >= MAX_ASKED {
                            return Ok(Vec::new().into());
                        }
                        b.asked.push_back(asked);
                    }
                    let res = c.initiate_paste(format);
                    if res.is_err()
                        && let Some(b) = c.downcast_backend_mut::<ClipBackend>()
                    {
                        b.asked.pop_back();
                    }
                    res
                })
            }
            ClipEvent::DataRequest(format) => {
                // Every request gets an answer, also when it is no.
                let allowed = mode.to_remote() && remote.clipboard_open();
                let reply = match (&self.local, format) {
                    (Some(t), ClipboardFormatId::CF_UNICODETEXT) if allowed => {
                        OwnedFormatDataResponse::new_unicode_string(t)
                    }
                    (Some(t), ClipboardFormatId::CF_TEXT) if allowed => OwnedFormatDataResponse::new_string(t),
                    _ => {
                        self.refused |= !allowed;
                        OwnedFormatDataResponse::new_error()
                    }
                };
                Self::send(stage, |c| c.submit_format_data(reply))
            }
            ClipEvent::Data(asked, Some(text)) => {
                let text = text.trim_end_matches('\0').to_string();
                if mode.to_local() && asked.still_wanted(remote) && !text.is_empty() && text.len() <= MAX_CLIP {
                    set_clipboard(&text);
                    self.from_remote = Some(text);
                }
                Ok(Vec::new())
            }
            ClipEvent::Data(_, None) => Ok(Vec::new()),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::any::TypeId;
    use std::sync::Arc;

    use ironrdp_graphics::image_processing::PixelFormat;
    use ironrdp_pdu::mcs::McsMessage;
    use ironrdp_session::ActiveStageBuilder;
    use ironrdp_session::image::DecodedImage;

    use super::*;
    use crate::remote::Input;
    use crate::vnc_client::{TEST_CLIPBOARD, TEST_MARK};

    const CLIP: u16 = 1005;
    const OTHER: u16 = 1006;
    const FORMAT_LIST_RESPONSE: u16 = 3;
    const FORMAT_DATA_REQUEST: u16 = 4;

    /// A channel other than the clipboard, that keeps what it gets.
    #[derive(Debug)]
    struct Other;
    ironrdp_pdu::ironrdp_core::impl_as_any!(Other);
    impl ironrdp_svc::SvcProcessor for Other {
        fn channel_name(&self) -> ironrdp_pdu::gcc::ChannelName {
            ironrdp_pdu::gcc::ChannelName::from_static(b"other\0\0\0")
        }
        fn process(&mut self, _: &[u8]) -> ironrdp_pdu::PduResult<Vec<ironrdp_svc::SvcMessage>> {
            Ok(Vec::new())
        }
    }
    impl ironrdp_svc::SvcClientProcessor for Other {}

    /// A session past the handshake, without a network: what the server
    /// sends goes through the guard and IronRDP, as in the session loop.
    struct Bench {
        stage: ActiveStage,
        image: DecodedImage,
        guard: ChannelGuard,
        clip: ClipState,
        rx: flume::Receiver<ClipEvent>,
        remote: Arc<Remote>,
        mode: ClipboardMode,
    }

    fn message(kind: u16, flags: u16, data: &[u8]) -> Vec<u8> {
        let mut m = Vec::with_capacity(CLIP_HEADER + data.len());
        m.extend(kind.to_le_bytes());
        m.extend(flags.to_le_bytes());
        m.extend((data.len() as u32).to_le_bytes());
        m.extend_from_slice(data);
        m
    }

    fn utf16(text: &str) -> Vec<u8> {
        text.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect()
    }

    fn frame(channel: u16, declared: usize, flags: ChannelControlFlags, chunk: &[u8]) -> Vec<u8> {
        let mut data = (declared as u32).to_le_bytes().to_vec();
        data.extend(flags.bits().to_le_bytes());
        data.extend_from_slice(chunk);
        ironrdp_pdu::ironrdp_core::encode_vec(&X224(SendDataIndication {
            initiator_id: 1002,
            channel_id: channel,
            user_data: data.into(),
        }))
        .unwrap()
    }

    /// The frames of one message, in chunks of 1600 bytes like Windows.
    fn frames(channel: u16, message: &[u8]) -> Vec<Vec<u8>> {
        let n = message.chunks(1600).count();
        let part = |(i, chunk): (usize, &[u8])| {
            let mut flags = ChannelControlFlags::empty();
            flags.set(ChannelControlFlags::FLAG_FIRST, i == 0);
            flags.set(ChannelControlFlags::FLAG_LAST, i + 1 == n);
            frame(channel, message.len(), flags, chunk)
        };
        message.chunks(1600).enumerate().map(part).collect()
    }

    /// The clipboard messages in what the client sends: type, flags, data.
    fn sent(outputs: Vec<ActiveStageOutput>) -> Vec<(u16, u16, Vec<u8>)> {
        let mut all = Vec::new();
        let mut joined = Vec::new();
        for out in outputs {
            let ActiveStageOutput::ResponseFrame(bytes) = out else {
                continue;
            };
            let mut rest = &bytes[..];
            while rest.len() > 4 {
                let len = usize::from(u16::from_be_bytes([rest[2], rest[3]]));
                let pdu: X224<McsMessage<'_>> = ironrdp_pdu::ironrdp_core::decode(&rest[..len]).unwrap();
                rest = &rest[len..];
                let McsMessage::SendDataRequest(req) = pdu.0 else {
                    panic!()
                };
                joined.extend_from_slice(&req.user_data[8..]);
                if req.user_data[4] & 2 != 0 {
                    let head = |i: usize| u16::from_le_bytes([joined[i], joined[i + 1]]);
                    all.push((head(0), head(2), joined[CLIP_HEADER..].to_vec()));
                    joined.clear();
                }
            }
        }
        all
    }

    impl Bench {
        fn new(mode: ClipboardMode) -> Bench {
            let (tx, rx) = flume::unbounded();
            let mut channels = StaticChannelSet::new();
            channels.insert(CliprdrClient::new(Box::new(ClipBackend::new(tx))));
            channels.insert(Other);
            channels.attach_channel_id(TypeId::of::<CliprdrClient>(), CLIP);
            channels.attach_channel_id(TypeId::of::<Other>(), OTHER);
            let guard = ChannelGuard::new(&channels);
            let stage = ActiveStageBuilder {
                static_channels: channels,
                user_channel_id: 1002,
                io_channel_id: 1003,
                message_channel_id: None,
                share_id: 1,
                compression_type: None,
                enable_server_pointer: false,
                pointer_software_rendering: false,
            }
            .build();
            let (remote, _) = Remote::new(flume::unbounded().0);
            let mut b = Bench {
                stage,
                image: DecodedImage::new(PixelFormat::BgrA32, 8, 8),
                guard,
                clip: ClipState::default(),
                rx,
                remote,
                mode,
            };
            // Capabilities, Monitor Ready, and yes to the client's formats.
            b.server(&message(7, 0, &[1, 0, 0, 0, 1, 0, 12, 0, 2, 0, 0, 0, 2, 0, 0, 0]));
            b.server(&message(1, 0, &[]));
            b.events();
            b.server(&message(FORMAT_LIST_RESPONSE, 1, &[]));
            b.events();
            b.remote.set_focused(true);
            b.touch();
            b
        }

        /// The user clicks on the desktop.
        fn touch(&self) {
            self.remote.note_input(&Input::Mouse { x: 1, y: 1, buttons: 1 });
        }

        fn idle(&self, seconds: u64) {
            self.remote
                .note_input_at(Instant::now().checked_sub(Duration::from_secs(seconds)).unwrap());
        }

        fn feed(&mut self, frame: &[u8]) -> Vec<ActiveStageOutput> {
            let verdict = self.guard.check(frame).unwrap();
            let frame = match &verdict {
                Verdict::Pass => frame,
                Verdict::Drop => return Vec::new(),
                Verdict::Replace(f) => f,
            };
            self.stage
                .process(&mut self.image, ironrdp_pdu::Action::X224, frame, None)
                .unwrap()
        }

        /// A clipboard message from the server; what IronRDP itself answers.
        fn server(&mut self, message: &[u8]) -> Vec<(u16, u16, Vec<u8>)> {
            sent(frames(CLIP, message).iter().flat_map(|f| self.feed(f)).collect())
        }

        /// Handle what is queued, and return what goes to the server.
        fn events(&mut self) -> Vec<(u16, u16, Vec<u8>)> {
            let mut out = Vec::new();
            while let Ok(ev) = self.rx.try_recv() {
                out.extend(
                    self.clip
                        .on_event(ev, self.mode, &self.remote, &mut self.stage)
                        .unwrap(),
                );
            }
            sent(out)
        }

        /// Something is copied on the remote: whether the client asks for it.
        fn remote_copy(&mut self) -> bool {
            // Short or long names: IronRDP agreed on long ones (UTF-16, NUL).
            let list = [13, 0, 0, 0, 0, 0];
            let answer = self.server(&message(CB_FORMAT_LIST, 0, &list));
            assert_eq!((answer[0].0, answer[0].1), (FORMAT_LIST_RESPONSE, 1));
            let asked = self.events();
            match asked.as_slice() {
                [] => false,
                [(FORMAT_DATA_REQUEST, 0, format)] => {
                    assert_eq!(format, &[13, 0, 0, 0]);
                    true
                }
                other => panic!("{other:?}"),
            }
        }

        fn answer(&mut self, text: &str) {
            self.server(&message(CB_FORMAT_DATA_RESPONSE, 1, &utf16(text)));
            assert!(self.events().is_empty());
        }

        /// The formats the client announces for the Mac's text, if any.
        fn offer(&mut self, text: &str) -> bool {
            let out = self.clip.offer_local(text.into(), self.mode, &mut self.stage).unwrap();
            sent(out).iter().any(|m| m.0 == CB_FORMAT_LIST && !m.2.is_empty())
        }

        /// The server asks for the Mac's text: what it gets.
        fn request(&mut self) -> Option<Vec<u8>> {
            self.server(&message(FORMAT_DATA_REQUEST, 0, &[13, 0, 0, 0]));
            let answers = self.events();
            let [(CB_FORMAT_DATA_RESPONSE, flags, data)] = answers.as_slice() else {
                panic!("{answers:?}")
            };
            (*flags == 1).then(|| data.clone())
        }
    }

    fn on_mac(text: &str) -> bool {
        TEST_CLIPBOARD.lock().unwrap().iter().any(|t| t == text)
    }

    #[test]
    fn oversized_offer_retires_the_previous_text() {
        let mut b = Bench::new(ClipboardMode::Both);
        assert!(b.offer("A"));
        assert!(!b.offer(&"B".repeat(MAX_CLIP + 1)));
        assert!(b.request().is_none());
        assert!(b.offer("C"));
        assert_eq!(b.request(), Some(utf16("C")));
    }
    #[test]
    fn text_crosses_both_ways_while_working_on_the_desktop() {
        let mut b = Bench::new(ClipboardMode::Both);
        assert!(b.remote_copy());
        b.answer("rdp: año ✓");
        assert!(on_mac("rdp: año ✓"));
        // What came from there isn't offered back.
        assert!(!b.offer("rdp: año ✓"));
        assert!(b.offer("del Mac"));
        assert_eq!(b.request(), Some(utf16("del Mac")));
    }

    /// The point of the guard: a server can declare up to 4 GiB, and IronRDP
    /// would keep every chunk. The request is answered as failed at once,
    /// the rest never gets in, and later answers still pair with their
    /// requests.
    #[test]
    fn an_oversized_answer_is_refused_at_its_first_chunk() {
        let mut b = Bench::new(ClipboardMode::Both);
        assert!(b.remote_copy());
        assert!(b.remote_copy());
        let huge = message(CB_FORMAT_DATA_RESPONSE, 1, &vec![b'a'; MAX_CLIP_DATA]);
        let huge = frames(CLIP, &huge);
        let Verdict::Replace(f) = b.guard.check(&huge[0]).unwrap() else {
            panic!("the first chunk got in")
        };
        b.stage
            .process(&mut b.image, ironrdp_pdu::Action::X224, &f, None)
            .unwrap();
        assert!(matches!(b.rx.try_recv(), Ok(ClipEvent::Data(_, None))));
        for f in &huge[1..] {
            assert_eq!(b.guard.check(f).unwrap(), Verdict::Drop);
        }
        b.answer("rdp: second answer");
        assert!(on_mac("rdp: second answer"));
    }

    #[test]
    fn the_largest_text_still_arrives() {
        let mut b = Bench::new(ClipboardMode::Both);
        assert!(b.remote_copy());
        let text = "z".repeat(MAX_CLIP);
        b.answer(&text);
        assert!(TEST_CLIPBOARD.lock().unwrap().contains(&text));
        TEST_CLIPBOARD.lock().unwrap().retain(|t| *t != text);
    }

    #[test]
    fn other_oversized_messages() {
        let mut b = Bench::new(ClipboardMode::Both);
        b.touch();
        assert!(b.offer("still offered"));
        // A list of formats: taken as an empty one, so it is still answered.
        let list = message(CB_FORMAT_LIST, 0, &vec![0; MAX_CLIP_CONTROL]);
        let answer = b.server(&list);
        assert_eq!((answer.len(), answer[0].0, answer[0].1), (1, FORMAT_LIST_RESPONSE, 1));
        assert!(b.events().is_empty());
        // Files, never asked for: nothing at all.
        assert!(b.server(&message(9, 1, &vec![0; MAX_CLIP_CONTROL])).is_empty());
        assert!(b.remote_copy());
        // The other channels have room for printing, but not without end.
        let first = ChannelControlFlags::FLAG_FIRST;
        let ok = frame(OTHER, MAX_OTHER, first | ChannelControlFlags::FLAG_LAST, b"x");
        assert_eq!(b.guard.check(&ok).unwrap(), Verdict::Pass);
        assert!(b.guard.check(&frame(OTHER, MAX_OTHER + 1, first, b"x")).is_err());
        // Declaring little and sending a lot, as compressed data could.
        let mut b = Bench::new(ClipboardMode::Both);
        let packed = ChannelControlFlags::PACKET_COMPRESSED;
        let chunk = vec![0; 16_000];
        let mut results = (0..MAX_CLIP_DATA / chunk.len() + 2).map(|i| {
            let flags = if i == 0 { packed | first } else { packed };
            b.guard.check(&frame(CLIP, 100, flags, &chunk))
        });
        assert!(results.any(|r| r.is_err()));
    }

    /// IronRDP joins the pieces of a dynamic channel message up to the
    /// length the first one says: here as IronRDP itself writes them.
    #[test]
    fn dynamic_channel_messages_have_a_limit() {
        use ironrdp_dvc::pdu::{DataFirstCompressedPdu, DataFirstPdu, DataPdu, DrdynvcDataPdu, FieldType};
        const DVC: u16 = 1007;
        let mut guard = ChannelGuard {
            clipboard: None,
            dynamic: Some(DVC),
            channels: [DVC, OTHER].map(|id| (id, Pending::default())).into(),
        };
        let whole = ChannelControlFlags::FLAG_FIRST | ChannelControlFlags::FLAG_LAST;
        let mut check = |channel: u16, bytes: &[u8]| guard.check(&frame(channel, bytes.len(), whole, bytes));
        let bytes = |pdu: DrdynvcDataPdu| ironrdp_pdu::ironrdp_core::encode_vec(&pdu).unwrap();
        let most = MAX_DYNAMIC as u32;
        for id in [FieldType::U8, FieldType::U16, FieldType::U32] {
            let first = |length: u32, width: FieldType| {
                let pdu = DataFirstPdu::new(7, length, vec![1, 2, 3]);
                bytes(DrdynvcDataPdu::DataFirst(pdu.with_cb_id_type(id).with_sp_type(width)))
            };
            assert_eq!(check(DVC, &first(200, FieldType::U8)).unwrap(), Verdict::Pass);
            assert_eq!(check(DVC, &first(60_000, FieldType::U16)).unwrap(), Verdict::Pass);
            assert_eq!(check(DVC, &first(most, FieldType::U32)).unwrap(), Verdict::Pass);
            assert!(check(DVC, &first(most + 1, FieldType::U32)).is_err());
        }
        let packed = |length| {
            let pdu = DataFirstCompressedPdu::new(7, length, vec![1]);
            bytes(DrdynvcDataPdu::DataFirstCompressed(pdu))
        };
        assert_eq!(check(DVC, &packed(most)).unwrap(), Verdict::Pass);
        assert!(check(DVC, &packed(u32::MAX)).is_err());
        // The pieces that follow have no length: IronRDP counts them.
        let piece = bytes(DrdynvcDataPdu::Data(DataPdu::new(7, vec![0xff; 1500])));
        assert_eq!(check(DVC, &piece).unwrap(), Verdict::Pass);
        // One that stops before its length can't hide it in the next chunk.
        let huge = bytes(DrdynvcDataPdu::DataFirst(DataFirstPdu::new(7, u32::MAX, vec![1, 2, 3])));
        assert!(check(DVC, &huge[..3]).is_err());
        // On any other channel those bytes mean something else.
        assert_eq!(check(OTHER, &huge).unwrap(), Verdict::Pass);
    }

    /// Another pane, or another app, has the keyboard.
    #[test]
    fn an_inactive_pane_needs_recent_input() {
        let mut b = Bench::new(ClipboardMode::Both);
        assert!(b.offer("offered before leaving"));
        b.remote.set_focused(false);
        b.idle(30);
        assert!(!b.remote_copy(), "asked for the remote's clipboard");
        b.clip.local = Some("offered before leaving".into());
        assert_eq!(b.request(), None);
        // Back to work: the same text is offered again, and now it goes.
        b.remote.set_focused(true);
        b.touch();
        assert!(b.offer("offered before leaving"));
        assert_eq!(b.request(), Some(utf16("offered before leaving")));
        // Just copied there and gone to another window: it still arrives.
        b.remote.set_focused(false);
        assert!(b.remote_copy());
        b.answer("rdp: copied on the way out");
        assert!(on_mac("rdp: copied on the way out"));
    }

    #[test]
    fn late_answers_are_thrown_away() {
        // Switched to view only, and even back, before the answer came.
        let mut b = Bench::new(ClipboardMode::Both);
        assert!(b.remote_copy());
        b.remote.set_view_only(true);
        b.answer("rdp: late, watching");
        assert!(!on_mac("rdp: late, watching"));
        assert_eq!(b.request(), None);
        b.remote.set_view_only(false);
        assert!(b.remote_copy());
        b.remote.set_view_only(true);
        b.remote.set_view_only(false);
        b.answer("rdp: late, back in control");
        assert!(!on_mac("rdp: late, back in control"));

        // The user moved on and copied something on the Mac meanwhile.
        assert!(b.remote_copy());
        b.remote.set_focused(false);
        TEST_MARK.with(|m| m.set(m.get() + 1));
        b.answer("rdp: older than the Mac's");
        assert!(!on_mac("rdp: older than the Mac's"));

        // The next one, in order, is fine.
        b.remote.set_focused(true);
        assert!(b.remote_copy());
        b.answer("rdp: on time");
        assert!(on_mac("rdp: on time"));
    }

    /// Clicking while the remote's copy is on its way must not replace it
    /// with what the Mac had before; something newer from the Mac does go.
    #[test]
    fn a_copy_on_its_way_wins_over_an_older_one() {
        let mut b = Bench::new(ClipboardMode::Both);
        assert!(b.remote_copy());
        assert!(!b.offer("old text on the Mac"));
        TEST_MARK.with(|m| m.set(m.get() + 1));
        assert!(b.offer("new text on the Mac"));
        b.answer("rdp: the older copy");
        assert!(!on_mac("rdp: the older copy"));
        assert_eq!(b.request(), Some(utf16("new text on the Mac")));
    }

    #[test]
    fn directions() {
        let mut b = Bench::new(ClipboardMode::ToRemote);
        assert!(!b.remote_copy());
        assert!(b.offer("only out"));
        assert_eq!(b.request(), Some(utf16("only out")));
        let mut b = Bench::new(ClipboardMode::ToLocal);
        assert!(!b.offer("never out"));
        assert_eq!(b.request(), None);
        assert!(b.remote_copy());
        b.answer("rdp: only in");
        assert!(on_mac("rdp: only in"));
        // Not asked for: ignored.
        b.answer("rdp: nobody asked");
        assert!(!on_mac("rdp: nobody asked"));
    }

    #[test]
    fn remote_copy_clears_from_remote() {
        let mut b = Bench::new(ClipboardMode::Both);
        assert!(b.remote_copy());
        b.answer("rdp: copied once");
        assert!(on_mac("rdp: copied once"));
        // Same text is not bounced back while the remote still owns it.
        assert!(!b.offer("rdp: copied once"));
        // Remote copies a non-text format (e.g. CF_DIB = 8): it no longer has
        // the old text, so offering the Mac's text again must succeed.
        let non_text = [8, 0, 0, 0, 0, 0];
        let answer = b.server(&message(CB_FORMAT_LIST, 0, &non_text));
        assert_eq!((answer[0].0, answer[0].1), (FORMAT_LIST_RESPONSE, 1));
        assert!(b.events().is_empty());
        assert!(b.offer("rdp: copied once"));
        assert_eq!(b.request(), Some(utf16("rdp: copied once")));
    }

    #[test]
    fn guard_resets_refused_state_and_requires_flag_first_for_kind() {
        let mut b = Bench::new(ClipboardMode::Both);
        // Refuse an oversized multi-chunk clipboard message and drop its last chunk.
        let huge = message(CB_FORMAT_DATA_RESPONSE, 1, &vec![b'a'; MAX_CLIP_DATA]);
        let huge = frames(CLIP, &huge);
        assert!(matches!(b.guard.check(&huge[0]).unwrap(), Verdict::Replace(_)));
        for f in &huge[1..] {
            assert_eq!(b.guard.check(f).unwrap(), Verdict::Drop);
        }
        // Pending state is fully zeroed (both refused and received).
        let pending = b.guard.channels.get(&CLIP).unwrap();
        assert!(!pending.refused);
        assert_eq!(pending.received, 0);

        // A continuation chunk (no FLAG_FIRST) whose first bytes look like
        // CB_FORMAT_DATA_RESPONSE must NOT be treated as a first chunk.
        let spoof = message(CB_FORMAT_DATA_RESPONSE, 1, &[0; 16]);
        let bad_cont = frame(CLIP, MAX_CLIP_DATA + 1, ChannelControlFlags::empty(), &spoof);
        assert!(b.guard.check(&bad_cont).is_err());

        // An empty FLAG_FIRST chunk followed by a continuation chunk must not
        // misread the continuation's payload bytes as a clipboard control kind.
        let mut b = Bench::new(ClipboardMode::Both);
        let empty_first = frame(CLIP, MAX_CLIP_CONTROL + 1, ChannelControlFlags::FLAG_FIRST, &[]);
        assert_eq!(b.guard.check(&empty_first).unwrap(), Verdict::Pass);
        let cont_bytes = message(CB_FORMAT_LIST, 0, &[0; 16]);
        let cont = frame(CLIP, MAX_CLIP_CONTROL + 1, ChannelControlFlags::FLAG_LAST, &cont_bytes);
        assert_eq!(b.guard.check(&cont).unwrap(), Verdict::Pass);
    }
}
