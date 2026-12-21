//! What goes to an RDP server, sent apart from what comes from it: a large
//! paste or a file from the shared folder takes as long as the link needs,
//! and meanwhile the desktop keeps updating and the keyboard and mouse still
//! get there.
//!
//! [`Uplink::send`] writes the queued frames in order, except that input goes
//! in between the packets of a channel message (each channel keeps its own
//! order, so the server puts it together all the same). Input never gets
//! ahead of a clipboard offered before it: ⌃V would paste the previous text.

use std::collections::VecDeque;
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;

use anyhow::{Error, anyhow};
use tokio::io::{AsyncWrite, AsyncWriteExt};
use tokio::sync::Notify;

/// The connection is given up when the server takes nothing for this long.
pub(super) const STALLED: Duration = Duration::from_secs(30);
/// Written at a time, in whole packets: what input may have to wait for.
const BATCH: usize = 16 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Lane {
    /// Channel messages and anything else that answers the server.
    Channels,
    /// The same, for a clipboard offer: input that comes later stays behind.
    Offer,
    /// Keyboard and mouse.
    Input,
}

#[derive(Default)]
struct Queue {
    channels: VecDeque<Vec<u8>>,
    /// How much of the first of `channels` was sent.
    at: usize,
    /// Input, and how many of the frames of `channels` go before it.
    input: VecDeque<(u64, Vec<u8>)>,
    /// Frames put in `channels` so far, and the last one that was an offer.
    pushed: u64,
    offered: u64,
    /// Frames of `channels` sent whole.
    done: u64,
    /// Bytes waiting, in both.
    bytes: usize,
    writing_input: bool,
}

#[derive(Default)]
pub(super) struct Uplink {
    queue: Mutex<Queue>,
    pushed: Notify,
    sent: Notify,
}

impl Uplink {
    fn lock(&self) -> MutexGuard<'_, Queue> {
        self.queue.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub(super) fn push(&self, lane: Lane, frame: Vec<u8>) {
        if frame.is_empty() {
            return;
        }
        let mut q = self.lock();
        q.bytes += frame.len();
        if lane == Lane::Input {
            let after = q.offered;
            q.input.push_back((after, frame));
        } else {
            q.pushed += 1;
            if lane == Lane::Offer {
                q.offered = q.pushed;
            }
            q.channels.push_back(frame);
        }
        drop(q);
        self.pushed.notify_one();
    }

    /// Something the connection can't go on without (reactivating it, closing
    /// it): it goes with the input, which no longer waits for anything.
    pub(super) fn push_urgent(&self, frame: Vec<u8>) {
        {
            let mut q = self.lock();
            q.offered = 0;
            for (after, _) in &mut q.input {
                *after = 0;
            }
        }
        self.push(Lane::Input, frame);
    }

    /// Bytes waiting to be sent.
    pub(super) fn backlog(&self) -> usize {
        self.lock().bytes
    }

    /// Resolves once less than `limit` is waiting.
    pub(super) async fn below(&self, limit: usize) {
        while self.backlog() >= limit {
            self.sent.notified().await;
        }
    }

    /// Resolves once all the input was sent.
    pub(super) async fn input_sent(&self) {
        loop {
            {
                let q = self.lock();
                if q.input.is_empty() && !q.writing_input {
                    return;
                }
            }
            self.sent.notified().await;
        }
    }

    /// The next bytes to write: always whole packets.
    fn next(&self) -> Option<Vec<u8>> {
        let mut guard = self.lock();
        let q = &mut *guard;
        let bytes = if q.input.front().is_some_and(|(after, _)| *after <= q.done) {
            q.writing_input = true;
            q.input.pop_front()?.1
        } else {
            let frame = q.channels.front()?;
            let end = q.at + whole_packets(&frame[q.at..], BATCH);
            let bytes = frame[q.at..end].to_vec();
            q.at = end;
            if end == frame.len() {
                q.channels.pop_front();
                q.at = 0;
                q.done += 1;
            }
            bytes
        };
        q.bytes -= bytes.len();
        Some(bytes)
    }

    /// Send what is queued, for as long as the connection lasts: returns why
    /// it can't go on. A slow link is fine; one that takes nothing in
    /// `stalled` is not.
    pub(super) async fn send(&self, mut to: impl AsyncWrite + Unpin, stalled: Duration) -> Error {
        let late = |_| anyhow!("{}", tr!("timed out sending an RDP frame"));
        let broken = |e: std::io::Error| anyhow!("{}", tr!("connection: {e}", e = e));
        loop {
            let Some(bytes) = self.next() else {
                self.pushed.notified().await;
                continue;
            };
            let mut rest = bytes.as_slice();
            while !rest.is_empty() {
                match tokio::time::timeout(stalled, to.write(rest)).await.map_err(late) {
                    Ok(Ok(0)) => return broken(std::io::ErrorKind::WriteZero.into()),
                    Ok(Ok(n)) => rest = &rest[n..],
                    Ok(Err(e)) => return broken(e),
                    Err(e) => return e,
                }
            }
            match tokio::time::timeout(stalled, to.flush()).await.map_err(late) {
                Ok(Ok(())) => {}
                Ok(Err(e)) => return broken(e),
                Err(e) => return e,
            }
            self.lock().writing_input = false;
            self.sent.notify_one();
        }
    }
}

/// The length of the packets at the start of `frame` that fit in `max`, or of
/// the first one if it doesn't. All of it if it can't be told.
fn whole_packets(frame: &[u8], max: usize) -> usize {
    let mut end = 0;
    while end < frame.len() {
        let next = match ironrdp_pdu::find_size(&frame[end..]) {
            Ok(Some(p)) if p.length > 0 && p.length <= frame.len() - end => end + p.length,
            _ => frame.len(),
        };
        if next > max && end > 0 {
            break;
        }
        end = next;
    }
    end
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Instant;

    use tokio::io::AsyncReadExt;
    use tokio::net::{TcpSocket, TcpStream};

    use super::*;
    use crate::ssh::runtime;

    /// A TPKT packet of `len` bytes, numbered.
    fn packet(n: u32, len: u16) -> Vec<u8> {
        let mut p = vec![3, 0];
        p.extend(len.to_be_bytes());
        p.extend(n.to_be_bytes());
        p.resize(len.into(), 0xee);
        p
    }

    /// Channel message `from..to` in packets of 1600 bytes, as IronRDP cuts them.
    fn message(packets: std::ops::Range<u32>) -> Vec<u8> {
        packets.flat_map(|n| packet(n, 1600)).collect()
    }

    /// Fast-path input, told apart by its last byte.
    fn key(n: u8) -> Vec<u8> {
        vec![4, 4, 0, n]
    }

    /// Both ends of a localhost connection that holds little on the way.
    async fn narrow_link() -> (TcpStream, TcpStream) {
        let listener = TcpSocket::new_v4().unwrap();
        listener.set_recv_buffer_size(16 * 1024).unwrap();
        listener.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let listener = listener.listen(1).unwrap();
        let client = TcpSocket::new_v4().unwrap();
        client.set_send_buffer_size(16 * 1024).unwrap();
        let client = client.connect(listener.local_addr().unwrap()).await.unwrap();
        (client, listener.accept().await.unwrap().0)
    }

    #[derive(Debug, PartialEq)]
    enum Seen {
        Packet(u32),
        Key(u8),
    }

    async fn next_seen(peer: &mut TcpStream) -> Seen {
        let mut head = [0; 4];
        peer.read_exact(&mut head).await.unwrap();
        if head[0] == 4 {
            return Seen::Key(head[3]);
        }
        let mut rest = vec![0; usize::from(u16::from_be_bytes([head[2], head[3]])) - 4];
        peer.read_exact(&mut rest).await.unwrap();
        Seen::Packet(u32::from_be_bytes(rest[..4].try_into().unwrap()))
    }

    /// R2: a paste that takes far longer than the deadline goes through as
    /// long as the link moves, with its packets in order and the input typed
    /// meanwhile in between, long before the end.
    #[test]
    fn a_slow_link_takes_a_large_message_and_the_input_with_it() {
        const PACKETS: u32 = 400;
        let stalled = Duration::from_millis(250);
        runtime().block_on(async {
            let (client, mut peer) = narrow_link().await;
            let uplink = Arc::new(Uplink::default());
            uplink.push(Lane::Channels, message(0..PACKETS));
            let sender = tokio::spawn({
                let uplink = uplink.clone();
                async move { uplink.send(client, stalled).await }
            });
            let start = Instant::now();
            let (mut packets, mut key_at) = (0, None);
            while packets < PACKETS {
                match next_seen(&mut peer).await {
                    Seen::Packet(n) => {
                        assert_eq!(n, packets);
                        packets += 1;
                    }
                    Seen::Key(n) => {
                        assert_eq!(n, 7);
                        key_at = Some(packets);
                    }
                }
                if packets == 50 && key_at.is_none() {
                    uplink.push(Lane::Input, key(7));
                }
                if packets % 40 == 0 {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
            assert!(start.elapsed() > stalled * 3, "{:?}", start.elapsed());
            let at = key_at.expect("the key never arrived");
            assert!(at < PACKETS - 100, "the key waited for {at} packets");
            assert_eq!(uplink.backlog(), 0);
            assert!(!sender.is_finished());
            sender.abort();
        });
    }

    #[test]
    fn a_link_that_takes_nothing_ends_the_session() {
        runtime().block_on(async {
            let (client, _peer) = narrow_link().await;
            let uplink = Uplink::default();
            uplink.push(Lane::Channels, message(0..2000));
            let e = uplink.send(client, Duration::from_millis(100)).await;
            assert_eq!(e.to_string(), "timed out sending an RDP frame");
        });
    }

    /// ⌃V after a new clipboard was offered goes after the offer, and what
    /// can't wait goes ahead with all the input.
    #[test]
    fn input_waits_for_the_clipboard_offered_before() {
        let order = |uplink: &Uplink| -> Vec<Vec<u8>> { std::iter::from_fn(|| uplink.next()).collect() };
        let uplink = Uplink::default();
        uplink.push(Lane::Channels, message(0..30));
        uplink.push(Lane::Input, key(1));
        uplink.push(Lane::Offer, packet(99, 40));
        uplink.push(Lane::Input, key(2));
        uplink.push(Lane::Channels, message(30..40));
        let sent = order(&uplink);
        assert_eq!(sent.first(), Some(&key(1)));
        let at = |bytes: &[u8]| sent.iter().position(|s| s == bytes).unwrap();
        assert!(at(&key(2)) == at(&packet(99, 40)) + 1, "{sent:?}");
        assert_eq!(uplink.backlog(), 0);

        uplink.push(Lane::Channels, message(0..30));
        uplink.push(Lane::Offer, packet(99, 40));
        uplink.push(Lane::Input, key(2));
        uplink.push_urgent(packet(100, 60));
        assert_eq!(order(&uplink)[..2], [key(2), packet(100, 60)]);
    }

    #[test]
    fn frames_are_cut_between_packets() {
        let frame = message(0..3);
        assert_eq!(whole_packets(&frame, 1600), 1600);
        assert_eq!(whole_packets(&frame, 3300), 3200);
        assert_eq!(whole_packets(&frame, 1), 1600);
        assert_eq!(whole_packets(&frame, BATCH), 4800);
        // Not packets: sent as it is.
        assert_eq!(whole_packets(&[1, 2, 3], 1), 3);
    }
}
