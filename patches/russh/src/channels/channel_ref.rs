use std::sync::Arc;

use tokio::sync::mpsc::Sender;

use super::{ReadCredit, WindowSizeRef};
use crate::ChannelMsg;

/// A handle to the [`super::Channel`]'s to be able to transmit messages
/// to it and update it's `window_size`.
#[derive(Debug)]
pub struct ChannelRef {
    pub(super) sender: Sender<ChannelMsg>,
    pub(super) window_size: WindowSizeRef,
    /// Client only: what the reader has taken (see [`ReadCredit`]).
    pub(super) credit: Option<Arc<ReadCredit>>,
    /// Client only: bytes the peer sent beyond its window.
    pub(crate) overrun: u32,
}

impl ChannelRef {
    pub fn new(sender: Sender<ChannelMsg>) -> Self {
        Self {
            sender,
            window_size: WindowSizeRef::new(0),
            credit: None,
            overrun: 0,
        }
    }

    pub(crate) fn with_credit(sender: Sender<ChannelMsg>, credit: Arc<ReadCredit>) -> Self {
        Self {
            credit: Some(credit),
            ..Self::new(sender)
        }
    }

    pub(crate) fn credit(&self) -> Option<&Arc<ReadCredit>> {
        self.credit.as_ref()
    }

    pub(crate) fn window_size(&self) -> &WindowSizeRef {
        &self.window_size
    }
}

impl std::ops::Deref for ChannelRef {
    type Target = Sender<ChannelMsg>;

    fn deref(&self) -> &Self::Target {
        &self.sender
    }
}
