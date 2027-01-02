//! Shared streams for server dashboards and switchable graphical/text consoles.
//! Each adapter owns its authentication, power policy and reconnect loop.
use crate::{
    profiles::Launch,
    remote::{Input, Remote},
    session::{GridSize, Resizer, Session},
    ssh::{ChanReader, ChanWriter, Tty, runtime},
};
use std::sync::{Arc, atomic::Ordering};
pub(crate) struct TermResizer(pub flume::Sender<GridSize>);
impl Resizer for TermResizer {
    fn resize(&self, size: GridSize, _: u16, _: u16) {
        let _ = self.0.send(size);
    }
}
pub fn dashboard(launch: Launch) -> Session {
    let (screen_tx, screen_rx) = flume::bounded::<Vec<u8>>(1);
    let (keys_tx, keys_rx) = flume::unbounded::<Vec<u8>>();
    struct IdleResize;
    impl Resizer for IdleResize {
        fn resize(&self, _: GridSize, _: u16, _: u16) {}
    }
    let mut session = Session::from_streams(
        GridSize { cols: 80, rows: 24 },
        Box::new(ChanReader {
            rx: screen_rx,
            pending: Vec::new(),
        }),
        Box::new(ChanWriter(keys_tx)),
        Box::new(IdleResize),
    );
    session.launch = Some(launch);
    // Keep the stream open until the dashboard pane is closed.
    runtime().spawn(async move {
        let _hold = screen_tx;
        while keys_rx.recv_async().await.is_ok() {}
    });

    session
}

pub struct Console {
    pub session: Session,
    pub screen_tx: flume::Sender<Vec<u8>>,
    pub keys_rx: flume::Receiver<Vec<u8>>,
    pub resize_rx: flume::Receiver<GridSize>,
    pub remote: Arc<Remote>,
    pub input: flume::Receiver<Input>,
    pub tty: Tty,
    pub down: crate::session::DownSlot,
}
pub fn machine(launch: Launch, o: &crate::vnc_client::VncOptions, snap: Option<&[u8]>) -> Console {
    let (screen_tx, screen_rx) = flume::bounded::<Vec<u8>>(256);
    let (keys_tx, keys_rx) = flume::unbounded::<Vec<u8>>();
    let backlog = keys_tx.downgrade();
    let (resize_tx, resize_rx) = flume::unbounded::<GridSize>();

    let mut session = Session::from_streams_with_snapshot(
        GridSize { cols: 80, rows: 24 },
        Box::new(ChanReader {
            rx: screen_rx,
            pending: Vec::new(),
        }),
        Box::new(ChanWriter(keys_tx)),
        Box::new(TermResizer(resize_tx)),
        snap,
    );
    session.watch_backlog(backlog);
    session.launch = Some(launch);
    let (remote, input) = Remote::new(session.waker());
    {
        // Only while not watching only: the view checks `view_only` live.
        remote.offer_clipboard.store(o.clipboard.to_remote(), Ordering::Relaxed);
        remote.cmd_as_ctrl.store(o.cmd_as_ctrl, Ordering::Relaxed);
        remote.actual_size.store(o.actual_size, Ordering::Relaxed);
        remote.view_only.store(o.view_only, Ordering::Relaxed);
    }
    session.remote = Some(remote.clone());
    session.link = remote.link.clone();
    session.watch_screen(screen_tx.downgrade());
    let down = session.down.clone();
    let tty = Tty::new(screen_tx.clone(), keys_rx.clone());

    session.secret_prompt = tty.secret_prompt.clone();
    Console {
        session,
        screen_tx,
        keys_rx,
        resize_rx,
        remote,
        input,
        tty,
        down,
    }
}
