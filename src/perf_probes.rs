//! Release-mode probes for idle power, queues and drawing (backlog E19 and
//! E20). They print measurements and assert only loose sanity bounds. Run
//! each on its own so process-wide counters belong to it:
//!
//! ```sh
//! cargo test --locked --release perf_probes::<name> -- --ignored --nocapture --test-threads=1
//! ```
//!
//! Everything runs headless: no window, no network, no real device. Drawing
//! is measured up to what the UI thread does on the CPU before GPUI and
//! Metal take over. The checks at the end (not ignored) keep the fixes the
//! probes led to.

use std::time::{Duration, Instant};

use crate::session::{GridSize, Resizer, Session, SessionEvent};

struct NoResize;
impl Resizer for NoResize {
    fn resize(&self, _: GridSize, _: u16, _: u16) {}
}

/// Context switches of this process's threads and the kernel's wakeup
/// counters (timer and idle-exit interrupts charged to it).
fn counters() -> (i64, u64) {
    // SAFETY: proc_pidinfo and proc_pid_rusage fill structs we own.
    unsafe {
        let mut ti: libc::proc_taskinfo = std::mem::zeroed();
        let size = std::mem::size_of::<libc::proc_taskinfo>() as libc::c_int;
        let csw = if libc::proc_pidinfo(
            libc::getpid(),
            libc::PROC_PIDTASKINFO,
            0,
            (&mut ti as *mut libc::proc_taskinfo).cast(),
            size,
        ) == size
        {
            ti.pti_csw as i64
        } else {
            0
        };
        let mut ri: libc::rusage_info_v4 = std::mem::zeroed();
        let ok = libc::proc_pid_rusage(
            libc::getpid(),
            libc::RUSAGE_INFO_V4,
            (&mut ri as *mut libc::rusage_info_v4).cast(),
        ) == 0;
        let wk = if ok {
            ri.ri_interrupt_wkups + ri.ri_pkg_idle_wkups
        } else {
            0
        };
        (csw, wk)
    }
}

/// Context switches and wakeups per second while `secs` pass.
fn rates(secs: u64) -> (f64, f64) {
    let (c0, w0) = counters();
    std::thread::sleep(Duration::from_secs(secs));
    let (c1, w1) = counters();
    ((c1 - c0) as f64 / secs as f64, (w1 - w0) as f64 / secs as f64)
}

/// Bytes the malloc zones hold in use.
fn heap_in_use() -> usize {
    // SAFETY: a null zone asks for every zone's totals.
    unsafe {
        let mut s: libc::malloc_statistics_t = std::mem::zeroed();
        libc::malloc_zone_statistics(std::ptr::null_mut(), &mut s);
        s.size_in_use
    }
}

/// Physical footprint now and at its peak (what Activity Monitor calls
/// Memory), in MiB. Counts the terminal's mapped pages, unlike the heap.
fn footprint_mib() -> (f64, f64) {
    // SAFETY: proc_pid_rusage fills a struct we own.
    let ri = unsafe {
        let mut ri: libc::rusage_info_v4 = std::mem::zeroed();
        libc::proc_pid_rusage(
            libc::getpid(),
            libc::RUSAGE_INFO_V4,
            (&mut ri as *mut libc::rusage_info_v4).cast(),
        );
        ri
    };
    let mib = |b: u64| b as f64 / 1048576.0;
    (mib(ri.ri_phys_footprint), mib(ri.ri_lifetime_max_phys_footprint))
}

fn pty() -> (std::fs::File, std::fs::File, String) {
    use std::os::fd::FromRawFd;
    let (mut master, mut slave) = (0, 0);
    // SAFETY: openpty fills two fds; ttyname returns a static buffer.
    unsafe {
        let null = std::ptr::null_mut();
        assert_eq!(
            libc::openpty(&mut master, &mut slave, null, null.cast(), null.cast()),
            0
        );
        let path = std::ffi::CStr::from_ptr(libc::ttyname(slave))
            .to_string_lossy()
            .to_string();
        (
            std::fs::File::from_raw_fd(master),
            std::fs::File::from_raw_fd(slave),
            path,
        )
    }
}

/// A session fed by a channel that stays silent, as SSH, Telnet, VNC, RDP,
/// Proxmox and TrueNAS sessions are when nothing arrives.
fn channel_session() -> (Session, flume::Sender<Vec<u8>>, flume::Receiver<Vec<u8>>) {
    let (screen_tx, screen_rx) = flume::unbounded::<Vec<u8>>();
    let (keys_tx, keys_rx) = flume::unbounded::<Vec<u8>>();
    let s = Session::from_streams(
        GridSize { cols: 80, rows: 24 },
        Box::new(crate::ssh::ChanReader {
            rx: screen_rx,
            pending: Vec::new(),
        }),
        Box::new(crate::ssh::ChanWriter(keys_tx)),
        Box::new(NoResize),
    );
    (s, screen_tx, keys_rx)
}

/// E19: wakeups of idle sessions, per kind. Hidden and minimized panes cost
/// the same here: nothing below depends on whether a pane is drawn.
#[test]
#[ignore = "release performance probe"]
fn idle_wakeups_per_session() {
    const N: usize = 10;
    const SECS: u64 = 5;
    let settle = || std::thread::sleep(Duration::from_millis(1500));
    settle();
    let base = rates(SECS);
    println!("baseline: {:.1} cs/s, {:.1} wakeups/s", base.0, base.1);
    let report = |kind: &str, (cs, wk): (f64, f64)| {
        println!(
            "{kind}: {:.1} cs/s, {:.1} wakeups/s for {N} sessions → {:.2} cs/s and {:.2} wakeups/s each",
            cs,
            wk,
            (cs - base.0) / N as f64,
            (wk - base.1) / N as f64
        );
    };
    {
        let held: Vec<_> = (0..N).map(|_| channel_session()).collect();
        settle();
        report("channel (SSH/Telnet/VNC/RDP)", rates(SECS));
        drop(held);
    }
    {
        let ports: Vec<_> = (0..N).map(|_| pty()).collect();
        let sessions: Vec<_> = ports
            .iter()
            .map(|(_, _, path)| crate::serial::connect_session(path.clone(), 115_200, Default::default()))
            .collect();
        let start = Instant::now();
        while !sessions
            .iter()
            .all(|s| s.link.load(std::sync::atomic::Ordering::Relaxed) == crate::session::LINK_UP)
        {
            assert!(start.elapsed() < Duration::from_secs(5));
            std::thread::sleep(Duration::from_millis(20));
        }
        settle();
        report("serial (idle pty)", rates(SECS));
        drop(sessions);
        drop(ports);
    }
    {
        let opts = crate::profiles::LocalOpts {
            shell: Some("/bin/sh".into()),
            no_login: true,
            ..Default::default()
        };
        let sessions: Vec<_> = (0..N)
            .map(|_| Session::local_shell(GridSize { cols: 80, rows: 24 }, &opts).unwrap())
            .collect();
        settle();
        report("local shell (idle /bin/sh)", rates(SECS));
        drop(sessions);
    }
}

/// E19: a program floods titles, progress reports and bells while the UI
/// consumer is stalled for 2 s (a blocked main thread, or a window whose
/// pane is not drawn) and then slow (one batch of ≤256 events every 2 ms,
/// as `TerminalView` takes them). Measures how far the event queue and the
/// heap grow, and checks that order survives.
#[test]
#[ignore = "release performance probe"]
fn event_queue_with_a_slow_consumer() {
    const STEPS: u32 = 200_000;
    let mut input = Vec::new();
    for i in 0..STEPS {
        input.extend_from_slice(format!("\x1b]0;build step {i}\x07\x1b]9;4;1;{}\x07\x07", i % 100).as_bytes());
        if i % 64 == 0 {
            input.extend_from_slice(b"line of output\r\n");
        }
    }
    let len = input.len();
    let before = heap_in_use();
    let s = Session::from_streams(
        GridSize { cols: 120, rows: 40 },
        Box::new(std::io::Cursor::new(input)),
        Box::new(std::io::sink()),
        Box::new(NoResize),
    );
    let start = Instant::now();
    let mut peak_heap = 0;
    while start.elapsed() < Duration::from_secs(2) {
        peak_heap = peak_heap.max(heap_in_use().saturating_sub(before));
        std::thread::sleep(Duration::from_millis(10));
    }
    let stalled_len = s.events.len();
    let (mut events, mut batches, mut titles, mut last_title) = (0usize, 0usize, 0usize, String::new());
    let mut ordered = true;
    let mut last_step = None::<u32>;
    let start = Instant::now();
    'drain: while let Ok(first) = s.events.recv_timeout(Duration::from_secs(5)) {
        let batch: Vec<_> = std::iter::once(first).chain(s.events.try_iter().take(255)).collect();
        batches += 1;
        for e in batch {
            events += 1;
            match e {
                SessionEvent::Title(t) => {
                    titles += 1;
                    let n = t.rsplit(' ').next().and_then(|n| n.parse::<u32>().ok());
                    if let (Some(prev), Some(n)) = (last_step, n) {
                        ordered &= n > prev;
                    }
                    last_step = n.or(last_step);
                    last_title = t;
                }
                SessionEvent::Exited => break 'drain,
                _ => {}
            }
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    println!(
        "{len} bytes ({STEPS} titles, progress reports and bells): after 2 s stalled {stalled_len} events queued, \
         heap peak +{:.1} MiB; then {events} events ({titles} titles) in {batches} batches over {:?}; \
         last title “{last_title}”, in order: {ordered}",
        peak_heap as f64 / 1048576.0,
        start.elapsed()
    );
    assert!(ordered);
    assert_eq!(last_title, format!("build step {}", STEPS - 1));
}

/// E19: a remote keeps asking for terminal replies (DA1) while the backend
/// writes nothing (a stalled link). Measures how many reply bytes queue up.
#[test]
#[ignore = "release performance probe"]
fn replies_to_a_stalled_backend() {
    struct Stalled(
        std::sync::Arc<std::sync::atomic::AtomicBool>,
        std::sync::Arc<std::sync::atomic::AtomicUsize>,
    );
    impl std::io::Write for Stalled {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            while !self.0.load(std::sync::atomic::Ordering::Relaxed) {
                std::thread::sleep(Duration::from_millis(5));
            }
            self.1.fetch_add(buf.len(), std::sync::atomic::Ordering::Relaxed);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let go = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let written = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let input = b"\x1b[c".repeat(500_000);
    let before = heap_in_use();
    let s = Session::from_streams(
        GridSize { cols: 80, rows: 24 },
        Box::new(std::io::Cursor::new(input)),
        Box::new(Stalled(go.clone(), written.clone())),
        Box::new(NoResize),
    );
    let start = Instant::now();
    while !s.events.try_iter().any(|e| matches!(e, SessionEvent::Exited)) {
        assert!(start.elapsed() < Duration::from_secs(60));
        std::thread::sleep(Duration::from_millis(5));
    }
    let held = heap_in_use().saturating_sub(before);
    go.store(true, std::sync::atomic::Ordering::Relaxed);
    let start = Instant::now();
    let mut last = 0;
    loop {
        std::thread::sleep(Duration::from_millis(200));
        let now = written.load(std::sync::atomic::Ordering::Relaxed);
        if now == last || start.elapsed() > Duration::from_secs(20) {
            break;
        }
        last = now;
    }
    println!(
        "500000 DA1 requests while the link is stalled: heap +{:.1} MiB queued; {} reply bytes written once it moves",
        held as f64 / 1048576.0,
        written.load(std::sync::atomic::Ordering::Relaxed)
    );
    drop(s);
}

/// The per-cell copy the terminal view makes of each dirty row before
/// shaping it (`TerminalView`'s `VCell`, with its `String` per cell).
#[allow(dead_code)]
struct Cell {
    text: String,
    fg: crate::theme::Rgb,
    bg: crate::theme::Rgb,
    bold: bool,
}

/// One frame's CPU work up to shaping: snapshot under the lock, then copy
/// the dirty rows. Returns (lock held, total, rows copied).
fn frame(
    s: &Session,
    rs: &mut crate::vt::RenderState,
    rows: &mut Vec<Vec<Cell>>,
    plain: bool,
) -> (Duration, Duration, usize) {
    let t0 = Instant::now();
    {
        let term = s.term.lock().unwrap();
        rs.begin_update(&term);
    }
    let locked = t0.elapsed();
    rs.end_update();
    let dirty = rs.dirty();
    let (cols, nrows) = rs.dimensions();
    rows.resize_with(nrows as usize, Vec::new);
    let mut copied = 0;
    if dirty != crate::vt::RenderDirty::Clean {
        let colors = rs.colors();
        let full = dirty == crate::vt::RenderDirty::Full;
        rs.visit_rows(
            &colors,
            |r, d| r < nrows as usize && (full || d),
            |r, ev| match ev {
                None => {
                    rows[r].clear();
                    rows[r].reserve(cols as usize);
                    copied += 1;
                }
                Some(c) => rows[r].push(Cell {
                    text: if plain {
                        String::new()
                    } else if c.text.is_empty() {
                        " ".to_string()
                    } else {
                        c.text.to_string()
                    },
                    fg: c.fg,
                    bg: c.bg,
                    bold: c.bold,
                }),
            },
        );
        rs.clean();
    }
    (locked, t0.elapsed(), copied)
}

fn pct(v: &mut [Duration], p: usize) -> Duration {
    v.sort_unstable();
    v[(v.len() * p / 100).min(v.len() - 1)]
}

/// E20: CPU-side frame work of a terminal pane on a 4K display (457 × 112
/// cells at 1×, 228 × 56 at 2×), for an idle frame, one new line per frame
/// (scrolling) and a full-screen colored redraw. Excludes shaping, GPUI's
/// scene and Metal.
#[test]
#[ignore = "release performance probe"]
fn terminal_frame_cpu_work() {
    for (cols, rows) in [(228u16, 56u16), (457, 112)] {
        let mut s = Session::from_streams(
            GridSize { cols: 80, rows: 24 },
            Box::new(std::io::empty()),
            Box::new(std::io::sink()),
            Box::new(NoResize),
        );
        s.resize(GridSize { cols, rows }, 9, 19);
        let line: String = (0..cols as usize)
            .map(|i| (b'a' + (i % 26) as u8) as char)
            .collect::<String>();
        for i in 0..2000 {
            s.write_to_screen(format!("\x1b[3{}m{line}\x1b[0m\r\n", i % 8));
        }
        let mut rs = crate::vt::RenderState::new();
        let mut cache = Vec::new();
        frame(&s, &mut rs, &mut cache, false);
        for (name, plain) in [("String per cell", false), ("no String per cell", true)] {
            let (mut idle, mut scroll, mut full, mut lock) = (vec![], vec![], vec![], vec![]);
            for i in 0..300 {
                idle.push(frame(&s, &mut rs, &mut cache, plain).1);
                s.write_to_screen(format!("\x1b[3{}m{line}\x1b[0m\r\n", i % 8));
                let (l, t, _) = frame(&s, &mut rs, &mut cache, plain);
                scroll.push(t);
                lock.push(l);
                // Full-screen redraw: home, then every row in another color.
                let mut redraw = String::from("\x1b[H");
                for r in 0..rows {
                    redraw.push_str(&format!("\x1b[4{}m{line}", (r as usize + i) % 8));
                }
                redraw.push_str("\x1b[0m");
                s.write_to_screen(redraw);
                full.push(frame(&s, &mut rs, &mut cache, plain).1);
            }
            println!(
                "{cols}×{rows} ({name}): idle p50 {:?} · scroll p50 {:?} p95 {:?} (lock p95 {:?}) · \
                 full redraw p50 {:?} p95 {:?}",
                pct(&mut idle, 50),
                pct(&mut scroll, 50),
                pct(&mut scroll.clone(), 95),
                pct(&mut lock, 95),
                pct(&mut full, 50),
                pct(&mut full.clone(), 95),
            );
        }
    }
}

/// E20: memory held by panes, and what is left after closing them. Eight
/// sessions with 20 000 colored 200-column lines each (scrollback), then
/// dropped as closing their panes does. Moving a pane to another window
/// keeps the same `Session`, so it allocates nothing here.
#[test]
#[ignore = "release performance probe"]
fn pane_memory_is_released() {
    let line: String = (0..200).map(|i| (b'A' + (i % 26) as u8) as char).collect();
    let (start, _) = footprint_mib();
    // Closing and reopening must not ratchet: the second round ends where
    // the first did.
    for round in 1..=3 {
        let mut sessions = Vec::new();
        for _ in 0..8 {
            let s = Session::from_streams(
                GridSize { cols: 200, rows: 50 },
                Box::new(std::io::empty()),
                Box::new(std::io::sink()),
                Box::new(NoResize),
            );
            for i in 0..20_000 {
                s.write_to_screen(format!("\x1b[3{}m{line}\x1b[0m\r\n", i % 8));
            }
            sessions.push(s);
        }
        let (open, _) = footprint_mib();
        // What `TerminalView` does with cold scrollback after 5 s idle.
        for s in &sessions {
            let mut t = s.term.lock().unwrap();
            while t.compress_incremental() == crate::vt::CompressionResult::Pending {}
        }
        let (cold, _) = footprint_mib();
        drop(sessions);
        std::thread::sleep(Duration::from_millis(500));
        let (closed, peak) = footprint_mib();
        println!(
            "round {round}: 8 panes × 20000 lines: +{:.1} MiB open, +{:.1} MiB once compressed, +{:.1} MiB after \
             closing; peak {peak:.1} MiB",
            open - start,
            cold - start,
            closed - start
        );
        assert!(closed - start < (open - start) / 4.0, "memory kept after closing");
    }
}

/// E20: what the UI thread does with a remote desktop frame before Metal:
/// clone the framebuffer under its lock into a fresh image (as the view
/// does on each new generation), compared with copying into a reused buffer.
/// Two 4K desktops, 5K and 8K (the 256 MiB cap is 64 Mpx).
#[test]
#[ignore = "release performance probe"]
fn desktop_frame_copies() {
    for (name, w, h, n) in [
        ("4K", 3840u32, 2160u32, 2usize),
        ("5K", 5120, 2880, 1),
        ("8K", 7680, 4320, 1),
    ] {
        assert!(crate::remote::screen_fits(w, h));
        let mut screens: Vec<crate::remote::Screen> = (0..n).map(|_| Default::default()).collect();
        for s in &mut screens {
            s.resize(w, h);
            s.bgra.fill(90);
        }
        let mut fresh = Vec::new();
        let mut images = Vec::new();
        for _ in 0..40 {
            let t = Instant::now();
            for s in &screens {
                let buf = image::RgbaImage::from_raw(s.width, s.height, s.bgra.clone()).unwrap();
                images.push(std::sync::Arc::new(gpui::RenderImage::new(vec![image::Frame::new(
                    buf,
                )])));
            }
            fresh.push(t.elapsed());
            // The previous frame's image is dropped once the new one is up.
            if images.len() > n {
                images.drain(..images.len() - n);
            }
        }
        let mut reused_bufs: Vec<Vec<u8>> = screens.iter().map(|s| vec![0; s.bgra.len()]).collect();
        let mut reused = Vec::new();
        for _ in 0..40 {
            let t = Instant::now();
            for (s, b) in screens.iter().zip(&mut reused_bufs) {
                b.copy_from_slice(&s.bgra);
                std::hint::black_box(&b);
            }
            reused.push(t.elapsed());
        }
        let (now, peak) = footprint_mib();
        let mb = screens.iter().map(|s| s.bgra.len()).sum::<usize>() as f64 / 1048576.0;
        println!(
            "{n} × {name} ({mb:.0} MiB): fresh image p50 {:?} p95 {:?} · reused buffer p50 {:?} · \
             footprint {now:.0} MiB, peak {peak:.0} MiB",
            pct(&mut fresh, 50),
            pct(&mut fresh.clone(), 95),
            pct(&mut reused, 50),
        );
    }
    assert!(!crate::remote::screen_fits(8193, 8192));
}

// ---- checks that run by default ---------------------------------------------

/// An idle channel-backed tab (SSH, Telnet, serial, VNC, RDP, Proxmox,
/// TrueNAS) sleeps until data comes; during a Zmodem transfer its reads give
/// up every 100 ms so ⌃C is seen.
#[test]
fn idle_channel_reads_block_until_data() {
    use std::io::Read;
    let (tx, rx) = flume::unbounded::<Vec<u8>>();
    let (done_tx, done_rx) = flume::unbounded();
    let reader = std::thread::spawn(move || {
        let mut r = crate::ssh::ChanReader {
            rx,
            pending: Vec::new(),
        };
        let mut buf = [0u8; 16];
        let idle = r.read(&mut buf).map(|n| buf[..n].to_vec());
        done_tx.send(()).unwrap();
        let polled = {
            let _poll = crate::ssh::PollReads::start();
            let t = Instant::now();
            let e = r.read(&mut buf).unwrap_err().kind();
            (e, t.elapsed())
        };
        let after = r.read(&mut buf);
        (idle.unwrap(), polled, after)
    });
    assert!(
        done_rx.recv_timeout(Duration::from_millis(400)).is_err(),
        "an idle read returned"
    );
    tx.send(b"hi".to_vec()).unwrap();
    done_rx.recv_timeout(Duration::from_secs(2)).unwrap();
    // The read after the guard blocks again until the channel closes.
    std::thread::sleep(Duration::from_millis(400));
    assert!(!reader.is_finished());
    drop(tx);
    let (idle, (kind, waited), after) = reader.join().unwrap();
    assert_eq!(idle, b"hi");
    assert_eq!(kind, std::io::ErrorKind::Interrupted);
    assert!(waited < Duration::from_secs(1), "{waited:?}");
    assert_eq!(after.unwrap(), 0);
}

/// ⌃C cancels an accepted Zmodem download on a channel-backed tab even when
/// the other side has gone quiet, and the tab carries on.
#[test]
fn zmodem_cancel_with_a_quiet_peer_on_a_channel() {
    let (s, screen_tx, keys_rx) = channel_session();
    let wait = |needle: &str| {
        let start = Instant::now();
        while !s.screen_text().contains(needle) {
            assert!(
                start.elapsed() < Duration::from_secs(5),
                "waiting for {needle:?}:\n{}",
                s.screen_text()
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    };
    // ZRQINIT from `sz`, then nothing: no file header ever comes, so
    // nothing is written to the download folder.
    screen_tx.send(b"rz\r**\x18B00000000000000\r\x8a\x11".to_vec()).unwrap();
    wait("to refuse.");
    s.write(vec![b'\r']);
    // The receiver answers ZRINIT once it has accepted.
    let start = Instant::now();
    let mut sent = Vec::new();
    while !sent.windows(4).any(|w| w == b"\x18B01") {
        sent.extend(keys_rx.recv_timeout(Duration::from_secs(5)).expect("no ZRINIT"));
        assert!(start.elapsed() < Duration::from_secs(5));
    }
    std::thread::sleep(Duration::from_millis(300));
    let cancelled_at = Instant::now();
    s.write(vec![0x03]);
    wait("cancelled");
    assert!(
        cancelled_at.elapsed() < Duration::from_secs(2),
        "{:?}",
        cancelled_at.elapsed()
    );
    screen_tx.send(b"after the transfer\r\n".to_vec()).unwrap();
    wait("after the transfer");
}

/// `sz` repeats its request while the prompt waits: refusing answers all of
/// them, and what comes after shows as usual.
#[test]
fn refusing_a_zmodem_download_asks_only_once() {
    const REQUEST: &[u8] = b"rz\r**\x18B00000000000000\r\x8a\x11";
    let (s, screen_tx, keys_rx) = channel_session();
    let wait = |needle: &str| {
        let start = Instant::now();
        while !s.screen_text().contains(needle) {
            assert!(
                start.elapsed() < Duration::from_secs(5),
                "waiting for {needle:?}:\n{}",
                s.screen_text()
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    };
    screen_tx.send(REQUEST.to_vec()).unwrap();
    wait("to refuse.");
    screen_tx.send(REQUEST.to_vec()).unwrap();
    screen_tx.send([REQUEST, b"$ ready\r\n"].concat()).unwrap();
    s.write(vec![0x1b]);
    wait("$ ready");
    let text = s.screen_text();
    assert_eq!(text.matches("to refuse.").count(), 1, "{text}");
    assert!(!text.contains("B0000"), "{text}");
    assert!(!s.transferring());
    let sent: Vec<u8> = keys_rx.try_iter().flatten().collect();
    assert_eq!(sent, crate::zmodem::CANCEL);
}

/// A program floods titles and bells while nobody drains the UI queue: the
/// reader stops one read past the limit, and once the UI catches up every
/// event arrives, in order.
#[test]
fn a_flood_waits_for_the_ui() {
    use crate::session::UI_QUEUE_LIMIT;
    const STEPS: u32 = 30_000;
    let mut input = Vec::new();
    for i in 0..STEPS {
        input.extend_from_slice(format!("\x1b]0;step {i}\x07\x07").as_bytes());
    }
    let s = Session::from_streams(
        GridSize { cols: 80, rows: 24 },
        Box::new(std::io::Cursor::new(input)),
        Box::new(std::io::sink()),
        Box::new(NoResize),
    );
    let start = Instant::now();
    let mut queued = 0;
    loop {
        std::thread::sleep(Duration::from_millis(150));
        let n = s.events.len();
        if n > 0 && n == queued {
            break;
        }
        queued = n;
        assert!(start.elapsed() < Duration::from_secs(10));
    }
    // One 64 KiB read holds about 4 000 steps, two events each.
    assert!(
        (UI_QUEUE_LIMIT..UI_QUEUE_LIMIT + 9_000).contains(&queued),
        "{queued} events queued"
    );
    let (mut titles, mut last) = (0u32, None::<u32>);
    loop {
        match s
            .events
            .recv_timeout(Duration::from_secs(5))
            .expect("the reader stayed stuck")
        {
            SessionEvent::Title(t) => {
                let n: u32 = t.trim_start_matches("step ").parse().unwrap();
                assert!(last.is_none_or(|l| n == l + 1), "{n} after {last:?}");
                last = Some(n);
                titles += 1;
            }
            SessionEvent::Exited => break,
            _ => {}
        }
    }
    assert_eq!(titles, STEPS);
}

/// Closing a tab whose UI queue is full: the reader doesn't wait for a UI
/// that is gone.
#[test]
fn a_full_ui_queue_does_not_hold_a_closed_tab() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    struct Bells(Arc<AtomicUsize>, Arc<AtomicBool>);
    impl std::io::Read for Bells {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.1.load(Ordering::Relaxed) {
                return Ok(0);
            }
            self.0.fetch_add(1, Ordering::Relaxed);
            let n = buf.len().min(4096);
            buf[..n].fill(0x07);
            Ok(n)
        }
    }
    let (reads, stop) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicBool::new(false)));
    let s = Session::from_streams(
        GridSize { cols: 80, rows: 24 },
        Box::new(Bells(reads.clone(), stop.clone())),
        Box::new(std::io::sink()),
        Box::new(NoResize),
    );
    let start = Instant::now();
    while s.events.len() < crate::session::UI_QUEUE_LIMIT {
        assert!(start.elapsed() < Duration::from_secs(5));
        std::thread::sleep(Duration::from_millis(10));
    }
    std::thread::sleep(Duration::from_millis(200));
    let held = reads.load(Ordering::Relaxed);
    std::thread::sleep(Duration::from_millis(200));
    assert_eq!(reads.load(Ordering::Relaxed), held, "kept reading with the UI behind");
    drop(s);
    let start = Instant::now();
    while reads.load(Ordering::Relaxed) <= held + 10 {
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "the reader waits for a closed tab"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    stop.store(true, Ordering::Relaxed);
}

/// A remote floods queries over a stalled link: the terminal's replies stop
/// queueing at the limit, what the user types still goes out, and in order.
#[test]
fn replies_to_a_stalled_link_stay_bounded() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    struct Stalled(Arc<AtomicBool>, Arc<Mutex<Vec<u8>>>);
    impl std::io::Write for Stalled {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            while !self.0.load(Ordering::Relaxed) {
                std::thread::sleep(Duration::from_millis(5));
            }
            self.1.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let (go, out) = (Arc::new(AtomicBool::new(false)), Arc::new(Mutex::new(Vec::new())));
    let (screen_tx, screen_rx) = flume::unbounded::<Vec<u8>>();
    let s = Session::from_streams(
        GridSize { cols: 80, rows: 24 },
        Box::new(crate::ssh::ChanReader {
            rx: screen_rx,
            pending: Vec::new(),
        }),
        Box::new(Stalled(go.clone(), out.clone())),
        Box::new(NoResize),
    );
    s.write(b"first".to_vec());
    screen_tx.send(b"\x1b[c".repeat(20_000)).unwrap();
    screen_tx.send(b"queries sent".to_vec()).unwrap();
    let start = Instant::now();
    while !s.screen_text().contains("queries sent") {
        assert!(start.elapsed() < Duration::from_secs(5));
        std::thread::sleep(Duration::from_millis(10));
    }
    s.write(b"typed".to_vec());
    go.store(true, Ordering::Relaxed);
    let start = Instant::now();
    while !out.lock().unwrap().ends_with(b"typed") {
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "the typed text never went out"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    let out = out.lock().unwrap();
    let replies = out.windows(3).filter(|w| w == b"\x1b[?").count();
    assert!(out.starts_with(b"first"));
    assert!(
        (100..=crate::session::REPLY_QUEUE_LIMIT + 1).contains(&replies),
        "{replies} replies"
    );
}

/// The same on a backend with a queue of its own (SSH, Telnet, serial), where
/// the session's writer never waits; the queue still closes with the tab.
#[test]
fn replies_count_the_backlog_of_the_backend() {
    let (screen_tx, screen_rx) = flume::unbounded::<Vec<u8>>();
    let (keys_tx, keys_rx) = flume::unbounded::<Vec<u8>>();
    let backlog = keys_tx.downgrade();
    let s = Session::from_streams(
        GridSize { cols: 80, rows: 24 },
        Box::new(crate::ssh::ChanReader {
            rx: screen_rx,
            pending: Vec::new(),
        }),
        Box::new(crate::ssh::ChanWriter(keys_tx)),
        Box::new(NoResize),
    );
    s.watch_backlog(backlog);
    screen_tx.send(b"\x1b[c".repeat(20_000)).unwrap();
    screen_tx.send(b"queries sent".to_vec()).unwrap();
    let start = Instant::now();
    while !s.screen_text().contains("queries sent") {
        assert!(start.elapsed() < Duration::from_secs(5));
        std::thread::sleep(Duration::from_millis(10));
    }
    s.write(b"typed".to_vec());
    let mut sent = Vec::new();
    while sent.last().is_none_or(|b| b != b"typed") {
        sent.push(
            keys_rx
                .recv_timeout(Duration::from_secs(5))
                .expect("the typed text never went out"),
        );
    }
    let replies = sent.len() - 1;
    assert!(
        (100..=crate::session::REPLY_QUEUE_LIMIT + 2).contains(&replies),
        "{replies} replies"
    );
    drop(s);
    drop(screen_tx);
    let start = Instant::now();
    while !keys_rx.is_disconnected() {
        assert!(start.elapsed() < Duration::from_secs(5), "the queue outlives the tab");
        std::thread::sleep(Duration::from_millis(10));
    }
}
