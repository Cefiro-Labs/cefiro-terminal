//! The Monitoring section of Settings › VPN gateways: the micro-VM's CPU and
//! memory use over the last minute, as two live charts.
//!
//! [`VmMonitor`] keeps the samples: Settings feeds it [`crate::vmd::stats`]
//! every second while the page is shown and the VM runs, and turns the
//! agent's cumulative CPU counters into a percentage per interval. It starts
//! over when the VM restarts (the counters go back) or stops. [`section`]
//! draws it, only while the VM runs.

use std::collections::VecDeque;

use gpui::*;

use crate::theme::{hairline, mono_font, surface_input, theme, to_hsla};
use crate::ui;
use crate::vmd::{StatsError, VmStats};

/// Samples a chart holds: a minute, one per second.
pub const SAMPLES: usize = 60;
/// Low enough for the page to fit the sheet without scrolling while one
/// gateway is connected: 80 of margins and gaps, 82 of headings, 172 of the
/// VM's card, 107 of its resources and 91 of these charts are the 533 that
/// the sheet (632) leaves between its title bar and its footer.
const CHART_H: f32 = 40.;

/// The VM's recent load.
#[derive(Debug, Default)]
pub struct VmMonitor {
    last: Option<VmStats>,
    /// CPU busy fraction (0–1) of each interval, oldest first.
    cpu: VecDeque<f32>,
    /// Memory in use (0–1) at each sample, oldest first.
    mem: VecDeque<f32>,
    /// Memory in use and the VM's total at the last sample.
    mem_kib: (u64, u64),
    /// The VM's agent doesn't report its load (an image older than `stats`).
    unsupported: bool,
}

impl VmMonitor {
    /// Takes in one answer of [`crate::vmd::stats`]. A failed query leaves
    /// the charts as they are, so one slow answer doesn't wipe them.
    pub fn record(&mut self, sample: Result<VmStats, StatsError>) {
        match sample {
            Ok(s) => self.push(s),
            Err(StatsError::Unsupported) => {
                *self = Self {
                    unsupported: true,
                    ..Self::default()
                }
            }
            Err(StatsError::Unavailable) => {}
        }
    }

    fn push(&mut self, s: VmStats) {
        self.unsupported = false;
        // Counters that go back: the VM restarted, its history is another one.
        // Only treat `cpu_total` going backwards as a reset (`iowait` can dip by
        // 1-2 ticks under `CONFIG_NO_HZ_IDLE=y`).
        if self.last.is_some_and(|p| s.cpu_total < p.cpu_total) {
            self.clear();
        }
        if let Some(p) = self.last {
            let total = s.cpu_total - p.cpu_total;
            if total == 0 {
                // Asked again before a tick went by: nothing to measure yet.
                return;
            }
            let idle = s.cpu_idle.saturating_sub(p.cpu_idle).min(total);
            push_capped(&mut self.cpu, 1. - idle as f32 / total as f32);
        }
        if s.mem_total_kib > 0 {
            let used = s.mem_total_kib.saturating_sub(s.mem_available_kib);
            push_capped(&mut self.mem, used as f32 / s.mem_total_kib as f32);
            self.mem_kib = (used, s.mem_total_kib);
        }
        self.last = Some(s);
    }

    /// Forgets the samples (the VM stopped).
    pub fn clear(&mut self) {
        *self = Self::default();
    }

    pub fn is_empty(&self) -> bool {
        self.last.is_none() && !self.unsupported
    }
}

fn push_capped(v: &mut VecDeque<f32>, x: f32) {
    if v.len() == SAMPLES {
        v.pop_front();
    }
    v.push_back(x.clamp(0., 1.));
}

/// The section: its heading and a card with both charts side by side (CPU
/// on the left, memory on the right). None while the VM is off, or when its
/// image doesn't report its load.
pub fn section(m: &VmMonitor, running: bool) -> Option<Div> {
    if !running || m.unsupported {
        return None;
    }
    let t = theme();
    let cpu = m.cpu.back().map(|c| crate::units::percent((c * 100.).round()));
    let mem = (m.mem_kib.1 > 0).then(|| format!("{} / {} MB", m.mem_kib.0 / 1024, m.mem_kib.1 / 1024));
    let card = ui::card()
        .flex_row()
        .child(chart_block("vm-cpu-chart", tr!("CPU"), cpu, &m.cpu))
        .child(div().w(px(1.)).flex_none().bg(hairline(t)))
        .child(chart_block("vm-mem-chart", tr!("Memory"), mem, &m.mem));
    Some(
        div()
            .w_full()
            .min_w_0()
            .child(ui::section_heading(tr!("Monitoring")))
            .child(card),
    )
}

/// A chart with its title and the latest value ("—" until there is one).
fn chart_block(id: &'static str, title: &'static str, value: Option<String>, values: &VecDeque<f32>) -> Div {
    let t = theme();
    div()
        .flex_1()
        .min_w_0()
        .px(px(16.))
        .py(px(12.))
        .flex()
        .flex_col()
        .gap(px(4.))
        .child(
            div()
                .w_full()
                .min_w_0()
                .flex()
                .items_center()
                .justify_between()
                .gap(px(12.))
                .child(
                    div()
                        .text_size(px(13.))
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(to_hsla(t.foreground))
                        .child(title),
                )
                .child(
                    div()
                        .font_family(mono_font())
                        .text_size(px(12.))
                        .text_color(to_hsla(t.muted))
                        .child(value.unwrap_or_else(|| "—".into())),
                ),
        )
        .child(chart(id, values.iter().copied().collect()))
}

/// The values (0–1) as a line over a filled area, the newest at the right
/// edge, over gridlines at each quarter.
fn chart(id: &'static str, values: Vec<f32>) -> Stateful<Div> {
    let t = theme();
    let line = to_hsla(t.accent);
    let area = line.opacity(0.16);
    let grid = hairline(t);
    div()
        .id(id)
        .w_full()
        .h(px(CHART_H))
        // The plot stays inside the rounded corners, which don't clip it.
        .p(px(4.))
        .rounded(px(6.))
        .overflow_hidden()
        .bg(surface_input(t))
        .border_1()
        .border_color(hairline(t))
        .child(
            canvas(
                |_, _, _| {},
                move |b, _, window, _| {
                    let (x0, y0) = (f32::from(b.origin.x), f32::from(b.origin.y));
                    let (w, h) = (f32::from(b.size.width), f32::from(b.size.height));
                    for q in 1..4 {
                        let y = y0 + h * q as f32 / 4.;
                        window.paint_quad(fill(Bounds::new(point(px(x0), px(y)), size(px(w), px(1.))), grid));
                    }
                    if values.len() < 2 {
                        return;
                    }
                    // Room for the line's width at 0 % and 100 %.
                    let (top, bottom) = (y0 + 2., y0 + h - 2.);
                    let step = w / (SAMPLES - 1) as f32;
                    let first = SAMPLES - values.len();
                    let pts: Vec<Point<Pixels>> = values
                        .iter()
                        .enumerate()
                        .map(|(i, v)| point(px(x0 + (first + i) as f32 * step), px(bottom - (bottom - top) * v)))
                        .collect();
                    let mut fill_path = PathBuilder::fill();
                    fill_path.move_to(point(pts[0].x, px(y0 + h)));
                    for p in &pts {
                        fill_path.line_to(*p);
                    }
                    fill_path.line_to(point(pts[pts.len() - 1].x, px(y0 + h)));
                    fill_path.close();
                    if let Ok(p) = fill_path.build() {
                        window.paint_path(p, area);
                    }
                    let mut stroke = PathBuilder::stroke(px(1.5));
                    stroke.move_to(pts[0]);
                    for p in &pts[1..] {
                        stroke.line_to(*p);
                    }
                    if let Ok(p) = stroke.build() {
                        window.paint_path(p, line);
                    }
                },
            )
            .size_full(),
        )
}

#[cfg(test)]
mod tests {
    // Not `super::*`: gpui's `test` attribute would shadow the built-in one.
    use super::{SAMPLES, StatsError, VmMonitor, VmStats};

    fn s(cpu_total: u64, cpu_idle: u64, mem_total_kib: u64, mem_available_kib: u64) -> VmStats {
        VmStats {
            cpu_total,
            cpu_idle,
            mem_total_kib,
            mem_available_kib,
        }
    }

    #[test]
    fn cpu_from_counters() {
        let mut m = VmMonitor::default();
        m.record(Ok(s(1000, 900, 1024, 512)));
        assert!(m.cpu.is_empty(), "one sample is only the baseline");
        assert_eq!(m.mem, [0.5]);
        assert_eq!(m.mem_kib, (512, 1024));
        m.record(Ok(s(1100, 975, 1024, 256)));
        assert_eq!(m.cpu, [0.25]);
        assert_eq!(m.mem, [0.5, 0.75]);
        // No tick between two answers: nothing new.
        m.record(Ok(s(1100, 975, 1024, 256)));
        assert_eq!((m.cpu.len(), m.mem.len()), (1, 2));
        // A slow answer keeps what there is.
        m.record(Err(StatsError::Unavailable));
        assert_eq!((m.cpu.len(), m.mem.len()), (1, 2));
    }

    #[test]
    fn a_minute_at_most() {
        let mut m = VmMonitor::default();
        for i in 0..100 {
            m.record(Ok(s(i * 100, i * 50, 1024, 0)));
        }
        assert_eq!((m.cpu.len(), m.mem.len()), (SAMPLES, SAMPLES));
        assert!(m.cpu.iter().all(|&c| c == 0.5) && m.mem.iter().all(|&x| x == 1.));
    }

    #[test]
    fn starts_over() {
        let mut m = VmMonitor::default();
        m.record(Ok(s(5000, 4000, 1024, 512)));
        m.record(Ok(s(5100, 4050, 1024, 512)));
        assert_eq!(m.cpu.len(), 1);
        // The VM restarted: its counters went back.
        m.record(Ok(s(100, 90, 1024, 900)));
        assert!(m.cpu.is_empty());
        assert_eq!(m.mem.len(), 1);
        // An image without `stats`, then one with it.
        m.record(Err(StatsError::Unsupported));
        assert!(m.unsupported && m.mem.is_empty() && !m.is_empty());
        m.record(Ok(s(100, 90, 1024, 900)));
        assert!(!m.unsupported);
        m.clear();
        assert!(m.is_empty());
    }

    #[test]
    fn iowait_dip_does_not_clear_history() {
        let mut m = VmMonitor::default();
        m.record(Ok(s(1000, 500, 1024, 512)));
        m.record(Ok(s(1100, 550, 1024, 512)));
        assert_eq!(m.cpu.len(), 1);
        // `cpu_total` advances while `cpu_idle` dips slightly (NO_HZ_IDLE iowait jitter).
        m.record(Ok(s(1200, 548, 1024, 512)));
        assert_eq!(m.cpu.len(), 2);
        assert_eq!(m.cpu[1], 1.0);
    }
}
