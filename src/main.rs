//! Startup: what the command line or a link asks for, the settings, the
//! fonts, the menus and shortcuts, and the windows (those of the saved session,
//! if any). `cefiro-terminal --vmd` runs the gateway VM's daemon instead.

// First, so that `tr!` is defined for every module below.
#[macro_use]
mod i18n;

#[cfg(test)]
mod audit_tests;
mod cert_store;
#[cfg(test)]
mod ci_tests;
mod cli;
mod config;
mod conn_test;
mod console;
mod dashboard;
mod draft;
mod edit_buffer;
mod forward;
mod forwards_dialog;
mod gateway;
mod gateway_dialog;
mod gradients;
mod icons;
mod keychain;
mod keys;
mod known_hosts;
mod logs_dialog;
mod menu;
mod nas;
mod nas_view;
mod palette;
#[cfg(test)]
mod perf_probes;
mod profile_editor;
mod profiles;
mod program_status;
mod proxmox;
mod proxmox_view;
mod proxy;
mod rdp_client;
mod remote;
mod route;
mod saml;
mod script;
mod secure_input;
mod serial;
mod serial_fit;
mod session;
mod session_details;
mod settings;
mod settings_dialog;
mod sftp_panel;
mod shell_integration;
mod sidebar;
mod snippets;
mod snippets_dialog;
mod spice;
mod ssh;
mod ssh_config;
mod ssh_keys;
mod ssh_keys_dialog;
#[cfg(test)]
mod ssh_tests;
mod state;
mod telnet;
mod term_options;
mod terminal_view;
mod text_area;
mod text_input;
mod theme;
mod transfer;
mod transfer_dialog;
mod truenas;
mod ui;
mod units;
mod unraid;
mod update_dialog;
mod updater;
mod vm_monitor;
mod vm_text;
mod vmd;
mod vnc_client;
mod vt;
mod web;
mod workspace;
mod x11;
mod zmodem;

use gpui::*;
use terminal_view::{
    ClearBuffer, Copy, Find, JumpToNextPrompt, JumpToPrevPrompt, Paste, SelectAll, SelectLastOutput, SendBreak,
    ToggleReadOnly, ZoomIn, ZoomOut, ZoomReset,
};
use workspace::{
    About, CheckForUpdates, CloseActive, CommandPalette, ConnectGateway, DisconnectGateway, EqualizeSplits,
    FindInPanes, Hide, HideOthers, Minimize, NewTab, NewWindow, NextTab, OpenSettings, OpenSnippets, OpenVmSettings,
    PrevTab, QuickConnect, Quit, SavedLayouts, ShowAll, ShowSessionDetails, SplitDown, SplitRight, ToggleSftp,
    ToggleSidebar, ToggleSplitZoom, ToggleStatusBar, Zoom,
};

fn load_system_mono_fonts(cx: &App) {
    let mut fonts = Vec::new();
    for path in [
        "/System/Library/Fonts/SFNSMono.ttf",
        "/System/Library/Fonts/SFNSMonoItalic.ttf",
    ] {
        if let Ok(bytes) = std::fs::read(path) {
            fonts.push(std::borrow::Cow::Owned(bytes));
        }
    }
    if !fonts.is_empty() {
        let _ = cx.text_system().add_fonts(fonts);
    }
}

/// The app's menu bar. Rebuilt when the gateways or their tunnels change.
fn install_menus(gateways: &[gateway::Gateway], cx: &mut App) {
    cx.set_menus(app_menus(gateways));
}

/// The menus of the menu bar, with the VM `gateways` in theirs. The command
/// palette lists the same actions with the same labels.
pub(crate) fn app_menus(gateways: &[gateway::Gateway]) -> Vec<Menu> {
    vec![
        Menu {
            name: "Cefiro Terminal".into(),
            items: vec![
                MenuItem::action(tr!("About Cefiro Terminal"), About),
                MenuItem::action(tr!("Check for Updates…"), CheckForUpdates),
                MenuItem::separator(),
                MenuItem::action(tr!("Settings…"), OpenSettings),
                MenuItem::separator(),
                MenuItem::os_submenu(tr!("Services"), SystemMenuType::Services),
                MenuItem::separator(),
                MenuItem::action(tr!("Hide Cefiro Terminal"), Hide),
                MenuItem::action(tr!("Hide Others"), HideOthers),
                MenuItem::action(tr!("Show All"), ShowAll),
                MenuItem::separator(),
                MenuItem::action(tr!("Quit Cefiro Terminal"), Quit),
            ],
        },
        Menu {
            name: tr!("File").into(),
            items: vec![
                MenuItem::action(tr!("New Tab"), NewTab),
                MenuItem::action(tr!("New Window"), NewWindow),
                MenuItem::action(tr!("Quick Connect"), QuickConnect),
                MenuItem::action(tr!("Saved Layouts…"), SavedLayouts),
                MenuItem::separator(),
                MenuItem::action(tr!("Split Right"), SplitRight),
                MenuItem::action(tr!("Split Down"), SplitDown),
                MenuItem::separator(),
                MenuItem::action(tr!("Close"), CloseActive),
            ],
        },
        Menu {
            name: tr!("Edit").into(),
            items: vec![
                MenuItem::os_action(tr!("Copy"), Copy, OsAction::Copy),
                MenuItem::os_action(tr!("Paste"), Paste, OsAction::Paste),
                MenuItem::os_action(tr!("Select All"), SelectAll, OsAction::SelectAll),
                MenuItem::action(tr!("Select Command Output"), SelectLastOutput),
                MenuItem::separator(),
                MenuItem::action(tr!("Find…"), Find),
                MenuItem::action(tr!("Find in All Panes…"), FindInPanes),
                MenuItem::action(tr!("Clear Buffer"), ClearBuffer),
                MenuItem::separator(),
                MenuItem::action(tr!("Snippets…"), OpenSnippets),
                MenuItem::separator(),
                MenuItem::action(tr!("Read-Only Mode"), ToggleReadOnly),
                MenuItem::action(tr!("Send BREAK (serial)"), SendBreak),
            ],
        },
        Menu {
            name: tr!("View").into(),
            items: vec![
                MenuItem::action(tr!("Command Palette…"), CommandPalette),
                MenuItem::separator(),
                MenuItem::action(tr!("Sidebar"), ToggleSidebar),
                MenuItem::action(tr!("Status Bar"), ToggleStatusBar),
                MenuItem::action(tr!("Files (SFTP)"), ToggleSftp),
                MenuItem::action(tr!("Session Details"), ShowSessionDetails),
                MenuItem::separator(),
                MenuItem::action(tr!("Zoom In"), ZoomIn),
                MenuItem::action(tr!("Zoom Out"), ZoomOut),
                MenuItem::action(tr!("Actual Size"), ZoomReset),
                MenuItem::separator(),
                MenuItem::action(tr!("Zoom Pane"), ToggleSplitZoom),
                MenuItem::action(tr!("Equalize Panes"), EqualizeSplits),
                MenuItem::separator(),
                MenuItem::action(tr!("Previous Prompt"), JumpToPrevPrompt),
                MenuItem::action(tr!("Next Prompt"), JumpToNextPrompt),
            ],
        },
        gateways_menu(gateways),
        Menu {
            name: tr!("Window").into(),
            items: vec![
                MenuItem::action(tr!("Minimize"), Minimize),
                MenuItem::action("Zoom", Zoom),
                MenuItem::separator(),
                MenuItem::action(tr!("Next Tab"), NextTab),
                MenuItem::action(tr!("Previous Tab"), PrevTab),
            ],
        },
    ]
}

fn load_vm_gateways() -> Vec<gateway::Gateway> {
    profiles::Store::load()
        .map(|s| s.gateways)
        .unwrap_or_default()
        .into_iter()
        .filter(|g| g.kind.in_vm())
        .collect()
}

/// Gateways: the VM VPNs with their state, to connect or disconnect them.
fn gateways_menu(gateways: &[gateway::Gateway]) -> Menu {
    let mut items: Vec<MenuItem> = gateways
        .iter()
        .map(|g| {
            let state = vmd::state(&g.id);
            let (label, connected) = match &state {
                vmd::TunnelState::Up => (tr!("connected"), true),
                vmd::TunnelState::Connecting => (tr!("connecting"), true),
                vmd::TunnelState::Down(_) => (tr!("down"), true),
                vmd::TunnelState::Off => (tr!("disconnected"), false),
            };
            let mut sub = Vec::new();
            if matches!(state, vmd::TunnelState::Off | vmd::TunnelState::Down(_)) {
                sub.push(MenuItem::action(tr!("Connect"), ConnectGateway { id: g.id.clone() }));
            }
            if connected {
                sub.push(MenuItem::action(
                    tr!("Disconnect"),
                    DisconnectGateway { id: g.id.clone() },
                ));
            }
            MenuItem::submenu(Menu {
                name: format!("{} · {label}", g.name).into(),
                items: sub,
            })
        })
        .collect();
    if !items.is_empty() {
        items.push(MenuItem::separator());
    }
    items.push(MenuItem::action(tr!("VM Settings…"), OpenVmSettings));
    Menu {
        name: "Gateways".into(),
        items,
    }
}

/// Rebuilds the menus when `profiles.toml`, a tunnel's state or the language changes,
/// keeping filesystem and TOML parsing off the GPUI UI thread.
fn watch_gateways_menu(cx: &mut App) {
    let stamp = || {
        let mtime = std::fs::metadata(profiles::path()).and_then(|m| m.modified()).ok();
        (mtime, vmd::generation(), i18n::current())
    };
    cx.spawn(async move |cx| {
        let mut seen = cx.background_executor().spawn(async move { stamp() }).await;
        loop {
            cx.background_executor().timer(std::time::Duration::from_secs(2)).await;
            let (now, maybe_gws) = cx
                .background_executor()
                .spawn(async move {
                    let now = stamp();
                    if now != seen {
                        (now, Some(load_vm_gateways()))
                    } else {
                        (now, None)
                    }
                })
                .await;
            if let Some(gws) = maybe_gws {
                seen = now;
                if cx.update(|cx| install_menus(&gws, cx)).is_err() {
                    break;
                }
            }
        }
    })
    .detach();
}

/// The soft limit of open files to ask for, if it is worth raising. macOS
/// gives apps 256, few for SFTP, forwards and VPN streams: each takes some.
fn wanted_files(soft: libc::rlim_t, hard: libc::rlim_t) -> Option<libc::rlim_t> {
    let want = hard.min(10_240);
    (soft < want).then_some(want)
}

/// For the app and the `--vmd` daemon. Shells and other programs started from
/// here inherit it.
fn raise_file_limit() {
    let mut lim = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: both calls only use `lim`, valid for as long as they run.
    unsafe {
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut lim) != 0 {
            return;
        }
        let Some(want) = wanted_files(lim.rlim_cur, lim.rlim_max) else {
            return;
        };
        lim.rlim_cur = want;
        if libc::setrlimit(libc::RLIMIT_NOFILE, &lim) != 0 {
            let e = std::io::Error::last_os_error();
            eprintln!("cefiro-terminal: could not raise the open file limit: {e}");
        }
    }
}

fn main() {
    // CI runs the signed binary with no user settings, network or VM startup.
    if std::env::args_os()
        .nth(1)
        .is_some_and(|arg| arg == "--check-bundled-vm")
    {
        if !cefiro_terminal_vmm::image::check_bundle() {
            eprintln!("{}", tr!("Missing or unreadable bundled VM resources."));
            std::process::exit(1);
        }
        return;
    }
    raise_file_limit();
    settings::load();
    // `cefiro-terminal --vmd`: the background process that owns the gateway micro-VM.
    if std::env::args().nth(1).as_deref() == Some("--vmd") {
        vmd::run_daemon();
    }
    // `--profile <name|id>` or a destination: confirmed in this app, or
    // handed to the one already running.
    let raw_args: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
    let request = match cli::parse_args(raw_args) {
        Ok(cli::Args::None) => None,
        Ok(cli::Args::Help) => {
            println!("{}", cli::usage());
            return;
        }
        Ok(cli::Args::Request(req, wire)) => Some((req, wire)),
        Err(e) => {
            eprintln!("cefiro-terminal: {e}\n\n{}", cli::usage());
            std::process::exit(2);
        }
    };
    if let Some((_, wire)) = &request {
        match cli::forward(wire) {
            cli::Forwarded::Sent => {
                println!(
                    "{}",
                    tr!("Sent to the Cefiro Terminal already open: confirm there to connect.")
                );
                return;
            }
            cli::Forwarded::Refused(e) => {
                eprintln!("cefiro-terminal: {e}");
                std::process::exit(1);
            }
            cli::Forwarded::NotRunning => match cli::relaunch_detached(wire) {
                Some(cli::Forwarded::Sent) => return,
                Some(cli::Forwarded::Refused(e)) => {
                    eprintln!("cefiro-terminal: {e}");
                    std::process::exit(1);
                }
                Some(cli::Forwarded::NotRunning) => {
                    eprintln!("cefiro-terminal: {}", tr!("Cefiro Terminal did not start in time."));
                    std::process::exit(1);
                }
                None => {}
            },
        }
    }
    let (incoming_tx, incoming_rx) = flume::unbounded::<cli::Incoming>();
    let app = Application::new().with_assets(icons::Assets);
    // Quitting from the Dock or logging out asks as ⌘Q does.
    if !workspace::hook_terminate() {
        eprintln!("cefiro-terminal: quitting from the Dock won't ask first");
    }
    // Dock icon (or the app opened again) with no visible window: closing the
    // last window keeps the app running, so this must bring one back.
    app.on_reopen(workspace::reopen);
    // ssh://, vnc:// and rdp:// links, at launch or later: queued until the
    // windows are open, then confirmed one at a time.
    let links = incoming_tx.clone();
    app.on_open_urls(move |urls| {
        for url in urls {
            let _ = links.send(cli::Incoming::from_link(&url));
        }
    });
    app.run(move |cx: &mut App| {
        let dark = matches!(
            cx.window_appearance(),
            WindowAppearance::Dark | WindowAppearance::VibrantDark
        );
        let _ = settings::set_system_dark(dark);
        load_system_mono_fonts(cx);
        workspace::bind_keys(cx);
        program_status::install(cx);
        menu::install_keyboard(cx);
        remote::keyboard::follow_mac_layout(cx);
        let initial_gws = load_vm_gateways();
        install_menus(&initial_gws, cx);
        watch_gateways_menu(cx);
        updater::start(cx);
        cx.on_action(|a: &ConnectGateway, cx| {
            let id = a.id.clone();
            workspace::with_active_or_new_window(cx, move |ws, window, cx| {
                ws.request_gateway(&id, window, cx);
            });
        });
        // These two, like the ones below, reach here with no window to
        // handle them (none open, or all minimized), and keep the rule of the
        // window's own handler: never in place of an open editor.
        cx.on_action(|_: &OpenVmSettings, cx| {
            workspace::with_active_or_new_window(cx, |ws, window, cx| ws.vm_settings_from_menu(window, cx));
        });
        // Settings › Updates with its Check now pressed: the page shows what
        // the check finds (right away, or once an open editor closes). The
        // active window handles it first; this, with no window to do it.
        cx.on_action(|_: &CheckForUpdates, cx| {
            settings_dialog::check_now();
            workspace::with_active_or_new_window(cx, |ws, window, cx| ws.open_updates_page(window, cx));
        });
        cx.on_action(|_: &OpenSettings, cx| {
            workspace::with_active_or_new_window(cx, |ws, window, cx| ws.settings_from_menu(window, cx));
        });
        // With no window to handle it, it opens one first.
        cx.on_action(|_: &OpenSnippets, cx| {
            workspace::with_active_or_new_window(cx, |ws, window, cx| ws.open_snippets(window, cx));
        });
        cx.on_action(|a: &DisconnectGateway, _| {
            let id = a.id.clone();
            std::thread::spawn(move || {
                if let Some(g) = profiles::Store::load()
                    .ok()
                    .and_then(|s| s.gateways.into_iter().find(|g| g.id == id))
                {
                    vmd::disconnect(&g);
                }
            });
        });
        // The status bar is a global setting: every window follows it.
        cx.on_action(|_: &ToggleStatusBar, cx| {
            settings::update(|s| s.show_status_bar = !s.show_status_bar);
            cx.refresh_windows();
        });
        cx.on_action(|_: &Hide, cx| cx.hide());
        cx.on_action(|_: &HideOthers, cx| cx.hide_other_apps());
        cx.on_action(|_: &ShowAll, cx| cx.unhide_other_apps());
        // ⌘N also works with no window open (standard macOS terminal behavior).
        cx.on_action(|_: &NewWindow, cx| workspace::new_window(cx));
        // The active window handles it first; this, with all minimized.
        cx.on_action(|_: &Quit, cx| cx.defer(workspace::quit));
        workspace::watch_terminate(cx);
        // Settings are written on their own thread: finish before quitting.
        // The session too, saved whole if quitting didn't go through ⌘Q.
        cx.on_app_quit(|cx| {
            workspace::save_before_exit(cx);
            settings::flush();
            session::close_logs();
            async {}
        })
        .detach();
        // Proxy passwords of older versions move to the Keychain.
        profiles::start_secret_migration();
        workspace::open_initial_windows(cx);
        cx.activate(true);
        // Later launches with a request hand it over to this app.
        cli::listen(incoming_tx.clone());
        if let Some((req, _)) = request {
            let _ = incoming_tx.send(cli::Incoming::Request(req, cli::Source::CommandLine));
        }
        workspace::serve_requests(incoming_rx, cx);
    });
}

#[cfg(test)]
mod tests {
    // Not `super::*`: gpui's `test` attribute would shadow the built-in one.
    use super::{raise_file_limit, wanted_files};

    #[test]
    fn the_open_file_limit_is_raised_but_never_lowered() {
        assert_eq!(wanted_files(256, libc::RLIM_INFINITY), Some(10_240));
        assert_eq!(wanted_files(256, 4096), Some(4096));
        assert_eq!(wanted_files(4096, 4096), None);
        assert_eq!(wanted_files(65_536, libc::RLIM_INFINITY), None);

        raise_file_limit();
        let mut lim = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        assert_eq!(unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut lim) }, 0);
        assert!(lim.rlim_cur >= lim.rlim_max.min(10_240), "{}", lim.rlim_cur);
    }
}
