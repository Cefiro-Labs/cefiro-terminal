---
name: ui-change
description: Open Cefiro Terminal with throwaway data, take screenshots of it and check an interface change. Use for any change to what the user sees - dialogs, editors, sheets, the sidebar, menus, the top or status bar, themes or icons - before saying it is done.
---

# Checking an interface change

Look at the change in the running app, in every tab and every mode it touches. Compiling and passing
the tests is not enough.

## Open the app with throwaway data

`cargo run` opens the user's real session, profiles and Keychain. Use this instead, with `DIR` a new
folder in your scratchpad:

```bash
cargo build --release
.claude/skills/ui-change/app.sh start DIR        # opens the app on DIR/home
.claude/skills/ui-change/app.sh shot DIR a.png   # screenshot of its window; then look at it
.claude/skills/ui-change/app.sh stop DIR
```

- To start with a given state, write `profiles.toml`, `settings.toml` or `session.toml` in
  `DIR/home/.config/cefiro-terminal/` before `start`. Stop and start again to switch theme or language.
- That home has no Keychain, so the user's passwords are out of reach and saving one fails.
- Don't launch it with a profile or a destination: the socket for those is one per macOS user, so the
  request would go to the app the user has open.
- To click and type you need computer use. Without it, say which steps you couldn't go through
  instead of taking them as checked.

If the user gave a sketch or a screenshot, compare yours with it and say what doesn't match.

## What to check

- **Visible errors**: the message goes in `ui::error_bar`, pinned above the dialog footer and outside
  the scrolling body. On validation it jumps to the section of the failing field and focuses it.
- **Consistent states in any order**: importing files in a different order, switching mode or
  reopening a saved item must leave labels, placeholders and notices correct. What is filled in
  automatically (e.g. the password of an exported `.p12`) must not be breakable by editing it by hand.
- **Keyboard and focus**: every new field subscribes to `InputEvent` (Enter saves, Escape closes,
  typing clears the error), and adding a row focuses its first field.
- **Lists and pickers**: in a modal overlay, no scroll inside another scroll; a filter if there are
  many items; Escape or a click outside closes; useful data (e.g. expiry). Every action has its
  opposite (Use → Remove), and controls are disabled while a task runs (export, load, save).
- **Consistency with `ProfileEditor`** (Settings and the gateway editor follow it too): a
  `ui::sheet_frame` sheet with `ui::sheet_title_bar` (icon, title and `ui::sheet_close_btn`; in an
  editor, the × gives the same unsaved-changes warning as Cancel and Esc), sections in a rail on the
  left (`ui::nav_rail`/`ui::nav_item`) with counters and only those that apply, and a
  `ui::sheet_footer` footer. Each section goes inside `section(...)`, with the same button styles for
  the same hierarchy. Scroll returns to the top when changing section (body key per section), and the
  header fits on one row.
- **Scale**: the sizes, heights, corners, margins and use of color in the `//!` comment of `ui.rs`, through its
  helpers. Text on one line ends in `ui::OneLine::one_line` (gpui's `truncate` never draws the «…»).
- **Theme colors**: no hard-coded colors. Use the tokens of `theme.rs` (`chrome_bg`,
  `surface_elevated`, `surface_input`, `hairline`, `accent_text`, `on_accent`) and
  `t.ansi[2]`/`[3]`/`[1]` for ok/warning/error. Check it on a light theme, a gradient theme and with
  opacity < 1.
- **Both languages**: Spanish texts are longer; nothing may be cut off or overlap.
- **Confirmation**: actions with no visible effect (copy…) show a brief notice (`ui::notice_pill` or
  the button label, e.g. «Copied»).

Fix what you find and look again, two rounds at most. Then say what you looked at and what you
couldn't.
