#!/bin/sh
# Opens the release build on a throwaway home folder and takes screenshots of its window.
# Usage: app.sh start DIR | shot DIR OUT.png | stop DIR
set -eu
[ $# -ge 2 ] || { sed -n '2,3s/^# //p' "$0" >&2; exit 2; }
APP="$(cd "$(dirname "$0")/../../.." && pwd)/target/release/cefiro-terminal"
mkdir -p "$2"
DIR=$(cd "$2" && pwd)
CONFIG="$DIR/home/.config/cefiro-terminal"

# The process of this folder, if it is still our build.
running() {
  PID=$(cat "$DIR/app.pid" 2>/dev/null) && [ "$(ps -o comm= -p "$PID" 2>/dev/null)" = "$APP" ]
}

# The number of its largest window on screen; fails if it has none.
window() {
  swift - "$PID" <<'SWIFT'
import CoreGraphics
import Foundation
let list = CGWindowListCopyWindowInfo([.optionOnScreenOnly], kCGNullWindowID) as? [[String: Any]] ?? []
func area(_ w: [String: Any]) -> Double {
    let b = w[kCGWindowBounds as String] as? [String: Double] ?? [:]
    return (b["Width"] ?? 0) * (b["Height"] ?? 0)
}
let own = list.filter { $0[kCGWindowOwnerPID as String] as? Int == Int(CommandLine.arguments[1]) }
guard let w = own.max(by: { area($0) < area($1) }), area(w) > 0 else { exit(1) }
print(w[kCGWindowNumber as String]!)
SWIFT
}

case "$1" in
  start)
    [ -x "$APP" ] || { echo "no release build: run cargo build --release" >&2; exit 1; }
    if running; then echo "already open on $DIR (pid $PID)" >&2; exit 1; fi
    mkdir -p "$CONFIG"
    # Not a download of the real update on every run.
    [ -e "$CONFIG/settings.toml" ] || printf 'check_updates = false\ndownload_updates = false\n' >"$CONFIG/settings.toml"
    HOME="$DIR/home" nohup "$APP" >"$DIR/app.log" 2>&1 </dev/null &
    PID=$!
    echo "$PID" >"$DIR/app.pid"
    for _ in 1 2 3 4 5 6 7 8 9 10; do
      sleep 1
      kill -0 "$PID" 2>/dev/null || { echo "it closed on launch:" >&2; cat "$DIR/app.log" >&2; exit 1; }
      if window >/dev/null; then echo "open (pid $PID), log in $DIR/app.log"; exit 0; fi
    done
    echo "no window after 10 tries (pid $PID), see $DIR/app.log" >&2
    exit 1
    ;;
  shot)
    [ $# -eq 3 ] || { echo "usage: app.sh shot DIR OUT.png" >&2; exit 2; }
    running || { echo "not open on $DIR" >&2; exit 1; }
    ID=$(window) || { echo "it has no window on screen" >&2; exit 1; }
    screencapture -x -o -l "$ID" "$3"
    echo "$3"
    ;;
  stop)
    if running; then kill "$PID"; fi
    rm -f "$DIR/app.pid"
    ;;
  *) sed -n '2,3s/^# //p' "$0" >&2; exit 2 ;;
esac
