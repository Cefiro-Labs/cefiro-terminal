#!/usr/bin/env bash
# Run once at an idle Bash prompt inside the guest, after resizing the pane.
# Only the foreground TTY is changed. No shell configuration is written.
(
    set -eu
    exec 3<>/dev/tty
    before=$(stty size <&3 2>/dev/null) || before=unknown
    saved=$(stty -g <&3)
    trap 'stty "$saved" <&3' EXIT
    trap 'exit 1' HUP INT TERM
    stty -echo -icanon min 1 time 0 <&3

    # XTWINOPS 18 asks the emulator for character dimensions, in rows then columns.
    printf '\033[18t' >&3
    if ! IFS= read -r -t 3 -dt reply <&3; then
        printf 'No terminal size reply. The size is unchanged.\n' >&2
        exit 1
    fi
    pattern=$'^\033\\[8;([1-9][0-9]{0,3});([1-9][0-9]{0,3})$'
    if [[ ! $reply =~ $pattern ]]; then
        printf 'Unexpected terminal reply. The size is unchanged.\n' >&2
        exit 1
    fi
    rows=${BASH_REMATCH[1]}
    cols=${BASH_REMATCH[2]}
    stty "$saved" <&3
    trap - EXIT HUP INT TERM
    stty rows "$rows" cols "$cols" <&3
    printf 'TTY (rows columns)    %s -> %s\n' "$before" "$(stty size <&3)"
)
