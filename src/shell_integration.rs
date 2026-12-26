//! Automatic shell integration for local `zsh`, `bash` and `fish` shells.
//!
//! Injects lightweight OSC 7 (working directory) and OSC 133 (semantic prompt /
//! command boundaries) hooks without modifying the user's shell rc files.
//! Scripts are materialized atomically under `~/Library/Application Support/Cefiro Terminal/shell-integration/`.
//!
//! fish finds its script through `XDG_DATA_DIRS`, which the script puts back to
//! what it was, so that the programs started in the tab don't inherit ours. A
//! fish that already does all of this by itself (4.6 and later) gets nothing else.

use std::path::{Path, PathBuf};

use portable_pty::CommandBuilder;

const ZSH_ENV: &str = r#"# Cefiro Terminal automatic zsh integration bootstrap (forwards user .zshenv, keeps ZDOTDIR until .zshrc).
if [[ -n "${CEFIRO_TERMINAL_ORIG_ZDOTDIR+x}" ]]; then
    builtin export ZDOTDIR="$CEFIRO_TERMINAL_ORIG_ZDOTDIR"
    builtin unset CEFIRO_TERMINAL_ORIG_ZDOTDIR
else
    builtin unset ZDOTDIR
fi

{
    builtin typeset _cefiro_terminal_user_zshenv="${ZDOTDIR:-$HOME}/.zshenv"
    if [[ -f "$_cefiro_terminal_user_zshenv" && -r "$_cefiro_terminal_user_zshenv" ]]; then
        builtin source -- "$_cefiro_terminal_user_zshenv"
    fi
} always {
    builtin unset _cefiro_terminal_user_zshenv
    if [[ -o interactive && -o rcs && -n "${CEFIRO_TERMINAL_SHELL_INTEGRATION_DIR:-}" ]]; then
        if [[ -n "${ZDOTDIR+x}" ]]; then
            builtin typeset -g _cefiro_terminal_zdotdir_set=1
            builtin typeset -g _cefiro_terminal_zdotdir_val="$ZDOTDIR"
        else
            builtin typeset -g _cefiro_terminal_zdotdir_set=0
            builtin typeset -g _cefiro_terminal_zdotdir_val=""
        fi
        builtin export ZDOTDIR="${CEFIRO_TERMINAL_SHELL_INTEGRATION_DIR}/zsh"
    else
        builtin unset CEFIRO_TERMINAL_SHELL_INTEGRATION_DIR
    fi
}
"#;

const ZSH_PROFILE: &str = r#"# Cefiro Terminal automatic zsh integration bootstrap (forwards login .zprofile before .zshrc).
if (( ${_cefiro_terminal_zdotdir_set:-0} )); then
    builtin export ZDOTDIR="${_cefiro_terminal_zdotdir_val:-}"
else
    builtin unset ZDOTDIR
fi

{
    builtin typeset _cefiro_terminal_user_zprofile="${ZDOTDIR:-$HOME}/.zprofile"
    if [[ -f "$_cefiro_terminal_user_zprofile" && -r "$_cefiro_terminal_user_zprofile" ]]; then
        builtin source -- "$_cefiro_terminal_user_zprofile"
    fi
} always {
    builtin unset _cefiro_terminal_user_zprofile
    if [[ -o interactive && -o rcs && -n "${CEFIRO_TERMINAL_SHELL_INTEGRATION_DIR:-}" ]]; then
        if [[ -n "${ZDOTDIR+x}" ]]; then
            _cefiro_terminal_zdotdir_set=1
            _cefiro_terminal_zdotdir_val="$ZDOTDIR"
        else
            _cefiro_terminal_zdotdir_set=0
            _cefiro_terminal_zdotdir_val=""
        fi
        builtin export ZDOTDIR="${CEFIRO_TERMINAL_SHELL_INTEGRATION_DIR}/zsh"
    else
        builtin unset _cefiro_terminal_zdotdir_set _cefiro_terminal_zdotdir_val CEFIRO_TERMINAL_SHELL_INTEGRATION_DIR
    fi
}
"#;

const ZSH_RC: &str = r#"# Cefiro Terminal automatic zsh integration bootstrap (restores ZDOTDIR, sources user .zshrc, then hooks).
if (( ${_cefiro_terminal_zdotdir_set:-0} )); then
    builtin export ZDOTDIR="${_cefiro_terminal_zdotdir_val:-}"
else
    builtin unset ZDOTDIR
fi
builtin typeset _cefiro_terminal_si_dir="${CEFIRO_TERMINAL_SHELL_INTEGRATION_DIR:-}"
builtin unset _cefiro_terminal_zdotdir_set _cefiro_terminal_zdotdir_val CEFIRO_TERMINAL_SHELL_INTEGRATION_DIR

# /etc/zshrc keeps the history in ZDOTDIR, which was this folder when it ran:
# back to the user's file, with what earlier versions left here.
if [[ -n "$_cefiro_terminal_si_dir" && "${HISTFILE:-}" == "${_cefiro_terminal_si_dir}/zsh/"* ]]; then
    builtin typeset _cefiro_terminal_stray="$HISTFILE"
    HISTFILE="${ZDOTDIR:-$HOME}/.zsh_history"
    if [[ -s "$_cefiro_terminal_stray" ]] &&
        command mv -- "$_cefiro_terminal_stray" "$_cefiro_terminal_stray.$$" 2>/dev/null; then
        if (umask 077; command cat -- "$_cefiro_terminal_stray.$$" >> "$HISTFILE") 2>/dev/null; then
            command rm -f -- "$_cefiro_terminal_stray.$$"
        else
            command mv -- "$_cefiro_terminal_stray.$$" "$_cefiro_terminal_stray" 2>/dev/null
        fi
    fi
    builtin unset _cefiro_terminal_stray
fi

{
    builtin typeset _cefiro_terminal_user_zshrc="${ZDOTDIR:-$HOME}/.zshrc"
    if [[ -f "$_cefiro_terminal_user_zshrc" && -r "$_cefiro_terminal_user_zshrc" ]]; then
        builtin source -- "$_cefiro_terminal_user_zshrc"
    fi
} always {
    builtin unset _cefiro_terminal_user_zshrc
    if [[ -n "${_cefiro_terminal_si_dir:-}" ]]; then
        builtin typeset _cefiro_terminal_si="${_cefiro_terminal_si_dir}/zsh/cefiro-terminal.zsh"
        if [[ -f "$_cefiro_terminal_si" && -r "$_cefiro_terminal_si" ]]; then
            builtin source -- "$_cefiro_terminal_si"
        fi
        builtin unset _cefiro_terminal_si
    fi
    builtin unset _cefiro_terminal_si_dir
}
"#;

const ZSH_INTEGRATION: &str = r#"# Cefiro Terminal OSC 7 + OSC 133 integration for interactive zsh.
(( ! $+_cefiro_terminal_si_loaded )) || return 0
typeset -gi _cefiro_terminal_si_loaded=1
typeset -gi _cefiro_terminal_si_cmd_active=0

_cefiro_terminal_osc7() {
    builtin emulate -L zsh
    builtin local host="${HOST//[[:cntrl:]]/}"
    builtin local dir="${PWD//[[:cntrl:]]/}"
    dir="${dir//\%/%25}"
    dir="${dir// /%20}"
    dir="${dir//\#/%23}"
    dir="${dir//\?/%3F}"
    builtin printf '\e]7;file://%s%s\a' "$host" "$dir"
}

_cefiro_terminal_precmd() {
    builtin local st=$?
    builtin emulate -L zsh
    # Run after any hooks added later (e.g. lazy themes), so the prompt marks
    # wrap the final PS1.
    if [[ "${precmd_functions[-1]:-}" != _cefiro_terminal_precmd ]]; then
        precmd_functions=(${precmd_functions:#_cefiro_terminal_precmd} _cefiro_terminal_precmd)
    fi
    if (( _cefiro_terminal_si_cmd_active )); then
        builtin printf '\e]133;D;%d\a' "$st"
        _cefiro_terminal_si_cmd_active=0
    fi
    _cefiro_terminal_osc7

    if [[ -o prompt_percent ]]; then
        if [[ -n "${_cefiro_terminal_saved_ps1+x}" && "$PS1" == "$_cefiro_terminal_marked_ps1" ]]; then
            PS1="$_cefiro_terminal_saved_ps1"
        fi
        _cefiro_terminal_saved_ps1="$PS1"
        builtin local body="$PS1"
        # Avoid a trailing single '%' merging with '%{' in the B-marker.
        [[ "$body" == *[^%]% || "$body" == % ]] && body="${body}%"
        PS1=$'%{\e]133;A\a%}'"${body}"$'%{\e]133;B\a%}'
        _cefiro_terminal_marked_ps1="$PS1"
        # Continuation lines (`for>`, `quote>`) are secondary prompts.
        if [[ "$PS2" != *'133;A'* ]]; then
            builtin local body2="$PS2"
            [[ "$body2" == *[^%]% || "$body2" == % ]] && body2="${body2}%"
            PS2=$'%{\e]133;A;k=s\a%}'"${body2}"$'%{\e]133;B\a%}'
        fi
    else
        builtin printf '\e]133;A\a'
    fi
}

_cefiro_terminal_preexec() {
    builtin emulate -L zsh
    if [[ -n "${_cefiro_terminal_saved_ps1+x}" && "$PS1" == "$_cefiro_terminal_marked_ps1" ]]; then
        PS1="$_cefiro_terminal_saved_ps1"
    fi
    # Percent-encoded (cmdline_url) so ';' and '%' survive the OSC parameters.
    builtin local cmd="${1:0:200}"
    cmd="${cmd//\%/%25}"
    cmd="${cmd//;/%3B}"
    cmd="${cmd//[[:cntrl:]]/%20}"
    if [[ -n "$cmd" ]]; then
        builtin printf '\e]133;C;cmdline_url=%s\a' "$cmd"
    else
        builtin printf '\e]133;C\a'
    fi
    _cefiro_terminal_si_cmd_active=1
}

builtin autoload -Uz add-zsh-hook
add-zsh-hook precmd _cefiro_terminal_precmd
add-zsh-hook preexec _cefiro_terminal_preexec
add-zsh-hook chpwd _cefiro_terminal_osc7
"#;

const BASH_INTEGRATION: &str = r#"# Cefiro Terminal OSC 7 + OSC 133 integration for interactive bash (3.2+ and 5.x).
if [[ -n "${CEFIRO_TERMINAL_BASH_LOGIN:-}" ]]; then
    unset CEFIRO_TERMINAL_BASH_LOGIN
    [[ -r /etc/profile ]] && source /etc/profile
    if [[ -r "$HOME/.bash_profile" ]]; then
        source "$HOME/.bash_profile"
    elif [[ -r "$HOME/.bash_login" ]]; then
        source "$HOME/.bash_login"
    elif [[ -r "$HOME/.profile" ]]; then
        source "$HOME/.profile"
    fi
else
    [[ -r "$HOME/.bashrc" ]] && source "$HOME/.bashrc"
fi

[[ $- == *i* ]] || return 0
[[ -z "${_CEFIRO_TERMINAL_SI_LOADED:-}" ]] || return 0
_CEFIRO_TERMINAL_SI_LOADED=1
_cefiro_terminal_si_cmd_active=0
_cefiro_terminal_si_at_prompt=0

_cefiro_terminal_osc7() {
    local host="${HOSTNAME:-localhost}"
    local dir="$PWD"
    host="${host//[[:cntrl:]]/}"
    dir="${dir//[[:cntrl:]]/}"
    dir="${dir//%/%25}"
    dir="${dir// /%20}"
    dir="${dir//#/%23}"
    dir="${dir//\?/%3F}"
    printf '\e]7;file://%s%s\a' "$host" "$dir"
}

# First entry of PROMPT_COMMAND. Keeps $? for the entries and the PS1 after it.
_cefiro_terminal_precmd() {
    local st=$?
    _cefiro_terminal_si_at_prompt=0
    if [[ "$_cefiro_terminal_si_cmd_active" == "1" ]]; then
        printf '\e]133;D;%d\a' "$st"
        _cefiro_terminal_si_cmd_active=0
    fi
    _cefiro_terminal_osc7
    # The other entries see the PS1 they left (without last prompt's marks),
    # so one that edits or rebuilds PS1 never duplicates or loses them.
    if [[ -n "${_cefiro_terminal_marked_ps1+x}" && "$PS1" == "$_cefiro_terminal_marked_ps1" ]]; then
        PS1="$_cefiro_terminal_saved_ps1"
    fi
    return $st
}

# Wrap the final PS1 (whatever the PROMPT_COMMAND entries made of it) and PS2,
# unless they already carry OSC 133 marks of their own.
_cefiro_terminal_mark_prompts() {
    if [[ "$PS1" != *'133;A'* ]]; then
        _cefiro_terminal_saved_ps1="$PS1"
        PS1='\[\e]133;A\a\]'"$PS1"'\[\e]133;B\a\]'
        _cefiro_terminal_marked_ps1="$PS1"
    fi
    if [[ "$PS2" != *'133;A'* ]]; then
        PS2='\[\e]133;A;k=s\a\]'"$PS2"'\[\e]133;B\a\]'
    fi
}

# Last entry of PROMPT_COMMAND: from here on the DEBUG trap sees what the
# user runs, not the other PROMPT_COMMAND entries.
_cefiro_terminal_prompt_ready() {
    local st=$?
    _cefiro_terminal_mark_prompts
    _cefiro_terminal_si_at_prompt=1
    return $st
}

_cefiro_terminal_ret() {
    return "$1"
}

_cefiro_terminal_debug_trap() {
    [[ "$_cefiro_terminal_si_at_prompt" == "1" ]] || return 0
    [[ "$BASH_COMMAND" == "_cefiro_terminal_precmd"* ]] && return 0
    # A key bound with `bind -x` (fzf's Ctrl-R) runs its command while the line
    # is still being edited: bash 4 and later set READLINE_LINE for it. bash
    # 3.2 gives no sign of it, and there it still counts as the command.
    [[ -n "${READLINE_LINE+x}" ]] && return 0
    _cefiro_terminal_si_at_prompt=0
    # Percent-encoded (cmdline_url) so ';' and '%' survive the OSC parameters.
    local cmd="${BASH_COMMAND:0:200}"
    cmd="${cmd//%/%25}"
    cmd="${cmd//;/%3B}"
    cmd="${cmd//[[:cntrl:]]/%20}"
    if [[ -n "$cmd" ]]; then
        printf '\e]133;C;cmdline_url=%s\a' "$cmd"
    else
        printf '\e]133;C\a'
    fi
    _cefiro_terminal_si_cmd_active=1
}

# Keep a DEBUG trap the user already had (bash-preexec, for example) and run
# it after ours, preserving $? for the chained handler.
_cefiro_terminal_prev_debug_trap="$(trap -p DEBUG)"
if [[ -n "$_cefiro_terminal_prev_debug_trap" ]]; then
    # `trap -p` prints: trap -- 'command' DEBUG
    _cefiro_terminal_prev_debug_trap="${_cefiro_terminal_prev_debug_trap#trap -- }"
    _cefiro_terminal_prev_debug_trap="${_cefiro_terminal_prev_debug_trap% DEBUG}"
    eval "_cefiro_terminal_prev_debug_trap=$_cefiro_terminal_prev_debug_trap"
fi
if [[ -n "$_cefiro_terminal_prev_debug_trap" ]]; then
    trap '_cefiro_terminal_rc=$?; _cefiro_terminal_debug_trap; _cefiro_terminal_ret "$_cefiro_terminal_rc"; eval -- "$_cefiro_terminal_prev_debug_trap"' DEBUG
else
    trap '_cefiro_terminal_debug_trap' DEBUG
fi

if [[ "$(declare -p PROMPT_COMMAND 2>/dev/null)" == "declare -a"* ]]; then
    PROMPT_COMMAND=(_cefiro_terminal_precmd "${PROMPT_COMMAND[@]}" _cefiro_terminal_prompt_ready)
elif [[ -n "${PROMPT_COMMAND:-}" ]]; then
    PROMPT_COMMAND="_cefiro_terminal_precmd
${PROMPT_COMMAND}
_cefiro_terminal_prompt_ready"
else
    PROMPT_COMMAND="_cefiro_terminal_precmd
_cefiro_terminal_prompt_ready"
fi
"#;

const FISH_INTEGRATION: &str = r#"# Cefiro Terminal OSC 7 + OSC 133 integration for interactive fish.
if set -q CEFIRO_TERMINAL_ORIG_XDG_DATA_DIRS
    if test -n "$CEFIRO_TERMINAL_ORIG_XDG_DATA_DIRS"
        set -gx XDG_DATA_DIRS "$CEFIRO_TERMINAL_ORIG_XDG_DATA_DIRS"
    else
        set -e XDG_DATA_DIRS
    end
    set -e CEFIRO_TERMINAL_ORIG_XDG_DATA_DIRS
end

# fish 4.6 and later report the folder and mark their prompts and commands by
# themselves. A block, and no `return` out here: fish before 3.4 takes one only
# inside a function, and would stop with an error at every start.
if status is-interactive; and not set -q _cefiro_terminal_si_loaded
    and not string match -rq '^([5-9]|\d\d|4\.([6-9]|\d\d))' -- "$version"
    set -g _cefiro_terminal_si_loaded 1

    function _cefiro_terminal_osc7 --on-variable PWD
        set -l host (string replace -ra '[\x00-\x1f\x7f]' '' -- "$hostname")
        set -l dir (string replace -ra '[\x00-\x1f\x7f]' '' -- "$PWD")
        set dir (string replace -a '%' '%25' -- "$dir")
        set dir (string replace -a ' ' '%20' -- "$dir")
        set dir (string replace -a '#' '%23' -- "$dir")
        set dir (string replace -a '?' '%3F' -- "$dir")
        printf '\e]7;file://%s%s\a' "$host" "$dir"
    end

    function _cefiro_terminal_preexec --on-event fish_preexec
        # Percent-encoded (cmdline_url) so ';' and '%' survive the OSC parameters.
        set -l cmd (string replace -ra '[\x00-\x1f\x7f]' ' ' -- "$argv[1]")
        set cmd (string sub -l 200 -- "$cmd")
        set cmd (string replace -a '%' '%25' -- "$cmd")
        set cmd (string replace -a ';' '%3B' -- "$cmd")
        if test -n "$cmd"
            printf '\e]133;C;cmdline_url=%s\a' "$cmd"
        else
            printf '\e]133;C\a'
        end
    end

    function _cefiro_terminal_postexec --on-event fish_postexec
        printf '\e]133;D;%d\a' $status
    end

    function _cefiro_terminal_prompt --on-event fish_prompt
        _cefiro_terminal_osc7
        printf '\e]133;A\a'
        _cefiro_terminal_wrap_prompt
    end

    # fish has no hook after the prompt, so wrap fish_prompt to end it with OSC
    # 133;B (where typing starts). It is autoloaded lazily and themes redefine
    # it, so check before every prompt that it is still our wrapper. Needs
    # `string collect -N` (fish 3.1+); older versions keep only the A mark.
    function _cefiro_terminal_wrap_prompt
        functions -q fish_prompt; or return 0
        if functions -q _cefiro_terminal_user_prompt
            string match -q '*_cefiro_terminal_user_prompt*' -- (functions fish_prompt); and return 0
            functions -e _cefiro_terminal_user_prompt
        end
        string collect -N -- x >/dev/null 2>&1; or return 0
        functions -c fish_prompt _cefiro_terminal_user_prompt; or return 0
        function fish_prompt
            # Run the user's prompt first so `$status` and `$pipestatus` reach it
            # untouched. A repaint redraws the prompt without the fish_prompt
            # event, so mark it again: its text never counts as typed input.
            set -l prompt (_cefiro_terminal_user_prompt $argv | string collect -N)
            printf '\e]133;A\a%s\e]133;B\a' "$prompt"
        end
    end
end
"#;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShellKind {
    Zsh,
    Bash,
    Fish,
}

/// Detect whether `shell_path` is a shell with automatic Cefiro Terminal integration.
pub fn detect_shell(shell_path: &str) -> Option<ShellKind> {
    let name = Path::new(shell_path).file_name()?.to_str()?;
    let lower = name.to_ascii_lowercase();
    match lower.as_str() {
        "zsh" => Some(ShellKind::Zsh),
        "bash" => Some(ShellKind::Bash),
        "fish" => Some(ShellKind::Fish),
        _ => None,
    }
}

/// Root directory where integration scripts are materialized.
pub fn base_dir() -> Option<PathBuf> {
    dirs::home_dir().map(|h| h.join("Library/Application Support/Cefiro Terminal/shell-integration"))
}

/// Ensure the integration scripts exist on disk and match this version of Cefiro Terminal.
pub fn ensure_installed(root: &Path) -> std::io::Result<()> {
    let files = [
        (root.join("zsh/.zshenv"), ZSH_ENV),
        (root.join("zsh/.zprofile"), ZSH_PROFILE),
        (root.join("zsh/.zshrc"), ZSH_RC),
        (root.join("zsh/cefiro-terminal.zsh"), ZSH_INTEGRATION),
        (root.join("bash/cefiro-terminal.bash"), BASH_INTEGRATION),
        (root.join("fish/vendor_conf.d/cefiro-terminal.fish"), FISH_INTEGRATION),
    ];
    for (path, content) in files {
        if std::fs::read_to_string(&path).ok().as_deref() != Some(content) {
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent)?;
            }
            crate::profiles::atomic_write_private(&path, content).map_err(std::io::Error::other)?;
        }
    }
    Ok(())
}

/// Configure `cmd` (arguments and environment) for automatic shell integration.
///
/// `login` indicates whether a login shell was requested; for `bash`, login rc
/// sourcing is delegated to `cefiro-terminal.bash` via `CEFIRO_TERMINAL_BASH_LOGIN=1` because GNU
/// bash ignores `--init-file` when `-l` is also passed.
///
/// Returns `true` if `cmd` already had its shell invocation flags configured
/// (currently `bash`, so the caller must skip adding `-l`).
pub fn configure_command(
    cmd: &mut CommandBuilder,
    shell_path: &str,
    login: bool,
    custom_args: bool,
    custom_env: &[(String, String)],
) -> bool {
    if custom_args {
        return false;
    }
    let Some(kind) = detect_shell(shell_path) else {
        return false;
    };
    let Some(root) = base_dir() else {
        return false;
    };
    if ensure_installed(&root).is_err() {
        return false;
    }
    configure_in(cmd, kind, &root, login, custom_env)
}

/// What fish reads when `XDG_DATA_DIRS` is not set, and Homebrew's.
const FISH_DATA_DIRS: &str = "/opt/homebrew/share:/usr/local/share:/usr/share";

/// [`configure_command`] for a shell of `kind`, with the scripts in `root`.
fn configure_in(
    cmd: &mut CommandBuilder,
    kind: ShellKind,
    root: &Path,
    login: bool,
    custom_env: &[(String, String)],
) -> bool {
    match kind {
        ShellKind::Zsh => {
            // Respect explicit ZDOTDIR set by the user in this profile.
            if custom_env.iter().any(|(k, _)| k == "ZDOTDIR") {
                return false;
            }
            if let Ok(orig) = std::env::var("ZDOTDIR") {
                cmd.env("CEFIRO_TERMINAL_ORIG_ZDOTDIR", orig);
            }
            cmd.env("CEFIRO_TERMINAL_SHELL_INTEGRATION_DIR", root);
            cmd.env("ZDOTDIR", root.join("zsh"));
            false
        }
        ShellKind::Bash => {
            let init = root.join("bash/cefiro-terminal.bash");
            cmd.arg("--init-file");
            cmd.arg(init);
            if login {
                cmd.env("CEFIRO_TERMINAL_BASH_LOGIN", "1");
            }
            true
        }
        ShellKind::Fish => {
            // fish reads `fish/vendor_conf.d` inside each entry of the
            // variable: ours is the folder that holds `fish/`.
            let prev = custom_env
                .iter()
                .rev()
                .find(|(k, _)| k == "XDG_DATA_DIRS")
                .map(|(_, v)| v.clone())
                .or_else(|| std::env::var("XDG_DATA_DIRS").ok());
            cmd.env("CEFIRO_TERMINAL_ORIG_XDG_DATA_DIRS", prev.as_deref().unwrap_or(""));
            let existing = prev.filter(|v| !v.is_empty()).unwrap_or_else(|| FISH_DATA_DIRS.into());
            cmd.env("XDG_DATA_DIRS", format!("{}:{existing}", root.display()));
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// fish reads `fish/vendor_conf.d` inside each entry of `XDG_DATA_DIRS`:
    /// ours has to be the folder above `fish/`. The entries there were stay
    /// behind it (fish's own when there were none), and the script gets the
    /// value to put back.
    #[test]
    fn fish_finds_its_script_through_xdg_data_dirs() {
        let root = std::env::temp_dir().join(format!("cefiro-terminal-si-fish-dirs-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        ensure_installed(&root).unwrap();
        let inherited = std::env::var("XDG_DATA_DIRS").ok().filter(|v| !v.is_empty());
        for custom in [None, Some("/custom/share:/usr/share")] {
            let env: Vec<_> = custom
                .iter()
                .map(|v| ("XDG_DATA_DIRS".to_string(), v.to_string()))
                .collect();
            let mut cmd = CommandBuilder::new("/opt/homebrew/bin/fish");
            assert!(!configure_in(&mut cmd, ShellKind::Fish, &root, true, &env));
            let var = |name: &str| cmd.get_env(name).and_then(|v| v.to_str()).unwrap().to_string();
            let dirs = var("XDG_DATA_DIRS");
            let (ours, others) = dirs.split_once(':').unwrap();
            assert!(
                Path::new(ours)
                    .join("fish/vendor_conf.d/cefiro-terminal.fish")
                    .is_file(),
                "fish would not find the script in {dirs}"
            );
            let before = custom.map(str::to_string).or_else(|| inherited.clone());
            assert_eq!(others, before.as_deref().unwrap_or(FISH_DATA_DIRS));
            assert_eq!(var("CEFIRO_TERMINAL_ORIG_XDG_DATA_DIRS"), before.unwrap_or_default());
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    /// The script puts the variable back before anything else, and has no
    /// `return` outside a function: fish before 3.4 stops there with an error.
    #[test]
    fn fish_script_restores_xdg_and_runs_in_old_fish() {
        let restore = FISH_INTEGRATION
            .find("set -e CEFIRO_TERMINAL_ORIG_XDG_DATA_DIRS")
            .unwrap();
        let block = FISH_INTEGRATION
            .find("\nif status is-interactive; and not set -q")
            .unwrap();
        assert!(restore < block);
        assert!(FISH_INTEGRATION.ends_with("\nend\n"));
        for line in FISH_INTEGRATION[block..]
            .lines()
            .filter(|l| !l.trim_start().starts_with('#'))
        {
            assert!(!line.contains("return") || line.starts_with("        "), "{line:?}");
            assert!(!line.contains("exit"), "{line:?}");
        }
        assert!(FISH_INTEGRATION.contains("\"$hostname\""));
        assert!(!FISH_INTEGRATION.contains("(hostname)"));
    }

    #[test]
    fn detects_supported_shells() {
        assert_eq!(detect_shell("/bin/zsh"), Some(ShellKind::Zsh));
        assert_eq!(detect_shell("/opt/homebrew/bin/bash"), Some(ShellKind::Bash));
        assert_eq!(detect_shell("/opt/homebrew/bin/fish"), Some(ShellKind::Fish));
        assert_eq!(detect_shell("/bin/sh"), None);
        assert_eq!(detect_shell("/usr/bin/top"), None);
    }

    #[test]
    fn installs_scripts_idempotently() {
        let dir = std::env::temp_dir().join(format!("cefiro-terminal-si-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        ensure_installed(&dir).unwrap();
        assert!(dir.join("zsh/.zshenv").is_file());
        assert!(dir.join("zsh/.zprofile").is_file());
        assert!(dir.join("zsh/.zshrc").is_file());
        assert!(dir.join("zsh/cefiro-terminal.zsh").is_file());
        assert!(dir.join("bash/cefiro-terminal.bash").is_file());
        assert!(dir.join("fish/vendor_conf.d/cefiro-terminal.fish").is_file());
        // Second call is a no-op and succeeds.
        ensure_installed(&dir).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn run_pty_transcript(cmd: CommandBuilder, script: &[(&str, &str)]) -> String {
        use std::io::{Read, Write};
        use std::sync::mpsc;
        use std::time::{Duration, Instant};

        let pty = portable_pty::native_pty_system()
            .openpty(portable_pty::PtySize {
                rows: 24,
                cols: 80,
                pixel_width: 0,
                pixel_height: 0,
            })
            .unwrap();
        let mut child = pty.slave.spawn_command(cmd).unwrap();
        drop(pty.slave);
        let mut reader = pty.master.try_clone_reader().unwrap();
        let mut writer = pty.master.take_writer().unwrap();

        let (tx, rx) = mpsc::channel::<Vec<u8>>();
        let reader_thread = std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            while let Ok(n) = reader.read(&mut buf) {
                if n == 0 {
                    break;
                }
                if tx.send(buf[..n].to_vec()).is_err() {
                    break;
                }
            }
        });

        let mut out = String::new();
        let mut cursor = 0usize;
        let mut wait_for = |needle: &str| {
            let deadline = Instant::now() + Duration::from_secs(5);
            loop {
                if let Some(pos) = out[cursor..].find(needle) {
                    cursor += pos + needle.len();
                    return;
                }
                let rem = deadline.saturating_duration_since(Instant::now());
                assert!(!rem.is_zero(), "timed out waiting for {needle:?} in {out:?}");
                match rx.recv_timeout(rem) {
                    Ok(chunk) => out.push_str(&String::from_utf8_lossy(&chunk)),
                    Err(e) => panic!("PTY closed while waiting for {needle:?} ({e:?}): {out:?}"),
                }
            }
        };

        for (expect, send) in script {
            if !expect.is_empty() {
                wait_for(expect);
            }
            if !send.is_empty() {
                writer.write_all(send.as_bytes()).unwrap();
                writer.flush().unwrap();
            }
        }
        drop(writer);
        let _ = child.wait();
        drop(pty.master);
        let deadline = Instant::now() + Duration::from_secs(2);
        while let Ok(chunk) = rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
            out.push_str(&String::from_utf8_lossy(&chunk));
        }
        let _ = reader_thread.join();
        out
    }

    /// /etc/zshrc puts the history in ZDOTDIR, which is the scripts' folder
    /// when it runs. It goes to the user's file, along with what had ended up
    /// here; a file of the user's choice is left alone.
    #[test]
    fn zsh_history_stays_in_the_users_folder() {
        let root = std::env::temp_dir().join(format!("cefiro-terminal-si-hist-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let (si, home) = (root.join("si"), root.join("home"));
        ensure_installed(&si).unwrap();
        std::fs::create_dir_all(&home).unwrap();
        std::fs::write(home.join(".zsh_history"), "echo mine\n").unwrap();
        let stray = si.join("zsh/.zsh_history");
        std::fs::write(&stray, "echo stray\n").unwrap();
        let run = |rc: &str| {
            std::fs::write(home.join(".zshrc"), format!("PS1='$ '\n{rc}\n")).unwrap();
            let mut cmd = CommandBuilder::new("/bin/zsh");
            cmd.env("HOME", &home);
            cmd.env("TERM", "xterm-256color");
            cmd.env("ZDOTDIR", si.join("zsh"));
            cmd.env("CEFIRO_TERMINAL_SHELL_INTEGRATION_DIR", &si);
            run_pty_transcript(
                cmd,
                &[("$ ", "echo \"<$HISTFILE>\"\n"), (">", "fc -l\n"), ("$ ", "exit\n")],
            )
        };
        let out = run("");
        assert!(
            out.contains(&format!("<{}>", home.join(".zsh_history").display())),
            "{out:?}"
        );
        assert!(out.contains("echo mine") && out.contains("echo stray"), "{out:?}");
        let mine = std::fs::read_to_string(home.join(".zsh_history")).unwrap();
        assert!(mine.contains("echo stray") && !stray.exists(), "{mine:?}");
        assert_eq!(std::fs::read_dir(si.join("zsh")).unwrap().count(), 4);

        let own = home.join("own_history");
        let out = run(&format!("HISTFILE='{}'", own.display()));
        assert!(out.contains(&format!("<{}>", own.display())), "{out:?}");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn zsh_first_prompt_keeps_osc133_with_theme_precmd() {
        let root = std::env::temp_dir().join(format!("cefiro-terminal-si-zsh-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let si = root.join("si");
        let home = root.join("home");
        let custom_z = root.join("custom_z");
        ensure_installed(&si).unwrap();
        std::fs::create_dir_all(&home).unwrap();
        std::fs::create_dir_all(&custom_z).unwrap();

        std::fs::write(
            home.join(".zshenv"),
            format!("export ZDOTDIR=\"{}\"\necho \"<USER_ZSHENV>\"\n", custom_z.display()),
        )
        .unwrap();
        std::fs::write(custom_z.join(".zprofile"), "echo \"<USER_ZPROFILE:$ZDOTDIR>\"\n").unwrap();
        std::fs::write(
            custom_z.join(".zshrc"),
            "echo \"<USER_ZSHRC:$ZDOTDIR:${CEFIRO_TERMINAL_SHELL_INTEGRATION_DIR-<unset>}>\"\n\
             theme_precmd() { local rc=$?; PS1=\"THEME($rc)> \"; }\n\
             precmd_functions+=(theme_precmd)\n",
        )
        .unwrap();
        std::fs::write(custom_z.join(".zlogin"), "echo \"<USER_ZLOGIN:$ZDOTDIR>\"\n").unwrap();

        let mut cmd = CommandBuilder::new("/bin/zsh");
        cmd.arg("-l");
        cmd.env("HOME", &home);
        cmd.env("TERM", "xterm-256color");
        cmd.env("ZDOTDIR", si.join("zsh"));
        cmd.env("CEFIRO_TERMINAL_SHELL_INTEGRATION_DIR", &si);

        let out = run_pty_transcript(
            cmd,
            &[
                ("THEME(0)> ", "false\n"),
                ("THEME(1)> ", "echo hi; echo 100%\n"),
                ("THEME(0)> ", "exit\n"),
            ],
        );
        let _ = std::fs::remove_dir_all(&root);

        assert!(out.contains("<USER_ZSHENV>"), "{out:?}");
        assert!(
            out.contains(&format!("<USER_ZPROFILE:{}>", custom_z.display())),
            "{out:?}"
        );
        assert!(
            out.contains(&format!("<USER_ZSHRC:{}:<unset>>", custom_z.display())),
            "{out:?}"
        );
        assert!(
            out.contains(&format!("<USER_ZLOGIN:{}>", custom_z.display())),
            "{out:?}"
        );
        assert!(
            out.contains("\x1b]133;A\x07THEME(0)> \x1b]133;B\x07"),
            "first prompt missing OSC 133 marks: {out:?}"
        );
        assert!(out.contains("\x1b]133;D;1\x07"), "{out:?}");
        assert!(
            out.contains("\x1b]133;C;cmdline_url=echo hi%3B echo 100%25\x07"),
            "{out:?}"
        );
    }

    #[test]
    fn bash_chained_debug_trap_preserves_exit_status() {
        let root = std::env::temp_dir().join(format!("cefiro-terminal-si-bash-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let si = root.join("si");
        let home = root.join("home");
        ensure_installed(&si).unwrap();
        std::fs::create_dir_all(&home).unwrap();

        std::fs::write(
            home.join(".bashrc"),
            "my_prev_trap() { local rc=$?; printf '<PREV cmd=%s rc=%d>\\n' \"$BASH_COMMAND\" \"$rc\"; }\n\
             trap 'my_prev_trap' DEBUG\n\
             my_pc() { local rc=$?; printf '<PC rc=%d>\\n' \"$rc\"; return $rc; }\n\
             PROMPT_COMMAND='my_pc'\n\
             PS1='B$ '\n",
        )
        .unwrap();

        let mut cmd = CommandBuilder::new("/bin/bash");
        cmd.arg("--init-file");
        cmd.arg(si.join("bash/cefiro-terminal.bash"));
        cmd.env("HOME", &home);
        cmd.env("TERM", "xterm-256color");

        let out = run_pty_transcript(cmd, &[("B$ ", "false\n"), ("B$ ", "echo ok\n"), ("B$ ", "exit\n")]);
        let _ = std::fs::remove_dir_all(&root);

        assert!(out.contains("<PREV cmd=_cefiro_terminal_precmd rc=1>"), "{out:?}");
        assert!(out.contains("<PREV cmd=echo ok rc=1>"), "{out:?}");
        assert!(out.contains("<PC rc=1>"), "{out:?}");
        assert!(out.contains("\x1b]133;D;1\x07"), "{out:?}");
    }

    /// A key bound with `bind -x` runs a command while the line is still being
    /// edited: it is not the command, and the one typed keeps its mark. Needs
    /// bash 4 or later (macOS has 3.2, which doesn't say so).
    #[test]
    fn bash_bind_x_key_is_not_the_command() {
        let Some(bash) = ["/opt/homebrew/bin/bash", "/usr/local/bin/bash"]
            .into_iter()
            .find(|p| Path::new(p).is_file())
        else {
            eprintln!("no bash 4 or later is installed: not checked");
            return;
        };
        let root = std::env::temp_dir().join(format!("cefiro-terminal-si-bash-bind-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let si = root.join("si");
        let home = root.join("home");
        ensure_installed(&si).unwrap();
        std::fs::create_dir_all(&home).unwrap();
        std::fs::write(
            home.join(".bashrc"),
            "PS1='B$ '\nmywidget() { :; }\nbind -x '\"\\C-g\": mywidget'\n",
        )
        .unwrap();

        let mut cmd = CommandBuilder::new(bash);
        cmd.arg("--init-file");
        cmd.arg(si.join("bash/cefiro-terminal.bash"));
        cmd.env("HOME", &home);
        cmd.env("TERM", "xterm-256color");

        // The key redraws the prompt once its command is done.
        let out = run_pty_transcript(
            cmd,
            &[("B$ ", "echo tw\x07"), ("B$ ", "o\n"), ("two", ""), ("B$ ", "exit\n")],
        );
        let _ = std::fs::remove_dir_all(&root);

        assert!(!out.contains("cmdline_url=mywidget"), "{out:?}");
        assert!(out.contains("\x1b]133;C;cmdline_url=echo two\x07"), "{out:?}");
        assert!(out.contains("\x1b]133;D;0\x07"), "{out:?}");
    }

    #[test]
    fn bash_marks_dynamic_ps1_ps2_and_keeps_status() {
        let root = std::env::temp_dir().join(format!("cefiro-terminal-si-bash-dyn-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let si = root.join("si");
        let home = root.join("home");
        ensure_installed(&si).unwrap();
        std::fs::create_dir_all(&home).unwrap();
        // A theme-like PROMPT_COMMAND entry that rebuilds PS1 from `$?` every
        // time, and a second one that edits the PS1 it is given.
        std::fs::write(
            home.join(".bashrc"),
            "dyn_prompt() { local rc=$?; PS1=\"DYN($rc)\"; return $rc; }\n\
             edit_prompt() { local rc=$?; PS1=\"${PS1}[\\$?]> \"; return $rc; }\n\
             PROMPT_COMMAND='dyn_prompt\nedit_prompt'\n\
             PS2='more> '\n",
        )
        .unwrap();

        let mut cmd = CommandBuilder::new("/bin/bash");
        cmd.arg("--init-file");
        cmd.arg(si.join("bash/cefiro-terminal.bash"));
        cmd.env("HOME", &home);
        cmd.env("TERM", "xterm-256color");

        let out = run_pty_transcript(
            cmd,
            &[
                ("DYN(0)[0]> ", "false\n"),
                ("DYN(1)[1]> ", "if true\n"),
                ("more> ", "then echo yes; fi\n"),
                ("DYN(0)[0]> ", "exit\n"),
            ],
        );
        let _ = std::fs::remove_dir_all(&root);

        // Rebuilt every time, and marked exactly once each time.
        assert!(
            out.contains("\x1b]133;A\x07DYN(1)[1]> \x1b]133;B\x07"),
            "dynamic PS1 lost its marks: {out:?}"
        );
        assert!(
            !out.contains("\x1b]133;A\x07\x1b]133;A\x07"),
            "duplicated marks: {out:?}"
        );
        assert!(
            out.contains("\x1b]133;A;k=s\x07more> \x1b]133;B\x07"),
            "PS2 missing secondary marks: {out:?}"
        );
        assert!(out.contains("\x1b]133;D;1\x07"), "{out:?}");
    }

    #[test]
    fn zsh_marks_continuation_prompts() {
        let root = std::env::temp_dir().join(format!("cefiro-terminal-si-zsh-ps2-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let si = root.join("si");
        let home = root.join("home");
        ensure_installed(&si).unwrap();
        std::fs::create_dir_all(&home).unwrap();
        std::fs::write(home.join(".zshrc"), "PS1='Z%?> '\nPS2='%_> '\n").unwrap();

        let mut cmd = CommandBuilder::new("/bin/zsh");
        cmd.env("HOME", &home);
        cmd.env("TERM", "xterm-256color");
        cmd.env("ZDOTDIR", si.join("zsh"));
        cmd.env("CEFIRO_TERMINAL_SHELL_INTEGRATION_DIR", &si);

        let out = run_pty_transcript(
            cmd,
            &[
                ("Z0> ", "for x in 1; do\n"),
                ("for> ", "echo got$x; done\n"),
                ("got1", ""),
                ("Z0> ", "exit\n"),
            ],
        );
        let _ = std::fs::remove_dir_all(&root);
        assert!(
            out.contains("\x1b]133;A;k=s\x07for> \x1b]133;B\x07"),
            "PS2 missing secondary marks: {out:?}"
        );
        assert!(out.contains("\x1b]133;A\x07Z0> \x1b]133;B\x07"), "{out:?}");
    }

    /// A real shell on a PTY whose output feeds a terminal, to click on what
    /// its line editor draws.
    struct LiveShell {
        writer: Box<dyn std::io::Write + Send>,
        rx: std::sync::mpsc::Receiver<Vec<u8>>,
        term: crate::vt::Terminal,
        child: Box<dyn portable_pty::Child + Send + Sync>,
        _master: Box<dyn portable_pty::MasterPty + Send>,
    }

    impl LiveShell {
        fn spawn(cmd: CommandBuilder, cols: u16) -> Self {
            use std::io::Read;
            let pty = portable_pty::native_pty_system()
                .openpty(portable_pty::PtySize {
                    rows: 24,
                    cols,
                    pixel_width: 0,
                    pixel_height: 0,
                })
                .unwrap();
            let child = pty.slave.spawn_command(cmd).unwrap();
            drop(pty.slave);
            let mut reader = pty.master.try_clone_reader().unwrap();
            let writer = pty.master.take_writer().unwrap();
            let (tx, rx) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                let mut buf = [0u8; 4096];
                while let Ok(n) = reader.read(&mut buf) {
                    if n == 0 || tx.send(buf[..n].to_vec()).is_err() {
                        break;
                    }
                }
            });
            let callbacks = crate::vt::TerminalCallbacks {
                write_pty: Box::new(|_| {}),
                on_bell: Box::new(|| {}),
                on_title: Box::new(|_| {}),
                on_pwd: Box::new(|_| {}),
                on_clipboard_write: Box::new(|_| {}),
                on_render_hold: Box::new(|_| {}),
                on_notify: Box::new(|_, _| {}),
                on_progress: Box::new(|_| {}),
                on_status: Box::new(|_| {}),
                on_semantic_prompt: Box::new(|_| {}),
            };
            Self {
                writer,
                rx,
                term: crate::vt::Terminal::new(cols, 24, callbacks),
                child,
                _master: pty.master,
            }
        }

        fn row(&self, row: usize) -> String {
            let chars = self.term.viewport_row_chars(row as u16);
            let text: String = chars.iter().map(|&(_, c)| c).collect();
            // Without the right prompt zsh draws.
            text.trim_end().trim_end_matches("right").trim_end().to_string()
        }

        /// Feed output until some row ends with `text`; its number.
        fn wait_row(&mut self, text: &str) -> usize {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
            loop {
                if let Some(row) = (0..24).rev().find(|&r| self.row(r).ends_with(text)) {
                    return row;
                }
                let left = deadline.saturating_duration_since(std::time::Instant::now());
                match self.rx.recv_timeout(left) {
                    Ok(chunk) => self.term.vt_write(&chunk),
                    Err(e) => panic!("no row ends with {text:?} ({e}): {:?}", self.term.format_plain()),
                }
            }
        }

        fn send(&mut self, bytes: &[u8]) {
            use std::io::Write;
            self.writer.write_all(bytes).unwrap();
            self.writer.flush().unwrap();
        }

        fn click(&mut self, col: usize, row: usize) {
            let delta = self.term.prompt_click(col, row).expect("not on the command line");
            let key = if delta < 0 { "left" } else { "right" };
            let mut enc = crate::vt::KeyEncoder::new();
            let bytes = crate::keys::encode_taps(&mut enc, &self.term, key, delta.unsigned_abs(), false, false);
            self.send(&bytes);
        }

        /// Column of the first `c` on `row`.
        fn col_of(&self, c: char, row: usize) -> usize {
            let chars = self.term.viewport_row_chars(row as u16);
            chars.iter().find(|&&(_, x)| x == c).expect("character on the row").0
        }
    }

    impl Drop for LiveShell {
        fn drop(&mut self) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }

    /// Click around a real line editor and check where the typed text lands.
    fn click_through_line_editor(mut sh: LiveShell, name: &str) {
        sh.wait_row("P>");
        sh.send("printf '[%s]\\n' aa 日本 bb".as_bytes());
        let row = sh.wait_row("aa 日本 bb");
        let col = sh.col_of('b', row);
        sh.click(col, row);
        sh.send(b"X");
        let row = sh.wait_row("aa 日本 Xbb");
        // Wide characters are one step each; their right half counts as them.
        let col = sh.col_of('本', row);
        sh.click(col + 1, row);
        sh.send(b"Y");
        let row = sh.wait_row("aa 日Y本 Xbb");
        // And back to the right, past the end of the text.
        sh.click(70, row);
        sh.send(b"Z\r");
        sh.wait_row("[aa]");
        sh.wait_row("[日Y本]");
        sh.wait_row("[XbbZ]");

        // A command that wraps is one line for the editor.
        sh.wait_row("P>");
        let long = "a".repeat(100);
        sh.send(format!("echo {long}-end").as_bytes());
        let row = sh.wait_row("-end");
        let first = sh.row(row - 1);
        assert!(first.starts_with("P> echo aaa"), "{name}: {first:?}");
        sh.click("P> echo ".len() + 3, row - 1);
        sh.send(b"Q\r");
        sh.wait_row(&format!("{}-end", "a".repeat(20)));
        sh.wait_row("P>");
        let screen = sh.term.format_plain().replace('\n', "");
        assert!(
            screen.contains(&format!("aaaQ{}-end", "a".repeat(97))),
            "{name}: {screen:?}"
        );

        // Only the last line of a multi-line command can still be edited.
        sh.send(b"if true\r");
        let row = sh.wait_row("+>");
        assert_eq!(sh.term.prompt_click(4, row - 1), None, "{name}");
        sh.send(b"then echo yes; fi");
        let row = sh.wait_row("; fi");
        let col = sh.col_of('y', row);
        sh.click(col, row);
        sh.send(b"oh\r");
        let row = sh.wait_row("ohyes");
        // The output is not editable.
        assert_eq!(sh.term.prompt_click(1, row), None, "{name}");
    }

    #[test]
    fn clicks_move_the_cursor_in_real_shells() {
        let root = std::env::temp_dir().join(format!("cefiro-terminal-si-click-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let si = root.join("si");
        let home = root.join("home");
        ensure_installed(&si).unwrap();
        std::fs::create_dir_all(&home).unwrap();
        std::fs::write(home.join(".zshrc"), "PS1='P> '\nPS2='+> '\nRPS1='right'\n").unwrap();
        std::fs::write(home.join(".bashrc"), "PS1='P> '\nPS2='+> '\n").unwrap();
        let setup = |mut cmd: CommandBuilder| {
            cmd.env("HOME", &home);
            cmd.env("TERM", "xterm-256color");
            cmd.env("LANG", "en_US.UTF-8");
            cmd.env("LC_ALL", "en_US.UTF-8");
            cmd.cwd(&home);
            cmd
        };

        let mut bash = setup(CommandBuilder::new("/bin/bash"));
        bash.arg("--init-file");
        bash.arg(si.join("bash/cefiro-terminal.bash"));
        click_through_line_editor(LiveShell::spawn(bash, 80), "bash");

        let mut zsh = setup(CommandBuilder::new("/bin/zsh"));
        zsh.env("ZDOTDIR", si.join("zsh"));
        zsh.env("CEFIRO_TERMINAL_SHELL_INTEGRATION_DIR", &si);
        click_through_line_editor(LiveShell::spawn(zsh, 80), "zsh");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn fish_prompt_is_wrapped_with_prompt_end() {
        // The wrapper keeps `$status`/`$pipestatus` (the user's prompt runs
        // first) and ends the prompt with OSC 133;B.
        assert!(FISH_INTEGRATION.contains("functions -c fish_prompt _cefiro_terminal_user_prompt"));
        assert!(FISH_INTEGRATION.contains("set -l prompt (_cefiro_terminal_user_prompt $argv | string collect -N)"));
        assert!(FISH_INTEGRATION.contains("printf '\\e]133;A\\a%s\\e]133;B\\a' \"$prompt\""));
        // Re-wrapped when a theme replaces fish_prompt.
        assert!(FISH_INTEGRATION.contains("functions -e _cefiro_terminal_user_prompt"));
    }
}
