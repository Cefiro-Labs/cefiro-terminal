//! Small helpers: running the image's tools (`ip`, `nft`, `wg`) and raw syscalls.

use std::io::Write;
use std::process::{Command, Stdio};

/// Runs `argv`, feeding `stdin` if given; fails with the command's stderr.
pub fn run_input(argv: &[&str], stdin: Option<&str>) -> Result<String, String> {
    let mut cmd = Command::new(argv[0]);
    cmd.args(&argv[1..]).stdout(Stdio::piped()).stderr(Stdio::piped());
    cmd.stdin(if stdin.is_some() { Stdio::piped() } else { Stdio::null() });
    let mut child = cmd.spawn().map_err(|e| format!("{}: {e}", argv[0]))?;
    let write_err = if let Some(input) = stdin {
        let mut pipe = child.stdin.take().expect("piped stdin");
        pipe.write_all(input.as_bytes()).err()
    } else {
        None
    };
    // Always reap the child even if writing stdin failed, to avoid zombies.
    let out = child.wait_with_output().map_err(|e| format!("{}: {e}", argv[0]))?;
    if let Some(e) = write_err {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let detail = stderr.trim();
        return Err(if detail.is_empty() {
            format!("{}: {e}", argv[0])
        } else {
            format!("{}: {e} ({detail})", argv[0])
        });
    }
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    } else {
        Err(msg!(
            "`{}` failed: {}",
            argv.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        ))
    }
}

pub fn run(argv: &[&str]) -> Result<String, String> {
    run_input(argv, None)
}

/// Converts the -1/errno convention of libc into a `Result`.
pub fn check(ret: libc::c_int, what: &str) -> Result<(), String> {
    if ret < 0 {
        Err(format!("{what}: {}", std::io::Error::last_os_error()))
    } else {
        Ok(())
    }
}

pub fn cstr(s: &str) -> std::ffi::CString {
    std::ffi::CString::new(s).expect("no NUL in path")
}

/// `mount(2)` with string arguments.
pub fn mount(src: &str, target: &str, fstype: &str, flags: libc::c_ulong, data: Option<&str>) -> Result<(), String> {
    let (src_c, target_c, fs_c) = (cstr(src), cstr(target), cstr(fstype));
    let data_c = data.map(cstr);
    let data_ptr = data_c.as_ref().map_or(std::ptr::null(), |d| d.as_ptr().cast());
    let ret = unsafe { libc::mount(src_c.as_ptr(), target_c.as_ptr(), fs_c.as_ptr(), flags, data_ptr) };
    check(ret, &format!("mount {target}"))
}

/// Opens the network namespace at `path` (`/run/netns/<name>`). The
/// descriptor is that namespace for as long as it is open, also after its
/// name is deleted and given to a new one.
pub fn open_netns(path: &str) -> Result<std::fs::File, String> {
    std::fs::File::open(path).map_err(|e| format!("{path}: {e}"))
}

/// Moves the calling thread into the network namespace `ns` ([`open_netns`]).
pub fn enter_netns(ns: &std::fs::File) -> Result<(), String> {
    let ret = unsafe { libc::setns(std::os::fd::AsRawFd::as_raw_fd(ns), libc::CLONE_NEWNET) };
    check(ret, "setns")
}
