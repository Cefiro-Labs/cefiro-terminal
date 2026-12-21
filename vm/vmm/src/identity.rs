//! Who is on the other end of the daemon's control socket, by its code
//! signature (macOS): the audit token of the socket, which, unlike a pid,
//! cannot be reused by another process, gives a running process, and
//! Security.framework checks its code against a requirement.
//!
//! [`check`] lets a peer in when its code satisfies the daemon's own
//! designated requirement:
//!
//! - A Cefiro Terminal signed with a Developer ID has a requirement that names
//!   its identifier and team, so every build of the app by that team passes,
//!   an upgraded one included, and nothing else does.
//! - An ad hoc build (`scripts/bundle.sh`, `cargo build`) has a requirement
//!   that names its exact code (cdhash): only the same binary passes. The
//!   development daemon is a re-signed copy of the binary (see `sign`), so
//!   there the peer passes when the SHA-256 of its executable is the one
//!   stamped next to the copy.
//!
//! A per-session secret (a token the app would hand to the daemon) was
//! considered and left out: the daemon outlives the app that started it, so
//! the token would have to sit in a file that any process of the same user
//! can read, which adds nothing to the same-user check.
//!
//! What this stops is other programs (a script, `nc`) talking to the socket
//! directly. It is not a barrier against malicious code of the same user: the
//! token names the last process that used that end of the socket, so a program
//! that connects and starts the real app with the socket inherited is taken
//! for it, and a challenge between two checks doesn't change that (it keeps
//! its own copy to answer with). See `vm/README.md`.

use std::ffi::c_void;
use std::os::unix::net::UnixStream;

type OSStatus = i32;
type CFTypeRef = *const c_void;
type CFIndex = isize;

#[repr(C)]
struct Opaque([u8; 0]);

#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    static kCFTypeDictionaryKeyCallBacks: Opaque;
    static kCFTypeDictionaryValueCallBacks: Opaque;
    fn CFRelease(cf: CFTypeRef);
    fn CFDataCreate(alloc: CFTypeRef, bytes: *const u8, len: CFIndex) -> CFTypeRef;
    fn CFDictionaryCreate(
        alloc: CFTypeRef,
        keys: *const CFTypeRef,
        values: *const CFTypeRef,
        n: CFIndex,
        key_callbacks: *const Opaque,
        value_callbacks: *const Opaque,
    ) -> CFTypeRef;
    fn CFDictionaryGetValue(dict: CFTypeRef, key: CFTypeRef) -> CFTypeRef;
    fn CFStringCreateWithBytes(
        alloc: CFTypeRef,
        bytes: *const u8,
        len: CFIndex,
        encoding: u32,
        external: u8,
    ) -> CFTypeRef;
    fn CFStringGetCString(s: CFTypeRef, buf: *mut u8, size: CFIndex, encoding: u32) -> u8;
    fn CFGetTypeID(cf: CFTypeRef) -> usize;
    fn CFStringGetTypeID() -> usize;
    fn CFURLGetFileSystemRepresentation(url: CFTypeRef, resolve: u8, buf: *mut u8, max: CFIndex) -> u8;
}

#[link(name = "Security", kind = "framework")]
unsafe extern "C" {
    static kSecGuestAttributeAudit: CFTypeRef;
    static kSecCodeInfoTeamIdentifier: CFTypeRef;
    fn SecCodeCopySelf(flags: u32, code: *mut CFTypeRef) -> OSStatus;
    fn SecCodeCopyGuestWithAttributes(
        host: CFTypeRef,
        attributes: CFTypeRef,
        flags: u32,
        guest: *mut CFTypeRef,
    ) -> OSStatus;
    fn SecCodeCopyDesignatedRequirement(code: CFTypeRef, flags: u32, requirement: *mut CFTypeRef) -> OSStatus;
    fn SecCodeCheckValidity(code: CFTypeRef, flags: u32, requirement: CFTypeRef) -> OSStatus;
    fn SecCodeCopySigningInformation(code: CFTypeRef, flags: u32, info: *mut CFTypeRef) -> OSStatus;
    fn SecCodeCopyPath(code: CFTypeRef, flags: u32, path: *mut CFTypeRef) -> OSStatus;
    fn SecRequirementCreateWithString(text: CFTypeRef, flags: u32, requirement: *mut CFTypeRef) -> OSStatus;
}

const UTF8: u32 = 0x0800_0100;
const SIGNING_INFORMATION: u32 = 1 << 1;

/// An owned Core Foundation object.
struct Cf(CFTypeRef);

impl Cf {
    fn new(r: CFTypeRef) -> Option<Cf> {
        (!r.is_null()).then_some(Cf(r))
    }
}

impl Drop for Cf {
    fn drop(&mut self) {
        unsafe { CFRelease(self.0) };
    }
}

fn cf_string(s: &str) -> Option<Cf> {
    Cf::new(unsafe { CFStringCreateWithBytes(std::ptr::null(), s.as_ptr(), s.len() as CFIndex, UTF8, 0) })
}

fn to_string(s: CFTypeRef) -> Option<String> {
    if s.is_null() || unsafe { CFGetTypeID(s) != CFStringGetTypeID() } {
        return None;
    }
    let mut buf = vec![0u8; 512];
    (unsafe { CFStringGetCString(s, buf.as_mut_ptr(), buf.len() as CFIndex, UTF8) } != 0).then(|| {
        let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
        String::from_utf8_lossy(&buf[..end]).into_owned()
    })
}

/// Running code: this process, or the peer of a socket.
pub struct Code(Cf);

/// A code requirement (`anchor apple generic and …`).
pub struct Requirement(Cf);

impl Requirement {
    pub fn parse(text: &str) -> Option<Requirement> {
        let s = cf_string(text)?;
        let mut r: CFTypeRef = std::ptr::null();
        let status = unsafe { SecRequirementCreateWithString(s.0, 0, &mut r) };
        (status == 0).then(|| Cf::new(r).map(Requirement)).flatten()
    }
}

impl Code {
    /// This process.
    pub fn current() -> Option<Code> {
        let mut c: CFTypeRef = std::ptr::null();
        (unsafe { SecCodeCopySelf(0, &mut c) } == 0)
            .then(|| Cf::new(c).map(Code))
            .flatten()
    }

    /// The process that last used the other end of `s`, by its audit token.
    pub fn peer(s: &UnixStream) -> Option<Code> {
        let fd = std::os::fd::AsRawFd::as_raw_fd(s);
        let mut token = [0u32; 8];
        let mut len = std::mem::size_of_val(&token) as libc::socklen_t;
        let r = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_LOCAL,
                libc::LOCAL_PEERTOKEN,
                token.as_mut_ptr().cast(),
                &mut len,
            )
        };
        if r != 0 || len as usize != std::mem::size_of_val(&token) {
            return None;
        }
        let data = Cf::new(unsafe { CFDataCreate(std::ptr::null(), token.as_ptr().cast(), 32) })?;
        let keys = [unsafe { kSecGuestAttributeAudit }];
        let values = [data.0];
        let attrs = Cf::new(unsafe {
            CFDictionaryCreate(
                std::ptr::null(),
                keys.as_ptr(),
                values.as_ptr(),
                1,
                &kCFTypeDictionaryKeyCallBacks,
                &kCFTypeDictionaryValueCallBacks,
            )
        })?;
        let mut c: CFTypeRef = std::ptr::null();
        let status = unsafe { SecCodeCopyGuestWithAttributes(std::ptr::null(), attrs.0, 0, &mut c) };
        (status == 0).then(|| Cf::new(c).map(Code)).flatten()
    }

    /// Its designated requirement: what any code must satisfy to count as
    /// this one.
    pub fn designated_requirement(&self) -> Option<Requirement> {
        let mut r: CFTypeRef = std::ptr::null();
        let status = unsafe { SecCodeCopyDesignatedRequirement(self.0.0, 0, &mut r) };
        (status == 0).then(|| Cf::new(r).map(Requirement)).flatten()
    }

    /// Whether the running code is valid and satisfies `req`. Code that
    /// does not satisfy it (`errSecCSReqFailed`), is unsigned or was
    /// modified since it started does not.
    pub fn satisfies(&self, req: &Requirement) -> bool {
        unsafe { SecCodeCheckValidity(self.0.0, 0, req.0.0) == 0 }
    }

    /// The team that signed it, if a Developer ID or App Store certificate did.
    pub fn team(&self) -> Option<String> {
        let mut info: CFTypeRef = std::ptr::null();
        if unsafe { SecCodeCopySigningInformation(self.0.0, SIGNING_INFORMATION, &mut info) } != 0 {
            return None;
        }
        let info = Cf::new(info)?;
        to_string(unsafe { CFDictionaryGetValue(info.0, kSecCodeInfoTeamIdentifier) })
    }

    /// The path of its main executable.
    pub fn path(&self) -> Option<std::path::PathBuf> {
        let mut url: CFTypeRef = std::ptr::null();
        if unsafe { SecCodeCopyPath(self.0.0, 0, &mut url) } != 0 {
            return None;
        }
        let url = Cf::new(url)?;
        let mut buf = vec![0u8; 4096];
        if unsafe { CFURLGetFileSystemRepresentation(url.0, 1, buf.as_mut_ptr(), buf.len() as CFIndex) } == 0 {
            return None;
        }
        let end = buf.iter().position(|&b| b == 0)?;
        Some(std::path::PathBuf::from(
            String::from_utf8_lossy(&buf[..end]).into_owned(),
        ))
    }
}

/// What [`check`] decides from what it found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Evidence {
    /// The peer satisfies the daemon's designated requirement.
    pub satisfies: bool,
    /// The daemon is signed by a team (Developer ID).
    pub team_signed: bool,
    /// The peer's executable matches the stamp of the development copy.
    pub stamp_matches: bool,
}

/// The decision: the daemon's own code, or, for a development daemon
/// without a team, the binary it was copied from.
pub fn decide(e: Evidence) -> bool {
    e.satisfies || (!e.team_signed && e.stamp_matches)
}

/// Whether the peer of `s` is Cefiro Terminal, by its code signature;
/// `None` when the signatures could not be read at all.
pub fn check(s: &UnixStream) -> Option<bool> {
    let me = Code::current()?;
    let peer = Code::peer(s)?;
    let req = me.designated_requirement()?;
    let satisfies = peer.satisfies(&req);
    let team_signed = me.team().is_some();
    let stamp_matches = !satisfies && !team_signed && stamp_matches(&peer);
    Some(decide(Evidence {
        satisfies,
        team_signed,
        stamp_matches,
    }))
}

/// For the development copy re-signed with the virtualization entitlement:
/// whether the peer runs the binary it was copied from.
fn stamp_matches(peer: &Code) -> bool {
    if std::env::var_os("CEFIRO_TERMINAL_VM_RESIGNED").is_none() {
        return false;
    }
    let Ok(me) = std::env::current_exe().and_then(std::fs::canonicalize) else {
        return false;
    };
    let (Some(name), Some(dir), Some(path)) = (me.file_name().and_then(|n| n.to_str()), me.parent(), peer.path())
    else {
        return false;
    };
    let stamp = dir.join(format!("{name}.sha256"));
    matches!(
        (std::fs::read_to_string(stamp), crate::image::sha256_file(&path)),
        (Ok(expected), Ok(actual)) if actual.eq_ignore_ascii_case(expected.trim())
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;

    fn socket_path(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("cefiro-terminal-identity-{}-{tag}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("s.sock");
        let _ = std::fs::remove_file(&path);
        path
    }

    #[test]
    fn the_same_binary_is_accepted() {
        let path = socket_path("self");
        let l = UnixListener::bind(&path).unwrap();
        let p2 = path.clone();
        let client = std::thread::spawn(move || UnixStream::connect(p2).unwrap());
        let (conn, _) = l.accept().unwrap();
        let _keep = client.join().unwrap();
        assert_eq!(check(&conn), Some(true));
        assert!(crate::bridge::authorized_peer(&conn));
        let peer = Code::peer(&conn).unwrap();
        assert_eq!(
            peer.path().and_then(|p| std::fs::canonicalize(p).ok()),
            std::env::current_exe().and_then(std::fs::canonicalize).ok()
        );
        // A team requirement is not met by an ad hoc test binary.
        let team = Requirement::parse(
            "identifier \"com.cefiro.terminal\" and anchor apple generic and certificate leaf[subject.OU] = \"ABCDE12345\"",
        )
        .unwrap();
        assert!(!peer.satisfies(&team));
        assert!(Code::current().unwrap().team().is_none());
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn an_unrelated_process_is_rejected() {
        let path = socket_path("nc");
        let l = UnixListener::bind(&path).unwrap();
        let mut nc = std::process::Command::new("/usr/bin/nc")
            .arg("-U")
            .arg(&path)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let (conn, _) = l.accept().unwrap();
        // Same user, but not this code.
        assert!(crate::bridge::same_user(&conn));
        assert_eq!(check(&conn), Some(false));
        assert!(!crate::bridge::authorized_peer(&conn));
        // It is Apple's own code: a requirement can tell it apart.
        let peer = Code::peer(&conn).unwrap();
        assert!(peer.satisfies(&Requirement::parse("anchor apple").unwrap()));
        let me = Code::current().unwrap();
        assert!(!me.satisfies(&Requirement::parse("anchor apple").unwrap()));
        let _ = nc.kill();
        let _ = nc.wait();
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn decisions() {
        let e = |satisfies, team_signed, stamp_matches| Evidence {
            satisfies,
            team_signed,
            stamp_matches,
        };
        // Signed release: the same team and identifier, an upgraded build included.
        assert!(decide(e(true, true, false)));
        // Signed release: nothing else, not even a stamped development binary.
        assert!(!decide(e(false, true, true)));
        // Development: the same binary, or the one the daemon was copied from.
        assert!(decide(e(true, false, false)));
        assert!(decide(e(false, false, true)));
        assert!(!decide(e(false, false, false)));
        assert!(Requirement::parse("this is not a requirement").is_none());
    }
}
