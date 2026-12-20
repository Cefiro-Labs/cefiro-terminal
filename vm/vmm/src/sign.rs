//! Virtualization.framework refuses to run unless the process carries the
//! `com.apple.security.virtualization` entitlement. A `cargo build` binary
//! doesn't, so the first time the program copies itself to
//! `~/Library/Application Support/Cefiro Terminal/bin/<name>`, signs the copy ad hoc
//! with the entitlement and re-executes it. Cefiro Terminal.app (scripts/bundle.sh)
//! carries the entitlement itself and runs directly.

use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;

const ENTITLEMENT: &str = "com.apple.security.virtualization";

const PLIST: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>com.apple.security.virtualization</key>
    <true/>
</dict>
</plist>
"#;

const CODESIGN: &str = "/usr/bin/codesign";

fn has_entitlement(exe: &Path) -> bool {
    Command::new(CODESIGN)
        .args(["-d", "--entitlements", "-", "--xml"])
        .arg(exe)
        .output()
        .map(|o| o.status.success() && String::from_utf8_lossy(&o.stdout).contains(ENTITLEMENT))
        .unwrap_or(false)
}

fn verifies(exe: &Path) -> bool {
    Command::new(CODESIGN)
        .args(["--verify", "--strict"])
        .arg(exe)
        .output()
        .is_ok_and(|o| o.status.success())
}

fn signed_copy_dir() -> Result<PathBuf, String> {
    let home = std::env::var_os("HOME").ok_or_else(|| msg!("HOME isn't set"))?;
    Ok(PathBuf::from(home).join("Library/Application Support/Cefiro Terminal/bin"))
}

/// Returns if this process may use Virtualization.framework; otherwise
/// replaces it with a signed copy (never returns in that case).
pub fn ensure_entitled(name: &str) -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    if has_entitlement(&exe) {
        return Ok(());
    }
    if std::env::var_os("CEFIRO_TERMINAL_VM_RESIGNED").is_some() {
        return Err(msg!("the signed copy still lacks the virtualization entitlement"));
    }
    let dir = signed_copy_dir()?;
    crate::daemon::ensure_private_dir(&dir)?;
    let copy = dir.join(name);
    let stamp = dir.join(format!("{name}.sha256"));
    let exe_sha = crate::image::sha256_file(&exe).map_err(|e| e.to_string())?;

    // Reuse the existing signed copy only if its SHA-256 stamp, entitlement, and signature all verify.
    let reusable = copy.is_file()
        && std::fs::read_to_string(&stamp).is_ok_and(|s| s.trim() == exe_sha)
        && has_entitlement(&copy)
        && verifies(&copy);
    if !reusable {
        let pid = std::process::id();
        let plist = dir.join(format!("{name}.entitlements.{pid}"));
        let tmp = dir.join(format!("{name}.new.{pid}"));
        let stamp_tmp = dir.join(format!("{name}.sha256.{pid}"));
        let sign_res = (|| -> Result<(), String> {
            std::fs::write(&plist, PLIST).map_err(|e| e.to_string())?;
            std::fs::copy(&exe, &tmp).map_err(|e| format!("{}: {e}", tmp.display()))?;
            let out = Command::new(CODESIGN)
                .args(["--force", "--sign", "-", "--entitlements"])
                .arg(&plist)
                .arg(&tmp)
                .output()
                .map_err(|e| format!("codesign: {e}"))?;
            if !out.status.success() {
                return Err(msg!("codesign failed: {}", String::from_utf8_lossy(&out.stderr).trim()));
            }
            std::fs::rename(&tmp, &copy).map_err(|e| e.to_string())?;
            std::fs::write(&stamp_tmp, format!("{exe_sha}\n")).map_err(|e| e.to_string())?;
            let _ = std::fs::rename(&stamp_tmp, &stamp);
            Ok(())
        })();
        let _ = std::fs::remove_file(&plist);
        let _ = std::fs::remove_file(&tmp);
        let _ = std::fs::remove_file(&stamp_tmp);
        sign_res?;
        let signed = msg!("signed with the virtualization entitlement in {}", copy.display());
        eprintln!("cefiro-terminal-vmm: {signed}");
    }
    let err = Command::new(&copy)
        .args(std::env::args_os().skip(1))
        .env("CEFIRO_TERMINAL_VM_RESIGNED", "1")
        .exec();
    Err(msg!("can't run {}: {err}", copy.display()))
}
