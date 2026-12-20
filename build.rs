//! Downloads (with SHA-256 verification) and statically links the prebuilt
//! universal macOS `libghostty-vt` XCFramework, unless `LIBGHOSTTY_VT_DIR`
//! points at a local copy. Builds the native notification delegate.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

const VERSION: &str = "1.0.2";
const URL: &str = "https://release.files.ghostty.org/libghostty-vt/1.0.2/ghostty-vt-1.0.2.xcframework.zip";
const SHA256: &str = "15477209ce86ad1c944f217e925c84acf796ecc51aba7a935aaa1a7769890bd6";
const LIB_SHA256: &str = "fcbb29db7655373cad6460c0fcc7eec4d5a0b08b396708b4cab3da0aea2c6c5f";

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-env-changed=LIBGHOSTTY_VT_DIR");

    println!("cargo:rerun-if-changed=src/notifications.m");
    cc::Build::new()
        .file("src/notifications.m")
        .flag("-fobjc-arc")
        .flag("-fblocks")
        .compile("notifications");
    println!("cargo:rustc-link-lib=framework=UserNotifications");
    println!("cargo:rustc-link-lib=framework=Foundation");
    let lib_dir = find_or_fetch_lib();
    println!("cargo:rustc-link-search=native={}", lib_dir.display());
    println!("cargo:rustc-link-lib=static=ghostty-vt");
}

fn find_or_fetch_lib() -> PathBuf {
    if let Ok(dir) = env::var("LIBGHOSTTY_VT_DIR") {
        let base = PathBuf::from(&dir);
        for candidate in [
            base.clone(),
            base.join("macos-arm64_x86_64"),
            base.join("ghostty-vt.xcframework/macos-arm64_x86_64"),
        ] {
            if candidate.join("libghostty-vt.a").is_file() {
                return candidate;
            }
        }
        panic!("LIBGHOSTTY_VT_DIR={dir} does not contain libghostty-vt.a");
    }

    let cache_root = cache_dir().join(format!("libghostty-vt-{VERSION}"));
    let final_dir = cache_root.join("ghostty-vt.xcframework/macos-arm64_x86_64");
    let final_lib = final_dir.join("libghostty-vt.a");
    if final_lib.is_file() && sha256_matches(&final_lib, LIB_SHA256) {
        return final_dir;
    }

    fs::create_dir_all(&cache_root).expect("create libghostty-vt cache directory");
    let pid = std::process::id();
    let zip_path = cache_root.join(format!("download-{pid}.zip"));
    let unpack_dir = cache_root.join(format!("unpack-{pid}"));

    let mut curl = Command::new("/usr/bin/curl");
    // `-q` must come first so `~/.curlrc` cannot alter TLS/proxy behavior.
    curl.args([
        "-q",
        "-fsSL",
        "--proto",
        "=https",
        "--proto-redir",
        "=https",
        "--connect-timeout",
        "30",
        "--max-time",
        "300",
        "--retry",
        "3",
        "-o",
    ])
    .arg(&zip_path)
    .arg("--")
    .arg(URL);
    for var in [
        "CURL_CA_BUNDLE",
        "SSL_CERT_FILE",
        "SSL_CERT_DIR",
        "CURL_SSL_BACKEND",
        "CURL_HOME",
    ] {
        curl.env_remove(var);
    }
    let status = curl.status().expect("run /usr/bin/curl to download libghostty-vt");
    assert!(status.success(), "failed to download {URL}");

    verify_sha256(&zip_path, SHA256);

    let _ = fs::remove_dir_all(&unpack_dir);
    fs::create_dir_all(&unpack_dir).expect("create unpack dir");
    let status = Command::new("/usr/bin/unzip")
        .args(["-q", "-o"])
        .arg(&zip_path)
        .arg("-d")
        .arg(&unpack_dir)
        .status()
        .expect("run /usr/bin/unzip on libghostty-vt archive");
    let _ = fs::remove_file(&zip_path);
    assert!(status.success(), "failed to unzip libghostty-vt archive");

    let extracted = unpack_dir.join("ghostty-vt.xcframework");
    let extracted_lib = extracted.join("macos-arm64_x86_64/libghostty-vt.a");
    verify_sha256(&extracted_lib, LIB_SHA256);
    let target = cache_root.join("ghostty-vt.xcframework");
    // Rename-first avoids racing concurrent builds with `remove_dir_all(&target)`.
    if fs::rename(&extracted, &target).is_err() && !sha256_matches(&final_lib, LIB_SHA256) {
        let stale = cache_root.join(format!("stale-{pid}"));
        let _ = fs::remove_dir_all(&stale);
        let _ = fs::rename(&target, &stale);
        let moved = fs::rename(&extracted, &target).is_ok();
        let _ = fs::remove_dir_all(&stale);
        if !moved && !sha256_matches(&final_lib, LIB_SHA256) {
            panic!(
                "failed to move extracted ghostty-vt.xcframework into {}",
                target.display()
            );
        }
    }
    let _ = fs::remove_dir_all(&unpack_dir);

    assert!(
        final_lib.is_file() && sha256_matches(&final_lib, LIB_SHA256),
        "libghostty-vt.a missing or corrupt after extraction in {}",
        final_dir.display()
    );
    final_dir
}

fn cache_dir() -> PathBuf {
    if let Some(home) = env::var_os("HOME").filter(|h| !h.is_empty()) {
        let dir = PathBuf::from(home).join("Library/Caches/Cefiro Terminal");
        if fs::create_dir_all(&dir).is_ok() {
            return dir;
        }
    }
    PathBuf::from(env::var_os("OUT_DIR").expect("OUT_DIR"))
}

fn sha256_of(path: &Path) -> String {
    let out = Command::new("/usr/bin/shasum")
        .args(["-a", "256"])
        .arg(path)
        .output()
        .expect("run /usr/bin/shasum");
    assert!(out.status.success(), "shasum failed");
    String::from_utf8_lossy(&out.stdout)
        .split_whitespace()
        .next()
        .unwrap_or("")
        .to_string()
}

fn sha256_matches(path: &Path, expected: &str) -> bool {
    path.is_file() && sha256_of(path) == expected
}

fn verify_sha256(path: &Path, expected: &str) {
    let actual = sha256_of(path);
    if actual != expected {
        let _ = fs::remove_file(path);
        panic!("SHA-256 mismatch for libghostty-vt: expected {expected}, got {actual}");
    }
}
