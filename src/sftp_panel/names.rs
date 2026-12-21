//! Where the files of a remote folder go on the Mac. Names that differ on the
//! server can be the same file here: APFS ignores case (unless the volume is
//! case-sensitive) and how accents are composed. Every clash is settled before
//! anything is written: the first one keeps its name, the others get a free one.
//! Also the mark macOS puts on downloaded files.
use super::*;
use core_foundation::base::TCFType;
use core_foundation::string::CFString;
use std::collections::{HashMap, HashSet};

/// Something to download: `remote`, to `local` (a folder merges into it).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DownloadJob {
    pub remote: String,
    pub local: PathBuf,
    pub size: u64,
    pub is_dir: bool,
}

/// Everything under a remote folder.
#[derive(Default)]
pub(super) struct RemoteTree {
    /// Relative paths, parents first; "" is the folder itself.
    pub dirs: Vec<String>,
    /// Path, relative path and size of the regular files.
    pub files: Vec<(String, String, u64)>,
    pub symlinks: Vec<String>,
    /// FIFOs, sockets and devices.
    pub specials: Vec<String>,
    /// Folders that couldn't be listed (relative path, why). Also in `dirs`.
    pub unread: Vec<(String, String)>,
}

/// A [`RemoteTree`] with a place on the Mac for each folder and file.
#[derive(Default)]
pub(super) struct LocalPlan {
    /// Relative remote path and local path, parents first.
    pub dirs: Vec<(String, PathBuf)>,
    pub files: Vec<DownloadJob>,
    /// Those that couldn't keep their name: relative remote path, new name.
    pub renamed: Vec<(String, String)>,
}

/// What makes two names the same file for the file system.
pub(super) fn name_key(name: &str, ignore_case: bool) -> String {
    if name.is_ascii() {
        return if ignore_case {
            name.to_ascii_lowercase()
        } else {
            name.to_owned()
        };
    }
    type Ref = *const std::ffi::c_void;
    unsafe extern "C" {
        fn CFStringCreateMutableCopy(alloc: Ref, max: isize, s: Ref) -> Ref;
        fn CFStringNormalize(s: Ref, form: isize);
        fn CFStringFold(s: Ref, flags: usize, locale: Ref);
    }
    const FORM_D: isize = 0;
    const CASE_INSENSITIVE: usize = 1;
    let original = CFString::new(name);
    // SAFETY: a mutable copy of a valid string, owned (and released) by
    // `key`; the calls only change its contents.
    unsafe {
        let copy = CFStringCreateMutableCopy(std::ptr::null(), 0, original.as_concrete_TypeRef().cast());
        if copy.is_null() {
            return name.to_lowercase();
        }
        CFStringNormalize(copy, FORM_D);
        if ignore_case {
            CFStringFold(copy, CASE_INSENSITIVE, std::ptr::null());
            CFStringNormalize(copy, FORM_D);
        }
        CFString::wrap_under_create_rule(copy.cast()).to_string()
    }
}

/// Whether the volume `path` is (or will be) on takes "A" and "a" for the same.
pub(super) fn ignores_case(path: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt;
    let there = path.ancestors().find(|p| p.exists()).unwrap_or(path);
    let Ok(c) = std::ffi::CString::new(there.as_os_str().as_bytes()) else {
        return true;
    };
    // SAFETY: a NUL-terminated path that outlives the call.
    unsafe { libc::pathconf(c.as_ptr(), libc::_PC_CASE_SENSITIVE) != 1 }
}

/// "a.txt" → "a (1).txt".
pub(super) fn numbered(name: &str, i: usize) -> String {
    let p = Path::new(name);
    let stem = p.file_stem().map(|s| s.to_string_lossy()).unwrap_or_default();
    let ext = p
        .extension()
        .map(|e| format!(".{}", e.to_string_lossy()))
        .unwrap_or_default();
    format!("{stem} ({i}){ext}")
}

/// A name in `dir` for each of `names` (sorted), no two the same file. The
/// new ones don't take a file that is already there either.
fn assign(names: &[&str], dir: &Path, ignore_case: bool) -> Vec<String> {
    let mut used = HashSet::new();
    let own: Vec<Option<String>> = names
        .iter()
        .map(|n| {
            let local = local_name(n);
            used.insert(name_key(&local, ignore_case)).then(|| local.into_owned())
        })
        .collect();
    let mut rename = |n: &str| {
        let local = local_name(n);
        (1..)
            .map(|i| numbered(&local, i))
            .find(|c| dir.join(c).symlink_metadata().is_err() && used.insert(name_key(c, ignore_case)))
            .unwrap_or_default()
    };
    names
        .iter()
        .zip(own)
        .map(|(n, own)| own.unwrap_or_else(|| rename(n)))
        .collect()
}

/// Lay `tree` out under `root`.
pub(super) fn plan(tree: &RemoteTree, root: &Path) -> LocalPlan {
    let ignore_case = ignores_case(root);
    let split = |rel: &str| match rel.rsplit_once('/') {
        Some((dir, name)) => (dir.to_owned(), name.to_owned()),
        None => (String::new(), rel.to_owned()),
    };
    // What each folder holds: name and which entry it is.
    enum Item {
        Dir(usize),
        File(usize),
    }
    let mut inside: HashMap<String, Vec<(String, Item)>> = HashMap::new();
    for (i, rel) in tree.dirs.iter().enumerate().filter(|(_, d)| !d.is_empty()) {
        let (dir, name) = split(rel);
        inside.entry(dir).or_default().push((name, Item::Dir(i)));
    }
    for (i, (_, rel, _)) in tree.files.iter().enumerate() {
        let (dir, name) = split(rel);
        inside.entry(dir).or_default().push((name, Item::File(i)));
    }
    let mut out = LocalPlan::default();
    let mut places: HashMap<usize, PathBuf> = HashMap::new();
    for (i, rel) in tree.dirs.iter().enumerate() {
        let place = if rel.is_empty() {
            root.to_owned()
        } else {
            match places.remove(&i) {
                Some(p) => p,
                None => continue,
            }
        };
        let mut items = inside.remove(rel).unwrap_or_default();
        // The same names every time, whatever order the server lists them in.
        items.sort_by(|a, b| a.0.cmp(&b.0));
        let names: Vec<&str> = items.iter().map(|(n, _)| n.as_str()).collect();
        for ((name, item), local) in items.iter().zip(assign(&names, &place, ignore_case)) {
            let path = place.join(&local);
            let remote_rel = match item {
                Item::Dir(d) => {
                    places.insert(*d, path);
                    &tree.dirs[*d]
                }
                Item::File(f) => {
                    let (remote, rel, size) = &tree.files[*f];
                    out.files.push(DownloadJob {
                        remote: remote.clone(),
                        local: path,
                        size: *size,
                        is_dir: false,
                    });
                    rel
                }
            };
            if *local_name(name) != *local {
                out.renamed.push((remote_rel.clone(), local));
            }
        }
        out.dirs.push((rel.clone(), place));
    }
    out
}

/// Mark a file as downloaded, like browsers do, so macOS checks a program
/// before running it for the first time. Text files open as usual. Not every
/// volume keeps the mark: a copy without it is still good.
pub(super) fn quarantine(file: &std::fs::File) {
    use std::os::fd::AsRawFd;
    let now = secs(SystemTime::now()).unwrap_or_default();
    // Flags of a browser download, when (hexadecimal), what downloaded it, no event id.
    let value = format!("0081;{now:08x};Cefiro Terminal;");
    // SAFETY: the name is NUL-terminated and the value goes with its length;
    // the descriptor is open while `file` is borrowed.
    unsafe {
        libc::fsetxattr(
            file.as_raw_fd(),
            c"com.apple.quarantine".as_ptr(),
            value.as_ptr().cast(),
            value.len(),
            0,
            0,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[::core::prelude::v1::test]
    fn names_that_clash_get_a_free_one() {
        let root = std::env::temp_dir().join(crate::profiles::new_id("sftp-names"));
        std::fs::create_dir(&root).unwrap();
        // In the way of the first choice for a renamed file.
        std::fs::write(root.join("a (1).txt"), b"mine").unwrap();
        let file = |rel: &str| (format!("/r/{rel}"), rel.to_owned(), 1);
        let tree = RemoteTree {
            dirs: ["", "Docs", "docs", "docs/x"].map(String::from).into(),
            files: [
                "a.txt",
                "A.txt",
                "e\u{301}.md",
                "\u{e9}.md",
                "Docs/one",
                "docs/one",
                "docs/x/two",
            ]
            .map(file)
            .into(),
            ..Default::default()
        };
        assert!(ignores_case(&root), "the test volume");
        let p = plan(&tree, &root);
        let at = |rel: &str| {
            let job = p.files.iter().find(|j| j.remote == format!("/r/{rel}")).unwrap();
            job.local.strip_prefix(&root).unwrap().to_str().unwrap().to_owned()
        };
        assert_eq!((at("A.txt").as_str(), at("a.txt").as_str()), ("A.txt", "a (2).txt"));
        assert_eq!(at("e\u{301}.md"), "e\u{301}.md");
        assert_eq!(at("\u{e9}.md"), "\u{e9} (1).md");
        assert_eq!(at("Docs/one"), "Docs/one");
        assert_eq!(at("docs/one"), "docs (1)/one");
        assert_eq!(at("docs/x/two"), "docs (1)/x/two");
        assert_eq!(p.renamed.len(), 3, "{:?}", p.renamed);
        // On a case-sensitive volume only the composition matters.
        assert_eq!(assign(&["A", "a"], &root, false), ["A", "a"]);
        assert_eq!(
            assign(&["e\u{301}", "\u{e9}"], &root, false),
            ["e\u{301}", "\u{e9} (1)"]
        );
        std::fs::remove_dir_all(root).unwrap();
    }
}
