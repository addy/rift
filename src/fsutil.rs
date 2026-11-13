//! Filesystem helpers: building the manifest, validating untrusted paths,
//! and hashing file prefixes for resume.

use std::{
    collections::HashSet,
    fs::{self, File},
    io::{self, Read},
    path::{Path, PathBuf},
    time::UNIX_EPOCH,
};

use anyhow::{Context, Result, anyhow, bail};
use walkdir::WalkDir;

use crate::proto::{FileEntry, Manifest, SEGMENT, segment_count, segment_range};

/// Suffix of in-progress files on the receiving side.
pub const PART_SUFFIX: &str = ".rift-part";
const MAX_DEPTH: usize = 64;
const MAX_COMPONENT_BYTES: usize = 255;

/// Result of scanning what the user asked to send.
pub struct Scan {
    pub manifest: Manifest,
    /// Local path of each manifest file, same order.
    pub sources: Vec<PathBuf>,
    /// Symlinks and special files that were left out.
    pub skipped: usize,
}

/// Checks one path component. Used on our own names when sending and, more
/// importantly, on everything a peer tells us to create when receiving.
pub fn validate_component(c: &str) -> Result<()> {
    if c.is_empty() || c == "." || c == ".." {
        bail!("invalid path component {c:?}");
    }
    if c.len() > MAX_COMPONENT_BYTES {
        bail!("path component too long");
    }
    if c.chars().any(|ch| ch == '/' || ch == '\\' || ch == '\0' || ch.is_control()) {
        bail!("path component {c:?} contains a forbidden character");
    }
    if cfg!(windows) && (c.contains(':') || c.ends_with('.') || c.ends_with(' ')) {
        bail!("path component {c:?} is not valid on Windows");
    }
    if c.ends_with(PART_SUFFIX) {
        bail!("names ending in {PART_SUFFIX} are reserved");
    }
    Ok(())
}

fn validate_path(path: &[String]) -> Result<()> {
    if path.is_empty() || path.len() > MAX_DEPTH {
        bail!("invalid path depth");
    }
    path.iter().try_for_each(|c| validate_component(c))
}

/// Validates a manifest received from the peer.
pub fn validate_manifest(m: &Manifest) -> Result<()> {
    if m.files.len() > u32::MAX as usize {
        bail!("too many files");
    }
    m.total_size().ok_or_else(|| anyhow!("total size overflows"))?;
    let mut seen: HashSet<&[String]> = HashSet::new();
    for path in m.dirs.iter().chain(m.files.iter().map(|f| &f.path)) {
        validate_path(path)?;
        if !seen.insert(path.as_slice()) {
            bail!("duplicate path in manifest: {}", path.join("/"));
        }
    }
    Ok(())
}

fn utf8_name(p: &Path) -> Result<String> {
    let name = p
        .file_name()
        .ok_or_else(|| anyhow!("{} has no file name", p.display()))?
        .to_str()
        .ok_or_else(|| anyhow!("{} has a name that is not valid UTF-8, which is not supported", p.display()))?
        .to_owned();
    validate_component(&name).with_context(|| format!("cannot send {}", p.display()))?;
    Ok(name)
}

fn entry(path: Vec<String>, meta: &fs::Metadata) -> FileEntry {
    #[cfg(unix)]
    let executable = {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    };
    #[cfg(not(unix))]
    let executable = false;
    FileEntry {
        path,
        size: meta.len(),
        mtime: meta.modified().ok().and_then(|t| t.duration_since(UNIX_EPOCH).ok()).map(|d| d.as_secs()),
        executable,
    }
}

/// Walks the given files and directories and builds the manifest.
pub fn scan(inputs: &[PathBuf]) -> Result<Scan> {
    let mut files = Vec::new();
    let mut dirs = Vec::new();
    let mut sources = Vec::new();
    let mut skipped = 0;
    let mut top_names = HashSet::new();

    for input in inputs {
        // Canonicalize so that "." or "dir/.." still yield a real name.
        let root = fs::canonicalize(input).with_context(|| format!("cannot read {}", input.display()))?;
        let meta = fs::metadata(&root)?;
        let name = utf8_name(&root)?;
        if !top_names.insert(name.clone()) {
            bail!("two of the given paths are both named {name:?}");
        }
        if meta.is_file() {
            files.push(entry(vec![name], &meta));
            sources.push(root);
            continue;
        }
        if !meta.is_dir() {
            bail!("{} is neither a file nor a directory", input.display());
        }
        dirs.push(vec![name.clone()]);
        for item in WalkDir::new(&root).min_depth(1).follow_links(false).sort_by_file_name() {
            let item = item?;
            let rel = item.path().strip_prefix(&root).expect("walkdir yields paths under the root");
            let mut path = vec![name.clone()];
            for comp in rel.components() {
                path.push(utf8_name(Path::new(comp.as_os_str()))?);
            }
            let ft = item.file_type();
            if ft.is_dir() {
                dirs.push(path);
            } else if ft.is_file() {
                files.push(entry(path, &item.metadata()?));
                sources.push(item.into_path());
            } else {
                // Symlinks, sockets, devices: never followed, never recreated.
                skipped += 1;
            }
        }
    }
    if files.is_empty() && dirs.is_empty() {
        bail!("nothing to send");
    }
    let manifest = Manifest { files, dirs };
    validate_manifest(&manifest)?;
    Ok(Scan { manifest, sources, skipped })
}

/// Joins untrusted, already validated components onto `root`, refusing to
/// pass through anything that is not a real directory (e.g. a symlink that
/// would redirect the write elsewhere). Creates missing parent directories.
pub fn prepare_dest(root: &Path, path: &[String], is_dir: bool) -> Result<PathBuf> {
    validate_path(path)?;
    let mut cur = root.to_path_buf();
    let dirs = if is_dir { path } else { &path[..path.len() - 1] };
    for comp in dirs {
        cur.push(comp);
        match fs::symlink_metadata(&cur) {
            Ok(m) if m.file_type().is_dir() => {}
            Ok(_) => bail!("{} exists and is not a directory", cur.display()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                fs::create_dir(&cur).with_context(|| format!("cannot create {}", cur.display()))?
            }
            Err(e) => return Err(e).with_context(|| format!("cannot access {}", cur.display())),
        }
    }
    if !is_dir {
        cur.push(&path[path.len() - 1]);
    }
    Ok(cur)
}

/// Where the destination of a file would be, without touching the disk.
pub fn dest_path(root: &Path, path: &[String]) -> PathBuf {
    path.iter().fold(root.to_path_buf(), |mut p, c| {
        p.push(c);
        p
    })
}

pub fn part_path(dest: &Path) -> PathBuf {
    let mut s = dest.as_os_str().to_owned();
    s.push(PART_SUFFIX);
    PathBuf::from(s)
}

/// Length of `path` if it is a regular file (not a symlink), else `None`.
pub fn regular_len(path: &Path) -> Result<Option<u64>> {
    match fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_file() => Ok(Some(m.len())),
        Ok(_) => bail!("{} exists and is not a regular file", path.display()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("cannot access {}", path.display())),
    }
}

/// BLAKE3 hashes of segments `0..count` of a file whose full size is `size`,
/// each hashed on all cores.
///
/// Fails if the file is too short to contain those segments.
pub fn hash_segments(path: &Path, size: u64, count: u32) -> Result<Vec<[u8; 32]>> {
    let mut file = File::open(path).with_context(|| format!("cannot open {}", path.display()))?;
    let mut buf = vec![0u8; SEGMENT.min(size) as usize];
    let mut hashes = Vec::with_capacity(count as usize);
    for n in 0..count {
        let (_, len) = segment_range(size, n);
        let chunk = &mut buf[..len as usize];
        file.read_exact(chunk).with_context(|| format!("{} is shorter than expected", path.display()))?;
        hashes.push(*blake3::Hasher::new().update_rayon(chunk).finalize().as_bytes());
    }
    Ok(hashes)
}

/// How many leading segments of a file of `size` bytes fit entirely into the
/// first `available` bytes.
pub fn whole_segments(size: u64, available: u64) -> u32 {
    if available >= size { segment_count(size) } else { (available / SEGMENT) as u32 }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("rift-fsutil-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn file(path: &[&str]) -> FileEntry {
        FileEntry {
            path: path.iter().map(|s| s.to_string()).collect(),
            size: 1,
            mtime: None,
            executable: false,
        }
    }

    #[test]
    fn rejects_traversal_and_separators() {
        for bad in ["", ".", "..", "a/b", "a\\b", "a\0b", "x.rift-part", "line\nbreak"] {
            assert!(validate_component(bad).is_err(), "{bad:?} was accepted");
        }
        for ok in ["a", "..a", "a..", "héllo wörld.txt", ".hidden", "~"] {
            assert!(validate_component(ok).is_ok(), "{ok:?} was rejected");
        }
    }

    #[test]
    fn manifest_validation() {
        let ok = Manifest { files: vec![file(&["d", "a"]), file(&["b"])], dirs: vec![vec!["d".into()]] };
        assert!(validate_manifest(&ok).is_ok());

        let traversal = Manifest { files: vec![file(&["..", "etc", "passwd"])], dirs: vec![] };
        assert!(validate_manifest(&traversal).is_err());

        let absolute = Manifest { files: vec![file(&["/etc/passwd"])], dirs: vec![] };
        assert!(validate_manifest(&absolute).is_err());

        let empty_path = Manifest { files: vec![file(&[])], dirs: vec![] };
        assert!(validate_manifest(&empty_path).is_err());

        let dup = Manifest { files: vec![file(&["a"]), file(&["a"])], dirs: vec![] };
        assert!(validate_manifest(&dup).is_err());

        let mut overflow = Manifest { files: vec![file(&["a"]), file(&["b"])], dirs: vec![] };
        overflow.files[0].size = u64::MAX;
        assert!(validate_manifest(&overflow).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn does_not_write_through_symlinks() {
        let d = tmp("symlink");
        let outside = d.join("outside");
        let root = d.join("root");
        fs::create_dir_all(&outside).unwrap();
        fs::create_dir_all(&root).unwrap();
        std::os::unix::fs::symlink(&outside, root.join("link")).unwrap();

        let path = vec!["link".to_string(), "evil.txt".to_string()];
        assert!(prepare_dest(&root, &path, false).is_err());
        assert!(fs::read_dir(&outside).unwrap().next().is_none());

        // A symlink at the final position is also refused.
        std::os::unix::fs::symlink(outside.join("target"), root.join("f")).unwrap();
        assert!(regular_len(&root.join("f")).is_err());
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn scan_builds_relative_paths_and_skips_symlinks() {
        let d = tmp("scan");
        let top = d.join("album");
        fs::create_dir_all(top.join("sub/empty")).unwrap();
        fs::write(top.join("a.txt"), b"aaa").unwrap();
        fs::write(top.join("sub/b.bin"), b"bbbbb").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink("/etc/passwd", top.join("sub/link")).unwrap();
        fs::write(d.join("solo.txt"), b"s").unwrap();

        let scan = scan(&[top.clone(), d.join("solo.txt")]).unwrap();
        let paths: Vec<String> = scan.manifest.files.iter().map(|f| f.path.join("/")).collect();
        assert_eq!(paths, ["album/a.txt", "album/sub/b.bin", "solo.txt"]);
        assert_eq!(scan.manifest.files[1].size, 5);
        let dirs: Vec<String> = scan.manifest.dirs.iter().map(|p| p.join("/")).collect();
        assert_eq!(dirs, ["album", "album/sub", "album/sub/empty"]);
        assert_eq!(scan.sources.len(), 3);
        #[cfg(unix)]
        assert_eq!(scan.skipped, 1);

        assert!(super::scan(&[top.clone(), top]).is_err());
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn segment_hashes() {
        let d = tmp("hash");
        let p = d.join("f");
        let size = 2 * SEGMENT + 1000;
        let data: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
        fs::write(&p, &data).unwrap();

        let all = hash_segments(&p, size, 3).unwrap();
        assert_eq!(all[0], *blake3::hash(&data[..SEGMENT as usize]).as_bytes());
        assert_eq!(all[2], *blake3::hash(&data[2 * SEGMENT as usize..]).as_bytes());
        // A file holding only part of the data cannot vouch for later segments.
        fs::write(&p, &data[..(SEGMENT + 5) as usize]).unwrap();
        assert_eq!(hash_segments(&p, size, 1).unwrap(), all[..1]);
        assert!(hash_segments(&p, size, 2).is_err());

        assert_eq!(whole_segments(size, 0), 0);
        assert_eq!(whole_segments(size, SEGMENT - 1), 0);
        assert_eq!(whole_segments(size, SEGMENT + 5), 1);
        assert_eq!(whole_segments(size, size - 1), 2);
        assert_eq!(whole_segments(size, size), 3);
        assert_eq!(whole_segments(size, size + 99), 3);
        assert_eq!(whole_segments(10, 10), 1);
        fs::remove_dir_all(&d).unwrap();
    }
}
