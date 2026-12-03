//! Read-only view of a job's workspace for the dashboard: a bounded file list
//! and single-file reads that cannot leave the workspace.

use std::io::Read;
use std::path::{Component, Path, PathBuf};

use serde::Serialize;

const SKIP_DIRS: &[&str] = &[".git", "node_modules", "target", "__pycache__", ".venv"];
const MAX_ENTRIES: usize = 2_000;
const MAX_DEPTH: usize = 8;
const MAX_FILE_BYTES: u64 = 512 * 1024;
const HEX_PREVIEW_BYTES: usize = 2_048;
/// The largest file the page can fetch whole (to show an image or a PDF, or
/// to save a file).
pub const MAX_RAW_BYTES: u64 = 25 * 1024 * 1024;

#[derive(Serialize, Debug)]
pub struct Entry {
    pub path: String,
    pub dir: bool,
    pub size: u64,
}

#[derive(Serialize, Debug)]
pub struct Listing {
    pub entries: Vec<Entry>,
    pub truncated: bool,
}

#[derive(Serialize, Debug)]
pub struct FileBody {
    pub path: String,
    pub size: u64,
    pub truncated: bool,
    pub binary: bool,
    pub content: String,
    /// First bytes as hex, for a binary file only.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub head_hex: Option<String>,
}

#[derive(Debug, PartialEq)]
pub enum ReadError {
    BadPath,
    NotFound,
    NotAFile,
    TooLarge,
}

/// Files and folders under `root`, symlinks skipped (never followed).
pub fn list(root: &Path) -> Listing {
    let mut entries = Vec::new();
    let mut stack = vec![(root.to_path_buf(), 0usize)];
    while let Some((dir, depth)) = stack.pop() {
        let Ok(read) = std::fs::read_dir(&dir) else { continue };
        let mut children: Vec<_> = read.flatten().collect();
        children.sort_by_key(|c| c.file_name());
        for child in children {
            let path = child.path();
            let Ok(meta) = path.symlink_metadata() else { continue };
            if meta.file_type().is_symlink() {
                continue;
            }
            let Ok(rel) = path.strip_prefix(root) else { continue };
            let rel = rel.to_string_lossy().replace('\\', "/");
            if meta.is_dir() {
                let name = child.file_name();
                // The host's data folder, and the engine's own per-project folder
                // (its name is fixed in the copied engine, not taken from the identity).
                if SKIP_DIRS.iter().any(|s| name == *s)
                    || name == cn_core::identity::identity().project_dir
                    || name == cn_core::neurova_dir::NEUROVA_DIR_NAME
                {
                    continue;
                }
                entries.push(Entry { path: rel, dir: true, size: 0 });
                if depth + 1 < MAX_DEPTH {
                    stack.push((path, depth + 1));
                }
            } else if meta.is_file() {
                entries.push(Entry { path: rel, dir: false, size: meta.len() });
            }
            if entries.len() >= MAX_ENTRIES {
                return Listing { entries, truncated: true };
            }
        }
    }
    Listing { entries, truncated: false }
}

/// A file under `root`, by a relative path. Absolute paths, `..` and symlinks
/// that resolve outside `root` are refused.
fn resolve(root: &Path, rel: &str) -> Result<(PathBuf, std::fs::Metadata), ReadError> {
    let rel_path = Path::new(rel);
    if rel.is_empty() || !rel_path.components().all(|c| matches!(c, Component::Normal(_))) {
        return Err(ReadError::BadPath);
    }
    let root = root.canonicalize().map_err(|_| ReadError::NotFound)?;
    let full = root.join(rel_path).canonicalize().map_err(|_| ReadError::NotFound)?;
    if !full.starts_with(&root) {
        return Err(ReadError::NotFound);
    }
    let meta = full.metadata().map_err(|_| ReadError::NotFound)?;
    if !meta.is_file() {
        return Err(ReadError::NotAFile);
    }
    Ok((full, meta))
}

/// A file's bytes, whole, for the page to show (an image, a PDF) or save.
/// Files over [`MAX_RAW_BYTES`] are refused rather than cut.
pub fn read_raw(root: &Path, rel: &str) -> Result<Vec<u8>, ReadError> {
    let (full, meta) = resolve(root, rel)?;
    if meta.len() > MAX_RAW_BYTES {
        return Err(ReadError::TooLarge);
    }
    std::fs::read(&full).map_err(|_| ReadError::NotFound)
}

/// One file under `root`, by a relative path: text, or the first bytes of a
/// binary as hex.
pub fn read(root: &Path, rel: &str) -> Result<FileBody, ReadError> {
    let (full, meta) = resolve(root, rel)?;
    let mut bytes = Vec::new();
    std::fs::File::open(&full)
        .and_then(|f| f.take(MAX_FILE_BYTES).read_to_end(&mut bytes))
        .map_err(|_| ReadError::NotFound)?;
    let binary = bytes.iter().take(8_192).any(|b| *b == 0);
    let (content, head_hex) = if binary {
        (String::new(), Some(hex::encode(&bytes[..bytes.len().min(HEX_PREVIEW_BYTES)])))
    } else {
        (String::from_utf8_lossy(&bytes).into_owned(), None)
    };
    Ok(FileBody {
        path: rel.replace('\\', "/"),
        size: meta.len(),
        truncated: meta.len() > MAX_FILE_BYTES,
        binary,
        content,
        head_hex,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn workspace() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("src")).unwrap();
        std::fs::create_dir_all(dir.path().join(".git")).unwrap();
        std::fs::create_dir_all(dir.path().join(cn_core::neurova_dir::NEUROVA_DIR_NAME).join("versions")).unwrap();
        std::fs::write(dir.path().join("src/main.rs"), "fn main() {}").unwrap();
        std::fs::write(dir.path().join("app.bin"), [0x7f, b'E', b'L', b'F', 0, 1]).unwrap();
        dir
    }

    #[test]
    fn the_list_skips_tooling_folders() {
        let dir = workspace();
        let listing = list(dir.path());
        let paths: Vec<_> = listing.entries.iter().map(|e| e.path.as_str()).collect();
        assert!(paths.contains(&"src") && paths.contains(&"src/main.rs") && paths.contains(&"app.bin"));
        assert!(!paths.iter().any(|p| p.starts_with(".git")));
        assert!(!paths.iter().any(|p| p.starts_with(cn_core::neurova_dir::NEUROVA_DIR_NAME)), "{paths:?}");
    }

    #[test]
    fn a_file_is_read_as_text_or_hex() {
        let dir = workspace();
        let text = read(dir.path(), "src/main.rs").unwrap();
        assert_eq!(text.content, "fn main() {}");
        assert!(!text.binary);
        let bin = read(dir.path(), "app.bin").unwrap();
        assert!(bin.binary && bin.content.is_empty());
        assert_eq!(bin.head_hex.as_deref(), Some("7f454c460001"));
    }

    #[test]
    fn a_path_cannot_leave_the_workspace() {
        let dir = workspace();
        for bad in ["", "../x", "src/../../x", "/etc/passwd"] {
            assert_eq!(read(dir.path(), bad).unwrap_err(), ReadError::BadPath, "{bad}");
        }
        assert_eq!(read(dir.path(), "src").unwrap_err(), ReadError::NotAFile);
        assert_eq!(read(dir.path(), "missing.txt").unwrap_err(), ReadError::NotFound);
        for bad in ["", "../x", "src/../../x", "/etc/passwd"] {
            assert_eq!(read_raw(dir.path(), bad).unwrap_err(), ReadError::BadPath, "{bad}");
        }
    }

    #[test]
    fn a_raw_read_returns_the_whole_file() {
        let dir = workspace();
        assert_eq!(read_raw(dir.path(), "app.bin").unwrap(), vec![0x7f, b'E', b'L', b'F', 0, 1]);
        assert_eq!(read_raw(dir.path(), "src").unwrap_err(), ReadError::NotAFile);
        let big = std::fs::File::create(dir.path().join("big.bin")).unwrap();
        big.set_len(MAX_RAW_BYTES + 1).unwrap();
        assert_eq!(read_raw(dir.path(), "big.bin").unwrap_err(), ReadError::TooLarge);
    }

    #[cfg(unix)]
    #[test]
    fn a_symlink_out_of_the_workspace_is_refused() {
        let dir = workspace();
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("secret"), "s").unwrap();
        std::os::unix::fs::symlink(outside.path().join("secret"), dir.path().join("link")).unwrap();
        assert_eq!(read(dir.path(), "link").unwrap_err(), ReadError::NotFound);
        assert_eq!(read_raw(dir.path(), "link").unwrap_err(), ReadError::NotFound);
        assert!(!list(dir.path()).entries.iter().any(|e| e.path == "link"));
    }
}
