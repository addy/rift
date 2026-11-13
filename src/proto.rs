//! Messages exchanged on the encrypted control stream, in order:
//!
//! ```text
//! sender   -> receiver  Manifest
//! receiver -> sender    Reply            (accept with resume claims, or decline)
//! sender   -> receiver  Verdict          (which resume claims check out)
//! receiver -> sender    Go               (start, or abort because of a conflict)
//!          ... one encrypted unidirectional stream per file segment ...
//! sender   -> receiver  Done
//! receiver -> sender    Finished
//! ```

use serde::{Deserialize, Serialize};

/// Upper bound for a serialized control message (the manifest dominates).
pub const MAX_MESSAGE: usize = 64 << 20;

/// Files are cut into segments of this size. Each segment travels on its own
/// stream, so a large file uses several streams at once, and each segment is
/// the unit of resume: after an interruption, segments whose BLAKE3 hash
/// already matches are not sent again.
pub const SEGMENT: u64 = 8 << 20;

/// Number of segments of a file. Empty files have one empty segment.
pub fn segment_count(size: u64) -> u32 {
    size.div_ceil(SEGMENT).max(1).try_into().unwrap_or(u32::MAX)
}

/// Byte offset and length of segment `n` of a file of `size` bytes.
pub fn segment_range(size: u64, n: u32) -> (u64, u64) {
    let offset = u64::from(n) * SEGMENT;
    (offset, SEGMENT.min(size.saturating_sub(offset)))
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Manifest {
    pub files: Vec<FileEntry>,
    /// Every directory, so empty ones are recreated too.
    pub dirs: Vec<Vec<String>>,
}

impl Manifest {
    pub fn total_size(&self) -> Option<u64> {
        self.files.iter().try_fold(0u64, |acc, f| acc.checked_add(f.size))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FileEntry {
    /// Path components relative to the receiver's output directory.
    pub path: Vec<String>,
    pub size: u64,
    /// Modification time, seconds since the Unix epoch.
    pub mtime: Option<u64>,
    pub executable: bool,
}

#[derive(Debug, Serialize, Deserialize)]
pub enum Reply {
    Accept { claims: Vec<ResumeClaim> },
    Decline,
}

/// "I already hold segments `0..segments.len()` of file `index`, and these
/// are their BLAKE3 hashes."
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResumeClaim {
    pub index: u32,
    pub segments: Vec<[u8; 32]>,
}

/// One bitmap per claim, in the same order: which of the claimed segments are
/// byte-for-byte what the sender has?
#[derive(Debug, Serialize, Deserialize)]
pub struct Verdict {
    pub accepted: Vec<Vec<bool>>,
}

#[derive(Debug, Serialize, Deserialize)]
pub enum Go {
    Start,
    Abort,
}

/// First record on every data stream.
#[derive(Debug, Serialize, Deserialize)]
pub struct FileHeader {
    pub index: u32,
    pub segment: u32,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Done;

#[derive(Debug, Serialize, Deserialize)]
pub struct Finished;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn segments_cover_files_exactly() {
        assert_eq!(segment_count(0), 1);
        assert_eq!(segment_range(0, 0), (0, 0));
        assert_eq!(segment_count(1), 1);
        assert_eq!(segment_count(SEGMENT), 1);
        assert_eq!(segment_count(SEGMENT + 1), 2);
        assert_eq!(segment_range(SEGMENT + 1, 1), (SEGMENT, 1));
        for size in [1, SEGMENT - 1, SEGMENT, 3 * SEGMENT, 3 * SEGMENT + 12345] {
            let mut next = 0;
            for n in 0..segment_count(size) {
                let (offset, len) = segment_range(size, n);
                assert_eq!(offset, next);
                assert!(len > 0 && len <= SEGMENT);
                next += len;
            }
            assert_eq!(next, size);
        }
    }
}
