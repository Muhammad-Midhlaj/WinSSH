//! Captured output files (`docs/PROTOCOL.md` 15.9): `audit\capture\<YYYYMMDD>-<req_id>.stdout`
//! and `.stderr`, written as the bytes arrive, capped at `max_output_bytes` per channel, opened
//! append-only like the log. Not part of the hash chain; the `result` record names them in
//! `output.capture_paths` and attests them with the stream hashes.

use std::fs::File;
use std::io::Write;
use std::path::{Path, PathBuf};

use wrap_proto::ids::RequestId;
use wrap_proto::messages::Channel;

use super::file::open_append;
use super::AuditError;
use crate::output::ByteSink;

/// Name of the capture subdirectory of the audit directory (15.9).
pub const CAPTURE_DIR: &str = "capture";

/// The capture files of one `execute` (15.9). Plugs into `output::JobOutput::add_sink`, which
/// hands it exactly the retained bytes; it also enforces its own cap.
pub struct CaptureWriter {
    files: [Option<File>; 2],
    paths: [PathBuf; 2],
    written: [u64; 2],
    cap: u64,
}

impl std::fmt::Debug for CaptureWriter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CaptureWriter")
            .field("paths", &self.paths)
            .field("written", &self.written)
            .finish()
    }
}

fn index(ch: Channel) -> usize {
    match ch {
        Channel::Stdout => 0,
        Channel::Stderr => 1,
    }
}

impl CaptureWriter {
    /// Creates (or reopens for append) `<audit_dir>\capture\<day>-<req_id>.stdout|.stderr`.
    /// `day` is the `YYYYMMDD` of the `request` record ([`super::day_of`]).
    pub fn create(
        audit_dir: &Path,
        day: &str,
        req_id: RequestId,
        max_output_bytes: u64,
    ) -> Result<CaptureWriter, AuditError> {
        let dir = audit_dir.join(CAPTURE_DIR);
        std::fs::create_dir_all(&dir)?;
        let stem = format!("{day}-{req_id}");
        let paths = [
            dir.join(format!("{stem}.stdout")),
            dir.join(format!("{stem}.stderr")),
        ];
        let files = [
            Some(open_append(&paths[0])?),
            Some(open_append(&paths[1])?),
        ];
        Ok(CaptureWriter {
            files,
            paths,
            written: [0, 0],
            cap: max_output_bytes,
        })
    }

    /// `[stdout, stderr]` paths for `result.output.capture_paths` (15.5).
    pub fn capture_paths(&self) -> [String; 2] {
        [
            self.paths[0].display().to_string(),
            self.paths[1].display().to_string(),
        ]
    }

    /// Appends bytes of `ch` up to the cap. A write failure abandons that channel's capture
    /// (logged); the job is never affected.
    pub fn write_channel(&mut self, ch: Channel, bytes: &[u8]) {
        let i = index(ch);
        let room = self.cap.saturating_sub(self.written[i]);
        let take = usize::try_from(room.min(bytes.len() as u64)).unwrap_or(0);
        if take == 0 {
            return;
        }
        if let Some(f) = self.files[i].as_mut() {
            match f.write_all(&bytes[..take]) {
                Ok(()) => self.written[i] += take as u64,
                Err(e) => {
                    tracing::error!(path = %self.paths[i].display(), error = %e, "capture write failed; capture abandoned");
                    self.files[i] = None;
                }
            }
        }
    }

    /// Flushes both files to disk.
    pub fn sync(&mut self) -> Result<(), AuditError> {
        for f in self.files.iter_mut().flatten() {
            f.sync_data()?;
        }
        Ok(())
    }
}

impl ByteSink for CaptureWriter {
    fn write(&mut self, ch: Channel, bytes: &[u8]) {
        self.write_channel(ch, bytes);
    }
}
