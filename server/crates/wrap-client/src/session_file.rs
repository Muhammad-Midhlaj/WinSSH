//! Session state across invocations (`--session <file>`).
//!
//! The file holds the host identity, the `sid`, the label, the per-job cursors (17.1 rule 4) and
//! code pages, and the jobs whose stdin is open. It is locked exclusively for the whole
//! invocation: two processes resuming one session would fight a takeover (8.3). An empty or new
//! file means "no session yet".

use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::{ErrorKind, Result, WrapError};

/// Per-job output cursor: the last `seq` seen per channel (`0` = none).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Cursor {
    /// Last stdout `seq`.
    pub stdout_seq: u64,
    /// Last stderr `seq`.
    pub stderr_seq: u64,
}

/// What the client remembers about a job it started.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobMeta {
    /// The code page declared in `execute.codepage` (stdin text is encoded with it, 17.7).
    pub codepage: u32,
    /// The stdin mode sent (`none`, `inline`, `stream`).
    pub stdin: String,
    /// `true` while a `stream` stdin has not been closed.
    #[serde(default)]
    pub stdin_open: bool,
}

/// The persisted session state.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionData {
    /// Format version, 1.
    pub version: u32,
    /// The host URI the session belongs to.
    pub host_uri: String,
    /// The session id (`None` before the first `hello`).
    pub sid: Option<String>,
    /// The `hello.label`.
    #[serde(default)]
    pub label: String,
    /// The authenticated principal.
    #[serde(default)]
    pub principal: Option<String>,
    /// The host's `grace_ms`: how long the session survives without a connection.
    #[serde(default)]
    pub grace_ms: Option<u64>,
    /// Unix ms of the last write.
    #[serde(default)]
    pub updated_ms: i64,
    /// Cursors per job.
    #[serde(default)]
    pub cursors: BTreeMap<String, Cursor>,
    /// Jobs started through this session file.
    #[serde(default)]
    pub jobs: BTreeMap<String, JobMeta>,
}

/// An open, exclusively locked session file.
#[derive(Debug)]
pub struct SessionFile {
    path: PathBuf,
    file: File,
    /// The state read from the file (default when it was new or empty).
    pub data: SessionData,
}

impl SessionFile {
    /// Opens (creating it if needed) and locks `path`. Fails with `session_in_use` when another
    /// process holds it.
    pub fn open(path: &Path) -> Result<SessionFile> {
        if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
            std::fs::create_dir_all(dir).map_err(|e| {
                WrapError::usage(format!("wrap: cannot create {}: {e}", dir.display()))
            })?;
        }
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)
            .map_err(|e| {
                WrapError::usage(format!(
                    "wrap: cannot open session file {}: {e}",
                    path.display()
                ))
            })?;
        match file.try_lock() {
            Ok(()) => {}
            Err(std::fs::TryLockError::WouldBlock) => {
                return Err(WrapError::new(
                    ErrorKind::Usage,
                    "session_in_use",
                    format!(
                        "wrap: session file {} is in use by another wrap-client process",
                        path.display()
                    ),
                ))
            }
            Err(std::fs::TryLockError::Error(e)) => {
                return Err(WrapError::usage(format!(
                    "wrap: cannot lock session file {}: {e}",
                    path.display()
                )))
            }
        }
        let mut text = String::new();
        file.read_to_string(&mut text).map_err(|e| {
            WrapError::usage(format!(
                "wrap: cannot read session file {}: {e}",
                path.display()
            ))
        })?;
        let data = if text.trim().is_empty() {
            SessionData {
                version: 1,
                ..SessionData::default()
            }
        } else {
            serde_json::from_str(text.trim_start_matches('\u{feff}')).map_err(|e| {
                WrapError::usage(format!(
                    "wrap: {} is not a wrap-client session file: {e}",
                    path.display()
                ))
            })?
        };
        Ok(SessionFile {
            path: path.to_path_buf(),
            file,
            data,
        })
    }

    /// The file's path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Rewrites the file through the locked handle.
    pub fn save(&mut self) -> Result<()> {
        self.data.version = 1;
        self.data.updated_ms = wrap_proto::time::now_ms();
        let text = serde_json::to_string_pretty(&self.data).expect("session data serialises");
        let io = |e: std::io::Error| {
            WrapError::usage(format!(
                "wrap: cannot write session file {}: {e}",
                self.path.display()
            ))
        };
        self.file.set_len(0).map_err(io)?;
        self.file.seek(SeekFrom::Start(0)).map_err(io)?;
        self.file.write_all(text.as_bytes()).map_err(io)?;
        self.file.write_all(b"\n").map_err(io)?;
        self.file.flush().map_err(io)?;
        Ok(())
    }

    /// Unlocks, closes and deletes the file (the session has ended).
    pub fn remove(self) -> Result<()> {
        let SessionFile { path, file, .. } = self;
        let _ = file.unlock();
        drop(file);
        std::fs::remove_file(&path).map_err(|e| {
            WrapError::usage(format!(
                "wrap: cannot delete session file {}: {e}",
                path.display()
            ))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_lock() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let path = tmp.path().join("sub").join("s.json");
        let mut f = SessionFile::open(&path).expect("open new");
        assert_eq!(f.data.sid, None);
        assert_eq!(f.data.version, 1);
        f.data.host_uri = "wrap://host/build-07".into();
        f.data.sid = Some("26b7f9d232512454bb1fdf6339b4d676".into());
        f.data.label = "ci".into();
        f.data.grace_ms = Some(120_000);
        f.data.cursors.insert(
            "01a173ca51dc7c1d9e2f3a4b5c6d7e8f".into(),
            Cursor {
                stdout_seq: 3,
                stderr_seq: 1,
            },
        );
        f.data.jobs.insert(
            "01a173ca51dc7c1d9e2f3a4b5c6d7e8f".into(),
            JobMeta {
                codepage: 437,
                stdin: "stream".into(),
                stdin_open: true,
            },
        );
        f.save().expect("save");
        // A second open while the first holds the lock is refused.
        let e = SessionFile::open(&path).expect_err("locked");
        assert_eq!(e.code, "session_in_use");
        assert_eq!(e.exit_code(), 2);
        let saved = f.data.clone();
        // Saving a shorter state truncates the file.
        f.data.cursors.clear();
        f.save().expect("save shorter");
        f.data = saved.clone();
        f.save().expect("save again");
        drop(f);
        let g = SessionFile::open(&path).expect("reopen");
        assert_eq!(g.data.sid, saved.sid);
        assert_eq!(g.data.cursors, saved.cursors);
        assert_eq!(g.data.jobs, saved.jobs);
        assert_eq!(g.data.grace_ms, Some(120_000));
        g.remove().expect("remove");
        assert!(!path.exists());
    }

    #[test]
    fn garbage_is_refused() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let path = tmp.path().join("s.json");
        std::fs::write(&path, "not json").expect("write");
        assert!(SessionFile::open(&path).is_err());
    }
}
