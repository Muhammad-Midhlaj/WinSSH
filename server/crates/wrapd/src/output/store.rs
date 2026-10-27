//! The retention store (`docs/PROTOCOL.md` 11.7): `<data_dir>\retention\<sid>\<job_id>.stdout`,
//! `.stderr` and `.idx`, replay from the index, eviction and the per-session cap of 12.7.

use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use bytes::Bytes;
use parking_lot::Mutex;
use sha2::{Digest, Sha256};
use wrap_proto::ids::{RequestId, Sid};
use wrap_proto::messages::{Available, Channel};

use super::idx::{self, IdxHeader, IdxRecord};
use super::{gap, OutputChunk, OutputError, OutputSummary, Replay};

/// File extension of each channel's capture and of the index (11.7).
const EXT_STDOUT: &str = "stdout";
const EXT_STDERR: &str = "stderr";
const EXT_IDX: &str = "idx";

/// The three files of one job's capture (11.7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobPaths {
    /// `<job_id>.stdout`.
    pub stdout: PathBuf,
    /// `<job_id>.stderr`.
    pub stderr: PathBuf,
    /// `<job_id>.idx`.
    pub idx: PathBuf,
}

impl JobPaths {
    /// The capture file of `ch`.
    pub fn channel(&self, ch: Channel) -> &Path {
        match ch {
            Channel::Stdout => &self.stdout,
            Channel::Stderr => &self.stderr,
        }
    }
}

/// The open files of a running job, handed to [`super::JobOutput`].
pub(super) struct JobFiles {
    pub stdout: File,
    pub stderr: File,
    pub idx: File,
}

/// A job known to this process: `None` while its output is still open, `Some(ordinal)` once both
/// channels closed, in completion order (the eviction order of 12.7).
type JobTrack = Option<u64>;

/// The retention store (11.7).
pub struct RetentionStore {
    root: PathBuf,
    jobs: Mutex<HashMap<(Sid, RequestId), JobTrack>>,
    completions: AtomicU64,
}

impl std::fmt::Debug for RetentionStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RetentionStore")
            .field("root", &self.root)
            .finish()
    }
}

/// Opens an existing file without following a reparse point (11.7: `FILE_FLAG_OPEN_REPARSE_POINT`,
/// refuse to follow one). Off Windows, a symbolic link is refused by `symlink_metadata`.
pub(super) fn open_no_reparse(path: &Path, write: bool, create: bool) -> Result<File, OutputError> {
    let mut opts = OpenOptions::new();
    opts.read(true).write(write).create(create).truncate(create);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0);
        let file = opts.open(path)?;
        if is_reparse_point(&file)? {
            return Err(OutputError::ReparsePoint(path.to_path_buf()));
        }
        Ok(file)
    }
    #[cfg(not(windows))]
    {
        match fs::symlink_metadata(path) {
            Ok(m) if m.file_type().is_symlink() => {
                return Err(OutputError::ReparsePoint(path.to_path_buf()))
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && create => {}
            Err(e) => return Err(e.into()),
        }
        Ok(opts.open(path)?)
    }
}

#[cfg(windows)]
fn is_reparse_point(file: &File) -> Result<bool, OutputError> {
    use std::os::windows::fs::MetadataExt;
    use windows::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
    let attrs = file.metadata()?.file_attributes();
    Ok(attrs & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0)
}

fn mtime_ms(meta: &fs::Metadata) -> i64 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

/// One job's files on disk as found by a directory listing.
struct JobOnDisk {
    id: RequestId,
    bytes: u64,
    mtime_ms: i64,
}

fn sha256_of_file(file: &mut File) -> std::io::Result<(u64, String)> {
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total += n as u64;
    }
    Ok((total, hex::encode(hasher.finalize())))
}

impl RetentionStore {
    /// Opens `<root>` (`<data_dir>\retention`, 11.7), creating it if missing. `acl_setup`
    /// records that the caller expects the installer's DACL (16.13 step 2) to be in place; the
    /// store itself only creates directories (ACLs are applied by the installer through
    /// `win::acl`).
    pub fn open(root: &Path, acl_setup: bool) -> Result<Arc<RetentionStore>, OutputError> {
        fs::create_dir_all(root)?;
        if acl_setup {
            tracing::debug!(root = %root.display(), "retention store opened; DACL is the installer's (16.13)");
        }
        Ok(Arc::new(RetentionStore {
            root: root.to_path_buf(),
            jobs: Mutex::new(HashMap::new()),
            completions: AtomicU64::new(0),
        }))
    }

    /// The store root.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// The three file paths of a job (11.7).
    pub fn job_paths(&self, sid: Sid, job_id: RequestId) -> JobPaths {
        let dir = self.root.join(sid.to_string());
        let job = job_id.to_string();
        JobPaths {
            stdout: dir.join(format!("{job}.{EXT_STDOUT}")),
            stderr: dir.join(format!("{job}.{EXT_STDERR}")),
            idx: dir.join(format!("{job}.{EXT_IDX}")),
        }
    }

    /// Creates the three files of a new job and writes the index header.
    pub(super) fn create_job_files(
        &self,
        sid: Sid,
        job_id: RequestId,
        codepage: u32,
        max_output_bytes: u64,
    ) -> Result<JobFiles, OutputError> {
        use std::io::Write;
        let paths = self.job_paths(sid, job_id);
        fs::create_dir_all(self.root.join(sid.to_string()))?;
        let stdout = open_no_reparse(&paths.stdout, true, true)?;
        let stderr = open_no_reparse(&paths.stderr, true, true)?;
        let mut idx_file = open_no_reparse(&paths.idx, true, true)?;
        idx_file.write_all(
            &IdxHeader {
                codepage,
                max_output_bytes,
            }
            .encode(),
        )?;
        Ok(JobFiles {
            stdout,
            stderr,
            idx: idx_file,
        })
    }

    /// A job's output is open: it is never evicted by the session cap.
    pub(super) fn register_live(&self, sid: Sid, job_id: RequestId) {
        self.jobs.lock().insert((sid, job_id), None);
    }

    /// Both channels of a job closed: it joins the eviction order at this point.
    pub(super) fn mark_completed(&self, sid: Sid, job_id: RequestId) {
        let ordinal = self.completions.fetch_add(1, Ordering::Relaxed);
        self.jobs.lock().insert((sid, job_id), Some(ordinal));
    }

    /// A job's output object went away without closing (the job was dropped); the files are
    /// then ordinary completed captures ordered by their modification time.
    pub(super) fn unregister_running(&self, sid: Sid, job_id: RequestId) {
        let mut jobs = self.jobs.lock();
        if jobs.get(&(sid, job_id)).is_some_and(Option::is_none) {
            jobs.remove(&(sid, job_id));
        }
    }

    /// Whether the job's output is still open in this process.
    pub fn is_running(&self, sid: Sid, job_id: RequestId) -> bool {
        self.jobs
            .lock()
            .get(&(sid, job_id))
            .is_some_and(Option::is_none)
    }

    fn read_index(
        &self,
        sid: Sid,
        job_id: RequestId,
    ) -> Result<(JobPaths, IdxHeader, Vec<IdxRecord>), OutputError> {
        let paths = self.job_paths(sid, job_id);
        let mut file = match open_no_reparse(&paths.idx, false, false) {
            Ok(f) => f,
            Err(OutputError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(OutputError::NotRetained { sid, job_id });
            }
            Err(e) => return Err(e),
        };
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)?;
        let (header, records) = idx::parse(&paths.idx, &bytes)?;
        Ok((paths, header, records))
    }

    /// Replays a completed job's channel from the files (11.3, 11.7): the retained `output`
    /// events with `seq > after_seq`, with the original boundaries and sequence numbers, plus
    /// `available` and the `gap` flag of 9.3. A job without files is [`OutputError::NotRetained`]
    /// (evicted or never captured, 11.4), which the caller reports as `output_evicted` or
    /// `first_seq:0, gap:true` together with the ledger's last sequence numbers.
    pub fn replay(
        &self,
        sid: Sid,
        job_id: RequestId,
        ch: Channel,
        after_seq: u64,
    ) -> Result<Replay, OutputError> {
        let (paths, header, records) = self.read_index(sid, job_id)?;
        let mut available = Available::default();
        let mut selected: Vec<IdxRecord> = Vec::new();
        for rec in records.iter().filter(|r| r.channel == ch) {
            available.last_seq = available.last_seq.max(rec.seq);
            if rec.length > 0 {
                if available.first_seq == 0 || rec.seq < available.first_seq {
                    available.first_seq = rec.seq;
                }
                if rec.seq > after_seq {
                    selected.push(*rec);
                }
            }
        }
        let mut chunks = Vec::with_capacity(selected.len());
        if !selected.is_empty() {
            let mut file = open_no_reparse(paths.channel(ch), false, false)?;
            for rec in selected {
                file.seek(SeekFrom::Start(rec.offset))?;
                let len = usize::try_from(rec.length).map_err(|_| OutputError::Corrupt {
                    path: paths.idx.clone(),
                    detail: "record length".to_owned(),
                })?;
                let mut buf = vec![0u8; len];
                file.read_exact(&mut buf)?;
                chunks.push(OutputChunk {
                    channel: ch,
                    seq: rec.seq,
                    codepage: header.codepage,
                    bytes: Bytes::from(buf),
                });
            }
        }
        Ok(Replay {
            gap: gap(after_seq, available),
            chunks,
            available,
        })
    }

    /// Deletes a job's capture (11.7 "Eviction and GC") and the `<sid>` directory when it becomes
    /// empty. Missing files are not an error; a job whose output is still open is refused.
    pub fn evict(&self, sid: Sid, job_id: RequestId) -> Result<(), OutputError> {
        if self.is_running(sid, job_id) {
            return Err(OutputError::JobRunning { sid, job_id });
        }
        let paths = self.job_paths(sid, job_id);
        for p in [&paths.stdout, &paths.stderr, &paths.idx] {
            match fs::remove_file(p) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e.into()),
            }
        }
        self.jobs.lock().remove(&(sid, job_id));
        let dir = self.root.join(sid.to_string());
        if fs::read_dir(&dir)
            .map(|mut d| d.next().is_none())
            .unwrap_or(false)
        {
            if let Err(e) = fs::remove_dir(&dir) {
                tracing::debug!(dir = %dir.display(), error = %e, "empty retention directory not removed");
            }
        }
        tracing::debug!(%sid, %job_id, "retention capture evicted");
        Ok(())
    }

    fn list_jobs(&self, sid: Sid) -> Vec<JobOnDisk> {
        let dir = self.root.join(sid.to_string());
        let entries = match fs::read_dir(&dir) {
            Ok(d) => d,
            Err(_) => return Vec::new(),
        };
        let mut by_id: HashMap<RequestId, JobOnDisk> = HashMap::new();
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            let Some((stem, ext)) = name.rsplit_once('.') else {
                continue;
            };
            if ext != EXT_STDOUT && ext != EXT_STDERR && ext != EXT_IDX {
                continue;
            }
            let Ok(id) = stem.parse::<RequestId>() else {
                continue;
            };
            // Query the file itself: on Windows `DirEntry::metadata` returns the size cached in the
            // directory entry, which NTFS updates lazily while a running job's capture is open.
            let Ok(meta) = std::fs::metadata(entry.path()) else {
                continue;
            };
            let job = by_id.entry(id).or_insert(JobOnDisk {
                id,
                bytes: 0,
                mtime_ms: 0,
            });
            job.bytes += meta.len();
            job.mtime_ms = job.mtime_ms.max(mtime_ms(&meta));
        }
        by_id.into_values().collect()
    }

    /// Bytes of every capture file under `<sid>` (12.7 `retention_bytes`).
    pub fn session_bytes(&self, sid: Sid) -> u64 {
        self.list_jobs(sid).iter().map(|j| j.bytes).sum()
    }

    /// Enforces `retention_bytes` for a session (12.7, 11.4): while the session's captures exceed
    /// `cap`, the oldest completed job's capture is evicted; captures from a previous run (known
    /// only from their modification time) go before captures completed in this process, in
    /// completion order. Running jobs are never evicted. Returns the evicted job ids.
    pub fn enforce_session_cap(&self, sid: Sid, cap: u64) -> Vec<RequestId> {
        let jobs = self.list_jobs(sid);
        let mut total: u64 = jobs.iter().map(|j| j.bytes).sum();
        if total <= cap {
            return Vec::new();
        }
        let tracked = self.jobs.lock().clone();
        let mut candidates: Vec<((u8, i64), RequestId, u64)> = jobs
            .into_iter()
            .filter_map(|j| match tracked.get(&(sid, j.id)) {
                Some(None) => None,
                Some(Some(ordinal)) => Some((
                    (1, i64::try_from(*ordinal).unwrap_or(i64::MAX)),
                    j.id,
                    j.bytes,
                )),
                None => Some(((0, j.mtime_ms), j.id, j.bytes)),
            })
            .collect();
        candidates.sort_by_key(|c| (c.0, c.1));
        let mut evicted = Vec::new();
        for (_, id, bytes) in candidates {
            if total <= cap {
                break;
            }
            match self.evict(sid, id) {
                Ok(()) => {
                    total = total.saturating_sub(bytes);
                    evicted.push(id);
                    tracing::info!(%sid, job_id = %id, "capture evicted early by retention_bytes");
                }
                Err(e) => tracing::warn!(%sid, job_id = %id, error = %e, "capture eviction failed"),
            }
        }
        evicted
    }

    /// The summary of a job recomputed over its retention files (11.7 "Survives a restart"):
    /// byte counts and hashes over the retained prefix, `last_*_seq` from the index, and
    /// `truncated` when a channel's retained length equals its cap.
    pub fn summary_from_files(
        &self,
        sid: Sid,
        job_id: RequestId,
    ) -> Result<OutputSummary, OutputError> {
        let (paths, header, records) = self.read_index(sid, job_id)?;
        let mut summary = OutputSummary::default();
        for rec in &records {
            match rec.channel {
                Channel::Stdout => summary.last_stdout_seq = summary.last_stdout_seq.max(rec.seq),
                Channel::Stderr => summary.last_stderr_seq = summary.last_stderr_seq.max(rec.seq),
            }
        }
        for ch in [Channel::Stdout, Channel::Stderr] {
            let (len, hash) = match open_no_reparse(paths.channel(ch), false, false) {
                Ok(mut f) => sha256_of_file(&mut f)?,
                Err(OutputError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => {
                    tracing::warn!(%sid, %job_id, ?ch, "capture file missing; summarised as empty");
                    (0, super::EMPTY_SHA256.to_owned())
                }
                Err(e) => return Err(e),
            };
            match ch {
                Channel::Stdout => {
                    summary.stdout_bytes = len;
                    summary.stdout_sha256 = hash;
                }
                Channel::Stderr => {
                    summary.stderr_bytes = len;
                    summary.stderr_sha256 = hash;
                }
            }
            if len >= header.max_output_bytes {
                summary.truncated = true;
            }
        }
        Ok(summary)
    }
}
