//! Job output (`docs/PROTOCOL.md` section 11): per-job per-channel ring buffers (11.4), the
//! flush rule (11.5), per-channel sequence numbers (11.2), incremental hashes and byte counts
//! over the full stream (11.6), capture into the retention store with the event index (11.7),
//! live broadcast to subscribers and replay from cursors (11.3, 9.3).
//!
//! [`JobOutput`] is fed by the blocking pipe reader threads (`push`), driven by a timer (`tick`)
//! and read by connections (`subscribe`); [`RetentionStore`] serves completed jobs from disk and
//! enforces the per-session cap of 12.7.

mod idx;
mod store;
#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, VecDeque};
use std::fs::File;
use std::io::Write;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use parking_lot::Mutex;
use sha2::{Digest, Sha256};
use tokio::sync::broadcast;
use wrap_proto::envelope::{ErrorCode, ErrorObject};
use wrap_proto::ids::{RequestId, Sid};
use wrap_proto::limits;
use wrap_proto::messages::Channel;

pub use store::{JobPaths, RetentionStore};
pub use wrap_proto::messages::Available;

use idx::IdxRecord;
use store::JobFiles;

/// SHA-256 of the empty stream (11.6, 15.6 example `stderr_sha256`).
pub const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

/// Smallest and largest broadcast queue (events) between the reader threads and a subscriber;
/// a subscriber that falls further behind re-subscribes from its cursor and may see a gap.
const BROADCAST_MIN: usize = 64;
const BROADCAST_MAX: usize = 4096;

/// Per-job output configuration (table 18: `ring_buffer_bytes`, `max_output_bytes`, the flush
/// thresholds, `output_chunk_bytes`; `codepage` of 11.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OutputCfg {
    /// In-memory replay window per channel (11.4).
    pub ring_bytes: u64,
    /// Retained capture per channel (11.6); bytes beyond it are hashed and counted only.
    pub max_output_bytes: u64,
    /// An event is emitted once this many unsent bytes accumulate (11.5).
    pub flush_bytes: u64,
    /// ...or this long after the channel's first unsent byte (11.5).
    pub flush_ms: u64,
    /// One event never exceeds this many payload bytes (11.5).
    pub chunk_bytes: u64,
    /// The code page every `output` event carries (11.5).
    pub codepage: u32,
}

impl OutputCfg {
    /// The defaults of table 18 with the given code page.
    pub fn defaults(codepage: u32) -> Self {
        OutputCfg {
            ring_bytes: limits::RING_BUFFER_BYTES,
            max_output_bytes: limits::MAX_OUTPUT_BYTES,
            flush_bytes: u64::from(limits::FLUSH_BYTES),
            flush_ms: limits::FLUSH_MS,
            chunk_bytes: u64::from(limits::OUTPUT_CHUNK_BYTES),
            codepage,
        }
    }
}

/// A cursor (11.3): the last per-channel `seq` the client has; 0 = from the beginning.
pub type Cursor = u64;

/// One `output` event (9.2): the body fields plus the payload bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutputChunk {
    /// The channel.
    pub channel: Channel,
    /// Per job, per channel, from 1 (11.2).
    pub seq: u64,
    /// The job's code page (11.5).
    pub codepage: u32,
    /// The raw bytes, 1..`output_chunk_bytes`.
    pub bytes: Bytes,
}

/// What a subscription or replay delivers (11.3, 9.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Replay {
    /// Retained events with `seq > cursor`, in order.
    pub chunks: Vec<OutputChunk>,
    /// The `gap` of 9.3.
    pub gap: bool,
    /// The retained range.
    pub available: Available,
}

/// The per-job totals that feed the `exit` event (9.2, 11.6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutputSummary {
    /// Total stdout bytes the child wrote, including bytes not retained.
    pub stdout_bytes: u64,
    /// Total stderr bytes.
    pub stderr_bytes: u64,
    /// SHA-256 over the full stdout stream.
    pub stdout_sha256: String,
    /// SHA-256 over the full stderr stream.
    pub stderr_sha256: String,
    /// Either channel exceeded `max_output_bytes`.
    pub truncated: bool,
    /// Highest stdout `seq` emitted, 0 if none.
    pub last_stdout_seq: u64,
    /// Highest stderr `seq` emitted, 0 if none.
    pub last_stderr_seq: u64,
}

impl Default for OutputSummary {
    /// A job that wrote nothing.
    fn default() -> Self {
        OutputSummary {
            stdout_bytes: 0,
            stderr_bytes: 0,
            stdout_sha256: EMPTY_SHA256.to_owned(),
            stderr_sha256: EMPTY_SHA256.to_owned(),
            truncated: false,
            last_stdout_seq: 0,
            last_stderr_seq: 0,
        }
    }
}

/// The `gap` formula of 9.3 for one channel: `last_seq > cursor` and (`first_seq == 0` or
/// `cursor + 1 < first_seq`). The `first_seq == 0` clause covers a job whose whole capture has
/// been evicted while `last_seq` is still known (11.4).
pub fn gap(cursor: u64, available: Available) -> bool {
    available.last_seq > cursor
        && (available.first_seq == 0 || cursor.saturating_add(1) < available.first_seq)
}

/// A consumer of the retained bytes of a job as they are captured, e.g. the audit capture files
/// of 15.9. It receives exactly the bytes written to the retention copy (capped per channel).
pub trait ByteSink: Send {
    /// Called under the job's file lock from the reader thread; must not block for long.
    fn write(&mut self, ch: Channel, bytes: &[u8]);
}

/// Why an output operation failed.
#[derive(Debug, thiserror::Error)]
pub enum OutputError {
    /// File system failure.
    #[error("retention store I/O: {0}")]
    Io(#[from] std::io::Error),
    /// The job has no capture on disk (evicted, expired or never captured, 11.4).
    #[error("no retained output for job {job_id} of session {sid}")]
    NotRetained {
        /// The session.
        sid: Sid,
        /// The job.
        job_id: RequestId,
    },
    /// The index or a capture file is unreadable.
    #[error("retention file {path} is corrupt: {detail}")]
    Corrupt {
        /// The file.
        path: PathBuf,
        /// What was wrong.
        detail: String,
    },
    /// A retention path is a reparse point; the store never follows one (11.7).
    #[error("retention path {0} is a reparse point")]
    ReparsePoint(PathBuf),
    /// The job's output is still open in this process; its capture cannot be evicted.
    #[error("job {job_id} of session {sid} is still running")]
    JobRunning {
        /// The session.
        sid: Sid,
        /// The job.
        job_id: RequestId,
    },
}

impl From<OutputError> for ErrorObject {
    /// `not_found` for a missing capture, `internal` for everything else (7.7); messages never
    /// carry paths.
    fn from(e: OutputError) -> Self {
        match e {
            OutputError::NotRetained { .. } => {
                ErrorObject::new(ErrorCode::NotFound, "output no longer retained")
            }
            other => {
                tracing::error!(error = %other, "output failure");
                ErrorObject::new(ErrorCode::Internal, "output failure")
            }
        }
    }
}

/// Per-channel state of a running job.
struct ChannelState {
    hasher: Sha256,
    total: u64,
    retained: u64,
    pending: Vec<u8>,
    pending_since: Option<Instant>,
    next_seq: u64,
    ring: VecDeque<OutputChunk>,
    ring_used: u64,
    closed: bool,
    tx: Option<broadcast::Sender<OutputChunk>>,
}

impl ChannelState {
    fn new(capacity: usize) -> Self {
        let (tx, _rx) = broadcast::channel(capacity);
        ChannelState {
            hasher: Sha256::new(),
            total: 0,
            retained: 0,
            pending: Vec::new(),
            pending_since: None,
            next_seq: 1,
            ring: VecDeque::new(),
            ring_used: 0,
            closed: false,
            tx: Some(tx),
        }
    }

    fn last_seq(&self) -> u64 {
        self.next_seq - 1
    }

    fn available(&self) -> Available {
        Available {
            first_seq: self.ring.front().map_or(0, |c| c.seq),
            last_seq: self.last_seq(),
        }
    }
}

/// The job's files, index and sinks, shared by both channels.
struct Files {
    stdout: Option<File>,
    stderr: Option<File>,
    idx: Option<File>,
    sinks: Vec<Box<dyn ByteSink>>,
    closed: [bool; 2],
    /// The capture files exist and every write so far succeeded: a closed channel can be
    /// replayed from them (11.7).
    complete: bool,
}

impl Files {
    fn channel_file(&mut self, ch: Channel) -> Option<&mut File> {
        match ch {
            Channel::Stdout => self.stdout.as_mut(),
            Channel::Stderr => self.stderr.as_mut(),
        }
    }

    /// After a write failure the capture is abandoned (the hashes and counts stay correct).
    fn disable(&mut self) {
        self.stdout = None;
        self.stderr = None;
        self.idx = None;
        self.complete = false;
    }
}

fn channel_index(ch: Channel) -> usize {
    match ch {
        Channel::Stdout => 0,
        Channel::Stderr => 1,
    }
}

/// The output of one running job (11.1–11.6): two channels, each with a ring buffer, a hasher,
/// counters, a broadcast of emitted events and a capture into the retention store.
pub struct JobOutput {
    sid: Sid,
    job_id: RequestId,
    cfg: OutputCfg,
    store: Arc<RetentionStore>,
    channels: [Mutex<ChannelState>; 2],
    files: Mutex<Files>,
}

impl std::fmt::Debug for JobOutput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JobOutput")
            .field("sid", &self.sid)
            .field("job_id", &self.job_id)
            .finish()
    }
}

impl JobOutput {
    /// Creates the output of a job and its capture files in the retention store (11.7). A
    /// failure to create the files is logged and the job runs without a capture (hashes, counts
    /// and the ring buffer still work); it is never fatal for the job.
    pub fn new(
        sid: Sid,
        job_id: RequestId,
        store: Arc<RetentionStore>,
        cfg: OutputCfg,
    ) -> Arc<JobOutput> {
        let capacity = usize::try_from(cfg.ring_bytes / cfg.flush_bytes.max(1))
            .unwrap_or(BROADCAST_MAX)
            .clamp(BROADCAST_MIN, BROADCAST_MAX);
        let files = match store.create_job_files(sid, job_id, cfg.codepage, cfg.max_output_bytes) {
            Ok(JobFiles {
                stdout,
                stderr,
                idx,
            }) => Files {
                stdout: Some(stdout),
                stderr: Some(stderr),
                idx: Some(idx),
                sinks: Vec::new(),
                closed: [false, false],
                complete: true,
            },
            Err(e) => {
                tracing::error!(%sid, %job_id, error = %e, "retention capture unavailable for job");
                Files {
                    stdout: None,
                    stderr: None,
                    idx: None,
                    sinks: Vec::new(),
                    closed: [false, false],
                    complete: false,
                }
            }
        };
        store.register_live(sid, job_id);
        Arc::new(JobOutput {
            sid,
            job_id,
            cfg,
            store,
            channels: [
                Mutex::new(ChannelState::new(capacity)),
                Mutex::new(ChannelState::new(capacity)),
            ],
            files: Mutex::new(files),
        })
    }

    /// The session.
    pub fn sid(&self) -> Sid {
        self.sid
    }

    /// The job.
    pub fn job_id(&self) -> RequestId {
        self.job_id
    }

    /// The configuration in force.
    pub fn cfg(&self) -> &OutputCfg {
        &self.cfg
    }

    /// Adds a consumer of the retained bytes (e.g. the audit capture of 15.9).
    pub fn add_sink(&self, sink: Box<dyn ByteSink>) {
        self.files.lock().sinks.push(sink);
    }

    /// Bytes read from the child's pipe (called from the blocking reader thread). They are
    /// hashed and counted in full (11.6); the flush rule of 11.5 decides what is emitted now.
    pub fn push(&self, ch: Channel, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        let mut st = self.channels[channel_index(ch)].lock();
        if st.closed {
            tracing::warn!(job_id = %self.job_id, ?ch, "output after close ignored");
            return;
        }
        st.hasher.update(bytes);
        st.total += bytes.len() as u64;
        st.pending.extend_from_slice(bytes);
        if st.pending_since.is_none() {
            st.pending_since = Some(Instant::now());
        }
        self.drain(ch, &mut st, false);
    }

    /// Called every `flush_ms` by a timer task: emits a channel's unsent bytes once `flush_ms`
    /// has elapsed since its first unsent byte (11.5).
    pub fn tick(&self) {
        let limit = Duration::from_millis(self.cfg.flush_ms);
        for ch in [Channel::Stdout, Channel::Stderr] {
            let mut st = self.channels[channel_index(ch)].lock();
            if st
                .pending_since
                .is_some_and(|since| since.elapsed() >= limit)
            {
                self.drain(ch, &mut st, true);
            }
        }
    }

    /// EOF on a channel: emits the remainder, closes the broadcast (subscribers see `Closed`
    /// after the last event) and, once both channels are closed, finishes the capture.
    pub fn close(&self, ch: Channel) {
        {
            let mut st = self.channels[channel_index(ch)].lock();
            if st.closed {
                return;
            }
            self.drain(ch, &mut st, true);
            st.closed = true;
            st.tx = None;
        }
        let both = {
            let mut files = self.files.lock();
            files.closed[channel_index(ch)] = true;
            if files.closed == [true, true] {
                let Files {
                    stdout,
                    stderr,
                    idx,
                    ..
                } = &mut *files;
                for f in [stdout.as_mut(), stderr.as_mut(), idx.as_mut()]
                    .into_iter()
                    .flatten()
                {
                    if let Err(e) = f.flush() {
                        tracing::warn!(job_id = %self.job_id, error = %e, "capture flush failed");
                    }
                }
                files.stdout = None;
                files.stderr = None;
                files.idx = None;
                true
            } else {
                false
            }
        };
        if both {
            self.store.mark_completed(self.sid, self.job_id);
        }
    }

    /// Attaches a consumer from a cursor (11.3): the retained events with `seq > after_seq`
    /// (with the `gap` flag of 9.3) and a receiver for everything emitted from now on. The two
    /// are consistent: no event is missed or duplicated between them.
    ///
    /// While the channel is open the events come from the ring buffer (11.4). Once it has
    /// reached EOF they come from the retention files (11.7: a completed job replays from its
    /// capture, the first `max_output_bytes`) merged with the ring (the most recent events,
    /// full-size); for a contiguous retained range the `gap` is exactly the 9.3 formula.
    pub fn subscribe(
        &self,
        ch: Channel,
        after_seq: u64,
    ) -> (Replay, broadcast::Receiver<OutputChunk>) {
        let st = self.channels[channel_index(ch)].lock();
        let rx = match &st.tx {
            Some(tx) => tx.subscribe(),
            None => {
                let (tx, rx) = broadcast::channel(1);
                drop(tx);
                rx
            }
        };
        if let Some(from_files) = self.closed_channel_replay(ch, &st, after_seq) {
            return (from_files, rx);
        }
        let available = st.available();
        let chunks = st
            .ring
            .iter()
            .filter(|c| c.seq > after_seq)
            .cloned()
            .collect();
        (
            Replay {
                chunks,
                gap: gap(after_seq, available),
                available,
            },
            rx,
        )
    }

    /// The retained range of a channel (9.3 `available_*`): the ring while the channel is open;
    /// after EOF the union of the capture files and the ring.
    pub fn available(&self, ch: Channel) -> Available {
        let st = self.channels[channel_index(ch)].lock();
        let ring = st.available();
        if st.closed && st.retained > 0 && self.files.lock().complete {
            // The capture holds seq 1 onwards (every event with retained bytes is in the .idx).
            return Available {
                first_seq: 1,
                last_seq: ring.last_seq,
            };
        }
        ring
    }

    /// For a channel at EOF whose capture is intact: the file replay (11.7) merged with the
    /// ring. Ring events win for a `seq` present in both (they carry the full event, the file
    /// copy of the event that crossed the cap is cut short). `None` when the channel is still
    /// open or the capture is unusable, so the caller falls back to the ring alone.
    fn closed_channel_replay(
        &self,
        ch: Channel,
        st: &ChannelState,
        after_seq: u64,
    ) -> Option<Replay> {
        if !st.closed || !self.files.lock().complete {
            return None;
        }
        let files = match self.store.replay(self.sid, self.job_id, ch, after_seq) {
            Ok(r) => r,
            Err(e) => {
                tracing::warn!(job_id = %self.job_id, ?ch, error = %e, "capture replay failed; using the ring");
                return None;
            }
        };
        let mut by_seq: BTreeMap<u64, OutputChunk> =
            files.chunks.into_iter().map(|c| (c.seq, c)).collect();
        for c in st.ring.iter().filter(|c| c.seq > after_seq) {
            by_seq.insert(c.seq, c.clone());
        }
        let ring = st.available();
        let first_seq = match (files.available.first_seq, ring.first_seq) {
            (0, r) => r,
            (f, 0) => f,
            (f, r) => f.min(r),
        };
        let available = Available {
            first_seq,
            last_seq: ring.last_seq,
        };
        let chunks: Vec<OutputChunk> = by_seq.into_values().collect();
        // Generalised 9.3 gap: unseen events exist and the delivery does not continue at
        // cursor + 1 (equal to the formula when the retained range is contiguous).
        let gap = available.last_seq > after_seq
            && chunks
                .first()
                .is_none_or(|c| c.seq != after_seq.saturating_add(1));
        Some(Replay {
            chunks,
            gap,
            available,
        })
    }

    /// Whether the channel has reached EOF.
    pub fn is_closed(&self, ch: Channel) -> bool {
        self.channels[channel_index(ch)].lock().closed
    }

    /// The totals so far (11.6): full-stream hashes and counts, `truncated`, last sequence
    /// numbers. Final once both channels are closed.
    pub fn summary(&self) -> OutputSummary {
        let out = self.channels[0].lock();
        let err = self.channels[1].lock();
        OutputSummary {
            stdout_bytes: out.total,
            stderr_bytes: err.total,
            stdout_sha256: hex::encode(out.hasher.clone().finalize()),
            stderr_sha256: hex::encode(err.hasher.clone().finalize()),
            truncated: out.total > self.cfg.max_output_bytes
                || err.total > self.cfg.max_output_bytes,
            last_stdout_seq: out.last_seq(),
            last_stderr_seq: err.last_seq(),
        }
    }

    /// Emits events from the pending bytes: all of them when `force`, otherwise while at least
    /// `flush_bytes` are pending; each event carries at most `chunk_bytes` (11.5).
    fn drain(&self, ch: Channel, st: &mut ChannelState, force: bool) {
        loop {
            let pending = st.pending.len() as u64;
            if pending == 0 || !(force || pending >= self.cfg.flush_bytes) {
                break;
            }
            let take = usize::try_from(pending.min(self.cfg.chunk_bytes.max(1))).unwrap_or(1);
            let bytes: Vec<u8> = st.pending.drain(..take).collect();
            self.emit(ch, st, bytes);
        }
        st.pending_since = if st.pending.is_empty() {
            None
        } else {
            Some(Instant::now())
        };
    }

    /// Assigns the next `seq`, captures the retained prefix, stores the event in the ring and
    /// broadcasts it.
    fn emit(&self, ch: Channel, st: &mut ChannelState, bytes: Vec<u8>) {
        let seq = st.next_seq;
        st.next_seq += 1;
        let len = bytes.len() as u64;
        let room = self.cfg.max_output_bytes.saturating_sub(st.retained);
        let take = usize::try_from(room.min(len)).unwrap_or(0);
        {
            let mut files = self.files.lock();
            let mut failed = false;
            if take > 0 {
                if let Some(f) = files.channel_file(ch) {
                    if let Err(e) = f.write_all(&bytes[..take]) {
                        tracing::error!(job_id = %self.job_id, error = %e, "capture write failed; capture abandoned");
                        failed = true;
                    }
                }
            }
            if let Some(idx) = files.idx.as_mut() {
                let rec = IdxRecord {
                    channel: ch,
                    seq,
                    offset: st.retained,
                    length: take as u64,
                };
                if let Err(e) = idx.write_all(&rec.encode()) {
                    tracing::error!(job_id = %self.job_id, error = %e, "index write failed; capture abandoned");
                    failed = true;
                }
            }
            if failed {
                files.disable();
            }
            if take > 0 {
                for sink in files.sinks.iter_mut() {
                    sink.write(ch, &bytes[..take]);
                }
            }
        }
        st.retained += take as u64;
        let chunk = OutputChunk {
            channel: ch,
            seq,
            codepage: self.cfg.codepage,
            bytes: Bytes::from(bytes),
        };
        while st.ring_used + len > self.cfg.ring_bytes {
            match st.ring.pop_front() {
                Some(old) => st.ring_used -= old.bytes.len() as u64,
                None => break,
            }
        }
        if len <= self.cfg.ring_bytes {
            st.ring.push_back(chunk.clone());
            st.ring_used += len;
        }
        if let Some(tx) = &st.tx {
            // No receivers is not an error: the event stays in the ring for a later subscribe.
            let _ = tx.send(chunk);
        }
    }
}

impl Drop for JobOutput {
    fn drop(&mut self) {
        self.store.unregister_running(self.sid, self.job_id);
    }
}
