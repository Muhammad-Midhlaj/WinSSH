//! Audit file handling (`docs/PROTOCOL.md` 15.1, 15.9): append-only opening, file naming and
//! ordering, and reading records back (forward for `verify`, backward to resume the chain).

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use serde_json::{Map, Value};

/// File name prefix and extension (15.1: `wrap-YYYYMMDD.jsonl`; a size rotation on the same day
/// adds `-<n>`: `wrap-YYYYMMDD-1.jsonl`, ...).
const PREFIX: &str = "wrap-";
const EXT: &str = ".jsonl";

/// Block size of the backward reader.
const TAIL_BLOCK: u64 = 64 * 1024;

/// Win32 access rights and share mode of the append-only open (15.1).
#[cfg(windows)]
mod win32 {
    /// `FILE_APPEND_DATA`.
    pub const FILE_APPEND_DATA: u32 = 0x0000_0004;
    /// `FILE_READ_DATA`.
    pub const FILE_READ_DATA: u32 = 0x0000_0001;
    /// `FILE_READ_ATTRIBUTES`.
    pub const FILE_READ_ATTRIBUTES: u32 = 0x0000_0080;
    /// `SYNCHRONIZE`.
    pub const SYNCHRONIZE: u32 = 0x0010_0000;
    /// `FILE_SHARE_READ`.
    pub const FILE_SHARE_READ: u32 = 0x0000_0001;
    /// `FILE_SHARE_WRITE`.
    pub const FILE_SHARE_WRITE: u32 = 0x0000_0002;
}

/// Opens (creating if missing) an audit or capture file for appending only (15.1):
/// `CreateFileW(FILE_APPEND_DATA | SYNCHRONIZE, FILE_SHARE_READ, OPEN_ALWAYS)` on Windows, so
/// every write lands at the end of file and the handle cannot seek-and-overwrite; it requests no
/// right the install DACL denies (`FILE_WRITE_DATA`, `FILE_WRITE_ATTRIBUTES`, `FILE_WRITE_EA`,
/// `DELETE`, ...). Elsewhere an ordinary append-mode open.
pub(super) fn open_append(path: &Path) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.append(true).create(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        opts.access_mode(win32::FILE_APPEND_DATA | win32::SYNCHRONIZE)
            .share_mode(win32::FILE_SHARE_READ);
    }
    opts.open(path)
}

/// Opens an audit file for reading with only the rights the service holds on it (15.1:
/// `FILE_READ_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE`; `GENERIC_READ` would also ask for
/// `FILE_READ_EA`/`READ_CONTROL`), sharing with the writer.
pub(super) fn open_read(path: &Path) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        opts.access_mode(win32::FILE_READ_DATA | win32::FILE_READ_ATTRIBUTES | win32::SYNCHRONIZE)
            .share_mode(win32::FILE_SHARE_READ | win32::FILE_SHARE_WRITE);
    }
    opts.open(path)
}

/// The `(day, index)` ordering key of an audit file name, `None` for any other name.
pub(super) fn parse_name(name: &str) -> Option<(String, u32)> {
    let stem = name.strip_prefix(PREFIX)?.strip_suffix(EXT)?;
    let (day, index) = match stem.split_once('-') {
        Some((d, n)) => (d, n.parse::<u32>().ok()?),
        None => (stem, 0),
    };
    if day.len() != 8 || !day.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some((day.to_owned(), index))
}

/// The file name of `(day, index)`.
pub(super) fn file_name(day: &str, index: u32) -> String {
    if index == 0 {
        format!("{PREFIX}{day}{EXT}")
    } else {
        format!("{PREFIX}{day}-{index}{EXT}")
    }
}

/// The audit files of `dir` in chain order (by day, then size-rotation index).
pub(super) fn list_files(dir: &Path) -> io::Result<Vec<(String, u32, PathBuf)>> {
    let mut out = Vec::new();
    let entries = match fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(out),
        Err(e) => return Err(e),
    };
    for entry in entries {
        let entry = entry?;
        if !entry.file_type()?.is_file() {
            continue;
        }
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        if let Some((day, index)) = parse_name(name) {
            out.push((day, index, entry.path()));
        }
    }
    out.sort();
    Ok(out)
}

/// `YYYYMMDD` (UTC) of a Unix-ms timestamp (15.1 file names, 15.9 capture names).
pub fn day_of(ts_ms: i64) -> String {
    let days = ts_ms.div_euclid(86_400_000);
    // Civil-from-days (H. Hinnant), proleptic Gregorian.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}{m:02}{d:02}")
}

/// One line read back from an audit file.
#[derive(Debug)]
pub(super) enum Line {
    /// A JSON object.
    Record(Map<String, Value>),
    /// A line that is not a JSON object (e.g. torn by a crash mid-write).
    Bad,
}

fn parse_line(bytes: &[u8]) -> Line {
    match serde_json::from_slice::<Value>(bytes) {
        Ok(Value::Object(map)) => Line::Record(map),
        _ => Line::Bad,
    }
}

/// Reads every line of a file forward: `(1-based line number, line)`, empty lines skipped.
/// Also returns whether the file ends with a newline (a torn last line does not).
pub(super) fn read_lines(path: &Path) -> io::Result<(Vec<(usize, Line)>, bool)> {
    let mut bytes = Vec::new();
    open_read(path)?.read_to_end(&mut bytes)?;
    let terminated = bytes.last().is_none_or(|b| *b == b'\n');
    let mut out = Vec::new();
    for (i, raw) in bytes.split(|b| *b == b'\n').enumerate() {
        let raw = raw.strip_suffix(b"\r").unwrap_or(raw);
        if raw.is_empty() {
            continue;
        }
        out.push((i + 1, parse_line(raw)));
    }
    Ok((out, terminated))
}

/// Reads a file's lines backward, last line first, in blocks: resuming the chain needs only the
/// tail of a file of up to `rotate_bytes`.
pub(super) struct ReverseLines {
    file: File,
    /// Bytes of the file not yet consumed (everything before `pos`).
    pos: u64,
    /// Bytes read but not yet split into lines (a partial line at the front).
    carry: Vec<u8>,
    /// Complete lines ready to hand out, last line at the end.
    ready: Vec<Vec<u8>>,
    /// Whether the file ends with a newline.
    pub terminated: bool,
}

impl ReverseLines {
    /// Opens `path` positioned at its end.
    pub fn open(path: &Path) -> io::Result<ReverseLines> {
        let mut file = open_read(path)?;
        let len = file.seek(SeekFrom::End(0))?;
        let mut terminated = true;
        if len > 0 {
            file.seek(SeekFrom::Start(len - 1))?;
            let mut last = [0u8; 1];
            file.read_exact(&mut last)?;
            terminated = last[0] == b'\n';
        }
        Ok(ReverseLines {
            file,
            pos: len,
            carry: Vec::new(),
            ready: Vec::new(),
            terminated,
        })
    }

    /// The previous non-empty line, `None` at the start of the file.
    pub fn next_line(&mut self) -> io::Result<Option<Line>> {
        loop {
            if let Some(raw) = self.ready.pop() {
                let raw = raw.strip_suffix(b"\r").unwrap_or(&raw).to_vec();
                if raw.is_empty() {
                    continue;
                }
                return Ok(Some(parse_line(&raw)));
            }
            if self.pos == 0 {
                if self.carry.is_empty() {
                    return Ok(None);
                }
                let first = std::mem::take(&mut self.carry);
                self.ready.push(first);
                continue;
            }
            let start = self.pos.saturating_sub(TAIL_BLOCK);
            let len = usize::try_from(self.pos - start)
                .map_err(|_| io::Error::other("audit block length"))?;
            let mut block = vec![0u8; len];
            self.file.seek(SeekFrom::Start(start))?;
            self.file.read_exact(&mut block)?;
            self.pos = start;
            block.extend_from_slice(&self.carry);
            let mut parts: Vec<Vec<u8>> =
                block.split(|b| *b == b'\n').map(<[u8]>::to_vec).collect();
            // The first part may continue into the previous block.
            self.carry = if parts.is_empty() {
                Vec::new()
            } else {
                parts.remove(0)
            };
            self.ready = parts;
        }
    }
}
