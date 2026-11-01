//! Windows code pages (PROTOCOL.md 11.5, 17.7): text sent to a job's stdin is encoded with the
//! job's declared code page, and output is decoded with the code page the `output` event carries.
//! 65001 (and any value <= 0, as in the module's `Get-WrapEncoding`) is UTF-8 without a BOM. Other
//! code pages use `WideCharToMultiByte`/`MultiByteToWideChar` on Windows (best-fit mapping, as
//! .NET's `Encoding.GetEncoding(cp)` does); elsewhere only UTF-8, US-ASCII (20127) and Latin-1
//! (28591) are available.

use crate::error::{Result, WrapError};

/// UTF-8.
pub const UTF8: u32 = 65001;

/// Encodes `text` in code page `cp`.
pub fn encode(text: &str, cp: u32) -> Result<Vec<u8>> {
    if cp == UTF8 || cp == 0 {
        return Ok(text.as_bytes().to_vec());
    }
    platform::encode(text, cp)
}

/// Decodes `bytes` from code page `cp`; undecodable bytes become U+FFFD.
pub fn decode(bytes: &[u8], cp: u32) -> String {
    if cp == UTF8 || cp == 0 {
        return String::from_utf8_lossy(bytes).into_owned();
    }
    platform::decode(bytes, cp)
}

/// An incremental decoder for one output channel: a multi-byte character split across two
/// `output` events is held back until its last byte arrives.
#[derive(Debug)]
pub struct StreamDecoder {
    cp: u32,
    pending: Vec<u8>,
}

impl StreamDecoder {
    /// A decoder for code page `cp`.
    pub fn new(cp: u32) -> Self {
        StreamDecoder {
            cp,
            pending: Vec::new(),
        }
    }

    /// Decodes what can be decoded of `pending + bytes`, keeping an incomplete tail.
    pub fn push(&mut self, bytes: &[u8]) -> String {
        self.pending.extend_from_slice(bytes);
        let keep = incomplete_tail(&self.pending, self.cp);
        let cut = self.pending.len() - keep;
        let text = decode(&self.pending[..cut], self.cp);
        self.pending.drain(..cut);
        text
    }

    /// Decodes whatever is left (an incomplete tail becomes U+FFFD).
    pub fn finish(&mut self) -> String {
        let text = decode(&self.pending, self.cp);
        self.pending.clear();
        text
    }
}

/// How many trailing bytes of `buf` start a character that is not complete yet.
fn incomplete_tail(buf: &[u8], cp: u32) -> usize {
    if cp == UTF8 || cp == 0 {
        // Look back at most 3 bytes for a lead byte whose sequence runs past the end.
        for back in 1..=buf.len().min(3) {
            let b = buf[buf.len() - back];
            if b & 0xC0 == 0x80 {
                continue; // continuation byte
            }
            let need = if b & 0xE0 == 0xC0 {
                2
            } else if b & 0xF0 == 0xE0 {
                3
            } else if b & 0xF8 == 0xF0 {
                4
            } else {
                1
            };
            return if need > back { back } else { 0 };
        }
        return 0;
    }
    // Double-byte code pages: a trailing lead byte waits for its trail byte. Walk from the
    // start, because a trail byte can have a lead byte's value.
    let mut i = 0;
    let mut last_lead_unpaired = false;
    while i < buf.len() {
        if platform::is_lead_byte(cp, buf[i]) {
            if i + 1 < buf.len() {
                i += 2;
                continue;
            }
            last_lead_unpaired = true;
            break;
        }
        i += 1;
    }
    usize::from(last_lead_unpaired)
}

#[cfg(windows)]
mod platform {
    use super::*;
    use windows::Win32::Globalization::{
        IsDBCSLeadByteEx, MultiByteToWideChar, WideCharToMultiByte, MULTI_BYTE_TO_WIDE_CHAR_FLAGS,
    };

    pub fn encode(text: &str, cp: u32) -> Result<Vec<u8>> {
        if text.is_empty() {
            return Ok(Vec::new());
        }
        let wide: Vec<u16> = text.encode_utf16().collect();
        // SAFETY: `wide` is a valid UTF-16 buffer; a size query passes no output buffer.
        let n = unsafe { WideCharToMultiByte(cp, 0, &wide, None, None, None) };
        if n <= 0 {
            return Err(WrapError::usage(format!(
                "wrap: cannot encode text in code page {cp}: {}",
                std::io::Error::last_os_error()
            )));
        }
        let mut out = vec![0u8; n as usize];
        // SAFETY: `out` holds exactly the size the query returned.
        let n = unsafe { WideCharToMultiByte(cp, 0, &wide, Some(&mut out), None, None) };
        if n <= 0 {
            return Err(WrapError::usage(format!(
                "wrap: cannot encode text in code page {cp}: {}",
                std::io::Error::last_os_error()
            )));
        }
        out.truncate(n as usize);
        Ok(out)
    }

    pub fn decode(bytes: &[u8], cp: u32) -> String {
        if bytes.is_empty() {
            return String::new();
        }
        let flags = MULTI_BYTE_TO_WIDE_CHAR_FLAGS(0);
        // SAFETY: a size query over a valid byte slice.
        let n = unsafe { MultiByteToWideChar(cp, flags, bytes, None) };
        if n <= 0 {
            return String::from_utf8_lossy(bytes).into_owned();
        }
        let mut wide = vec![0u16; n as usize];
        // SAFETY: `wide` holds exactly the size the query returned.
        let n = unsafe { MultiByteToWideChar(cp, flags, bytes, Some(&mut wide)) };
        if n <= 0 {
            return String::from_utf8_lossy(bytes).into_owned();
        }
        wide.truncate(n as usize);
        String::from_utf16_lossy(&wide)
    }

    pub fn is_lead_byte(cp: u32, b: u8) -> bool {
        // SAFETY: a pure query on two integers.
        unsafe { IsDBCSLeadByteEx(cp, b) }.is_ok()
    }
}

#[cfg(not(windows))]
mod platform {
    use super::*;

    pub fn encode(text: &str, cp: u32) -> Result<Vec<u8>> {
        match cp {
            20127 => Ok(text
                .chars()
                .map(|c| if c.is_ascii() { c as u8 } else { b'?' })
                .collect()),
            28591 => Ok(text
                .chars()
                .map(|c| u8::try_from(u32::from(c)).unwrap_or(b'?'))
                .collect()),
            _ => Err(WrapError::usage(format!(
                "wrap: code page {cp} is not available on this platform"
            ))),
        }
    }

    pub fn decode(bytes: &[u8], cp: u32) -> String {
        match cp {
            28591 => bytes.iter().map(|b| char::from(*b)).collect(),
            _ => String::from_utf8_lossy(bytes).into_owned(),
        }
    }

    pub fn is_lead_byte(_cp: u32, _b: u8) -> bool {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utf8_is_identity() {
        assert_eq!(encode("héllo €", UTF8).expect("utf8"), "héllo €".as_bytes());
        assert_eq!(decode("héllo €".as_bytes(), UTF8), "héllo €");
        assert_eq!(encode("x", 0).expect("cp 0 is utf8"), b"x");
    }

    #[cfg(windows)]
    #[test]
    fn single_and_double_byte_code_pages() {
        // 437: é = 0x82, ü = 0x81; 1252: é = 0xE9, € = 0x80.
        assert_eq!(encode("é ü", 437).expect("437"), vec![0x82, 0x20, 0x81]);
        assert_eq!(decode(&[0x82, 0x20, 0x81], 437), "é ü");
        assert_eq!(encode("é€", 1252).expect("1252"), vec![0xE9, 0x80]);
        assert_eq!(decode(&[0xE9, 0x80], 1252), "é€");
        // 932 (Shift-JIS): あ = 0x82 0xA0.
        assert_eq!(encode("あ", 932).expect("932"), vec![0x82, 0xA0]);
        let mut d = StreamDecoder::new(932);
        assert_eq!(d.push(&[b'a', 0x82]), "a");
        assert_eq!(d.push(&[0xA0, b'b']), "あb");
        assert_eq!(d.finish(), "");
    }

    #[test]
    fn utf8_stream_holds_split_characters() {
        let bytes = "a€b".as_bytes(); // € = E2 82 AC
        let mut d = StreamDecoder::new(UTF8);
        assert_eq!(d.push(&bytes[..2]), "a");
        assert_eq!(d.push(&bytes[2..3]), "");
        assert_eq!(d.push(&bytes[3..]), "€b");
        assert_eq!(d.finish(), "");
        let mut d = StreamDecoder::new(UTF8);
        assert_eq!(d.push(&[0xE2, 0x82]), "");
        assert_eq!(d.finish(), "\u{FFFD}");
    }
}
