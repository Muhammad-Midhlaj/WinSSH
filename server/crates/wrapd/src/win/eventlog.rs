//! ETW provider for the `WRAP/Operational` Event Log channel (INTERFACES.md, `win::eventlog`;
//! PROTOCOL.md 16.12).
//!
//! `WRAP/Operational` is a manifest-based channel, so `wrapd` writes with `EventRegister` /
//! `EventWriteTransfer` — never with `ReportEventW`. Every event carries its payload as event
//! strings (one `win:UnicodeString` per string, in order), so an off-box collector can verify a
//! seal without the message file.
//!
//! The descriptor values below are the contract with `crates/wrapd/wrap.man`, which `build.rs`
//! compiles into `wrapd.exe` (a unit test checks the two agree): provider `WRAP-wrapd` with [`PROVIDER_GUID`], channel
//! `WRAP/Operational` with `value="16"` (the first channel `mc.exe` numbers), which `mc.exe` gives
//! the channel keyword bit 63 ([`CHANNEL_KEYWORD`]); task 0, opcode 0 (`win:Info`), version 0; one
//! event per id of 16.12 with the level of [`EventLevel`].
//!
//! [`open`] returns `None` when the publisher is not installed (`wevtutil im` not run, console and
//! dev mode); the caller then uses `audit::NoopSink` and logs a warning.

use std::ffi::c_void;
use std::io;

use windows::core::{GUID, PCWSTR};
use windows::Win32::System::Diagnostics::Etw::{
    EventRegister, EventUnregister, EventWriteTransfer, EVENT_DATA_DESCRIPTOR, EVENT_DESCRIPTOR,
    REGHANDLE,
};
use windows::Win32::System::EventLog::{EvtClose, EvtOpenPublisherMetadata};

/// The provider name of `wrap.man` (PROTOCOL.md 16.12).
pub const PROVIDER_NAME: &str = "WRAP-wrapd";

/// The provider GUID: the EventSource name-hash of [`PROVIDER_NAME`]
/// (`{ed7df5b2-4f3a-5802-a38d-9d4a85eefd46}`; derivation checked by a unit test). `wrap.man`
/// declares this `guid`.
pub const PROVIDER_GUID: GUID = GUID::from_u128(0xed7df5b2_4f3a_5802_a38d_9d4a85eefd46);

/// Channel value of `WRAP/Operational` in `wrap.man`.
pub const CHANNEL: u8 = 16;

/// The keyword `mc.exe` assigns to the first channel (bit 63); events must carry it to be routed.
pub const CHANNEL_KEYWORD: u64 = 0x8000_0000_0000_0000;

/// Event ids of PROTOCOL.md 16.12.
pub mod ids {
    /// Every `seal` (`seq`, `cumulative_hash`, `count`).
    pub const SEAL: u16 = 1101;
    /// `unclean_shutdown`.
    pub const UNCLEAN_SHUTDOWN: u16 = 1102;
    /// `auth_fail` (rate-limited per source), including `crl_stale`.
    pub const AUTH_FAIL: u16 = 1201;
    /// `auth_fail` reason `cert_time`.
    pub const AUTH_FAIL_CERT_TIME: u16 = 1202;
    /// `policy_load` with `ok:false`.
    pub const POLICY_LOAD_FAILED: u16 = 1301;
    /// Policy load warnings (13.3, 13.5, 16.3).
    pub const POLICY_WARNING: u16 = 1302;
    /// `policy_load` with `ok:true`.
    pub const POLICY_LOADED: u16 = 1303;
    /// `crl_load` (Information or Error).
    pub const CRL_LOAD: u16 = 1401;
    /// `session_open`.
    pub const SESSION_OPEN: u16 = 1501;
    /// `session_close`.
    pub const SESSION_CLOSE: u16 = 1502;
    /// `session_takeover` (rate-limited per principal).
    pub const SESSION_TAKEOVER: u16 = 1503;
    /// Takeover cap reached (8.3).
    pub const TAKEOVER_CAP: u16 = 1504;
    /// `kill_process`.
    pub const KILL_PROCESS: u16 = 1601;
    /// `scratch_tamper`.
    pub const SCRATCH_TAMPER: u16 = 1701;
    /// This host was superseded at the relay (14.5).
    pub const SUPERSEDED: u16 = 1801;
}

/// ETW levels used by the 16.12 events.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EventLevel {
    /// `win:Error` (2).
    Error,
    /// `win:Warning` (3).
    Warning,
    /// `win:Informational` (4).
    Information,
}

impl EventLevel {
    fn raw(self) -> u8 {
        match self {
            EventLevel::Error => 2,
            EventLevel::Warning => 3,
            EventLevel::Information => 4,
        }
    }
}

/// A registered ETW provider handle for `WRAP-wrapd`; unregistered on drop.
///
/// `audit::EventLogSink` is implemented for it by delegating `emit(event)` to
/// [`EtwSink::write`] with the event's id, level and strings.
pub struct EtwSink {
    handle: REGHANDLE,
}

// SAFETY: a REGHANDLE is an opaque registration cookie; EventWriteTransfer is documented as
// callable concurrently from any thread on the same handle.
unsafe impl Send for EtwSink {}
// SAFETY: as above; the handle is never mutated after registration.
unsafe impl Sync for EtwSink {}

/// Registers the provider if its manifest is installed; `None` otherwise (PROTOCOL.md 16.12).
#[must_use]
pub fn open() -> Option<EtwSink> {
    if !publisher_installed() {
        return None;
    }
    let mut handle = REGHANDLE::default();
    // SAFETY: `PROVIDER_GUID` is a static; no enable callback; `handle` is a valid out-pointer.
    let rc = unsafe { EventRegister(&PROVIDER_GUID, None, None, &mut handle) };
    if rc != 0 {
        tracing::warn!(error = rc, "EventRegister failed");
        return None;
    }
    Some(EtwSink { handle })
}

/// Whether the `WRAP-wrapd` publisher is registered with the Event Log service.
fn publisher_installed() -> bool {
    let wide: Vec<u16> = PROVIDER_NAME
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    // SAFETY: `wide` is NUL-terminated; local session; the handle is closed below.
    match unsafe { EvtOpenPublisherMetadata(None, PCWSTR(wide.as_ptr()), PCWSTR::null(), 0, 0) } {
        Ok(h) => {
            // SAFETY: closing the handle just opened.
            unsafe {
                let _ = EvtClose(h);
            }
            true
        }
        Err(_) => false,
    }
}

impl EtwSink {
    /// Writes event `id` at `level` with `strings` as its payload, in order. Failures (no session
    /// listening is not a failure) are returned for logging; the audit file stays authoritative.
    ///
    /// # Errors
    /// Returns the `EventWriteTransfer` error code.
    pub fn write(&self, id: u16, level: EventLevel, strings: &[String]) -> io::Result<()> {
        let descriptor = EVENT_DESCRIPTOR {
            Id: id,
            Version: 0,
            Channel: CHANNEL,
            Level: level.raw(),
            Opcode: 0,
            Task: 0,
            Keyword: CHANNEL_KEYWORD,
        };
        let wide: Vec<Vec<u16>> = strings
            .iter()
            .map(|s| s.encode_utf16().chain(std::iter::once(0)).collect())
            .collect();
        let data: Vec<EVENT_DATA_DESCRIPTOR> = wide
            .iter()
            .map(|w| EVENT_DATA_DESCRIPTOR {
                Ptr: w.as_ptr() as *const c_void as u64,
                Size: std::mem::size_of_val(w.as_slice()) as u32,
                ..Default::default()
            })
            .collect();
        // SAFETY: `descriptor`, `data` and the strings it points into outlive the call.
        let rc = unsafe {
            EventWriteTransfer(
                self.handle,
                &descriptor,
                None,
                None,
                if data.is_empty() { None } else { Some(&data) },
            )
        };
        if rc == 0 {
            Ok(())
        } else {
            Err(io::Error::from_raw_os_error(rc as i32))
        }
    }
}

impl Drop for EtwSink {
    fn drop(&mut self) {
        // SAFETY: registered by `open`; unregistered once.
        unsafe {
            let _ = EventUnregister(self.handle);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The EventSource name-based GUID: SHA-1 over a fixed namespace and the upper-cased name in
    /// UTF-16BE, first 16 bytes, version nibble 5.
    fn eventsource_guid(name: &str) -> GUID {
        let mut input = vec![
            0x48, 0x2C, 0x2D, 0xB2, 0xC3, 0x90, 0x47, 0xC8, 0x87, 0xF8, 0x1A, 0x15, 0xBF, 0xC1,
            0x30, 0xFB,
        ];
        for unit in name.to_uppercase().encode_utf16() {
            input.extend_from_slice(&unit.to_be_bytes());
        }
        let h = crate::win::sid::sha1(&input);
        let mut b = [0u8; 16];
        b.copy_from_slice(&h[..16]);
        b[7] = (b[7] & 0x0F) | 0x50;
        GUID {
            data1: u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
            data2: u16::from_le_bytes([b[4], b[5]]),
            data3: u16::from_le_bytes([b[6], b[7]]),
            data4: [b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]],
        }
    }

    #[test]
    fn provider_guid_is_name_derived() {
        assert_eq!(eventsource_guid(PROVIDER_NAME), PROVIDER_GUID);
    }

    /// `wrap.man` declares the provider, channel and every event id this module writes, with the
    /// level of 16.12 (the descriptors `mc.exe` generates from it must equal ours).
    #[test]
    fn manifest_matches_descriptors() {
        let man = include_str!("../../wrap.man");
        assert!(man.contains(&format!("name=\"{PROVIDER_NAME}\"")));
        assert!(man.contains("guid=\"{ed7df5b2-4f3a-5802-a38d-9d4a85eefd46}\""));
        assert!(man.contains(&format!("value=\"{CHANNEL}\"")));
        assert_eq!(
            man.matches("chid=").count(),
            1,
            "one channel: keyword bit 63"
        );
        let events = [
            (ids::SEAL, "win:Informational"),
            (ids::UNCLEAN_SHUTDOWN, "win:Error"),
            (ids::AUTH_FAIL, "win:Warning"),
            (ids::AUTH_FAIL_CERT_TIME, "win:Warning"),
            (ids::POLICY_LOAD_FAILED, "win:Error"),
            (ids::POLICY_WARNING, "win:Warning"),
            (ids::POLICY_LOADED, "win:Informational"),
            (ids::CRL_LOAD, "win:Informational"),
            (ids::SESSION_OPEN, "win:Informational"),
            (ids::SESSION_CLOSE, "win:Informational"),
            (ids::SESSION_TAKEOVER, "win:Warning"),
            (ids::TAKEOVER_CAP, "win:Error"),
            (ids::KILL_PROCESS, "win:Informational"),
            (ids::SCRATCH_TAMPER, "win:Error"),
            (ids::SUPERSEDED, "win:Warning"),
        ];
        for (id, level) in events {
            let decl = format!(
                "<event value=\"{id}\" version=\"0\" level=\"{level}\" opcode=\"win:Info\""
            );
            assert!(man.contains(&decl), "wrap.man lacks {decl}");
        }
        assert_eq!(man.matches("<event value=").count(), events.len());
    }
}
