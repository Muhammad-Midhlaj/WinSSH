//! Console code page (PROTOCOL.md 16.8; INTERFACES.md `win::codepage`).
//!
//! The host's declared default code page is `GetOEMCP()`, never `GetConsoleOutputCP()`: the
//! latter describes the caller's own console, which a session-0 service does not have, and it
//! never describes a redirected child's pipe. The host never transcodes; the value is only
//! echoed on `output` events (9.2) and reported in `hello.host.codepage` (9.1).

use windows::Win32::Globalization::GetOEMCP;

/// The OEM code page of the host (16.8): the default of `execute.codepage` (9.2) and the value
/// of `hello.host.codepage` (9.1).
pub fn oem() -> u32 {
    // SAFETY: `GetOEMCP` takes no arguments, touches no caller memory and cannot fail.
    unsafe { GetOEMCP() }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(windows)]
    #[test]
    fn oem_code_page_is_in_range() {
        let cp = oem();
        // 9.2: `codepage` is 1..65535; the OEM page of any Windows install is a positive id.
        assert!((1..=65_535).contains(&cp), "unexpected OEM code page {cp}");
    }
}
