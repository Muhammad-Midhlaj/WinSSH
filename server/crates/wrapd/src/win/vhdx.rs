//! Hard scratch quota: a per-session fixed-size VHDX mounted at the scratch path (INTERFACES.md,
//! `win::vhdx`; PROTOCOL.md 12.6, 16.2.1). Optional; used only when a rule sets
//! `scratch_quota_mode = "hard"`.
//!
//! [`mount_fixed`] creates a fully allocated VHDX, attaches it **without** permanent lifetime (the
//! attachment lives as long as `wrapd` holds the virtual-disk handle, so a crash detaches it),
//! initialises, partitions and NTFS-formats it, and mounts the volume on an empty directory with
//! `SetVolumeMountPointW`. `SeManageVolumePrivilege` is enabled only on the calling thread, only
//! for the duration of the call ([`privileges::enable_thread`], 16.2.1).
//!
//! Initialising, partitioning and formatting have no documented Win32 API short of raw disk
//! IOCTLs plus the undocumented `fmifs!FormatEx`, so that step runs the in-box Storage module
//! (`Initialize-Disk`, `New-Partition`, `Format-Volume`) in a non-interactive `powershell.exe`;
//! the disk number is passed through the environment, never interpolated into the script. The
//! call is blocking (seconds): call it from `spawn_blocking`, never while impersonating.
//!
//! The new volume's root carries NTFS's default DACL; the caller (`scratch`) applies the 12.5
//! protected DACL to `mount_point` after mounting. [`unmount`] removes the mount point and
//! detaches; deleting the `.vhdx` file is the caller's.

use std::collections::HashMap;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use parking_lot::Mutex;
use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::{HANDLE, WIN32_ERROR};
use windows::Win32::Storage::FileSystem::{DeleteVolumeMountPointW, SetVolumeMountPointW};
use windows::Win32::Storage::Vhd::{
    AttachVirtualDisk, CreateVirtualDisk, DetachVirtualDisk, GetVirtualDiskPhysicalPath,
    ATTACH_VIRTUAL_DISK_FLAG_NO_DRIVE_LETTER, ATTACH_VIRTUAL_DISK_PARAMETERS,
    ATTACH_VIRTUAL_DISK_VERSION_1, CREATE_VIRTUAL_DISK_FLAG_FULL_PHYSICAL_ALLOCATION,
    CREATE_VIRTUAL_DISK_PARAMETERS, CREATE_VIRTUAL_DISK_VERSION_2, DETACH_VIRTUAL_DISK_FLAG_NONE,
    VIRTUAL_DISK_ACCESS_NONE, VIRTUAL_STORAGE_TYPE, VIRTUAL_STORAGE_TYPE_DEVICE_VHDX,
    VIRTUAL_STORAGE_TYPE_VENDOR_MICROSOFT,
};

use super::handle::{from_win32, HandleExt, OwnedHandle};
use super::privileges::{self, SE_MANAGE_VOLUME};

/// Attached disks by mount point; dropping a handle detaches its disk.
static MOUNTS: Mutex<Option<HashMap<PathBuf, OwnedHandle>>> = Mutex::new(None);

/// The Storage-module script; reads the disk number from `WRAP_VHDX_DISK` and prints the new
/// volume's `\\?\Volume{…}\` path.
const FORMAT_SCRIPT: &str = "$ErrorActionPreference='Stop'; \
$n=[int]$env:WRAP_VHDX_DISK; \
Initialize-Disk -Number $n -PartitionStyle GPT | Out-Null; \
$p=New-Partition -DiskNumber $n -UseMaximumSize; \
Format-Volume -Partition $p -FileSystem NTFS -Confirm:$false -Force | Out-Null; \
$v=(Get-Partition -DiskNumber $n -PartitionNumber $p.PartitionNumber).AccessPaths | \
Where-Object { $_ -like '\\\\?\\Volume*' } | Select-Object -First 1; \
[Console]::Out.Write($v)";

/// Creates a fixed VHDX of `size` bytes at `path`, formats it NTFS and mounts it on the empty
/// directory `mount_point` (created if missing) (PROTOCOL.md 12.6).
///
/// # Errors
/// Returns an error if the privilege is not held (`ERROR_NOT_ALL_ASSIGNED`; `hello` then fails
/// with `policy_denied`), the disk cannot be created/attached/formatted, or the mount fails. On
/// failure nothing stays attached and the `.vhdx` file is removed.
pub fn mount_fixed(path: &Path, size: u64, mount_point: &Path) -> io::Result<()> {
    let key = mount_key(mount_point);
    if MOUNTS.lock().as_ref().is_some_and(|m| m.contains_key(&key)) {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "mount point already in use",
        ));
    }
    let _privilege = privileges::enable_thread(SE_MANAGE_VOLUME)?;
    let disk = create_and_attach(path, size)?;
    match format_and_mount(&disk, mount_point) {
        Ok(()) => {
            MOUNTS
                .lock()
                .get_or_insert_with(HashMap::new)
                .insert(key, disk);
            Ok(())
        }
        Err(e) => {
            detach(disk);
            let _ = std::fs::remove_file(path);
            Err(e)
        }
    }
}

/// Removes the volume mount point at `mount_point` and detaches its VHDX (PROTOCOL.md 12.6,
/// session close). The `.vhdx` file is left for the caller to delete.
///
/// # Errors
/// Returns an error if no disk is mounted there or the mount point cannot be removed; the disk is
/// detached in either case once found.
pub fn unmount(mount_point: &Path) -> io::Result<()> {
    let key = mount_key(mount_point);
    let disk = MOUNTS
        .lock()
        .as_mut()
        .and_then(|m| m.remove(&key))
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no VHDX mounted there"))?;
    let wide = wide_dir(mount_point);
    // SAFETY: `wide` is a NUL-terminated directory path with a trailing backslash.
    let removed =
        unsafe { DeleteVolumeMountPointW(PCWSTR(wide.as_ptr())) }.map_err(io::Error::other);
    detach(disk);
    removed
}

/// `CreateVirtualDisk` (fixed, V2) + `AttachVirtualDisk` (no drive letter, not permanent).
fn create_and_attach(path: &Path, size: u64) -> io::Result<OwnedHandle> {
    let storage = VIRTUAL_STORAGE_TYPE {
        DeviceId: VIRTUAL_STORAGE_TYPE_DEVICE_VHDX,
        VendorId: VIRTUAL_STORAGE_TYPE_VENDOR_MICROSOFT,
    };
    let mut params = CREATE_VIRTUAL_DISK_PARAMETERS {
        Version: CREATE_VIRTUAL_DISK_VERSION_2,
        ..Default::default()
    };
    params.Anonymous.Version2.MaximumSize = size;
    let wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let mut raw = HANDLE::default();
    // SAFETY: every pointer is valid for the call; V2 parameters require VIRTUAL_DISK_ACCESS_NONE.
    let rc = unsafe {
        CreateVirtualDisk(
            &storage,
            PCWSTR(wide.as_ptr()),
            VIRTUAL_DISK_ACCESS_NONE,
            None,
            CREATE_VIRTUAL_DISK_FLAG_FULL_PHYSICAL_ALLOCATION,
            0,
            &params,
            None,
            &mut raw,
        )
    };
    win32(rc)?;
    // SAFETY: `raw` is the virtual-disk handle just created; we own it.
    let disk = unsafe { from_win32(raw) };
    let attach = ATTACH_VIRTUAL_DISK_PARAMETERS {
        Version: ATTACH_VIRTUAL_DISK_VERSION_1,
        ..Default::default()
    };
    // SAFETY: `disk` is open; no security descriptor; synchronous.
    let rc = unsafe {
        AttachVirtualDisk(
            disk.as_win32(),
            None,
            ATTACH_VIRTUAL_DISK_FLAG_NO_DRIVE_LETTER,
            0,
            Some(&attach),
            None,
        )
    };
    if let Err(e) = win32(rc) {
        drop(disk);
        let _ = std::fs::remove_file(path);
        return Err(e);
    }
    Ok(disk)
}

/// Formats the attached disk and mounts its volume on `mount_point`.
fn format_and_mount(disk: &OwnedHandle, mount_point: &Path) -> io::Result<()> {
    let number = physical_disk_number(disk)?;
    let volume = format_disk(number)?;
    std::fs::create_dir_all(mount_point)?;
    let mp = wide_dir(mount_point);
    let vol: Vec<u16> = volume.encode_utf16().chain(std::iter::once(0)).collect();
    // SAFETY: both strings are NUL-terminated; the mount point ends in a backslash and the volume
    // name is the `\\?\Volume{GUID}\` form.
    unsafe { SetVolumeMountPointW(PCWSTR(mp.as_ptr()), PCWSTR(vol.as_ptr())) }
        .map_err(io::Error::other)
}

/// `\\.\PhysicalDriveN` → `N`.
fn physical_disk_number(disk: &OwnedHandle) -> io::Result<u32> {
    let mut buf = vec![0u16; 260];
    let mut bytes = (buf.len() * 2) as u32;
    // SAFETY: `buf` holds `bytes` bytes.
    let rc =
        unsafe { GetVirtualDiskPhysicalPath(disk.as_win32(), &mut bytes, PWSTR(buf.as_mut_ptr())) };
    win32(rc)?;
    let s = String::from_utf16_lossy(&buf[..(bytes as usize / 2)]);
    parse_physical_drive(s.trim_end_matches('\0'))
        .ok_or_else(|| io::Error::other(format!("unexpected physical path {s:?}")))
}

fn parse_physical_drive(path: &str) -> Option<u32> {
    let upper = path.to_ascii_uppercase();
    upper.strip_prefix(r"\\.\PHYSICALDRIVE")?.parse().ok()
}

/// Runs the Storage-module script for disk `number`; returns the volume GUID path.
fn format_disk(number: u32) -> io::Result<String> {
    let system_root = std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into());
    let exe = PathBuf::from(system_root).join(r"System32\WindowsPowerShell\v1.0\powershell.exe");
    let out = Command::new(exe)
        .args([
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            FORMAT_SCRIPT,
        ])
        .env("WRAP_VHDX_DISK", number.to_string())
        .stdin(Stdio::null())
        .output()?;
    let volume = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    if !out.status.success() || !volume.starts_with(r"\\?\Volume") {
        let err = String::from_utf8_lossy(&out.stderr);
        let first = err
            .lines()
            .find(|l| !l.trim().is_empty())
            .unwrap_or("no output");
        return Err(io::Error::other(format!(
            "formatting the VHDX failed: {first}"
        )));
    }
    Ok(if volume.ends_with('\\') {
        volume
    } else {
        format!("{volume}\\")
    })
}

/// Detaches and closes a disk (errors ignored: closing the handle detaches a non-permanent disk).
fn detach(disk: OwnedHandle) {
    // SAFETY: `disk` is an attached virtual-disk handle we own.
    let _ = unsafe { DetachVirtualDisk(disk.as_win32(), DETACH_VIRTUAL_DISK_FLAG_NONE, 0) };
    drop(disk);
}

/// The registry key for a mount point (case-insensitive, no trailing separator).
fn mount_key(mount_point: &Path) -> PathBuf {
    PathBuf::from(
        mount_point
            .to_string_lossy()
            .trim_end_matches(['\\', '/'])
            .to_ascii_lowercase(),
    )
}

/// NUL-terminated UTF-16 of a directory path with exactly one trailing backslash.
fn wide_dir(dir: &Path) -> Vec<u16> {
    let mut s = dir
        .to_string_lossy()
        .trim_end_matches(['\\', '/'])
        .to_owned();
    s.push('\\');
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn win32(rc: WIN32_ERROR) -> io::Result<()> {
    if rc.0 == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(rc.0 as i32))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_physical_drive() {
        assert_eq!(parse_physical_drive(r"\\.\PhysicalDrive3"), Some(3));
        assert_eq!(parse_physical_drive(r"\\.\PHYSICALDRIVE12"), Some(12));
        assert_eq!(parse_physical_drive(r"C:\x"), None);
    }

    #[test]
    fn mount_paths_normalise() {
        assert_eq!(mount_key(Path::new(r"C:\A\B\")), PathBuf::from(r"c:\a\b"));
        let w = wide_dir(Path::new(r"C:\A\B"));
        assert_eq!(String::from_utf16_lossy(&w[..w.len() - 1]), r"C:\A\B\");
    }
}
