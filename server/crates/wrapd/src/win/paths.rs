//! Handle-based, reparse-safe path primitives (PROTOCOL.md 12.5, 13.4, 9.5, 9.6, 16.8;
//! INTERFACES.md `win::paths`).
//!
//! Everything here works on handles so that the path an operation acts on is the path that was
//! checked: canonicalisation opens first and asks the kernel for the final path
//! (`GetFinalPathNameByHandleW`, 13.4 step 3); directory traversal opens each entry **relative
//! to the parent directory handle** with `NtCreateFile(RootDirectory = parent)` and
//! `FILE_OPEN_REPARSE_POINT`, never by re-resolving a full path (12.5); commits rename and
//! delete through the open handle (`FileRenameInfoEx`, `FileDispositionInfoEx`, 9.6).
//!
//! The `\\?\` prefix is applied by the caller after authorization (13.4 step 7, 16.8); the
//! canonicalisation open takes the plain string so that Win32 normalisation applies, which is
//! exactly what the final-path check is meant to see through. Impersonation is the caller's
//! business (16.4): nothing here impersonates or awaits.

use std::ffi::{c_void, OsStr};
use std::io;
use std::mem::{offset_of, size_of, zeroed};
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::ptr;
use std::slice;

use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::{
    RtlNtStatusToDosError, ERROR_INVALID_PARAMETER, ERROR_NOT_SUPPORTED, ERROR_NO_MORE_FILES,
    GENERIC_READ, HANDLE, NTSTATUS, OBJ_CASE_INSENSITIVE, UNICODE_STRING,
};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FileAttributeTagInfo, FileBasicInfo, FileDispositionInfo, FileDispositionInfoEx,
    FileFullDirectoryInfo, FileFullDirectoryRestartInfo, FileRenameInfo, FileRenameInfoEx,
    FileStandardInfo, FlushFileBuffers, GetDriveTypeW, GetFileAttributesW,
    GetFileInformationByHandleEx, GetFileType, GetFinalPathNameByHandleW, MoveFileExW,
    SetFileInformationByHandle, DELETE, FILE_ADD_FILE, FILE_ATTRIBUTE_DIRECTORY,
    FILE_ATTRIBUTE_HIDDEN, FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_REPARSE_POINT,
    FILE_ATTRIBUTE_TAG_INFO, FILE_BASIC_INFO, FILE_CREATION_DISPOSITION,
    FILE_DISPOSITION_FLAG_DELETE, FILE_DISPOSITION_FLAG_POSIX_SEMANTICS, FILE_DISPOSITION_INFO,
    FILE_DISPOSITION_INFO_EX, FILE_DISPOSITION_INFO_EX_FLAGS, FILE_FLAGS_AND_ATTRIBUTES,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FULL_DIR_INFO, FILE_GENERIC_READ, FILE_INFO_BY_HANDLE_CLASS,
    FILE_LIST_DIRECTORY, FILE_READ_ATTRIBUTES, FILE_RENAME_INFO, FILE_SHARE_DELETE,
    FILE_SHARE_MODE, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_STANDARD_INFO, FILE_TYPE_DISK,
    INVALID_FILE_ATTRIBUTES, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MOVE_FILE_FLAGS,
    OPEN_EXISTING, SYNCHRONIZE, VOLUME_NAME_DOS,
};
use windows::Win32::System::WindowsProgramming::DRIVE_FIXED;
use windows::Win32::System::IO::IO_STATUS_BLOCK;

use crate::win::handle::{from_win32, OwnedHandle};

/// `FILE_RENAME_FLAG_REPLACE_IF_EXISTS` (winbase.h).
pub const FILE_RENAME_FLAG_REPLACE_IF_EXISTS: u32 = 0x0000_0001;
/// `FILE_RENAME_FLAG_POSIX_SEMANTICS` (winbase.h).
pub const FILE_RENAME_FLAG_POSIX_SEMANTICS: u32 = 0x0000_0002;

// NT create-file constants (ntifs.h) for the handle-relative open.
const FILE_OPEN: u32 = 0x0000_0001;
const FILE_SYNCHRONOUS_IO_NONALERT: u32 = 0x0000_0020;
const FILE_OPEN_FOR_BACKUP_INTENT: u32 = 0x0000_4000;
const FILE_OPEN_REPARSE_POINT: u32 = 0x0020_0000;

/// Offset between the FILETIME epoch (1601-01-01) and the Unix epoch, in 100 ns units.
const FILETIME_UNIX_EPOCH_OFFSET: i64 = 116_444_736_000_000_000;

/// Size of the directory-listing buffer (entries are iterated in batches of this many bytes).
const LIST_DIR_BUFFER_BYTES: usize = 64 * 1024;

fn wide_nul(s: &OsStr) -> Vec<u16> {
    let mut v: Vec<u16> = s.encode_wide().collect();
    v.push(0);
    v
}

/// Whether `s` is a plain drive-letter path (`X:\...` or `X:`), as 13.4 step 4 requires of a
/// canonical path that is not covered by a root.
pub fn is_drive_letter_path(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' && (b.len() == 2 || b[2] == b'\\')
}

/// `GetDriveTypeW` of the volume of a drive-letter path (`DRIVE_FIXED` = 3, …); `None` when
/// the path is not a drive-letter path.
pub fn drive_type(display: &str) -> Option<u32> {
    if !is_drive_letter_path(display) {
        return None;
    }
    let root = wide_nul(OsStr::new(&format!("{}\\", &display[..2])));
    // SAFETY: `root` is a NUL-terminated UTF-16 string alive for the call.
    Some(unsafe { GetDriveTypeW(PCWSTR(root.as_ptr())) })
}

/// 13.4 step 4: a drive-letter path on a fixed local volume.
pub fn is_fixed_local_volume(display: &str) -> bool {
    drive_type(display) == Some(DRIVE_FIXED)
}

/// `CreateFileW` with explicit access, sharing, disposition and flags; the handle is
/// non-inheritable (16.5). `path` may be plain or `\\?\`-prefixed.
pub fn create_file(
    path: &Path,
    access: u32,
    share: FILE_SHARE_MODE,
    disposition: FILE_CREATION_DISPOSITION,
    flags: FILE_FLAGS_AND_ATTRIBUTES,
) -> io::Result<OwnedHandle> {
    let w = wide_nul(path.as_os_str());
    // SAFETY: `w` is a NUL-terminated UTF-16 string alive for the call; no security attributes
    // (non-inheritable), no template.
    let h = unsafe {
        CreateFileW(
            PCWSTR(w.as_ptr()),
            access,
            share,
            None,
            disposition,
            flags,
            None,
        )
    }
    .map_err(to_io)?;
    // SAFETY: a handle just returned by `CreateFileW`.
    Ok(unsafe { from_win32(h) })
}

/// The authorization open of 13.4 step 2 with a specific access mask: `FILE_FLAG_BACKUP_SEMANTICS`,
/// `FILE_SHARE_READ | FILE_SHARE_WRITE`, `OPEN_EXISTING`. `path` is the lexically normalised
/// request string (no `\\?\` prefix, so Win32 normalisation applies before the final-path
/// check). Runs under impersonation in the caller (16.4).
pub fn open_for_canonicalise_with(path: &str, access: u32) -> io::Result<OwnedHandle> {
    create_file(
        Path::new(path),
        access,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS,
    )
}

/// The authorization open of 13.4 step 2. With `write_parent` the handle is the target's
/// parent directory opened with `FILE_ADD_FILE` in addition to read (9.6 creates the temporary file there),
/// so the OS access check matches the write that follows (9.6); otherwise `GENERIC_READ`
/// (9.5: the same open serves canonicalisation and the read).
pub fn open_for_canonicalise(path: &str, write_parent: bool) -> io::Result<OwnedHandle> {
    let access = if write_parent {
        FILE_GENERIC_READ.0 | FILE_ADD_FILE.0
    } else {
        GENERIC_READ.0
    };
    open_for_canonicalise_with(path, access)
}

/// `GetFinalPathNameByHandleW(VOLUME_NAME_DOS)` (13.4 step 3): the canonical final path **with**
/// its `\\?\` (or `\\?\UNC\`) prefix, as the API returns it; `pathrules::strip_verbatim` gives
/// the display form.
pub fn final_path(h: HANDLE) -> io::Result<String> {
    let mut buf = vec![0u16; 1024];
    loop {
        // SAFETY: `buf` is a valid output slice; the function writes at most its length.
        let n = unsafe { GetFinalPathNameByHandleW(h, &mut buf, VOLUME_NAME_DOS) } as usize;
        if n == 0 {
            return Err(io::Error::last_os_error());
        }
        if n < buf.len() {
            return Ok(String::from_utf16_lossy(&buf[..n]));
        }
        // `n` is the required length including the NUL.
        buf.resize(n + 1, 0);
    }
}

/// `GetFileType(h) == FILE_TYPE_DISK` (13.4 step 3: `NUL`, `COM1` and friends are not).
pub fn is_disk_file(h: HANDLE) -> io::Result<bool> {
    // SAFETY: plain query on a handle the caller owns.
    Ok(unsafe { GetFileType(h) } == FILE_TYPE_DISK)
}

/// `GetFileInformationByHandleEx` for a fixed-size information class.
fn query_info<T>(h: HANDLE, class: FILE_INFO_BY_HANDLE_CLASS) -> io::Result<T> {
    // SAFETY: an all-zero buffer of the right size is a valid output buffer for these plain
    // C information structs; the kernel fills it completely on success.
    let mut info: T = unsafe { zeroed() };
    // SAFETY: `info` is a valid buffer of `size_of::<T>()` bytes for the duration of the call.
    unsafe {
        GetFileInformationByHandleEx(
            h,
            class,
            (&mut info as *mut T).cast::<c_void>(),
            size_of::<T>() as u32,
        )
    }
    .map_err(to_io)?;
    Ok(info)
}

/// `(FileAttributes, ReparseTag)` of an open handle (`FileAttributeTagInfo`).
pub fn handle_attributes(h: HANDLE) -> io::Result<(u32, u32)> {
    let info: FILE_ATTRIBUTE_TAG_INFO = query_info(h, FileAttributeTagInfo)?;
    Ok((info.FileAttributes, info.ReparseTag))
}

/// Whether the open handle is a reparse point (13.4 step 6, 12.5; meaningful for handles
/// opened with `FILE_FLAG_OPEN_REPARSE_POINT` / [`open_relative`] without following).
pub fn handle_is_reparse_point(h: HANDLE) -> io::Result<bool> {
    Ok(handle_attributes(h)?.0 & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0)
}

/// Whether the open handle is a directory.
pub fn handle_is_directory(h: HANDLE) -> io::Result<bool> {
    Ok(handle_attributes(h)?.0 & FILE_ATTRIBUTE_DIRECTORY.0 != 0)
}

/// `GetFileAttributesW(path) & FILE_ATTRIBUTE_REPARSE_POINT` on a `\\?\` path. A path-based
/// check is racy by nature; the handle-based [`handle_is_reparse_point`] is what the commit
/// paths of 9.6 use.
pub fn is_reparse_point(path_verbatim: &Path) -> io::Result<bool> {
    let w = wide_nul(path_verbatim.as_os_str());
    // SAFETY: `w` is a NUL-terminated UTF-16 string alive for the call.
    let attrs = unsafe { GetFileAttributesW(PCWSTR(w.as_ptr())) };
    if attrs == INVALID_FILE_ATTRIBUTES {
        return Err(io::Error::last_os_error());
    }
    Ok(attrs & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0)
}

/// Size, last-write time and attributes of an open file (9.5 `size`, `mtime_ms`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FileInfo {
    /// `EndOfFile` in bytes.
    pub size: u64,
    /// Last write time as Unix ms.
    pub mtime_ms: i64,
    /// `FILE_ATTRIBUTE_*` bits.
    pub attributes: u32,
    /// `FILE_ATTRIBUTE_DIRECTORY` is set.
    pub is_dir: bool,
}

/// Converts a FILETIME value (100 ns since 1601) to Unix ms.
pub fn filetime_to_unix_ms(ft: i64) -> i64 {
    (ft - FILETIME_UNIX_EPOCH_OFFSET).div_euclid(10_000)
}

/// `FileStandardInfo` + `FileBasicInfo` of an open handle.
pub fn file_info(h: HANDLE) -> io::Result<FileInfo> {
    let std_info: FILE_STANDARD_INFO = query_info(h, FileStandardInfo)?;
    let basic: FILE_BASIC_INFO = query_info(h, FileBasicInfo)?;
    Ok(FileInfo {
        size: u64::try_from(std_info.EndOfFile).unwrap_or(0),
        mtime_ms: filetime_to_unix_ms(basic.LastWriteTime),
        attributes: basic.FileAttributes,
        is_dir: std_info.Directory,
    })
}

/// Clears the hidden attribute of the file behind `h` and keeps the others (9.6: the temporary
/// file is hidden, the committed target is not). The handle needs `FILE_WRITE_ATTRIBUTES`.
pub fn clear_hidden(h: HANDLE) -> io::Result<()> {
    let attributes = file_info(h)?.attributes;
    let mut kept = attributes & !FILE_ATTRIBUTE_HIDDEN.0;
    if kept == attributes {
        return Ok(());
    }
    if kept == 0 {
        // 0 means "leave the attributes as they are".
        kept = FILE_ATTRIBUTE_NORMAL.0;
    }
    // A zero time leaves that timestamp unchanged.
    let basic = FILE_BASIC_INFO {
        FileAttributes: kept,
        ..Default::default()
    };
    // SAFETY: `basic` is a valid struct of the declared size for the call.
    unsafe {
        SetFileInformationByHandle(
            h,
            FileBasicInfo,
            (&basic as *const FILE_BASIC_INFO).cast::<c_void>(),
            size_of::<FILE_BASIC_INFO>() as u32,
        )
    }
    .map_err(to_io)
}

/// How [`open_relative`] opens an entry (the `flags` of INTERFACES.md `open_relative`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RelativeOpen {
    /// Desired access (`FILE_ACCESS_RIGHTS` bits); `SYNCHRONIZE` is always added.
    pub access: u32,
    /// Follow a reparse point instead of opening it as the leaf. The 12.5 traversal never sets
    /// this: a junction or symlink is opened as an entry and never descended into.
    pub follow_reparse: bool,
}

impl RelativeOpen {
    /// Attributes only (sizing an entry during the quota walk, 12.6).
    pub const ATTRIBUTES: RelativeOpen = RelativeOpen {
        access: FILE_READ_ATTRIBUTES.0,
        follow_reparse: false,
    };
    /// Listing a subdirectory (12.5 traversal).
    pub const LIST: RelativeOpen = RelativeOpen {
        access: FILE_LIST_DIRECTORY.0 | FILE_READ_ATTRIBUTES.0,
        follow_reparse: false,
    };
    /// Deleting an entry by handle ([`delete_by_handle`]).
    pub const DELETE: RelativeOpen = RelativeOpen {
        access: DELETE.0 | FILE_READ_ATTRIBUTES.0,
        follow_reparse: false,
    };
}

/// `OBJECT_ATTRIBUTES` (ntdef.h); declared here because the `Wdk_Foundation` feature is not
/// enabled for the `windows` crate.
#[repr(C)]
struct ObjectAttributes {
    length: u32,
    root_directory: HANDLE,
    object_name: *const UNICODE_STRING,
    attributes: u32,
    security_descriptor: *const c_void,
    security_quality_of_service: *const c_void,
}

#[link(name = "ntdll")]
extern "system" {
    fn NtCreateFile(
        file_handle: *mut HANDLE,
        desired_access: u32,
        object_attributes: *const ObjectAttributes,
        io_status_block: *mut IO_STATUS_BLOCK,
        allocation_size: *const i64,
        file_attributes: u32,
        share_access: u32,
        create_disposition: u32,
        create_options: u32,
        ea_buffer: *const c_void,
        ea_length: u32,
    ) -> NTSTATUS;
}

/// Rejects anything that is not a single, plain directory entry name.
fn validate_component(name: &str) -> io::Result<()> {
    if name.is_empty() || name == "." || name == ".." || name.contains(['\\', '/', '\0', ':']) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a plain directory entry name",
        ));
    }
    Ok(())
}

/// Opens `name` **relative to the directory handle** `dir` with `NtCreateFile(RootDirectory =
/// dir)` (12.5): the parent is never re-resolved, and without `follow_reparse` a junction or
/// symbolic link at `name` is opened as the leaf (`FILE_OPEN_REPARSE_POINT`). `name` must be a
/// single component: no separators, not `.`/`..`, no `:`. The handle is non-inheritable and
/// opened for synchronous I/O with `FILE_OPEN_FOR_BACKUP_INTENT`.
pub fn open_relative(dir: HANDLE, name: &str, flags: RelativeOpen) -> io::Result<OwnedHandle> {
    validate_component(name)?;
    let mut name_w: Vec<u16> = name.encode_utf16().collect();
    let len_bytes = u16::try_from(name_w.len() * size_of::<u16>())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "entry name too long"))?;
    let object_name = UNICODE_STRING {
        Length: len_bytes,
        MaximumLength: len_bytes,
        Buffer: PWSTR(name_w.as_mut_ptr()),
    };
    let attributes = ObjectAttributes {
        length: size_of::<ObjectAttributes>() as u32,
        root_directory: dir,
        object_name: &object_name,
        attributes: OBJ_CASE_INSENSITIVE.0,
        security_descriptor: ptr::null(),
        security_quality_of_service: ptr::null(),
    };
    let mut options = FILE_SYNCHRONOUS_IO_NONALERT | FILE_OPEN_FOR_BACKUP_INTENT;
    if !flags.follow_reparse {
        options |= FILE_OPEN_REPARSE_POINT;
    }
    let mut iosb = IO_STATUS_BLOCK::default();
    let mut handle = HANDLE::default();
    // SAFETY: every pointer refers to a local that outlives the call (`name_w` backs the
    // UNICODE_STRING); `dir` is a directory handle the caller owns; the returned handle is ours.
    let status = unsafe {
        NtCreateFile(
            &mut handle,
            flags.access | SYNCHRONIZE.0,
            &attributes,
            &mut iosb,
            ptr::null(),
            0,
            (FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE).0,
            FILE_OPEN,
            options,
            ptr::null(),
            0,
        )
    };
    if status.0 < 0 {
        // SAFETY: pure conversion of an NTSTATUS value.
        let code = unsafe { RtlNtStatusToDosError(status) };
        return Err(io::Error::from_raw_os_error(code as i32));
    }
    // SAFETY: a handle just returned by `NtCreateFile`.
    Ok(unsafe { from_win32(handle) })
}

/// One directory entry from [`list_dir`] (12.5: a reparse point is a leaf of size zero for the
/// quota walk and is deleted as an entry, never descended into).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirEntry {
    /// Entry name (never `.` or `..`).
    pub name: String,
    /// `FILE_ATTRIBUTE_DIRECTORY`.
    pub is_dir: bool,
    /// `FILE_ATTRIBUTE_REPARSE_POINT` (junction, symbolic link, mount point, …).
    pub is_reparse: bool,
    /// `EndOfFile` in bytes.
    pub size: u64,
    /// `AllocationSize` in bytes (what the volume actually spends on the entry).
    pub allocated: u64,
}

/// Lists a directory **through its handle** (`GetFileInformationByHandleEx(FileFullDirectoryInfo)`),
/// so a traversal never re-resolves the directory's path (12.5).
pub fn list_dir(h: HANDLE) -> io::Result<Vec<DirEntry>> {
    let mut out = Vec::new();
    let mut buf = vec![0u64; LIST_DIR_BUFFER_BYTES / size_of::<u64>()];
    let buf_bytes = buf.len() * size_of::<u64>();
    let header = offset_of!(FILE_FULL_DIR_INFO, FileName);
    let mut class = FileFullDirectoryRestartInfo;
    loop {
        // SAFETY: `buf` is `buf_bytes` long and 8-byte aligned; entries are read below with
        // bounds checks against `buf_bytes`.
        let r = unsafe {
            GetFileInformationByHandleEx(
                h,
                class,
                buf.as_mut_ptr().cast::<c_void>(),
                buf_bytes as u32,
            )
        };
        if let Err(e) = r {
            if win32_code(&e) == ERROR_NO_MORE_FILES.0 {
                break;
            }
            return Err(to_io(e));
        }
        class = FileFullDirectoryInfo;
        let base = buf.as_ptr().cast::<u8>();
        let mut offset = 0usize;
        loop {
            if offset + header > buf_bytes {
                return Err(io::Error::other("malformed directory listing"));
            }
            // SAFETY: `offset + header` lies within `buf` (checked above); `read_unaligned`
            // tolerates any alignment.
            let info: FILE_FULL_DIR_INFO = unsafe {
                base.add(offset)
                    .cast::<FILE_FULL_DIR_INFO>()
                    .read_unaligned()
            };
            let name_units = info.FileNameLength as usize / size_of::<u16>();
            let name_offset = offset + header;
            if name_offset + name_units * size_of::<u16>() > buf_bytes {
                return Err(io::Error::other("malformed directory listing"));
            }
            // SAFETY: the name lies within `buf` (checked above); entries start on 8-byte
            // boundaries and the name offset is even, so the `u16` alignment holds.
            let name_slice =
                unsafe { slice::from_raw_parts(base.add(name_offset).cast::<u16>(), name_units) };
            let name = String::from_utf16_lossy(name_slice);
            if name != "." && name != ".." {
                out.push(DirEntry {
                    name,
                    is_dir: info.FileAttributes & FILE_ATTRIBUTE_DIRECTORY.0 != 0,
                    is_reparse: info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0,
                    size: u64::try_from(info.EndOfFile).unwrap_or(0),
                    allocated: u64::try_from(info.AllocationSize).unwrap_or(0),
                });
            }
            if info.NextEntryOffset == 0 {
                break;
            }
            offset += info.NextEntryOffset as usize;
        }
    }
    Ok(out)
}

/// Whether an error means an information class is not supported here (older OS, non-NTFS
/// volume), i.e. the next fallback should be tried.
fn is_unsupported(e: &io::Error) -> bool {
    matches!(e.raw_os_error(), Some(c) if c as u32 == ERROR_INVALID_PARAMETER.0 || c as u32 == ERROR_NOT_SUPPORTED.0)
}

enum RenameArg {
    Flags(u32),
    Replace(bool),
}

/// `SetFileInformationByHandle(FileRenameInfo[Ex])` with a `FILE_RENAME_INFO` built in a
/// pointer-aligned buffer.
fn set_rename_info(
    h: HANDLE,
    new_verbatim: &Path,
    class: FILE_INFO_BY_HANDLE_CLASS,
    arg: RenameArg,
) -> io::Result<()> {
    let name: Vec<u16> = new_verbatim.as_os_str().encode_wide().collect();
    let name_bytes = name.len() * size_of::<u16>();
    let header = offset_of!(FILE_RENAME_INFO, FileName);
    let total = header + name_bytes + size_of::<u16>();
    let mut buf = vec![0u64; total.div_ceil(size_of::<u64>())];
    let base = buf.as_mut_ptr().cast::<u8>();
    // SAFETY: `buf` is zeroed, 8-byte aligned and at least `total` bytes; the header fields are
    // written in place and the name is copied after them, inside the buffer.
    unsafe {
        let info = base.cast::<FILE_RENAME_INFO>();
        match arg {
            RenameArg::Flags(flags) => (*info).Anonymous.Flags = flags,
            RenameArg::Replace(replace) => (*info).Anonymous.ReplaceIfExists = replace,
        }
        (*info).RootDirectory = HANDLE::default();
        (*info).FileNameLength = name_bytes as u32;
        ptr::copy_nonoverlapping(name.as_ptr(), base.add(header).cast::<u16>(), name.len());
        SetFileInformationByHandle(h, class, base.cast::<c_void>(), total as u32)
    }
    .map_err(to_io)
}

/// Renames the file behind `h` to `new_verbatim` without re-resolving any path component (9.6):
/// `FileRenameInfoEx` with `FILE_RENAME_FLAG_POSIX_SEMANTICS` (and `REPLACE_IF_EXISTS` when
/// `replace`), then `FileRenameInfo`, then `MoveFileExW(MOVEFILE_WRITE_THROUGH)` on the handle's
/// final path where the newer classes are unavailable. The `MoveFileExW` fallback needs the
/// file to be openable with `DELETE` access by a second opener; a caller holding the handle with
/// share mode 0 closes it first and calls [`move_file`] itself.
pub fn rename_by_handle(h: HANDLE, new_verbatim: &Path, replace: bool) -> io::Result<()> {
    let mut flags = FILE_RENAME_FLAG_POSIX_SEMANTICS;
    if replace {
        flags |= FILE_RENAME_FLAG_REPLACE_IF_EXISTS;
    }
    match set_rename_info(h, new_verbatim, FileRenameInfoEx, RenameArg::Flags(flags)) {
        Ok(()) => return Ok(()),
        Err(e) if is_unsupported(&e) => {
            tracing::debug!("FileRenameInfoEx unavailable; trying FileRenameInfo");
        }
        Err(e) => return Err(e),
    }
    match set_rename_info(h, new_verbatim, FileRenameInfo, RenameArg::Replace(replace)) {
        Ok(()) => return Ok(()),
        Err(e) if is_unsupported(&e) => {
            tracing::debug!("FileRenameInfo unavailable; falling back to MoveFileExW");
        }
        Err(e) => return Err(e),
    }
    let old = final_path(h)?;
    move_file(Path::new(&old), new_verbatim, replace)
}

/// `MoveFileExW(old, new, [MOVEFILE_REPLACE_EXISTING |] MOVEFILE_WRITE_THROUGH)` on `\\?\`
/// paths (the 9.6 fallback). `MOVEFILE_COPY_ALLOWED` is never set: a commit is always an
/// atomic same-volume rename.
pub fn move_file(old_verbatim: &Path, new_verbatim: &Path, replace: bool) -> io::Result<()> {
    let old = wide_nul(old_verbatim.as_os_str());
    let new = wide_nul(new_verbatim.as_os_str());
    let mut flags: MOVE_FILE_FLAGS = MOVEFILE_WRITE_THROUGH;
    if replace {
        flags |= MOVEFILE_REPLACE_EXISTING;
    }
    // SAFETY: both strings are NUL-terminated UTF-16 and alive for the call.
    unsafe { MoveFileExW(PCWSTR(old.as_ptr()), PCWSTR(new.as_ptr()), flags) }.map_err(to_io)
}

/// `FlushFileBuffers` (9.6: before the rename and after the append write).
pub fn flush(h: HANDLE) -> io::Result<()> {
    // SAFETY: plain call on a handle the caller owns.
    unsafe { FlushFileBuffers(h) }.map_err(to_io)
}

/// Marks the file or (empty) directory behind `h` for deletion (`FileDispositionInfoEx` with
/// `FILE_DISPOSITION_FLAG_DELETE | FILE_DISPOSITION_FLAG_POSIX_SEMANTICS`, falling back to
/// `FileDispositionInfo`). The handle needs `DELETE` access; a reparse point opened without
/// following is deleted as the link itself (12.5).
pub fn delete_by_handle(h: HANDLE) -> io::Result<()> {
    let ex = FILE_DISPOSITION_INFO_EX {
        Flags: FILE_DISPOSITION_INFO_EX_FLAGS(
            FILE_DISPOSITION_FLAG_DELETE.0 | FILE_DISPOSITION_FLAG_POSIX_SEMANTICS.0,
        ),
    };
    // SAFETY: `ex` is a valid struct of the declared size for the call.
    let r = unsafe {
        SetFileInformationByHandle(
            h,
            FileDispositionInfoEx,
            (&ex as *const FILE_DISPOSITION_INFO_EX).cast::<c_void>(),
            size_of::<FILE_DISPOSITION_INFO_EX>() as u32,
        )
    }
    .map_err(to_io);
    match r {
        Ok(()) => return Ok(()),
        Err(e) if is_unsupported(&e) => {
            tracing::debug!(
                "FileDispositionInfoEx unavailable; falling back to FileDispositionInfo"
            );
        }
        Err(e) => return Err(e),
    }
    let plain = FILE_DISPOSITION_INFO { DeleteFile: true };
    // SAFETY: `plain` is a valid struct of the declared size for the call.
    unsafe {
        SetFileInformationByHandle(
            h,
            FileDispositionInfo,
            (&plain as *const FILE_DISPOSITION_INFO).cast::<c_void>(),
            size_of::<FILE_DISPOSITION_INFO>() as u32,
        )
    }
    .map_err(to_io)
}

fn win32_code(e: &windows::core::Error) -> u32 {
    let hr = e.code().0 as u32;
    if hr & 0xFFFF_0000 == 0x8007_0000 {
        hr & 0xFFFF
    } else {
        hr
    }
}

fn to_io(e: windows::core::Error) -> io::Error {
    let hr = e.code().0 as u32;
    if hr & 0xFFFF_0000 == 0x8007_0000 {
        io::Error::from_raw_os_error((hr & 0xFFFF) as i32)
    } else {
        io::Error::other(e)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(windows)]
    use crate::win::handle::HandleExt;

    #[test]
    fn drive_letter_form() {
        assert!(is_drive_letter_path(r"C:\"));
        assert!(is_drive_letter_path("C:"));
        assert!(is_drive_letter_path(r"d:\ci\x"));
        assert!(!is_drive_letter_path(r"UNC\server\share"));
        assert!(!is_drive_letter_path(r"\\server\share"));
        assert!(!is_drive_letter_path("C:ci"));
        assert!(!is_drive_letter_path(""));
    }

    #[test]
    fn filetime_epoch_conversion() {
        assert_eq!(filetime_to_unix_ms(FILETIME_UNIX_EPOCH_OFFSET), 0);
        assert_eq!(filetime_to_unix_ms(FILETIME_UNIX_EPOCH_OFFSET + 10_000), 1);
        // 9.7 example: 134028288015000000 is in 2025.
        let ms = filetime_to_unix_ms(134_028_288_015_000_000);
        assert!(ms > 1_700_000_000_000 && ms < 1_800_000_000_000);
    }

    #[test]
    fn component_validation() {
        assert!(validate_component("file.txt").is_ok());
        for bad in ["", ".", "..", "a\\b", "a/b", "a:b", "a\0"] {
            assert!(validate_component(bad).is_err(), "{bad:?}");
        }
    }

    #[cfg(windows)]
    fn temp_dir(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("wrap-paths-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[cfg(windows)]
    #[test]
    fn canonicalise_open_final_path_and_type() {
        let d = temp_dir("canon");
        std::fs::write(d.join("a.txt"), b"hello").unwrap();
        let h = open_for_canonicalise(&d.join("sub\\..\\a.txt").to_string_lossy(), false).unwrap();
        let fp = final_path(h.as_win32()).unwrap();
        assert!(fp.starts_with(r"\\?\"), "{fp}");
        assert!(fp.to_ascii_lowercase().ends_with(r"\a.txt"));
        assert!(is_disk_file(h.as_win32()).unwrap());
        assert!(!handle_is_directory(h.as_win32()).unwrap());
        assert!(!handle_is_reparse_point(h.as_win32()).unwrap());
        let info = file_info(h.as_win32()).unwrap();
        assert_eq!(info.size, 5);
        assert!(info.mtime_ms > 1_600_000_000_000);
        let dir = open_for_canonicalise(&d.to_string_lossy(), true).unwrap();
        assert!(handle_is_directory(dir.as_win32()).unwrap());
        assert!(is_fixed_local_volume(&fp[4..]) || drive_type(&fp[4..]).is_some());
        let nul = open_for_canonicalise(&d.join("NUL").to_string_lossy(), false).unwrap();
        assert!(
            !is_disk_file(nul.as_win32()).unwrap(),
            "13.4 step 3: a device is not a disk file"
        );
        assert!(!is_reparse_point(&d.join("a.txt")).unwrap());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[cfg(windows)]
    #[test]
    fn relative_open_list_rename_delete() {
        let d = temp_dir("rel");
        std::fs::create_dir(d.join("sub")).unwrap();
        std::fs::write(d.join("sub\\f.bin"), vec![0u8; 100]).unwrap();
        let root = open_for_canonicalise(&d.to_string_lossy(), false).unwrap();
        let entries = list_dir(root.as_win32()).unwrap();
        assert_eq!(entries.len(), 1);
        assert!(entries[0].is_dir && entries[0].name == "sub");
        let sub = open_relative(root.as_win32(), "sub", RelativeOpen::LIST).unwrap();
        let fp = final_path(sub.as_win32()).unwrap();
        assert!(fp.to_ascii_lowercase().ends_with(r"\sub"));
        let files = list_dir(sub.as_win32()).unwrap();
        assert_eq!(
            files,
            vec![DirEntry {
                name: "f.bin".into(),
                is_dir: false,
                is_reparse: false,
                size: 100,
                allocated: files[0].allocated
            }]
        );
        assert!(open_relative(root.as_win32(), "..", RelativeOpen::LIST).is_err());
        assert!(open_relative(root.as_win32(), "sub\\f.bin", RelativeOpen::LIST).is_err());
        assert!(
            open_relative(root.as_win32(), "missing", RelativeOpen::ATTRIBUTES)
                .unwrap_err()
                .raw_os_error()
                == Some(2)
        );

        let f = create_file(
            &d.join("sub\\f.bin"),
            // GENERIC_WRITE: FlushFileBuffers below needs write access (the real commit path,
            // 9.6, holds its temporary file open read/write/delete).
            GENERIC_READ.0 | windows::Win32::Foundation::GENERIC_WRITE.0 | DELETE.0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
        )
        .unwrap();
        let target = std::path::PathBuf::from(format!(r"\\?\{}", d.join("sub\\g.bin").display()));
        rename_by_handle(f.as_win32(), &target, true).unwrap();
        flush(f.as_win32()).unwrap();
        drop(f);
        assert!(d.join("sub\\g.bin").exists() && !d.join("sub\\f.bin").exists());

        let g = open_relative(sub.as_win32(), "g.bin", RelativeOpen::DELETE).unwrap();
        delete_by_handle(g.as_win32()).unwrap();
        drop(g);
        assert!(!d.join("sub\\g.bin").exists());
        assert!(list_dir(sub.as_win32()).unwrap().is_empty());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[cfg(windows)]
    #[test]
    fn junction_is_a_leaf_and_not_followed() {
        let d = temp_dir("junc");
        std::fs::create_dir(d.join("target")).unwrap();
        std::fs::write(d.join("target\\secret.txt"), b"x").unwrap();
        let status = std::process::Command::new("cmd")
            .args([
                "/c",
                "mklink",
                "/J",
                &d.join("link").to_string_lossy(),
                &d.join("target").to_string_lossy(),
            ])
            .status()
            .unwrap();
        assert!(status.success(), "mklink /J needs no privilege");
        let root = open_for_canonicalise(&d.to_string_lossy(), false).unwrap();
        let link = list_dir(root.as_win32())
            .unwrap()
            .into_iter()
            .find(|e| e.name == "link")
            .unwrap();
        assert!(link.is_reparse && link.is_dir);
        assert!(is_reparse_point(&std::path::PathBuf::from(format!(
            r"\\?\{}",
            d.join("link").display()
        )))
        .unwrap());
        let h = open_relative(root.as_win32(), "link", RelativeOpen::DELETE).unwrap();
        assert!(handle_is_reparse_point(h.as_win32()).unwrap());
        let fp = final_path(h.as_win32()).unwrap();
        assert!(
            fp.to_ascii_lowercase().ends_with(r"\link"),
            "the link itself, not its target: {fp}"
        );
        delete_by_handle(h.as_win32()).unwrap();
        drop(h);
        assert!(
            d.join("target\\secret.txt").exists(),
            "deleting the junction leaves the target alone"
        );
        let _ = std::fs::remove_dir_all(&d);
    }
}
