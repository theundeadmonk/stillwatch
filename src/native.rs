//! Native opens of checked names, one path component at a time.
//!
//! Each open names either an absolute volume root or exactly one child of an
//! open parent folder. No open follows a reparse point, and no name is parsed
//! by Win32. Callers validate names and attributes; this module only opens.
//!
//! Needs Windows 10 version 1709 or later: the thread placeholder mode
//! functions are imported from ntdll when the program starts.

use std::{
    io,
    marker::PhantomData,
    os::windows::io::{AsRawHandle, BorrowedHandle, FromRawHandle, OwnedHandle},
};
use windows::{
    Wdk::{
        Foundation::OBJECT_ATTRIBUTES,
        Storage::FileSystem::{
            FILE_NON_DIRECTORY_FILE, FILE_OPEN, FILE_OPEN_NO_RECALL, FILE_OPEN_REPARSE_POINT,
            FILE_SYNCHRONOUS_IO_NONALERT, NTCREATEFILE_CREATE_OPTIONS, NtCreateFile,
            RtlSetThreadPlaceholderCompatibilityMode,
        },
    },
    Win32::{
        Foundation::{
            HANDLE, NTSTATUS, OBJ_CASE_INSENSITIVE, OBJ_DONT_REPARSE, STATUS_INVALID_HANDLE,
            STATUS_OBJECT_NAME_INVALID, STATUS_SUCCESS, UNICODE_STRING,
        },
        Storage::FileSystem::{
            FILE_ACCESS_RIGHTS, FILE_BASIC_INFO, FILE_FLAGS_AND_ATTRIBUTES, FILE_READ_ATTRIBUTES,
            FILE_READ_DATA, FILE_SHARE_DELETE, FILE_SHARE_MODE, FILE_SHARE_READ, FILE_SHARE_WRITE,
            FileBasicInfo, GetFileInformationByHandleEx, READ_CONTROL, SYNCHRONIZE,
        },
        System::IO::IO_STATUS_BLOCK,
    },
    core::PWSTR,
};

/// PHCM_EXPOSE_PLACEHOLDERS: cloud placeholders show their reparse points.
const EXPOSE_PLACEHOLDERS: i8 = 2;

/// Shows cloud placeholders as reparse points to opens on this thread until
/// dropped, then restores the previous mode. Not `Send`, so it is always
/// restored on the thread that set it.
pub struct Exposure {
    previous: i8,
    _thread: PhantomData<*const ()>,
}

impl Exposure {
    /// `None` if the mode could not be set.
    pub fn new() -> Option<Self> {
        // Only changes a per-thread flag; a negative result means it failed.
        let previous = unsafe { RtlSetThreadPlaceholderCompatibilityMode(EXPOSE_PLACEHOLDERS) };
        // No guard is built on failure, so nothing restores an invalid mode.
        if previous < 0 {
            return None;
        }
        Some(Self {
            previous,
            _thread: PhantomData,
        })
    }
}

impl Drop for Exposure {
    fn drop(&mut self) {
        // Restores a value this thread's mode held before.
        unsafe { RtlSetThreadPlaceholderCompatibilityMode(self.previous) };
    }
}

/// What an open is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Open {
    /// A volume root or folder, for its attributes only.
    Folder,
    /// As `Folder`, for synchronous I/O, also allowed to read the folder's
    /// permissions.
    FolderAndPermissions,
    /// A file, for its attributes only.
    Probe,
    /// A file, to read its data. Others may not write it meanwhile.
    Data,
    /// As `Data`, also allowed to read the file's permissions.
    DataAndPermissions,
}

/// Opens `name` relative to `parent`, or as an absolute native name without
/// one, never following a reparse point and asking not to recall content.
/// Returns the failing status otherwise.
pub fn open(
    parent: Option<BorrowedHandle<'_>>,
    name: &str,
    kind: Open,
) -> Result<OwnedHandle, NTSTATUS> {
    let mut units: Vec<u16> = name.encode_utf16().collect();
    let bytes = u16::try_from(units.len() * 2).map_err(|_| STATUS_OBJECT_NAME_INVALID)?;
    let unicode = UNICODE_STRING {
        Length: bytes,
        MaximumLength: bytes,
        Buffer: PWSTR(units.as_mut_ptr()),
    };
    let attributes = OBJECT_ATTRIBUTES {
        Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: parent.map_or(HANDLE::default(), |p| HANDLE(p.as_raw_handle())),
        ObjectName: &unicode,
        Attributes: OBJ_DONT_REPARSE | OBJ_CASE_INSENSITIVE,
        ..Default::default()
    };
    let unfollowed = FILE_OPEN_REPARSE_POINT | FILE_OPEN_NO_RECALL;
    let file = unfollowed | FILE_SYNCHRONOUS_IO_NONALERT | FILE_NON_DIRECTORY_FILE;
    let all = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
    let data = SYNCHRONIZE | FILE_READ_ATTRIBUTES | FILE_READ_DATA;
    let (access, share, options): (
        FILE_ACCESS_RIGHTS,
        FILE_SHARE_MODE,
        NTCREATEFILE_CREATE_OPTIONS,
    ) = match kind {
        Open::Folder => (FILE_READ_ATTRIBUTES, all, unfollowed),
        Open::FolderAndPermissions => (
            SYNCHRONIZE | FILE_READ_ATTRIBUTES | READ_CONTROL,
            all,
            unfollowed | FILE_SYNCHRONOUS_IO_NONALERT,
        ),
        Open::Probe => (SYNCHRONIZE | FILE_READ_ATTRIBUTES, all, file),
        Open::Data => (data, FILE_SHARE_READ | FILE_SHARE_DELETE, file),
        Open::DataAndPermissions => (
            data | READ_CONTROL,
            FILE_SHARE_READ | FILE_SHARE_DELETE,
            file,
        ),
    };
    let mut handle = HANDLE::default();
    let mut io_status = IO_STATUS_BLOCK::default();
    // The name, its descriptor and the attributes outlive the call, lengths
    // are in bytes, and the parent handle is borrowed open throughout.
    let status = unsafe {
        NtCreateFile(
            &mut handle,
            access,
            &attributes,
            &mut io_status,
            None,
            FILE_FLAGS_AND_ATTRIBUTES(0),
            share,
            FILE_OPEN,
            options,
            None,
            0,
        )
    };
    // Only a successful open returns a handle; on any other status the
    // output is not owned here.
    if status != STATUS_SUCCESS {
        return Err(status);
    }
    if handle.is_invalid() {
        return Err(STATUS_INVALID_HANDLE);
    }
    // The successful open returned this new handle, adopted exactly once.
    Ok(unsafe { OwnedHandle::from_raw_handle(handle.0) })
}

/// Returns the attributes of an open file or folder.
pub fn attributes(handle: BorrowedHandle<'_>) -> io::Result<u32> {
    let mut info = FILE_BASIC_INFO::default();
    // The buffer is a FILE_BASIC_INFO of the size passed; the handle is open.
    unsafe {
        GetFileInformationByHandleEx(
            HANDLE(handle.as_raw_handle()),
            FileBasicInfo,
            (&raw mut info).cast(),
            size_of::<FILE_BASIC_INFO>() as u32,
        )?;
    }
    Ok(info.FileAttributes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows::Wdk::Storage::FileSystem::RtlQueryThreadPlaceholderCompatibilityMode;

    fn mode() -> i8 {
        unsafe { RtlQueryThreadPlaceholderCompatibilityMode() }
    }

    #[test]
    fn exposure_is_restored_when_dropped() {
        let before = mode();
        assert!(before >= 0);
        {
            let _exposed = Exposure::new().unwrap();
            assert_eq!(mode(), EXPOSE_PLACEHOLDERS);
            // Nested use restores the outer mode.
            drop(Exposure::new().unwrap());
            assert_eq!(mode(), EXPOSE_PLACEHOLDERS);
        }
        assert_eq!(mode(), before);
    }

    #[test]
    fn refuses_names_too_long_to_describe() {
        let long = "x".repeat(1 << 15);
        assert_eq!(
            open(None, &long, Open::Folder).map(|_| ()),
            Err(STATUS_OBJECT_NAME_INVALID)
        );
    }
}
