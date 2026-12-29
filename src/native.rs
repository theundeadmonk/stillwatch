//! Native opens of checked names, one path component at a time.
//!
//! Each open names either an absolute volume root or exactly one child of an
//! open parent folder, or, with an empty name supplied internally, that
//! parent again. No open follows a reparse point, and no name is parsed
//! by Win32. Callers validate names and attributes; this module only opens,
//! and lists a folder opened for that alone.
//!
//! Needs Windows 10 version 1709 or later: the thread placeholder mode
//! functions are imported from ntdll when the program starts.

use std::{
    io,
    marker::PhantomData,
    os::windows::io::{AsHandle, AsRawHandle, BorrowedHandle, FromRawHandle, OwnedHandle},
};
#[cfg(test)]
use windows::Win32::{
    Foundation::STATUS_INVALID_PARAMETER,
    Storage::FileSystem::{DELETE, FILE_ADD_FILE, FILE_TRAVERSE},
};
use windows::{
    Wdk::{
        Foundation::OBJECT_ATTRIBUTES,
        Storage::FileSystem::{
            FILE_NON_DIRECTORY_FILE, FILE_OPEN, FILE_OPEN_NO_RECALL, FILE_OPEN_REPARSE_POINT,
            FILE_SYNCHRONOUS_IO_NONALERT, FileDirectoryInformation, NTCREATEFILE_CREATE_OPTIONS,
            NtCreateFile, NtQueryDirectoryFile, RtlSetThreadPlaceholderCompatibilityMode,
        },
    },
    Win32::{
        Foundation::{
            HANDLE, NTSTATUS, OBJ_CASE_INSENSITIVE, OBJ_DONT_REPARSE, STATUS_INVALID_HANDLE,
            STATUS_OBJECT_NAME_INVALID, STATUS_PENDING, STATUS_SUCCESS, UNICODE_STRING,
        },
        Storage::FileSystem::{
            BY_HANDLE_FILE_INFORMATION, FILE_ACCESS_RIGHTS, FILE_BASIC_INFO,
            FILE_FLAGS_AND_ATTRIBUTES, FILE_LIST_DIRECTORY, FILE_READ_ATTRIBUTES, FILE_READ_DATA,
            FILE_SHARE_DELETE, FILE_SHARE_MODE, FILE_SHARE_READ, FILE_SHARE_WRITE, FileBasicInfo,
            GetFileInformationByHandle, GetFileInformationByHandleEx,
            GetVolumeInformationByHandleW, READ_CONTROL, SYNCHRONIZE,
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
    /// A volume root or folder on the way to a listed folder, for its
    /// attributes only, for synchronous I/O.
    SyncFolder,
    /// As `SyncFolder`, also allowed to list the folder. A file opens too,
    /// as the access bit is shared with reading data: callers check the
    /// attributes before listing anything.
    Listing,
    /// As `DataAndPermissions`, but asks to share the data with no one. If this
    /// user may only read the file, Windows can still let others open it who
    /// share reading. Other streams, attributes and links are not covered. Only
    /// for the test-only owner and monitor locks and for checking a closed data
    /// file.
    #[cfg(test)]
    UnsharedData,
    /// As `UnsharedData`, also allowed to delete the file, which opening it does not
    /// do. Only for the test-only removal of a checked data file.
    #[cfg(test)]
    RemovableData,
    /// A folder that is already open, opened again by an empty name to hold it
    /// in place: also allowed to add files and read the folder's permissions,
    /// but not sharing deletion. Any other name, or no parent, is refused, as on
    /// a file the same access bit allows writing data. The caller must have
    /// checked that `parent` is a plain folder. Only for the test-only data
    /// folder.
    #[cfg(test)]
    HoldFolder,
    /// As `HoldFolder`, but allowed to pass through the folder instead of adding
    /// files, a bit that allows executing on a file. Only for the test-only
    /// parent of the data folder.
    #[cfg(test)]
    HoldParent,
    /// As `HoldFolder`, but not sharing adding files either, so that no second open
    /// like this one succeeds meanwhile. Only for the test-only observation guard on
    /// the locks' folder.
    #[cfg(test)]
    GuardFolder,
}

/// Opens `name` relative to `parent`, or as an absolute native name without
/// one, never following a reparse point and asking not to recall content.
/// An empty `name` opens `parent` itself again. Returns the failing status
/// otherwise.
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
    let sync = SYNCHRONIZE | FILE_READ_ATTRIBUTES;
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
        // FILE_DIRECTORY_FILE is left out: it cannot be combined with
        // FILE_OPEN_NO_RECALL.
        Open::SyncFolder => (sync, all, unfollowed | FILE_SYNCHRONOUS_IO_NONALERT),
        Open::Listing => (
            sync | FILE_LIST_DIRECTORY,
            all,
            unfollowed | FILE_SYNCHRONOUS_IO_NONALERT,
        ),
        #[cfg(test)]
        Open::UnsharedData => (data | READ_CONTROL, FILE_SHARE_MODE(0), file),
        #[cfg(test)]
        Open::RemovableData => (data | READ_CONTROL | DELETE, FILE_SHARE_MODE(0), file),
        #[cfg(test)]
        Open::HoldFolder | Open::HoldParent | Open::GuardFolder
            if parent.is_none() || !name.is_empty() =>
        {
            return Err(STATUS_INVALID_PARAMETER);
        }
        #[cfg(test)]
        Open::HoldFolder => (
            sync | READ_CONTROL | FILE_ADD_FILE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            unfollowed | FILE_SYNCHRONOUS_IO_NONALERT,
        ),
        #[cfg(test)]
        Open::HoldParent => (
            sync | READ_CONTROL | FILE_TRAVERSE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            unfollowed | FILE_SYNCHRONOUS_IO_NONALERT,
        ),
        #[cfg(test)]
        Open::GuardFolder => (
            sync | READ_CONTROL | FILE_ADD_FILE,
            FILE_SHARE_READ,
            unfollowed | FILE_SYNCHRONOUS_IO_NONALERT,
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

/// Attributes and identity of an open file or folder, as one query reports
/// them. The serial number and ID only identify a file while it is open.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Identity {
    pub attributes: u32,
    /// The volume's serial number.
    pub volume: u32,
    /// The file ID, high part first.
    pub id: u64,
}

/// Returns the attributes, volume serial number and 64-bit file ID of an
/// open file or folder.
pub fn identity(handle: BorrowedHandle<'_>) -> io::Result<Identity> {
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // The structure is local and of the type the call fills; the handle is
    // open.
    unsafe { GetFileInformationByHandle(HANDLE(handle.as_raw_handle()), &mut info)? };
    Ok(Identity {
        attributes: info.dwFileAttributes,
        volume: info.dwVolumeSerialNumber,
        id: u64::from(info.nFileIndexHigh) << 32 | u64::from(info.nFileIndexLow),
    })
}

/// True if the open file's volume reports the NTFS file system. False if
/// it reports any other or cannot be read.
pub fn ntfs(handle: BorrowedHandle<'_>) -> bool {
    // MAX_PATH + 1 units, the documented size of the name buffer.
    let mut name = [0u16; 261];
    // Only the file system name is requested, into a local buffer of the
    // length passed. The handle is open.
    let read = unsafe {
        GetVolumeInformationByHandleW(
            HANDLE(handle.as_raw_handle()),
            None,
            None,
            None,
            None,
            Some(&mut name),
        )
    };
    let end = name.iter().position(|&c| c == 0).unwrap_or(name.len());
    read.is_ok() && name[..end] == b"NTFS".map(u16::from)
}

/// Bytes of one directory listing batch.
pub const BATCH: usize = 32 << 10;

/// Storage for one directory listing batch, aligned for its records.
#[repr(C, align(8))]
pub struct Batch(pub [u8; BATCH]);

/// A folder opened as `Open::Listing`, for synchronous I/O, so a listing
/// call returns only once the batch is complete.
pub struct Directory(OwnedHandle);

impl Directory {
    /// Opens `name` in `parent` as `Open::Listing`.
    pub fn open(parent: BorrowedHandle<'_>, name: &str) -> Result<Self, NTSTATUS> {
        open(Some(parent), name, Open::Listing).map(Self)
    }

    /// Opens the folder `handle` names again, as `Open::Listing`. The empty
    /// name is supplied here and never taken from input.
    pub fn reopen(handle: BorrowedHandle<'_>) -> Result<Self, NTSTATUS> {
        open(Some(handle), "", Open::Listing).map(Self)
    }

    pub fn handle(&self) -> BorrowedHandle<'_> {
        self.0.as_handle()
    }

    /// Asks for the next batch of names in this folder, with their
    /// FILE_DIRECTORY_INFORMATION, into `batch`. Returns the status and the
    /// byte count reported, neither checked here.
    pub fn list(&self, batch: &mut Batch) -> (NTSTATUS, usize) {
        let mut io_status = IO_STATUS_BLOCK::default();
        // The handle is open for synchronous, nonalertable I/O, with no
        // event or APC, so the call completes before returning: the buffer,
        // of the length passed, and the status block outlive it.
        let status = unsafe {
            NtQueryDirectoryFile(
                HANDLE(self.0.as_raw_handle()),
                None,
                None,
                None,
                &mut io_status,
                batch.0.as_mut_ptr().cast(),
                BATCH as u32,
                FileDirectoryInformation,
                0,
                None,
                0,
            )
        };
        // Pending I/O could still write to the batch or status block after
        // they are released, so stop the process instead.
        if status == STATUS_PENDING {
            std::process::abort();
        }
        (status, io_status.Information)
    }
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
