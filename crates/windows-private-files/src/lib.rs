//! Private NTFS state shared by the Windows relay and desktop supervisor.
#![cfg(windows)]

use std::{
    fs::{File, OpenOptions},
    io,
    os::windows::{
        fs::OpenOptionsExt,
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    },
    path::Path,
    ptr::{addr_of, null_mut},
};
use windows_sys::Win32::{
    Foundation::LocalFree,
    Security::{
        Authorization::{GetSecurityInfo, SE_FILE_OBJECT},
        *,
    },
    Storage::FileSystem::*,
    System::{
        SystemServices::{ACCESS_ALLOWED_ACE_TYPE, ACCESS_DENIED_ACE_TYPE},
        Threading::{GetCurrentProcess, OpenProcessToken},
    },
};

fn unsafe_path() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "expected private state owned by the current user",
    )
}

struct Descriptor(PSECURITY_DESCRIPTOR);
impl Drop for Descriptor {
    fn drop(&mut self) {
        unsafe {
            LocalFree(self.0);
        }
    }
}

fn current_user() -> io::Result<Vec<usize>> {
    unsafe {
        let mut token = null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return Err(io::Error::last_os_error());
        }
        let token = OwnedHandle::from_raw_handle(token);
        let mut bytes = 0;
        GetTokenInformation(token.as_raw_handle(), TokenUser, null_mut(), 0, &mut bytes);
        if bytes == 0 {
            return Err(io::Error::last_os_error());
        }
        // TOKEN_USER contains a pointer. Keep the token buffer aligned until the SID comparison.
        let mut buffer = vec![0usize; (bytes as usize).div_ceil(size_of::<usize>())];
        if GetTokenInformation(
            token.as_raw_handle(),
            TokenUser,
            buffer.as_mut_ptr().cast(),
            bytes,
            &mut bytes,
        ) == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(buffer)
    }
}

fn check(file: &File, directory: bool) -> io::Result<()> {
    unsafe {
        let handle = file.as_raw_handle();
        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        if GetFileInformationByHandle(handle, &mut info) == 0 {
            return Err(io::Error::last_os_error());
        }
        if GetFileType(handle) != FILE_TYPE_DISK
            || info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
            || (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0) != directory
            || (!directory && info.nNumberOfLinks != 1)
        {
            return Err(unsafe_path());
        }

        let mut owner = null_mut();
        let mut acl = null_mut();
        let mut descriptor = null_mut();
        let code = GetSecurityInfo(
            handle,
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            null_mut(),
            &mut acl,
            null_mut(),
            &mut descriptor,
        );
        if code != 0 {
            return Err(io::Error::from_raw_os_error(code as i32));
        }
        let _descriptor = Descriptor(descriptor);
        let token = current_user()?;
        let user = (*token.as_ptr().cast::<TOKEN_USER>()).User.Sid;
        if owner.is_null() || EqualSid(owner, user) == 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "state owner differs from process user",
            ));
        }
        if acl.is_null() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "state has no access control list",
            ));
        }
        for index in 0..(*acl).AceCount {
            let mut raw = null_mut();
            if GetAce(acl, index.into(), &mut raw) == 0 {
                return Err(io::Error::last_os_error());
            }
            let kind = (*raw.cast::<ACE_HEADER>()).AceType as u32;
            if kind == ACCESS_DENIED_ACE_TYPE {
                continue;
            }
            if kind != ACCESS_ALLOWED_ACE_TYPE {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "unrecognized access control entry",
                ));
            }
            let sid = addr_of!((*raw.cast::<ACCESS_ALLOWED_ACE>()).SidStart)
                .cast_mut()
                .cast();
            if EqualSid(sid, user) == 0
                && IsWellKnownSid(sid, WinLocalSystemSid) == 0
                && IsWellKnownSid(sid, WinBuiltinAdministratorsSid) == 0
                && IsWellKnownSid(sid, WinCreatorOwnerSid) == 0
            {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "state grants access to an additional principal",
                ));
            }
        }
        Ok(())
    }
}

/// Open the directory itself, without traversing a final junction or symlink.
pub fn verify_dir(path: &Path) -> io::Result<()> {
    let dir = OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    check(&dir, true)
}

/// Validate a file handle before reading or writing its contents.
pub fn open_file(path: &Path, create: bool) -> io::Result<File> {
    if create {
        match create_new_file(path) {
            Ok(file) => {
                check(&file, false)?;
                return Ok(file);
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        }
    }
    let file = OpenOptions::new()
        .read(true)
        .write(create)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    check(&file, false)?;
    Ok(file)
}

/// Create a directory with an inheritable, current-user-only DACL in a trusted parent.
/// An existing directory is checked before use.
pub fn create_private_dir(path: &Path) -> io::Result<()> {
    with_private_attributes(path, |name, attributes| {
        if unsafe { CreateDirectoryW(name, attributes) } == 0 {
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::AlreadyExists {
                return Err(error);
            }
        }
        Ok(())
    })?;
    verify_dir(path)
}

/// Atomically create a user-owned private file, including for elevated callers.
pub fn create_new_file(path: &Path) -> io::Result<File> {
    use windows_sys::Win32::Foundation::{GENERIC_READ, GENERIC_WRITE, INVALID_HANDLE_VALUE};
    with_private_attributes(path, |name, attributes| unsafe {
        let handle = CreateFileW(
            name,
            GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            attributes,
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL,
            null_mut(),
        );
        if handle == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        Ok(File::from_raw_handle(handle))
    })
}

fn with_private_attributes<T>(
    path: &Path,
    create: impl FnOnce(*const u16, &SECURITY_ATTRIBUTES) -> io::Result<T>,
) -> io::Result<T> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Security::Authorization::{
        ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
        SDDL_REVISION_1,
    };
    let token = current_user()?;
    let name: Vec<_> = path.as_os_str().encode_wide().collect();
    if name.contains(&0) {
        return Err(unsafe_path());
    }
    let name: Vec<_> = name.into_iter().chain([0]).collect();
    unsafe {
        let sid = (*token.as_ptr().cast::<TOKEN_USER>()).User.Sid;
        let mut string = null_mut();
        if ConvertSidToStringSidW(sid, &mut string) == 0 {
            return Err(io::Error::last_os_error());
        }
        let _string = Descriptor(string.cast());
        let mut len = 0;
        while *string.add(len) != 0 {
            len += 1;
        }
        let user = String::from_utf16(std::slice::from_raw_parts(string, len))
            .map_err(|_| unsafe_path())?;
        let sddl: Vec<_> = format!("O:{user}D:P(A;OICI;FA;;;{user})")
            .encode_utf16()
            .chain([0])
            .collect();
        let mut sd = null_mut();
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            null_mut(),
        ) == 0
        {
            return Err(io::Error::last_os_error());
        }
        let _sd = Descriptor(sd);
        let attributes = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd,
            bInheritHandle: 0,
        };
        create(name.as_ptr(), &attributes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn private_file_inherits_access_and_rejects_an_extra_link() {
        let root = std::env::temp_dir().join(format!("collie-private-{}", std::process::id()));
        create_private_dir(&root).unwrap();
        let path = root.join("state");
        open_file(&path, true).unwrap();
        assert_eq!(
            create_new_file(&path).unwrap_err().kind(),
            io::ErrorKind::AlreadyExists
        );
        assert!(open_file(&path, false).is_ok());
        std::fs::hard_link(&path, root.join("second")).unwrap();
        assert!(open_file(&path, false).is_err());
        std::fs::remove_dir_all(root).unwrap();
    }
}
