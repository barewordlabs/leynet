//! Check security descriptors on open handles. Keep the directory pinned
//! without delete sharing while resolving the control file inside it.
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::Path;
use std::ptr::{addr_of_mut, null_mut};

use windows_sys::Win32::{
    Foundation::{ERROR_SUCCESS, LocalFree},
    Security::{
        ACCESS_ALLOWED_ACE, ACE_HEADER,
        Authorization::{GetSecurityInfo, SE_FILE_OBJECT},
        DACL_SECURITY_INFORMATION, EqualSid, GetAce, GetTokenInformation, IsValidAcl, IsValidSid,
        IsWellKnownSid, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
        SECURITY_MAX_SID_SIZE, TOKEN_QUERY, TOKEN_USER, TokenUser, WinBuiltinAdministratorsSid,
        WinLocalSystemSid,
    },
    Storage::FileSystem::{
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_DELETE_ON_CLOSE,
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES, FILE_SHARE_READ, FILE_SHARE_WRITE,
        READ_CONTROL,
    },
    System::{
        SystemServices::ACCESS_ALLOWED_ACE_TYPE,
        Threading::{GetCurrentProcess, OpenProcessToken},
    },
};
use zeroize::Zeroizing;

use crate::{Failure, Result};

struct Descriptor(PSECURITY_DESCRIPTOR);
impl Drop for Descriptor {
    fn drop(&mut self) {
        // SAFETY: GetSecurityInfo returned this allocation to us exactly once.
        unsafe {
            LocalFree(self.0);
        }
    }
}

#[repr(C)]
struct User {
    info: TOKEN_USER,
    // TokenUser writes the SID immediately after the aligned TOKEN_USER.
    storage: [u8; SECURITY_MAX_SID_SIZE as usize],
}

pub(crate) fn private(file: &File) -> Result<()> {
    if file.metadata()?.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(Failure::Permissions);
    }
    let mut handle = null_mut();
    let mut user = User {
        info: TOKEN_USER::default(),
        storage: [0; SECURITY_MAX_SID_SIZE as usize],
    };
    let mut len = 0;
    let (mut owner, mut acl, mut descriptor) = (null_mut(), null_mut(), null_mut());
    // SAFETY: the current-process pseudo-handle is valid, and a successful
    // OpenProcessToken transfers one handle. User is aligned and remains in
    // place while its embedded SID pointer is used.
    unsafe {
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut handle) == 0 {
            return Err(Failure::Permissions);
        }
        let token = OwnedHandle::from_raw_handle(handle);
        if GetTokenInformation(
            token.as_raw_handle(),
            TokenUser,
            addr_of_mut!(user).cast(),
            size_of::<User>() as u32,
            &mut len,
        ) == 0
        {
            return Err(Failure::Permissions);
        }
    }
    // SAFETY: file stays open. The owner, DACL and ACEs are borrowed from
    // the returned descriptor and never escape its lifetime.
    unsafe {
        if GetSecurityInfo(
            file.as_raw_handle(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            null_mut(),
            &mut acl,
            null_mut(),
            &mut descriptor,
        ) != ERROR_SUCCESS
        {
            return Err(Failure::Permissions);
        }
        let _guard = Descriptor(descriptor);
        let trusted = |sid: PSID| {
            !sid.is_null()
                && IsValidSid(sid) != 0
                && (EqualSid(sid, user.info.User.Sid) != 0
                    || IsWellKnownSid(sid, WinLocalSystemSid) != 0
                    || IsWellKnownSid(sid, WinBuiltinAdministratorsSid) != 0)
        };
        // A null DACL grants everyone access. Accept only simple allow
        // entries, including inherited and inherit-only entries for children.
        if !trusted(owner) || acl.is_null() || IsValidAcl(acl) == 0 || (*acl).AceCount == 0 {
            return Err(Failure::Permissions);
        }
        for index in 0..(*acl).AceCount {
            let mut ace = null_mut();
            if GetAce(acl, index.into(), &mut ace) == 0 || ace.is_null() {
                return Err(Failure::Permissions);
            }
            let header = &*ace.cast::<ACE_HEADER>();
            let size = usize::from(header.AceSize);
            // A SID has an eight-byte header followed by 32-bit subauthorities.
            let start = std::mem::offset_of!(ACCESS_ALLOWED_ACE, SidStart);
            if u32::from(header.AceType) != ACCESS_ALLOWED_ACE_TYPE || size < start + 8 {
                return Err(Failure::Permissions);
            }
            let sid = ace.cast::<u8>().add(start);
            let count = usize::from(*sid.add(1));
            if start + 8 + count * 4 > size || !trusted(sid.cast()) {
                return Err(Failure::Permissions);
            }
        }
    }
    Ok(())
}

pub fn directory(path: &Path) -> Result<File> {
    let dir = OpenOptions::new()
        .access_mode(READ_CONTROL | FILE_READ_ATTRIBUTES)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    if !dir.metadata()?.is_dir() {
        return Err(Failure::Permissions);
    }
    private(&dir)?;
    Ok(dir)
}

pub fn publish(path: &Path, data: &[u8]) -> Result<File> {
    // Never overwrite a pre-existing file or follow a link. Check the
    // inherited file ACL before writing even the first byte of the token.
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .custom_flags(FILE_FLAG_DELETE_ON_CLOSE | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    private(&file)?;
    file.write_all(data)?;
    Ok(file)
}

pub fn read(path: &Path) -> Result<Zeroizing<Vec<u8>>> {
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    private(&file)?;
    if !file.metadata()?.is_file() {
        return Err(Failure::Permissions);
    }
    let mut data = Zeroizing::new(vec![0; 4097]);
    let mut used = 0;
    while used < data.len() {
        let n = file.read(&mut data[used..])?;
        if n == 0 {
            data.truncate(used);
            return Ok(data);
        }
        used += n;
    }
    Err(Failure::Config)
}

#[cfg(test)]
pub mod tests {
    use super::{Failure, Result, directory, publish, read};
    include!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/support/windows.rs"
    ));

    #[test]
    fn rejects_broad_directory_and_file_permissions() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        private(tmp.path());
        let dir = directory(tmp.path())?;
        let path = tmp.path().join("control.json");
        let endpoint = publish(&path, b"fixture")?;
        assert!(read(&path)?.as_slice() == b"fixture");
        assert!(publish(&path, b"replacement").is_err());
        drop(endpoint);
        assert!(!path.exists());

        std::fs::write(&path, b"untrusted")?;
        public_read(&path);
        assert!(matches!(read(&path), Err(Failure::Permissions)));
        drop(dir);
        public_read(tmp.path());
        assert!(matches!(directory(tmp.path()), Err(Failure::Permissions)));
        Ok(())
    }
}
