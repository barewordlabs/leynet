//! Windows private-directory ACL enforcement and delete-on-close control files
//! for `leynet`. Rejects reparse points, missing DACLs, and grants outside the
//! current user, Local System, and built-in Administrators.
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::Path;
use std::ptr::{addr_of_mut, null_mut};

use windows_sys::Win32::{
    Foundation::{ERROR_SUCCESS, LocalFree},
    Security::{
        ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, ACL_REVISION, AddAccessAllowedAceEx,
        Authorization::{GetSecurityInfo, SE_FILE_OBJECT, SetSecurityInfo},
        CONTAINER_INHERIT_ACE, CopySid, CreateWellKnownSid, DACL_SECURITY_INFORMATION, EqualSid,
        GetAce, GetTokenInformation, InitializeAcl, IsValidAcl, IsValidSid, IsWellKnownSid,
        OBJECT_INHERIT_ACE, OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION,
        PSECURITY_DESCRIPTOR, PSID, SECURITY_MAX_SID_SIZE, TOKEN_QUERY, TOKEN_USER, TokenUser,
        WinBuiltinAdministratorsSid, WinLocalSystemSid,
    },
    Storage::FileSystem::{
        FILE_ALL_ACCESS, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS,
        FILE_FLAG_DELETE_ON_CLOSE, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ, FILE_SHARE_WRITE, READ_CONTROL, WRITE_DAC,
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
        // SAFETY: GetSecurityInfo returned this allocation to us once.
        unsafe {
            LocalFree(self.0);
        }
    }
}

/// The current user's SID, copied out of the token. Windows returns a pointer
/// into the caller's own buffer, which would dangle once that buffer moved.
#[repr(C, align(4))]
struct User([u8; SECURITY_MAX_SID_SIZE as usize]);

impl User {
    fn sid(&self) -> PSID {
        self.0.as_ptr().cast_mut().cast()
    }
}

fn current_user() -> Result<User> {
    #[repr(C)]
    struct Token {
        info: TOKEN_USER,
        storage: [u8; SECURITY_MAX_SID_SIZE as usize],
    }
    let mut handle = null_mut();
    let mut buffer = Token {
        info: TOKEN_USER::default(),
        storage: [0; SECURITY_MAX_SID_SIZE as usize],
    };
    let mut user = User([0; SECURITY_MAX_SID_SIZE as usize]);
    let mut len = 0;
    // SAFETY: current-process pseudo-handle is valid. The SID pointer refers to
    // buffer, which stays in place until CopySid has checked and copied it.
    unsafe {
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut handle) == 0 {
            return Err(Failure::from("Could not inspect Windows user permissions."));
        }
        let token = OwnedHandle::from_raw_handle(handle);
        if GetTokenInformation(
            token.as_raw_handle(),
            TokenUser,
            addr_of_mut!(buffer).cast(),
            size_of::<Token>() as u32,
            &mut len,
        ) == 0
            || CopySid(
                user.0.len() as u32,
                user.0.as_mut_ptr().cast(),
                buffer.info.User.Sid,
            ) == 0
        {
            return Err(Failure::from("Could not inspect Windows user permissions."));
        }
    }
    Ok(user)
}

/// Restrict a newly created private directory to the current user, Local System,
/// and built-in Administrators, disabling inherited broad grants.
pub fn restrict(path: &Path) -> Result<()> {
    let user = current_user()?;
    let dir = OpenOptions::new()
        .access_mode(READ_CONTROL | WRITE_DAC | FILE_READ_ATTRIBUTES)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    if dir.metadata()?.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
        || !dir.metadata()?.is_dir()
    {
        return Err(Failure::from(
            "Choose a private local folder without links or junctions.",
        ));
    }
    let mut system_sid = [0u8; SECURITY_MAX_SID_SIZE as usize];
    let mut system_len = system_sid.len() as u32;
    let mut admins_sid = [0u8; SECURITY_MAX_SID_SIZE as usize];
    let mut admins_len = admins_sid.len() as u32;
    #[repr(C, align(4))]
    struct AclBuf([u8; 512]);
    let mut acl_buf = AclBuf([0u8; 512]);
    // SAFETY: all SID buffers and the 4-byte-aligned ACL buffer are sized for
    // three well-known/user SIDs and remain valid across SetSecurityInfo.
    unsafe {
        if CreateWellKnownSid(
            WinLocalSystemSid,
            null_mut(),
            system_sid.as_mut_ptr().cast(),
            &mut system_len,
        ) == 0
            || CreateWellKnownSid(
                WinBuiltinAdministratorsSid,
                null_mut(),
                admins_sid.as_mut_ptr().cast(),
                &mut admins_len,
            ) == 0
        {
            return Err(Failure::from("Could not build private Windows folder ACL."));
        }
        let acl = acl_buf.0.as_mut_ptr().cast::<ACL>();
        let inherit = OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE;
        if InitializeAcl(acl, acl_buf.0.len() as u32, ACL_REVISION) == 0
            || AddAccessAllowedAceEx(acl, ACL_REVISION, inherit, FILE_ALL_ACCESS, user.sid()) == 0
            || AddAccessAllowedAceEx(
                acl,
                ACL_REVISION,
                inherit,
                FILE_ALL_ACCESS,
                system_sid.as_mut_ptr().cast(),
            ) == 0
            || AddAccessAllowedAceEx(
                acl,
                ACL_REVISION,
                inherit,
                FILE_ALL_ACCESS,
                admins_sid.as_mut_ptr().cast(),
            ) == 0
        {
            return Err(Failure::from(
                "Could not initialize private Windows folder ACL.",
            ));
        }
        if SetSecurityInfo(
            dir.as_raw_handle(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            acl,
            null_mut(),
        ) != ERROR_SUCCESS
        {
            return Err(Failure::from(
                "Could not restrict permissions on the LeyNet folder.",
            ));
        }
    }
    Ok(())
}

pub fn private(file: &File) -> Result<()> {
    if file.metadata()?.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(Failure::from(
            "Refused to use a link or junction for private LeyNet files.",
        ));
    }
    let user = current_user()?;
    let (mut owner, mut acl, mut descriptor) = (null_mut(), null_mut(), null_mut());
    // SAFETY: file remains open while owner/DACL/ACEs are inspected inside the
    // descriptor guard's lifetime.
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
            return Err(Failure::from(
                "Could not verify permissions on the LeyNet folder.",
            ));
        }
        let _guard = Descriptor(descriptor);
        let trusted = |sid: PSID| {
            !sid.is_null()
                && IsValidSid(sid) != 0
                && (EqualSid(sid, user.sid()) != 0
                    || IsWellKnownSid(sid, WinLocalSystemSid) != 0
                    || IsWellKnownSid(sid, WinBuiltinAdministratorsSid) != 0)
        };
        if !trusted(owner) || acl.is_null() || IsValidAcl(acl) == 0 || (*acl).AceCount == 0 {
            return Err(Failure::from(
                "Other users can open the LeyNet folder. Restrict its ACL to your account.",
            ));
        }
        for index in 0..(*acl).AceCount {
            let mut ace = null_mut();
            if GetAce(acl, index.into(), &mut ace) == 0 || ace.is_null() {
                return Err(Failure::from(
                    "Could not verify permissions on the LeyNet folder.",
                ));
            }
            let header = &*ace.cast::<ACE_HEADER>();
            let size = usize::from(header.AceSize);
            let start = std::mem::offset_of!(ACCESS_ALLOWED_ACE, SidStart);
            if u32::from(header.AceType) != ACCESS_ALLOWED_ACE_TYPE || size < start + 8 {
                return Err(Failure::from(
                    "Other users can open the LeyNet folder. Restrict its ACL to your account.",
                ));
            }
            let sid = ace.cast::<u8>().add(start);
            let count = usize::from(*sid.add(1));
            if start + 8 + count * 4 > size || !trusted(sid.cast()) {
                return Err(Failure::from(
                    "Other users can open the LeyNet folder. Restrict its ACL to your account.",
                ));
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
        return Err(Failure::Message(format!(
            "{} is not a folder.",
            path.display()
        )));
    }
    private(&dir)?;
    Ok(dir)
}

pub fn publish(path: &Path, data: &[u8]) -> Result<File> {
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
        return Err(Failure::from("Invalid LeyNet control file."));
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
    Err(Failure::from("Invalid LeyNet control file."))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_user_sid_survives_a_move() {
        let user = Box::new(current_user().unwrap());
        let sid = user.sid() as usize;
        let start = std::ptr::from_ref(&*user) as usize;
        assert!((start..start + size_of::<User>()).contains(&sid));
        // SAFETY: user owns the SID and outlives the call.
        assert_ne!(unsafe { IsValidSid(user.sid()) }, 0);
    }

    #[test]
    fn a_restricted_folder_is_private() {
        let path = std::env::temp_dir().join(format!("leynet-acl-{}", std::process::id()));
        std::fs::create_dir(&path).unwrap();
        let result = restrict(&path).and_then(|()| directory(&path).map(drop));
        std::fs::remove_dir(&path).unwrap();
        assert!(result.is_ok());
    }
}
