use super::*;
use leynet_host::{KeyStore, identity::StaticKey};
use std::sync::Arc;

type Lifetime = unsafe extern "C" fn(*mut c_void);
type Public = unsafe extern "C" fn(*mut c_void, *const u8, *mut u8) -> bool;
type Agree = unsafe extern "C" fn(*mut c_void, *const u8, *const u8, *const u8, *mut u8) -> bool;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct LeyNetKeyStore {
    size: usize,
    context: *mut c_void,
    retain: Option<Lifetime>,
    release: Option<Lifetime>,
    public_key: Option<Public>,
    agree: Option<Agree>,
    hardware: u8,
}

struct Retained(LeyNetKeyStore);
// SAFETY: acquisition requires the C caller to keep the retained context
// alive and synchronize access from arbitrary threads until release.
unsafe impl Send for Retained {}
unsafe impl Sync for Retained {}

impl Drop for Retained {
    fn drop(&mut self) {
        if let Some(release) = self.0.release {
            unsafe { release(self.0.context) }
        }
    }
}

pub(crate) struct Store(Arc<Retained>);

impl LeyNetKeyStore {
    pub(crate) unsafe fn acquire(&self) -> Option<Store> {
        if self.size != std::mem::size_of::<Self>() {
            return None;
        }
        self.release?;
        self.public_key?;
        self.agree?;
        unsafe { (self.retain?)(self.context) }
        Some(Store(Arc::new(Retained(*self))))
    }
}

struct Slot {
    callbacks: Arc<Retained>,
    salt: Option<[u8; 16]>,
    public: [u8; 32],
}

fn profile(salt: &Option<[u8; 16]>) -> *const u8 {
    salt.as_ref().map_or(ptr::null(), |x| x.as_ptr())
}

impl KeyStore for Store {
    fn protection(&self) -> leynet_host::KeyProtection {
        match self.0.0.hardware {
            0 => leynet_host::KeyProtection::Delegated,
            _ => leynet_host::KeyProtection::Hardware,
        }
    }
    fn slot(&self, salt: Option<[u8; 16]>) -> leynet_host::Result<Arc<dyn StaticKey>> {
        let table = &self.0.0;
        let get = table.public_key.ok_or(Error::Configuration)?;
        let mut public = [0; 32];
        if !unsafe { get(table.context, profile(&salt), public.as_mut_ptr()) } {
            return Err(Error::Unavailable);
        }
        leynet_core::identity::validate_public_key(&public)?;
        Ok(Arc::new(Slot {
            callbacks: self.0.clone(),
            salt,
            public,
        }))
    }
}

impl StaticKey for Slot {
    fn public_key(&self) -> [u8; 32] {
        self.public
    }
    fn agree(&self, peer: &[u8; 32]) -> leynet_host::Result<Zeroizing<[u8; 32]>> {
        let table = &self.callbacks.0;
        let agree = table.agree.ok_or(Error::Configuration)?;
        let mut out = Zeroizing::new([0; 32]);
        if !unsafe {
            agree(
                table.context,
                profile(&self.salt),
                self.public.as_ptr(),
                peer.as_ptr(),
                out.as_mut_ptr(),
            )
        } {
            return Err(Error::Unavailable);
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    unsafe extern "C" fn noop(_ctx: *mut c_void) {}

    unsafe extern "C" fn bad_public(_ctx: *mut c_void, _salt: *const u8, out: *mut u8) -> bool {
        unsafe { ptr::write_bytes(out, 0xff, 32) };
        true
    }

    unsafe extern "C" fn dummy_agree(
        _ctx: *mut c_void,
        _salt: *const u8,
        _pub: *const u8,
        _peer: *const u8,
        out: *mut u8,
    ) -> bool {
        unsafe { ptr::write_bytes(out, 1, 32) };
        true
    }

    #[test]
    fn key_store_rejects_non_canonical_public_key() {
        let bad_ks = LeyNetKeyStore {
            size: std::mem::size_of::<LeyNetKeyStore>(),
            context: ptr::null_mut(),
            retain: Some(noop),
            release: Some(noop),
            public_key: Some(bad_public),
            agree: Some(dummy_agree),
            hardware: 1,
        };
        assert_ne!(
            unsafe { leynet_key_store_check(&bad_ks, ptr::null(), 0) },
            LeyNetStatus::Ok
        );
    }

    #[test]
    fn key_store_rejects_wrong_struct_size() {
        let bad_size = LeyNetKeyStore {
            size: 0,
            context: ptr::null_mut(),
            retain: Some(noop),
            release: Some(noop),
            public_key: Some(bad_public),
            agree: Some(dummy_agree),
            hardware: 1,
        };
        assert_eq!(
            unsafe { leynet_key_store_check(&bad_size, ptr::null(), 0) },
            LeyNetStatus::InvalidArgument
        );
    }
}
