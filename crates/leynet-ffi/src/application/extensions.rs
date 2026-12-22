//! Retained, application-owned native adapters. Never borrow C data across an await.
use super::*;
use std::sync::Arc;
type Lifetime = unsafe extern "C" fn(*mut c_void);
type Read = unsafe extern "C" fn(*mut c_void, *mut u8, usize) -> i64;
type Write = unsafe extern "C" fn(*mut c_void, *const u8, usize) -> bool;
type Allow = unsafe extern "C" fn(*mut c_void, *const c_char, *const c_char, u8) -> bool;
#[repr(C)]
#[derive(Clone, Copy)]
pub struct LeyNetExtensions {
    context: *mut c_void,
    retain: Option<Lifetime>,
    release: Option<Lifetime>,
    load: Option<Read>,
    commit: Option<Write>,
    allow: Option<Allow>,
}

struct Native(LeyNetExtensions);
// SAFETY: the create contract requires a retained thread-safe context and
// thread-safe callbacks. No Rust reference escapes a synchronous callback.
unsafe impl Send for Native {}
unsafe impl Sync for Native {}
impl Drop for Native {
    fn drop(&mut self) {
        if let Some(release) = self.0.release {
            unsafe { release(self.0.context) }
        }
    }
}
struct Hooks(Arc<Native>);
impl leynet_host::Policy for Hooks {
    fn allow_channel(&self, id: Id, name: &str, kind: leynet_host::ChannelKind) -> bool {
        let table = &self.0.0;
        let Some(allow) = table.allow else {
            return true;
        };
        let (Ok(id), Ok(name)) = (CString::new(id.text()), CString::new(name)) else {
            return false;
        };
        unsafe { allow(table.context, id.as_ptr(), name.as_ptr(), kind as u8) }
    }
}
impl leynet_host::Storage for Hooks {
    fn load(&mut self) -> leynet_host::Result<Option<Zeroizing<Vec<u8>>>> {
        let table = &self.0.0;
        let load = table.load.ok_or(Error::Configuration)?;
        let n = unsafe { load(table.context, ptr::null_mut(), 0) };
        if n == 0 {
            return Ok(None);
        }
        let len = usize::try_from(n).map_err(|_| Error::Unavailable)?;
        if len > leynet_host::PROFILE_BYTES + 1024 {
            return Err(Error::Capacity);
        }
        let mut bytes = Zeroizing::new(vec![0; len]);
        if unsafe { load(table.context, bytes.as_mut_ptr(), len) } != n {
            return Err(Error::Unavailable);
        }
        Ok(Some(bytes))
    }
    fn commit(&mut self, bytes: &[u8]) -> leynet_host::Result<()> {
        let table = &self.0.0;
        let save = table.commit.ok_or(Error::Configuration)?;
        if unsafe { save(table.context, bytes.as_ptr(), bytes.len()) } {
            Ok(())
        } else {
            Err(Error::Unavailable)
        }
    }
}

/// # Safety
/// Supply exactly one identity, valid strings and a writable handle output.
/// Both callback tables follow the lifetime and buffer contract in leynet.h.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_network_create_extended(
    key: *const u8,
    keys: *const LeyNetKeyStore,
    ns: *const c_char,
    directory: *const c_char,
    meeting: *const c_char,
    config: *const c_char,
    profile: u8,
    hooks: *const LeyNetExtensions,
    out: *mut *mut LeyNetNetwork,
) -> Status {
    unsafe {
        output(out, || {
            let hooks = *hooks.as_ref().ok_or(Status::InvalidArgument)?;
            if hooks.release.is_none()
                || hooks.load.is_some() != hooks.commit.is_some()
                || (hooks.load.is_some() && !directory.is_null())
                || key.is_null() == keys.is_null()
            {
                return Err(Status::InvalidArgument);
            }
            let mut builder = if let Some(store) = keys.as_ref() {
                LeyNet::builder().key_store(store.acquire().ok_or(Status::InvalidArgument)?)
            } else {
                let mut secret = Zeroizing::new([0; 32]);
                secret.copy_from_slice(slice::from_raw_parts(key, 32));
                LeyNet::builder().identity(Identity::from_secret(*secret)?)
            };
            (hooks.retain.ok_or(Status::InvalidArgument)?)(hooks.context);
            let native = Arc::new(Native(hooks));
            if hooks.allow.is_some() {
                builder = builder.policy(Hooks(native.clone()));
            }
            let storage = hooks.load.map(|_| Hooks(native));
            construct(builder, ns, directory, meeting, config, profile, storage)
        })
    }
}

pub(super) unsafe fn construct(
    builder: leynet_host::Builder,
    ns: *const c_char,
    directory: *const c_char,
    meeting: *const c_char,
    config_json: *const c_char,
    profile: u8,
    storage: Option<impl leynet_host::Storage>,
) -> Call<*mut LeyNetNetwork> {
    use leynet_host::DeploymentProfile::*;
    let budget = match profile {
        0 => Constrained,
        1 => Mobile,
        2 => Desktop,
        3 => Server,
        _ => return Err(Status::Configuration),
    };
    unsafe {
        let namespace = read_c_str(ns)?;
        let config = parse_host_config(config_json, Some(namespace))?;
        let mut b = builder
            .profile(budget)
            .offline_window(config.offline_window)
            .config(config)
            .namespace(namespace);
        if !meeting.is_null() {
            b = b.meeting(read_c_str(meeting)?);
        }
        b = if let Some(storage) = storage {
            b.storage(storage)
        } else if directory.is_null() {
            b.storage(MemoryStorage::default())
        } else {
            b.storage(FileStorage::open(read_c_str(directory)?)?)
        };
        let network = run(b.build())?;
        let events = LeyNetEvents::open(&network);
        Ok(Box::into_raw(Box::new(LeyNetNetwork(network, events))))
    }
}
