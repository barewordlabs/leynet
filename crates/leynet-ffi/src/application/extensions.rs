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
    size: usize,
    context: *mut c_void,
    retain: Option<Lifetime>,
    release: Option<Lifetime>,
    load: Option<Read>,
    commit: Option<Write>,
    allow: Option<Allow>,
    load_directory: Option<Read>,
    commit_directory: Option<Write>,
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
impl Hooks {
    /// Ask for the length, then for exactly that many bytes.
    fn read(&self, load: Read, limit: usize) -> leynet_host::Result<Option<Zeroizing<Vec<u8>>>> {
        let context = self.0.0.context;
        let n = unsafe { load(context, ptr::null_mut(), 0) };
        if n == 0 {
            return Ok(None);
        }
        let len = usize::try_from(n).map_err(|_| Error::Unavailable)?;
        if len > limit {
            return Err(Error::Capacity);
        }
        let mut bytes = Zeroizing::new(vec![0; len]);
        if unsafe { load(context, bytes.as_mut_ptr(), len) } != n {
            return Err(Error::Unavailable);
        }
        Ok(Some(bytes))
    }
    fn write(&self, save: Write, bytes: &[u8]) -> leynet_host::Result<()> {
        if unsafe { save(self.0.0.context, bytes.as_ptr(), bytes.len()) } {
            Ok(())
        } else {
            Err(Error::Unavailable)
        }
    }
}
impl leynet_host::Storage for Hooks {
    fn load(&mut self) -> leynet_host::Result<Option<Zeroizing<Vec<u8>>>> {
        let load = self.0.0.load.ok_or(Error::Configuration)?;
        self.read(load, leynet_host::PROFILE_BYTES + 1024)
    }
    fn commit(&mut self, bytes: &[u8]) -> leynet_host::Result<()> {
        self.write(self.0.0.commit.ok_or(Error::Configuration)?, bytes)
    }
    fn load_directory(&mut self) -> leynet_host::Result<Option<Vec<u8>>> {
        let Some(load) = self.0.0.load_directory else {
            return Ok(None);
        };
        Ok(self
            .read(load, leynet_host::DIRECTORY_BYTES)?
            .map(|bytes| bytes.to_vec()))
    }
    fn keeps_directory(&self) -> bool {
        self.0.0.load_directory.is_some()
    }
    fn save_directory(&mut self, bytes: &[u8]) -> leynet_host::Result<()> {
        self.0
            .0
            .commit_directory
            .map_or(Ok(()), |save| self.write(save, bytes))
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct LeyNetOptions {
    pub size: usize,
    pub secret32: *const u8,
    pub keys: *const LeyNetKeyStore,
    pub app_namespace: *const c_char,
    pub directory: *const c_char,
    pub meeting: *const c_char,
    pub config_json: *const c_char,
    pub extensions: *const LeyNetExtensions,
    pub network_io: *const LeyNetNetworkIo,
    pub profile: u8,
    pub wrapped: u8,
    pub require_protection: u8,
}

/// # Safety
/// Pass options that follow leynet.h and a writable handle output. Both
/// callback tables follow the lifetime and buffer contract there.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_network_create(
    options_in: *const LeyNetOptions,
    out: *mut *mut LeyNetNetwork,
) -> Status {
    use leynet_host::{DeploymentProfile::*, KeyProtection};
    unsafe {
        output(out, || {
            let o = options(options_in)?;
            let profile = match o.profile {
                0 => Desktop,
                1 => Constrained,
                2 => Mobile,
                3 => Server,
                _ => {
                    return Err(fail(
                        Status::InvalidArgument,
                        "Unknown deployment profile value.",
                    ));
                }
            };
            let required = match o.require_protection {
                0 => KeyProtection::Software,
                1 => KeyProtection::Wrapped,
                2 => KeyProtection::Delegated,
                3 => KeyProtection::Hardware,
                _ => {
                    return Err(fail(
                        Status::InvalidArgument,
                        "Unknown key protection requirement value.",
                    ));
                }
            };
            let wrapped = flag(o.wrapped)?;
            let hooks = o.extensions.as_ref().copied();
            if o.secret32.is_null() == o.keys.is_null() {
                return Err(fail(
                    Status::InvalidArgument,
                    "Supply exactly one of secret32 or keys.",
                ));
            }
            if wrapped && o.secret32.is_null() {
                return Err(fail(Status::InvalidArgument, "wrapped requires secret32."));
            }
            if hooks.is_some_and(|h| {
                h.size != std::mem::size_of::<LeyNetExtensions>()
                    || h.retain.is_none()
                    || h.release.is_none()
                    || h.load.is_some() != h.commit.is_some()
                    || h.load_directory.is_some() != h.commit_directory.is_some()
                    || (h.load_directory.is_some() && h.load.is_none())
                    || (h.load.is_some() && !o.directory.is_null())
            }) {
                return Err(fail(
                    Status::InvalidArgument,
                    "Invalid extensions callback table or conflict with directory.",
                ));
            }
            let namespace = read_c_str(o.app_namespace)?;
            let config = parse_host_config(o.config_json, Some(namespace))?;
            let builder = if let Some(store) = o.keys.as_ref() {
                LeyNet::builder().key_store(store.acquire().ok_or(Status::InvalidArgument)?)
            } else {
                let mut secret = Zeroizing::new([0; 32]);
                secret.copy_from_slice(slice::from_raw_parts(o.secret32, 32));
                let identity = Identity::from_secret(*secret)?;
                match wrapped {
                    true => LeyNet::builder().wrapped_identity(identity),
                    false => LeyNet::builder().identity(identity),
                }
            };
            let mut builder = builder
                .profile(profile)
                .require_key_protection(required)
                .offline_window(config.offline_window)
                .config(config)
                .namespace(namespace);
            if !o.meeting.is_null() {
                builder = builder.meeting(read_c_str(o.meeting)?);
            }
            if !o.network_io.is_null() {
                builder = builder.network_io(LeyNetNetworkIo::acquire(o.network_io)?);
            }
            let mut storage = None;
            if let Some(hooks) = hooks {
                (hooks.retain.ok_or(Status::InvalidArgument)?)(hooks.context);
                let native = Arc::new(Native(hooks));
                if hooks.allow.is_some() {
                    builder = builder.policy(Hooks(native.clone()));
                }
                storage = hooks.load.map(|_| Hooks(native));
            }
            builder = if let Some(storage) = storage {
                builder.storage(storage)
            } else if o.directory.is_null() {
                builder.storage(MemoryStorage::default())
            } else {
                builder.storage(FileStorage::open(read_c_str(o.directory)?)?)
            };
            Ok(Box::into_raw(Box::new(LeyNetNetwork::new(run(
                builder.build()
            )?))))
        })
    }
}
