//! What only Apple's CoreFoundation can tell.

use std::ffi::{CStr, c_long, c_uchar, c_void};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::ptr::{null, null_mut};
use std::sync::OnceLock;

const UTF8: u32 = 0x0800_0100;
/// Normalization form C.
const COMPOSED: c_long = 2;
const DECOMPOSED: c_long = 0;
const INT64: c_long = 4;

#[repr(C)]
struct Range {
    start: c_long,
    length: c_long,
}

/// Finds functions of CoreFoundation when somebody first needs them. It takes some
/// memory and time to load, and most commands do without it.
macro_rules! core_foundation {
    ($($name:ident: fn($($argument:ty),*) $(-> $result:ty)?,)*) => {
        #[allow(non_snake_case)]
        struct System {
            $($name: unsafe extern "C" fn($($argument),*) $(-> $result)?,)*
        }
        impl System {
            fn get() -> Option<&'static Self> {
                static SYSTEM: OnceLock<Option<System>> = OnceLock::new();
                let find = || Some(Self {
                    $($name: {
                        let found = symbol(concat!(stringify!($name), "\0"))?;
                        // SAFETY: this is the function's type in Apple's headers.
                        unsafe {
                            std::mem::transmute::<
                                *mut c_void,
                                unsafe extern "C" fn($($argument),*) $(-> $result)?,
                            >(found)
                        }
                    },)*
                });
                SYSTEM.get_or_init(find).as_ref()
            }
        }
    };
}

core_foundation! {
    CFRelease: fn(*const c_void),
    // Allocator, bytes, their number, encoding, whether a mark may come first.
    CFStringCreateWithBytes: fn(*const c_void, *const u8, c_long, u32, c_uchar) -> *const c_void,
    // Allocator, capacity, text.
    CFStringCreateMutableCopy: fn(*const c_void, c_long, *const c_void) -> *mut c_void,
    CFStringNormalize: fn(*mut c_void, c_long),
    CFStringGetLength: fn(*const c_void) -> c_long,
    // Text, part of it, encoding, replacement, mark, buffer, its size, bytes used.
    CFStringGetBytes: fn(
        *const c_void, Range, u32, u8, c_uchar, *mut u8, c_long, *mut c_long
    ) -> c_long,
    // Allocator, path, its length, whether it is a folder.
    CFURLCreateFromFileSystemRepresentation: fn(
        *const c_void, *const u8, c_long, c_uchar
    ) -> *const c_void,
    // Address, key, value, error.
    CFURLCopyResourcePropertyForKey: fn(
        *const c_void, *const c_void, *mut *const c_void, *mut *const c_void
    ) -> c_uchar,
    CFNumberGetValue: fn(*const c_void, c_long, *mut c_void) -> c_uchar,
}

/// The address of something in CoreFoundation. The name ends with a zero.
fn symbol(name: &str) -> Option<*mut c_void> {
    const PATH: &CStr = c"/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation";
    let name = CStr::from_bytes_with_nul(name.as_bytes()).ok()?;
    // SAFETY: both names end with a zero. The library is never unloaded, and
    // loading it again only finds it.
    let found = unsafe {
        let library = libc::dlopen(PATH.as_ptr(), libc::RTLD_LAZY | libc::RTLD_LOCAL);
        if library.is_null() {
            return None;
        }
        libc::dlsym(library, name.as_ptr())
    };
    (!found.is_null()).then_some(found)
}

/// An object of the system that ends together with this value.
struct Object(&'static System, *const c_void);

impl System {
    fn own(&'static self, object: *const c_void) -> Option<Object> {
        // Not `then_some`: that would create one for nothing as well, and to
        // release nothing ends the program.
        (!object.is_null()).then(|| Object(self, object))
    }
}
impl Drop for Object {
    fn drop(&mut self) {
        // SAFETY: it is not null, and this value is its only owner.
        unsafe { (self.0.CFRelease)(self.1) }
    }
}

/// The composed form of a name, such as "é" for an "e" with an accent.
pub fn compose(name: &str) -> Option<String> {
    normalize(name, COMPOSED)
}

/// The reverse.
pub fn decompose(name: &str) -> Option<String> {
    normalize(name, DECOMPOSED)
}

fn normalize(name: &str, form: c_long) -> Option<String> {
    // The system drops this mark, which would make two names equal.
    if name.contains('\u{feff}') {
        return None;
    }
    let cf = System::get()?;
    let count = c_long::try_from(name.len()).ok()?;
    // No character gets more than three times as long.
    let mut out = vec![0u8; name.len().checked_mul(3)?];
    let room = c_long::try_from(out.len()).ok()?;
    let mut used = 0;
    // SAFETY: the pointers and lengths belong to `name` and `out`, which outlive
    // the calls. Every object is checked, and released by `Object`.
    let done = unsafe {
        let bytes = name.as_ptr();
        let text = cf.own((cf.CFStringCreateWithBytes)(null(), bytes, count, UTF8, 0))?;
        let copy = (cf.CFStringCreateMutableCopy)(null(), 0, text.1);
        let owned = cf.own(copy.cast_const())?;
        (cf.CFStringNormalize)(copy, form);
        let length = (cf.CFStringGetLength)(owned.1);
        let range = Range { start: 0, length };
        let buffer = out.as_mut_ptr();
        length == (cf.CFStringGetBytes)(owned.1, range, UTF8, 0, 0, buffer, room, &mut used)
    };
    out.truncate(usize::try_from(used).ok()?);
    String::from_utf8(out).ok().filter(|_| done)
}

/// How many bytes fit on the disk of a folder, with what the system frees when
/// somebody needs it. This can be far more than the free space.
pub fn room_on_demand(folder: &Path) -> Option<u64> {
    let cf = System::get()?;
    let key = symbol("kCFURLVolumeAvailableCapacityForImportantUsageKey\0")?;
    let path = folder.as_os_str().as_bytes();
    let count = c_long::try_from(path.len()).ok()?;
    let mut bytes = 0i64;
    // SAFETY: as above. The value is a number, which is copied into `bytes`.
    let known = unsafe {
        let url = (cf.CFURLCreateFromFileSystemRepresentation)(null(), path.as_ptr(), count, 1);
        let (url, mut value) = (cf.own(url)?, null());
        // The symbol is a variable that holds the key.
        let key = *key.cast::<*const c_void>();
        (cf.CFURLCopyResourcePropertyForKey)(url.1, key, &mut value, null_mut());
        let value = cf.own(value)?;
        (cf.CFNumberGetValue)(value.1, INT64, (&raw mut bytes).cast()) != 0
    };
    u64::try_from(bytes).ok().filter(|_| known)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_system_has_everything_that_is_asked_of_it() {
        assert!(System::get().is_some());
        assert!(symbol("CFThereIsNoSuchThing\0").is_none() && symbol("no zero").is_none());
        assert_eq!(compose("U\u{308}bung").as_deref(), Some("\u{dc}bung"));
        let folder = tempfile::tempdir().expect("folder");
        assert!(room_on_demand(folder.path()).is_some_and(|bytes| bytes > 0));
        assert_eq!(room_on_demand(&folder.path().join("none")), None);
    }
}
