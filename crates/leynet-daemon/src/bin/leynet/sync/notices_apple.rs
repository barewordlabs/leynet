//! A file-level FSEvents stream scheduled on its own serial dispatch queue.

use std::ffi::{CStr, OsStr, c_char, c_void};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::ptr::NonNull;
use std::sync::Arc;

use dispatch2::{DispatchQueue, DispatchRetained};
use objc2_core_foundation::{CFArray, CFString};
use objc2_core_services as fs;

use super::Notices;

struct Context {
    root: PathBuf,
    notices: Arc<Notices>,
}

pub struct Watch {
    stream: fs::FSEventStreamRef,
    _queue: DispatchRetained<DispatchQueue>,
}

// SAFETY: the watcher owns the stream and calls its lifecycle methods in order.
// The callback only reads Context and enqueues through the synchronized Notices.
unsafe impl Send for Watch {}

impl Watch {
    pub(super) fn start(root: &Path, notices: Arc<Notices>) -> Option<Self> {
        let root = root.canonicalize().ok()?;
        let path = CFString::from_str(root.to_str()?);
        let paths = CFArray::from_objects(&[&*path]);
        let context = Arc::new(Context { root, notices });
        let mut raw = fs::FSEventStreamContext {
            version: 0,
            info: Arc::as_ptr(&context).cast_mut().cast(),
            retain: Some(retain),
            release: Some(release),
            copyDescription: None,
        };
        let queue = DispatchQueue::new("leynet.sync.fsevents", None);
        // SAFETY: the path array contains CFStrings. FSEvents copies `raw`
        // and retains the Arc before the local reference can go away.
        unsafe {
            let stream = fs::FSEventStreamCreate(
                None,
                Some(events),
                &mut raw,
                paths.as_opaque(),
                fs::kFSEventStreamEventIdSinceNow,
                0.05,
                fs::kFSEventStreamCreateFlagNoDefer
                    | fs::kFSEventStreamCreateFlagFileEvents
                    | fs::kFSEventStreamCreateFlagWatchRoot,
            );
            if stream.is_null() {
                return None;
            }
            fs::FSEventStreamSetDispatchQueue(stream, Some(&queue));
            if !fs::FSEventStreamStart(stream) {
                fs::FSEventStreamInvalidate(stream);
                fs::FSEventStreamRelease(stream);
                return None;
            }
            Some(Self {
                stream,
                _queue: queue,
            })
        }
    }
}

impl Drop for Watch {
    fn drop(&mut self) {
        // SAFETY: `stream` was started and this is its only owner. The stream
        // keeps the callback context alive until it releases its reference.
        unsafe {
            fs::FSEventStreamStop(self.stream);
            fs::FSEventStreamInvalidate(self.stream);
            fs::FSEventStreamRelease(self.stream);
        }
    }
}

unsafe extern "C-unwind" fn retain(info: *const c_void) -> *const c_void {
    // SAFETY: the pointer is from Arc::as_ptr and its owner is still alive.
    unsafe { Arc::increment_strong_count(info.cast::<Context>()) };
    info
}

unsafe extern "C-unwind" fn release(info: *const c_void) {
    // SAFETY: FSEvents releases a reference previously acquired by retain.
    unsafe { Arc::decrement_strong_count(info.cast::<Context>()) };
}

unsafe extern "C-unwind" fn events(
    _: fs::ConstFSEventStreamRef,
    info: *mut c_void,
    count: usize,
    paths: NonNull<c_void>,
    flags: NonNull<fs::FSEventStreamEventFlags>,
    _: NonNull<fs::FSEventStreamEventId>,
) {
    const RESCAN: u32 = fs::kFSEventStreamEventFlagMustScanSubDirs
        | fs::kFSEventStreamEventFlagUserDropped
        | fs::kFSEventStreamEventFlagKernelDropped
        | fs::kFSEventStreamEventFlagRootChanged
        | fs::kFSEventStreamEventFlagEventIdsWrapped;
    const MODIFIED: u32 = fs::kFSEventStreamEventFlagItemModified
        | fs::kFSEventStreamEventFlagItemInodeMetaMod
        | fs::kFSEventStreamEventFlagItemChangeOwner;
    // SAFETY: FSEvents supplies two initialized arrays with `count` entries
    // and NUL-terminated byte paths, since the stream does not use CF types.
    // The stream's Arc reference keeps the context valid during the callback.
    unsafe {
        let context = &*info.cast::<Context>();
        let paths = std::slice::from_raw_parts(paths.as_ptr().cast::<*const c_char>(), count);
        let flags = std::slice::from_raw_parts(flags.as_ptr(), count);
        if flags.iter().any(|flag| flag & RESCAN != 0) {
            context.notices.rescan();
            return;
        }
        let modified = paths
            .iter()
            .zip(flags)
            .filter(|(_, flag)| {
                *flag & fs::kFSEventStreamEventFlagItemIsFile != 0 && *flag & MODIFIED != 0
            })
            .map(|(&path, _)| Path::new(OsStr::from_bytes(CStr::from_ptr(path).to_bytes())));
        context.notices.enqueue(&context.root, modified);
    }
}
