//! Bounded hints from the native filesystem watcher.

use std::collections::HashSet;
use std::path::{Component, Path};
use std::sync::{Arc, Mutex};

use tokio::sync::Notify;

use super::{MAX_DEPTH, MAX_PATH};
use crate::transfers::file_name;

#[cfg(target_os = "macos")]
#[path = "notices_apple.rs"]
mod apple;

pub(super) const MAX_PENDING: usize = 1024;

pub(super) enum Pending {
    Paths(HashSet<String>),
    Rescan,
}

impl Default for Pending {
    fn default() -> Self {
        Self::Paths(HashSet::new())
    }
}

#[derive(Default)]
pub(super) struct Notices {
    pending: Mutex<Pending>,
    pub ready: Notify,
}

impl Notices {
    #[cfg(target_os = "macos")]
    pub fn watch(self: &Arc<Self>, root: &Path) -> Option<apple::Watch> {
        apple::Watch::start(root, self.clone())
    }

    #[cfg(any(target_os = "linux", windows))]
    pub fn watch(self: &Arc<Self>, root: &Path) -> Option<notify::RecommendedWatcher> {
        use notify::event::ModifyKind;
        use notify::{Config, Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher};

        let (notices, base) = (self.clone(), root.to_owned());
        let handle = move |event: notify::Result<Event>| match event {
            Ok(event) if event.need_rescan() => notices.rescan(),
            Ok(Event {
                kind:
                    EventKind::Modify(ModifyKind::Any | ModifyKind::Data(_) | ModifyKind::Metadata(_)),
                paths,
                ..
            }) => {
                notices.enqueue(&base, paths.iter().map(|path| path.as_path()));
            }
            Err(_) => notices.rescan(),
            // The scan loop checks directory entries and reconciles renames
            // together, keeping the relationship between old and new names.
            _ => {}
        };
        let config = Config::default().with_follow_symlinks(false);
        let mut watcher = RecommendedWatcher::new(handle, config).ok()?;
        watcher.watch(root, RecursiveMode::Recursive).ok()?;
        Some(watcher)
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
    pub fn watch(self: &Arc<Self>, _root: &Path) -> Option<()> {
        None
    }

    pub fn take(&self) -> Pending {
        self.pending
            .lock()
            .map_or(Pending::Rescan, |mut pending| std::mem::take(&mut *pending))
    }

    #[cfg(any(test, target_os = "macos", target_os = "linux", windows))]
    fn rescan(&self) {
        if let Ok(mut pending) = self.pending.lock() {
            *pending = Pending::Rescan;
        }
        self.ready.notify_one();
    }

    #[cfg(any(test, target_os = "macos", target_os = "linux", windows))]
    pub(super) fn enqueue<'a>(&self, root: &Path, paths: impl IntoIterator<Item = &'a Path>) {
        let mut paths = paths.into_iter().filter_map(|path| relative(root, path));
        let Some(first) = paths.next() else {
            return;
        };
        let Ok(mut pending) = self.pending.lock() else {
            self.ready.notify_one();
            return;
        };
        let Pending::Paths(queued) = &mut *pending else {
            return;
        };
        let empty = queued.is_empty();
        for path in std::iter::once(first).chain(paths) {
            queued.insert(path);
            if queued.len() >= MAX_PENDING {
                *pending = Pending::Rescan;
                break;
            }
        }
        if empty {
            self.ready.notify_one();
        }
    }
}

fn relative(root: &Path, path: &Path) -> Option<String> {
    let mut relative = String::new();
    for (depth, component) in path.strip_prefix(root).ok()?.components().enumerate() {
        let Component::Normal(part) = component else {
            return None;
        };
        let name = file_name(part.to_str()?)?;
        if depth > MAX_DEPTH || relative.len() + usize::from(depth != 0) + name.len() > MAX_PATH {
            return None;
        }
        if !relative.is_empty() {
            relative.push('/');
        }
        relative.push_str(name);
    }
    (!relative.is_empty()).then_some(relative)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(any(target_os = "macos", target_os = "linux", windows))]
    #[tokio::test]
    #[ignore = "measures live notification latency on the local filesystem"]
    async fn native_callback_observes_an_in_place_edit() -> crate::Result<()> {
        use std::fs;
        use std::time::{Duration, Instant};

        let directory = tempfile::tempdir()?;
        let root = directory.path().canonicalize()?;
        let file = root.join("nested/edit");
        fs::create_dir(root.join("nested"))?;
        fs::write(&file, b"old")?;
        let notices = Arc::new(Notices::default());
        let _watcher = notices
            .watch(&root)
            .ok_or("native watcher could not start")?;
        tokio::time::sleep(Duration::from_secs(3)).await;
        notices.take();

        let started = Instant::now();
        fs::write(&file, b"new")?;
        tokio::time::timeout(Duration::from_secs(12), async {
            loop {
                notices.ready.notified().await;
                if matches!(notices.take(), Pending::Paths(paths) if paths.contains("nested/edit"))
                {
                    return;
                }
            }
        })
        .await
        .map_err(|_| "native watcher did not report the edit within 12 seconds")?;
        println!(
            "Native edit notification in {:.3}s",
            started.elapsed().as_secs_f64()
        );
        Ok(())
    }

    #[test]
    fn notices_only_enqueue_bounded_relative_paths() {
        let notices = Notices::default();
        let root = Path::new("sync");
        for path in [
            "file",
            "file",
            "nested/other",
            ".leynet-sync.json",
            "../outside",
        ] {
            notices.enqueue(root, [root.join(path).as_path()]);
        }
        assert!(matches!(notices.take(), Pending::Paths(paths)
            if paths == ["file".into(), "nested/other".into()].into()));
        notices.rescan();
        assert!(matches!(notices.take(), Pending::Rescan));
        for n in 0..MAX_PENDING {
            notices.enqueue(root, [root.join(n.to_string()).as_path()]);
        }
        assert!(matches!(notices.take(), Pending::Rescan));
    }
}
