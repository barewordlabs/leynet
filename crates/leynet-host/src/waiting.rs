//! Waiting that does not silence a thread.
//!
//! An application's callback can run while LeyNet holds a lock. Where only one
//! thread may run callbacks, as in JavaScript, that thread must not sleep on
//! the same lock: neither side could go on. Such a thread names what it does
//! while it waits, and when to give up. Every other thread waits as usual.

use std::cell::RefCell;
use std::future::Future;
use std::rc::Rc;
use std::sync::{MutexGuard, TryLockError};
use std::time::Duration;

use crate::{Error, Result};

type Serve = Rc<dyn Fn() -> bool>;

thread_local! {
    static SERVE: RefCell<Option<Serve>> = const { RefCell::new(None) };
}

/// Call `serve` again and again whenever this thread waits inside LeyNet. It
/// answers what others ask of this thread and returns within milliseconds. If
/// it returns `false`, LeyNet stops waiting and the call fails. That is the only
/// way out for an answer that waits for its own question. `None` ends it.
pub fn serve_while_waiting(serve: Option<Box<dyn Fn() -> bool>>) {
    SERVE.set(serve.map(Serve::from));
}

fn serve() -> Option<Serve> {
    SERVE.with_borrow(Clone::clone)
}

/// Runs a future to its end on this thread, or until this thread gives up.
pub fn block_on<T>(
    runtime: &tokio::runtime::Runtime,
    future: impl Future<Output = T>,
) -> Result<T> {
    let Some(serve) = serve() else {
        return Ok(runtime.block_on(future));
    };
    let mut future = std::pin::pin!(future);
    loop {
        let step = Duration::from_millis(1);
        match runtime.block_on(async { tokio::time::timeout(step, &mut future).await }) {
            Ok(value) => return Ok(value),
            Err(_) if serve() => {}
            Err(_) => return Err(Error::State),
        }
    }
}

/// Another holder panicked, or this thread gave up waiting.
#[derive(Debug)]
pub(crate) struct Unlockable;

/// A [`std::sync::Mutex`] that respects [`serve_while_waiting`].
#[derive(Debug, Default)]
pub(crate) struct Mutex<T>(std::sync::Mutex<T>);

impl<T> Mutex<T> {
    pub(crate) const fn new(value: T) -> Self {
        Self(std::sync::Mutex::new(value))
    }

    pub(crate) fn lock(&self) -> std::result::Result<MutexGuard<'_, T>, Unlockable> {
        match self.0.try_lock() {
            Ok(guard) => return Ok(guard),
            Err(TryLockError::Poisoned(_)) => return Err(Unlockable),
            Err(TryLockError::WouldBlock) => {}
        }
        let Some(serve) = serve() else {
            return self.0.lock().map_err(|_| Unlockable);
        };
        // Most locks are free again within microseconds.
        let mut turns = 0;
        loop {
            match self.0.try_lock() {
                Ok(guard) => return Ok(guard),
                Err(TryLockError::Poisoned(_)) => return Err(Unlockable),
                Err(TryLockError::WouldBlock) if turns < 64 => {
                    turns += 1;
                    std::thread::yield_now();
                }
                Err(TryLockError::WouldBlock) if serve() => {}
                Err(TryLockError::WouldBlock) => return Err(Unlockable),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, mpsc};

    /// Runs `wait` on a thread that alone can answer `ask`, and fails instead
    /// of hanging when it does not.
    fn answers(wait: impl FnOnce(mpsc::Sender<mpsc::Sender<u8>>) + Send + 'static) {
        let (done, finished) = mpsc::channel();
        std::thread::spawn(move || {
            let (ask, asked) = mpsc::channel::<mpsc::Sender<u8>>();
            serve_while_waiting(Some(Box::new(move || {
                if let Ok(answer) = asked.recv_timeout(Duration::from_millis(1)) {
                    let _ = answer.send(7);
                }
                true
            })));
            wait(ask);
            serve_while_waiting(None);
            let _ = done.send(());
        });
        let limit = Duration::from_secs(10);
        assert!(
            finished.recv_timeout(limit).is_ok(),
            "the thread went silent"
        );
    }

    fn callback(ask: &mpsc::Sender<mpsc::Sender<u8>>) -> Option<u8> {
        let (answer, answered) = mpsc::channel();
        ask.send(answer).ok()?;
        answered.recv().ok()
    }

    #[test]
    fn a_callback_under_a_lock_reaches_the_thread_that_waits_for_it() {
        answers(|ask| {
            let shared = Arc::new(Mutex::new(0));
            let (held, holds) = mpsc::channel();
            let other = shared.clone();
            std::thread::spawn(move || {
                let mut value = other.lock().unwrap();
                held.send(()).unwrap();
                *value = callback(&ask).unwrap();
            });
            holds.recv().unwrap();
            assert_eq!(*shared.lock().unwrap(), 7);
        });
    }

    #[test]
    fn a_callback_that_a_future_needs_is_answered() -> crate::Result<()> {
        let runtime = crate::meeting::runtime()?;
        answers(move |ask| {
            let work = tokio::task::spawn_blocking;
            let answer = block_on(runtime, async { work(move || callback(&ask)).await });
            assert_eq!(answer.unwrap().unwrap(), Some(7));
        });
        Ok(())
    }

    #[test]
    fn a_thread_that_gives_up_gets_an_error() -> crate::Result<()> {
        let runtime = crate::meeting::runtime()?;
        let turns = Rc::new(std::cell::Cell::new(0));
        let count = turns.clone();
        serve_while_waiting(Some(Box::new(move || {
            count.set(count.get() + 1);
            count.get() % 3 != 0
        })));
        // As in a callback that asks for what LeyNet holds during it.
        let lock = Mutex::new(());
        let held = lock.lock().unwrap();
        assert!(lock.lock().is_err());
        assert_eq!(turns.get(), 3);
        let never = block_on(runtime, std::future::pending::<()>());
        assert!(matches!(never, Err(Error::State)));
        assert_eq!(turns.get(), 6);
        // Nothing is lost: both work again without the holder.
        drop(held);
        assert!(lock.lock().is_ok());
        assert_eq!(block_on(runtime, async { 7 })?, 7);
        serve_while_waiting(None);
        Ok(())
    }

    #[test]
    fn a_poisoned_lock_is_still_reported() {
        let lock = Arc::new(Mutex::new(()));
        let other = lock.clone();
        let failed = std::thread::spawn(move || {
            let _guard = other.lock();
            panic!("on purpose");
        });
        assert!(failed.join().is_err() && lock.lock().is_err());
    }
}
