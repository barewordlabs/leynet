use crate::{Error, Result};
use std::sync::{
    Arc,
    atomic::{AtomicU8, Ordering},
};
use tokio::{sync::oneshot, time::Instant};

const WAITING: u8 = 0;
const SUBMITTED: u8 = 1;
const CANCELLED: u8 = 2;

enum Submission {
    Queued,
    Untimed { submitted: bool },
    Timed(Arc<AtomicU8>),
}

/// The pump's end of a receipt. Only a timed send needs shared submission
/// state, since its caller may need to cancel without waiting for the pump.
pub(super) struct Completion {
    done: Option<oneshot::Sender<Result<()>>>,
    submission: Submission,
}

impl Completion {
    pub(super) fn pair(withdraw: bool, deadline: Option<Instant>) -> (Self, Receipt) {
        let (done, rx) = oneshot::channel();
        let state = (withdraw && deadline.is_some()).then(|| Arc::new(AtomicU8::new(WAITING)));
        let submission = match &state {
            Some(state) => Submission::Timed(state.clone()),
            None if withdraw => Submission::Untimed { submitted: false },
            None => Submission::Queued,
        };
        (
            Self {
                done: Some(done),
                submission,
            },
            Receipt {
                done: rx,
                state,
                deadline,
            },
        )
    }

    // A dropped send withdraws a write that the pump has not submitted.
    // A queued write stays even if its receipt is dropped.
    pub(super) fn withdrawn(&self) -> bool {
        !matches!(self.submission, Submission::Queued)
            && self.done.as_ref().is_some_and(oneshot::Sender::is_closed)
    }

    pub(super) fn submit(&mut self) -> bool {
        match &mut self.submission {
            Submission::Queued => true,
            Submission::Untimed { submitted } => {
                *submitted = true;
                true
            }
            Submission::Timed(state) => state
                .compare_exchange(WAITING, SUBMITTED, Ordering::AcqRel, Ordering::Acquire)
                .is_ok(),
        }
    }

    pub(super) fn park(&mut self) {
        match &mut self.submission {
            Submission::Queued => {}
            Submission::Untimed { submitted } => *submitted = false,
            Submission::Timed(state) => {
                // A send whose deadline ran out stays cancelled.
                let _ =
                    state.compare_exchange(SUBMITTED, WAITING, Ordering::AcqRel, Ordering::Acquire);
            }
        }
    }

    pub(super) fn send(mut self, result: Result<()>) {
        if let Some(done) = self.done.take() {
            let _ = done.send(result);
        }
    }
}

impl Drop for Completion {
    fn drop(&mut self) {
        if matches!(self.submission, Submission::Untimed { submitted: true })
            && let Some(done) = self.done.take()
        {
            let _ = done.send(Err(Error::DeliveryUncertain));
        }
    }
}

/// Delivery of one message accepted by [`MessageChannel::queue`](super::MessageChannel::queue).
#[must_use = "a dropped receipt hides a failed delivery"]
pub struct Receipt {
    done: oneshot::Receiver<Result<()>>,
    state: Option<Arc<AtomicU8>>,
    deadline: Option<Instant>,
}

impl Receipt {
    /// Reliable completion means cumulative peer ACK. Datagram completion
    /// means local submission.
    pub async fn delivered(self) -> Result<()> {
        let state = self.state;
        let done = async {
            self.done.await.unwrap_or_else(|_| {
                let submitted = state
                    .as_ref()
                    .is_some_and(|s| s.load(Ordering::Acquire) == SUBMITTED);
                Err(if submitted {
                    Error::DeliveryUncertain
                } else {
                    Error::State
                })
            })
        };
        match self.deadline {
            None => done.await,
            Some(end) => tokio::time::timeout_at(end, done)
                .await
                .unwrap_or_else(|_| {
                    let submitted = state
                        .as_ref()
                        .is_some_and(|s| s.swap(CANCELLED, Ordering::AcqRel) == SUBMITTED);
                    if submitted {
                        Err(Error::DeliveryUncertain)
                    } else {
                        Err(Error::Expired)
                    }
                }),
        }
    }
}
