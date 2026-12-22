//! Minimal executor for CPU-bound futures.
//!
//! `PolicyEvaluator::is_allowed` is `async` but, without custom functions,
//! never waits on I/O. Polling it with a no-op waker measures the evaluator
//! itself, not a Tokio scheduler hop, which keeps the comparison with Go's
//! synchronous `IsAllowed` fair. Futures that do return `Pending` are re-polled
//! after a yield, so this is correct (if not efficient) for any future.

use std::future::Future;
use std::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};

const VTABLE: RawWakerVTable = RawWakerVTable::new(clone, noop, noop, noop);

fn clone(_: *const ()) -> RawWaker {
    RawWaker::new(std::ptr::null(), &VTABLE)
}

fn noop(_: *const ()) {}

fn noop_waker() -> Waker {
    // SAFETY: every vtable function ignores the (null) data pointer.
    unsafe { Waker::from_raw(RawWaker::new(std::ptr::null(), &VTABLE)) }
}

/// Drive `fut` to completion on the current thread.
pub fn block_on<F: Future>(fut: F) -> F::Output {
    let mut fut = std::pin::pin!(fut);
    let waker = noop_waker();
    let mut cx = Context::from_waker(&waker);
    loop {
        if let Poll::Ready(v) = fut.as_mut().poll(&mut cx) {
            return v;
        }
        std::thread::yield_now();
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn completes_ready_and_pending_futures() {
        assert_eq!(super::block_on(async { 7 }), 7);
        let mut polled = false;
        let fut = std::future::poll_fn(|_| {
            if polled {
                std::task::Poll::Ready(1)
            } else {
                polled = true;
                std::task::Poll::Pending
            }
        });
        assert_eq!(super::block_on(fut), 1);
    }
}
