//! The async runtime, for native and for the browser.
//!
//! Natively this is tokio. On `wasm32-unknown-unknown` (the web edition)
//! there are no threads and no tokio runtime: tasks run on the browser's
//! event loop through `wasm-bindgen-futures`, and each timer is its own
//! `setTimeout` (see [`timers`]). Code in `umbra-net` and `umbra-core` uses this
//! module instead of `tokio::{spawn, time, task}` so it builds for both.
//!
//! `tokio::sync` (channels, `watch`) and `tokio::select!` work on wasm as
//! they are and are used directly.

#[cfg(not(target_arch = "wasm32"))]
mod imp {
    pub use tokio::{
        task::{JoinError, JoinHandle, spawn, spawn_blocking, yield_now},
        time::{Instant, Interval, MissedTickBehavior, interval, sleep, timeout, timeout_at},
    };

    /// Run CPU-heavy work off the async threads.
    pub async fn blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> Result<T, JoinError> {
        tokio::task::spawn_blocking(f).await
    }
}

#[cfg(target_arch = "wasm32")]
mod imp {
    use std::{
        future::Future,
        pin::Pin,
        task::{Context, Poll},
    };

    use futures_util::future::{AbortHandle, Abortable, Aborted};
    use tokio::sync::oneshot;
    pub use super::timers::{Elapsed, Instant, Interval, Sleep, interval, sleep, timeout, timeout_at};

    /// A task that was aborted before it finished.
    #[derive(Debug)]
    pub struct JoinError;

    impl std::fmt::Display for JoinError {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("task was cancelled")
        }
    }

    impl std::error::Error for JoinError {}

    /// Like tokio's: await it for the task's output, or `abort` it. Dropping
    /// it lets the task run on.
    pub struct JoinHandle<T> {
        abort: AbortHandle,
        rx: oneshot::Receiver<Result<T, Aborted>>,
    }

    impl<T> JoinHandle<T> {
        pub fn abort(&self) {
            self.abort.abort();
        }

        pub fn is_finished(&self) -> bool {
            self.abort.is_aborted() || self.rx.is_terminated()
        }
    }

    impl<T> Future for JoinHandle<T> {
        type Output = Result<T, JoinError>;
        fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
            match Pin::new(&mut self.rx).poll(cx) {
                Poll::Ready(Ok(Ok(v))) => Poll::Ready(Ok(v)),
                Poll::Ready(_) => Poll::Ready(Err(JoinError)),
                Poll::Pending => Poll::Pending,
            }
        }
    }

    /// Start a task on the browser's event loop. Unlike tokio's, the future
    /// need not be `Send`: there is only one thread.
    pub fn spawn<F>(fut: F) -> JoinHandle<F::Output>
    where
        F: Future + 'static,
        F::Output: 'static,
    {
        let (abort, reg) = AbortHandle::new_pair();
        let (tx, rx) = oneshot::channel();
        wasm_bindgen_futures::spawn_local(async move {
            let _ = tx.send(Abortable::new(fut, reg).await);
        });
        JoinHandle { abort, rx }
    }

    /// Let other tasks and the browser run before carrying on.
    pub async fn yield_now() {
        sleep(std::time::Duration::ZERO).await;
    }

    /// Start CPU-heavy work in the background. With no other threads it
    /// runs as a task here, after the current one yields.
    pub fn spawn_blocking<T: 'static>(f: impl FnOnce() -> T + 'static) -> JoinHandle<T> {
        spawn(async move { f() })
    }

    /// There are no other threads to move work to. It runs here, in the
    /// engine's worker, which is never the page's main thread.
    pub async fn blocking<T>(f: impl FnOnce() -> T) -> Result<T, JoinError> {
        yield_now().await;
        Ok(f())
    }
}

pub use imp::*;

/// Timers for the browser: every sleep is its own `setTimeout`, cleared if
/// the sleep is dropped first.
///
/// These replace the `wasmtimer` crate, whose single shared timeout could
/// stop being re-armed in the engine's worker: every timer then waited until
/// some new, earlier timer happened to be created. The relay connection's
/// retry wait, pings and time limits, and the engine's tick that sends
/// queued messages, all stalled with it ("not connected" until a reload).
#[cfg(target_arch = "wasm32")]
mod timers {
    use std::{
        cell::RefCell,
        future::Future,
        pin::Pin,
        rc::Rc,
        task::{Context, Poll, Waker},
        time::Duration,
    };

    use futures_util::future::{Either, select};
    use wasm_bindgen::{JsValue, prelude::*};
    pub use web_time::Instant;

    #[wasm_bindgen]
    extern "C" {
        // Globals in both a window and a worker.
        #[wasm_bindgen(js_name = setTimeout)]
        fn set_timeout(handler: &js_sys::Function, ms: i32) -> JsValue;
        #[wasm_bindgen(js_name = clearTimeout)]
        fn clear_timeout(id: &JsValue);
    }

    #[derive(Default)]
    struct Shared {
        done: bool,
        waker: Option<Waker>,
    }

    /// Finishes once its time has passed.
    pub struct Sleep {
        shared: Rc<RefCell<Shared>>,
        id: JsValue,
        _callback: Closure<dyn FnMut()>,
    }

    pub fn sleep(d: Duration) -> Sleep {
        let shared = Rc::new(RefCell::new(Shared::default()));
        let fire = shared.clone();
        let callback = Closure::<dyn FnMut()>::new(move || {
            let mut s = fire.borrow_mut();
            s.done = true;
            if let Some(w) = s.waker.take() {
                w.wake();
            }
        });
        // setTimeout takes a 32-bit count of milliseconds; nothing here
        // waits anywhere near 24 days.
        let ms = i32::try_from(d.as_millis()).unwrap_or(i32::MAX);
        let id = set_timeout(callback.as_ref().unchecked_ref(), ms);
        Sleep { shared, id, _callback: callback }
    }

    impl Future for Sleep {
        type Output = ();
        fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
            let mut s = self.shared.borrow_mut();
            if s.done {
                Poll::Ready(())
            } else {
                s.waker = Some(cx.waker().clone());
                Poll::Pending
            }
        }
    }

    impl Drop for Sleep {
        fn drop(&mut self) {
            if !self.shared.borrow().done {
                clear_timeout(&self.id);
            }
        }
    }

    /// A time limit ran out.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Elapsed;

    impl std::fmt::Display for Elapsed {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("deadline has elapsed")
        }
    }

    impl std::error::Error for Elapsed {}

    /// `fut`'s output, or [`Elapsed`] if it takes longer than `d`.
    pub async fn timeout<F: Future>(d: Duration, fut: F) -> Result<F::Output, Elapsed> {
        let fut = std::pin::pin!(fut);
        match select(fut, sleep(d)).await {
            Either::Left((v, _)) => Ok(v),
            Either::Right(_) => Err(Elapsed),
        }
    }

    /// `fut`'s output, or [`Elapsed`] if it is not done by `deadline`.
    pub async fn timeout_at<F: Future>(deadline: Instant, fut: F) -> Result<F::Output, Elapsed> {
        timeout(deadline.saturating_duration_since(Instant::now()), fut).await
    }

    /// Ticks every `period`, the first time at once. A tick that comes late
    /// pushes the later ones back rather than bunching them up.
    pub struct Interval {
        period: Duration,
        next: Instant,
    }

    pub fn interval(period: Duration) -> Interval {
        Interval { period, next: Instant::now() }
    }

    impl Interval {
        /// Wait for the next tick. Dropping this before it finishes (as
        /// `select!` does) leaves the schedule as it was.
        pub async fn tick(&mut self) -> Instant {
            let wait = self.next.saturating_duration_since(Instant::now());
            if !wait.is_zero() {
                sleep(wait).await;
            }
            let now = Instant::now();
            self.next = now + self.period;
            now
        }
    }
}
