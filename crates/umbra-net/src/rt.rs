//! The async runtime, for native and for the browser.
//!
//! Natively this is tokio. On `wasm32-unknown-unknown` (the web edition)
//! there are no threads and no tokio runtime: tasks run on the browser's
//! event loop through `wasm-bindgen-futures`, and timers use `setTimeout`
//! through `wasmtimer`. Code in `umbra-net` and `umbra-core` uses this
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
    pub use wasmtimer::{
        std::Instant,
        tokio::{Interval, MissedTickBehavior, interval, sleep, timeout, timeout_at},
    };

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
