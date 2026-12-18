//! What the runner needs from its surroundings, natively and in the browser.
//!
//! Natively the runner has tokio's threads and timers and the system clock. In the
//! browser it runs in one dedicated Worker: there is one thread, no tokio runtime,
//! and the clock and timers come from JavaScript. Calling the native versions there
//! panics or fails, so the core's `clippy.toml` bans them outside this file, tests
//! and the native DAV bridge.

use std::time::Duration;

/// Runs SQLite work away from the async threads.
#[cfg(not(target_arch = "wasm32"))]
#[allow(clippy::disallowed_methods)]
#[doc(hidden)] // for crypto-core-lib bindings
pub fn spawn_blocking<F, T>(work: F) -> tokio::task::JoinHandle<T>
where
    F: FnOnce() -> T + Send + 'static,
    T: Send + 'static,
{
    tokio::task::spawn_blocking(work)
}

/// The Worker has one thread and no tokio runtime, so the work runs here and now.
/// As natively, it starts at the call and always finishes, awaited or not.
#[cfg(target_arch = "wasm32")]
#[doc(hidden)] // for crypto-core-lib bindings
pub fn spawn_blocking<F, T>(work: F) -> std::future::Ready<Result<T, std::convert::Infallible>>
where
    F: FnOnce() -> T,
{
    std::future::ready(Ok(work()))
}

#[cfg(not(target_arch = "wasm32"))]
#[allow(clippy::disallowed_methods)]
#[doc(hidden)] // for crypto-core-lib bindings
pub async fn sleep(duration: Duration) {
    tokio::time::sleep(duration).await;
}

/// A `setTimeout` of the Worker.
#[cfg(target_arch = "wasm32")]
#[doc(hidden)] // for crypto-core-lib bindings
pub async fn sleep(duration: Duration) {
    use wasm_bindgen::JsCast;
    let ms = i32::try_from(duration.as_millis()).unwrap_or(i32::MAX);
    let timer = js_sys::Promise::new(&mut |resolve, _reject| {
        let scope: web_sys::WorkerGlobalScope = js_sys::global().unchecked_into();
        // A refused timer ends the sleep at once: a sleep that never ended would hang
        // a loop that waits for something, such as `close` for its calls.
        if scope
            .set_timeout_with_callback_and_timeout_and_arguments_0(&resolve, ms)
            .is_err()
        {
            let _ = resolve.call0(&wasm_bindgen::JsValue::UNDEFINED);
        }
    });
    let _ = wasm_bindgen_futures::JsFuture::from(timer).await;
}

/// The wall clock in Unix milliseconds.
#[cfg(not(target_arch = "wasm32"))]
#[allow(clippy::disallowed_methods)]
#[doc(hidden)] // for crypto-core-lib bindings
pub fn now_unix_ms() -> i64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| i64::try_from(elapsed.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

#[cfg(target_arch = "wasm32")]
#[doc(hidden)] // for crypto-core-lib bindings
pub fn now_unix_ms() -> i64 {
    js_sys::Date::now() as i64
}

/// `Send` natively, where futures move between threads. Nothing in the browser,
/// where every future that waits on `fetch` holds a `JsFuture`, which is not `Send`.
#[cfg(not(target_arch = "wasm32"))]
pub trait MaybeSend: Send {}
#[cfg(not(target_arch = "wasm32"))]
impl<T: Send + ?Sized> MaybeSend for T {}
#[cfg(target_arch = "wasm32")]
pub trait MaybeSend {}
#[cfg(target_arch = "wasm32")]
impl<T: ?Sized> MaybeSend for T {}

/// Whether the browser says it has no network at all (`navigator.onLine` is false).
/// A failed `fetch` is the same `TypeError` for offline, DNS, a refused connection
/// and CORS, so this flag is all that tells "offline" apart.
#[cfg(target_arch = "wasm32")]
pub(crate) fn browser_offline() -> bool {
    use wasm_bindgen::JsCast;
    let scope: web_sys::WorkerGlobalScope = js_sys::global().unchecked_into();
    !scope.navigator().on_line()
}

#[cfg(test)]
#[allow(clippy::disallowed_methods)]
mod tests {
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

    #[test]
    fn now_unix_ms_follows_the_system_clock() {
        let system_ms = |time: SystemTime| {
            i64::try_from(time.duration_since(UNIX_EPOCH).unwrap().as_millis()).unwrap()
        };
        let before = system_ms(SystemTime::now());
        let now = super::now_unix_ms();
        let after = system_ms(SystemTime::now());
        assert!(
            before <= now && now <= after,
            "{before} <= {now} <= {after}"
        );
    }

    #[tokio::test]
    async fn sleep_waits_at_least_the_duration() {
        let started = Instant::now();
        super::sleep(Duration::from_millis(30)).await;
        assert!(started.elapsed() >= Duration::from_millis(30));
    }

    #[tokio::test]
    async fn spawn_blocking_returns_what_the_closure_returns() {
        let answer = super::spawn_blocking(|| 6 * 7).await.unwrap();
        assert_eq!(answer, 42);
    }

    #[test]
    fn a_send_future_is_maybe_send() {
        fn maybe_send(_: &impl super::MaybeSend) {}
        maybe_send(&async {});
    }
}
