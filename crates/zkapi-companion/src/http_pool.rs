//! Shared HTTP connection pools for public infrastructure calls.
//!
//! RPC, indexer, oracle and verifier endpoints are public services, not the
//! provider inference endpoint. Reusing their connections avoids opening a
//! fresh proof-gated ShadeNet tunnel for every call while keeping
//! provider-bound inference on fresh per-lease clients. Pools are per origin
//! inside reqwest, and idle connections are bounded.

use std::sync::OnceLock;
use std::time::Duration;

use zkapi_client::exit_policy::CALL_TIMEOUT_SECONDS;

use crate::error::AuthError;

fn build(timeout: Duration) -> Result<reqwest::Client, AuthError> {
    reqwest::Client::builder()
        .timeout(timeout)
        .connect_timeout(timeout)
        .redirect(reqwest::redirect::Policy::none())
        // Reuse one HTTP/2 connection per origin across the quote/path
        // phases; the daemon's metadata transport releases its own stream
        // quickly, leaving room for verifier and inference.
        .pool_idle_timeout(Duration::from_secs(55))
        .pool_max_idle_per_host(1)
        .build()
        .map_err(|_| AuthError::Wallet("cannot initialize private transport".into()))
}

static RPC_HTTP: OnceLock<reqwest::Client> = OnceLock::new();

fn shared(
    slot: &OnceLock<reqwest::Client>,
    timeout: Duration,
) -> Result<reqwest::Client, AuthError> {
    if let Some(client) = slot.get() {
        return Ok(client.clone());
    }
    let built = build(timeout)?;
    Ok(slot.get_or_init(|| built).clone())
}

/// Timeout for idempotent RPC/indexer/quote reads. Through a local privacy
/// proxy the CONNECT can wait in the shadenet budget queue for up to 240s, so
/// a 20s timeout would abort a healthy queued request and retry into the back
/// of the queue. Direct connections keep the tight failure budget.
pub(crate) fn rpc_timeout() -> Duration {
    let proxied = [
        "HTTPS_PROXY",
        "https_proxy",
        "HTTP_PROXY",
        "http_proxy",
        "ALL_PROXY",
        "all_proxy",
    ]
    .iter()
    .any(|name| std::env::var_os(name).is_some_and(|value| !value.is_empty()));
    if proxied {
        Duration::from_secs(270)
    } else {
        Duration::from_secs(CALL_TIMEOUT_SECONDS)
    }
}

/// Shared client for JSON-RPC reads, matching Rpc::new's timeout.
pub(crate) fn rpc() -> Result<reqwest::Client, AuthError> {
    shared(&RPC_HTTP, rpc_timeout())
}
