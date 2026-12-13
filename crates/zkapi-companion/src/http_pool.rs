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
        .pool_idle_timeout(Duration::from_secs(45))
        .pool_max_idle_per_host(4)
        .build()
        .map_err(|_| AuthError::Wallet("cannot initialize private transport".into()))
}

static PUBLIC_HTTP: OnceLock<reqwest::Client> = OnceLock::new();
static RPC_HTTP: OnceLock<reqwest::Client> = OnceLock::new();

fn shared(slot: &OnceLock<reqwest::Client>, timeout: Duration) -> Result<reqwest::Client, AuthError> {
    if let Some(client) = slot.get() {
        return Ok(client.clone());
    }
    let built = build(timeout)?;
    Ok(slot.get_or_init(|| built).clone())
}

/// Shared client for public protocol/oracle/verifier calls. Per-request
/// timeouts still apply at the call site.
pub(crate) fn public() -> Result<reqwest::Client, AuthError> {
    shared(&PUBLIC_HTTP, Duration::from_secs(180))
}

/// Shared client for JSON-RPC reads, matching Rpc::new's timeout.
pub(crate) fn rpc() -> Result<reqwest::Client, AuthError> {
    shared(&RPC_HTTP, Duration::from_secs(CALL_TIMEOUT_SECONDS))
}
