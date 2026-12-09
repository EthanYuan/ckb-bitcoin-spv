//! Synchronous JSON-RPC transport for native applications.

use std::{io::Read, time::Duration};

use reqwest::{blocking::Client, redirect::Policy, Url};
use serde::Deserialize;
use serde_json::{json, Value};
use thiserror::Error;

/// Executes one request. Implementations return its JSON result or an error.
pub trait Rpc {
    fn call(&self, method: &str, params: Value) -> Result<Value, RpcError>;
}

#[derive(Debug, Error)]
pub enum RpcError {
    #[error("expected an HTTP or HTTPS endpoint")]
    Endpoint,
    #[error("RPC transport failed: {0}")]
    Http(#[from] reqwest::Error),
    #[error("reading the RPC response failed: {0}")]
    Read(#[from] std::io::Error),
    #[error("invalid JSON-RPC reply: {0}")]
    Json(#[from] serde_json::Error),
    #[error("invalid JSON-RPC reply: {0}")]
    Protocol(&'static str),
    #[error("RPC error {code}: {message}")]
    Server { code: i64, message: String },
}

/// An HTTP(S) endpoint with a bounded timeout and response size. Requests never follow redirects.
pub struct HttpRpc {
    client: Client,
    url: Url,
    credentials: Option<(String, String)>,
}

impl HttpRpc {
    pub fn new(endpoint: &str) -> Result<Self, RpcError> {
        let url = Url::parse(endpoint).map_err(|_| RpcError::Endpoint)?;
        if !matches!(url.scheme(), "http" | "https") || url.host_str().is_none() {
            return Err(RpcError::Endpoint);
        }
        let client = Client::builder()
            .timeout(Duration::from_secs(30))
            .redirect(Policy::none())
            .build()?;
        Ok(Self {
            client,
            url,
            credentials: None,
        })
    }

    /// Optional credentials for a private node, including Bitcoin Core cookie authentication.
    pub fn with_basic_auth(mut self, user: String, password: String) -> Self {
        self.credentials = Some((user, password));
        self
    }
}

impl Rpc for HttpRpc {
    fn call(&self, method: &str, params: Value) -> Result<Value, RpcError> {
        let mut request = self.client.post(self.url.clone()).json(&json!({
            "jsonrpc":"2.0", "id":1, "method":method, "params":params
        }));
        if let Some((user, password)) = &self.credentials {
            request = request.basic_auth(user, Some(password));
        }
        let response = request.send()?.error_for_status()?;
        // Also accommodates a full Bitcoin block returned as hex.
        const LIMIT: u64 = 16 * 1024 * 1024;
        let mut bytes = Vec::new();
        response.take(LIMIT + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > LIMIT {
            return Err(RpcError::Protocol("response too large"));
        }
        result(&bytes)
    }
}

fn result(bytes: &[u8]) -> Result<Value, RpcError> {
    #[derive(Deserialize)]
    struct Failure {
        code: i64,
        message: String,
    }
    let mut reply: Value = serde_json::from_slice(bytes)?;
    let fields = reply
        .as_object_mut()
        .ok_or(RpcError::Protocol("expected an object"))?;
    if fields.get("id") != Some(&json!(1)) || fields.get("jsonrpc") != Some(&json!("2.0")) {
        return Err(RpcError::Protocol("version or request id mismatch"));
    }
    if let Some(error) = fields.remove("error").filter(|v| !v.is_null()) {
        let Failure { code, message } = serde_json::from_value(error)?;
        return Err(RpcError::Server { code, message });
    }
    fields
        .remove("result")
        .ok_or(RpcError::Protocol("missing result"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_only_the_result_for_this_request() {
        assert_eq!(
            result(br#"{"jsonrpc":"2.0","id":1,"result":null}"#).unwrap(),
            Value::Null
        );
        assert!(matches!(
            result(br#"{"jsonrpc":"2.0","id":0,"result":1}"#),
            Err(RpcError::Protocol(_))
        ));
        assert!(matches!(
            result(
                br#"{"jsonrpc":"2.0","id":1,"error":{"code":-32602,"message":"invalid params"}}"#
            ),
            Err(RpcError::Server { code: -32602, .. })
        ));
        assert!(matches!(
            result(br#"{"jsonrpc":"2.0","id":1}"#),
            Err(RpcError::Protocol(_))
        ));
    }
}
