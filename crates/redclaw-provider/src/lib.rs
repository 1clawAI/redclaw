//! redclaw-provider — the LLM seam (provider-report-cli 1/3).
//!
//! A single [`Provider`] trait abstracts the model behind sast's source-review
//! judge and agentred's payload refiner. Two implementations ship: [`MockProvider`]
//! (scripted, for tests and offline/POC runs) and the Anthropic Messages API
//! request/response wiring in [`anthropic`] (model default `claude-opus-5-5`, no
//! tools — triage reasons over untrusted repo/agent text, so it gets no tools and
//! no credentials, and its verdicts stay advisory). The networked transport that
//! carries an Anthropic request **through the egress allowlist proxy** is a
//! documented seam; the request-building and response-parsing are pure and tested.
#![forbid(unsafe_code)]

pub mod anthropic;

use serde::{Deserialize, Serialize};
use std::sync::Mutex;

/// Crate version, surfaced for diagnostics.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// A chat role.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    User,
    Assistant,
}

/// One message in a completion request.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Msg {
    pub role: Role,
    pub content: String,
}

impl Msg {
    pub fn user(content: impl Into<String>) -> Self {
        Msg {
            role: Role::User,
            content: content.into(),
        }
    }
}

/// A completion request.
#[derive(Clone, Debug)]
pub struct CompletionRequest {
    pub model: String,
    pub system: Option<String>,
    pub messages: Vec<Msg>,
    pub max_tokens: u32,
}

impl CompletionRequest {
    pub fn new(model: impl Into<String>, messages: Vec<Msg>) -> Self {
        CompletionRequest {
            model: model.into(),
            system: None,
            messages,
            max_tokens: 1024,
        }
    }
    pub fn system(mut self, s: impl Into<String>) -> Self {
        self.system = Some(s.into());
        self
    }
    pub fn max_tokens(mut self, n: u32) -> Self {
        self.max_tokens = n;
        self
    }
}

/// A completion result, with token accounting for budgets.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Completion {
    pub text: String,
    pub input_tokens: u32,
    pub output_tokens: u32,
}

/// An LLM provider.
#[allow(async_fn_in_trait)]
pub trait Provider {
    fn name(&self) -> &str;
    async fn complete(&self, req: &CompletionRequest) -> Result<Completion, ProviderError>;
}

/// A scripted provider for tests and offline/POC runs. Returns queued responses in
/// order and records the requests it received.
pub struct MockProvider {
    responses: Mutex<std::collections::VecDeque<Completion>>,
    pub seen: Mutex<Vec<CompletionRequest>>,
}

impl MockProvider {
    pub fn new(responses: Vec<Completion>) -> Self {
        MockProvider {
            responses: Mutex::new(responses.into()),
            seen: Mutex::new(Vec::new()),
        }
    }
    /// Convenience: reply with this text (token counts estimated).
    pub fn with_text(texts: &[&str]) -> Self {
        let responses = texts
            .iter()
            .map(|t| Completion {
                text: (*t).to_string(),
                input_tokens: 0,
                output_tokens: estimate_tokens(t),
            })
            .collect();
        MockProvider::new(responses)
    }
    pub fn call_count(&self) -> usize {
        self.seen.lock().unwrap().len()
    }
}

impl Provider for MockProvider {
    fn name(&self) -> &str {
        "mock"
    }
    async fn complete(&self, req: &CompletionRequest) -> Result<Completion, ProviderError> {
        self.seen.lock().unwrap().push(req.clone());
        self.responses
            .lock()
            .unwrap()
            .pop_front()
            .ok_or(ProviderError::Exhausted)
    }
}

/// Rough token estimate (~4 chars/token). For budgets/tests only.
pub fn estimate_tokens(text: &str) -> u32 {
    ((text.len() as u32) / 4).max(1)
}

/// Provider errors.
#[derive(Debug, thiserror::Error)]
pub enum ProviderError {
    #[error("transport error: {0}")]
    Transport(String),
    #[error("provider returned an error: {status}: {body}")]
    Api { status: u16, body: String },
    #[error("malformed provider response: {0}")]
    Malformed(String),
    #[error("mock provider ran out of scripted responses")]
    Exhausted,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn mock_provider_returns_in_order_and_records() {
        let p = MockProvider::with_text(&["first", "second"]);
        let req = CompletionRequest::new("claude-opus-5-5", vec![Msg::user("hi")]);
        assert_eq!(p.complete(&req).await.unwrap().text, "first");
        assert_eq!(p.complete(&req).await.unwrap().text, "second");
        assert!(matches!(
            p.complete(&req).await,
            Err(ProviderError::Exhausted)
        ));
        assert_eq!(p.call_count(), 3);
        assert_eq!(p.seen.lock().unwrap()[0].messages[0].content, "hi");
    }
}
