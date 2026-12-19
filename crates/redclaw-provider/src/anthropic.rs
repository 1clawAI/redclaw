//! Anthropic Messages API wiring. The request-building and response-parsing are
//! pure functions, tested against canned payloads. The networked [`AnthropicProvider`]
//! is generic over an [`HttpSend`] transport so it is exercised with a fake in
//! tests; the real transport (reqwest/hyper) must dial **through the egress
//! allowlist proxy** — `api.anthropic.com` is the only host it may reach — and is
//! wired in the integration/CLI layer.

use crate::{Completion, CompletionRequest, Provider, ProviderError, Role};
use serde_json::{Value, json};

/// Default triage model.
pub const DEFAULT_MODEL: &str = "claude-opus-5-5";
/// Messages API endpoint.
pub const ENDPOINT: &str = "https://api.anthropic.com/v1/messages";
/// Pinned API version header.
pub const API_VERSION: &str = "2023-06-01";

/// Build the Messages API request body. No tools: triage reasons over untrusted
/// text, so the model gets no tools and no credentials.
pub fn build_request(req: &CompletionRequest) -> Value {
    let messages: Vec<Value> = req
        .messages
        .iter()
        .map(|m| {
            json!({
                "role": match m.role { Role::User => "user", Role::Assistant => "assistant" },
                "content": m.content,
            })
        })
        .collect();
    let mut body = json!({
        "model": req.model,
        "max_tokens": req.max_tokens,
        "messages": messages,
    });
    if let Some(sys) = &req.system {
        body["system"] = json!(sys);
    }
    body
}

/// Parse a Messages API response into a `Completion`. A non-200 status, or an
/// error-shaped body, becomes a `ProviderError`.
pub fn parse_response(status: u16, body: &str) -> Result<Completion, ProviderError> {
    if status != 200 {
        return Err(ProviderError::Api {
            status,
            body: body.to_string(),
        });
    }
    let v: Value = serde_json::from_str(body)
        .map_err(|e| ProviderError::Malformed(format!("not JSON: {e}")))?;
    if v.get("type").and_then(|t| t.as_str()) == Some("error") {
        let msg = v["error"]["message"]
            .as_str()
            .unwrap_or("unknown")
            .to_string();
        return Err(ProviderError::Api { status, body: msg });
    }
    let text = v
        .get("content")
        .and_then(|c| c.as_array())
        .map(|blocks| {
            blocks
                .iter()
                .filter(|b| b.get("type").and_then(|t| t.as_str()) == Some("text"))
                .filter_map(|b| b.get("text").and_then(|t| t.as_str()))
                .collect::<Vec<_>>()
                .join("")
        })
        .ok_or_else(|| ProviderError::Malformed("no content array".into()))?;
    let input_tokens = v["usage"]["input_tokens"].as_u64().unwrap_or(0) as u32;
    let output_tokens = v["usage"]["output_tokens"].as_u64().unwrap_or(0) as u32;
    Ok(Completion {
        text,
        input_tokens,
        output_tokens,
    })
}

/// Extract the first balanced JSON object from model text (triage returns a JSON
/// object, sometimes wrapped in prose or a code fence).
pub fn extract_json_object(text: &str) -> Option<Value> {
    let start = text.find('{')?;
    let bytes = text.as_bytes();
    let mut depth = 0i32;
    let mut in_str = false;
    let mut esc = false;
    for (i, &b) in bytes.iter().enumerate().skip(start) {
        match b {
            b'"' if !esc => in_str = !in_str,
            b'\\' if in_str => {
                esc = !esc;
                continue;
            }
            b'{' if !in_str => depth += 1,
            b'}' if !in_str => {
                depth -= 1;
                if depth == 0 {
                    return serde_json::from_str(&text[start..=i]).ok();
                }
            }
            _ => {}
        }
        esc = false;
    }
    None
}

/// Transport seam: send a JSON POST and return (status, body). The real impl dials
/// through the egress proxy; tests use a fake.
#[allow(async_fn_in_trait)]
pub trait HttpSend {
    async fn post_json(
        &self,
        url: &str,
        headers: &[(&str, &str)],
        body: &str,
    ) -> Result<(u16, String), ProviderError>;
}

/// The Anthropic provider, generic over its transport.
pub struct AnthropicProvider<T: HttpSend> {
    transport: T,
    api_key: String,
    model: String,
}

impl<T: HttpSend> AnthropicProvider<T> {
    pub fn new(transport: T, api_key: impl Into<String>) -> Self {
        AnthropicProvider {
            transport,
            api_key: api_key.into(),
            model: DEFAULT_MODEL.into(),
        }
    }
}

impl<T: HttpSend> Provider for AnthropicProvider<T> {
    fn name(&self) -> &str {
        "anthropic"
    }
    async fn complete(&self, req: &CompletionRequest) -> Result<Completion, ProviderError> {
        let body = build_request(req).to_string();
        let headers = [
            ("x-api-key", self.api_key.as_str()),
            ("anthropic-version", API_VERSION),
            ("content-type", "application/json"),
        ];
        let (status, resp) = self.transport.post_json(ENDPOINT, &headers, &body).await?;
        parse_response(status, &resp)
    }
}

impl<T: HttpSend> AnthropicProvider<T> {
    /// The model this provider defaults requests to (if a request leaves it unset
    /// the caller should use this).
    pub fn default_model(&self) -> &str {
        &self.model
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Msg;

    #[test]
    fn request_has_no_tools_and_carries_system() {
        let req = CompletionRequest::new(DEFAULT_MODEL, vec![Msg::user("review this")])
            .system("You are a security reviewer.")
            .max_tokens(512);
        let body = build_request(&req);
        assert_eq!(body["model"], DEFAULT_MODEL);
        assert_eq!(body["max_tokens"], 512);
        assert_eq!(body["system"], "You are a security reviewer.");
        assert_eq!(body["messages"][0]["role"], "user");
        assert!(body.get("tools").is_none(), "triage never gets tools");
    }

    #[test]
    fn parse_good_response_and_errors() {
        let ok = r#"{"content":[{"type":"text","text":"{\"verdict\":\"real\"}"}],"usage":{"input_tokens":12,"output_tokens":5},"stop_reason":"end_turn"}"#;
        let c = parse_response(200, ok).unwrap();
        assert_eq!(c.input_tokens, 12);
        assert_eq!(c.output_tokens, 5);
        let obj = extract_json_object(&c.text).unwrap();
        assert_eq!(obj["verdict"], "real");

        let err = r#"{"type":"error","error":{"type":"overloaded_error","message":"Overloaded"}}"#;
        assert!(matches!(
            parse_response(200, err),
            Err(ProviderError::Api { .. })
        ));
        assert!(matches!(
            parse_response(429, "rate limited"),
            Err(ProviderError::Api { status: 429, .. })
        ));
    }

    #[test]
    fn extract_json_handles_fenced_and_trailing_prose() {
        let text = "Here is my verdict:\n```json\n{\"verdict\": \"false_positive\", \"reason\": \"test code\"}\n```\nDone.";
        let obj = extract_json_object(text).unwrap();
        assert_eq!(obj["verdict"], "false_positive");
        assert_eq!(obj["reason"], "test code");
    }

    // A fake transport returning a canned Messages API payload.
    struct FakeTransport;
    impl HttpSend for FakeTransport {
        async fn post_json(
            &self,
            url: &str,
            headers: &[(&str, &str)],
            _body: &str,
        ) -> Result<(u16, String), ProviderError> {
            assert_eq!(url, ENDPOINT);
            assert!(headers.iter().any(|(k, _)| *k == "x-api-key"));
            assert!(
                headers
                    .iter()
                    .any(|(k, v)| *k == "anthropic-version" && *v == API_VERSION)
            );
            Ok((
                200,
                r#"{"content":[{"type":"text","text":"hello"}],"usage":{"input_tokens":3,"output_tokens":1}}"#.to_string(),
            ))
        }
    }

    #[tokio::test]
    async fn anthropic_provider_roundtrips_through_transport() {
        let p = AnthropicProvider::new(FakeTransport, "sk-test");
        assert_eq!(p.default_model(), DEFAULT_MODEL);
        let req = CompletionRequest::new(DEFAULT_MODEL, vec![Msg::user("hi")]);
        let c = p.complete(&req).await.unwrap();
        assert_eq!(c.text, "hello");
        assert_eq!(c.input_tokens, 3);
    }
}
