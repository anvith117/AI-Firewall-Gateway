use crate::pipeline::Chat;
use reqwest::{Client, StatusCode};
use serde_json::{Value, json};
use std::env;
use uuid::Uuid;

const PROVIDERS: [(&str, &str, &str); 7] = [
    (
        "openai",
        "gpt-4o",
        "https://api.openai.com/v1/chat/completions",
    ),
    (
        "anthropic",
        "claude-sonnet-4-20250514",
        "https://api.anthropic.com/v1/messages",
    ),
    (
        "gemini",
        "gemini-2.0-flash",
        "https://generativelanguage.googleapis.com/v1beta",
    ),
    (
        "groq",
        "llama-3.3-70b-versatile",
        "https://api.groq.com/openai/v1/chat/completions",
    ),
    (
        "mistral",
        "mistral-large-latest",
        "https://api.mistral.ai/v1/chat/completions",
    ),
    ("cohere", "command-r-plus", "https://api.cohere.com/v2/chat"),
    (
        "custom",
        "default",
        "http://localhost:11434/v1/chat/completions",
    ),
];
pub struct Target {
    pub name: &'static str,
    model: String,
    url: String,
    key: String,
    temperature: f32,
    max_tokens: u32,
}
impl Target {
    pub fn validate_config() -> Result<(), &'static str> {
        let name = env::var("LLM_PROVIDER").map_err(|_| "Forward mode requires LLM_PROVIDER")?;
        let (_, _, default_url) = PROVIDERS
            .iter()
            .find(|(n, _, _)| *n == name)
            .ok_or("Unsupported LLM_PROVIDER")?;
        if name != "custom"
            && env::var(format!("{}_API_KEY", name.to_ascii_uppercase()))
                .unwrap_or_default()
                .trim()
                .is_empty()
        {
            return Err("Configured provider requires a key");
        }
        let mut url = default_url.to_string();
        if name == "custom" {
            url = env::var("CUSTOM_LLM_URL").unwrap_or(url);
        }
        if let Ok(u) = env::var("UPSTREAM_LLM_URL")
            && !u.is_empty()
        {
            url = u;
        }
        let url = reqwest::Url::parse(&url).map_err(|_| "Invalid upstream URL")?;
        let local = url
            .host_str()
            .is_some_and(|h| matches!(h, "127.0.0.1" | "[::1]"));
        if !url.has_host()
            || !url.username().is_empty()
            || url.password().is_some()
            || url.fragment().is_some()
            || url.query().is_some()
            || !(url.scheme() == "https" || local && url.scheme() == "http")
        {
            return Err(
                "Use HTTPS or numeric loopback HTTP without credentials, query or fragment",
            );
        }
        Ok(())
    }
    pub fn resolve(chat: &Chat) -> Option<Self> {
        let default = env::var("LLM_PROVIDER").unwrap_or_else(|_| "openai".into());
        let provider = chat
            .provider
            .as_deref()
            .filter(|p| !p.is_empty())
            .unwrap_or(&default);
        let &(name, model, url) = PROVIDERS
            .iter()
            .find(|(n, _, _)| n.eq_ignore_ascii_case(provider))
            .or_else(|| {
                PROVIDERS
                    .iter()
                    .find(|(n, _, _)| n.eq_ignore_ascii_case(&default))
            })?;
        let model = chat
            .model
            .clone()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| model.into());
        if model.len() > 160
            || !model
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "-_.:/".contains(c))
        {
            return None;
        }
        let mut url = if name == "custom" {
            env::var("CUSTOM_LLM_URL").unwrap_or_else(|_| url.into())
        } else {
            url.into()
        };
        if let Ok(u) = env::var("UPSTREAM_LLM_URL")
            && !u.is_empty()
        {
            url = u;
        }
        if name == "gemini" {
            url = format!(
                "{}/models/{model}:generateContent",
                url.trim_end_matches('/')
            );
        }
        let key = env::var(format!("{}_API_KEY", name.to_ascii_uppercase())).unwrap_or_default();
        Some(Self {
            name,
            model,
            url,
            key,
            temperature: chat.temperature.unwrap_or(0.7),
            max_tokens: chat.max_tokens.unwrap_or(1000),
        })
    }
    fn payload(&self, messages: &[Value]) -> Value {
        let gemini = self.name == "gemini";
        let anthropic = self.name == "anthropic";
        if !gemini && !anthropic {
            let mut body = json!({"model":self.model,"messages":messages,"max_tokens":self.max_tokens,"temperature":self.temperature});
            if self.name != "cohere" {
                body["stream"] = json!(false);
            }
            return body;
        }
        let mut system = vec![];
        let mut conversation = vec![];
        for msg in messages {
            let role = msg["role"].as_str().unwrap_or("user");
            let content = &msg["content"];
            let parts = content
                .as_array()
                .cloned()
                .unwrap_or_else(|| vec![json!({"text":content})]);
            let mut converted = vec![];
            for p in parts {
                if let Some(s) = p["text"].as_str() {
                    if role == "system" || role == "developer" {
                        system.push(s.to_string());
                        continue;
                    }
                    converted.push(if gemini {
                        json!({"text":s})
                    } else {
                        json!({"type":"text","text":s})
                    });
                } else if let Some((mime, data)) = p["image_url"]["url"]
                    .as_str()
                    .and_then(|s| s.strip_prefix("data:"))
                    .and_then(|s| s.split_once(";base64,"))
                {
                    converted.push(if gemini{json!({"inline_data":{"mime_type":mime,"data":data}})}
                        else{json!({"type":"image","source":{"type":"base64","media_type":mime,"data":data}})});
                }
            }
            if converted.is_empty() {
                continue;
            }
            if gemini {
                conversation.push(
                    json!({"role":if role=="assistant"{"model"}else{"user"},"parts":converted}),
                );
            } else {
                conversation.push(json!({"role":role,"content":converted}));
            }
        }
        let mut body = if gemini {
            json!({"contents":conversation,"generationConfig":{"temperature":self.temperature,"maxOutputTokens":self.max_tokens}})
        } else {
            json!({"model":self.model,"messages":conversation,"max_tokens":self.max_tokens,"temperature":self.temperature})
        };
        if !system.is_empty() {
            if gemini {
                body["systemInstruction"] = json!({"parts":[{"text":system.join("\n")}]});
            } else {
                body["system"] = json!(system.join("\n"));
            }
        }
        body
    }
    fn completion(&self, text: &str, input: u64, output: u64, finish: &str) -> Value {
        json!({"id":format!("chatcmpl-{}",Uuid::new_v4().simple()),"object":"chat.completion","created":chrono::Utc::now().timestamp(),
            "model":self.model,"choices":[{"index":0,"message":{"role":"assistant","content":text},"finish_reason":finish}],
            "usage":{"prompt_tokens":input,"completion_tokens":output,"total_tokens":input.saturating_add(output)}})
    }
    fn normalize(&self, data: Value) -> Option<Value> {
        let (parts, input, output, stop) = match self.name {
            "anthropic" => (
                &data["content"],
                &data["usage"]["input_tokens"],
                &data["usage"]["output_tokens"],
                &data["stop_reason"],
            ),
            "cohere" => (
                &data["message"]["content"],
                &data["usage"]["tokens"]["input_tokens"],
                &data["usage"]["tokens"]["output_tokens"],
                &data["finish_reason"],
            ),
            "gemini" => (
                &data["candidates"][0]["content"]["parts"],
                &data["usageMetadata"]["promptTokenCount"],
                &data["usageMetadata"]["candidatesTokenCount"],
                &data["candidates"][0]["finishReason"],
            ),
            _ => return data["choices"].is_array().then_some(data),
        };
        let text = parts
            .as_array()?
            .iter()
            .filter_map(|p| p["text"].as_str().or_else(|| p.as_str()))
            .collect::<String>();
        let finish = match stop.as_str() {
            Some("max_tokens" | "MAX_TOKENS") => "length",
            Some("SAFETY" | "ERROR_TOXIC") => "content_filter",
            _ => "stop",
        };
        let mut result = self.completion(
            &text,
            input.as_u64().unwrap_or(0),
            output.as_u64().unwrap_or(0),
            finish,
        );
        for k in ["id", "model"] {
            if data[k].is_string() {
                result[k] = data[k].clone();
            }
        }
        Some(result)
    }
    pub async fn send(
        &self,
        client: &Client,
        messages: &[Value],
        mock: bool,
    ) -> (StatusCode, Value) {
        let (status, data, _) = self.request(client, messages, mock, false).await;
        (status, data)
    }
    pub async fn request(
        &self,
        client: &Client,
        messages: &[Value],
        mock: bool,
        stream: bool,
    ) -> (StatusCode, Value, Option<reqwest::Response>) {
        if mock || (self.key.is_empty() && self.name != "custom") {
            let mut r = self.completion(
                &format!(
                    "PromptGuard mock response [Provider: {} | Model: {}]",
                    self.name, self.model
                ),
                0,
                0,
                "stop",
            );
            r["model"] = json!(format!("{}-promptguard-secured", self.model));
            return (StatusCode::OK, r, None);
        }
        let mut payload = self.payload(messages);
        if stream && payload.get("stream").is_some() {
            payload["stream"] = json!(true);
        }
        let req = client.post(&self.url).json(&payload);
        let req = match self.name {
            "anthropic" => req
                .header("x-api-key", &self.key)
                .header("anthropic-version", "2023-06-01"),
            "gemini" => req.header("x-goog-api-key", &self.key),
            _ if self.key.is_empty() => req,
            _ => req.bearer_auth(&self.key),
        };
        if let Ok(mut resp) = req.send().await {
            let status = resp.status();
            if !status.is_success() {
                return (
                    status,
                    json!({"error":"Upstream provider rejected the request"}),
                    None,
                );
            }
            if stream
                && resp
                    .headers()
                    .get("content-type")
                    .and_then(|h| h.to_str().ok())
                    .is_some_and(|s| s.starts_with("text/event-stream"))
            {
                return (status, Value::Null, Some(resp));
            }
            // Bound decoded, non-streaming provider responses even without a
            // Content-Length. Never attempt to interpret a truncated payload.
            let mut bytes = Vec::new();
            loop {
                match resp.chunk().await {
                    Ok(Some(chunk)) if bytes.len() + chunk.len() <= 8 << 20 => {
                        bytes.extend_from_slice(&chunk)
                    }
                    Ok(None) => break,
                    _ => {
                        return (
                            StatusCode::BAD_GATEWAY,
                            json!({"error":"Invalid or oversized upstream response"}),
                            None,
                        );
                    }
                }
            }
            if let Ok(value) = serde_json::from_slice(&bytes)
                && let Some(data) = self.normalize(value)
            {
                return (status, data, None);
            }
        }
        (
            StatusCode::BAD_GATEWAY,
            json!({"error":"Unavailable or invalid upstream response"}),
            None,
        )
    }
}
