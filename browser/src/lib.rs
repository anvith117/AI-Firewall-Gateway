//! Rust WebAssembly for the extension worker and popup.
//! JS registers the listener synchronously so a cold start cannot drop a message.
use js_sys::{Array, JSON, Object, Reflect};
use wasm_bindgen::prelude::*;
use wasm_bindgen_futures::JsFuture;

#[wasm_bindgen]
extern "C" {
    #[wasm_bindgen(catch)]
    fn fetch(url: &str, init: &Object) -> Result<js_sys::Promise, JsValue>;
    type Response;
    #[wasm_bindgen(method, getter)]
    fn ok(this: &Response) -> bool;
    #[wasm_bindgen(method, catch)]
    fn json(this: &Response) -> Result<js_sys::Promise, JsValue>;
}
fn field(obj: &JsValue, key: &str) -> Result<JsValue, JsValue> {
    Reflect::get(obj, &key.into())
}
fn set(obj: &Object, key: &str, value: JsValue) -> Result<(), JsValue> {
    Reflect::set(obj, &key.into(), &value).map(|_| ())
}
#[wasm_bindgen]
pub async fn inspect(message: JsValue) -> Result<JsValue, JsValue> {
    let prompt = field(&message, "prompt")?.as_string().unwrap_or_default();
    let attachments = field(&message, "attachments")?;
    let body = Object::new();
    set(&body, "prompt", prompt.into())?;
    set(&body, "user", "chrome-extension-user".into())?;
    if Array::is_array(&attachments) && attachments.unchecked_ref::<Array>().length() > 0 {
        set(&body, "attachments", attachments)?;
    }
    let init = Object::new();
    let headers = Object::new();
    set(&headers, "Content-Type", "application/json".into())?;
    set(&init, "headers", headers.into())?;
    set(&init, "method", "POST".into())?;
    set(&init, "body", JSON::stringify(&body)?.into())?;
    let response: Response = JsFuture::from(fetch("http://localhost:8000/api/inspect", &init)?)
        .await?
        .unchecked_into();
    if !response.ok() {
        return Err("Inspection unavailable".into());
    }
    let verdict = JsFuture::from(response.json()?).await?;
    match field(&verdict, "action")?.as_string().as_deref() {
        Some("ALLOW" | "BLOCK") => Ok(verdict),
        Some("REDACT") if field(&verdict, "redacted_prompt")?.is_string() => Ok(verdict),
        _ => Err("Invalid inspection verdict".into()),
    }
}

#[wasm_bindgen]
pub fn site(host: &str) -> String {
    let sites = [
        ("chatgpt.com", "🤖 ChatGPT", "#34d399"),
        ("openai.com", "🤖 ChatGPT", "#34d399"),
        ("claude.ai", "🟠 Claude", "#fbbf24"),
        ("gemini.google.com", "💎 Gemini", "#60a5fa"),
        ("chat.mistral.ai", "🌀 Mistral", "#f97316"),
        ("groq.com", "⚡ Groq", "#a78bfa"),
        ("coral.cohere.com", "🪸 Cohere", "#f472b6"),
    ];
    for (domain, label, color) in sites {
        if host == domain || host.ends_with(&format!(".{domain}")) {
            return format!("{label}|{color}");
        }
    }
    "Not an LLM site|#6b7280".into()
}
