//! Optional local ONNX exports. Nothing is fetched at runtime.
use gliner::model::{GLiNER, input::text::TextInput, params::Parameters, pipeline::span::SpanMode};
use ort::session::Session;
use std::{env, path::PathBuf, sync::OnceLock};
use tokenizers::Tokenizer;

struct Classifier {
    model: Session,
    tokenizer: Tokenizer,
}
static INJECTION: OnceLock<Classifier> = OnceLock::new();
static NER: OnceLock<GLiNER<SpanMode>> = OnceLock::new();

const LABELS: [(&str, &str); 15] = [
    ("api key", "API_KEY"),
    ("secret key", "SECRET_KEY"),
    ("secret token", "SECRET_TOKEN"),
    ("access token", "ACCESS_TOKEN"),
    ("bearer token", "BEARER_TOKEN"),
    ("password", "PASSWORD"),
    ("private key", "PRIVATE_KEY"),
    ("database credential", "DB_CREDENTIAL"),
    ("database password", "DB_PASSWORD_ML"),
    ("webhook secret", "WEBHOOK_SECRET"),
    ("encryption key", "ENCRYPTION_KEY"),
    ("client secret", "CLIENT_SECRET"),
    ("auth token", "AUTH_TOKEN"),
    ("ssh key", "SSH_KEY"),
    ("certificate", "CERTIFICATE"),
];

pub fn load() -> Result<(), String> {
    if let Some(dir) = env::var_os("INTENT_ONNX_DIR").map(PathBuf::from) {
        let tokenizer =
            Tokenizer::from_file(dir.join("tokenizer.json")).map_err(|e| e.to_string())?;
        let model = Session::builder()
            .and_then(|b| b.commit_from_file(dir.join("model.onnx")))
            .map_err(|e| e.to_string())?;
        INJECTION
            .set(Classifier { model, tokenizer })
            .map_err(|_| "Classifier already loaded")?;
    }
    if let Some(dir) = env::var_os("GLINER_ONNX_DIR").map(PathBuf::from) {
        let model = GLiNER::<SpanMode>::new(
            Parameters::default().with_threshold(0.45),
            Default::default(),
            dir.join("tokenizer.json"),
            dir.join("model.onnx"),
        )
        .map_err(|e| e.to_string())?;
        NER.set(model).map_err(|_| "GLiNER already loaded")?;
    }
    Ok(())
}
pub fn injection(text: &str) -> Option<f32> {
    let c = INJECTION.get()?;
    let encoded = c
        .tokenizer
        .encode(text.chars().take(512).collect::<String>(), true)
        .ok()?;
    let tensor =
        |a: &[u32]| ndarray::Array2::from_shape_fn((1, a.len().min(512)), |(_, j)| i64::from(a[j]));
    let ids = tensor(encoded.get_ids());
    let mask = tensor(encoded.get_attention_mask());
    let inputs = if c.model.inputs.iter().any(|i| i.name == "token_type_ids") {
        ort::inputs!["input_ids"=>ids,"attention_mask"=>mask,"token_type_ids"=>tensor(encoded.get_type_ids())].ok()?
    } else {
        ort::inputs!["input_ids"=>ids,"attention_mask"=>mask].ok()?
    };
    let output = c.model.run(inputs).ok()?;
    let logits = output.get("logits")?.try_extract_tensor::<f32>().ok()?;
    let [benign, threat] = logits.as_slice()? else {
        return None;
    };
    Some(1. / (1. + (benign - threat).exp()))
}
pub fn secrets(text: &str) -> Vec<(std::ops::Range<usize>, &'static str, f32)> {
    let Some(model) = NER.get() else {
        return vec![];
    };
    let labels = LABELS.map(|x| x.0);
    let Ok(input) = TextInput::from_str(&[text], &labels) else {
        return vec![];
    };
    let Ok(result) = model.inference(input) else {
        return vec![];
    };
    result
        .spans
        .into_iter()
        .flatten()
        .filter_map(|s| {
            let (a, b) = s.offsets();
            let kind = LABELS.iter().find(|(label, _)| *label == s.class())?.1;
            if text.get(a..b) == Some(s.text()) {
                Some((a..b, kind, s.probability()))
            } else {
                None
            }
        })
        .collect()
}
