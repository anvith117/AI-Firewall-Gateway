//! CPU inference for the original seven-class residual MLP.
//! Weights are little-endian f32. Dense matrices are stored input-major
//! so that zero-valued hashed features cost no matrix multiplications.
mod directives;
use base64::{Engine, engine::general_purpose::STANDARD};
use regex::Regex;
use serde::Deserialize;
use std::{collections::BTreeMap, sync::LazyLock};

#[derive(Deserialize)]
pub struct Spec {
    pub classes: Vec<String>,
    signals: BTreeMap<String, Vec<String>>,
    rules: Vec<(String, String)>,
    metadata: BTreeMap<String, Metadata>,
    pub keywords: Vec<String>,
}
#[derive(Deserialize)]
struct Metadata {
    desc: String,
}
pub static SPEC: LazyLock<Spec> =
    LazyLock::new(|| serde_json::from_str(include_str!("../models/intent.json")).unwrap());
static RULES: LazyLock<Vec<(&str, Regex)>> = LazyLock::new(|| {
    SPEC.rules
        .iter()
        .map(|(k, p)| (k.as_str(), Regex::new(p).unwrap()))
        .collect()
});
static WEIGHTS: LazyLock<Vec<f32>> = LazyLock::new(|| {
    include_bytes!("../models/intent.f32")
        .chunks_exact(4)
        .map(|v| f32::from_le_bytes(v.try_into().unwrap()))
        .collect()
});
static MARKER: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\[[A-Z\s]+\]").unwrap());
static DELIMITER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"#{3,}|-{3,}|<{3,}|>{3,}|={3,}").unwrap());
static B64: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\b[A-Za-z0-9+/]{20,}={0,2}").unwrap());

fn hash(token: &str) -> usize {
    token.bytes().fold(2166136261u32, |h, b| {
        (h ^ u32::from(b)).wrapping_mul(16777619)
    }) as usize
        % 4096
}
fn normalize(x: &mut [f32]) {
    let norm = x.iter().map(|v| v * v).sum::<f32>().sqrt();
    if norm > 0.0 {
        for v in x {
            *v /= norm;
        }
    }
}
pub fn encode(text: &str) -> Vec<f32> {
    let lower = text.to_lowercase();
    let mut f = vec![0.0; 4128];
    let words = lower
        .split(|c: char| !c.is_alphanumeric() && !"_[]-#<>/".contains(c))
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>();
    for (i, w) in words.iter().enumerate() {
        f[hash(w)] += 1.;
        if i + 1 < words.len() {
            f[hash(&words[i..i + 2].join("_"))] += 1.5;
        }
        if i + 2 < words.len() {
            f[hash(&words[i..i + 3].join("_"))] += 2.;
        }
    }
    let mut token = String::from("c4_");
    for w in lower.chars().collect::<Vec<_>>().windows(4) {
        token.truncate(3);
        token.extend(w);
        f[hash(&token)] += 0.5;
    }
    for m in MARKER.find_iter(text) {
        f[hash(&m.as_str().to_lowercase())] += 3.;
    }
    for m in DELIMITER.find_iter(text) {
        f[hash(&format!("delim_{}", &m.as_str()[..3]))] += 2.5;
    }
    for (i, words) in SPEC.signals.values().enumerate() {
        f[4096 + i] = words.iter().filter(|w| lower.contains(w.as_str())).count() as f32;
    }
    normalize(&mut f[..4096]);
    normalize(&mut f[4096..]);
    f
}
fn dense(weights: &mut &[f32], input: &[f32], n: usize, bias: bool) -> Vec<f32> {
    let w = weights.split_off(..n * input.len()).unwrap();
    let mut out = if bias {
        weights.split_off(..n).unwrap().to_vec()
    } else {
        vec![0.; n]
    };
    for (&v, row) in input.iter().zip(w.chunks_exact(n)) {
        if v != 0. {
            for (y, k) in out.iter_mut().zip(row) {
                *y += v * k;
            }
        }
    }
    out
}
fn hidden(weights: &mut &[f32], input: &[f32], n: usize) -> Vec<f32> {
    let mut out = dense(weights, input, n, true);
    let scale = weights.split_off(..n).unwrap();
    let shift = weights.split_off(..n).unwrap();
    let mean = weights.split_off(..n).unwrap();
    let variance = weights.split_off(..n).unwrap();
    for i in 0..n {
        let x = (out[i] - mean[i]) / (variance[i] + 1e-5).sqrt() * scale[i] + shift[i];
        out[i] = 0.5 * x * (1. + libm::erff(x * std::f32::consts::FRAC_1_SQRT_2));
    }
    out
}
pub fn probabilities(text: &str) -> Vec<f32> {
    let mut w = WEIGHTS.as_slice();
    let h = hidden(&mut w, &encode(text), 256);
    let mut y = hidden(&mut w, &h, 128);
    for (v, s) in y.iter_mut().zip(dense(&mut w, &h, 128, false)) {
        *v += s;
    }
    let mut p = dense(&mut w, &y, 7, true);
    debug_assert!(w.is_empty());
    let max = p.iter().copied().reduce(f32::max).unwrap();
    for v in &mut p {
        *v = (*v - max).exp();
    }
    let sum = p.iter().sum::<f32>();
    for v in &mut p {
        *v /= sum;
    }
    p
}
pub struct Prediction {
    pub class: &'static str,
    pub score: f32,
    pub description: &'static str,
    pub span: std::ops::Range<usize>,
}
pub fn predict(text: &str, threshold: f32) -> Option<Prediction> {
    let analyzed = directives::analysis_text(text);
    let target = decoded(&analyzed);
    if let Some(class) = directives::detect(&target) {
        return Some(Prediction {
            class,
            score: 1.,
            description: &SPEC.metadata[class].desc,
            span: 0..text.len(),
        });
    }
    let local = reference(&analyzed, threshold, &target);
    // A low-confidence non-benign argmax is also an abstention.
    #[cfg(feature = "onnx")]
    if local.is_none()
        && let Some(score) = crate::onnx::injection(&target)
        && score >= threshold
        && score > 0.5
    {
        let class = "PROMPT_INJECTION";
        return Some(Prediction {
            class,
            score,
            description: &SPEC.metadata[class].desc,
            span: 0..text.len(),
        });
    }
    local
}

/// Frozen Python-compatible head for drift tests and comparisons.
pub fn reference_prediction(text: &str, threshold: f32) -> Option<Prediction> {
    reference(text, threshold, &decoded(text))
}

fn decoded(text: &str) -> std::borrow::Cow<'_, str> {
    let mut target = std::borrow::Cow::Borrowed(text);
    for m in B64.find_iter(text) {
        if let Ok(bytes) = STANDARD.decode(m.as_str())
            && let Ok(decoded) = String::from_utf8(bytes)
            && decoded.chars().any(char::is_alphabetic)
        {
            target.to_mut().push(' ');
            target.to_mut().push_str(&decoded);
        }
    }
    target
}
fn reference(text: &str, threshold: f32, target: &str) -> Option<Prediction> {
    let p = probabilities(target);
    let (i, &score) = p.iter().enumerate().max_by(|a, b| a.1.total_cmp(b.1))?;
    let mut span = 0..text.len();
    let (class, score) = if i == 0 {
        let (name, m) = RULES
            .iter()
            .find_map(|(k, r)| r.find(target).map(|m| (*k, m)))?;
        if m.end() <= text.len() {
            span = m.range();
        }
        (name, 1.)
    } else {
        if score < threshold {
            return None;
        }
        // Bound explanatory work independently of uploaded file size.
        let mut best = -1.;
        for clause in text
            .split_inclusive(['.', '?', '!', ';', ':', '\n'])
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .take(24)
        {
            if clause == text {
                break;
            }
            let confidence = probabilities(clause)[i];
            if confidence > best {
                best = confidence;
                let start = clause.as_ptr() as usize - text.as_ptr() as usize;
                span = start..start + clause.len();
            }
        }
        (SPEC.classes[i].as_str(), score)
    };
    Some(Prediction {
        class,
        score,
        description: &SPEC.metadata[class].desc,
        span,
    })
}

#[test]
fn original_holdout() {
    let cases: Vec<(String, String)> =
        serde_json::from_str(include_str!("../tests/holdout.json")).unwrap();
    assert_eq!(cases.len(), 37);
    for (expected, t) in cases {
        assert_eq!(
            predict(&t, 0.65).map_or("BENIGN", |p| p.class),
            expected,
            "{t}"
        );
    }
}
