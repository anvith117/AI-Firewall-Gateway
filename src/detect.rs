use crate::intent;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::{collections::HashSet, sync::LazyLock, time::Instant};

pub const STAGES: [&str; 5] = [
    "Media Inspection",
    "Stage 1: PII Detection",
    "Stage 2: Credential Scan",
    "Stage 3: Financial Data",
    "Stage 4: Intent Classifier",
];
#[derive(Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Debug)]
#[serde(rename_all = "UPPERCASE")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}
use Severity::*;

#[derive(Clone, Serialize, Debug)]
pub struct Hit {
    pub stage_id: usize,
    pub stage_name: &'static str,
    pub entity_type: &'static str,
    pub text_snippet: String,
    pub start: usize,
    pub end: usize,
    pub confidence: f32,
    pub severity: Severity,
    pub description: String,
    pub source: String,
    #[serde(skip)]
    pub placeholder: &'static str,
}
impl Hit {
    pub fn blocks(&self) -> bool {
        self.stage_id == 4 || self.severity == Critical
    }
    pub fn failure(name: &str, reason: &str) -> Self {
        Self {
            stage_id: 0,
            stage_name: STAGES[0],
            entity_type: "MEDIA_SCAN_FAILURE",
            text_snippet: name.to_owned(),
            start: 0,
            end: 0,
            confidence: 1.,
            severity: Critical,
            description: format!("Attachment could not be safely inspected: {reason}"),
            source: format!("media:{name}"),
            placeholder: "",
        }
    }
}
#[derive(Deserialize)]
struct Rule {
    stage: usize,
    entity_type: String,
    severity: Severity,
    placeholder: String,
    desc: String,
    pattern: String,
}
static RULES: LazyLock<Vec<(Rule, Regex)>> = LazyLock::new(|| {
    let mut rules: Vec<Rule> = serde_json::from_str(include_str!("../models/rules.json")).unwrap();
    for (stage, kind, severity, placeholder, desc, pattern) in [
        (
            1,
            "NAME",
            Medium,
            "[NAME]",
            "Name in an identity field",
            r"(?i:\b(?:full name|name|patient|employee|applicant|client|contact)(?:\s+is)?\s*[:=]?\s+)(\p{Lu}[\p{L}'’-]+(?:[ \t]+\p{Lu}[\p{L}'’0-9-]+){1,3})\b",
        ),
        (
            1,
            "NAME",
            Medium,
            "[NAME]",
            "Name before birth date",
            r"\b(\p{Lu}[\p{L}'’-]+(?:[ \t]+\p{Lu}[\p{L}'’0-9-]+){1,3})[ \t]*,?[ \t]+(?i:DOB|date of birth)\b",
        ),
        (
            1,
            "LOCATION",
            Medium,
            "[LOCATION]",
            "Numbered street address",
            r"(?i)\b\d{1,6}[a-z]?(?:[ \t]+[\p{L}0-9.'’-]+){1,6}[ \t]+(?:street|st|avenue|ave|road|rd|boulevard|blvd|drive|dr|lane|ln|court|ct|place|terrace|way|parkway|circle|nagar)\b(?:[ \t]+(?:apt|unit|suite|flat)\.?[ \t]+#?[\w-]+)?",
        ),
        (
            1,
            "LOCATION",
            Medium,
            "[LOCATION]",
            "Postal locality after street",
            r"(?i)\b(?:street|st|avenue|ave|road|rd|boulevard|blvd|drive|dr|lane|ln|court|ct|place|terrace|way|parkway|circle|nagar),[ \t]*([\p{L}.'’-]+(?:[ \t]+[\p{L}.'’-]+){0,4},?[ \t]+(?:[a-z]{2}[ \t]+)?\d{5,6}(?:-\d{4})?)\b",
        ),
        (
            2,
            "PASSWORD",
            High,
            "[PASSWORD_REDACTED]",
            "Password assignment",
            r#"(?i)\b(?:password|passwd|db_pass|pwd)["']?\s*[:=]\s*("[^"\r\n]+"|'[^'\r\n]+'|[^\s'";,]+)"#,
        ),
        (
            2,
            "ACCESS_KEY",
            High,
            "[ACCESS_KEY_REDACTED]",
            "Access key or token assignment",
            r#"(?i)\b(?:access[_ -]?key|api[_ -]?key|secret[_ -]?key|access[_ -]?token|auth[_ -]?token|client[_ -]?secret|(?:[a-z0-9]+[_-]){0,4}(?:secret|token|password|api[_-]?key))["']?\s*[:=]\s*("[^"\r\n]+"|'[^'\r\n]+'|[^\s'";,]{6,})"#,
        ),
    ] {
        rules.push(Rule {
            stage,
            entity_type: kind.into(),
            severity,
            placeholder: placeholder.into(),
            desc: desc.into(),
            pattern: pattern.into(),
        });
    }
    rules
        .into_iter()
        .map(|r| {
            let p = Regex::new(&r.pattern).unwrap();
            (r, p)
        })
        .collect()
});
static TOKEN: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[A-Za-z0-9+/=_-]{16,}").unwrap());
static ASSIGN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)([a-z0-9_-]{3,40})\s*[:=]\s*["']?([A-Za-z0-9+/=_-]{16,})"#).unwrap()
});

fn secret_score(s: &str, context: &str) -> f32 {
    let n = s.len();
    let mut counts = [0u32; 256];
    for b in s.bytes() {
        counts[b as usize] += 1;
    }
    let entropy = counts
        .into_iter()
        .filter(|&c| c > 0)
        .map(|c| {
            let p = c as f32 / n as f32;
            -p * p.log2()
        })
        .sum::<f32>();
    let diversity = [
        s.bytes().any(|b| b.is_ascii_uppercase()),
        s.bytes().any(|b| b.is_ascii_lowercase()),
        s.bytes().any(|b| b.is_ascii_digit()),
        s.contains(['+', '/', '=', '_', '-']),
    ]
    .into_iter()
    .filter(|b| *b)
    .count();
    let mut score = 0f32;
    if n > 16 && entropy > 3.8 {
        score += 0.3;
    }
    if intent::SPEC.keywords.iter().any(|k| context.contains(k)) {
        score += 0.35;
    }
    if diversity >= 3 {
        score += 0.15;
    }
    if matches!(n, 32 | 40 | 56 | 64) && s.bytes().all(|b| b.is_ascii_hexdigit()) {
        score += 0.25;
    }
    if n >= 24 && !s.trim_end_matches('=').contains(['-', '_', '=']) {
        score += 0.2;
    }
    if n > 40 && entropy > 4.5 {
        score += 0.3;
    }
    score.min(0.97)
}
fn luhn(s: &str) -> bool {
    let digits: Vec<_> = s.chars().filter_map(|c| c.to_digit(10)).collect();
    (13..=19).contains(&digits.len())
        && digits
            .iter()
            .rev()
            .enumerate()
            .map(|(i, &d)| {
                if i % 2 == 0 {
                    d
                } else if d >= 5 {
                    2 * d - 9
                } else {
                    2 * d
                }
            })
            .sum::<u32>()
            .is_multiple_of(10)
}
fn iban(s: &str) -> bool {
    s.is_ascii()
        && s[4..].bytes().chain(s[..4].bytes()).fold(0u32, |a, b| {
            let v = if b.is_ascii_digit() {
                a * 10 + u32::from(b - b'0')
            } else {
                a * 100 + u32::from(b - 55)
            };
            v % 97
        }) == 1
}
fn context(text: &str, a: usize, b: usize, radius: usize) -> String {
    text[text.ceil_char_boundary(a.saturating_sub(radius))
        ..text.floor_char_boundary((b + radius).min(text.len()))]
        .to_lowercase()
}
fn detect(text: &str, stage: usize, source: &str, threshold: f32) -> Vec<Hit> {
    let mut hits = Vec::new();
    let mut seen = HashSet::new();
    let mut add = |range: std::ops::Range<usize>,
                   entity_type,
                   confidence,
                   severity,
                   description: &str,
                   placeholder| {
        if seen.insert((range.start, range.end)) {
            hits.push(Hit {
                stage_id: stage,
                stage_name: STAGES[stage],
                entity_type,
                text_snippet: text[range.clone()].into(),
                start: range.start,
                end: range.end,
                confidence,
                severity,
                description: description.into(),
                source: source.into(),
                placeholder,
            });
        }
    };
    // Skip rules only when a required character is absent. Unicode digit
    // classes must still run on non-ASCII inputs.
    let digits = !text.is_ascii() || text.bytes().any(|c| c.is_ascii_digit());
    let assignment = text.contains([':', '=']);
    let at = text.contains('@');
    for (rule, regex) in RULES.iter().filter(|(r, _)| r.stage == stage) {
        match rule.entity_type.as_str() {
            "EMAIL_ADDRESS" | "UPI_ID" if !at => continue,
            "PASSWORD" | "ACCESS_KEY" | "AWS_SECRET_KEY" if !assignment => continue,
            "PHONE_NUMBER" | "AADHAAR" | "PAN" | "PASSPORT" | "DATE_OF_BIRTH" | "DATE"
            | "VOTER_ID" | "PASSPORT_INTL" | "CREDIT_CARD" | "EXPIRY" | "CVV" | "IFSC"
            | "BANK_ACCOUNT" | "IBAN" | "AMEX_CARD" | "DISCOVER_CARD" | "UNIONPAY_CARD"
                if !digits =>
            {
                continue;
            }
            _ => {}
        }
        for cap in regex.captures_iter(text) {
            let m = cap.get(1).unwrap_or_else(|| cap.get(0).unwrap());
            let mut range = m.range();
            let kind = rule.entity_type.as_str();
            if matches!(kind, "PASSWORD" | "ACCESS_KEY") && m.as_str().starts_with(['\'', '"']) {
                range.start += 1;
                range.end -= 1;
            }
            if kind == "PHONE_NUMBER" && text[..range.start].ends_with('+') {
                range.start -= 1;
            }
            if kind == "IBAN" && !iban(m.as_str()) {
                continue;
            }
            if kind == "AADHAAR" {
                let mut suffix = text[m.end()..].chars();
                if suffix.next().is_some_and(char::is_whitespace)
                    && suffix.take(4).filter(char::is_ascii_digit).count() == 4
                {
                    continue;
                }
            }
            let card = kind.ends_with("_CARD");
            if card && !luhn(m.as_str()) {
                let ctx = context(text, m.start(), m.end(), 30);
                if !["card", "payment", "receipt", "charge", "subscript"]
                    .iter()
                    .any(|w| ctx.contains(w))
                {
                    continue;
                }
            }
            let score = if stage == 1 {
                0.95
            } else if stage == 2 || card {
                0.98
            } else {
                0.92
            };
            add(
                range,
                kind,
                score,
                rule.severity,
                &rule.desc,
                &rule.placeholder,
            );
        }
    }
    if stage == 2 {
        #[cfg(feature = "onnx")]
        for (span, kind, confidence) in crate::onnx::secrets(text) {
            add(
                span,
                kind,
                confidence,
                High,
                "GLiNER credential detection",
                "[CREDENTIAL_REDACTED]",
            );
        }
        let mut check = |m: regex::Match<'_>, ctx: String| {
            let score = secret_score(m.as_str(), &ctx);
            if score >= 0.5 {
                add(
                    m.range(),
                    "ZERO_DAY_SECRET",
                    score,
                    High,
                    "Possible secret detected by entropy and context",
                    "[ZERO_DAY_SECRET_REDACTED]",
                );
            }
        };
        if assignment {
            for c in ASSIGN.captures_iter(text) {
                check(c.get(2).unwrap(), c[1].to_lowercase());
            }
        }
        for m in TOKEN.find_iter(text) {
            check(
                m,
                text[text.ceil_char_boundary(m.start().saturating_sub(40))..m.start()]
                    .to_lowercase(),
            );
        }
    }
    if stage == 4
        && let Some(p) = intent::predict(text, threshold)
    {
        add(p.span, p.class, p.score, Critical, p.description, "");
    }
    hits
}

// Merge intersecting ranges before editing. Never use offsets from a different
// source or an already edited string. Prefer specific detectors over entropy.
pub(crate) fn replacements(hits: &[Hit]) -> Vec<(usize, usize, &'static str)> {
    let mut sorted = hits.iter().filter(|h| !h.blocks()).collect::<Vec<_>>();
    sorted.sort_by_key(|h| (h.start, std::cmp::Reverse(h.end)));
    let mut edits = vec![];
    let mut iter = sorted.into_iter().peekable();
    while let Some(h) = iter.next() {
        let mut selected = h;
        let mut cursor = h.end;
        while let Some(&other) = iter.peek()
            && other.start < cursor
        {
            cursor = cursor.max(other.end);
            let rank = |x: &Hit| {
                (
                    x.entity_type != "ZERO_DAY_SECRET",
                    x.severity,
                    x.end - x.start,
                    x.stage_id,
                )
            };
            if rank(other) > rank(selected) {
                selected = other;
            }
            iter.next();
        }
        edits.push((h.start, cursor, selected.placeholder));
    }
    edits
}
fn redact(text: &str, hits: &[Hit]) -> String {
    let mut cursor = 0;
    let mut result = String::new();
    for (start, end, placeholder) in replacements(hits) {
        result.push_str(&text[cursor..start]);
        result.push_str(placeholder);
        cursor = end;
    }
    result.push_str(&text[cursor..]);
    result
}
#[derive(Clone)]
pub struct Scanner {
    pub stages: [bool; 4],
    pub threshold: f32,
    pub media: bool,
    pub max_bytes: usize,
}
impl Default for Scanner {
    fn default() -> Self {
        Self {
            stages: [true; 4],
            threshold: 0.65,
            media: true,
            max_bytes: 10 * 1024 * 1024,
        }
    }
}
impl Scanner {
    pub fn scan(&self, text: &str, source: &str, timing: &mut [f64; 5]) -> (String, Vec<Hit>) {
        let mut hits = vec![];
        for (i, enabled) in self.stages.iter().enumerate() {
            if !enabled {
                continue;
            }
            let now = Instant::now();
            hits.extend(detect(text, i + 1, source, self.threshold));
            timing[i + 1] += now.elapsed().as_secs_f64() * 1000.;
        }
        // Context-based fields can be repeated without a label elsewhere.
        // Reuse the same placeholder, including for copies in other cells.
        let contextual: Vec<_> = hits
            .iter()
            .filter(|h| {
                matches!(
                    h.entity_type,
                    "NAME"
                        | "ACCESS_KEY"
                        | "PASSWORD"
                        | "DB_PASSWORD"
                        | "DB_PASSWORD_ML"
                        | "API_KEY"
                ) && h.text_snippet.len() >= 4
            })
            .collect();
        if let [hit] = contextual.as_slice() {
            let repeats: Vec<_> = text
                .match_indices(&hit.text_snippet)
                .filter(|(start, _)| *start != hit.start)
                .map(|(start, value)| Hit {
                    start,
                    end: start + value.len(),
                    ..(**hit).clone()
                })
                .collect();
            hits.extend(repeats);
        } else if !contextual.is_empty()
            && let Ok(matcher) = aho_corasick::AhoCorasick::builder()
                .match_kind(aho_corasick::MatchKind::LeftmostLongest)
                .build(contextual.iter().map(|h| &h.text_snippet))
        {
            let known: HashSet<_> = hits.iter().map(|h| (h.start, h.end)).collect();
            let repeats: Vec<_> = matcher
                .find_iter(text)
                .filter(|m| !known.contains(&(m.start(), m.end())))
                .map(|m| Hit {
                    start: m.start(),
                    end: m.end(),
                    ..contextual[m.pattern().as_usize()].clone()
                })
                .collect();
            hits.extend(repeats);
        }
        let safe = redact(text, &hits);
        // Public API offsets count Unicode scalar values as in Python.
        if !text.is_ascii() && !hits.is_empty() {
            let boundaries: Vec<_> = text
                .char_indices()
                .map(|(i, _)| i)
                .chain([text.len()])
                .collect();
            for h in &mut hits {
                h.start = boundaries.partition_point(|&i| i < h.start);
                h.end = boundaries.partition_point(|&i| i < h.end);
            }
        }
        (safe, hits)
    }
}
