use crate::{
    detect::{Hit, STAGES, Scanner, Severity},
    media::Attachment,
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::HashSet;

#[derive(Deserialize)]
pub struct Inspection {
    pub prompt: String,
    pub attachments: Option<Vec<Attachment>>,
}
#[derive(Deserialize)]
pub struct Message {
    pub role: String,
    #[serde(default)]
    pub content: Value,
    pub attachments: Option<Vec<Attachment>>,
}
#[derive(Deserialize)]
pub struct Chat {
    pub messages: Vec<Message>,
    pub model: Option<String>,
    pub provider: Option<String>,
    pub user: Option<String>,
    pub temperature: Option<f32>,
    pub max_tokens: Option<u32>,
    pub stream: Option<bool>,
}
pub struct Report {
    pub original: String,
    pub safe: String,
    pub action: &'static str,
    pub reasons: Vec<String>,
    pub blocked_by: Option<&'static str>,
    pub hits: Vec<Hit>,
    pub sanitized: Vec<Attachment>,
    pub failures: Vec<String>,
    pub messages: Vec<Value>,
    stages: Vec<Value>,
    media_scan: Value,
    comparisons: Vec<Value>,
}
impl Report {
    pub fn analysis(&self, inspect: bool) -> Value {
        let highest = self
            .hits
            .iter()
            .map(|m| m.severity)
            .max()
            .unwrap_or(Severity::Info);
        let mut analysis = json!({"action":self.action,"redacted_prompt":self.safe,"reasons":self.reasons,
            "blocked_by_stage":self.blocked_by,"pipeline":{"total_detections":self.hits.len(),
            "highest_severity":highest,"has_critical_or_high":highest>=Severity::High,"media_scan":self.media_scan}});
        if inspect {
            analysis["prompt"] = json!(self.original);
            analysis["pipeline"]["stage_results"] = json!(self.stages);
            analysis["pipeline"]["all_matches"] = json!(self.hits);
            analysis["sanitized_attachments"] = json!(self.sanitized);
            analysis["media_redaction_failures"] = json!(self.failures);
        } else {
            let total = self.media_scan["total_media_items"].as_u64().unwrap_or(0) as usize;
            analysis["original_prompt"] = json!(self.original);
            analysis["pipeline"]["stages"] = json!(self.stages);
            analysis["media_forwarding"] = json!({"total_attachments":total,"media_redacted":self.sanitized.len(),"media_clean":total.saturating_sub(self.sanitized.len()+self.failures.len())});
            analysis["media_comparison"] = json!(self.comparisons);
        }
        analysis
    }
}
impl Scanner {
    pub fn inspect(&self, input: Inspection) -> Report {
        self.process(vec![Message {
            role: "user".into(),
            content: Value::String(input.prompt),
            attachments: input.attachments,
        }])
    }
    pub fn process(&self, messages: Vec<Message>) -> Report {
        let mut hits = vec![];
        let mut times = [0.; 5];
        let mut forwarded = vec![];
        let mut texts = vec![];
        let mut safe_texts = vec![];
        let mut extractions = vec![];
        let mut sanitized = vec![];
        let mut comparisons = vec![];
        let mut failures = vec![];
        let mut names = HashSet::new();
        let mut offset = 0;
        let mut chars = 0;
        let mut images = 0;
        for msg in messages {
            let array = msg.content.is_array();
            let parts = match msg.content {
                Value::String(s) => vec![json!({"text":s})],
                Value::Array(a) => a,
                Value::Null => vec![],
                other => vec![other],
            };
            let mut content = vec![];
            let mut files = msg.attachments.unwrap_or_default();
            let mut lines = vec![];
            for part in parts {
                if let Some(s) = part["text"].as_str()
                    && part["type"]
                        .as_str()
                        .is_none_or(|k| matches!(k, "text" | "input_text"))
                {
                    lines.push(s.to_owned());
                } else {
                    files.push(Attachment::inline(&part, extractions.len() + files.len()));
                }
            }
            // Adjacent fragments can split one identifier. Inspect and forward
            // the same joined string, never the unfiltered input objects.
            let text = lines.join("");
            let (safe, mut found) = self.scan(&text, "text", &mut times);
            if !text.is_empty() {
                for h in &mut found {
                    h.start += offset;
                    h.end += offset;
                }
                hits.extend(found);
                offset += text.chars().count() + 1;
                texts.push(text);
                safe_texts.push(safe.clone());
                content.push(json!({"type":"text","text":safe}));
            }
            let had_files = !files.is_empty();
            for file in files {
                let name = &file.filename;
                let mime = file.mime();
                let is_image = mime.starts_with("image/");
                let mut info = json!({"filename":name,"mime_type":mime,"source_type":if is_image{"image"}else{"file"},"char_count":0,"success":false,"error":"","method":"none"});
                let mut failure = None;
                if !self.media {
                    failure = Some("Media scanning is disabled");
                } else if name.trim().is_empty() || !names.insert(name.clone()) {
                    failure = Some("Missing or duplicate attachment name");
                } else if let Ok(extracted) = file.extract(self.max_bytes) {
                    let n = extracted.text.chars().count();
                    chars += n;
                    images += usize::from(is_image);
                    info["char_count"] = json!(n);
                    info["success"] = json!(true);
                    info["method"] = json!(extracted.method);
                    let (clean, found) =
                        self.scan(&extracted.text, &format!("media:{name}"), &mut times);
                    let mut image_uri = None;
                    if found.is_empty() {
                        if is_image {
                            let data = file
                                .content_base64
                                .split_once(',')
                                .map_or(file.content_base64.as_str(), |x| x.1);
                            image_uri = Some(format!("data:{mime};base64,{data}"));
                        }
                    } else if !found.iter().any(Hit::blocks) {
                        match extracted.sanitize(&file, &clean, &found) {
                            Ok(item) => {
                                let details:Vec<_>=found.iter().map(|h|json!({"entity_type":h.entity_type,"original":h.text_snippet,"sanitized":h.placeholder})).collect();
                                let mut comparison = json!({"filename":name,"mime_type":item.mime_type,"detections":details});
                                if is_image {
                                    image_uri = Some(item.content_base64.clone());
                                    comparison["sanitized_content_base64"] =
                                        json!(item.content_base64);
                                }
                                comparisons.push(comparison);
                                sanitized.push(item);
                            }
                            Err(_) => failure = Some("Could not build sanitized copy"),
                        }
                    }
                    if let Some(uri) = image_uri {
                        content.push(
                            json!({"type":"image_url","image_url":{"url":uri,"detail":"auto"}}),
                        );
                    } else if !is_image {
                        let kind = if mime == "application/pdf" {
                            "PDF"
                        } else {
                            "attachment"
                        };
                        content.push(json!({"type":"text","text":format!("Sanitized content from {kind}:\n{clean}")}));
                    }
                    hits.extend(found);
                } else {
                    failure = Some("Unsupported, unreadable, empty or oversized attachment");
                }
                if let Some(reason) = failure {
                    info["success"] = json!(false);
                    info["error"] = json!(reason);
                    failures.push(name.clone());
                    hits.push(Hit::failure(name, reason));
                }
                extractions.push(info);
            }
            let value = if !array && content.len() <= 1 && !had_files {
                json!(safe)
            } else {
                json!(content)
            };
            forwarded.push(json!({"role":msg.role,"content":value}));
        }
        let original = texts.join("\n");
        // Cross-message attempts cannot be cleared by padding other messages.
        if texts.len() > 1 {
            let (_, combined) = self.scan(&original, "text", &mut times);
            let known: HashSet<_> = hits
                .iter()
                .filter(|m| m.source == "text")
                .map(|m| (m.start, m.end, m.entity_type))
                .collect();
            for h in combined {
                if !known.contains(&(h.start, h.end, h.entity_type)) {
                    if h.blocks() {
                        hits.push(h);
                    } else {
                        // A multi-message span has no single editable origin.
                        hits.push(Hit {
                            severity: Severity::Critical,
                            description: "Sensitive value spans messages".into(),
                            ..h
                        });
                    }
                }
            }
        }
        let blocked_by = hits.iter().rfind(|h| h.blocks()).map(|h| h.stage_name);
        let action = if blocked_by.is_some() {
            "BLOCK"
        } else if hits.is_empty() {
            "ALLOW"
        } else {
            "REDACT"
        };
        let safe = if blocked_by.is_some() {
            forwarded.clear();
            sanitized.clear();
            comparisons.clear();
            "[REQUEST BLOCKED BY PROMPTGUARD FIREWALL]".into()
        } else {
            safe_texts.join("\n")
        };
        let mut reasons = vec![];
        for h in &hits {
            if h.blocks() || blocked_by.is_none() {
                let verb = if h.blocks() {
                    "Blocked due to security policy violation"
                } else {
                    "Redacted sensitive field"
                };
                reasons.push(format!("{verb}: {} ({})", h.entity_type, h.description));
            }
        }
        if reasons.is_empty() {
            reasons.push("No security threats or sensitive data detected.".into());
        }
        let mut stages = vec![];
        for i in [1, 2, 3, 4, 0] {
            let found: Vec<_> = hits.iter().filter(|m| m.stage_id == i).collect();
            if (i == 0 && found.is_empty()) || (i > 0 && !self.stages[i - 1]) {
                continue;
            }
            stages.push(json!({"stage_id":i,"stage_name":STAGES[i],"passed":found.is_empty(),"matches":found,"detection_count":found.len(),"execution_time_ms":times[i]}));
        }
        let media_scan = if extractions.is_empty() {
            Value::Null
        } else {
            let files = extractions
                .iter()
                .filter(|e| e["success"] == true && e["source_type"] == "file")
                .count();
            json!({"total_media_items":extractions.len(),"images_scanned":images,"files_scanned":files,"total_text_extracted":chars,"extractions":extractions})
        };
        Report {
            original,
            safe,
            action,
            reasons,
            blocked_by,
            hits,
            sanitized,
            failures,
            messages: forwarded,
            stages,
            media_scan,
            comparisons,
        }
    }
}
