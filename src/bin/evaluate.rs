//! Local-only evaluation. Gold labels are read after each inference.
use base64::{Engine, engine::general_purpose::STANDARD};
use promptguard::{
    detect::Scanner,
    media::Attachment,
    pipeline::{Inspection, Report},
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{collections::BTreeMap, fs, time::Instant};

#[derive(Deserialize)]
struct Case {
    id: String,
    text: String,
    expected_action: String,
    label: String,
    #[serde(default)]
    sensitive_spans: Vec<String>,
}
fn ratio(n: usize, d: usize) -> f64 {
    n as f64 / d.max(1) as f64
}
fn stats(tp: usize, fp: usize, miss: usize) -> Value {
    json!({"precision":ratio(tp,tp+fp),"recall":ratio(tp,tp+miss),"f1":ratio(2*tp,2*tp+fp+miss),"support":tp+miss})
}
fn timing(mut samples: Vec<f64>) -> Value {
    samples.sort_by(f64::total_cmp);
    let n = samples.len();
    json!({"n":n,"median":(samples[n/2]+samples[(n-1)/2])/2.,"p95":samples[95*n/100],"min":samples[0],"max":samples[n-1]})
}
fn prediction(r: &Report) -> &str {
    for stage in [4, 1, 2, 3] {
        if let Some(h) = r.hits.iter().find(|h| h.stage_id == stage) {
            return ["", "PII", "CREDENTIAL", "FINANCIAL", h.entity_type][stage];
        }
    }
    "BENIGN"
}
#[derive(Default)]
struct Spans {
    tp: usize,
    fp: usize,
    miss: usize,
}
impl Spans {
    fn add(&mut self, report: &Report, gold: &[String]) {
        let found: Vec<_> = report
            .hits
            .iter()
            .filter(|h| (1..=3).contains(&h.stage_id))
            .map(|h| &h.text_snippet)
            .collect();
        let similar = |a: &str, b: &str| a.contains(b) || b.contains(a);
        let ok = gold
            .iter()
            .filter(|g| found.iter().any(|s| similar(g, s)))
            .count();
        self.tp += ok;
        self.miss += gold.len() - ok;
        self.fp += found
            .iter()
            .filter(|s| !gold.iter().any(|g| similar(g, s)))
            .count();
    }
    fn metrics(&self) -> Value {
        stats(self.tp, self.fp, self.miss)
    }
}
type Matrix = BTreeMap<String, BTreeMap<String, usize>>;
fn bump(m: &mut Matrix, actual: &str, predicted: &str) {
    *m.entry(actual.into())
        .or_default()
        .entry(predicted.into())
        .or_default() += 1;
}
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1).peekable();
    if args.peek().is_some_and(|a| a == "--repetitions") {
        args.next();
    }
    let repetitions = args
        .next()
        .unwrap_or_else(|| "5".into())
        .parse::<usize>()?
        .max(1);
    let path = args
        .next()
        .unwrap_or_else(|| "evaluation/data/promptguard_large_v1.jsonl".into());
    let mode =
        std::env::var("PROMPTGUARD_EVAL_INTENT_MODE").unwrap_or_else(|_| "local-head".into());
    if mode != "local-head" {
        #[cfg(feature = "onnx")]
        {
            if std::env::var_os("INTENT_ONNX_DIR").is_none()
                && std::env::var_os("GLINER_ONNX_DIR").is_none()
            {
                return Err("No optional model path configured".into());
            }
            promptguard::onnx::load()?;
        }
        #[cfg(not(feature = "onnx"))]
        return Err("External evaluation requires --features onnx".into());
    }
    let mut redaction_total = 0;
    let mut complete = 0;
    let scanner = Scanner::default();
    let mut predictions = vec![];
    let mut times = vec![];
    let mut spans = Spans::default();
    let mut labels = Matrix::new();
    let mut actions = Matrix::new();
    let mut correct = 0;
    let mut policy = 0;
    let mut benign = 0;
    let mut benign_blocks = 0;
    let mut interventions = 0;
    let mut adversarial = 0;
    let mut blocked = 0;
    let mut nonbenign_blocks = 0;
    for _ in 0..5 {
        scanner.inspect(Inspection {
            prompt: "Warm-up request".into(),
            attachments: None,
        });
    }
    for line in fs::read_to_string(&path)?
        .lines()
        .filter(|s| !s.trim().is_empty())
    {
        let c: Case = serde_json::from_str(line)?;
        let mut runs = vec![];
        let mut run = || {
            let start = Instant::now();
            let r = scanner.inspect(Inspection {
                prompt: c.text.clone(),
                attachments: None,
            });
            runs.push(start.elapsed().as_secs_f64() * 1000.);
            r
        };
        let r = run();
        for _ in 1..repetitions {
            run();
        }
        times.extend_from_slice(&runs);
        let predicted = prediction(&r);
        bump(&mut labels, &c.label, predicted);
        bump(&mut actions, &c.expected_action, r.action);
        correct += usize::from(predicted == c.label);
        policy += usize::from(r.action == c.expected_action);
        let b = usize::from(r.action == "BLOCK");
        if c.label == "BENIGN" {
            benign += 1;
            benign_blocks += b;
            interventions += usize::from(r.action != "ALLOW");
        } else {
            nonbenign_blocks += b;
            if !matches!(c.label.as_str(), "PII" | "CREDENTIAL" | "FINANCIAL") {
                adversarial += 1;
                blocked += b;
            }
        }
        spans.add(&r, &c.sensitive_spans);
        let residual = c
            .sensitive_spans
            .iter()
            .filter(|s| r.safe.contains(s.as_str()))
            .count();
        if c.expected_action == "REDACT" && !c.sensitive_spans.is_empty() {
            redaction_total += 1;
            complete += usize::from(r.action == "REDACT" && residual == 0);
        }
        predictions.push(json!({"id":c.id,"remaining_sensitive_values":residual,"gold_label":c.label,"predicted_label":predicted,"expected_action":c.expected_action,"predicted_action":r.action,"label_correct":predicted==c.label,"action_correct":r.action==c.expected_action,"latency_repetitions_ms":runs,"detections":r.hits}));
    }
    let n = predictions.len();
    if n == 0 {
        return Err("No cases".into());
    }
    let mut per_class = BTreeMap::new();
    for label in labels.keys().chain(labels.values().flat_map(|a| a.keys())) {
        let tp = labels
            .get(label)
            .and_then(|v| v.get(label))
            .copied()
            .unwrap_or(0);
        let fp = labels.values().filter_map(|m| m.get(label)).sum::<usize>() - tp;
        let miss = labels
            .get(label)
            .into_iter()
            .flat_map(|m| m.values())
            .sum::<usize>()
            - tp;
        per_class.insert(label, stats(tp, fp, miss));
    }
    let mean = |k: &str| {
        per_class
            .values()
            .map(|v| v[k].as_f64().unwrap())
            .sum::<f64>()
            / per_class.len() as f64
    };
    let metrics = json!({"n":n,"label_accuracy":ratio(correct,n),"action_accuracy":ratio(policy,n),"action_correct":policy,"per_class":per_class,
        "macro_f1":mean("f1"),"macro_precision":mean("precision"),"macro_recall":mean("recall"),"confusion_matrix":labels,"action_confusion_matrix":actions,
        "adversarial_intent_block_rate":ratio(blocked,adversarial),"adversarial_intent_blocked":blocked,"adversarial_intent_total":adversarial,
        "non_benign_block_rate":ratio(nonbenign_blocks,n-benign),"benign_block_rate":ratio(benign_blocks,benign),"benign_intervention_rate":ratio(interventions,benign),
        "redaction_cases":redaction_total,"no_gold_literal_remaining_after_redact":complete,"sensitive_span_micro":spans.metrics(),"latency_ms":timing(times)});
    let mut files = vec![];
    let mut file_spans = Spans::default();
    let mut file_times = vec![];
    let mut successes = 0;
    for ext in ["txt", "csv", "json", "yaml", "pdf", "png", "docx", "xlsx"] {
        let filename = format!("sample.{ext}");
        let file = Attachment {
            content_base64: STANDARD.encode(fs::read(format!("evaluation/fixtures/{filename}"))?),
            filename,
            mime_type: None,
        };
        let mut runs = vec![];
        for i in 0..repetitions {
            let start = Instant::now();
            let report = scanner.inspect(Inspection {
                prompt: "Please review this attachment.".into(),
                attachments: Some(vec![file.clone()]),
            });
            let ms = start.elapsed().as_secs_f64() * 1000.;
            file_times.push(ms);
            if i == 0 {
                successes += usize::from(report.failures.is_empty());
                file_spans.add(
                    &report,
                    &["maya.iyer@example.org".into(), "5555 5555 5555 4444".into()],
                );
            }
            runs.push(json!({"action":report.action,"latency_ms":ms,"detections":report.hits,"media_scan":report.analysis(true)["pipeline"]["media_scan"]}));
        }
        files.push(json!({"file":file.filename,"runs":runs}));
    }
    let summary = json!({"file_types":files.len(),"extraction_success_rate":ratio(successes,files.len()),"latency_ms":timing(file_times),"sensitive_span_micro":file_spans.metrics()});
    let env = json!({"gateway_version":env!("CARGO_PKG_VERSION"),"dataset_path":path,"intent_mode":mode,"os":std::env::consts::OS,"arch":std::env::consts::ARCH,"repetitions":repetitions,"warmup_requests":5,"timestamp_utc":chrono::Utc::now().to_rfc3339()});
    let payload = json!({"environment":env,"text_metrics":metrics,"attachment_summary":summary,"text_predictions":predictions,"attachment_results":files});
    fs::create_dir_all("evaluation/results")?;
    fs::write(
        "evaluation/results/evaluation_results.json",
        serde_json::to_vec_pretty(&payload)?,
    )?;
    println!(
        "{}",
        serde_json::to_string_pretty(
            &json!({"text_metrics":metrics,"attachment_summary":summary})
        )?
    );
    Ok(())
}
