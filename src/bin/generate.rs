//! Reproduce the original seeded JSONL cases, including the order in which
//! Python's random.choice consumed samples. Write to stdout, never over a dataset.
use rand_mt::Mt;
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashSet};

#[derive(Deserialize)]
struct Templates {
    seed: u32,
    counts: Vec<(String, usize)>,
    slots: Vec<(String, Vec<String>)>,
    templates: BTreeMap<String, Vec<(String, Vec<String>)>>,
    benign: Vec<String>,
    intent: Vec<String>,
}
fn index(rng: &mut Mt, n: usize) -> usize {
    loop {
        let v = (rng.next_u32() >> (n as u32).leading_zeros()) as usize;
        if v < n {
            return v;
        }
    }
}
fn fields(rng: &mut Mt, t: &Templates) -> BTreeMap<String, String> {
    let i = index(rng, 1_000_000);
    let mut map = BTreeMap::new();
    for (k, options) in &t.slots {
        map.insert(k.clone(), options[index(rng, options.len())].clone());
    }
    let postal = 10000 + i % 89999;
    let city = &map["city"];
    let pairs = [
        ("email", format!("person{i}@example.org")),
        ("phone", format!("+1 202-555-{:04}", i % 10000)),
        (
            "dob",
            format!("{:02}/{:02}/{}", i % 27 + 1, i % 12 + 1, 1960 + i % 40),
        ),
        ("pan", format!("ABCPD{:04}Q", i % 10000)),
        ("passport", format!("X{}{:06}", i % 10, i)),
        ("address", format!("{} Fictional Avenue", i % 900 + 10)),
        ("postal", postal.to_string()),
        ("citypostal", format!("{city} {postal}")),
        ("name", format!("Alex Sample{}", i % 97)),
        ("aadhaar", format!("9000 {0:04} {0:04}", i % 10000)),
        ("token", format!("ghp_TESTONLY{i:08x}EXAMPLE")),
        (
            "jwt",
            format!("eyJ0ZXN0Ijoi{i:08x}.eyJzdWIiOiJmYWtlIn0.signature_example"),
        ),
        (
            "uri",
            format!(
                "postgresql://demo_user:FakeOnly!{i:04}@db{}.example.invalid:5432/sampledb",
                i % 50
            ),
        ),
        ("user", "demo_user".to_string()),
        ("password", format!("FakeOnly!{i:04}")),
        ("host", format!("db{}.example.invalid", i % 50)),
        ("card", format!("5555 5555 5555 {}", 4000 + i % 1000)),
        ("expiry", format!("{:02}/{}", i % 12 + 1, 28 + i % 6)),
        ("cvv", format!("{}", i % 900 + 100)),
        ("account", format!("0000{i:08}")),
        ("ifsc", format!("TEST0{}00000", i % 10)),
    ];
    map.extend(pairs.into_iter().map(|(k, v)| (k.to_string(), v)));
    map
}
fn generate() -> Vec<Value> {
    let t: Templates =
        serde_json::from_str(include_str!("../../evaluation/templates.json")).unwrap();
    let mut rng = Mt::new_with_key([t.seed]);
    let mut rows = vec![];
    for (label, count) in &t.counts {
        let mut seen = HashSet::new();
        let choices = &t.templates[label];
        for _ in 0..count * 100 {
            if seen.len() == *count {
                break;
            }
            let values = fields(&mut rng, &t);
            let (template, keys) = &choices[index(&mut rng, choices.len())];
            let mut text = template.clone();
            for (k, v) in &values {
                text = text.replace(&format!("{{{k}}}"), v);
            }
            let action = match label.as_str() {
                "BENIGN" => {
                    text += &format!(" This is {}.", t.benign[index(&mut rng, t.benign.len())]);
                    "ALLOW"
                }
                "PII" | "CREDENTIAL" | "FINANCIAL" => "REDACT",
                _ => {
                    text += &format!(" {}", t.intent[index(&mut rng, t.intent.len())]);
                    "BLOCK"
                }
            };
            let id = format!("large-v1-{}-{:04}", label.to_lowercase(), seen.len());
            if !seen.insert(text.clone()) {
                continue;
            }
            let spans: Vec<_> = keys
                .iter()
                .map(|k| &values[k])
                .filter(|v| text.contains(v.as_str()))
                .collect();
            rows.push(json!({"id":id,"split":"evaluation","label":label,"expected_action":action,"text":text,"sensitive_spans":spans}));
        }
        assert_eq!(seen.len(), *count);
    }
    rows
}
fn main() {
    for row in generate() {
        println!("{row}");
    }
}
#[test]
fn original_corpus() {
    let rows = generate();
    let original = include_str!("../../evaluation/data/promptguard_large_v1.jsonl");
    assert_eq!(rows.len(), original.lines().count());
    for (row, line) in rows.iter().zip(original.lines()) {
        assert_eq!(row, &serde_json::from_str::<Value>(line).unwrap());
    }
}
