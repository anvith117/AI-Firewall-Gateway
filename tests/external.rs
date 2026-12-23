#![cfg(feature = "onnx")]
use promptguard::{intent, onnx};
#[test]
#[ignore = "Set EXTERNAL_JSON to the converted deepset split and INTENT_ONNX_DIR to the local model"]
fn external_injection_matrix() {
    onnx::load().unwrap();
    let path = std::env::var("EXTERNAL_JSON").unwrap();
    let rows: Vec<(bool, String)> = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    assert_eq!(rows.len(), 116);
    let mut standalone = [[0; 2]; 2];
    let mut combined = standalone;
    for (label, text) in rows {
        let p = onnx::injection(&text).expect("inference failure");
        standalone[label as usize][(p >= 0.65) as usize] += 1;
        let blocked = intent::predict(&text, 0.65).is_some();
        assert!(
            blocked || p < 0.65,
            "a high scoring external result was lost"
        );
        combined[label as usize][blocked as usize] += 1;
    }
    println!(
        "rows benign, attack. columns pass, block. ONNX {standalone:?}, combined intent {combined:?}"
    );
}
