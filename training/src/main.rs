//! Optional offline training. The gateway has no LibTorch dependency.
use promptguard::intent::{SPEC, encode};
use std::{
    f64::consts::PI,
    fs::File,
    io::{BufWriter, Write},
};
use tch::{
    Device, Reduction, Tensor,
    nn::{self, OptimizerConfig},
};

fn linear(p: nn::Path, input: i64, output: i64, bias: bool) -> nn::Linear {
    // Match the Python layer's initialization order and bounds.
    let bound = 1.0 / (input as f64).sqrt();
    let init = nn::Init::Uniform {
        lo: -bound,
        up: bound,
    };
    nn::Linear {
        ws: p.var("weight", &[output, input], init),
        bs: bias.then(|| p.var("bias", &[output], init)),
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let output = std::env::args()
        .nth(1)
        .ok_or("Supply an output path for the trained weights")?;
    let corpus: Vec<(String, String)> = serde_json::from_str(include_str!("../corpus.json"))?;
    let mut counts = vec![0f32; SPEC.classes.len()];
    let mut labels = vec![];
    let mut features = vec![];
    for (text, class) in &corpus {
        let i = SPEC
            .classes
            .iter()
            .position(|c| c == class)
            .ok_or("Unknown label")?;
        counts[i] += 1.;
        labels.push(i as i64);
        features.extend(encode(text));
    }
    if counts.contains(&0.) {
        return Err("Missing class".into());
    }
    let x = Tensor::from_slice(&features).view([-1, 4128]);
    let y = Tensor::from_slice(&labels);
    let weights =
        Tensor::from_slice(&counts).reciprocal() * (corpus.len() as f64 / counts.len() as f64);
    tch::set_num_threads(2);
    tch::manual_seed(42);
    let vs = nn::VarStore::new(Device::Cpu);
    let root = vs.root();
    let config = nn::BatchNormConfig {
        ws_init: nn::Init::Const(1.),
        ..Default::default()
    };
    let fc1 = linear(&root / "fc1", 4128, 256, true);
    let bn1 = nn::batch_norm1d(&root / "bn1", 256, config);
    let fc2 = linear(&root / "fc2", 256, 128, true);
    let bn2 = nn::batch_norm1d(&root / "bn2", 128, config);
    let skip = linear(&root / "skip", 256, 128, false);
    let out = linear(&root / "out", 128, counts.len() as i64, true);
    let mut opt = nn::AdamW::default().wd(0.005).build(&vs, 0.008)?;
    for epoch in 0..300 {
        opt.set_lr(1e-5 + 0.5 * (0.008 - 1e-5) * (1. + (epoch as f64 * PI / 300.).cos()));
        let h = x
            .apply(&fc1)
            .apply_t(&bn1, true)
            .gelu("none")
            .dropout(0.3, true);
        let z = h
            .apply(&fc2)
            .apply_t(&bn2, true)
            .gelu("none")
            .dropout(0.2, true)
            + h.apply(&skip);
        let loss =
            z.apply(&out)
                .cross_entropy_loss(&y, Some(&weights), Reduction::Mean, -100, 0.05);
        opt.backward_step(&loss);
    }
    let holdout: Vec<(String, String)> =
        serde_json::from_str(include_str!("../../tests/holdout.json"))?;
    let test_rows: Vec<f32> = holdout.iter().flat_map(|(_, text)| encode(text)).collect();
    let hidden = Tensor::from_slice(&test_rows)
        .view([-1, 4128])
        .apply(&fc1)
        .apply_t(&bn1, false)
        .gelu("none");
    let logits =
        (hidden.apply(&fc2).apply_t(&bn2, false).gelu("none") + hidden.apply(&skip)).apply(&out);
    let predicted = Vec::<i64>::try_from(logits.argmax(1, false))?;
    let correct = holdout
        .iter()
        .zip(predicted)
        .filter(|((expected, _), idx)| SPEC.classes[*idx as usize] == *expected)
        .count();
    eprintln!("Raw classifier holdout {correct}/{}", holdout.len());
    let mut dest = BufWriter::new(File::create_new(output)?);
    let vars = vs.variables();
    for layer in ["fc1", "bn1", "fc2", "bn2", "skip", "out"] {
        for field in ["weight", "bias", "running_mean", "running_var"] {
            if let Some(t) = vars.get(&format!("{layer}.{field}")) {
                let flat = if t.dim() == 2 {
                    t.transpose(0, 1).contiguous().view([-1])
                } else {
                    t.view([-1])
                };
                for v in Vec::<f32>::try_from(flat)? {
                    if !v.is_finite() {
                        return Err("Invalid weight".into());
                    }
                    dest.write_all(&v.to_le_bytes())?;
                }
            }
        }
    }
    dest.flush()?;
    Ok(())
}
