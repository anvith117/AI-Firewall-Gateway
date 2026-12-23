# Local models

The bundled intent classifier comes from [the original training implementation](https://github.com/anvith117/AI-Firewall-Gateway/blob/a7c32bc03f824c921fcd4d5e6bbba7f98e1c8e34/app/detectors/intent_transformer.py). The export used PyTorch 2.8.0 CPU with two threads, seed 42 and the original 300 training epochs. External transformer loading was disabled. The gateway performs inference with the frozen weights. It does not retrain on launch.

`intent.f32` contains little-endian float32 parameters in fc1, bn1, fc2, bn2, skip, out order. Each dense matrix is transposed to input-major order, followed by its bias where present. Each batch normalization layer stores scale, shift, running mean and running variance. The file SHA-256 is `32ec23a3765fa3116c054123e33796e66cbedb5fe240672b6015f6e022b12e27`.

`intent.json` supplies the class order, signal groups, fallback rules and metadata. The Rust encoder uses the original 4,096 hashed features and 32 signal slots. `tests/local_head.labels` records the original model's class index for every row of the large evaluation set in order. This file is read only by the parity test. The original 156 examples are retained in [training/corpus.json](../training/corpus.json).

## Optional ONNX models

The default build uses the bundled local model. To enable optional inference, supply compatible local exports and ONNX Runtime 1.20. Set `ORT_LIB_LOCATION` to the library directory when building and `ORT_DYLIB_PATH` to the absolute shared library file at runtime. Run `cargo run --release --locked --features onnx`. The following directories are independently optional. Each must contain `tokenizer.json` and `model.onnx`.

- `INTENT_ONNX_DIR` takes a binary classifier export with int64 input_ids, attention_mask and optional token_type_ids. Its float32 logits must be ordered benign, injection. This supplements benign predictions as in the original ProtectAI integration.
- `GLINER_ONNX_DIR` takes a GLiNER span-mode export compatible with gline-rs. The credential labels use a 0.45 threshold.

The gateway loads these models locally at startup. It does not download Hugging Face weights. Invalid model paths stop startup. If optional inference returns an error, the built-in detection layers remain in use. The optional model check runs the full exports with ONNX Runtime 1.20.1. The helper verifies all four SHA-256 digests. It downloads about 1.42 GB on a fresh machine. No provider credentials are required.

```sh
sh models/fetch.sh
export ORT_LIB_LOCATION=/absolute/path/to/onnxruntime/lib
export ORT_DYLIB_PATH="$ORT_LIB_LOCATION/libonnxruntime.so.1.20.1"
export INTENT_ONNX_DIR="$PWD/models/external/intent"
export GLINER_ONNX_DIR="$PWD/models/external/ner"
cargo test --locked --features onnx --test models -- --ignored --nocapture
cargo run --locked --release --features onnx
```

The [ProtectAI model](https://huggingface.co/protectai/deberta-v3-base-prompt-injection-v2) scored the benign test question 0.000028 and the injection sample 0.99999976. The [GLiNER model](https://huggingface.co/knowledgator/gliner-pii-base-v1.0) located the password and API key at 0.530 and 0.701 confidence. The combined pipeline blocked the credential example because ProtectAI also scored it 0.9988 for injection. When isolated, the credential stage redacted both values. These are smoke tests, not accuracy estimates.

## Offline training

The optional Rust trainer uses a separate Cargo manifest so ordinary builds do not require LibTorch. Use the CPU distribution of LibTorch 2.9.0 with headers and a C++17 compiler. Set the appropriate library path on your platform. On Linux, run from the repository root with a new output filename.

```sh
export LIBTORCH=/absolute/path/to/libtorch
export LD_LIBRARY_PATH="$LIBTORCH/lib:$LD_LIBRARY_PATH"
cargo run --locked --manifest-path training/Cargo.toml -- /tmp/new-intent.f32
```

It uses the original tokenizer, residual architecture, batch normalization, dropout, seed, weighted cross-entropy, label smoothing, AdamW and cosine learning rate schedule. It prints raw holdout accuracy. Three local CPU runs produced identical exports, with 37/37 correct on the holdout. Numerical output differs from the original PyTorch 2.8 export. The gateway still embeds the original reference weights. Validate a new export before replacing `models/intent.f32` and rebuilding.
