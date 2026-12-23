# Local models

The bundled intent classifier comes from [the original training implementation](https://github.com/anvith117/AI-Firewall-Gateway/blob/a7c32bc03f824c921fcd4d5e6bbba7f98e1c8e34/app/detectors/intent_transformer.py). The export used PyTorch 2.8.0 CPU with two threads, seed 42 and the original 300 training epochs. External transformer loading was disabled. The gateway performs inference with the frozen weights. It does not retrain on launch.

`intent.f32` contains little-endian float32 parameters in fc1, bn1, fc2, bn2, skip, out order. Each dense matrix is transposed to input-major order, followed by its bias where present. Each batch normalization layer stores scale, shift, running mean and running variance. The file SHA-256 is `32ec23a3765fa3116c054123e33796e66cbedb5fe240672b6015f6e022b12e27`.

`intent.json` supplies the class order, signal groups, fallback rules and metadata. The Rust encoder uses the original 4,096 hashed features and 32 signal slots. `tests/local_head.labels` records the original model's class index for every row of the large evaluation set in order. This file is read only by the parity test. The original training corpus remains in the linked commit.

## Optional ONNX models

The default build uses the bundled local model. To enable optional inference, supply compatible local exports and ONNX Runtime 1.20. Set `ORT_LIB_LOCATION` to the library directory when building and `ORT_DYLIB_PATH` to the absolute shared library file at runtime. Run `cargo run --release --locked --features onnx`. The following directories are independently optional. Each must contain `tokenizer.json` and `model.onnx`.

- `INTENT_ONNX_DIR` takes a binary classifier export with int64 input_ids, attention_mask and optional token_type_ids. Its float32 logits must be ordered benign, injection. This supplements benign predictions as in the original ProtectAI integration.
- `GLINER_ONNX_DIR` takes a GLiNER span-mode export compatible with gline-rs. The credential labels use a 0.45 threshold.

The gateway loads these models locally at startup. It does not download Hugging Face weights. Invalid model paths stop startup. If optional inference returns an error, the built-in detection layers remain in use. The optional build was checked with a synthetic binary ONNX classifier. The full ProtectAI and GLiNER checkpoints were not validated.
