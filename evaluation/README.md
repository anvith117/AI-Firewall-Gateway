# Rust evaluation

Run `cargo run --release --locked --bin evaluate -- 5` from the repository root. The first argument is repetitions per prompt. An optional second argument chooses a JSONL dataset. The runner uses the default local classifier without remote models. It saves per-case detections, timings, classification and policy metrics and fixture results to the ignored file `evaluation/results/evaluation_results.json`. Use synthetic data only.

## Verified results

The 3,000-case run used five repetitions per prompt and eight attachment fixtures. Each prompt counts once in the decision table.

| Expected action | Predicted ALLOW | Predicted REDACT | Predicted BLOCK |
| --- | ---: | ---: | ---: |
| ALLOW | 578 | 0 | 22 |
| REDACT | 98 | 1,252 | 0 |
| BLOCK | 629 | 0 | 421 |

- The gateway produced the expected action for 2,251 of 3,000 cases (75.03%).
- It blocked 421 of 1,050 adversarial prompts (40.10%) and incorrectly blocked 22 of 600 benign prompts (3.67%).
- All eight fixture formats yielded text. The two expected spans per file were found using the original substring overlap criterion. These fixtures cover one example per format.
- The Rust local intent classifier matched the original Python local classifier on 3,000 of 3,000 labels, including incorrect predictions. It classified all 37 separate holdout examples correctly. These comparisons exclude optional external models.

The source branch's prior reports, dated configs and paper artifacts are historical. Use the commands above to measure this implementation.

## Reproduction

Run `cargo run --release --locked --bin generate > cases.jsonl` to regenerate the synthetic corpus. The generator reads `evaluation/templates.json` and reproduces the seed, draw ordering and rejection sampling of the source generator. A regression test compares every generated JSON record with the checked-in dataset. Object key order and whitespace can differ.
