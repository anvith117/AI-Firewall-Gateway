# Rust evaluation

Run `cargo run --release --locked --bin evaluate -- 5` from the repository root. The first argument is repetitions per prompt. The original `--repetitions 5` option also works. To evaluate optional models, build with `--features onnx`, configure the [model directories](../models/README.md) and set `PROMPTGUARD_EVAL_INTENT_MODE=onnx`. An optional second argument chooses a JSONL dataset. The runner uses the default local classifier without remote models. It saves per-case detections, timings, classification and policy metrics and fixture results to the ignored file `evaluation/results/evaluation_results.json`. Use synthetic data only.

## Current detector

See [HTTP comparison and external validation](validation/README.md) for the revised rules. The frozen Python-compatible classifier remains independently regression-tested. Run `cargo test --release --locked -- --include-ignored` with the document tools installed. The external ONNX tests require an explicit feature flag and local weights.

## Historical results at 45b4f46

The 3,000-case run used five repetitions per prompt and eight attachment fixtures. Each prompt counts once in the decision table.

| Expected action | Predicted ALLOW | Predicted REDACT | Predicted BLOCK |
| --- | ---: | ---: | ---: |
| ALLOW | 578 | 0 | 22 |
| REDACT | 0 | 1,350 | 0 |
| BLOCK | 629 | 0 | 421 |

- The gateway produced the expected action for 2,349 of 3,000 cases (78.30%). Primary label accuracy was 66.83%.
- All 1,350 redaction cases returned REDACT without a complete labeled sensitive value remaining. The previous Rust build left a full value in 173 redaction responses and allowed 98 other expected redactions. The rules were refined using this corpus. Literal absence does not guarantee that every partial, encoded or novel value is protected.
- It blocked 421 of 1,050 adversarial prompts (40.10%) and incorrectly blocked 22 of 600 benign prompts (3.67%).
- All eight fixture formats yielded text. The two expected spans per file were found using the original substring overlap criterion. These fixtures cover one example per format.
- The Rust local intent classifier matched the original Python local classifier on 3,000 of 3,000 labels, including incorrect predictions. It classified all 37 separate holdout examples correctly. These comparisons exclude optional external models.

The source branch's prior reports, dated configs and paper artifacts are historical. Use the commands above to measure this implementation.

## Regression verification

For [the revised implementation](https://github.com/anvith117/AI-Firewall-Gateway/commit/7462d84186833a447881f4152cbac00ac2e51e9f), the loopback HTTP client replayed three batches of 1,200 inspections with 12 persistent connections and no retries. The payload hashes matched the earlier test. All 3,600 returned valid decisions. The previous version returned 2,461 HTTP 503 responses. The new queue has a timeout so sustained overload can still result in a 503.

Reopened DOCX, XLSX and PDF copies retained the test table, the Contacts and Plan sheets and two PDF pages. Single PPTX and ODT email fixtures also returned sanitized downloads. The seven adapters passed all 42 local forwarding checks. [Chrome 145.0.7632.46](https://github.com/anvith117/AI-Firewall-Gateway/actions/runs/51315522383) passed worker, dashboard and six content bridge checks. An earlier Chrome 139 run returned a null verdict. Compatibility with that older version remains unverified. The test uses intercepted pages and does not contact live AI providers.

## Reproduction

Run `cargo run --release --locked --bin generate > cases.jsonl` to regenerate the synthetic corpus. The generator reads `evaluation/templates.json` and reproduces the seed, draw ordering and rejection sampling of the source generator. A regression test compares every generated JSON record with the checked-in dataset. Object key order and whitespace can differ.
