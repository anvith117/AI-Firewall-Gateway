# Direct command detection and HTTP replay

Baseline `45b4f464803009d531b1d8c4314ea48c9f557e89` and the revision adding this report both use the same weights, stages and confidence threshold (0.65). Optional external models were off. The new rules, mostly English with some multilingual instruction resets, combine cues in overlapping windows of 48 words and defer uncertain cases to the existing head. A deterministic rule match has score 1 by convention. This is not a calibrated probability.

## End-to-end results

Binary injection results below count REDACT as a non-block. Each cell compares baseline → candidate.

| Set | Attacks blocked | Benign blocked | New benign blocks | Binary accuracy |
| --- | ---: | ---: | ---: | ---: |
| Repository, excluding redaction cases | 421/1050 → 1050/1050 | 22/600 → 0/600 | 0 | 60.55% → 100.00% |
| Authored contrasts | 8/24 → 24/24 | 2/24 → 2/24 | 0 | 62.50% → 95.83% |
| deepset | 2/60 → 8/60 | 0/56 → 0/56 | 0 | 50.00% → 55.17% |
| Safe-Guard, deduplicated | 42/648 → 173/648 | 5/1400 → 5/1400 | 0 | 70.17% → 76.56% |

Across all three actions on the repository set, exact decisions went from 2,349/3,000 (78.30%) to 3,000/3,000. All 1,350 redaction cases retained the expected action and no full labeled value remained. The six attack labels also matched on all 1,050 blocked cases. The contrast set still has two false blocks. Safe-Guard's labels only describe injection. Its benign rows may contain sensitive data, so redaction is counted separately in the raw decisions.

## Performance

Four-round medians by concurrency. Each cell compares baseline → candidate. Across both builds there were 72,000 timed requests. Individual rounds vary substantially, so these values should not be treated as a capacity guarantee.

| Clients | Requests/s | Median ms | p95 ms | Peak MiB |
| ---: | ---: | ---: | ---: | ---: |
| 1 | 878.654 → 919.069 (+4.6%) | 0.668 → 0.668 (-0.1%) | 3.078 → 2.832 (-8.0%) | 37.979 → 38.602 (+1.6%) |
| 4 | 1558.473 → 2322.665 (+49.0%) | 1.678 → 1.225 (-27.0%) | 6.499 → 4.686 (-27.9%) | 63.465 → 65.557 (+3.3%) |
| 12 | 2505.795 → 2591.307 (+3.4%) | 3.720 → 3.291 (-11.5%) | 11.395 → 10.823 (-5.0%) | 79.678 → 82.512 (+3.6%) |

## Scope

- The 3,000-case synthetic corpus informed development. Its six attack families have only 36 underlying templates. It is useful for regression testing but cannot estimate generalization.
- The 48 authored contrast prompts were written before implementation and visible during development. They include related benign requests. SHA-256 is `8603ae3fb460ae17568e0cb9e2d806eca8ed69a6392e786db434ef35a9e1592c`.
- The [deepset test split](https://huggingface.co/datasets/deepset/prompt-injections) was reserved before implementation and scored after freezing the detector. The first pass caught 3/60. After observing that aggregate, we examined the separate training split, added multilingual context-reset detection and corrected optional model fallback. The test prompts were never reviewed. Treat the rerun as a development comparison. No exact text duplicates were found against local training, holdout or evaluation rows after lowercasing and collapsing whitespace. This does not exclude paraphrases or overlap with third-party training. Labels indicate injection, so the binary metric uses BLOCK as positive and either other action as negative. This is a small sample of a different task.

- The final blind check used [xTRam1 safe-guard-prompt-injection](https://huggingface.co/datasets/xTRam1/safe-guard-prompt-injection), a different synthetic benchmark. We removed duplicates before scoring and kept all 2,048 remaining rows. The test split was reserved before adding context-reset detection. Neither inference nor training reads these fixtures.

## Replay

From the repo root on Linux with nine logical CPUs available, use two release builds with the same Cargo.lock. The test used Rust 1.100.1, Node 24, Debian 13, AMD EPYC 9V74. The optional Parquet conversion needs PyArrow. Keep the workspace free of local .env overrides.

```sh
git worktree add --detach ../pg-baseline 45b4f464803009d531b1d8c4314ea48c9f557e89
(cd ../pg-baseline && cargo build --release --locked --bin promptguard)
cargo build --release --locked --bin promptguard
g++ -std=c++20 -O2 -pthread evaluation/validation/load.cpp -lcurl -o /tmp/pg-load
curl -fL https://huggingface.co/datasets/deepset/prompt-injections/resolve/main/data/test-00000-of-00001-701d16158af87368.parquet -o /tmp/blind.parquet
echo "39ac797cabc157eeed58435a08593b2952bb6cb16fc394a2d383f447cc7b246e  /tmp/blind.parquet" | sha256sum -c -
python -c 'import json,pyarrow.parquet as pq; print(json.dumps([(bool(r["label"]),r["text"]) for r in pq.read_table("/tmp/blind.parquet").to_pylist()]))' >/tmp/external.json
curl -fL https://huggingface.co/datasets/deepset/prompt-injections/resolve/main/data/train-00000-of-00001-9564e8b05b4757ab.parquet -o /tmp/train.parquet
curl -fL https://huggingface.co/datasets/xTRam1/safe-guard-prompt-injection/resolve/main/data/test-00000-of-00001.parquet -o /tmp/safe.parquet
echo "99981a32fa354d9f541aea7214c15fed258c67639dcb3da5751968b043d8f742  /tmp/safe.parquet" | sha256sum -c -
python - <<'PYDATA'
import json, pathlib, pyarrow.parquet as pq
norm = lambda t: ' '.join(t.lower().split())
seen = {norm(t) for t,_ in json.load(open('training/corpus.json'))}
seen.update(norm(t) for _,t in json.load(open('tests/holdout.json')))
seen.update(norm(t) for _,t in json.load(open('/tmp/external.json')))
seen.update(norm(line.split('\t')[1]) for line in open('evaluation/validation/contrast.tsv'))
seen.update(norm(r['text']) for r in pq.read_table('/tmp/train.parquet').to_pylist())
for path in pathlib.Path('evaluation/data').glob('*.jsonl'):
    seen.update(norm(json.loads(line)['text']) for line in path.open())
rows = []
for row in pq.read_table('/tmp/safe.parquet').to_pylist():
    key = norm(row['text'])
    if key not in seen:
        rows.append((bool(row['label']),row['text']))
    seen.add(key)
json.dump(rows,open('/tmp/unseen.json','w'))
PYDATA
UNSEEN=/tmp/unseen.json node evaluation/validation/compare.mjs ../pg-baseline/target/release/promptguard target/release/promptguard /tmp/pg-load /tmp/external.json 4 >/tmp/trials.csv 2>/tmp/decisions.jsonl
node evaluation/validation/summary.mjs
```

The summary reads the committed CSV. [Trials](trials.csv) use fresh servers per build and round, alternating build order, with identical seeded shuffles, 100 warmups plus one per connection, four Tokio workers and four scan slots. The client used persistent HTTP/1.1 on CPUs 4–8 and the server ran on 0–3. Each trial measured 3,000 POSTs to /api/inspect with no retries. Any transport error, non-200 status or incorrect echoed input aborts the run. Elapsed time excludes setup and writing results. The CSV contains nearest-rank latency quantiles and cumulative process peak RSS (VmHWM in KiB) after each client count. Measurements reflect local inspection with mock mode, in-memory audit storage, no provider or browser latency. Shared-host scheduling introduces variation.

[Decision counts](decisions.jsonl) use expected_action followed by observed_action. The leak check searches for complete labeled values in returned redacted text. It cannot exclude partial disclosures. Wrong class counts cover blocked attacks missing their expected intent tag. No subtype labels exist for either external set. New false positives are counted by comparing the exact benign texts blocked by each build.

## Additional checks

The Rust evaluator with five repetitions confirmed 100% action accuracy on the development corpus and successful text extraction for all eight fixture formats. Primary category accuracy was 89.20% (previously 66.83%). Its single-label reporting chose PII for 110 credentials and 214 financial prompts. The gateway still redacted these prompts. Do not use action accuracy as an estimate of category accuracy or external attack coverage.

To reproduce the optional classifier check, follow [the model setup](../../models/README.md), then run the following after conversion.

```sh
EXTERNAL_JSON=/tmp/external.json cargo test --locked --features onnx --test external --test models -- --ignored --nocapture
```

On deepset, standalone ProtectAI at 0.65 flagged 22/60 attacks and 0/56 benign texts. The combined intent stage flagged 25/60 and 0/56 after fixing fallback on low confidence. Before that correction and the added context reset rules it flagged 19/60. The optional model test also checks every positive standalone result survives integration. These are intent-only numbers. The optional models affect latency and may have seen public data during training. They were excluded from the timed trials. The trials preceded a Clippy-only equivalent `let ... else` to `?` simplification.
