# Synthetic datasets

The large evaluation set contains 600 benign, 450 personal information, 450 credential, 450 financial and 1,050 adversarial examples across six intent classes. The smaller set contains 42 examples. Each JSONL record supplies id, split, label, expected_action and text, with optional sensitive_spans. Both datasets are in [data](../data). See the [evaluation guide](../README.md) for the Rust generator and runner.
