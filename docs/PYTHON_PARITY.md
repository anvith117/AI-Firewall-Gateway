# Python migration audit

Reference tree [a7c32bc](https://github.com/anvith117/AI-Firewall-Gateway/tree/a7c32bc03f824c921fcd4d5e6bbba7f98e1c8e34) on feat/chrome_extension. The table accounts for all 34 removed Python files. Each entry describes the behavior in this branch. Python-specific packaging, training and framework behavior are identified separately from the gateway API.

| Original file | Rust branch equivalent and checks |
| --- | --- |
| app/compliance/__init__.py | Empty package marker. The module is exported in src/lib.rs. |
| app/compliance/audit.py | src/audit.rs preserves the SQLite column layout, action and text filters, request details and stage totals. Full original text and the JSON lines journal are opt-in. |
| app/config.py | src/main.rs, src/provider.rs and src/onnx.rs read environment variables and .env. Provider selection, URLs, keys, model defaults, thresholds, stage and media switches remain. Deployment differences are below. |
| app/dashboard/streamlit_app.py | app/static/dashboard.html serves decision totals, chart, stage counts, audit explorer, request comparison and five interactive sandbox examples. |
| app/detectors/__init__.py | Package marker replaced by Rust modules. |
| app/detectors/credential_gliner.py | src/onnx.rs runs the 15 credential labels and 0.45 threshold with GLiNER. tests/models.rs checks real spans. |
| app/detectors/credentials.py | models/rules.json and src/detect.rs contain named rules, entropy, character diversity, hex and base64 scoring, assignment and bare-token passes. Added password, token and access-key assignments. |
| app/detectors/financial.py | src/detect.rs and models/rules.json retain financial patterns, Luhn, surrounding payment context and IBAN mod 97. |
| app/detectors/intent.py | src/detect.rs stage 4 wraps the local and optional external classifiers. |
| app/detectors/intent_transformer.py | src/intent.rs, models/intent.json and models/intent.f32 implement the original local classifier, signals, fallback rules, probabilities and salient spans. training/ contains all 156 training examples and a standalone Rust trainer. src/onnx.rs supplements the local classifier. |
| app/detectors/media_extractor.py | src/media/ covers image OCR, PDF text and OCR fallback, Office text, UTF-8 and BOM-marked UTF-16. The Office writer preserves package parts, runs and cell addresses. MuPDF applies actual PDF redactions. |
| app/detectors/pii.py | models/rules.json and src/detect.rs include the PII rules plus identity fields, postal localities and street addresses. |
| app/detectors/pipeline.py | src/pipeline.rs and src/detect.rs retain individual stage results, timing, severity, source attribution, extraction counts and fail-closed media checks. |
| app/detectors/preprocessor.py | src/intent.rs inspects readable decoded base64 fragments for intent. |
| app/logger.py | The Python re-export is replaced by the public audit module. |
| app/main.py | src/main.rs serves the gateway, health, chat, demo, dashboard, static assets, OpenAPI, Swagger UI and ReDoc. |
| app/models.py | src/pipeline.rs, src/media/mod.rs, src/detect.rs and src/audit.rs define the Serde input types and output fields. Optional inspection user metadata is ignored as inspection creates no audit row. |
| app/policy/__init__.py | Empty package marker. |
| app/policy/engine.py | src/detect.rs merges overlaps and applies placeholders. src/pipeline.rs enforces critical and intent precedence, reasons, blocked output and media handling. |
| app/routes.py | src/main.rs provides both chat routes, inspection, analytics, audit queries and demo. Swagger and ReDoc use the adapted source schema. |
| app/services/media_redaction.py | src/pipeline.rs and src/media/ normalize inline formats and reconstruct outgoing content solely from inspected text, cleaned images and document extracts. |
| app/services/proxy.py | src/provider.rs and src/main.rs support seven providers, default selection, explicit URL overrides, normalized responses, mock mode, blocked responses, metadata and streaming. |
| conftest.py | The original path setup is unnecessary with Cargo integration tests. |
| evaluation/generate_large_dataset.py | src/bin/generate.rs and evaluation/templates.json reproduce every generated corpus row. |
| evaluation/run_evaluation.py | src/bin/evaluate.rs supports positional repetitions or --repetitions, latency, per-class and policy metrics, span matching, strict residual checks, and the eight checked-in fixtures. |
| evaluation/runners/__init__.py | Empty package marker. |
| tests/integration/__init__.py | Empty package marker. |
| tests/integration/test_upstream_enforcement.py | tests/http.rs captures real loopback requests and verifies allow, block, redaction, provider headers and streaming behavior. |
| tests/intent_holdout_cases.py | tests/holdout.json retains all 37 examples. |
| tests/test_evaluation_cases.py | tests/regression.json and tests/regression.rs check original prompts and required placeholders. |
| tests/test_gateway.py | tests/http.rs and tests/regression.rs cover HTTP routes, policy decisions and detector integration. |
| tests/test_intent_model.py | src/intent.rs and tests/regression.rs check the holdout and all 3,000 reference labels. tests/models.rs covers external inference. |
| tests/test_media_redaction.py | tests/http.rs, tests/regression.rs and src/media/office.rs cover downloads, native parts, provider forwarding, split runs, styles and invalid inputs. |
| tests/test_policy_matrix.py | tests/regression.rs checks combined stages, critical precedence, placeholders and removal of original values. |

## Intentional differences and scope

- The default service binds to loopback. Cross-origin access is open on health and inspection only. A remote media reference blocks the request. The Python gateway omitted the reference and continued. The unprotected demo is simulated until its separate live flag is enabled.
- The Rust dashboard runs inside the gateway. The charts are HTML and CSS. The original Streamlit service, Plotly toolbar and framework-specific debug features are absent. Search covers saved fields. The privacy defaults limit what can be retrieved.
- The Python settings for default policy actions and supported extension strings did not drive its policy engine or media registry. Rust enforces the implemented rules and file types directly. The bundled classifier runs on CPU. GPU and Apple MPS paths are unverified. Model setup uses explicit local files, with an optional checksum-verified download step.
- The local intent classifier retains the original errors as well as its successes. Redaction coverage is measured on the project's synthetic prompts. Neither this corpus nor a successful smoke test guarantees that arbitrary user content is safe.
- Interoperability testing uses local provider responses. The real Chrome test uses intercepted fixture pages for all six sites. It does not sign in, send data to AI services, or certify the current live site layouts.
