# PromptGuard for Rust

This branch ports the gateway from [feat/chrome_extension at a7c32bc](https://github.com/anvith117/AI-Firewall-Gateway/tree/a7c32bc03f824c921fcd4d5e6bbba7f98e1c8e34). The Axum server handles detection, attachment processing, policy, provider requests, SQLite auditing and the dashboard API. The Chrome worker runs inspection requests and validates responses in Rust compiled to WebAssembly. JavaScript handles Chrome events, page interception, UI and DOM updates.

## Start locally

Use stable Rust with Cargo and a C compiler for bundled SQLite. The tested toolchain was Rust 1.100.1 on Linux. Windows users can use WSL or a native Rust toolchain with the Visual Studio C++ build tools. For PDF and image inspection, put Poppler's `pdftotext` and `pdftoppm` and Tesseract with English data on PATH. On Ubuntu or WSL these are provided by `poppler-utils` and `tesseract-ocr`. Missing tools cause affected attachments to be held back.

```sh
git clone --branch rust --single-branch https://github.com/anvith117/AI-Firewall-Gateway.git
cd AI-Firewall-Gateway
cargo run --release --locked
```

Open [chat](http://localhost:8000/chat), the [audit dashboard](http://localhost:8000/dashboard) or the [demo](http://localhost:8000/demo). The default server listens on loopback. Mock mode keeps provider requests local. No Python runtime or separate dashboard service is needed.

In Chrome, open `chrome://extensions`, enable Developer mode, choose **Load unpacked** and select the **extension** folder. Reload existing tabs for ChatGPT, Claude, Gemini, Mistral, Groq or Cohere. The packaged worker uses `http://localhost:8000`. The extension includes its compiled Wasm and loader.

**Evaluation limitation.** With the bundled classifier, the gateway blocked 421 of 1,050 synthetic adversarial prompts. Review [the full breakdown](evaluation/README.md) before relying on it. Use synthetic data for demos.

## Interface

| Route | Behavior |
| --- | --- |
| GET /health | Gateway status |
| POST /api/inspect | Inspect a prompt and optional attachments locally. Returns a verdict, per-stage matches and sanitized copies where available. |
| POST /v1/chat/completions | Non-streaming OpenAI-style messages. Blocked requests return HTTP 403. Other responses include promptguard_meta. |
| POST /api/chat | Chat UI response with security analysis and a blocked flag |
| GET /api/audit-logs | SQLite records filtered by action, search and limit from 1 to 500 |
| GET /api/analytics | Action totals and detection counts by stage |
| POST /api/demo/unprotected | Local simulation by default. Explicit live mode sends uninspected user text. |

```sh
curl http://localhost:8000/api/inspect -H 'Content-Type: application/json' -d '{"prompt":"Send updates to alex@example.org"}'
```

Attach files in `attachments` on an inspection or a chat message. Each item carries `filename`, `content_base64` (raw base64 or a data URI), and optional `mime_type`. Chat also accepts inline OpenAI image URLs containing data URIs, Anthropic base64 source blocks and Gemini inline data. Remote references are blocked. Messages are rebuilt from inspected content. Streaming, tool calls and arbitrary passthrough fields are outside this interface.

## Configuration

The gateway reads environment variables and an optional local `.env`. Keep keys outside Git.

| Setting | Default or use |
| --- | --- |
| HOST, PORT | 127.0.0.1 and 8000 |
| MOCK_LLM_MODE | true. Set false for real forwarding. Hosted providers without a key fall back to mock responses. |
| LLM_PROVIDER | openai. A request may select openai, anthropic, gemini, groq, mistral, cohere or custom. |
| Provider key | OPENAI_API_KEY, ANTHROPIC_API_KEY, GEMINI_API_KEY, GROQ_API_KEY, MISTRAL_API_KEY, COHERE_API_KEY or CUSTOM_API_KEY |
| CUSTOM_LLM_URL | http://localhost:11434/v1/chat/completions. A custom server can be used without a key. |
| UPSTREAM_LLM_URL | Optional trusted override for all providers. Gemini appends its model path. |
| ENABLE_STAGE_1_PII, ENABLE_STAGE_2_CREDENTIALS, ENABLE_STAGE_3_FINANCIAL, ENABLE_STAGE_4_INTENT | All true. Disabling a stage removes its protection. |
| ENABLE_MEDIA_SCANNING, MAX_ATTACHMENT_SIZE_MB | true and 10 per file. Disabling media inspection blocks requests carrying files. |
| INTENT_MODEL_CONFIDENCE_THRESHOLD | 0.65 |
| AUDIT_DB_PATH | logs/audit.db, or set LOGS_DIR to change the directory |
| ENABLE_LIVE_UNPROTECTED_DEMO | false. Leave off to prevent an unfiltered external request from the demo. |

The detector uses a local residual neural network, regex rules, credential entropy checks, Luhn and IBAN validation. A critical finding, flagged intent or media failure blocks forwarding. Other findings cause redaction. Inputs without findings pass through. See [model provenance and optional local ONNX setup](models/README.md).

## Attachment behavior

Text files are sanitized as UTF-8. For flagged PDFs, DOCX and XLSX files the gateway generates a new document from sanitized text. This loses layout, metadata, images, formulas and sheet structure. The PDF writer uses an ASCII font. Flagged images are returned as PNG with entire affected OCR lines covered. PPTX and ODT text can be inspected, but flagged versions are blocked because no replacement writer is provided. OCR and document extraction can miss embedded content. See [limitations](docs/THREAT_MODEL.md) and [audit handling](docs/PRIVACY_AND_LOGGING.md).

## Test and rebuild

Run from the repository root with Node 22+ and the media utilities available.

```sh
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --release --locked -- --include-ignored
node --test tests/*.js
cargo run --release --locked --bin evaluate -- 5
```

The HTTP suite launches a local capture server and exercises all seven provider adapters with synthetic responses. To run the additional worker-to-gateway test, start a default gateway and set `PROMPTGUARD_LIVE_TEST=1` before running the Node tests. These tests use a simulated Chrome messaging API. Check real sites separately using [the browser test sheet](evaluation/extension_e2e_template.csv).

Rebuild the included browser artifacts after editing `browser/src/lib.rs`. Use a POSIX shell, including Git Bash or WSL.

```sh
rustup target add wasm32-unknown-unknown
cargo install wasm-bindgen-cli --version 0.2.130 --locked
sh browser/build.sh
```
