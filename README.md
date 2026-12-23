# PromptGuard for Rust

This branch ports the gateway from [feat/chrome_extension at a7c32bc](https://github.com/anvith117/AI-Firewall-Gateway/tree/a7c32bc03f824c921fcd4d5e6bbba7f98e1c8e34). The Axum server handles detection, attachment processing, policy, provider requests, SQLite auditing and the dashboard API. The Chrome worker runs inspection requests and validates responses in Rust compiled to WebAssembly. JavaScript handles Chrome events, page interception, UI and DOM updates.

## Private deployment

Use the [authenticated deployment guide](docs/DEPLOYMENT.md) for the non-root container, separate service and administrative credentials, inspection-only mode, forwarding restrictions and operational limits. The local demo below is unauthenticated. Only the authenticated profile may bind outside loopback.

## Start locally

Use stable Rust with Cargo and a C compiler for bundled SQLite. The tested toolchain was Rust 1.100.1 on Linux. Windows users can use WSL or a native Rust toolchain with the Visual Studio C++ build tools. For PDF and image inspection, put Poppler's `pdftotext` and `pdftoppm`, MuPDF's `mutool` and Tesseract with English data on PATH. Install `poppler-utils mupdf-tools tesseract-ocr` on Debian or Ubuntu, including WSL. PDF redaction was tested with MuPDF 1.25.1. Missing tools cause affected attachments to be held back.

```sh
git clone --branch rust --single-branch https://github.com/anvith117/AI-Firewall-Gateway.git
cd AI-Firewall-Gateway
cargo run --release --locked
```

Open [chat](http://localhost:8000/chat), the [audit dashboard](http://localhost:8000/dashboard) or the [demo](http://localhost:8000/demo). The default server listens on loopback. Mock mode keeps provider requests local. No Python runtime or separate dashboard service is needed.

In Chrome, open `chrome://extensions`, enable Developer mode, choose **Load unpacked** and select the **extension** folder. Reload existing tabs for ChatGPT, Claude, Gemini, Mistral, Groq or Cohere. The packaged worker uses `http://localhost:8000`. The extension includes its compiled Wasm and loader.

**Evaluation limitation.** The default detector blocked all 1,050 repository attacks after development on that corpus. On 648 fresh Safe-Guard attacks it blocked 173, missing 475. Review [the independent checks and raw trials](evaluation/validation/README.md) before relying on it. Treat model output as untrusted and enforce access controls downstream. Use synthetic data for demos.

See the [file-by-file migration audit](docs/PYTHON_PARITY.md), [verification results](evaluation/README.md) and [model setup](models/README.md).

## Interface

| Route | Behavior |
| --- | --- |
| GET /docs, /redoc, /openapi.json | Swagger UI, ReDoc and local OpenAPI schema. The two interactive views load integrity-pinned assets from jsDelivr. |
| GET /dashboard | Policy distribution, stage chart, searchable audit records, comparisons and sandbox presets |
| GET /health | Gateway status |
| POST /api/inspect | Inspect a prompt and optional attachments locally. Returns a verdict, per-stage matches and sanitized copies where available. |
| POST /v1/chat/completions | OpenAI-style chat. Blocks return HTTP 403. JSON responses include promptguard_meta. With stream=true, compatible providers stream SSE and buffered providers emit a single delta plus a stop event. |
| POST /api/chat | Chat UI response with security analysis and a blocked flag |
| GET /api/audit-logs | SQLite records filtered by action, search and limit from 1 to 500 |
| GET /api/analytics | Action totals and detection counts by stage |
| POST /api/demo/unprotected | Local simulation by default. Explicit live mode sends uninspected user text. |

```sh
curl http://localhost:8000/api/inspect -H 'Content-Type: application/json' -d '{"prompt":"Send updates to alex@example.org"}'
```

Attach files in `attachments` on an inspection or a chat message. Each item carries `filename`, `content_base64` (raw base64 or a data URI), and optional `mime_type`. Chat also accepts inline OpenAI image URLs containing data URIs, Anthropic base64 source blocks and Gemini inline data. Remote references are blocked. Messages are rebuilt from inspected content. Tool calls and arbitrary passthrough fields are outside this interface.

## Configuration

The gateway reads environment variables and an optional local `.env`. Keep keys outside Git.

| Setting | Default or use |
| --- | --- |
| SCAN_CONCURRENCY | 4 concurrent scans. Range 1–128. Excess work waits in FIFO order. |
| SCAN_QUEUE_TIMEOUT_SECS | 30 seconds. Range 1–600. Expired waits return 503 without forwarding. |
| AUDIT_STORE_ORIGINALS | false. Explicitly enabling it stores sensitive prompts and matches. |
| AUDIT_LOG_FILE | Optional JSON lines file alongside SQLite. See the [privacy notes](docs/PRIVACY_AND_LOGGING.md). |
| HOST, PORT | 127.0.0.1 and 8000 |
| MOCK_LLM_MODE | true. Set false for real forwarding. Hosted providers without a key fall back to mock responses. |
| LLM_PROVIDER | openai. A request may select openai, anthropic, gemini, groq, mistral, cohere or custom. Unrecognized names fall back to the configured default. |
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

UTF-8 and BOM-marked UTF-16 text is sanitized to UTF-8. The Office writer edits text inside DOCX, XLSX, PPTX and ODT packages. It keeps unaffected runs, tables, worksheet boundaries, formulas and styles. A sensitive numeric or formula cell becomes a text placeholder. The writer checks for residual findings and withholds files it cannot sanitize.

PDF processing preserves the page tree. MuPDF removes matching content and adds placeholder labels where they fit. If a match cannot be positioned, its page is blanked. Image OCR masks affected lines in PNG output. Embedded objects, hidden metadata, mixed text and image pages and OCR errors can still leave sensitive material. Review sanitized copies before sharing them. See the [threat model](docs/THREAT_MODEL.md).

## Test and rebuild

Run from the repository root with Node 22+ and the media utilities available.

```sh
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --release --locked -- --include-ignored
node --test tests/*.js
cargo run --release --locked --bin evaluate -- 5
```

The [Chrome workflow](.github/workflows/chrome.yml) runs the packaged extension in Chrome for Testing with six locally intercepted site fixtures. It also checks the popup status, gateway verdicts and dashboard. The HTTP suite launches a local capture server and exercises all seven provider adapters with synthetic responses. To run the additional worker-to-gateway test, start a default gateway and set `PROMPTGUARD_LIVE_TEST=1` before running the Node tests. These tests use a simulated Chrome messaging API. Check real sites separately using [the browser test sheet](evaluation/extension_e2e_template.csv).

Rebuild the included browser artifacts after editing `browser/src/lib.rs`. Use a POSIX shell, including Git Bash or WSL.

```sh
rustup target add wasm32-unknown-unknown
cargo install wasm-bindgen-cli --version 0.2.130 --locked
sh browser/build.sh
```
