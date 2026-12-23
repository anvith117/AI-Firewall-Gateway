# Threat model

PromptGuard is a local inspection gateway for text and supported attachments submitted through its protected routes. The browser extension covers the composers and outbound requests it recognizes on sites listed in its manifest. Other clients can access providers directly. Site changes and unsupported submission paths can bypass the extension.

- The protected chat endpoints reconstruct outgoing messages from inspected text and media. Critical or intent findings prevent a provider call. Unsupported, unreadable or oversized attachments and ambiguous duplicate filenames block the request.
- The optional unprotected demo intentionally bypasses this policy. It defaults to a local simulation. Use synthetic prompts.
- The gateway trusts its operator, local model exports and configured upstream URLs. It listens on loopback by default and has no authentication, rate limiting or TLS termination. Restrict access to the gateway and SQLite database. Only health and inspection have permissive cross-origin access.
- Rules and learned classifiers can miss sensitive values, obfuscated requests and unfamiliar languages. See the [measured false negatives](../evaluation/README.md). A successful extraction does not certify that a file is safe. OCR may miss text. Image inspection covers a decoded frame. PDF OCR is a fallback for pages without extracted text. Office extraction focuses on supported XML content. Hidden layers, embedded objects, formulas, metadata and mixed text/image pages may escape inspection.
- The gateway uses local Poppler, MuPDF and Tesseract processes for PDF extraction and OCR. Run these with limited privileges. Upload size limits, timeouts and concurrency bounds reduce resource exposure but do not provide process isolation.
