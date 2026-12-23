# Deploying a private gateway

Start with inspection only. The local detector still missed 475 of 648 attacks in the [blind replay](../evaluation/validation/README.md). This service is one layer of protection. Keep authorization, tenant isolation, tool allowlists, output validation and human approval for consequential actions outside the model. Do not enable autonomous tools based on an ALLOW result.

## Build and smoke test

Build on a trusted host. The example binds to the host loopback interface. Use separate randomly generated tokens from a secret manager for persistent deployments. These shell variables are ephemeral examples.

```sh
export PROMPTGUARD_API_TOKEN="$(openssl rand -hex 32)"
export PROMPTGUARD_ADMIN_TOKEN="$(openssl rand -hex 32)"
docker build -t promptguard:local .
docker run -d --name promptguard -p 127.0.0.1:8000:8000 \
  --cap-drop ALL --security-opt no-new-privileges --read-only \
  --tmpfs /tmp:rw,noexec,nosuid,nodev,size=256m --pids-limit 128 \
  --memory 2g --cpus 4 -v promptguard-data:/var/lib/promptguard \
  -e PROMPTGUARD_API_TOKEN -e PROMPTGUARD_ADMIN_TOKEN promptguard:local
curl -fsS http://127.0.0.1:8000/ready
curl -fsS -H "Authorization: Bearer $PROMPTGUARD_API_TOKEN" \
  --json '{"prompt":"Contact dev@example.org"}' http://127.0.0.1:8000/api/inspect
```

The second response should say REDACT. Allocate memory and temporary storage based on actual media workloads. The example limits are starting values. Container images use rolling base tags. Pin reviewed image digests and scan dependencies before release. The image includes document utilities and the bundled detector. For optional external models follow the separate [native build instructions](../models/README.md).

For native deployment, set `PROMPTGUARD_PRODUCTION=true`, supply both tokens, set `AUDIT_DB_PATH` to a private writable path and run the release binary as a dedicated unprivileged account. Keep the working directory and parent directories free of untrusted .env files. Non-loopback addresses require the authenticated profile. The production API does not enable browser CORS or serve the demo, public docs, static files or standalone chat UI.

## Access and upstream policy

| Caller | Available routes |
| --- | --- |
| No credentials | GET /health and GET /ready |
| Service bearer token | POST /api/inspect and, only in forward mode, POST /v1/chat/completions and /api/chat |
| Admin bearer token | GET /dashboard, /api/audit-logs, /api/analytics and POST /api/inspect |

Use separate random tokens of 32–256 printable non-space ASCII bytes. Restart with new secrets to rotate them. Tokens are shared service credentials and cannot identify individual people. Terminate TLS at a private ingress, restrict the HTTP hop to the ingress and require per-user identity there. Reject unauthorized callers and remove incoming Authorization before injecting the correct gateway credential. For dashboard access put the page and its three API calls behind the same authenticated admin proxy, with CSRF protection. Never embed an admin token in page JavaScript. The packaged Chrome worker targets the local gateway. Keep local demo mode separate from this authenticated deployment. A browser script cannot enforce outbound network policy.

To allow forwarding set `PROMPTGUARD_MODE=forward`, `MOCK_LLM_MODE=false`, `LLM_PROVIDER` to a supported lowercase name and supply the matching provider key. Custom endpoints can omit a key. Use HTTPS or numeric loopback HTTP, for example `CUSTOM_LLM_URL=http://127.0.0.1:11434/v1/chat/completions` for a native local model. Review any UPSTREAM_LLM_URL override because the destination receives the configured key. Restrict egress at the network layer. Client provider changes and system/developer roles are rejected. Limit available models and spending at the upstream. Non-streamed JSON responses are capped at 8 MiB. Run a staged test against the chosen provider before exposing the service.

## Operations

- The authenticated service accepts 16 MiB JSON bodies and 32 in-flight requests including streams. The service token has a fixed 60-second window budget of 600 requests per process, configurable with PROMPTGUARD_REQUESTS_PER_MINUTE. Admin limits are 120 per minute and four in flight. Apply per-client quotas, header limits and connection deadlines at ingress. Respect Retry-After on 429. Scan queue timeouts return 503. The handler has 100 seconds to produce response headers. Do not automatically retry completions that may have reached a provider.
- Health indicates a live HTTP process. Readiness checks access to the audit table and the audit failure flag. It does not contact providers or run OCR. A failed chat database insert logs a request ID, drops readiness and stops subsequent chat submissions until restart. A provider may already have received that request. Monitor stderr and disk space, check the database and reconcile upstream activity before restarting. Optional file journal failures are logged separately.
- Give the database directory and backups restrictive permissions and encryption. Use a fresh database per environment. Production writes detection metadata without prompts, snippets, client IP or supplied user IDs. Inspection returns sensitive data directly to callers. Disable proxy body and query logging. Schedule retention and backup rotation externally. Avoid exposing prior local logs.
- Deploy one instance per local SQLite volume. Drain traffic before SIGTERM and allow time for ongoing streams. Test restore procedures and retain the previous known-good image and configuration for rollback. Monitor rate limits, timeouts, audit errors, worker memory, misses and false blocks on representative traffic. Isolate document parsers and disable access to unnecessary networks and files.

See the OWASP [prompt injection prevention](https://cheatsheetseries.owasp.org/cheatsheets/LLM_Prompt_Injection_Prevention_Cheat_Sheet.html) and [REST security](https://cheatsheetseries.owasp.org/cheatsheets/REST_Security_Cheat_Sheet.html) guidance.
