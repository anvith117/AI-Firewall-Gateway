# Audit data

In the [production profile](DEPLOYMENT.md), original logging is forbidden. SQLite and the optional journal omit prompt previews, supplied user identifiers, IP addresses and snippets. Prior rows remain unchanged. The following defaults apply to local mode.

## Local mode

The chat routes record request ID, UTC time, client IP, user ID, policy action, status, latency, detection types, offsets and scores in SQLite. By default, new rows use a fixed marker for the original prompt and a maximum of 120 characters from the policy output for the preview. An allowed prompt can appear in this preview. Detectors can miss sensitive values. Treat the database as confidential. Existing rows from previous versions may contain full prompts and raw matches.

Inspection responses can include input text, snippets and sanitized files. The inspection endpoint does not create audit rows. The browser sends the prompt and selected attachments to the gateway. Live provider mode sends approved or sanitized messages to the configured provider. Enabling live unprotected demo mode explicitly bypasses inspection for that demonstration.

The dashboard and audit API have no built-in authentication. Keep the default loopback binding and restrict filesystem access. There is no automatic retention schedule. Manage deletion and backups according to your deployment's policy. Generated logs, local environment settings and raw evaluation output are excluded from source control.

## Optional audit compatibility

Set `AUDIT_LOG_FILE` to an absolute file path to append JSON lines. Set `AUDIT_STORE_ORIGINALS=true` only if you intend to retain the complete prompt, detection snippets and full policy output. This affects SQLite and the optional file, including blocked prompts. It can expose passwords and other sensitive information to anyone able to read the dashboard, audit API or files. The gateway never recovers content previously discarded. Turning the option off does not remove existing originals. Search queries may themselves contain sensitive strings and appear in HTTP access logs.

For streamed completions the recorded latency measures the interval to the upstream response headers. Downstream disconnections after that point do not change the initial audit row.
