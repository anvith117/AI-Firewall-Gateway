# Local audit data

The chat routes record request ID, UTC time, client IP, user ID, policy action, status, latency, detection types, offsets and scores in SQLite. New rows use a fixed marker for the original prompt and a maximum of 120 characters from the policy output for the preview. An allowed prompt can appear in this preview. Detectors can miss sensitive values. Treat the database as confidential. Existing rows from previous versions may contain full prompts and raw matches.

Inspection responses can include input text, snippets and sanitized files. The inspection endpoint does not create audit rows. The browser sends the prompt and selected attachments to the gateway. Live provider mode sends approved or sanitized messages to the configured provider. Enabling live unprotected demo mode explicitly bypasses inspection for that demonstration.

The dashboard and audit API have no built-in authentication. Keep the default loopback binding and restrict filesystem access. There is no automatic retention schedule. Manage deletion and backups according to your deployment's policy. Generated logs, local environment settings and raw evaluation output are excluded from source control.
