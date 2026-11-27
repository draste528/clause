# Diagnostics and capture

## CLI contract

| Command | Intended behavior |
| --- | --- |
| `clause config validate --file PATH` | Validate version and structure, emit actionable errors. |
| `clause simulate --config PATH --scenario PATH` | Run a deterministic offline scenario. Mark every event as simulated. |
| `clause status [--json]` | Report adapter capabilities, enforcement state, policy revision, evidence age, and pending or blocking conditions. An absent adapter is unarmed. |
| `clause logs [--follow] [--level LEVEL]` | Read the decision log by default. Keep log storage available directly as files. |
| `clause capture start/stop/status` | Future native task. Explicit scope and bounds. Controlled fixtures first. |

Use stdout for requested data and stderr for diagnostics and actionable errors. Document exit codes. A policy denial is an expected result in a successfully executed simulation and is expressed in the result, not mistaken for an execution failure.

## File layout and structure

The first task accepts a local `--state-dir`. Installed per-user paths may use `~/Library/Logs/clause` on macOS and XDG state on Linux. Keep privileged state and user-facing exports separate. Require owner-only directories and files on POSIX, an explicit ACL on Windows, and safe file creation. Do not follow symlinks or trust user-controlled paths from privileged processes. Use atomic replacement for policy, strict schemas, deserialization limits and safe permissions.

| File | Contents |
| --- | --- |
| `decisions.ndjson` | Start/stop, config validation and revision, filter health, condition changes, approved profile attempts, network generation changes, probe result, and recoveries. |
| `blocked-flows.ndjson` | Local metadata about blocked attempts: flow ID, protocol, family, address and port where available, identity and attribution confidence, rule result, timing, and byte count when known. |
| `capture/<session-id>/manifest.json` | Capture scope, mode, transport, truncation, byte availability, IDs, limits and file references. |
| `capture/<session-id>/samples/` | Explicitly sampled bytes from controlled flows. Raw encrypted transport samples and application request records have distinct format tags. |

All event records have schema version, wall timestamp in UTC, run ID, component, mode, event, severity and stable reason. Where applicable include policy revision, generation, condition ID, flow ID, app identity, backend capability and evidence age in milliseconds. Use structured error codes and concise context. Unknown fields such as destination or byte count remain absent or null. Emit deliberate counters for dropped log events and cap per-flow diagnostics in busy periods. Only redacted summaries are eligible for export or support. Exclude passwords, Authorization and Cookie headers, tokens, query strings, Keychain values, private keys and copies of user config. Scrub terminal control sequences and untrusted strings from human-readable output.

Use a bounded asynchronous queue off the verdict path. Start with 10 MiB per active log and three rotated files with a seven-day maximum retention period. Keep a capture session to one explicitly selected controlled target, 60 seconds, 64 KiB per flow and 10 MiB total by default. Limits take effect before allocation or writing. On exhaustion, pause capture, report the reason and continue network enforcement. Do not treat a log write failure as an allow or perform blocking disk I/O for each packet. No automatic log upload. Logs and dumps must be easy to inspect and safe to redact before being shared.

## What a blocked-flow dump can contain

Dropping a socket at creation may prevent the client from producing any message bytes. Record this as `payload_unavailable` and keep the attempt metadata. Some clients wait for a TCP or TLS handshake before they write. A platform adapter may observe bounded bytes already delivered while still forwarding zero upstream bytes. Record transport framing and whether the data is encrypted or truncated. Never label TLS or QUIC traffic as decoded HTTP. IP packet captures likewise do not guarantee access to bytes blocked before they reach an interface.

For readable HTTP requests, start with a repository-owned fixture and an explicit loopback capture proxy that receives the complete request locally with egress disabled. HTTPS application-layer capture is a later, opt-in test mode for compatible clients using an explicitly approved test trust configuration. Certificate pinning, independent proxy stacks and delegated connections can prevent capture. Do not install a global CA, bypass pinning, collect credentials or auto-replay HTTP requests. Reopening the gate permits new flows, including client-generated retries. Treat request archives and flow diagnostics as different data types.

## Triage

Correlate `run_id`, policy revision and network generation. Start with the first failed or unknown condition. Compare the flow ID with the selected identity and verdict. Resolve mismatches using the controlled probe and the external observation point. For a candidate report, include build SHA, OS version, VPN profile alias, scenario, minimal redacted log excerpts, and whether payload bytes were available. Keep raw captures on the test machine unless their export is explicitly authorized.
