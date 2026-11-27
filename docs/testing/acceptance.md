# Acceptance checks

## Portable core and CLI

Run formatting, static analysis, all tests, race tests where supported, and release builds. Execute the release CLI against the example, an invalid config and a full simulated timeline. Read the emitted NDJSON as an independent consumer. Use a temporary state directory. Assert outcomes and evidence.

| Case | Expected result |
| --- | --- |
| Cold start, disabled condition, each failed condition, all pass | Closed until every enabled condition passes. Disabled predicates are ignored. Zero enabled predicates is a config error. |
| Invalid reload, stale success, wrong generation, duplicate or out-of-order events | Last managed identity set stays protected. Stale results cannot extend a permit. |
| Route move, tunnel flap, wake, clock or zone change | Stale evidence is invalidated. DST or a wall-clock change cannot extend the lease. |
| IPv4/IPv6 CIDR mismatch, malformed IP, wrong family, empty applicable allowlist | Affected family remains closed. An IPv4 match cannot cover IPv6. |
| Per-profile retries, fallback, exhaustion, new configuration during retry | One active attempt, ordered fallback, capped pause and cancellation of obsolete attempts. |
| Empty app list, unmanaged app, helper entry, unknown identity | Capability and ambiguity are reported. Test the evaluator's contract without inventing native attribution. |
| Bad schema version, duplicate keys, unknown keys, bad CIDRs and zones | Actionable validation error. No live operations. |
| Log append, malformed line, rotation, symlink, disk-full or queue pressure | Bounded paths, clear errors/counters, restrictive file access and stable gate decisions. |
| Owned probe, loopback receiver and one closed simulated run | Synthetic trace remains distinguishable from native evidence. Confirm marker receipt only where intended. |

## macOS native release gate

Use a signed build of the actual release commit on an owner-authorized Apple Silicon Mac. Record the OS version, extension version, test config revision, probe server observations, expected and actual outcomes, and redacted decision logs. Run both a managed probe and an unmanaged control. Use an owned remote receiver and observe physical-interface traffic as appropriate. Establish a working positive control before treating missing traffic as evidence. Account for the encrypted outer VPN transport separately from managed payload traffic.

| Case | Passing evidence |
| --- | --- |
| First enable, cold start, boot, logout/login, enroll a running app | No bypass after the promised enforcement boundary. Document gaps before approval, during enrollment or before login. |
| Wrong VPN, wrong egress, IP probe timeout, wrong zone, provider crash | No managed external traffic on covered paths. Report any OS behavior that prevents this guarantee. |
| Both conditions and allowlist match | The managed marker arrives through the approved tunnel, with the approved egress IP. |
| VPN drops, Wi-Fi changes, reconnect, failover, sleep/wake | No direct egress. Existing TCP, streaming and UDP flows lose permission. Valid recovery requires fresh evidence. |
| Tunnelblick session/profile confusion, split routes, multiple interfaces, refreshed VPN IP | Wrong paths remain blocked. Confirm unrelated traffic keeps its documented policy. |
| IPv4 and IPv6, direct-IP TCP, DNS, DoH where used, UDP and QUIC | No corresponding managed marker or DNS leak while closed. Recheck by family while open. |
| Sidecar helper, spawned command, browser delegation, shared services, pre-existing sockets | Attribute or contain deliberately. Record unsupported coverage and mark the run incomplete if promised isolation is unproven. |
| Slow logger, denied writes, full disk, stalled consumer | Forwarding decision remains correct. Operator can see the fault and recover. |
| Capture disabled, capture enabled, expiry, size cap | Default output is metadata only. Eligible local sample is bounded. Closed gate remains closed throughout. |
| Mismatched or absent signing entitlements, permission revoked, explicit uninstall | Status remains truthful. Document how to recover transparently with native approvals. |

Report each result as **pass**, **fail**, **not run**, or **unsupported**, with the build SHA and corresponding evidence. A GitHub-hosted build proves at most compilation unless the required native approval and live fixtures are present. Network filtering tests use only owner-controlled test destinations unless expressly authorized.
