# Architecture

## Product contract

One policy has a list of managed application identities and a set of enabled conditions joined by AND. Unknown, stale, invalid and failed evidence deny access. The schema is versioned and at least one condition must be enabled. An empty application list manages nothing and is reported prominently. Unmanaged applications pass through the filter unchanged when they can be identified. An invalid reload retains the last accepted managed set and closes its gate until a valid policy is applied. An initial installation with no validated, recoverable managed set is reported as unarmed. Never silently replace a lost list with an empty policy.

Clause blocks outgoing network access before a managed flow can reach an external network. V1 drops blocked flows and records attempts. A controlled capture mode can observe selected data already supplied to the filter, with zero upstream bytes while closed. Opening the gate allows new connections and client-initiated retries. Operational traffic is not replayed. The CLI distinguishes **simulation**, **installed but unarmed**, **armed and closed**, **armed and open**, and **unsupported coverage**. A local CLI remains usable offline.

## Components and interfaces

| Component | Responsibility |
| --- | --- |
| Go CLI | Validate JSON policy, explain decisions, simulate, inspect status and read logs. Foundational commands use the standard library and work offline. |
| Go policy core | Pure condition evaluation, typed evidence, stable reason codes, evaluation tests and retry scheduling. Accept injected time and I/O in adapters. |
| Platform adapter | Own process identity, trusted observations and enforcement. Provide versioned status and capability reporting. macOS uses Swift and Network Extension. |
| Native privileged control | Own narrowly scoped changes, including optional system time-zone setting and extension activation. No arbitrary commands from policy or IPC. |
| Diagnostics | Versioned NDJSON for decisions and blocked attempts. Keep capture output isolated. |
| Controlled probe | Generate known flows and markers to verify verdicts, attribution, and observable egress. |

Keep Go out of the macOS per-flow path. Use a local, versioned contract for policy snapshots, evidence status and decision vectors, with native Swift enforcement. Put only transport types and semantics at the boundary. Prefer Apple's supported configuration or IPC mechanisms after validating provider sandbox restrictions. Do not read a config under the invoking user's home as privileged trusted state. Authorize mutating commands by peer identity, use restrictive file ownership, and validate all boundary input. Do not poll the UI or spawn a shell for each flow. Normalize identities, cache stable signing checks with proper invalidation, and keep policy decisions in memory. Bound caches, flush them on relevant process and policy changes, and measure throughput, p95 added setup latency, and CPU before claiming a performance benefit.

## State and conditions

- Use a monotonically increasing policy revision and a network or tunnel generation. Use local monotonic deadlines for expiry. Time-zone changes and wall-clock jumps do not extend evidence leases. Reconstruct leases from fresh evidence after process restart or wake.
- Publish a complete snapshot atomically. Each enabled condition has status and a reason. A valid permit is bound to the snapshot revision, selected tunnel generation and any relevant probe evidence. Reject delayed results from previous generations. Evaluate a newly added app against the active snapshot before treating it as managed and verify existing flows at the activation boundary.
- **VPN:** select an ordered list of approved Tunnelblick profiles. Confirm the intended profile/session, then map it to its current tunnel by observing the active session and actual routes. A generic `utun` device, a stale route or a successful AppleScript invocation is insufficient. Route changes, sleep, wake, endpoint changes and provider restart invalidate the permit pending revalidation.
- **Retries:** serialize connection attempts. On failure, retry the current profile up to its configured limit, then try the next approved profile. Use bounded timeouts and capped exponential backoff with jitter between cycles. Suppress duplicate attempts. Start over only when configured, or in response to a fresh recovery cycle. Cancel obsolete attempts after a policy change. Preserve ownership of unmanaged sessions. Credentials, OTP prompts and denied Automation permission have explicit status and never open the gate.
- **Public IP:** match the public egress IP seen by a configured trusted HTTPS probe against explicit IPv4 or IPv6 CIDRs. Probe through the selected tunnel with the relevant IP family, a short timeout, and certificate validation. Reject redirects and malformed, private or family-mismatched results. Bind each result to the tunnel generation and a short, configurable lease. A passing IPv4 probe does not authorize IPv6. The reference configuration explicitly blocks IPv6. An IP probe samples one egress path and cannot prove the route of other flows. If public-IP verification is enabled in this design, VPN verification is also required.
- **Time zone:** compare the current IANA zone against the configured ID independent of UTC offset or DST. Normalize supported aliases consistently. Observe system changes and verify the actual value after an optional privileged change. Report failure or external overrides and remain closed. A controlled drift/backoff policy prevents fighting automatic system time-zone updates.
- **Future conditions:** add typed, explicitly supported predicates through the same evidence contract. Reject unknown fields or condition types. Avoid arbitrary shell hooks, plug-ins and generic rules engines until a real condition requires a documented adapter.

## macOS enforcement and egress

1. Prototype a signed content-filter system extension with socket filtering. Use source application identity and creating-process metadata as macOS provides them. Match code-signing identity and team where available, with explicit helper entries. For unsigned test tools, design a separate well-scoped identity based on resolved executable path and file identity. Paths, process names, PIDs and ports alone are not stable identities. Test child execution, executable replacement, PID reuse, shared system services, and apps that use a browser or local relay.
2. Use the content filter to mediate managed flows independently of the UI or CLI. While open, retain revocable control over managed flows and verify that they close at the transition on the real OS. Audit both new and existing flows. If the extension cannot account for already-open flows at first install or enrollment, require the managed app to quit and relaunch before reporting armed coverage. On restart, expired or missing controller evidence must close an already armed gate. OS behavior when the extension itself crashes, unloads, or is manually disabled must be independently measured. Do not advertise boot-time or crash-proof enforcement without that proof.
3. Combine the app verdict with an enforceable VPN-only egress path. First spike a supported transparent relay for attributable TCP/UDP: claim supported managed flows and create upstream connections bound to the approved tunnel, with no fallback to a physical interface. Fail closed and invalidate relayed sockets when the tunnel changes. Prove coexistence with the content filter and Tunnelblick, including extension ordering, loop avoidance, and behaviors during process failure. If the relay is infeasible, a separately validated full-tunnel egress guard is acceptable only with an explicitly documented host-wide impact. Keep production allow disabled if neither approach passes. A route check plus a periodic poll alone leaves a race.
4. Scope the initial production claim to traffic actually measured. Cover TCP, UDP including QUIC, both configured IP families, and DNS before reporting internet isolation. A shared resolver may emit DNS on behalf of a client. Determine whether supported DNS mediation can attribute and contain those lookups without blocking unmanaged apps. Block unsupported covered paths when enforceable. If necessary mediation is unavailable, report incomplete coverage and do not mark that app or profile fully protected. Raw sockets, system delegation without attributable origin, local proxies, plugins, existing sockets and privileged code can require separate containment. An arbitrary app cannot be promised universal isolation solely by matching its bundle identifier.
5. Manage the system extension through supported activation and code-signing APIs. Test Developer ID signing, entitlement and provisioning early. Keep the activation host minimal and use CLI control for day-to-day operations. Use an explicitly enabled, narrowly authorized recovery action for disable or uninstall. Record the state change. Automatic retries must never disable enforced policy.

## Portability

Portability applies to policy, config, probe, CLI and evidence formats. Native enforcement stays OS-specific. Linux starts with a dedicated network namespace for explicitly launched applications and descendants. Give the namespace a VPN-only path and a resolver controlled within the namespace. Validate cgroup/nftables only if broader already-running coverage is required. Windows follows with WFP ALE application-aware rules and verification of established-flow reauthorization. Avoid sharing the low-level backend merely because macOS and Linux both expose POSIX sockets.

## References

- [Apple Network Extension deployment](https://developer.apple.com/documentation/technotes/tn3134-network-extension-provider-deployment)
- [Apple source and process attribution](https://developer.apple.com/documentation/networkextension/nefilterflow/sourceprocessaudittoken)
- [Apple content filter data provider](https://developer.apple.com/documentation/networkextension/nefilterdataprovider)
- [Apple transparent proxy behavior](https://developer.apple.com/documentation/networkextension/netransparentproxyprovider)
- [Apple flow copying](https://developer.apple.com/documentation/networkextension/handling-flow-copying)
- [Tunnelblick scripting](https://tunnelblick.net/cUsingScripts.html)
- [WireGuard network namespace model](https://www.wireguard.com/netns/)
- [Microsoft WFP application-layer enforcement](https://learn.microsoft.com/en-us/windows/win32/fwp/application-layer-enforcement--ale-)
