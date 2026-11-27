# clause

A CLI-first outbound network gate. One policy applies to a configurable list of applications. A managed application can use the network only when every enabled condition is satisfied and its traffic is constrained to the selected VPN when VPN protection is enabled.

**Repository status:** design and implementation handoff. The enforcement engine has yet to be implemented or verified.

## Workflow

1. Configure application identities, one ordered set of approved VPN profiles, an optional public IP allowlist, and the system time zone.
2. Install and explicitly enable the platform adapter. The running gate starts closed for managed applications.
3. Inspect condition status, structured decisions, and blocked-flow records from the terminal.
4. Optionally run the controlled capture tests against the repository's probe. Captured content is local and short-lived.

## Repository map

| Path | Purpose |
| --- | --- |
| [AGENTS.md](AGENTS.md) | Development scope, verification, downloads and Git rules |
| [docs/architecture/design.md](docs/architecture/design.md) | Policy, native enforcement, routing, identity and data boundaries |
| [docs/architecture/diagnostics.md](docs/architecture/diagnostics.md) | Log and dump contracts and operator workflow |
| [docs/testing/acceptance.md](docs/testing/acceptance.md) | Verification matrix and release gates |
| [docs/cloud-workflow.md](docs/cloud-workflow.md) | GitHub and Codex Cloud workflow |
| [docs/prompts/01-build-cli-and-policy-core.md](docs/prompts/01-build-cli-and-policy-core.md) | First implementation task for Codex |
| [config/clause.example.json](config/clause.example.json) | Example policy with inert VPN and IP placeholders |
| [platforms/](platforms/) | Native adapter boundaries |
| [tools/probe/](tools/probe/) | Specification for the controlled test target |

macOS with Tunnelblick is the first production target. Linux follows with its own enforcement adapter. Windows comes after Linux. The first cloud task builds the portable core and test harness. Actual macOS enforcement is a separate milestone with a signed, enabled extension and packet-level evidence from a Mac.
