# clause

Clause is a CLI-first outbound network gate. This milestone implements policy validation, deterministic offline simulation, status, and diagnostics. The CLI reports enforcement as **unarmed** until a native adapter exists. The controlled probe can send and receive a synthetic marker on loopback.

## Build and verify

Use the official Go 1.25 or later toolchain and Python 3.11 or later for the release acceptance script. If another command named `go` is on PATH, prepend the official toolchain's `bin` directory. The Go code uses the standard library.

```sh
go version
command -v gofmt
export GOTOOLCHAIN=local GOPROXY=off

test -z "$(gofmt -l cmd internal tools/probe)"
go vet ./...
go test -count=1 ./...
go test -race -count=1 ./...

mkdir -p dist
CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o dist/clause ./cmd/clause
CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o dist/probe ./tools/probe
python3 tests/acceptance.py
```

Run the race suite with a supported toolchain and C compiler. The release acceptance script exercises Linux and macOS diagnostic settings. The [cloud workflow](docs/cloud-workflow.md) explains the cloud and personal-computer download rules.

## Run an offline scenario

```sh
state=$(mktemp -d "$(pwd -P)/dist/state.XXXXXXXX")
dist/clause config validate --file config/clause.example.json
dist/clause simulate --config tests/fixtures/retry-policy.json \
  --scenario tests/fixtures/timeline.json --state-dir "$state"
dist/clause status --json --state-dir "$state"
dist/clause logs --state-dir "$state" --level warn
```

`simulate` prints versioned NDJSON and writes the same decision records to the explicit state directory. Pass that directory to `status` for the latest completed simulation, including policy revision, generation, and condition evidence age at the end of the run. Run `status` without `--json` for a text summary. Without a state directory, it only reports capability and enforcement state. Use `logs --follow` to read new records until interrupted.

State directories must have mode `0700` and a real, existing parent path without symlinks. Decision logs and their lock use mode `0600`, single links, and current-user ownership. Logs rotate at 10 MiB or on a new UTC write day, retain up to three archives, and expire by write day within seven days. Expired records are excluded on read and pruned on the next write. An interrupted append can leave a partial run. A run must have a completion record to appear in status. The file writer is supported on Linux and macOS.

| Clause exit | Meaning |
| --- | --- |
| 0 | Command completed, including a simulation with denied decisions |
| 2 | Invalid command or flags |
| 3 | Initial policy or scenario could not be read or validated |
| 4 | State, log, or simulation output I/O failed |

## Version 1 input and decisions

The [example policy](config/clause.example.json) shows the JSON shape. The validator caps policy files at 256 KiB and rejects unknown and duplicate keys, nulls, trailing values, and mismatched types. Top-level fields are `schema_version`, `managed_apps`, and `conditions`. A condition object requires its `enabled` flag. Enable at least one condition.

| Policy field | Version 1 rules |
| --- | --- |
| `managed_apps` | Ordered list of `macos` identities with a dotted signing ID and uppercase alphanumeric team ID of 10–16 characters. Labels and helper identities are optional. An identity may appear only once across apps and helpers. An empty list is reported explicitly. |
| `vpn` | When enabled, requires provider `tunnelblick` and 1–32 ordered, unambiguous profile names. Optional `attempts_per_profile` is 1–10 and defaults to 2. `connect_automatically` enables only the synthetic retry schedule here. |
| `public_ip` | Requires VPN when enabled, a nonempty IPv4 allowlist, and an HTTPS probe URL without user info, query, or fragment. CIDRs must be canonical and family-specific. `ipv6_mode` defaults to `block`. Use `allowlist` with nonempty IPv6 CIDRs to evaluate IPv6 egress. Optional `lease_ms` is 1–300000 and defaults to 30000. The simulator never calls the configured URL. |
| `time_zone` | Requires an IANA zone ID when enabled. Common UTC/GMT aliases, `US/Eastern`, `US/Central`, `US/Mountain`, `US/Pacific`, and `Europe/Kiev` are normalized. Other valid zone IDs compare by name. `set_automatically` has no host effect in simulation. |

The [timeline fixture](tests/fixtures/timeline.json) demonstrates version 1 scenarios. A scenario has an RFC3339 `start` and up to 4096 events with nondecreasing `at_ms` offsets over at most seven days. Timestamps and decisions derive from the timeline. Each invocation gets a distinct `run_id` for log correlation.

- `vpn`, `ip`, and `zone` observations carry `revision`, `generation`, and `observed_at_ms`. A VPN observation needs a connected, verified session and route for an approved profile. IP observations specify `family` and must follow confirmation of their tunnel. Zone observations supply an IANA zone ID. VPN and zone observations have 30-second leases.
- `evaluate` takes family `4` or `6` and an optional synthetic `app` identity. A managed decision requires all enabled conditions to pass. A reported unknown identity yields an undetermined simulation result.
- `route_change`, `tunnel_flap`, `wake`, `clock_change`, and `zone_change` invalidate evidence. A `replace` event names a policy file beside the scenario. A valid replacement increments the revision. An invalid replacement retains the prior managed list and closes simulated decisions for it.
- `retry_start`, `retry_tick`, and `retry_result` exercise ordered VPN attempts. A result carries its `attempt_id` and `success` flag. Attempts expire after 10 seconds. Retries wait one second within a cycle and back off between cycles with deterministic jitter and a 30-second cap. Success still requires fresh VPN evidence for decisions.

Stable decision reasons include `all_conditions_met`, `unmanaged_application`, `managed_list_empty`, and `identity_unknown`. Evidence and retry reasons are emitted alongside condition states and attempt numbers.

| Reason group | Codes |
| --- | --- |
| Evidence availability | `condition_met`, `condition_disabled`, `evidence_pending`, `expired_evidence`, `obsolete_evidence`, `invalid_evidence_time`, `out_of_order_evidence`, `evidence_invalidated` |
| VPN | `vpn_disconnected`, `vpn_profile_unapproved`, `vpn_unverified` |
| IP and time zone | `ipv6_blocked`, `invalid_ip_evidence`, `ip_family_mismatch`, `nonpublic_ip_evidence`, `ip_not_allowlisted`, `ip_tunnel_unverified`, `invalid_zone_evidence`, `time_zone_mismatch` |
| Policy and run | `policy_validated`, `policy_replaced`, `invalid_replacement`, `simulation_complete` |
| Retry | `retry_disabled`, `retry_already_running`, `retry_idle`, `retry_in_progress`, `retry_wait`, `retry_started`, `retry_obsolete`, `retry_succeeded`, `retry_failed`, `retry_exhausted`, `retry_timeout` |

## Run the controlled probe

Start the receiver and send the matching marker from another terminal before its deadline.

```sh
dist/probe receive --addr 127.0.0.1:19473 --marker CLAUSE_EXAMPLE --timeout 30s
dist/probe send --addr 127.0.0.1:19473 --marker CLAUSE_EXAMPLE
```

The sender prints `RECEIPT CLAUSE_EXAMPLE` and the receiver prints `RECEIVED CLAUSE_EXAMPLE`. The probe accepts only literal loopback addresses. Its exits are 0 for success, 1 for a failed exchange, and 2 for invalid usage. The acceptance script checks a positive receipt and a separate receiver timeout while the harness withholds the sender after a simulated deny.

## Design and native release gates

See the [architecture](docs/architecture/design.md), [diagnostic contract](docs/architecture/diagnostics.md), [acceptance matrix](docs/testing/acceptance.md), and [first milestone prompt](docs/prompts/01-build-cli-and-policy-core.md). macOS with Tunnelblick is the first native target, followed by Linux and Windows. Verifying native enforcement requires a signed and enabled extension and packet-level evidence on an authorized Mac.
