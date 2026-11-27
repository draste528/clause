# Controlled probe

Build from the repository root with `go build -o dist/probe ./tools/probe`. The probe uses TCP and accepts only literal loopback addresses. It sends a single synthetic marker of 1–64 ASCII uppercase letters, digits, underscores, or hyphens.

```sh
dist/probe receive --addr 127.0.0.1:19473 --marker CLAUSE_EXAMPLE --timeout 30s
dist/probe send --addr 127.0.0.1:19473 --marker CLAUSE_EXAMPLE
```

The receiver prints its bound address as `READY` and can choose a port if given port zero. It exits after one exchange or when the deadline expires. A matching marker yields a receiver-side `RECEIVED` line and a sender-side `RECEIPT` line. Use `--timeout` on either command to control the total deadline. The release acceptance harness connects this fixture to simulated allow and deny decisions by deciding whether to run the sender.

A later macOS milestone will add an identifiable signed test app and an owner-controlled external receiver for native packet evidence.
