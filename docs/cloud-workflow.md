# Cloud development workflow

The repository is the source of truth. Bootstrap on `main`, then use a branch and PR for each milestone. The initial development task runs in a Codex Cloud environment linked to `draste528/clause`. Use repository-scoped access. Codex Cloud may install tools and dependencies from trusted sources without a size cap or routine approval. Verify toolchain checksums and keep downloads out of Git. Once Go is installed, the portable core builds and runs offline with the standard library. Keep live VPN and Developer ID credentials off the cloud task.

On the owner's personal computer, preflight downloads and enforce 100 MB (100,000,000 bytes) per file and per download command. If a required download exceeds the limit or its size is unknown, do not start it. Report what is needed, its known size, and the exact commands for the owner to run. Do not split downloads to bypass the limit. Cloud approval applies only in Codex Cloud.

## First cloud task

1. Publish the starter commit to `main` if it has not been pushed.
2. Connect the repository in Codex Cloud and start a task using the prompt under [docs/prompts](prompts/01-build-cli-and-policy-core.md).
3. The task builds and tests `feat/cli-policy-core` or prepares a reviewable patch if the cloud workflow controls the branch. Check the author and committer of the resulting commit separately. If the platform forces service attribution, use the task's diff to make the commit under the owner's configured Git identity from an authorized checkout.
4. Open or hand off a PR using the [template](../.github/pull_request_template.md). Review the complete diff, test transcript and outstanding native checks before merge. Keep merge authorization with the owner.

## Subsequent milestones

| Milestone | Environment | Exit criteria |
| --- | --- | --- |
| 01 CLI and policy core | Codex Cloud | Reproducible portable release test and synthetic logs |
| 02 macOS filter spike | Cloud implementation and a signed Apple Silicon Mac run | App/helper attribution, revocable filtering, truthful status, safe rollback |
| 03 Tunnelblick and egress | Cloud implementation and controlled Mac verification | Selected tunnel enforced, IP evidence current, real leak tests pass |
| 04 Capture and diagnostics | Cloud implementation and controlled fixtures | Bounded local samples, no upstream leakage, complete operator diagnostics |
| 05 Linux | Cloud implementation and authorized namespace-capable Linux test host | Probe tests cover the advertised Linux modes |
| 06 GUI and Windows | Separate PRs | GUI drives the same benign control API. Windows ships with its own verified coverage. |

Use preinstalled macOS/Xcode where available for native builds. A normal cloud task cannot substitute for user activation of a signed extension and inspection of a real Tunnelblick session on the target Mac. Run only the scoped native acceptance suite locally after review. Do not add a runner or alter repository protections without owner authorization. If native verification is queued for the owner, put the exact commands and expected outcomes in the PR.

## References

- [Codex Cloud](https://learn.chatgpt.com/docs/cloud)
- [GitHub commit email reference](https://docs.github.com/en/account-and-profile/reference/email-addresses-reference)
