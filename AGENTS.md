# Repository instructions

## Scope and ownership

- Read the assigned prompt, relevant architecture documents, and acceptance matrix before editing. Reconcile contradictions in the smallest relevant design note.
- Work autonomously within this repository. Run routine in-scope edits, builds, tests, debugging, and Git operations without asking for repeated approval. Respect the actual sandbox, service permissions and platform approval prompts.
- Keep writes, generated files and caches inside the task checkout when the toolchain supports it. Use designated temporary paths if required. Use an isolated test home. Never modify unrelated repositories, account settings, existing VPN profiles, or the host network outside an explicitly authorized native test. Never disable host security to make a test pass.
- Use English for code, comments, CLI output, docs, commit messages, PRs and implementation reports. Use synthetic traffic and fixtures by default. Test with a third-party app only when the owner explicitly selects it for native verification.
- Start with installed tools and prefer the standard library. In Codex Cloud, tools and dependencies may be downloaded without a size cap or routine approval. Use trusted sources, verify toolchain checksums, keep downloads out of Git, and report material dependencies and total bytes. On the owner's personal computer, enforce **100 MB (100,000,000 bytes)** per file and per download command. Preflight the size and enforce a hard transfer cap. If any required download exceeds the limit or its size is unknown, do not start it. Report the dependency, known size, and exact commands for the owner to run. Do not split downloads to bypass the limit. Cloud authorization applies only to Codex Cloud.

## Deliver and verify

1. Turn the prompt into measurable acceptance criteria before coding. Keep a checklist of applicable cases and covered platforms.
2. Implement the normal CLI path end to end, including failure and recovery. Run formatting, static analysis, targeted regressions, and the full applicable suite. Use repeatable commands.
3. Verify with a release build, run the user's normal entry point, inspect its logs and relevant output, and exercise negative cases. For native enforcement use both a controlled sender and an external observation point. A status message, mock, or negative client error alone cannot prove packets were blocked.
4. Inspect the final staged diff for unrelated changes, generated files, secrets and accidental binaries. Re-run affected checks after fixes. Retry recoverable failures within scope. Do not silently skip checks or water down assertions.
5. Record exact commands, results, evidence and any outstanding live checks in the PR. Distinguish simulated, compile-only, and live results. A required check that cannot run is an explicit blocker for that milestone, even if independent work passes. Do not claim native enforcement from cloud mocks.

## Git and reviews

- Branch from current `main` using `feat/<topic>`, `fix/<topic>`, or `docs/<topic>`. Keep one scoped branch per task. Never force-push, rewrite shared history, or merge without authorization.
- Use the repository owner's authorized Git identity when it is configured for the task. Verify both author and committer using `git var GIT_AUTHOR_IDENT`, `git var GIT_COMMITTER_IDENT` and, after committing, `git show --no-patch --format=fuller HEAD`. GitHub authentication and Git commit identity are separate. Do not guess credentials, sign as the owner without their signing key, or claim GitHub account attribution unless verified there. If the cloud workflow enforces a service identity that you cannot change, report it and leave a reviewable diff for the owner to commit.
- Use concise imperative commit subjects. Omit AI references, generated-by text and co-author trailers from commit messages and PR copy. Do not tamper with platform-generated provenance. Keep attribution controls and privacy settings outside repository automation.
- Follow [.github/pull_request_template.md](.github/pull_request_template.md). Put a short summary first, then technical details and reproducible test steps. Mention test platform and evidence. Commit logs, captures, VPN configs and secrets belong outside the repository.
