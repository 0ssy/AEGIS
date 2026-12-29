# Rules for agents
- Do one small task at a time. Show a plan and wait for approval.
- Run: python -m unittest discover -v. Report the real result.
- Never delete or weaken a test to make it pass.
- Never weaken security settings, including --internal networks.
- Never commit tokens, .env files or databases. Never push.


# AEGIS engineering operating rules (OpenCode addendum)

## Scope and change control
- Preserve the existing AEGIS architecture and the user's declared A–H completion baseline. Verify actual code; do not restart completed workstreams.
- One bounded task at a time. Present a plan, exact files, risks, tests, and acceptance criteria; wait for explicit approval before editing.
- Do not install dependencies, alter runtime configuration, run migrations, or perform destructive operations without approval.
- Never overwrite existing uncommitted work. Inspect `git status` and diffs before any change.
- Keep AEGIS BYOS: customers own and pay for their infrastructure. Do not introduce server resale or customer compute metering.

## Safety and authority
- AI may diagnose and propose remediation. It cannot authorize itself or bypass human approval.
- Never trigger production-impacting actions or deliberately break a real workload. Use disposable local/staging fixtures.
- Preserve isolation, authn/authz, tenant boundaries, secrets, audit logs, and default-deny controls.
- Never weaken, delete, skip, or disguise tests/security controls to obtain a passing result.

## Verification and reporting
- Run focused tests, then the repository-required `python -m unittest discover -v` where applicable.
- Report exact commands, exit codes, actual test counts/results, and pre-existing failures.
- Inspect `git diff` and `git status` after changes. Stage only explicitly reviewed paths.
- Documentation must describe verified behavior and disclose limitations.

## Git permissions
- Never force-push.
- The existing repository rule `Never push` remains in force. The agent may prepare a push plan, but must not execute a push unless the user explicitly changes this rule.
- Never merge unless the user explicitly approves after reviewing the diff and CI.
- Never discard or overwrite user changes through reset, clean, checkout, rebase, or stash without explicit approval.
- Never commit secrets, `.env`, private keys, databases, runtime data, logs, backups, or generated test output.

