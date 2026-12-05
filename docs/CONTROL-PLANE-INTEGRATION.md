# AEGIS control-plane integration

This repository now contains the first implementation slice of Architecture v0.1. The existing local modules remain intact and are composed through `control_plane.orchestrator.AegisControlPlane`.

## Implemented lifecycle

The control plane emits versioned events across the repository-native lifecycle:

`Observe -> Normalize -> Detect -> Investigate -> Decide -> Plan -> Authorize -> Act -> Verify -> Remember`

The current `process()` path implements the non-destructive stages through planning. Authorization and action are explicit in `authorize_and_act()`, which delegates to the existing approval controller and execution engine. The execution engine remains the final safety boundary and still rejects unapproved, duplicate, or unsupported actions.

## AI integration boundary

`intelligence.ai_advisor.AIAdvisor` is an optional advisory provider. It receives an incident and the deterministic root-cause analysis, and returns validated advisory evidence. It cannot record approvals, execute remediation, issue shell commands, or bypass the existing execution allow-list.

By default, AEGIS uses the deterministic local analysis and records the provider as `deterministic`. To enable an OpenAI-compatible advisory endpoint explicitly, configure:

```text
AEGIS_AI_ENABLED=1
AEGIS_AI_ENDPOINT=https://example.invalid/v1/advice
AEGIS_AI_API_KEY=...
AEGIS_AI_MODEL=aegis-advisor
```

If the provider is unavailable, malformed, or times out, AEGIS falls back to the deterministic result. This keeps the platform local-first and prevents AI availability from becoming a control-plane dependency.

## Ownership and contracts

`control_plane.contracts` defines `Command`, `Event`, `Query`, `ResourceRef`, `Ownership`, and `LifecycleStage`. The contracts are provider-neutral and versioned (`1.0`) so future HTTP, queue, AWS, or node-agent adapters can exchange the same logical messages.

Resource ownership is explicit: `AEGIS`, `ADOPTED`, or `EXTERNAL`. The current local telemetry resources are externally observed unless they are explicitly adopted by a future provider adapter.

## Current boundary

The repository now has a real integration seam for the AI/intelligence layer, but it is not yet a fully autonomous recovery platform. Cloud provider adapters, persistent event storage, distributed node-agent command execution, verification policies, and production authentication remain subsequent increments. The safety posture is intentionally conservative: intelligence advises, authorization approves, and the existing execution engine controls action.
