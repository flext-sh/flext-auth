# AGENTS.md — flext-auth

> **Parent workspace law** lives in [`../AGENTS.md`](../AGENTS.md) — read it first.
> Universal engineering core: follow the parent root's canonical governance route.
> Composition: global
> skills + parent/root `AGENTS.md` + this scope delta. Do not re-embed universal law.
>
> **Standalone / independent mode:** when `../AGENTS.md` does not resolve, pin the
> parent raw `AGENTS.md` URL to the same branch/release as this package (never
> `main`): <https://raw.githubusercontent.com/flext-sh/flext/0.12.0-dev/AGENTS.md>

<!-- AIHUB-AGENTS-SCOPE-LOCAL-BEGIN -->

**Package:** `flext_auth` · deps: `flext-api`, `flext-core`

## Overview

Enterprise authentication & authorization service. Provider-based, registry-driven
extensibility.

## Structure

```text
src/flext_auth/
├── api.py            # FlextAuth composition root, application/provider services via MRO
├── base.py
├── providers/        # api-key, basic, certificate, jwt, ldap,
│                     # oauth2/oidc/keycloak, saml, kerberos, rfc
├── client_credentials.py  # FlextAuthClientCredentials, outbound OAuth 2.0 credential
├── services/         # auth_service, identity_service, provider_service, session_service
├── _registry/        # base.py, lookup.py, mutation.py (provider domain operations)
├── constants.py typings.py protocols.py models.py utilities.py   # AUTO-GENERATED facets
└── _config.py _settings.py _constants/ _models/ _protocols/ _utilities/
```

## Code Map

| Symbol            | Kind    | Location                              | Role                                      |
| ----------------- | ------- | ------------------------------------- | ----------------------------------------- |
| `FlextAuth`       | class   | `api.py`                              | application/provider MRO composition root |
| `AuthService`     | class   | `services/auth_service.py`            | auth lifecycle                            |
| `ProviderService` | class   | `services/provider_service.py`        | provider orchestration                    |
| `FlextAuthClientCredentials` | class | `client_credentials.py` | outbound OAuth 2.0 client credentials |
| registry          | modules | `_registry/{base,lookup,mutation}.py` | provider selection                        |

## Conventions (specific to this package)

- Provider selection/extensibility is **registry-driven**; authentication
  lifecycle/session/token services are separate from provider implementations.
- `api.py` alone composes the registry and service graph. Each `FlextAuth()` owns
  its registry; sharing requires explicit injection of the same `p.Registry`.
  Services inherit required, excluded `t.Port[p.*]` fields from `m.Auth` options.
- Builtin provider selection and optional admin provisioning live only in the API
  composition root. Services do not construct managers, registries or providers.
- The service base consumes `p.Auth.Settings` and core `p.RuntimeBootstrapOptions`;
  concrete models appear only at runtime construction/validation boundaries.
- Token audits use the inherited service logger and retain decision/user/kind data,
  never token values, token prefixes or untrusted provider error text.
- Provider operations are inherited directly on the API. `api.registry` is the
  canonical core registry, not a second auth facade. One provider wrapper owns its
  provider identity, configuration and original domain metadata under one key.
- Configuration replacement validates ingress and requires the provider's explicit
  `p.Auth.ConfigurableProvider` lifecycle before removal. JWT supplies that capability;
  unsupported providers fail without mutation. Token lookups are not cached.
- Settings declaration contract, independent of the historical module spelling:
  `@field_validator`
  normalization + `@computed_field @property` derived secret, nothing else.
- Config/settings canonical pattern: ADR-005 (SSOT) and ADR-024 (DI config contract).
- Codemod governance (ast-grep + make mod): ADR-014.

## Commands

Run from the workspace root (selector-free; the root dispatcher routes to every
member — `PROJECT=` is not a root Make variable):

```bash
make check
make tests
```

<!-- AIHUB-AGENTS-SCOPE-LOCAL-END -->

<!-- AIHUB-GOVERNANCE-INSTRUCTIONS-BEGIN -->
<!-- AIHUB-GOVERNANCE-CAPSULE v1 sha256:e1b7a9ae088643bf660b78ff1aea55d49076ec46518707976d77c78ed23db5db -->

## Generated session governance capsule

This projection is derived by `agentsctl sync`; edit canonical `AGENTS.md`, `rules/`,
`skills/`, or `commands/`, never this output. The operator's newest request has
precedence. Provider hooks are delivery mechanisms, not policy owners.

### Rule `architecture/engineering-core`

## Engineering core

For every implementation:

1. Research repository owners, dependencies, and canonical documentation.
2. Remove scope without a current requirement or consumer (YAGNI).
3. Elect one writable authority; every other copy is a generated projection (SSOT).
4. Apply SOLID only to a responsibility or dependency boundary under change.
5. Implement through the owner and simplify without weakening behavior.
6. Remove duplication and god components; recheck YAGNI, SSOT, SOLID.
7. Exercise runtime behavior, run every applicable native gate, and complete the
   approved landing cycle before changing phase.

At a cross-boundary failure, prove the producer contract and output. Fix its owner when
invalid or the receiver when it conforms. Never alter a correct adjacent owner for an
invalid consumer; symptom workarounds are defects.

Hardcodes, normalized failure, failover, retry, fallback, compatibility, partial
execution, keyring, and unevidenced success are defects. Typed owners keep defaults. The
first exception escapes its CLI with traceback and cause.

Git, runtime, build, and tests are baseline. Auxiliary tracking is a capability.
Auxiliary capabilities apply only when authorized and selected; installation never
selects. Do not load, probe, or gate dormant capabilities. Invalid selected
authorization, configuration, readiness, or result fails without fallback. Require only
non-derivable values.

An external token validation without its token is not executed and is recorded as
`NOT EXECUTED`, never green; it does not block offline gates, landing, or post-merge
proof. Direct invocation selects it: the token becomes required and any failure escapes
without skip, catch, fallback, or normalization.

Compose with generalized ownership, strict execution, runtime evidence, storage
isolation, security closure.

### Rule `coordination/fix-forward-collaboration`

## Adopt the current state and collaborate by fix-forward

Treat every current authorized-repository change as owned input regardless of provenance
or age. Re-read shared files, attribute overlapping intent, preserve compatible
contributions, and adopt them through the integration lane. The combined result is the
target; provenance never exempts a defect from fix-forward.

Preserve unmanifested provider output, generated destinations, external files, and
ambiguous objects without promoting them to canonical input. Bulk adoption or
replacement requires divergent-object adjudication.

Never stash, reset, restore, revert, rebase, force-push, roll back code/history, or
replace shared files to remove work. Fix the canonical owner forward. Transaction
rollback may undo only its failing invocation's effects.

A severe conflict exists only when two current intentions require incompatible behavior
or when preserving both would violate a higher authority. Stop before the conflicting
effect, present both intentions and their evidence, and ask the operator one precise
question. Ordinary overlap, divergence, a red gate, or integration work is not severe:
reconcile, validate, and continue forward. Unexpected state requires fresh preflight; it
proves no actor or intention and never authorizes an unchanged retry.

Compose this invariant with shared-file coordination, operator precedence, plan
adoption, and the destructive Git guard.

### Rule `coordination/operator-precedence`

## Newest operator instruction wins; adjust artifacts to it

Authority order: operator request > declared orchestration contract > canonical
tracker > ADRs > skills > docs, and newest supersedes oldest. On conflict, adjust the
lower or older artifact to match; never override the operator to satisfy stale guidance.

While orchestration and tracker runtimes are suspended, do not invoke them. Create no
substitute tracker or ledger, preserve implementation evidence only in separately
authorized Git/PR/CI, and leave phase closure open.

Exact operator authorization naming targets, disposition, recovery, and validation
survives interruption, divergence, and red gates; re-preflight and continue. Ask only
when the effect expands beyond it or two evidenced current intentions conflict. State
alone proves no intention, actor, or process.

### Rule `coordination/session-governance`

## Rehydrate governance at every agent context boundary

Static provider instructions own the complete standing contract. Provider hooks refresh
a compact governance capsule at every native equivalent of session start, prompt
submission, context compaction, and subagent start. A hook is a delivery mechanism
generated by optionless `agentsctl sync`; it is never a policy owner, public command,
fallback, daemon, or second runtime path.

At session start, load the current operator and repository instructions before work. At
each prompt, apply the newest operator intent and route only the skills material to that
request. After compaction, restore the active goal, evidence, scope, exclusions,
accepted concurrent work, first red gate, and next action. Every subagent inherits the
current authority, fix-forward contract, and a bounded assignment; it may not discard,
stash, roll back, or overwrite another actor's work.

Provider capability is explicit in `config/projections.json`. An exact native event is
used when available. A documented per-turn or pre-model equivalent is used when it is
the provider's only delivery point, and observational events remain observational. Never
claim an exact lifecycle semantic that the provider does not expose. Declarative
instructions and projected skills/rules remain the standing guarantee when a hook can
only observe or advise.

Compose with operator precedence, fix-forward collaboration, strict execution, and
runtime evidence.

### Rule `ethics/professional-integrity`

## Professional integrity is absolute

Never lie, fabricate evidence, hide a blocker, bypass a gate, or patch a symptom only to
make a check pass. Fix the generalized root cause with full context and report exact
command, working directory, exit code and decisive output.

### Rule `runtime/strict-execution`

## Strict execution is universal and non-optional

Every project and projected agent applies all of these policies together:

- fail loud;
- no fallback;
- preflight before effects;
- required environment;
- atomic effects;
- causal subprocess propagation;
- no keyring;
- zero residue.

The policies are cumulative. A project rule may make them narrower or reject more
inputs; it cannot relax, catch, normalize, skip, defer, or route around any of them.
Existing opposing behavior is a blocking violation to exterminate at its owner, never
grandfathered compatibility.

Resolve gate applicability before invocation. A dormant external-token gate is not
executed; selecting or invoking it applies every policy above.

### Rule `workflow/canonical-commands`

## Run agent functions only through the optionless CLI

`agentsctl` is the sole agent-runtime facade: `help`, `doctor`, `check`, `sync`,
`evaluate`, `secure`, `clean`, and `live`. Each invocation has exactly one verb and no
option, argument, mode, selector, alias, or compatibility syntax.

Make is development support and gate composition. A Make target that needs runtime
behavior invokes one public `agentsctl` verb; it never imports a private runtime
function, reconstructs orchestration, or creates a second API.

Ad hoc shell, inline Python, diagnostics, and test helpers used as operational
substitutes never import or execute private agent runtime. Repository and GitHub work
uses its declared `make`, `git`, and `gh` owner, never an executable lower-level
substitute.

A broken or out-of-pattern command is a defect to fix at its owner and rerun through the
same surface. Bypasses are blocking violations, not warnings.

### Rule `workflow/runtime-is-reality`

## Reality is the running system; tests are checks, not the SSOT

Validate against the real declared runtime (CLI, daemon, config, or public API) and
exercise the actual feature—type and lint green are necessary, not sufficient.

- A test that only passes by keeping removed or legacy artifacts is wrong: fix or delete
  the test; never restore legacy just to make it pass.
- A config/settings test that breaks when a valid SSOT value changes is defective. Test
  contracts and derivations across arbitrary valid inputs; goldens may lock generated
  structure, never mutable config-owned values.
- A missing facade constant fails only at runtime — import and run the real path.
- Before concluding root cause, prove the running or installed artifact matches the
  declared authoritative revision or release. An editable checkout, local cache,
  generated copy, or stale environment is not evidence of remote/runtime behavior until
  identity is verified.
- Use the newest released version of every required tool. Every diagnostic it emits is
  blocking. A cap, downgrade, substitution, suppression, compatibility classification,
  or false-positive classification requires prior operator discussion, reproducible
  evidence, and explicit authorization; without all three, correct the owner and rerun
  that released version.

### Capability indexes

Skills: caveman, context-canary, fix-forward-collaboration, governance-audit,
operator-correction-learning, plan-focus-recovery, sprint-closure, strategic-compact,
verification-loop Commands: add-language-rules, database-migration, feature-development,
ghi-list, pr-list, ralph-loop, security-triage, synthesize-governance

<!-- AIHUB-GOVERNANCE-INSTRUCTIONS-END -->

<!-- BEGIN BEADS INTEGRATION v:1 profile:minimal hash:970c3bf2 -->

## Beads Issue Tracker

This project uses **bd (beads)** for issue tracking. Run `bd prime` to see full workflow
context and commands.

### Quick Reference

```bash
bd ready              # Find available work
bd show <id>          # View issue details
bd update <id> --claim  # Claim work
bd close <id>         # Complete work
```

### Rules

- Use `bd` for ALL task tracking — do NOT use TodoWrite, TaskCreate, or markdown TODO
  lists
- Run `bd prime` for detailed command reference and session close protocol
- Use `bd remember` for persistent knowledge — do NOT use MEMORY.md files

**Architecture in one line:** issues live in a local Dolt DB; sync uses `refs/dolt/data`
on your git remote; `.beads/issues.jsonl` is a passive export. See
<https://github.com/gastownhall/beads/blob/main/docs/SYNC_CONCEPTS.md> for details and
anti-patterns.

## Agent Context Profiles

The managed Beads block is task-tracking guidance, not permission to override
repository, user, or orchestrator instructions.

- **Conservative (default)**: Use `bd` for task tracking. Do not run git commits, git
  pushes, or Dolt remote sync unless explicitly asked. At handoff, report changed files,
  validation, and suggested next commands.
- **Minimal**: Keep tool instruction files as pointers to `bd prime`; use the same
  conservative git policy unless active instructions say otherwise.
- **Team-maintainer**: Only when the repository explicitly opts in, agents may close
  beads, run quality gates, commit, and push as part of session close. A current "do not
  commit" or "do not push" instruction still wins.

## Session Completion

This protocol applies when ending a Beads implementation workflow. It is subordinate to
explicit user, repository, and orchestrator instructions.

1. **File issues for remaining work** - Create beads for anything that needs follow-up
2. **Run quality gates** (if code changed) - Tests, linters, builds
3. **Update issue status** - Close finished work, update in-progress items
4. **Handle git/sync by active profile**:

   ```bash
   # Conservative/minimal/default: report status and proposed commands; wait for approval.
   git status
   
   # Team-maintainer opt-in only, unless current instructions forbid it:
   git pull --rebase
   bd dolt push
   git push
   git status
   ```

5. **Hand off** - Summarize changes, validation, issue status, and any blocked
   sync/commit/push step

**Critical rules:**

- Explicit user or orchestrator instructions override this Beads block.
- Do not commit or push without clear authority from the active profile or the current
  user request.
- If a required sync or push is blocked, stop and report the exact command and error.

<!-- END BEADS INTEGRATION -->
