# AGENTS.md — flext-auth

Law: `~/.agents/rules/law.md`. Workspace contract: the branch-matched
[FLEXT root](https://github.com/flext-sh/flext/blob/0.12.0-dev/AGENTS.md)
(`../AGENTS.md` inside the workspace). This file holds only this package's facts.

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

| Symbol                       | Kind    | Location                              | Role                                      |
| ---------------------------- | ------- | ------------------------------------- | ----------------------------------------- |
| `FlextAuth`                  | class   | `api.py`                              | application/provider MRO composition root |
| `AuthService`                | class   | `services/auth_service.py`            | auth lifecycle                            |
| `ProviderService`            | class   | `services/provider_service.py`        | provider orchestration                    |
| `FlextAuthClientCredentials` | class   | `client_credentials.py`               | outbound OAuth 2.0 client credentials     |
| registry                     | modules | `_registry/{base,lookup,mutation}.py` | provider selection                        |

## Conventions (specific to this package)

- Provider selection/extensibility is **registry-driven**; authentication
  lifecycle/session/token services are separate from provider implementations.
- `api.py` alone composes the registry and service graph. Each `FlextAuth()` owns
  its registry; sharing requires explicit injection of the same `p.Registry`.
  Services inherit required, excluded `t.Port[p.*]` fields from `m.Auth` options.
- Builtin provider selection lives only in the API composition root. Services do not
  construct managers, registries or providers.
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
  validators normalize or refuse; no derived field.
- A secret that is received or stored is a `t.SecretStr`, read with
  `get_secret_value()` where it signs or is sent. An issued token stays text for its
  consumer and its field declares `repr=False`. A JSON dump holds the mask, not the
  secret: a provider configuration refuses it.
- The credentials of a provider configuration mapping (`secret_key`, `client_secret`,
  `password`, declared by `m.Auth.ProviderCredentials`) are held as `t.SecretStr`:
  the provider and the registration keep a sealed copy, never the caller's mapping.
- Config/settings canonical pattern: ADR-005 (SSOT) and ADR-024 (DI config contract).
- Codemod governance (ast-grep + make mod): ADR-014.

## Commands

Run from the workspace root (selector-free; the root dispatcher routes to every
member — `PROJECT=` is not a root Make variable):

```bash
make check
make tests
```
