# Authentication Implementation Guide

<!-- TOC START -->

- [Authentication Service Implementation](#authentication-service-implementation)
  - [FlextAuth Main Service](#flextauth-main-service)
  - [Authentication Models](#authentication-models)
- [Security Implementation](#security-implementation)
  - [Password Security](#password-security)
  - [JWT Token Management](#jwt-token-management)
  - [Session Management](#session-management)
- [Authentication Workflows](#authentication-workflows)
  - [User Registration Flow](#user-registration-flow)
  - [Authentication Flow](#authentication-flow)
  - [Token Validation Flow](#token-validation-flow)
- [Integration Patterns](#integration-patterns)
  - [CLI Integration](#cli-integration)
  - [API Integration](#api-integration)
- [Current Limitations](#current-limitations)
  - [Storage Limitations](#storage-limitations)
  - [Missing Authentication Features](#missing-authentication-features)
  - [Test Infrastructure](#test-infrastructure)
- [Development Roadmap](#development-roadmap)
  - [Priority 1: Foundation Stabilization](#priority-1-foundation-stabilization)
  - [Priority 2: Modern Authentication (2025 Standards)](#priority-2-modern-authentication-2025-standards)
  - [Priority 3: Advanced Security](#priority-3-advanced-security)

<!-- TOC END -->

**Version**: 0.12.0-dev | **Updated**: April 14, 2026

This guide covers authentication-specific implementation details for the FLEXT-AUTH
library, focusing on security practices and integration patterns specific to
authentication workflows.

---

## Authentication Service Implementation

### FlextAuth Main Service

The main authentication orchestrator handles all authentication operations:

**Core Authentication Methods**:

- `register_user()` - User registration with validation and password hashing
- `authenticate_user()` - Credential verification and session creation
- `create_token()` - JWT token creation for an identity
- Session management with create/revoke/cleanup operations

**Current Implementation Status**:

- **Multi-Provider Architecture**: Registry-based provider discovery
- **Provider Registry**: Dynamic provider registration and discovery
- **Production Providers**: JWT complete
- **Advanced Providers**: OAuth2, OIDC, SAML, LDAP, Certificate, Kerberos (planned)
- **Keycloak Provider**: composed by `FlextAuth` only when a realm is configured
  through `settings.Auth.Keycloak` (`FLEXT_AUTH_AUTH__KEYCLOAK__ISSUER`,
  `FLEXT_AUTH_AUTH__KEYCLOAK__AUDIENCE`). The issuer is normalized without a
  trailing slash and must use https (plain http only on loopback); an issuer
  without an audience is rejected. Keycloak puts only `account` in `aud` by
  default, so the client needs an audience mapper that adds the configured
  audience. Access tokens are verified against the realm signing keys at
  `config.Auth.keycloak.jwks_path` (timeout, cache lifespan and refresh cooldown
  under `signing_keys`) with the configured asymmetric `algorithms`, checking the
  signature, `exp`, `nbf`, `iat`, `iss`, `aud` (with `leeway_seconds`) and the
  access-token `typ` (`access_token_type`); ID tokens are refused. An unreachable
  key set fails as unavailable, not as an invalid token. Each
  `Auth.keycloak.scope_rules` entry grants its scope to exact full group paths
  (`groups` claim, group-membership mapper with full path) or exact realm roles
  (`realm_access.roles`); names are never matched by substring, so nested groups
  and default realm roles grant nothing. `authorize()` (protocol
  `p.Auth.ScopedTokenAuthorizer`) enforces one required scope (default
  `default_required_scope`); only `superuser_scope` satisfies any other scope.
  A refusal carries a code a transport maps: `AUTHENTICATION_ERROR` for a missing or
  invalid credential, `AUTHORIZATION_ERROR` for a missing scope and
  `EXTERNAL_SERVICE_ERROR` when the key set is unreachable.
  The live-realm test runs when the process environment also declares
  `FLEXT_AUTH_TEST_KEYCLOAK_CLIENT_ID`, `FLEXT_AUTH_TEST_KEYCLOAK_USERNAME`,
  `FLEXT_AUTH_TEST_KEYCLOAK_PASSWORD` and `FLEXT_AUTH_TEST_KEYCLOAK_GRANTED_SCOPE`;
  otherwise the connectivity owner skips it
- **Transport Layer**: HTTP transport with flext-api integration
- **Security**: bcrypt (12 rounds), JWT (HS256), provider-specific security

### Authentication Models

**Domain Entities**:

- **AuthIdentity**: Core identity with username/email, password hash, roles
- **Session**: Session lifecycle with user mapping and expiration
- **AuthToken**: JWT token creation and validation
- **UserIdentityExtras**: Additional identity attributes

**Security Features**:

- Password strength validation
- Email format validation
- Role-based access control foundation
- Session timeout management

---

## Security Implementation

### Password Security

**Current Implementation**:

```python
from __future__ import annotations

from flext_tests import tm

from flext_auth import FlextAuth

auth = FlextAuth.quick_start(create_admin_user=False)

# Passwords are hashed using bcrypt when registering users
result = auth.register_user("alice", "alice@example.com", "SecurePassword123!")
tm.ok(result.success)
```

**Security Settings**:

- bcrypt rounds: 12 (production default)
- Salt generation per password
- No plaintext password storage

### JWT Token Management

**Token Configuration**:

- Algorithm: HS256 (symmetric key)
- Default expiration: 24 hours (1440 minutes)
- Bearer token format support
- Signature verification on validation

**Token Lifecycle**:

1. Generate token on successful authentication
1. Include user claims and expiration
1. Validate signature and expiration on requests
1. Revoke through session management

### Session Management

**Current Approach**:

- In-memory session storage
- User-to-session mapping
- Configurable expiration times
- Manual session cleanup

**Session Security**:

- Random session token generation
- Expiration time validation
- Session revocation capabilities
- User session mapping

---

## Authentication Workflows

### User Registration Flow

1. **Input Validation**: Username/email uniqueness, password strength
1. **Password Processing**: bcrypt hashing with salt generation
1. **User Creation**: Domain entity creation with validation
1. **Storage**: In-memory dictionary (development mode)
1. **Response**: Success confirmation or validation errors

### Authentication Flow

1. **User Lookup**: Find user by username (case-insensitive)
1. **Password Verification**: bcrypt password checking
1. **Session Creation**: Generate session with expiration
1. **Token Generation**: Create JWT token with user claims
1. **Response**: Authentication success with token and session

### Token Validation Flow

1. **Token Extraction**: Parse Bearer token from request
1. **Signature Validation**: Verify JWT signature with secret
1. **Expiration Check**: Validate token has not expired
1. **Claims Extraction**: Extract user information from payload
1. **Session Validation**: Verify associated session is active

---

## Integration Patterns

### CLI Integration

The CLI provides user management commands via the workspace `flext-cli` surface:

```bash
flext-auth create-user --username alice --email alice@example.com --password securepass123
flext-auth authenticate --username alice --password securepass123
flext-auth validate-settings
```

### API Integration

For web applications and services:

```python
from flext_cli import u

from flext_auth import FlextAuth

auth = FlextAuth.quick_start(create_admin_user=False)

# Handle authentication requests
auth_result = auth.authenticate_user("username", "password")
if auth_result.success:
    identity = auth_result.unwrap()
    u.Cli.info(f"Authenticated: {identity.name}")
    token = identity.token
    session_id = identity.session_id
```

---

## Current Limitations

### Storage Limitations

**Development Mode**:

- In-memory user storage
- Dictionary-based session management
- No persistence between restarts
- Single-instance limitation

**Production Requirements**:

- Database user storage needed
- Redis session management planned
- Distributed cache integration required
- Backup and recovery strategies needed

### Missing Authentication Features

**Standard Authentication**:

- Multi-factor authentication (MFA/2FA)
- Single sign-on protocols (SAML, OAuth2/OIDC)
- LDAP/Active Directory integration
- WebAuthn passwordless authentication

**Security Enhancements**:

- Account lockout mechanisms
- Rate limiting and abuse protection
- Advanced audit logging
- Behavioral analysis patterns

### Test Infrastructure

**Current Issues**:

- Some integration tests need isolation improvements
- Configuration override functionality
- Mock setup issues in authentication flows
- Edge case validation failures

**Required Improvements**:

- Test fixture management
- Configuration test isolation
- Integration test coverage

---

## Development Roadmap

### Priority 1: Foundation Stabilization

**Test Infrastructure**:

- Stabilize existing tests
- Improve configuration test isolation
- Enhance integration test infrastructure
- Add integration test coverage

**Production Storage**:

- Implement database user repository
- Add Redis session storage
- Connection pooling setup
- Migration strategies

### Priority 2: Modern Authentication (2025 Standards)

**Multi-Factor Authentication**:

- TOTP/HOTP support using PyOTP
- SMS/Email verification workflows
- Authenticator app integration
- MFA enforcement policies

**OAuth2 & OpenID Connect**:

- Authorization Code flow implementation
- Client Credentials flow for services
- OpenID Connect Provider capabilities
- External provider integration

### Priority 3: Advanced Security

**Passwordless Authentication**:

- WebAuthn/FIDO2 implementation
- Passkey support
- Magic link authentication
- Biometric authentication preparation

**Enterprise Features**:

- SAML 2.0 Service Provider
- LDAP/Active Directory integration
- Advanced audit logging
- Security event monitoring

---

This authentication guide provides implementation-specific details without duplicating
general FLEXT patterns documented elsewhere.
