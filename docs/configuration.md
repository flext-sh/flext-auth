# Configuration

<!-- TOC START -->

- [Overview](#overview)
- [FlextAuthSettings](#flextauthsettings)
  - [Default Configuration](#default-configuration)
  - [Environment-Specific Configuration](#environment-specific-configuration)
- [Configuration Parameters](#configuration-parameters)
  - [JWT Settings](#jwt-settings)
  - [Security Settings](#security-settings)
  - [Environment Variables](#environment-variables)
- [Custom Configuration](#custom-configuration)
  - [Override Specific Parameters](#override-specific-parameters)
  - [Production Security Settings](#production-security-settings)
- [Configuration Validation](#configuration-validation)
  - [Validate Configuration](#validate-configuration)
  - [CLI Validation](#cli-validation)
- [Global Configuration](#global-configuration)
  - [Singleton Pattern](#singleton-pattern)
  - [Global Instance Access](#global-instance-access)
- [Security Recommendations](#security-recommendations)
  - [Production Settings](#production-settings)
  - [Development Settings](#development-settings)
- [Configuration Environments](#configuration-environments)
  - [Available Environments](#available-environments)
  - [Environment Detection](#environment-detection)

<!-- TOC END -->

**Version**: 0.12.0-dev | **Updated**: April 14, 2026

Configuration management for flext-auth authentication service.

---

## Overview

flext-auth uses `FlextAuthSettings` extending
[flext-core](https://github.com/flext-sh/flext/tree/0.12.0-dev/flext-core/README.md)
`FlextSettings` patterns for environment-aware configuration management.

Business policy remains at `FlextAuthConfig.AuthPolicy`, including its nested
policy classes. These layer-zero declarations use native Pydantic foundations,
not the aggregate domain `m.FrozenModel` preset (ADR-005 section 2). The misplaced
inherited `EnforcedModel.__pydantic_on_complete__` architectural callback is
deliberately removed from these policy classes; its behavior is not preserved.
Core enforcement is unchanged, and static architectural checks over Auth source
remain mandatory. No business validator is removed or waived.

Every former preset configuration option remains explicit on each policy model:
forbidden extras, deferred schema building, assignment validation, enum values,
strict inputs, default validation and frozen instances. Whitespace stripping
remains disabled on `AuthPolicy`, `Jwt` and `OAuth2`, and enabled on the other
policy classes. The native JSON adapter and strict JSON validation boundary remain
in place so YAML lists populate tuple fields without enabling Python coercion.

---

## FlextAuthSettings

### Default Configuration

```python
from flext_cli import u

from flext_auth import FlextAuthSettings

settings = FlextAuthSettings()
u.Cli.info(f"JWT Expiry: {settings.Auth.expiry_minutes} minutes")
u.Cli.info(f"Bcrypt Rounds: {settings.Auth.hash_rounds}")
```

### Environment-Specific Configuration

```python
from flext_auth import FlextAuthSettings

# Development configuration
dev_settings = FlextAuthSettings()

# Production configuration
prod_settings = FlextAuthSettings()
```

---

## Configuration Parameters

### JWT Settings

| Parameter        | Type        | Default   | Description                                                    |
| ---------------- | ----------- | --------- | -------------------------------------------------------------- |
| `secret_key`     | `SecretStr` | generated | Secret key for JWT signing; read it with `.get_secret_value()` |
| `expiry_minutes` | int         | 1440      | Token expiration time in minutes                               |
| `algorithm`      | str         | HS256     | JWT signing algorithm                                          |

### Security Settings

| Parameter                | Type | Default | Description                |
| ------------------------ | ---- | ------- | -------------------------- |
| `hash_rounds`            | int  | 12      | Bcrypt hashing rounds      |
| `max_sessions_per_user`  | int  | 5       | Max sessions per user      |
| `session_expiry_minutes` | int  | 1440    | Session timeout in minutes |

### Environment Variables

Configure via environment variables with `AUTH_` prefix:

```bash
export AUTH_SECRET_KEY="your-secure-secret-key-with-at-least-32-chars"
export AUTH_EXPIRY_MINUTES=30
export AUTH_HASH_ROUNDS=14
export AUTH_MAX_SESSIONS_PER_USER=5
export AUTH_SESSION_EXPIRY_MINUTES=60
```

---

## Custom Configuration

### Override Specific Parameters

```python
from flext_auth import FlextAuth, FlextAuthSettings

settings = FlextAuthSettings(
    Auth={
        "secret_key": "your-secure-secret-key-with-at-least-32-chars",
        "expiry_minutes": 30,  # 30-minute tokens
        "hash_rounds": 14,  # Higher security
    },
)

auth = FlextAuth(runtime_settings=settings)
```

### Production Security Settings

```python
from flext_auth import FlextAuthSettings

prod_config = FlextAuthSettings(
    Auth={
        "secret_key": "your-production-secret-key-with-at-least-32-chars",
        "expiry_minutes": 15,  # Short-lived tokens
        "hash_rounds": 14,  # High security
        "session_expiry_minutes": 30,  # Short sessions
    },
)
```

---

## Configuration Validation

### Validate Configuration

```python
from flext_cli import u

from flext_auth import FlextAuthSettings

try:
    settings = FlextAuthSettings()
    u.Cli.info("Configuration valid")
except ValueError as error:
    u.Cli.info(f"Configuration error: {error}")
```

### CLI Validation

```bash
# Validate current configuration
flext-auth validate-settings

# Show configuration summary
flext-auth manage-settings show
```

---

## Global Configuration

### Singleton Pattern

FlextAuthSettings follows the FLEXT singleton pattern for global configuration:

```python
from flext_auth import FlextAuth, FlextAuthSettings

# Settings singleton is resolved automatically by the facade
settings = FlextAuthSettings()

# Use global configuration
auth = FlextAuth()  # Uses global settings automatically
```

### Global Instance Access

```python
from flext_cli import u

from flext_auth import FlextAuthSettings

# Get current global configuration
global_config = FlextAuthSettings.fetch_global()
u.Cli.info(f"Current JWT expiry: {global_config.Auth.expiry_minutes}")
```

---

## Security Recommendations

### Production Settings

For production environments:

```python
from flext_auth import FlextAuthSettings

FlextAuthSettings(
    Auth={
        "secret_key": "strong-random-secret-256-bits-minimum",
        "expiry_minutes": 15,  # Short token lifetime
        "hash_rounds": 14,  # High security hashing
        "session_expiry_minutes": 30,  # Session security
    },
)
```

### Development Settings

For development environments:

```python
from flext_auth import FlextAuthSettings

FlextAuthSettings(
    Auth={
        "secret_key": "dev-secret-key-with-at-least-32-characters",
        "expiry_minutes": 60,  # Convenient for testing
        "hash_rounds": 12,  # Balanced performance
        "session_expiry_minutes": 120,  # Extended sessions
    },
)
```

---

## Configuration Environments

### Available Environments

- `"development"`: Development settings with logging
- `"testing"`: Test-specific settings
- `"staging"`: Current settings
- `"production"`: Production security settings

### Environment Detection

```python
import os

from flext_auth import FlextAuthSettings

env = os.getenv("FLEXT_ENV", "development")
settings = FlextAuthSettings()
```

---

This configuration guide covers the current implementation as of April 14, 2026. For
usage examples, see Getting Started.

```text

```
