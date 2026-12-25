# AUTO-GENERATED FILE — Regenerate with: make check
"""FLEXT Auth protocols facade.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from flext_api import FlextApiProtocols

from flext_auth._protocols import (
    FlextAuthProtocolsAuth,
    FlextAuthProtocolsAuthClientCredentials,
    FlextAuthProtocolsAuthIdentityRequest,
    FlextAuthProtocolsAuthKeycloak,
    FlextAuthProtocolsAuthProviderConfig,
    FlextAuthProtocolsAuthResponse,
    FlextAuthProtocolsAuthUserIdentityExtras,
)


class FlextAuthProtocols(FlextApiProtocols):
    """Unified authentication protocols following FLEXT domain extension pattern."""

    class Auth(
        FlextAuthProtocolsAuth,
        FlextAuthProtocolsAuthIdentityRequest,
        FlextAuthProtocolsAuthKeycloak,
        FlextAuthProtocolsAuthProviderConfig,
        FlextAuthProtocolsAuthResponse,
        FlextAuthProtocolsAuthUserIdentityExtras,
        FlextAuthProtocolsAuthClientCredentials,
    ):
        """Authentication domain-specific protocols."""


p = FlextAuthProtocols
__all__: list[str] = ["FlextAuthProtocols", "p"]
