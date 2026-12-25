# AUTO-GENERATED FILE — Regenerate with: make check
"""Source-derived structural model contracts.

Copyright (c) 2026 FLEXT Team. All rights reserved.
src/flext_auth/_protocols/auth_client_credentials
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import TYPE_CHECKING, Protocol, runtime_checkable

from flext_api import FlextApiProtocols

if TYPE_CHECKING:
    from flext_api import p

    from flext_auth import c, t


class FlextAuthProtocolsAuthClientCredentials:
    """Own the structural contracts declared by its model source."""

    @runtime_checkable
    class ClientCredentialsOptions(FlextApiProtocols.BaseModel, Protocol):
        """Structural data contract projected from the owning model."""

        token_endpoint: str
        client_id: t.NonEmptyStr
        client_secret: t.SecretStr
        scope: str | None
        client_authentication: c.Auth.ClientAuthentication
        parameters: Mapping[str, str]
        expiry_leeway_seconds: t.NonNegativeInt
        requester: p.Api.Requester

    @runtime_checkable
    class ClientCredentialsGrant(FlextApiProtocols.BaseModel, Protocol):
        """Structural data contract projected from the owning model."""

        access_token: t.NonEmptyStr
        token_type: str
        expires_in: t.NonNegativeInt | None


__all__: list[str] = [
    "FlextAuthProtocolsAuthClientCredentials",
]
