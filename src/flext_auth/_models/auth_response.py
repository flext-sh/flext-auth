"""Authentication response and wrapper models.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from types import MappingProxyType
from typing import Annotated

from flext_api import m

from flext_auth import c, p, t
from flext_auth._models import FlextAuthModelsAuthProviderConfig


class FlextAuthModelsAuthResponse:
    """Authentication response and wrapper model namespace."""

    class CredentialValidation(m.Value):
        """Credential validation request (immutable value object)."""

        username: Annotated[str, m.Field(..., description="Username")]
        password: Annotated[
            t.SecretStr, m.Field(..., description="Password", exclude=True)
        ]
        metadata: t.JsonMapping = m.Field(
            default_factory=lambda: MappingProxyType[str, t.JsonValue]({}),
            description="Metadata for the credential validation",
        )

    # =========================================================================
    # KERBEROS TICKET DATA - Kerberos ticket information
    # =========================================================================

    class KerberosTicketData(m.Value):
        """Kerberos ticket information."""

        ticket: Annotated[str, m.Field(..., description="Kerberos ticket", repr=False)]
        principal: Annotated[str, m.Field(description="Kerberos principal")] = ""
        realm: Annotated[str, m.Field(description="Kerberos realm")] = ""

    # =========================================================================
    # PROVIDERS NAMESPACE - Provider metadata and related models
    # =========================================================================

    # =========================================================================
    # REGISTRY WRAPPER MODELS - Internal registry wrappers
    # =========================================================================

    class ProviderWrapper(m.ContractModel):
        """One registration preserving provider identity, config and metadata."""

        category: Annotated[str, m.Field(description="Provider category")]
        provider: t.Port[p.Auth.FlextAuthBaseProvider] = m.Field(
            exclude=True,
            description="Provider instance, retained by identity.",
        )
        configuration: t.Auth.ProviderSettings | None = m.Field(
            default=None,
            exclude=True,
            repr=False,
            description="Validated provider configuration.",
        )
        metadata: t.Port[p.Auth.ProviderMetadata] | None = m.Field(
            default=None,
            exclude=True,
            description="Original domain metadata of this provider registration.",
        )

        @m.field_validator("configuration")
        @classmethod
        def _seal_credentials(
            cls, value: t.Auth.ProviderSettings | None
        ) -> t.Auth.ProviderSettings | None:
            """Hold the credentials of the configuration as secrets.

            Returns:
                A sealed copy of the configuration, or ``None``.

            """
            if value is None:
                return None
            return FlextAuthModelsAuthProviderConfig.ProviderCredentials.seal(value)

    class Providers:
        """Provider-related models namespace."""

        class Metadata(m.Value):
            """Provider metadata for registry."""

            name: Annotated[str, m.Field(..., description="Provider name")]
            version: Annotated[str, m.Field(description="Provider version")] = (
                c.Auth.PROVIDER_VERSION
            )
            capabilities: tuple[str, ...] = m.Field(
                default_factory=tuple,
                description="Provider capabilities",
            )
            extras: t.JsonMapping = m.Field(
                default_factory=lambda: MappingProxyType[str, t.JsonValue]({}),
                description="Extra attributes for the identity",
            )


__all__: list[str] = ["FlextAuthModelsAuthResponse"]
