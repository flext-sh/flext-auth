"""OAuth 2.0 client credentials grant models.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from collections.abc import Mapping
from types import MappingProxyType
from urllib.parse import urlsplit

from flext_api import FlextApi, m

from flext_auth import c, p, t


class FlextAuthModelsClientCredentials:
    """Client credentials grant model namespace."""

    class ClientCredentialsOptions(m.ArbitraryTypesModel):
        """Client registration and transport of one token source."""

        token_endpoint: str = m.Field(description="Token endpoint URL")
        client_id: t.NonEmptyStr = m.Field(description="Client identifier")
        client_secret: t.SecretStr = m.Field(description="Client secret", exclude=True)
        scope: str | None = m.Field(default=None, description="Requested scope")
        client_authentication: c.Auth.ClientAuthentication = m.Field(
            default=c.Auth.ClientAuthentication.BASIC,
            description="How the client authenticates to the token endpoint",
        )
        parameters: Mapping[str, str] = m.Field(
            default_factory=lambda: MappingProxyType[str, str]({}),
            description="Issuer-specific form fields, such as audience",
        )
        expiry_leeway_seconds: t.NonNegativeInt = m.Field(
            default=30, description="Renew this long before the token expires"
        )
        requester: t.Port[p.Api.Requester] = m.Field(
            default_factory=FlextApi,
            exclude=True,
            description="HTTP capability that reaches the token endpoint",
        )

        @m.field_validator("token_endpoint")
        @classmethod
        def require_confidential_endpoint(cls, value: str) -> str:
            """Refuse to send the client secret in clear text.

            Returns:
                The endpoint, when it is HTTPS or a loopback address.

            Raises:
                ValueError: If the secret would leave the host unencrypted.

            """
            parts = urlsplit(value)
            if parts.scheme == "https" and parts.hostname:
                return value
            if parts.scheme == "http" and parts.hostname in c.Auth.LOOPBACK_HOSTS:
                return value
            msg = "token_endpoint must use https outside the loopback interface"
            raise ValueError(msg)

    class ClientCredentialsGrant(m.FlexibleInternalModel):
        """Successful token endpoint answer (RFC 6749, section 5.1)."""

        access_token: t.NonEmptyStr = m.Field(
            description="Issued access token", repr=False
        )
        token_type: str = m.Field(
            pattern=r"^[Bb][Ee][Aa][Rr][Ee][Rr]$",
            description="Only bearer tokens are usable",
        )
        expires_in: t.NonNegativeInt | None = m.Field(
            default=None, description="Lifetime in seconds, when the issuer states it"
        )


__all__: list[str] = ["FlextAuthModelsClientCredentials"]
