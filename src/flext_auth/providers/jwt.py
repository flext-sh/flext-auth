"""JWT authentication provider for FLEXT.

This module provides JWT-based authentication for FLEXT applications.

Copyright (c) 2025 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from collections.abc import MutableSequence
from typing import override

from flext_auth import FlextAuthSettings, c, p, r, t
from flext_auth.providers import FlextAuthJwtTokenValidator, FlextAuthProvider


class FlextAuthJwtProvider(FlextAuthProvider, p.Auth.FlextAuthBaseProvider):
    """JWT-based authentication provider."""

    def __init__(self, settings: t.ConfigurationMapping | None = None) -> None:
        """Hold the configuration only with a key that the settings would accept.

        Args:
            settings: Provider configuration mapping with scalar values.

        """
        if settings and "secret_key" in settings:
            _ = FlextAuthSettings.AuthSettings.model_validate({
                "secret_key": settings["secret_key"]
            })
        super().__init__(settings)

    @staticmethod
    def with_configuration(
        configuration: t.ConfigurationMapping,
    ) -> p.Result[p.Auth.FlextAuthBaseProvider]:
        """Build a JWT replacement using this owner's complete dependency graph.

        Args:
            configuration: Provider configuration mapping with scalar values.

        Returns:
            A new JWT provider built from the supplied configuration; failure
            when it brings no key that the settings would accept.

        """
        if not configuration.get("secret_key"):
            return r[p.Auth.FlextAuthBaseProvider].fail("JWT secret_key not configured")
        try:
            provider = FlextAuthJwtProvider(settings=configuration)
        except c.ValidationError as exc:
            return r[p.Auth.FlextAuthBaseProvider].fail_op("JWT configuration", exc)
        return r[p.Auth.FlextAuthBaseProvider].ok(provider)

    @property
    def rfc_version(self) -> str:
        """RFC version this provider implements (RFC 7519 for JWT)."""
        return "RFC 7519"

    @override
    def supports(self) -> set[str]:
        """Get supported authentication methods.

        Returns:
            Set of supported methods (e.g., {"jwt", "validate", "refresh"}).

        """
        return {"jwt", "validate", "refresh"}

    @override
    def validate(self, token: str | p.Auth.Token) -> p.Result[bool]:
        """Validate JWT token.

        Args:
            token: Token string or token entity to validate.

        Returns:
            Whether the token is accepted.

        """
        return self.validate_token(self._extract_token_string(token))

    def validate_token(self, token: str) -> p.Result[bool]:
        """Validate JWT token.

        Args:
            token: Token to validate.

        Returns:
            Whether the token passes signature and claim validation.

        """
        validator = FlextAuthJwtTokenValidator(self)
        return validator.validate_token(token).map(lambda _payload: True)


__all__: MutableSequence[str] = ["FlextAuthJwtProvider"]
