"""OAuth2 token operations.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import override

from flext_auth import c, m, p, r, t, u
from flext_auth.providers import (
    FlextAuthOAuth2Config,
    FlextAuthOAuth2Introspection,
    FlextAuthRfcProvider,
)


class FlextAuthOAuth2Tokens(
    FlextAuthOAuth2Config,
    FlextAuthOAuth2Introspection,
    FlextAuthRfcProvider,
):
    """OAuth2 token operation owner."""

    use_pkce: bool

    @override
    def authenticate(self, credentials: t.JsonMapping) -> p.Result[p.Auth.Token]:
        """Accept an access token only after validating it.

        Args:
            credentials: Payload holding the ``access_token`` to validate.

        Returns:
            The session of the validated identity, or the validation failure.

        """
        access_token = credentials.get("access_token")
        if not isinstance(access_token, str) or not access_token:
            return r[p.Auth.Token].fail("OAuth2 authentication needs an access_token")
        return self._validated_claims(access_token).flat_map(
            lambda claims: self._identity(claims).flat_map(
                lambda identity: self._session_expiry(claims).map(
                    lambda expires_at: m.Auth.AuthSession(
                        identity_id=identity.unique_id,
                        token=access_token,
                        token_type=c.Auth.TokenTypes.BEARER.value,
                        expires_at=expires_at,
                    )
                )
            )
        )

    @staticmethod
    def _session_expiry(claims: t.JsonMapping) -> p.Result[datetime]:
        """End the session with its token.

        Returns:
            The instant the issuer states in ``exp``, or one hour from now when it
            states none, which RFC 7662 allows; failure when ``exp`` is no instant.

        """
        expiry = claims.get("exp")
        if expiry is None:
            return r[datetime].ok(u.generate_datetime_utc() + timedelta(hours=1))
        if isinstance(expiry, bool) or not isinstance(expiry, (int, float)):
            return r[datetime].fail("OAuth2 token exp is not a number")
        return u.try_(
            lambda: datetime.fromtimestamp(expiry, UTC),
            catch=(*c.EXC_OS_VALUE, OverflowError),
        ).map_error(lambda _: "OAuth2 token exp is out of range")

    @staticmethod
    def _identity(claims: t.JsonMapping) -> p.Result[p.Auth.AuthIdentity]:
        return r[p.Auth.AuthIdentity].from_validation(
            {
                **claims,
                c.Auth.KEY_CONTACT_DOMAIN: c.Auth.DEFAULT_OAUTH_CONTACT_DOMAIN,
            },
            m.Auth.AuthIdentity,
        )

    def _validated_claims(self, token: str) -> p.Result[t.JsonMapping]:
        """Read the claims of one valid token.

        Returns:
            The introspection answer of an active token, or the verified claims
            when no introspection endpoint is configured.

        """
        if self._introspection_endpoint().failure:
            return self._decode_token_claims(token)
        return self._introspect_token(token).flat_map(
            lambda claims: (
                r[t.JsonMapping].ok(claims)
                if claims.get("active") is True
                else r[t.JsonMapping].fail("OAuth2 token is inactive")
            )
        )

    @override
    def generate_token_for_user(
        self,
        user: p.Auth.AuthIdentity | t.JsonMapping,
        token_kind: str = c.Auth.TokenTypes.ACCESS.value,
        token_type: str | None = None,
        expiry_minutes: int | None = None,
    ) -> p.Result[str]:
        """Generate OAuth2 token for user.

        Args:
            user: User identity model or claims mapping.
            token_kind: Token type (access, refresh, id, bearer).
            token_type: Optional explicit token type.
            expiry_minutes: Token expiration time in minutes (optional).

        Returns:
            The encoded token string; failure on encoding errors.

        """
        return super().generate_token_for_user(
            user=user,
            token_kind=token_kind,
            token_type=token_type,
            expiry_minutes=expiry_minutes,
        )

    @property
    @override
    def rfc_version(self) -> str:
        """RFC version this provider implements (RFC 6749 for OAuth2)."""
        return "RFC 6749"

    @override
    def refresh(self, token: str | p.Auth.Token) -> p.Result[p.Auth.Token]:
        """Report that this provider holds no refresh grant.

        Args:
            token: Token that cannot be refreshed here.

        Returns:
            An explicit capability failure; no token is ever made up.

        """
        _ = token
        return r[p.Auth.Token].fail("OAuth2 provider does not refresh tokens")

    @override
    def supports(self) -> set[str]:
        """Return only the capabilities this provider performs."""
        return {"oauth2", "token", "validate"}

    @override
    def validate(self, token: str | p.Auth.Token) -> p.Result[bool]:
        """Validate OAuth2 token using composition.

        Args:
            token: Token string or token entity to validate.

        Returns:
            Whether the token passes validation.

        """
        token_text = self._extract_token_string(token)
        return self.validate_token(token_text).fold(
            on_failure=lambda exc: r[bool].fail(
                exc or "OAuth2 token validation failed",
            ),
            on_success=lambda _: r[bool].ok(value=True),
        )

    def validate_token(self, token: str) -> p.Result[p.Auth.AuthIdentity]:
        """Validate OAuth2 token and return user.

        Args:
            token: Token string to validate.

        Returns:
            The identity resolved from the token; failure when validation
            or identity mapping fails.

        """
        return self._validated_claims(token).flat_map(self._identity)


__all__: list[str] = ["FlextAuthOAuth2Tokens"]
