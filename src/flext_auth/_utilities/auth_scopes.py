"""Keycloak realm-token verification and canonical access-scope utilities.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from flext_api import r, u

import flext_auth
from flext_auth import c, e, m, p, t


class FlextAuthUtilitiesAuthScopes:
    """Verify Keycloak access tokens and derive and enforce canonical scopes."""

    @staticmethod
    def bearer_token(authorization: str) -> p.Result[str]:
        """Extract the credential of a ``Bearer`` Authorization value.

        Args:
            authorization: ``Authorization`` header value.

        Returns:
            The bearer credential, or an ``AUTHENTICATION_ERROR`` failure for any
            other scheme.

        """
        scheme, _, token = authorization.partition(" ")
        if scheme.lower() != c.Auth.AuthorizationSchemes.BEARER.lower() or not token:
            return r[str].fail(
                c.Auth.KEYCLOAK_MISSING_BEARER,
                error_code=c.ErrorCode.AUTHENTICATION_ERROR,
            )
        return r[str].ok(token)

    @staticmethod
    def keycloak_signing_keys(issuer: str) -> t.Auth.SigningKeySource:
        """Build the cached signing-key source of one Keycloak realm.

        Args:
            issuer: Normalized realm issuer URL.

        Returns:
            Realm signing keys at ``flext_auth.config.Auth.keycloak.jwks_path``.

        """
        limits = flext_auth.config.Auth.keycloak.signing_keys
        return flext_auth.FlextAuthTokenSigning.nodes.PyJWKClient(
            f"{issuer}{flext_auth.config.Auth.keycloak.jwks_path}",
            lifespan=limits.lifespan_seconds,
            timeout=limits.timeout_seconds,
            cooldown_duration=limits.cooldown_seconds,
        )

    @staticmethod
    def decode_keycloak_token(
        token: str,
        signing_keys: t.Auth.SigningKeySource,
        *,
        issuer: str,
        audience: str,
    ) -> p.Result[t.Auth.TokensClaimMap]:
        """Verify a Keycloak access token against its realm signing keys.

        The signature (with the key's own algorithm, restricted to the
        configured realm algorithms), ``exp``, ``iss``, ``aud`` and the
        access-token ``typ`` are all verified.

        Args:
            token: Compact JWS access token.
            signing_keys: Signing-key source of the realm.
            issuer: Expected ``iss`` claim.
            audience: Expected ``aud`` claim.

        Returns:
            The verified claims. An unavailable key set fails with
            ``EXTERNAL_SERVICE_ERROR``; an invalid token, or one that is not an
            access token, with ``AUTHENTICATION_ERROR``.

        """
        policy = flext_auth.config.Auth.keycloak
        try:
            signing_key = signing_keys.get_signing_key_from_jwt(token)
        except flext_auth.FlextAuthTokenSigning.nodes.PyJWKClientConnectionError as exc:
            return r[t.Auth.TokensClaimMap].fail(
                f"{c.Auth.KEYCLOAK_SIGNING_KEYS_UNAVAILABLE}: {exc}",
                error_code=c.ErrorCode.EXTERNAL_SERVICE_ERROR,
                exception=exc,
            )
        except flext_auth.FlextAuthTokenSigning.nodes.PyJWTError as exc:
            return r[t.Auth.TokensClaimMap].fail(
                f"{c.Auth.KEYCLOAK_REJECTED_CREDENTIAL}: {exc}",
                error_code=c.ErrorCode.AUTHENTICATION_ERROR,
                exception=exc,
            )
        try:
            claims = u.json_dict_adapter().validate_python(
                flext_auth.FlextAuthTokenSigning.nodes.decode(
                    token,
                    signing_key,
                    algorithms=list(policy.algorithms),
                    audience=audience,
                    issuer=issuer,
                    leeway=policy.leeway_seconds,
                    options={"require": ["exp", "iss", "aud"]},
                )
            )
        except flext_auth.FlextAuthTokenSigning.nodes.PyJWTError as exc:
            return r[t.Auth.TokensClaimMap].fail(
                f"{c.Auth.KEYCLOAK_REJECTED_CREDENTIAL}: {exc}",
                error_code=c.ErrorCode.AUTHENTICATION_ERROR,
                exception=exc,
            )
        except c.ValidationError as exc:
            return r[t.Auth.TokensClaimMap].fail(
                f"Keycloak claim validation failed: {e.error_text(exc)}",
                error_code=c.ErrorCode.AUTHENTICATION_ERROR,
                exception=exc,
            )
        if claims.get("typ") != policy.access_token_type:
            return r[t.Auth.TokensClaimMap].fail(
                c.Auth.KEYCLOAK_NOT_ACCESS_CREDENTIAL,
                error_code=c.ErrorCode.AUTHENTICATION_ERROR,
            )
        return r[t.Auth.TokensClaimMap].ok(claims)

    @staticmethod
    def keycloak_scopes(claims: t.Auth.TokensClaimMap) -> p.Result[frozenset[str]]:
        """Derive canonical scopes from exact Keycloak group paths and realm roles.

        A ``flext_auth.config.Auth.keycloak.scope_rules`` rule grants its scope when one
        of its group paths or realm roles is held exactly.

        Args:
            claims: Verified token claim mapping.

        Returns:
            The granted canonical scopes; failure when the claims violate the
            Keycloak claim contract.

        """
        try:
            parsed = m.Auth.KeycloakClaims.model_validate(claims)
        except c.ValidationError as exc:
            return r[frozenset[str]].fail(
                f"Keycloak claim validation failed: {e.error_text(exc)}",
                error_code=c.ErrorCode.AUTHENTICATION_ERROR,
                exception=exc,
            )
        groups = frozenset(parsed.groups)
        roles = frozenset(parsed.realm_access.roles)
        return r[frozenset[str]].ok(
            frozenset(
                rule.scope
                for rule in flext_auth.config.Auth.keycloak.scope_rules
                if not groups.isdisjoint(rule.groups)
                or not roles.isdisjoint(rule.roles)
            )
        )

    @staticmethod
    def require_scope(
        granted: frozenset[str],
        required_scope: str | None = None,
    ) -> p.Result[frozenset[str]]:
        """Enforce one required scope; the configured superuser scope satisfies any.

        Args:
            granted: Canonical scopes granted to the caller.
            required_scope: Scope the operation requires; the configured
                ``default_required_scope`` when omitted.

        Returns:
            The granted scopes, or an ``AUTHORIZATION_ERROR`` failure naming the
            missing scope.

        """
        policy = flext_auth.config.Auth.keycloak
        required = required_scope or policy.default_required_scope
        if granted.isdisjoint({required, policy.superuser_scope}):
            return r[frozenset[str]].fail(
                f"{c.Auth.KEYCLOAK_MISSING_SCOPE} {required!r}",
                error_code=c.ErrorCode.AUTHORIZATION_ERROR,
            )
        return r[frozenset[str]].ok(granted)


__all__: list[str] = ["FlextAuthUtilitiesAuthScopes"]
