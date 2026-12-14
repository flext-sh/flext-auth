"""Behavioral contract tests for FlextAuthConstants.

These tests assert the observable public contract of the constants facade:
the published values callers depend on, the invariants that relate them
(derivation, ordering, membership), the immutability guarantees of the
exposed collections, and the composition reachability of the underlying
flext-core / flext-api namespaces through the facade. They intentionally
avoid poking implementation internals such as ``__mro__``.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from collections.abc import Mapping, MutableMapping
from enum import StrEnum

import flext_infra

from tests import c, t, tm


class TestsFlextAuthConstants:
    """Public-contract behavior of the FlextAuthConstants facade."""

    pytestmark = flext_infra.FlextInfraTestRunner.nodes.mark.usefixtures(
        "reset_auth_singleton"
    )

    # ----- Composition reachability (observable, not structural) -----

    @staticmethod
    def test_auth_default_timeout_is_derived_from_core_timeout() -> None:
        """Test auth default timeout is derived from core timeout."""
        tm.that(
            float(c.DEFAULT_TIMEOUT_SECONDS),
            eq=flext_infra.FlextInfraTestRunner.nodes.approx(c.Auth.DEFAULT_TIMEOUT),
        )

    # ----- Published scalar values (the public contract) -----

    @staticmethod
    @flext_infra.FlextInfraTestRunner.nodes.mark.parametrize(
        ("value", "expected"),
        [
            (c.Auth.JWT_DEFAULT_ALGORITHM, c.Auth.Algorithms.HS256),
            (c.Auth.JWT_DEFAULT_EXPIRY_MINUTES, 30),
            (c.Auth.JWT_MAX_EXPIRY_MINUTES, 1440),
            (c.Auth.JWT_ISSUER_CLAIM, "flext-auth"),
            (c.Auth.JWT_AUDIENCE_CLAIM, "flext-users"),
            (c.Auth.JWT_MIN_SECRET_KEY_LENGTH, 32),
            (c.Auth.JWT_DEFAULT_TOKEN_TYPE, "Bearer"),
            (c.Auth.CREDENTIALS_USERNAME_MIN_LENGTH, 3),
            (c.Auth.CREDENTIALS_USERNAME_MAX_LENGTH, 50),
            (c.Auth.CREDENTIALS_PASSWORD_MIN_LENGTH, 8),
            (c.Auth.CREDENTIALS_PASSWORD_MAX_LENGTH, 128),
            (c.Auth.CREDENTIALS_PASSWORD_MIN_SCORE, 3),
            (c.Auth.CREDENTIALS_PASSWORD_MIN_BCRYPT_HASH_LENGTH, 60),
            (c.Auth.SESSION_DEFAULT_EXPIRY_MINUTES, 120),
            (c.Auth.SESSION_MAX_EXPIRY_MINUTES, 1440),
            (c.Auth.SESSION_MAX_SESSIONS_PER_USER, 5),
            (c.Auth.SESSION_MIN_TOKEN_LENGTH, 32),
            (c.Auth.SECURITY_MAX_LOGIN_ATTEMPTS, 5),
            (c.Auth.SECURITY_LOCKOUT_DURATION_MINUTES, 15),
            (c.Auth.SECURITY_MAX_REQUESTS_PER_MINUTE, 60),
            (c.Auth.SECURITY_MAX_REQUESTS_PER_HOUR, 1000),
            (c.Auth.DEFAULT_MAX_RETRIES, 3),
            (c.Auth.DEFAULT_JWT_EXPIRY_MINUTES, 1440),
            (c.Auth.DEFAULT_SESSION_EXPIRY_MINUTES, 1440),
            (c.Auth.DEFAULT_MAX_SESSIONS_PER_USER, 5),
            (c.Auth.DEFAULT_HASH_ROUNDS, 12),
            (c.Auth.DEFAULT_JWT_ALGORITHM, c.Auth.Algorithms.HS256),
            (c.Auth.MAX_ATTEMPTS_DEFAULT, 5),
            (c.Auth.LOCKOUT_DURATION_MINUTES, 30),
            (c.Auth.SECRET_MIN_LENGTH, 32),
            (c.Auth.VALIDATION_DEFAULT_TOKEN_EXPIRY_MINUTES, 60),
            (c.Auth.VALIDATION_MAX_ROLE_NAME_LENGTH, 50),
            (c.Auth.VALIDATION_MAX_ROLE_DESCRIPTION_LENGTH, 500),
            (c.Auth.VALIDATION_MAX_PERMISSION_NAME_LENGTH, 100),
            (c.Auth.VALIDATION_MAX_PERMISSION_DESCRIPTION_LENGTH, 500),
            (c.Auth.OAUTH2_SCOPE_DEFAULT, "openid profile email"),
            (c.Auth.OAUTH2_FLOW_DEFAULT, "authorization_code"),
            (c.Auth.OAUTH2_USE_PKCE_DEFAULT, True),
        ],
        ids=[
            "jwt-default-algorithm",
            "jwt-default-expiry-minutes",
            "jwt-max-expiry-minutes",
            "jwt-issuer-claim",
            "jwt-audience-claim",
            "jwt-min-secret-key-length",
            "jwt-default-token-type",
            "credentials-username-min-length",
            "credentials-username-max-length",
            "credentials-password-min-length",
            "credentials-password-max-length",
            "credentials-password-min-score",
            "credentials-password-min-bcrypt-hash-length",
            "session-default-expiry-minutes",
            "session-max-expiry-minutes",
            "session-max-sessions-per-user",
            "session-min-token-length",
            "security-max-login-attempts",
            "security-lockout-duration-minutes",
            "security-max-requests-per-minute",
            "security-max-requests-per-hour",
            "default-max-retries",
            "default-jwt-expiry-minutes",
            "default-session-expiry-minutes",
            "default-max-sessions-per-user",
            "default-hash-rounds",
            "default-jwt-algorithm",
            "max-attempts-default",
            "lockout-duration-minutes",
            "secret-min-length",
            "validation-default-token-expiry-minutes",
            "validation-max-role-name-length",
            "validation-max-role-description-length",
            "validation-max-permission-name-length",
            "validation-max-permission-description-length",
            "oauth2-scope-default",
            "oauth2-flow-default",
            "oauth2-use-pkce-default",
        ],
    )
    def test_published_scalar_constants_hold_their_contract_value(
        value: str | float,
        expected: str | float,
    ) -> None:
        """Test published scalar constants hold their contract value."""
        tm.that(value, eq=expected)

    @staticmethod
    @flext_infra.FlextInfraTestRunner.nodes.mark.parametrize(
        ("code", "expected"),
        [
            (c.Auth.ERROR_INVALID_CREDENTIALS, "INVALID_CREDENTIALS"),
            (c.Auth.ERROR_ACCOUNT_LOCKED, "ACCOUNT_LOCKED"),
            (c.Auth.ERROR_ACCOUNT_DISABLED, "ACCOUNT_DISABLED"),
        ],
    )
    def test_error_codes_expose_stable_machine_readable_strings(
        code: str,
        expected: str,
    ) -> None:
        """Test error codes expose stable machine readable strings."""
        tm.that(code, eq=expected)

    # ----- StrEnum behavior: string identity + membership -----

    @staticmethod
    @flext_infra.FlextInfraTestRunner.nodes.mark.parametrize(
        ("member", "expected"),
        [
            (c.Auth.TokenTypes.ACCESS, "access"),
            (c.Auth.TokenTypes.REFRESH, "refresh"),
            (c.Auth.TokenTypes.API, "api"),
            (c.Auth.TokenTypes.BEARER, "bearer"),
            (c.Auth.ProviderTypes.BASIC, "basic"),
            (c.Auth.ProviderTypes.JWT, "jwt"),
            (c.Auth.ProviderTypes.OAUTH2, "oauth2"),
            (c.Auth.ProviderTypes.SAML, "saml"),
            (c.Auth.ProviderTypes.LDAP, "ldap"),
            (c.Auth.ProviderTypes.CERTIFICATE, "certificate"),
            (c.Auth.ProviderTypes.KERBEROS, "kerberos"),
            (c.Auth.ProviderTypes.APIKEY, "apikey"),
            (c.Auth.RoleTypes.ADMIN, "admin"),
            (c.Auth.RoleTypes.USER, c.ContextScope.USER),
            (c.Auth.RoleTypes.MODERATOR, "moderator"),
            (c.Auth.RoleTypes.GUEST, "guest"),
            (c.Auth.PermissionTypes.READ, "read"),
            (c.Auth.PermissionTypes.WRITE, "write"),
            (c.Auth.PermissionTypes.DELETE, "delete"),
            (c.Auth.PermissionTypes.ADMIN, "admin"),
            (c.Auth.Algorithms.HS256, "HS256"),
            (c.Auth.Algorithms.RS256, "RS256"),
            (c.Auth.Algorithms.ES256, "ES256"),
        ],
        ids=repr,
    )
    def test_enum_members_are_str_equal_to_their_wire_value(
        member: StrEnum,
        expected: str,
    ) -> None:
        # StrEnum contract: a member is interchangeable with its string value.
        """Test enum members are str equal to their wire value."""
        tm.that(member, is_=str)
        tm.that(member, eq=expected)
        tm.that(member.value, eq=expected)

    @staticmethod
    @flext_infra.FlextInfraTestRunner.nodes.mark.parametrize(
        "enum_cls",
        [
            c.Auth.TokenTypes,
            c.Auth.ProviderTypes,
            c.Auth.RoleTypes,
            c.Auth.PermissionTypes,
            c.Auth.Algorithms,
        ],
    )
    def test_enum_construction_round_trips_from_wire_value(
        enum_cls: type[StrEnum],
    ) -> None:
        """Test enum construction round trips from wire value."""
        for member in enum_cls:
            tm.that(enum_cls(member.value) is member, eq=True)

    # ----- Derivation invariants: frozensets mirror their StrEnum -----

    @staticmethod
    @flext_infra.FlextInfraTestRunner.nodes.mark.parametrize(
        ("valid_set", "enum_cls"),
        [
            (c.Auth.VALID_TOKEN_TYPES, c.Auth.TokenTypes),
            (c.Auth.VALID_PROVIDER_TYPES, c.Auth.ProviderTypes),
            (c.Auth.VALID_ROLE_TYPES, c.Auth.RoleTypes),
            (c.Auth.VALID_PERMISSION_TYPES, c.Auth.PermissionTypes),
        ],
    )
    def test_valid_value_set_is_exactly_the_enum_value_set(
        valid_set: frozenset[str],
        enum_cls: type[StrEnum],
    ) -> None:
        """Test valid value set is exactly the enum value set."""
        tm.that(valid_set, eq={member.value for member in enum_cls})

    @staticmethod
    def test_default_jwt_algorithm_is_a_supported_algorithm() -> None:
        """Test default jwt algorithm is a supported algorithm."""
        tm.that({a.value for a in c.Auth.Algorithms}, has=c.Auth.JWT_DEFAULT_ALGORITHM)

    @staticmethod
    def test_default_oauth2_flow_is_a_supported_flow() -> None:
        """Test default oauth2 flow is a supported flow."""
        tm.that(c.Auth.OAUTH2_FLOWS, has=c.Auth.OAUTH2_FLOW_DEFAULT)

    # ----- Ordering invariants between related bounds -----

    @staticmethod
    @flext_infra.FlextInfraTestRunner.nodes.mark.parametrize(
        ("low", "high"),
        [
            (
                c.Auth.CREDENTIALS_USERNAME_MIN_LENGTH,
                c.Auth.CREDENTIALS_USERNAME_MAX_LENGTH,
            ),
            (
                c.Auth.CREDENTIALS_PASSWORD_MIN_LENGTH,
                c.Auth.CREDENTIALS_PASSWORD_MAX_LENGTH,
            ),
            (c.Auth.JWT_DEFAULT_EXPIRY_MINUTES, c.Auth.JWT_MAX_EXPIRY_MINUTES),
            (c.Auth.SESSION_DEFAULT_EXPIRY_MINUTES, c.Auth.SESSION_MAX_EXPIRY_MINUTES),
        ],
    )
    def test_lower_bound_never_exceeds_its_paired_upper_bound(
        low: int,
        high: int,
    ) -> None:
        """Test lower bound never exceeds its paired upper bound."""
        tm.that(low <= high, truth=True)

    # ----- Immutability guarantees of exposed collections -----

    @staticmethod
    @flext_infra.FlextInfraTestRunner.nodes.mark.parametrize(
        "valid_set",
        [
            c.Auth.VALID_TOKEN_TYPES,
            c.Auth.VALID_PROVIDER_TYPES,
            c.Auth.VALID_ROLE_TYPES,
            c.Auth.VALID_PERMISSION_TYPES,
            c.Auth.OAUTH2_FLOWS,
        ],
    )
    def test_exposed_membership_sets_are_immutable(
        valid_set: frozenset[str],
    ) -> None:
        """Test exposed membership sets are immutable."""
        tm.that(valid_set, is_=frozenset)
        tm.fail(hasattr(valid_set, "add"))

    @staticmethod
    @flext_infra.FlextInfraTestRunner.nodes.mark.parametrize(
        "mapping",
        [c.Auth.VALIDATION_LIMITS, c.Auth.SUCCESS_AUTH_RESPONSE],
    )
    def test_exposed_mappings_provide_read_only_contracts(
        mapping: Mapping[str, t.JsonValue],
    ) -> None:
        """Published mappings do not advertise a mutable interface."""
        tm.fail(isinstance(mapping, MutableMapping))

    # ----- Mapping contract: required keys and payload shape -----

    @staticmethod
    @flext_infra.FlextInfraTestRunner.nodes.mark.parametrize(
        "key",
        ["MAX_USERNAME_LENGTH", "MIN_PASSWORD_LENGTH", "DEFAULT_TIMEOUT"],
    )
    def test_validation_limits_publishes_required_keys(key: str) -> None:
        """Test validation limits publishes required keys."""
        tm.that(c.Auth.VALIDATION_LIMITS, has=key)

    @staticmethod
    def test_success_response_template_reports_success_status() -> None:
        """Test success response template reports success status."""
        response = c.Auth.SUCCESS_AUTH_RESPONSE
        tm.that(response["status"], eq="success")
        tm.that(response["message"], eq="Authentication successful")
