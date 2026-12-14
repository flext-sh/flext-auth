"""Behavioral tests for public Auth settings and business policy.

Exercises observable settings behavior (defaults, validation, immutability,
env overrides, secret handling) and the token flow that consumes the
configured expiry, all through the public API only. Every project field is
accessed through the canonical nested namespace ``settings.Auth.*``.

Copyright (c) 2025 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from collections.abc import MutableMapping

import flext_infra
from pydantic_settings import EnvSettingsSource

from flext_auth import FlextAuth, FlextAuthConfig, FlextAuthSettings
from tests import TestsFlextAuthUtilities, c, m, t, tm


class TestsFlextAuthConfig:
    """Behavioral contract for FlextAuthSettings and its consumers."""

    pytestmark = flext_infra.FlextInfraTestRunner.nodes.mark.usefixtures(
        "reset_auth_singleton"
    )

    @flext_infra.FlextInfraTestRunner.nodes.fixture
    @staticmethod
    def settings() -> FlextAuthSettings:
        """Provide the current global settings instance.

        Returns:
            The resulting ``FlextAuthSettings``.

        """
        return FlextAuthSettings.fetch_global()

    @staticmethod
    def test_default_settings_expose_positive_expiry_and_string_algorithm(
        settings: FlextAuthSettings,
    ) -> None:
        """Default settings satisfy the documented value invariants."""
        tm.that(settings, is_=FlextAuthSettings)
        tm.that(settings.Auth.expiry_minutes, gt=0)
        tm.that(
            settings.Auth.session_expiry_minutes,
            gt=0,
        )
        tm.that(
            settings.Auth.max_sessions_per_user,
            gt=0,
        )
        tm.that(settings.Auth.algorithm, is_=str)

    @staticmethod
    @flext_infra.FlextInfraTestRunner.nodes.mark.parametrize(
        ("field_name", "expected"),
        [
            ("algorithm", c.Auth.DEFAULT_JWT_ALGORITHM),
            ("issuer", c.Auth.DEFAULT_ISSUER),
            ("audience", c.Auth.DEFAULT_AUDIENCE),
            ("expiry_minutes", c.Auth.DEFAULT_JWT_EXPIRY_MINUTES),
            ("session_expiry_minutes", c.Auth.DEFAULT_SESSION_EXPIRY_MINUTES),
            ("max_sessions_per_user", c.Auth.DEFAULT_MAX_SESSIONS_PER_USER),
            ("hash_rounds", c.Auth.DEFAULT_HASH_ROUNDS),
        ],
    )
    def test_field_defaults_match_declared_constants(
        field_name: str,
        expected: str | int,
    ) -> None:
        """Freshly constructed settings default each field to its constant."""
        settings = FlextAuthSettings.model_validate({})
        tm.that(
            getattr(settings.Auth, field_name),
            eq=expected,
        )

    @staticmethod
    def test_clone_returns_new_instance_and_leaves_original_unchanged(
        settings: FlextAuthSettings,
    ) -> None:
        """Cloning produces an independent copy with the requested override."""
        original_expiry = settings.Auth.expiry_minutes

        clone = settings.clone(Auth={"expiry_minutes": original_expiry + 5})

        tm.fail(clone is settings)
        tm.that(
            clone.Auth.expiry_minutes,
            eq=original_expiry + 5,
        )
        tm.that(
            settings.Auth.expiry_minutes,
            eq=original_expiry,
        )

    @staticmethod
    def test_model_copy_applies_multiple_overrides(
        settings: FlextAuthSettings,
    ) -> None:
        """model_copy overrides all requested fields in the returned copy."""
        updated = settings.model_copy(
            update={
                "Auth": settings.Auth.model_copy(
                    update={"expiry_minutes": 60, "hash_rounds": 12},
                ),
            },
        )
        tm.that(updated.Auth.expiry_minutes, eq=60)
        tm.that(updated.Auth.hash_rounds, eq=12)

    @staticmethod
    @flext_infra.FlextInfraTestRunner.nodes.mark.parametrize(
        "overrides",
        [
            {"hash_rounds": c.Auth.HASH_ROUNDS_MIN - 1},
            {"hash_rounds": c.Auth.HASH_ROUNDS_MAX + 1},
            {"expiry_minutes": 0},
            {"session_expiry_minutes": -1},
            {"secret_key": "x" * (c.Auth.SECRET_MIN_LENGTH - 1)},
        ],
    )
    def test_construction_rejects_out_of_contract_values(
        overrides: t.JsonMapping,
    ) -> None:
        """Values outside the declared bounds fail model validation."""
        with flext_infra.FlextInfraTestRunner.nodes.raises(m.ValidationError):
            FlextAuthSettings.model_validate({"Auth": overrides})

    @staticmethod
    def test_auth_secret_property_wraps_secret_key_as_secret_str() -> None:
        """auth_secret exposes the secret_key as a SecretStr round-trip."""
        secret_value = "x" * (c.Auth.SECRET_MIN_LENGTH + 4)

        settings = FlextAuthSettings.model_validate({
            "Auth": {"secret_key": secret_value},
        })

        tm.that(
            settings.Auth.auth_secret,
            is_=t.SecretStr,
        )
        tm.that(
            settings.Auth.auth_secret.get_secret_value(),
            eq=settings.Auth.secret_key,
        )

    @staticmethod
    def test_secret_str_input_is_normalized_to_plain_string_field() -> None:
        """A SecretStr passed for secret_key is stored as its plain value."""
        raw = "y" * (c.Auth.SECRET_MIN_LENGTH + 8)

        settings = FlextAuthSettings.model_validate({
            "Auth": {"secret_key": t.SecretStr(raw)},
        })

        tm.that(settings.Auth.secret_key, is_=str)
        tm.that(settings.Auth.secret_key, eq=raw)

    @staticmethod
    def test_environment_prefix_overrides_defaults() -> None:
        """FLEXT_AUTH_ prefixed env vars override the field defaults."""
        env_prefix = FlextAuthSettings.model_config.get("env_prefix")
        nested_delimiter = FlextAuthSettings.model_config.get("env_nested_delimiter")
        expiry_minutes = c.Auth.DEFAULT_JWT_EXPIRY_MINUTES + 1
        algorithm = c.Auth.Algorithms.RS256.value
        with TestsFlextAuthUtilities.Tests.env_vars_context({
            f"{env_prefix}AUTH{nested_delimiter}EXPIRY_MINUTES": expiry_minutes,
            f"{env_prefix}AUTH{nested_delimiter}ALGORITHM": algorithm,
        }):
            settings = FlextAuthSettings.model_validate({})
            tm.that(
                settings.Auth.expiry_minutes,
                eq=expiry_minutes,
            )
            tm.that(
                settings.Auth.algorithm,
                eq=algorithm,
            )

    @staticmethod
    def test_create_token_fails_for_unknown_identity(
        settings: FlextAuthSettings,
    ) -> None:
        """Token creation fails for an unregistered identity."""
        auth = FlextAuth(runtime_settings=settings)

        result = auth.create_token(identity_id="missing-user")

        tm.fail(result.success)
        tm.that(result.error, none=False)
        tm.that(
            c.ContextScope.USER in (result.error or "").lower(),
            eq=True,
        )

    @staticmethod
    @flext_infra.FlextInfraTestRunner.nodes.mark.parametrize("identity_id", ["", "   "])
    def test_create_token_rejects_blank_identity(
        settings: FlextAuthSettings,
        identity_id: str,
    ) -> None:
        """Blank identity ids are rejected before any token is produced."""
        auth = FlextAuth(runtime_settings=settings)

        result = auth.create_token(identity_id=identity_id)

        tm.fail(result.success)
        tm.that(result.error, none=False)

    @staticmethod
    def test_create_token_succeeds_for_registered_identity(
        settings: FlextAuthSettings,
    ) -> None:
        """A registered identity yields a well-formed JWT via the public API."""
        auth = FlextAuth(runtime_settings=settings)

        register_result = auth.register_user(
            "config-token-user",
            "config-token-user@example.com",
            "ConfigTokenPass123!",
        )
        tm.ok(register_result.success)

        token_result = auth.create_token(identity_id=register_result.value.unique_id)

        tm.ok(token_result.success)
        tm.that(token_result.value, is_=str)
        token_text: str = token_result.value
        tm.that(len(token_text), gt=0)
        tm.that(token_text.count("."), eq=2)

    @staticmethod
    def test_yaml_policy_is_typed_frozen_and_retains_validated_identity() -> None:
        """Packaged policy admits YAML sequences and rejects later assignment."""
        policy = FlextAuthConfig.fetch_global().Auth
        tm.that(policy.oauth2.flows, is_=tuple)
        tm.rejects_assignment(
            policy.jwt,
            "min_secret_key_length",
            policy.jwt.min_secret_key_length + 1,
            expected=m.ValidationError,
        )
        with FlextAuthConfig.singleton_disabled():
            config = FlextAuthConfig.model_validate({"Auth": policy})
        tm.ok(config.Auth is policy)

    @staticmethod
    @flext_infra.FlextInfraTestRunner.nodes.mark.parametrize(
        "invalid_policy",
        [
            {"unexpected_policy": True},
            {"jwt": {"min_secret_key_length": c.ParserBooleanToken.ONE}},
            {"oauth2": {"flows": [False]}},
        ],
    )
    def test_yaml_policy_rejects_unknown_fields_and_wrong_scalar_types(
        invalid_policy: t.JsonMapping,
    ) -> None:
        """Malformed policy fails at the public config boundary without coercion."""
        with (
            FlextAuthConfig.singleton_disabled(),
            flext_infra.FlextInfraTestRunner.nodes.raises(m.ValidationError),
        ):
            FlextAuthConfig.model_validate({"Auth": invalid_policy})

    @staticmethod
    def test_yaml_policy_preserves_text_and_accepts_json_sequences() -> None:
        """Strict validation keeps policy text and native JSON sequence semantics."""
        original = FlextAuthConfig.fetch_global().Auth
        name = f"  {original.name}  "
        issuer = f"  {original.jwt.issuer_claim}  "
        scope = f"  {original.oauth2.default_scope}  "
        with FlextAuthConfig.singleton_disabled():
            config = FlextAuthConfig.model_validate({
                "Auth": {
                    "name": name,
                    "jwt": {"issuer_claim": issuer},
                    "oauth2": {
                        "default_scope": scope,
                        "flows": list(original.oauth2.flows),
                    },
                },
            })
        tm.that(config.Auth.name, eq=name)
        tm.that(config.Auth.jwt.issuer_claim, eq=issuer)
        tm.that(config.Auth.oauth2.default_scope, eq=scope)
        tm.that(config.Auth.oauth2.flows, eq=original.oauth2.flows)

    @staticmethod
    @flext_infra.FlextInfraTestRunner.nodes.mark.parametrize(
        "nested_environment", [False, True]
    )
    def test_yaml_policy_keeps_environment_and_parameter_precedence(
        *,
        nested_environment: bool,
    ) -> None:
        """Native environment capabilities preserve YAML and parameter precedence."""
        minimum = FlextAuthConfig.fetch_global().Auth.jwt.min_secret_key_length
        env_minimum = minimum + 1
        parameter_minimum = minimum + 2
        source = EnvSettingsSource(FlextAuthConfig)
        prefix = source.env_prefix
        delimiter = source.env_nested_delimiter
        environment: MutableMapping[str, str] = {}
        expected_minimum = minimum
        if not nested_environment:
            environment[f"{prefix}Auth"] = TestsFlextAuthUtilities.Cli.json_dumps({
                "jwt": {"min_secret_key_length": env_minimum},
            }).unwrap()
            expected_minimum = env_minimum
        elif delimiter:
            environment[
                f"{prefix}Auth{delimiter}jwt{delimiter}min_secret_key_length"
            ] = str(env_minimum)
            expected_minimum = env_minimum
        with (
            TestsFlextAuthUtilities.Tests.env_vars_context(environment),
            FlextAuthConfig.singleton_disabled(),
        ):
            from_environment = FlextAuthConfig.model_validate({})
            from_parameters = FlextAuthConfig.model_validate({
                "Auth": {"jwt": {"min_secret_key_length": parameter_minimum}},
            })
        tm.that(from_environment.Auth.jwt.min_secret_key_length, eq=expected_minimum)
        tm.that(from_parameters.Auth.jwt.min_secret_key_length, eq=parameter_minimum)
