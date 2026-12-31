"""A credential never reaches the text form of the value that carries it.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from typing import cast

from flext_infra import FlextInfraTestRunner

from tests import (
    FlextAuth,
    FlextAuthApiKeyProvider,
    FlextAuthBasicProvider,
    FlextAuthJwtProvider,
    FlextAuthOAuth2Provider,
    FlextAuthProvider,
    FlextAuthSettings,
    c,
    m,
    t,
    tm,
    u,
)


class TestsFlextAuthCredentialDisplay:
    """Text form of settings, provider configuration, identities and tokens."""

    MARKER = "credential-that-no-log-may-show-0123456789"

    @FlextInfraTestRunner.nodes.mark.parametrize(
        ("model", "values"),
        [
            (FlextAuthSettings.AuthSettings, {"secret_key": MARKER}),
            (
                m.Auth.ProviderConfig,
                {"name": "n", "type": "t", "secret_key": MARKER},
            ),
            (
                m.Auth.ProviderConfig,
                {"name": "n", "type": "t", "client_secret": MARKER},
            ),
            (m.Auth.CredentialValidation, {"username": "u", "password": MARKER}),
            (
                m.Auth.ClientCredentialsGrant,
                {"access_token": MARKER, "token_type": "Bearer"},
            ),
            (
                m.Auth.AuthIdentityRequest,
                {"name": "user", "contact": "u@example.com", "credential": MARKER},
            ),
            (m.Auth.KerberosTicketData, {"ticket": MARKER}),
            (m.Auth.UserIdentityExtras, {"token": MARKER}),
            (
                m.Auth.AuthIdentity,
                {"name": "user", "contact": "u@example.com", "token": MARKER},
            ),
            (
                m.Auth.AuthIdentity,
                {"name": "user", "contact": "u@example.com", "credential_hash": MARKER},
            ),
            (
                m.Auth.AuthSession,
                {"identity_id": "i", "token": MARKER, "expires_at": u.now()},
            ),
            (
                m.Auth.AuthSession,
                {
                    "identity_id": "i",
                    "token": "other",
                    "refresh_token": MARKER,
                    "expires_at": u.now(),
                },
            ),
        ],
    )
    def test_the_text_form_hides_the_credential(
        self, model: type[m.BaseModel], values: t.MappingKV[str, t.JsonValue]
    ) -> None:
        """Neither ``repr`` nor ``str`` shows the value."""
        carrier = model.model_validate(values)
        tm.that(repr(carrier), lacks=self.MARKER)
        tm.that(str(carrier), lacks=self.MARKER)

    def test_the_signing_secret_leaves_no_trace_and_still_signs(self) -> None:
        """Settings and registration hide the key that signs a valid token."""
        settings = FlextAuthSettings.model_validate({
            "Auth": {"secret_key": self.MARKER}
        })
        auth = FlextAuth(runtime_settings=settings)
        registration = tm.ok(auth.fetch_registration(c.Auth.ProviderTypes.JWT.value))
        for shown in (
            repr(settings),
            settings.model_dump_json(),
            repr(registration),
            repr(registration.model_dump()),
        ):
            tm.that(shown, lacks=self.MARKER)
        identity = tm.ok(
            auth.register_user("signer", "signer@example.com", c.TEST_CREDENTIAL)
        )
        token = tm.ok(auth.create_token(identity.unique_id))
        claims = tm.ok(
            u.Auth.decode_token(
                token,
                {"secret_key": self.MARKER, "audience": settings.Auth.audience},
            )
        )
        tm.that(claims, has="sub")

    def test_a_provider_configuration_mapping_hides_its_credentials(self) -> None:
        """Plain text given in a mapping is held as a secret and never shown."""
        credentials = ("secret_key", "client_secret", "password")
        given = dict.fromkeys(credentials, self.MARKER) | {
            "client_id": "client",
            "token_endpoint": "https://idp.example.com/token",
        }
        auth = FlextAuth()
        provider = FlextAuthOAuth2Provider(given)
        tm.ok(auth.register_provider("mapped", provider, configuration=given))
        fetched = auth.fetch_config("mapped")
        registration = tm.ok(auth.fetch_registration("mapped"))
        for shown in (
            fetched,
            tm.ok(fetched),
            provider.settings,
            registration,
            registration.configuration,
        ):
            tm.that(repr(shown), lacks=self.MARKER)
            tm.that(str(shown), lacks=self.MARKER)
        for name in credentials:
            held = tm.ok(fetched)[name]
            assert isinstance(held, t.SecretStr)
            tm.that(held.get_secret_value(), eq=self.MARKER)
        tm.that(given["client_secret"], eq=self.MARKER)

    @FlextInfraTestRunner.nodes.mark.parametrize("form", ["key", "mask", "absent"])
    def test_only_the_key_replaces_the_signing_key(self, form: str) -> None:
        """A mask or a missing key is refused and the registered key still signs."""
        settings = FlextAuthSettings.model_validate({
            "Auth": {"secret_key": self.MARKER}
        })
        auth = FlextAuth(runtime_settings=settings)
        identity = tm.ok(
            auth.register_user("signer", "signer@example.com", c.TEST_CREDENTIAL)
        )
        genuine = tm.ok(auth.create_token(identity.unique_id))
        dump = {
            key: value
            for key, value in settings.Auth.model_dump(mode="json").items()
            if not isinstance(value, dict)
            and not (form == "absent" and key == "secret_key")
        } | ({"secret_key": self.MARKER} if form == "key" else {})
        replaced = auth.update_config(c.Auth.ProviderTypes.JWT.value, dump)
        tm.that(replaced.success, eq=form == "key")
        tm.ok(auth.session_service.validate_token(genuine))
        tm.ok(auth.create_token(identity.unique_id))
        mask = str(settings.Auth.secret_key)
        claims = tm.ok(u.Auth.decode_token(genuine, dump | {"secret_key": self.MARKER}))
        with FlextInfraTestRunner.nodes.warns(UserWarning, match="HMAC key"):
            forged = tm.ok(u.Auth.encode_token(claims, mask))
        tm.fail(auth.session_service.validate_token(forged))
        tm.fail(u.Auth.decode_token(forged, dump | {"secret_key": mask}))

    @FlextInfraTestRunner.nodes.mark.parametrize(
        "field", ["secret_key", "client_secret"]
    )
    def test_a_provider_configuration_refuses_the_mask(self, field: str) -> None:
        """A JSON dump of the configuration fails instead of losing its secret."""
        configuration = m.Auth.ProviderConfig.model_validate({
            "name": "n",
            "type": "t",
            field: self.MARKER,
        })
        with FlextInfraTestRunner.nodes.raises(c.ValidationError):
            m.Auth.ProviderConfig.model_validate_json(configuration.model_dump_json())

    @staticmethod
    @FlextInfraTestRunner.nodes.mark.parametrize("key", ["**********", "short"])
    def test_a_jwt_provider_is_never_built_with_a_refused_key(key: str) -> None:
        """The constructor applies the rule of the settings too."""
        with FlextInfraTestRunner.nodes.raises(c.ValidationError):
            FlextAuthJwtProvider({"secret_key": key})

    @staticmethod
    def test_a_short_password_is_refused_without_its_length() -> None:
        """The refusal names the rule and nothing about the submitted password."""
        refused = FlextAuth().register_user("user", "u@example.com", "abc")
        minimum = c.Auth.CREDENTIAL_MIN_LENGTH
        tm.fail(refused)
        tm.that(
            refused.error, eq=f"Credential must be at least {minimum} characters long"
        )

    @staticmethod
    @FlextInfraTestRunner.nodes.mark.parametrize("settings", [{}, {"secret_key": ""}])
    def test_a_provider_without_a_key_is_built_and_cannot_sign(
        settings: t.StrMapping,
    ) -> None:
        """No key is an explicit refusal to sign, not a construction error."""
        tm.fail(FlextAuthJwtProvider(settings).generate_token({"sub": "u"}))

    @staticmethod
    def test_a_null_password_of_a_decoded_body_is_refused() -> None:
        """A JSON ``null`` gives a failure, never an exception."""
        body = u.json_mapping_adapter().validate_json('{"password": null}')
        tm.fail(
            FlextAuth().identity_service.create_identity(
                "user", "u@example.com", cast("str", body["password"])
            )
        )

    @staticmethod
    @FlextInfraTestRunner.nodes.mark.parametrize(
        "provider_class",
        [FlextAuthBasicProvider, FlextAuthApiKeyProvider, FlextAuthJwtProvider],
    )
    @FlextInfraTestRunner.nodes.mark.parametrize("key", ["**********", "k"])
    def test_no_provider_holds_a_key_the_settings_refuse(
        provider_class: type[FlextAuthProvider], key: str
    ) -> None:
        """The mask of a JSON dump never becomes a signing key."""
        with FlextInfraTestRunner.nodes.raises(c.ValidationError, match="secret_key"):
            _ = provider_class({"secret_key": key})

    @staticmethod
    def test_each_instance_generates_its_own_signing_key() -> None:
        """Without a configured secret, no two settings share a key."""
        first, second = (
            FlextAuthSettings.model_validate({}).Auth.secret_key for _ in range(2)
        )
        tm.that(first.get_secret_value() == second.get_secret_value(), eq=False)

    @staticmethod
    def test_an_empty_secret_leaves_jwt_out() -> None:
        """An empty secret is accepted and registers no JWT provider."""
        settings = FlextAuthSettings.model_validate({"Auth": {"secret_key": ""}})
        auth = FlextAuth(runtime_settings=settings)
        tm.that(auth.has_provider(c.Auth.ProviderTypes.JWT.value), eq=False)
        tm.that(auth.has_provider(c.Auth.ProviderTypes.BASIC.value), eq=True)

    def test_a_refused_secret_is_not_quoted(self) -> None:
        """The refusal of a short secret names the rule, not the value."""
        short = self.MARKER[: c.Auth.SECRET_MIN_LENGTH - 1]
        with FlextInfraTestRunner.nodes.raises(c.ValidationError) as refused:
            FlextAuthSettings.model_validate({"Auth": {"secret_key": short}})
        tm.that(str(refused.value), lacks=short)

    def test_an_assigned_secret_is_held_as_a_secret(self) -> None:
        """Text assigned to the settings becomes a secret at once."""
        settings = FlextAuthSettings.model_validate({})
        for name, value in {"secret_key": self.MARKER}.items():
            setattr(settings.Auth, name, value)
        tm.that(repr(settings), lacks=self.MARKER)
        tm.that(settings.Auth.secret_key.get_secret_value(), eq=self.MARKER)

    def test_an_issued_token_stays_readable_for_its_consumer(self) -> None:
        """Hiding the text form does not remove the token from the answer."""
        grant = m.Auth.ClientCredentialsGrant.model_validate({
            "access_token": self.MARKER,
            "token_type": "Bearer",
        })
        tm.that(grant.access_token, eq=self.MARKER)
        tm.that(grant.model_dump_json(), has=self.MARKER)


__all__: list[str] = ["TestsFlextAuthCredentialDisplay"]
