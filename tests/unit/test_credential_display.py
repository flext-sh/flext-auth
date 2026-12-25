"""A credential never reaches the text form of the value that carries it.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from flext_infra import FlextInfraTestRunner

from tests import FlextAuth, FlextAuthSettings, c, m, t, tm, u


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

    def test_an_issued_token_stays_readable_for_its_consumer(self) -> None:
        """Hiding the text form does not remove the token from the answer."""
        grant = m.Auth.ClientCredentialsGrant.model_validate({
            "access_token": self.MARKER,
            "token_type": "Bearer",
        })
        tm.that(grant.access_token, eq=self.MARKER)
        tm.that(grant.model_dump_json(), has=self.MARKER)


__all__: list[str] = ["TestsFlextAuthCredentialDisplay"]
