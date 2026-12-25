"""OAuth 2.0 client credentials and OAuth2 provider contracts.

The token endpoint is an in-process implementation of ``p.Api.Requester``: the
tests read the exact request the service prepares, without a network.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

import json
from base64 import b64decode
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from typing import override
from urllib.parse import parse_qs

from flext_infra import FlextInfraTestRunner

from tests import (
    FlextAuthClientCredentials,
    FlextAuthOAuth2Provider,
    c,
    m,
    p,
    r,
    t,
    tm,
    u,
)


class TestsFlextAuthClientCredentials:
    """One token source shared by every authenticated client."""

    class Issuer:
        """Token endpoint answering one prepared response."""

        def __init__(self, content: bytes, status_code: int = 200) -> None:
            """Keep the prepared answer and the received requests."""
            self.response = m.Api.HttpResponse(status_code=status_code, content=content)
            self.received: list[p.Api.HttpRequest] = []

        def request(self, request: p.Api.HttpRequest) -> p.Result[p.Api.HttpResponse]:
            """Record the request and answer it.

            Returns:
                The prepared response.

            """
            self.received.append(request)
            return r[p.Api.HttpResponse].ok(self.response)

    @staticmethod
    def _source(
        issuer: TestsFlextAuthClientCredentials.Issuer,
        **options: str | c.Auth.ClientAuthentication | t.StrMapping,
    ) -> p.Api.CallCredentials:
        return FlextAuthClientCredentials.model_validate({
            "token_endpoint": "https://issuer.example/token",
            "client_id": "client",
            "client_secret": t.SecretStr("s&cret%=+"),
            "requester": issuer,
            **options,
        })

    @staticmethod
    def _form(request: p.Api.HttpRequest) -> dict[str, list[str]]:
        return parse_qs(str(request.body), strict_parsing=True)

    def test_a_valid_token_is_requested_once(self) -> None:
        """Calls inside the stated lifetime share one token."""
        issuer = self.Issuer(
            b'{"access_token":"issued","token_type":"bearer","expires_in":3600,'
            b'"issuer_extension":1}'
        )
        source = self._source(issuer)
        for _ in range(3):
            tm.ok(source.call_headers(), eq={"Authorization": "Bearer issued"})
        tm.that(issuer.received, len=1)

    @FlextInfraTestRunner.nodes.mark.parametrize("lifetime", [b"", b',"expires_in":10'])
    def test_an_unstated_or_expiring_lifetime_is_never_reused(
        self, lifetime: bytes
    ) -> None:
        """No lifetime is assumed, and the leeway counts as expired."""
        issuer = self.Issuer(
            b'{"access_token":"issued","token_type":"Bearer"' + lifetime + b"}"
        )
        source = self._source(issuer)
        tm.ok(source.call_headers())
        tm.ok(source.call_headers())
        tm.that(issuer.received, len=2)

    def test_reserved_characters_survive_both_client_authentications(self) -> None:
        """The secret reaches the issuer intact, in the header or in the form."""
        content = b'{"access_token":"issued","token_type":"Bearer"}'
        basic = self.Issuer(content)
        tm.ok(self._source(basic, scope="a b").call_headers())
        header = basic.received[0].headers["Authorization"].removeprefix("Basic ")
        tm.that(b64decode(header).decode(), eq="client:s%26cret%25%3D%2B")
        tm.that(
            self._form(basic.received[0]),
            eq={"grant_type": ["client_credentials"], "scope": ["a b"]},
        )
        post = self.Issuer(content)
        source = self._source(
            post,
            client_authentication=c.Auth.ClientAuthentication.POST,
            parameters={"audience": "https://api.example"},
        )
        tm.ok(source.call_headers())
        tm.that(self._form(post.received[0])["client_secret"], eq=["s&cret%=+"])
        tm.that(self._form(post.received[0])["audience"], eq=["https://api.example"])
        tm.that(post.received[0].headers, lacks="Authorization")

    @FlextInfraTestRunner.nodes.mark.parametrize(
        ("status_code", "content"),
        [
            (401, b'{"error":"invalid_client"}'),
            (200, b'{"access_token":"","token_type":"Bearer"}'),
            (200, b'{"access_token":"issued","token_type":"mac"}'),
            (200, b"not json"),
        ],
    )
    def test_a_refused_or_unusable_answer_is_a_failure(
        self, status_code: int, content: bytes
    ) -> None:
        """A failure is reported each time and never cached."""
        issuer = self.Issuer(content, status_code)
        source = self._source(issuer)
        tm.fail(source.call_headers(), has="OAuth 2.0 token request failed")
        tm.fail(source.call_headers())
        tm.that(issuer.received, len=2)

    @FlextInfraTestRunner.nodes.mark.parametrize(
        ("endpoint", "accepted"),
        [
            ("https://issuer.example/token", True),
            ("http://127.0.0.1:8080/token", True),
            ("http://issuer.example/token", False),
            ("http://localhost.evil.example/token", False),
            ("issuer.example/token", False),
        ],
    )
    def test_the_secret_never_leaves_the_host_in_clear_text(
        self, endpoint: str, *, accepted: bool
    ) -> None:
        """Only HTTPS or loopback endpoints are configurable."""
        issuer = self.Issuer(b"{}")
        if accepted:
            tm.that(
                self._source(issuer, token_endpoint=endpoint), is_=p.Api.CallCredentials
            )
            return
        with FlextInfraTestRunner.nodes.raises(c.ValidationError):
            self._source(issuer, token_endpoint=endpoint)

    def test_the_provider_validates_through_introspection_and_invents_nothing(
        self,
    ) -> None:
        """Only an active token authenticates; refresh is an explicit failure."""
        settings: t.StrMapping = {
            "client_id": "client",
            "client_secret": "secret",
            "token_endpoint": "https://issuer.example/token",
            "introspection_endpoint": "https://issuer.example/introspect",
        }
        inactive = self.Issuer(b'{"active":false}')
        provider = FlextAuthOAuth2Provider(settings, requester=inactive)
        tm.fail(provider.authenticate({"access_token": "opaque"}), has="inactive")
        tm.that(inactive.received[0].url, eq="https://issuer.example/introspect")
        header = inactive.received[0].headers["Authorization"].removeprefix("Basic ")
        tm.that(b64decode(header).decode(), eq="client:secret")
        tm.fail(provider.authenticate({"username": "a", "password": "b"}))
        tm.fail(provider.refresh("opaque"), has="does not refresh")
        tm.that(provider.supports(), lacks="refresh")
        post = self.Issuer(b'{"active":false}')
        method = {"token_endpoint_auth_method": "client_secret_post"}
        tm.fail(
            FlextAuthOAuth2Provider(
                {**settings, **method}, requester=post
            ).authenticate({"access_token": "opaque"}),
            has="inactive",
        )
        tm.that(self._form(post.received[0])["client_secret"], eq=["secret"])

    def test_an_unusable_grant_never_shows_the_token(self) -> None:
        """The failure of an incomplete answer does not quote it."""
        source = self._source(self.Issuer(b'{"access_token":"ISSUED"}'))
        failure = source.call_headers()
        tm.that(tm.fail(failure), has="token_type", lacks="ISSUED")
        tm.that(repr(failure), lacks="ISSUED")

    def test_the_issued_header_cannot_be_changed_by_a_caller(self) -> None:
        """A caller that mutates its answer does not corrupt the next one."""
        source = self._source(
            self.Issuer(b'{"access_token":"a","token_type":"Bearer","expires_in":600}')
        )
        header = tm.ok(source.call_headers())
        tm.that(hasattr(header, "__setitem__"), eq=False)

    def test_issuer_parameters_stay_out_of_text(self) -> None:
        """A client assertion passed as a parameter is not printed."""
        source = self._source(
            self.Issuer(b"{}"), parameters={"client_assertion": "SIGNED"}
        )
        tm.that(repr(source), lacks="SIGNED")
        options = tm.instance(source, m.Auth.ClientCredentialsOptions)
        tm.that(options.model_dump(), lacks=["client_secret", "parameters"])

    @staticmethod
    def test_a_refused_configuration_never_quotes_the_secret() -> None:
        """The validation error of a wrong registration hides its input."""
        with FlextInfraTestRunner.nodes.raises(c.ValidationError) as error:
            FlextAuthClientCredentials.model_validate({
                "token_endpoint": "https://issuer.example/token",
                "client_secret": "PRIVATE",
                "parameters": {"client_assertion": "SIGNED"},
            })
        tm.that(str(error.value), has="client_id", lacks=["PRIVATE", "SIGNED"])

    def test_one_slow_issuer_does_not_stop_another_source(self) -> None:
        """Each source holds its own lock while its issuer answers."""
        grant = b'{"access_token":"issued","token_type":"Bearer","expires_in":600}'
        other = self._source(self.Issuer(grant))

        class SlowIssuer(TestsFlextAuthClientCredentials.Issuer):
            """Answer only after another source has its own token."""

            @override
            def request(
                self, request: p.Api.HttpRequest
            ) -> p.Result[p.Api.HttpResponse]:
                """Wait for the other source in another thread.

                Returns:
                    The prepared response.

                """
                with ThreadPoolExecutor(max_workers=1) as pool:
                    tm.ok(pool.submit(other.call_headers).result(timeout=1))
                return super().request(request)

        tm.ok(self._source(SlowIssuer(grant)).call_headers())

    @FlextInfraTestRunner.nodes.mark.parametrize("stated", [True, False])
    def test_a_session_ends_with_its_token(self, *, stated: bool) -> None:
        """``exp`` bounds the session; its absence means one hour."""
        now = datetime.now(UTC)
        claims: t.MutableJsonMapping = {"active": True, "sub": "alice"}
        if stated:
            claims["exp"] = int(now.timestamp()) + 60
        peer = self.Issuer(json.dumps(claims).encode())
        provider = FlextAuthOAuth2Provider(
            {
                "client_id": "urn:app:client",
                "client_secret": "s&cret%=+",
                "token_endpoint": "https://issuer.example/token",
                "introspection_endpoint": "https://issuer.example/introspect",
            },
            requester=peer,
        )
        session = tm.ok(provider.authenticate({"access_token": "opaque"}))
        lifetime = (session.expires_at - now).total_seconds()
        tm.that(lifetime, gt=50 if stated else 3500, lt=70 if stated else 3700)
        tm.that(
            peer.received[0].headers["Authorization"],
            eq=u.Api.basic_authorization("urn%3Aapp%3Aclient", "s%26cret%25%3D%2B"),
        )

    @FlextInfraTestRunner.nodes.mark.parametrize(
        ("expiry", "reason"),
        [
            (1e20, "out of range"),
            (1e300, "out of range"),
            ("soon", "not a number"),
            (True, "not a number"),
        ],
    )
    def test_an_expiry_that_is_no_instant_opens_no_session(
        self, expiry: float | str, reason: str
    ) -> None:
        """An unreadable ``exp`` is a failure, never one hour and never an exception."""
        answer = json.dumps({"active": True, "sub": "alice", "exp": expiry})
        provider = FlextAuthOAuth2Provider(
            {
                "client_id": "client",
                "client_secret": "secret",
                "token_endpoint": "https://issuer.example/token",
                "introspection_endpoint": "https://issuer.example/introspect",
            },
            requester=self.Issuer(answer.encode()),
        )
        tm.fail(provider.authenticate({"access_token": "opaque"}), has=reason)

    def test_a_broken_introspection_answer_is_not_quoted(self) -> None:
        """The failure does not describe the identity it could not read."""
        provider = FlextAuthOAuth2Provider(
            {
                "client_id": "client",
                "client_secret": "secret",
                "token_endpoint": "https://issuer.example/token",
                "introspection_endpoint": "https://issuer.example/introspect",
            },
            requester=self.Issuer(b'{"email":"PRIVATE"'),
        )
        failure = tm.fail(provider.validate("opaque"))
        tm.that(failure, has="not JSON", lacks="PRIVATE")


__all__: list[str] = ["TestsFlextAuthClientCredentials"]
