"""OAuth 2.0 client credentials and OAuth2 provider contracts.

The token endpoint is an in-process implementation of ``p.Api.Requester``: the
tests read the exact request the service prepares, without a network.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from base64 import b64decode
from collections.abc import MutableMapping
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from typing import override
from urllib.parse import parse_qs

from flext_infra import FlextInfraTestRunner

from tests import (
    FlextAuthClientCredentials,
    FlextAuthOAuth2Provider,
    c,
    e,
    m,
    p,
    r,
    t,
    tm,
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

    class MeetingIssuer(Issuer):
        """Token endpoint that answers once two requests are in flight."""

        def __init__(self, parties: Barrier) -> None:
            """Share the meeting point with the other endpoint."""
            super().__init__(b'{"access_token":"issued","token_type":"Bearer"}')
            self.parties = parties

        @override
        def request(self, request: p.Api.HttpRequest) -> p.Result[p.Api.HttpResponse]:
            """Wait for the other source before answering.

            Returns:
                The prepared response.

            """
            self.parties.wait()
            return super().request(request)

    def test_independent_sources_request_their_tokens_at_the_same_time(self) -> None:
        """One source waiting on its issuer never holds back another one."""
        parties = Barrier(2, timeout=1)
        sources = [self._source(self.MeetingIssuer(parties)) for _ in range(2)]

        with ThreadPoolExecutor(max_workers=2) as pool:
            answers = [pool.submit(source.call_headers) for source in sources]

        for answer in answers:
            tm.ok(answer.result(), eq={"Authorization": "Bearer issued"})

    def test_issuer_parameters_stay_out_of_the_representation(self) -> None:
        """A form field may carry a credential, so it is never printed."""
        issuer = self.Issuer(b"{}")

        source = self._source(issuer, parameters={"client_assertion": "hidden-value"})

        tm.that(repr(source), lacks="hidden-value")

    @FlextInfraTestRunner.nodes.mark.parametrize(
        ("option", "refused_value"),
        [("parameters", "hidden-value"), ("client_secret", {"key": "hidden-value"})],
    )
    def test_a_refused_option_keeps_its_value_out_of_the_error(
        self, option: str, refused_value: str | t.StrMapping
    ) -> None:
        """A validation error names the option and never prints what it held."""
        issuer = self.Issuer(b"{}")

        with FlextInfraTestRunner.nodes.raises(c.ValidationError) as refused:
            self._source(issuer, **{option: refused_value})

        for diagnostic in (
            str(refused.value),
            e.error_text(refused.value),
            str(e.validation_issues(refused.value)),
        ):
            tm.that(diagnostic, has=option)
            tm.that(diagnostic, lacks="hidden-value")

    def test_a_caller_cannot_alter_the_cached_header(self) -> None:
        """The shared header is handed out read-only."""
        issuer = self.Issuer(
            b'{"access_token":"issued","token_type":"Bearer","expires_in":3600}'
        )

        headers = tm.ok(self._source(issuer).call_headers())

        tm.that(isinstance(headers, MutableMapping), eq=False)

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


__all__: list[str] = ["TestsFlextAuthClientCredentials"]
