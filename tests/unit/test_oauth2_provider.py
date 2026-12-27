"""OAuth2 provider contracts over token introspection.

The introspection endpoint is an in-process implementation of
``p.Api.Requester``: the tests read the exact request the provider prepares,
without a network.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from urllib.parse import parse_qs

from flext_infra import FlextInfraTestRunner

from tests import FlextAuthOAuth2Provider, m, p, r, t, tm, u


class TestsFlextAuthOAuth2Provider:
    """What an introspection answer lets the provider open."""

    class Endpoint:
        """Introspection endpoint answering one prepared body."""

        def __init__(self, content: bytes) -> None:
            """Keep the prepared answer and the received requests."""
            self.response = m.Api.HttpResponse(status_code=200, content=content)
            self.received: list[p.Api.HttpRequest] = []

        def request(self, request: p.Api.HttpRequest) -> p.Result[p.Api.HttpResponse]:
            """Record the request and answer it.

            Returns:
                The prepared response.

            """
            self.received.append(request)
            return r[p.Api.HttpResponse].ok(self.response)

    @staticmethod
    def _provider(
        endpoint: TestsFlextAuthOAuth2Provider.Endpoint, options: t.StrMapping
    ) -> FlextAuthOAuth2Provider:
        settings: t.StrMapping = {
            "client_id": "urn:app:client",
            "client_secret": "s&cret%=+",
            "token_endpoint": "https://issuer.example/token",
            "introspection_endpoint": "https://issuer.example/introspect",
            **options,
        }
        return FlextAuthOAuth2Provider(settings, requester=endpoint)

    @FlextInfraTestRunner.nodes.mark.parametrize("stated", [True, False])
    def test_a_session_ends_with_its_token(self, *, stated: bool) -> None:
        """``exp`` bounds the session; its absence means one hour."""
        now = datetime.now(UTC)
        claims: t.MutableJsonMapping = {"active": True, "sub": "alice"}
        if stated:
            claims["exp"] = int(now.timestamp()) + 60
        endpoint = self.Endpoint(json.dumps(claims).encode())
        session = tm.ok(
            self._provider(endpoint, {}).authenticate({"access_token": "opaque"})
        )
        lifetime = (session.expires_at - now).total_seconds()
        tm.that(lifetime, gt=50 if stated else 3500, lt=70 if stated else 3700)

    @FlextInfraTestRunner.nodes.mark.parametrize(
        ("answer", "reason"),
        [
            ({"active": True, "exp": 1e20}, "out of range"),
            ({"active": True, "exp": 1e300}, "out of range"),
            ({"active": True, "exp": "soon"}, "not a number"),
            ({"active": True, "exp": True}, "not a number"),
            ({"active": "true"}, "inactive"),
        ],
    )
    def test_an_answer_that_states_no_usable_session_opens_none(
        self, answer: t.JsonMapping, reason: str
    ) -> None:
        """An unreadable ``exp`` or an ``active`` that is no boolean is a failure."""
        endpoint = self.Endpoint(json.dumps({"sub": "alice", **answer}).encode())
        tm.fail(
            self._provider(endpoint, {}).authenticate({"access_token": "opaque"}),
            has=reason,
        )

    def test_reserved_characters_survive_both_client_authentications(self) -> None:
        """The registration is form-encoded once, in the header or in the form."""
        basic = self.Endpoint(b'{"active":false}')
        tm.fail(self._provider(basic, {}).validate("opaque"), has="inactive")
        tm.that(
            basic.received[0].headers["Authorization"],
            eq=u.Api.basic_authorization("urn%3Aapp%3Aclient", "s%26cret%25%3D%2B"),
        )
        post = self.Endpoint(b'{"active":false}')
        method = {"token_endpoint_auth_method": "client_secret_post"}
        provider = self._provider(post, method)
        tm.fail(provider.validate("opaque"), has="inactive")
        form = parse_qs(str(post.received[0].body), strict_parsing=True)
        tm.that(form["client_id"], eq=["urn:app:client"])
        tm.that(form["client_secret"], eq=["s&cret%=+"])
        tm.that(post.received[0].headers, lacks="Authorization")


__all__: list[str] = ["TestsFlextAuthOAuth2Provider"]
