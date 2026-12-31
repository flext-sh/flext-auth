"""OAuth 2.0 client credentials as call credentials.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

import time
from collections.abc import Mapping
from threading import Lock
from types import MappingProxyType
from urllib.parse import quote_plus, urlencode

from flext_api import FlextApi

from flext_auth import c, m, p, r, s, t, u


class FlextAuthClientCredentials(s, m.Auth.ClientCredentialsOptions):
    """Issue, reuse and renew the bearer token of one confidential client.

    Satisfies ``p.Api.CallCredentials``. A token is reused until its stated expiry
    minus the leeway; without a stated expiry it serves one call only.
    """

    requester: t.Port[p.Api.Requester] = m.Field(
        default_factory=FlextApi,
        exclude=True,
        description="HTTP capability that reaches the token endpoint",
    )
    _header: Mapping[str, str] | None = m.PrivateAttr(default=None)
    _renew_at: float = m.PrivateAttr(default=0.0)
    # Not `_lock`: that name is the class-wide lock of the service base.
    _grant_lock: Lock = m.PrivateAttr(default_factory=Lock)

    def call_headers(self) -> p.Result[Mapping[str, str]]:
        """Return the bearer header, requesting a token only when needed.

        Returns:
            The header, or the token endpoint failure; a failure is never cached.

        """
        with self._grant_lock:
            if self._header is not None and time.monotonic() < self._renew_at:
                return r[Mapping[str, str]].ok(self._header)
            requested_at = time.monotonic()
            return self._request_grant().map(
                lambda grant: self._keep(grant, requested_at)
            )

    def _keep(
        self, grant: p.Auth.ClientCredentialsGrant, requested_at: float
    ) -> Mapping[str, str]:
        self._header = MappingProxyType({
            c.Api.HEADER_AUTHORIZATION: (
                f"{c.Auth.AuthorizationSchemes.BEARER} {grant.access_token}"
            )
        })
        self._renew_at = (
            requested_at + (grant.expires_in or 0) - self.expiry_leeway_seconds
        )
        return self._header

    def _request_grant(self) -> p.Result[p.Auth.ClientCredentialsGrant]:
        form: t.MutableStrMapping = {
            **self.parameters,
            "grant_type": "client_credentials",
        }
        if self.scope is not None:
            form["scope"] = self.scope
        headers: t.MutableStrMapping = {
            c.Api.HEADER_ACCEPT: c.Api.ContentType.JSON.value,
            c.Api.HEADER_CONTENT_TYPE: "application/x-www-form-urlencoded",
        }
        secret = self.client_secret.get_secret_value()
        if self.client_authentication is c.Auth.ClientAuthentication.BASIC:
            # RFC 6749, section 2.3.1: both halves are form-encoded first.
            headers[c.Api.HEADER_AUTHORIZATION] = u.Api.basic_authorization(
                quote_plus(self.client_id), quote_plus(secret)
            )
        else:
            form.update(client_id=self.client_id, client_secret=secret)
        return (
            self.requester
            .request(
                m.Api.HttpRequest(
                    method=c.Api.Method.POST,
                    url=self.token_endpoint,
                    headers=headers,
                    body=urlencode(form),
                )
            )
            .flat_map(
                lambda response: u.Api.decode_response(
                    response, m.Auth.ClientCredentialsGrant
                )
            )
            .map_error(lambda error: f"OAuth 2.0 token request failed: {error}")
        )


__all__: list[str] = ["FlextAuthClientCredentials"]
