"""OAuth2 token introspection helpers.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from collections.abc import Mapping
from urllib.parse import quote_plus, urlencode, urlparse

from flext_auth import c, m, p, r, t, u


class FlextAuthOAuth2Introspection:
    """OAuth2 token introspection helper owner."""

    _oauth2_config: Mapping[str, t.Primitives]
    _token_endpoint_auth_method: str
    provider_config: p.Auth.ProviderConfig
    requester: p.Api.Requester

    def _build_introspection_form_data(self, token: str) -> p.Result[str]:
        if not token.strip():
            return r[str].fail("OAuth2 token must be a non-empty string")
        form_payload: t.MutableStrMapping = {
            "token": token,
            "token_type_hint": c.Auth.IntrospectionTokenTypeHints.ACCESS_TOKEN,
        }
        auth_method = self._token_endpoint_auth_method
        client_id = self.provider_config.client_id or ""
        client_secret = self.provider_config.client_secret
        match auth_method:
            case "client_secret_post":
                if not client_id or not client_secret:
                    return r[str].fail(
                        "OAuth2 client_id and client_secret are required for"
                        " client_secret_post",
                    )
                form_payload["client_id"] = client_id
                form_payload["client_secret"] = client_secret.get_secret_value()
            case "none":
                if client_id:
                    form_payload["client_id"] = client_id
            case "client_secret_basic":
                return r[str].ok(urlencode(form_payload))
            case _:
                return r[str].fail(
                    f"Unsupported token endpoint auth method: {auth_method}",
                )
        return r[str].ok(urlencode(form_payload))

    def _build_introspection_headers(self) -> p.Result[Mapping[str, str]]:
        headers = {
            "Accept": "application/json",
            "Content-Type": "application/x-www-form-urlencoded",
        }
        auth_method = self._token_endpoint_auth_method
        if auth_method != "client_secret_basic":
            return r[Mapping[str, str]].ok(headers)
        client_id = self.provider_config.client_id or ""
        client_secret = self.provider_config.client_secret
        if not client_id or not client_secret:
            return r[Mapping[str, str]].fail(
                "OAuth2 client_id and client_secret are required for"
                " client_secret_basic",
            )
        # RFC 6749, section 2.3.1: both halves are form-encoded first.
        headers["Authorization"] = u.Api.basic_authorization(
            quote_plus(client_id), quote_plus(client_secret.get_secret_value())
        )
        return r[Mapping[str, str]].ok(headers)

    def _introspect_token(self, token: str) -> p.Result[t.JsonMapping]:
        endpoint_result = self._introspection_endpoint()
        headers_result = self._build_introspection_headers()
        body_result = self._build_introspection_form_data(token)

        step_errors = [
            res.error or msg
            for res, msg in (
                (endpoint_result, "OAuth2 introspection endpoint is required"),
                (headers_result, "OAuth2 introspection headers are invalid"),
                (body_result, "OAuth2 introspection payload is invalid"),
            )
            if res.failure
        ]
        if step_errors:
            return r[t.JsonMapping].fail(step_errors[0])

        scheme = urlparse(endpoint_result.value).scheme
        if scheme != "https":
            return r[t.JsonMapping].fail(f"Unsupported URL scheme: {scheme}")
        exchange = self.requester.request(
            m.Api.HttpRequest(
                method=c.Api.Method.POST,
                url=endpoint_result.value,
                headers=headers_result.value,
                body=body_result.value,
            )
        )
        if exchange.failure:
            return r[t.JsonMapping].from_failure(exchange)
        response = exchange.value
        if not response.success:
            status = response.status_code
            return r[t.JsonMapping].fail(
                f"OAuth2 introspection request failed with status {status}"
            )
        parsed = u.try_(
            lambda: u.json_mapping_adapter().validate_json(response.content),
            catch=c.EXC_VALIDATION_VALUE,
        )
        if parsed.failure:
            # The parser error quotes the payload, which describes the identity.
            return r[t.JsonMapping].fail("OAuth2 introspection answer is not JSON")
        return parsed

    def _introspection_endpoint(self) -> p.Result[str]:
        for key in ("introspection_endpoint", "token_introspection_endpoint"):
            endpoint_value = self._oauth2_config.get(key)
            if isinstance(endpoint_value, str) and endpoint_value:
                return r[str].ok(endpoint_value)
        # Fall back to ProviderConfig.token_endpoint when introspection_endpoint
        # specific keys are absent.
        return r[str].fail("OAuth2 introspection endpoint is not configured")


__all__: list[str] = ["FlextAuthOAuth2Introspection"]
