"""Token signing and verification SDK loaded on first use.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from typing import override

import jwt


class FlextAuthTokenSigning:
    """Native token operations and key types."""

    nodes = jwt

    class RealmKeys(jwt.PyJWKClient):
        """Remote key set whose every unusable answer is a ``PyJWKSetError``.

        PyJWT raises the same ``PyJWKClientError`` for a broken key set and for
        a key id nobody publishes; only the first one is the server's failure.
        """

        @override
        def get_signing_keys(self, refresh: bool = False) -> list[jwt.PyJWK]:
            """Read the usable signing keys, on first use, expiry and refresh.

            Returns:
                The signing keys of the set.

            Raises:
                jwt.PyJWKSetError: The server is unreachable or its document
                    holds no usable signing key.

            """
            try:
                return super().get_signing_keys(refresh)
            # OSError and RecursionError escape PyJWT: a reset connection and a
            # document nested past the parser's depth.
            except (
                jwt.PyJWTError,
                OSError,
                RecursionError,
                TypeError,
                ValueError,
            ) as exc:
                raise jwt.PyJWKSetError(str(exc)) from exc


__all__ = ["FlextAuthTokenSigning"]
